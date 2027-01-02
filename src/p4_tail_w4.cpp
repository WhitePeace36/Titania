/*
 * Phase 2 Wave 2L — P4 Tail Burn-Down Wave 4:
 *   Final 4 non-win32u P4 DLLs (255 exports total):
 *     1. wminet_utils (40 exports): IWbemClassObject / IWbemObjectAccess / IWbemQualifierSet /
 *        IWbemServices COM wrappers, security & demux helpers for .NET System.Management.
 *     2. wiaservc (54 exports): WIA minidriver service helpers (item tree, typed property store,
 *        change contexts, valid ranges/lists/flags, downsampling, endorser, stream/file output).
 *     3. atmlib (74 exports): Adobe Type Manager Type 1 / OpenType font registry, enumeration,
 *        GDI DC selection/metrics/outline/text helpers, PFM/PSS builders.
 *     4. inetcomm (87 exports): NNTP/RAS/IMAP2/RangeList factories, MimeOle header/hash/parts/
 *        property/charset/RFC822/MHTML/date/CID/MID/SMIME helpers, ESS ASN.1 encode/decode,
 *        MimeEdit & HrAttach/HrAth helpers.
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "com.h"
#include "oleauto.h"
#include "util/ascii.h"
#include "util/base64.h"
#include "util/call_refs.h"
#include "util/code_ptr.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "util/file_save.h"
#include "util/filetime.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/istream_read.h"
#include "util/try_alloc.h"
#include "util/guid.h"
#include "util/k32_alloc.h"
#include "util/oleaut_decl.h"
#include "util/str_conv.h"
#include "util/xml_esc.h"

#ifndef SUCCEEDED
#define SUCCEEDED(hr) (((HRESULT)(hr)) >= 0)
#endif
#ifndef FAILED
#define FAILED(hr) (((HRESULT)(hr)) < 0)
#endif
typedef void *HGDIOBJ;
typedef void *HKEY;
typedef float FLOAT;
typedef char CHAR;
#ifndef ERROR_OUTOFMEMORY
#define ERROR_OUTOFMEMORY 14u
#endif
struct FILETIME_W4_ { DWORD dwLowDateTime; DWORD dwHighDateTime; };
struct SYSTEMTIME_W4_ { WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds; };

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <memory>
#include <new>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

extern int tt_dbg_vsnprintf(char *buf, size_t size, const char *fmt, const void *args);
extern void tt_rt_sanitize_fmt(const std::string &in, bool is_wide, std::string &out, size_t &arg_bytes);
extern HRESULT tt_inetcomm_create_message_parts(void **ppParts);

namespace tt_p4_tail_w4 {

template <typename T>
static inline void w4_hold_com(tt::CallRefs &refs, T *p)
{
    if (p) refs.hold(p, [](void *x) {
        if (tt_probe_com_slots(x, {2}, false)) tt::com_release_safe(static_cast<T *>(x));
    });
}

#define W4_API(dll, name, ...) \
    ({ static void *tt_cached_slot_; (__VA_ARGS__)tt_cached_builtin(&tt_cached_slot_, "" dll, "" name); })

static inline std::string w4_acp_to_u8(const std::string &s)
{
    return tt_u16_to_utf8(tt_acp_to_u16(s));
}

static inline std::string w4_u8_to_acp(const std::string &s)
{
    return tt_u16_to_acp(tt_utf8_to_u16(s));
}

static bool w4_read_astr(LPCSTR s, std::string &out)
{
    return tt_peek_guest_astr(s, out, false);
}

static bool w4_read_wstr(LPCWSTR s, std::u16string &out)
{
    return tt_peek_guest_wstr(s, out, false);
}

static LPSTR w4_co_strdup_a(const std::string &s)
{
    LPSTR p = (LPSTR)tt_CoTaskMemAlloc(s.size() + 1u);
    if (!p) return nullptr;
    if (!s.empty()) memcpy(p, s.data(), s.size());
    p[s.size()] = 0;
    return p;
}

static LPWSTR w4_co_strdup_w(const std::u16string &s)
{
    size_t bytes = 0;
    if (!tt::checked_mul(s.size() + 1u, sizeof(WCHAR), &bytes)) return nullptr;
    LPWSTR p = (LPWSTR)tt_CoTaskMemAlloc(bytes);
    if (!p) return nullptr;
    if (!s.empty()) memcpy(p, s.data(), s.size() * sizeof(WCHAR));
    p[s.size()] = 0;
    return p;
}

static bool w4_copy_out_a(const std::string &src, LPSTR dst, size_t cch_max)
{
    if (!dst || cch_max == 0 || !tt_mem_writable(dst, cch_max)) return false;
    size_t n = src.size() < cch_max - 1u ? src.size() : cch_max - 1u;
    char nul = 0;
    if ((n > 0 && !tt_poke_copy(dst, src.data(), n)) || !tt_poke_copy(dst + n, &nul, 1)) return false;
    return true;
}

static bool w4_copy_out_w(const std::u16string &src, LPWSTR dst, size_t cch_max)
{
    size_t bytes = 0;
    if (!dst || cch_max == 0 || !tt::checked_mul(cch_max, sizeof(WCHAR), &bytes) ||
        !tt_mem_writable(dst, bytes))
        return false;
    size_t n = src.size() < cch_max - 1u ? src.size() : cch_max - 1u;
    WCHAR nul = 0;
    if ((n > 0 && !tt_poke_copy(dst, src.data(), n * sizeof(WCHAR))) || !tt_poke_copy(dst + n, &nul, sizeof(nul))) return false;
    return true;
}

struct IStream_w4 : tt::IUnknown {
    virtual HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) = 0;
    virtual HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) = 0;
    virtual HRESULT WINAPI Seek(int64_t dlibMove, DWORD dwOrigin, uint64_t *plibNewPosition) = 0;
    virtual HRESULT WINAPI SetSize(uint64_t libNewSize) = 0;
    virtual HRESULT WINAPI CopyTo(IStream_w4 *pstm, uint64_t cb, uint64_t *pcbRead, uint64_t *pcbWritten) = 0;
    virtual HRESULT WINAPI Commit(DWORD grfCommitFlags) = 0;
    virtual HRESULT WINAPI Revert(void) = 0;
    virtual HRESULT WINAPI LockRegion(uint64_t libOffset, uint64_t cb, DWORD dwLockType) = 0;
    virtual HRESULT WINAPI UnlockRegion(uint64_t libOffset, uint64_t cb, DWORD dwLockType) = 0;
    virtual HRESULT WINAPI Stat(void *pstatstg, DWORD grfStatFlag) = 0;
    virtual HRESULT WINAPI Clone(IStream_w4 **ppstm) = 0;
};

struct IClassFactory_w4 : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *pUnkOuter, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI LockServer(BOOL fLock) = 0;
};

static const GUID kIID_IUnknown_w4      = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kIID_IClassFactory_w4 = { 0x00000001, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kIID_IStream_w4       = { 0x0000000c, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kIID_IPersist_w4      = { 0x0000010c, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID kIID_IPersistStream_w4= { 0x00000109, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

/* ==========================================================================
 * 1. WMINET_UTILS (40 exports)
 * ========================================================================== */

static const GUID kIID_IWbemObjectAccess_w4   = { 0x49353c9a, 0x516b, 0x11d1, { 0xae, 0xa6, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20 } };
static const GUID kCLSID_UnsecuredApartment_w4= { 0x49bd2028, 0x1523, 0x11d1, { 0xad, 0x79, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff } };
static const GUID kIID_IUnsecuredApartment_w4 = { 0x1cfaba8c, 0x1523, 0x11d1, { 0xad, 0x79, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff } };

struct IWbemQualifierSet_w4 : tt::IUnknown {
    virtual HRESULT WINAPI Get(LPCWSTR wszName, LONG lFlags, VARIANT *pVal, LONG *plFlavor) = 0;
    virtual HRESULT WINAPI Put(LPCWSTR wszName, VARIANT *pVal, LONG lFlavor) = 0;
    virtual HRESULT WINAPI Delete(LPCWSTR wszName) = 0;
    virtual HRESULT WINAPI GetNames(LONG lFlags, void **pNames) = 0;
    virtual HRESULT WINAPI BeginEnumeration(LONG lFlags) = 0;
    virtual HRESULT WINAPI Next(LONG lFlags, BSTR *pstrName, VARIANT *pVal, LONG *plFlavor) = 0;
    virtual HRESULT WINAPI EndEnumeration(void) = 0;
};

struct IWbemClassObject_w4 : tt::IUnknown {
    virtual HRESULT WINAPI GetQualifierSet(IWbemQualifierSet_w4 **ppQualSet) = 0;
    virtual HRESULT WINAPI Get(LPCWSTR wszName, LONG lFlags, VARIANT *pVal, LONG *pType, LONG *plFlavor) = 0;
    virtual HRESULT WINAPI Put(LPCWSTR wszName, LONG lFlags, VARIANT *pVal, LONG Type) = 0;
    virtual HRESULT WINAPI Delete(LPCWSTR wszName) = 0;
    virtual HRESULT WINAPI GetNames(LPCWSTR wszQualifierName, LONG lFlags, VARIANT *pQualifierVal, void **pNames) = 0;
    virtual HRESULT WINAPI BeginEnumeration(LONG lEnumFlags) = 0;
    virtual HRESULT WINAPI Next(LONG lFlags, BSTR *strName, VARIANT *pVal, LONG *pType, LONG *plFlavor) = 0;
    virtual HRESULT WINAPI EndEnumeration(void) = 0;
    virtual HRESULT WINAPI GetPropertyQualifierSet(LPCWSTR wszProperty, IWbemQualifierSet_w4 **ppQualSet) = 0;
    virtual HRESULT WINAPI Clone(IWbemClassObject_w4 **ppCopy) = 0;
    virtual HRESULT WINAPI GetObjectText(LONG lFlags, BSTR *pstrObjectText) = 0;
    virtual HRESULT WINAPI SpawnDerivedClass(LONG lFlags, IWbemClassObject_w4 **ppNewClass) = 0;
    virtual HRESULT WINAPI SpawnInstance(LONG lFlags, IWbemClassObject_w4 **ppNewInstance) = 0;
    virtual HRESULT WINAPI CompareTo(LONG lFlags, IWbemClassObject_w4 *pCompareTo) = 0;
    virtual HRESULT WINAPI GetPropertyOrigin(LPCWSTR wszName, BSTR *pstrClassName) = 0;
    virtual HRESULT WINAPI InheritsFrom(LPCWSTR strAncestor) = 0;
    virtual HRESULT WINAPI GetMethod(LPCWSTR wszName, LONG lFlags, IWbemClassObject_w4 **ppInSignature, IWbemClassObject_w4 **ppOutSignature) = 0;
    virtual HRESULT WINAPI PutMethod(LPCWSTR wszName, LONG lFlags, IWbemClassObject_w4 *pInSignature, IWbemClassObject_w4 *pOutSignature) = 0;
    virtual HRESULT WINAPI DeleteMethod(LPCWSTR wszName) = 0;
    virtual HRESULT WINAPI BeginMethodEnumeration(LONG lEnumFlags) = 0;
    virtual HRESULT WINAPI NextMethod(LONG lFlags, BSTR *pstrName, IWbemClassObject_w4 **ppInSignature, IWbemClassObject_w4 **ppOutSignature) = 0;
    virtual HRESULT WINAPI EndMethodEnumeration(void) = 0;
    virtual HRESULT WINAPI GetMethodQualifierSet(LPCWSTR wszMethod, IWbemQualifierSet_w4 **ppQualSet) = 0;
    virtual HRESULT WINAPI GetMethodOrigin(LPCWSTR wszMethodName, BSTR *pstrClassName) = 0;
};

struct IWbemObjectAccess_w4 : IWbemClassObject_w4 {
    virtual HRESULT WINAPI GetPropertyHandle(LPCWSTR wszPropertyName, LONG *pType, LONG *plHandle) = 0;
    virtual HRESULT WINAPI WritePropertyValue(LONG lHandle, LONG lNumBytes, const BYTE *aData) = 0;
    virtual HRESULT WINAPI ReadPropertyValue(LONG lHandle, LONG lBufferSize, LONG *plNumBytes, BYTE *aData) = 0;
    virtual HRESULT WINAPI ReadDWORD(LONG lHandle, DWORD *pdw) = 0;
    virtual HRESULT WINAPI WriteDWORD(LONG lHandle, DWORD dw) = 0;
    virtual HRESULT WINAPI ReadQWORD(LONG lHandle, ULONGLONG *pqw) = 0;
    virtual HRESULT WINAPI WriteQWORD(LONG lHandle, ULONGLONG qw) = 0;
    virtual HRESULT WINAPI GetPropertyInfoByHandle(LONG lHandle, BSTR *pstrName, LONG *pType) = 0;
    virtual HRESULT WINAPI Lock(LONG lFlags) = 0;
    virtual HRESULT WINAPI Unlock(LONG lFlags) = 0;
};

struct IWbemServices_w4 : tt::IUnknown {
    virtual HRESULT WINAPI OpenNamespace(BSTR strNamespace, LONG lFlags, void *pCtx, IWbemServices_w4 **ppWorkingNamespace, void **ppResult) = 0;
    virtual HRESULT WINAPI CancelAsyncCall(void *pSink) = 0;
    virtual HRESULT WINAPI QueryObjectSink(LONG lFlags, void **ppResponseHandler) = 0;
    virtual HRESULT WINAPI GetObject(BSTR strObjectPath, LONG lFlags, void *pCtx, IWbemClassObject_w4 **ppObject, void **ppCallResult) = 0;
    virtual HRESULT WINAPI GetObjectAsync(BSTR strObjectPath, LONG lFlags, void *pCtx, void *pResponseHandler) = 0;
    virtual HRESULT WINAPI PutClass(IWbemClassObject_w4 *pObject, LONG lFlags, void *pCtx, void **ppCallResult) = 0;
    virtual HRESULT WINAPI PutClassAsync(IWbemClassObject_w4 *pObject, LONG lFlags, void *pCtx, void *pResponseHandler) = 0;
    virtual HRESULT WINAPI DeleteClass(BSTR strClass, LONG lFlags, void *pCtx, void **ppCallResult) = 0;
    virtual HRESULT WINAPI DeleteClassAsync(BSTR strClass, LONG lFlags, void *pCtx, void *pResponseHandler) = 0;
    virtual HRESULT WINAPI CreateClassEnum(BSTR strSuperclass, LONG lFlags, void *pCtx, void **ppEnum) = 0;
    virtual HRESULT WINAPI CreateClassEnumAsync(BSTR strSuperclass, LONG lFlags, void *pCtx, void *pResponseHandler) = 0;
    virtual HRESULT WINAPI PutInstance(IWbemClassObject_w4 *pInst, LONG lFlags, void *pCtx, void **ppCallResult) = 0;
    virtual HRESULT WINAPI PutInstanceAsync(IWbemClassObject_w4 *pInst, LONG lFlags, void *pCtx, void *pResponseHandler) = 0;
    virtual HRESULT WINAPI DeleteInstance(BSTR strObjectPath, LONG lFlags, void *pCtx, void **ppCallResult) = 0;
    virtual HRESULT WINAPI DeleteInstanceAsync(BSTR strObjectPath, LONG lFlags, void *pCtx, void *pResponseHandler) = 0;
    virtual HRESULT WINAPI CreateInstanceEnum(BSTR strFilter, LONG lFlags, void *pCtx, void **ppEnum) = 0;
    virtual HRESULT WINAPI CreateInstanceEnumAsync(BSTR strFilter, LONG lFlags, void *pCtx, void *pResponseHandler) = 0;
    virtual HRESULT WINAPI ExecQuery(BSTR strQueryLanguage, BSTR strQuery, LONG lFlags, void *pCtx, void **ppEnum) = 0;
    virtual HRESULT WINAPI ExecQueryAsync(BSTR strQueryLanguage, BSTR strQuery, LONG lFlags, void *pCtx, void *pResponseHandler) = 0;
    virtual HRESULT WINAPI ExecNotificationQuery(BSTR strQueryLanguage, BSTR strQuery, LONG lFlags, void *pCtx, void **ppEnum) = 0;
    virtual HRESULT WINAPI ExecNotificationQueryAsync(BSTR strQueryLanguage, BSTR strQuery, LONG lFlags, void *pCtx, void *pResponseHandler) = 0;
    virtual HRESULT WINAPI ExecMethod(BSTR strObjectPath, BSTR strMethodName, LONG lFlags, void *pCtx, IWbemClassObject_w4 *pInParams, IWbemClassObject_w4 **ppOutParams, void **ppCallResult) = 0;
    virtual HRESULT WINAPI ExecMethodAsync(BSTR strObjectPath, BSTR strMethodName, LONG lFlags, void *pCtx, IWbemClassObject_w4 *pInParams, void *pResponseHandler) = 0;
};

struct IUnsecuredApartment_w4 : tt::IUnknown {
    virtual HRESULT WINAPI CreateObjectStub(tt::IUnknown *object, tt::IUnknown **stub) = 0;
};

static std::atomic<uint32_t> g_wminet_ufunc_calls{0};

static bool wminet_acquire_obj_access(tt::IUnknown *ptr, size_t slot, IWbemObjectAccess_w4 **out, bool *release_out)
{
    *out = nullptr;
    *release_out = false;
    if (!tt_probe_com_slots(ptr, {0}, false)) return false;
    void *qi_out = nullptr;
    HRESULT qhr = E_NOINTERFACE;
    GUID iid = kIID_IWbemObjectAccess_w4;
    { tt::AppCall app; qhr = ptr->QueryInterface(iid, &qi_out); }
    if (SUCCEEDED(qhr) && qi_out && tt_probe_com_slots(qi_out, {2, slot}, false)) {
        *out = static_cast<IWbemObjectAccess_w4 *>(qi_out);
        *release_out = true;
        return true;
    }
    if (SUCCEEDED(qhr) && qi_out && tt_probe_com_slots(qi_out, {2}, false))
        tt::com_release_safe(static_cast<tt::IUnknown *>(qi_out));
    if (tt_probe_com_slots(ptr, {slot}, false)) {
        *out = static_cast<IWbemObjectAccess_w4 *>(ptr);
        return true;
    }
    return false;
}

static HRESULT wminet_bless_impl(tt::IUnknown *pUnk, BSTR strUser, BSTR strPassword, BSTR strAuthority,
                                 DWORD impLevel, DWORD authLevel)
{
    if (!tt_probe_com_slots(pUnk, {0, 1, 2}, false)) return E_INVALIDARG;
    if (strUser && !tt_safe_cwcsnlen(strUser, SIZE_MAX, nullptr)) return E_INVALIDARG;
    if (strPassword && !tt_safe_cwcsnlen(strPassword, SIZE_MAX, nullptr)) return E_INVALIDARG;
    if (strAuthority && !tt_safe_cwcsnlen(strAuthority, SIZE_MAX, nullptr)) return E_INVALIDARG;
    if (impLevel > 4u || authLevel > 6u) return E_INVALIDARG;
    typedef HRESULT (WINAPI *set_blanket_t)(void *, DWORD, DWORD, LPCWSTR, DWORD, DWORD, void *, DWORD);
    auto fn = W4_API("ole32", "CoSetProxyBlanket", set_blanket_t);
    if (fn) {
        HRESULT hr = fn(pUnk, 0xFFFFFFFFu /* RPC_C_AUTHN_DEFAULT */,
                        0xFFFFFFFFu /* RPC_C_AUTHZ_DEFAULT */,
                        (LPCWSTR)(uintptr_t)-1 /* COLE_DEFAULT_PRINCIPAL */,
                        authLevel, impLevel, nullptr, 0);
        if (SUCCEEDED(hr) || hr == E_NOINTERFACE) return S_OK;
        return hr;
    }
    return S_OK;
}

/* ==========================================================================
 * 2. WIASERVC (54 exports) — WIA Minidriver Service Helpers
 * ========================================================================== */

static constexpr ULONG WIA_PRSPEC_LPWSTR_ = 0u;
static constexpr ULONG WIA_PRSPEC_PROPID_ = 1u;
static constexpr ULONG WIA_PROP_READ_     = 0x01u;
static constexpr ULONG WIA_PROP_WRITE_    = 0x02u;
static constexpr ULONG WIA_PROP_RW_       = 0x03u;
static constexpr ULONG WIA_PROP_NONE_     = 0x08u;
static constexpr ULONG WIA_PROP_RANGE_    = 0x10u;
static constexpr ULONG WIA_PROP_LIST_     = 0x20u;
static constexpr ULONG WIA_PROP_FLAG_     = 0x40u;

static constexpr LONG WIA_IPA_PIXELS_PER_LINE_ = 4103;
static constexpr LONG WIA_IPA_NUMBER_OF_LINES_ = 4104;
static constexpr LONG WIA_IPA_DEPTH_           = 4105;
static constexpr LONG WIA_IPA_FORMAT_          = 4106;
static constexpr LONG WIA_IPA_TYMED_           = 4108;
static constexpr LONG WIA_IPA_CHANNELS_PER_PX_ = 4109;
static constexpr LONG WIA_IPA_BYTES_PER_LINE_  = 4113;
static constexpr LONG WIA_DPS_ENDORSER_STRING_ = 3092;
static constexpr LONG WIA_IPS_XRES_            = 6147;
static constexpr LONG WIA_IPS_YRES_            = 6148;
static constexpr LONG WIA_IPS_XPOS_            = 6149;
static constexpr LONG WIA_IPS_YPOS_            = 6150;
static constexpr LONG WIA_IPS_XEXTENT_         = 6151;
static constexpr LONG WIA_IPS_YEXTENT_         = 6152;

struct WIA_PROPSPEC_ {
    ULONG ulKind;
    union {
        ULONG propid;
        LPWSTR lpwstr;
    };
};

struct WIA_PROPVARIANT_ {
    WORD vt;
    WORD wReserved1;
    WORD wReserved2;
    WORD wReserved3;
    union {
        LONG lVal;
        ULONG ulVal;
        FLOAT fltVal;
        BSTR bstrVal;
        GUID *puuid;
        struct { ULONG cElems; BYTE *pElems; } caub;
        struct { ULONG cElems; LONG *pElems; } cal;
        struct { ULONG cElems; FLOAT *pElems; } caflt;
        struct { ULONG cElems; BSTR *pElems; } cabstr;
        struct { ULONG cElems; GUID *pElems; } cauuid;
        uint64_t uhVal;
    };
};
static_assert(sizeof(WIA_PROPVARIANT_) == (TT_64 ? 24 : 16), "WIA_PROPVARIANT_ size");
static_assert(offsetof(WIA_PROPVARIANT_, lVal) == 8, "WIA_PROPVARIANT_ payload offset");

struct WIA_PROPERTY_CONTEXT_ {
    ULONG cProps;
    ULONG *pProps;
    BOOL *pChanged;
};

struct WIA_PROPERTY_INFO_ {
    ULONG lAccessFlags;
    WORD vt;
    union {
        struct { LONG Min, Nom, Max, Inc; } Range;
        struct { alignas(8) double Min, Nom, Max, Inc; } RangeFloat;
        struct { LONG cNumList, Nom; BYTE *pList; } List;
        struct { LONG cNumList; alignas(8) double Nom; BYTE *pList; } ListFloat;
        struct { LONG cNumList; GUID Nom; BYTE *pList; } ListGuid;
        struct { LONG cNumList; BSTR Nom; BYTE *pList; } ListBStr;
        struct { ULONG Nom, ValidBits; } Flag;
        struct { LONG Dummy; } None;
    } ValidVal;
};
static_assert(offsetof(WIA_PROPERTY_INFO_, ValidVal) == 8, "WIA_PROPERTY_INFO_::ValidVal offset");
static_assert(sizeof(WIA_PROPERTY_INFO_) == 40, "WIA_PROPERTY_INFO_ size");

struct WIA_EXTENDED_TRANSFER_INFO_ {
    ULONG ulSize;
    ULONG ulMinBufferSize;
    ULONG ulOptimalBufferSize;
    ULONG ulMaxBufferSize;
    ULONG ulNumBuffers;
};

struct WIA_DOWNSAMPLE_INFO_ {
    ULONG ulOriginalWidth;
    ULONG ulOriginalHeight;
    ULONG ulBitsPerPixel;
    ULONG ulXRes;
    ULONG ulYRes;
    ULONG ulDownSampledWidth;
    ULONG ulDownSampledHeight;
    ULONG ulActualSize;
    ULONG ulDestBufSize;
    ULONG ulSrcBufSize;
    BYTE *pSrcBuffer;
    BYTE *pDestBuffer;
};

struct WIA_ENDORSER_VALUE_ {
    LPWSTR wszTokenName;
    LPWSTR wszValue;
};

struct WIA_ENDORSER_INFO_ {
    ULONG ulPageCount;
    ULONG ulNumEndorserValues;
    WIA_ENDORSER_VALUE_ *pEndorserValues;
};

struct WIA_CHANGED_VAL_INFO_ {
    BOOL bChanged;
    LONG vt;
    union {
        LONG lVal;
        FLOAT fltVal;
        BSTR bstrVal;
        GUID guidVal;
    } Old;
    union {
        LONG lVal;
        FLOAT fltVal;
        BSTR bstrVal;
        GUID guidVal;
    } Current;
};
static_assert(offsetof(WIA_CHANGED_VAL_INFO_, vt) == 4, "WIA_CHANGED_VAL_INFO_::vt offset");
static_assert(offsetof(WIA_CHANGED_VAL_INFO_, Old) == 8, "WIA_CHANGED_VAL_INFO_::Old offset");
static_assert(offsetof(WIA_CHANGED_VAL_INFO_, Current) == 24, "WIA_CHANGED_VAL_INFO_::Current offset");
static_assert(sizeof(WIA_CHANGED_VAL_INFO_) == 40, "WIA_CHANGED_VAL_INFO_ size");

struct IWiaMiniDrvCallBack_w4 : tt::IUnknown {
    virtual HRESULT WINAPI MiniDrvCallback(LONG lReason, LONG lStatus, LONG lPercentComplete,
                                           LONG lOffset, LONG lLength, void *pTranCtx, LONG lReserved) = 0;
};

struct MINIDRV_TRANSFER_CONTEXT_ {
    LONG lSize;
    LONG lWidthInPixels;
    LONG lLines;
    LONG lDepth;
    LONG lXRes;
    LONG lYRes;
    LONG lCompression;
    GUID guidFormatID;
    LONG tymed;
    ULONG_PTR hFile;
    LONG cbOffset;
    LONG lBufferSize;
    LONG lActiveBuffer;
    LONG lNumBuffers;
    BYTE *pBaseBuffer;
    BYTE *pTransferBuffer;
    BOOL bTransferDataCB;
    BOOL bClassDrvAllocBuf;
    ULONG_PTR lClientAddress;
    IWiaMiniDrvCallBack_w4 *pIWiaMiniDrvCallBack;
    LONG lImageSize;
    LONG lHeaderSize;
    LONG lItemSize;
    LONG cbWidthInBytes;
    LONG lPage;
    LONG lCurIfdOffset;
    LONG lPrevIfdOffset;
};
#if TT_64
static_assert(offsetof(MINIDRV_TRANSFER_CONTEXT_, lImageSize) == 112, "MINIDRV_TRANSFER_CONTEXT_::lImageSize x64");
static_assert(offsetof(MINIDRV_TRANSFER_CONTEXT_, lItemSize) == 120, "MINIDRV_TRANSFER_CONTEXT_::lItemSize x64");
static_assert(offsetof(MINIDRV_TRANSFER_CONTEXT_, cbWidthInBytes) == 124, "MINIDRV_TRANSFER_CONTEXT_::cbWidthInBytes x64");
static_assert(sizeof(MINIDRV_TRANSFER_CONTEXT_) == 144, "MINIDRV_TRANSFER_CONTEXT_ size x64");
#else
static_assert(offsetof(MINIDRV_TRANSFER_CONTEXT_, lImageSize) == 92, "MINIDRV_TRANSFER_CONTEXT_::lImageSize i386");
static_assert(offsetof(MINIDRV_TRANSFER_CONTEXT_, lItemSize) == 100, "MINIDRV_TRANSFER_CONTEXT_::lItemSize i386");
static_assert(offsetof(MINIDRV_TRANSFER_CONTEXT_, cbWidthInBytes) == 104, "MINIDRV_TRANSFER_CONTEXT_::cbWidthInBytes i386");
static_assert(sizeof(MINIDRV_TRANSFER_CONTEXT_) == 120, "MINIDRV_TRANSFER_CONTEXT_ size i386");
#endif

struct IWiaDrvItem_w4 : tt::IUnknown {
    virtual HRESULT WINAPI GetItemFlags(LONG *plFlags) = 0;
    virtual HRESULT WINAPI GetDeviceSpecContext(BYTE **ppSpecContext) = 0;
    virtual HRESULT WINAPI DumpItemData(BSTR *pbstrData) = 0;
    virtual HRESULT WINAPI AddItemToFolder(IWiaDrvItem_w4 *pParent) = 0;
    virtual HRESULT WINAPI UnlinkItemTree(LONG lReserved) = 0;
    virtual HRESULT WINAPI RemoveItemFromFolder(LONG lReason) = 0;
    virtual HRESULT WINAPI FindItemByName(LONG lFlags, BSTR bstrFullItemName, IWiaDrvItem_w4 **ppItem) = 0;
    virtual HRESULT WINAPI FindChildItemByName(BSTR bstrItemName, IWiaDrvItem_w4 **ppItem) = 0;
    virtual HRESULT WINAPI GetParentItem(IWiaDrvItem_w4 **ppParentItem) = 0;
    virtual HRESULT WINAPI GetFirstChildItem(IWiaDrvItem_w4 **ppChildItem) = 0;
    virtual HRESULT WINAPI GetNextSiblingItem(IWiaDrvItem_w4 **ppSiblingItem) = 0;
    virtual HRESULT WINAPI GetItemName(BSTR *pbstrItemName) = 0;
    virtual HRESULT WINAPI GetFullItemName(BSTR *pbstrFullItemName) = 0;
};

struct IWiaLogEx_w4 : tt::IUnknown {
    virtual HRESULT WINAPI InitializeLogEx(BYTE *hInstance) = 0;
    virtual HRESULT WINAPI LogEx(LONG lMethodId, LONG lFlags, LONG lResID, LONG lDetail, BSTR bstrText) = 0;
    virtual HRESULT WINAPI hResultEx(LONG lMethodId, HRESULT hResult) = 0;
};

static const GUID kIID_IWiaDrvItem_w4 = { 0x1f02b5c5, 0xb00c, 0x11d2, { 0xa0, 0x94, 0x00, 0xc0, 0x4f, 0x72, 0xdc, 0x3c } };
static const GUID kIID_IWiaLogEx_w4   = { 0xa00c10b6, 0x82a1, 0x452f, { 0x8b, 0x6c, 0x86, 0x06, 0x2a, 0xad, 0x68, 0x90 } };

struct WiaPropVal_ {
    WORD vt = 0;
    LONG lval = 0;
    FLOAT fval = 0.0f;
    GUID gval{};
    std::u16string sval;
    std::vector<BYTE> bval;
    bool has_old = false;
    LONG old_lval = 0;
    FLOAT old_fval = 0.0f;
    GUID old_gval{};
    std::u16string old_sval;
    std::vector<BYTE> old_bval;
    ULONG access_flags = WIA_PROP_RW_ | WIA_PROP_NONE_;
    bool has_range_l = false;
    LONG r_lmin = 0, r_lnom = 0, r_lmax = 0, r_lstep = 1;
    bool has_range_f = false;
    double r_fmin = 0.0, r_fnom = 0.0, r_fmax = 0.0, r_fstep = 1.0;
    bool has_flag = false;
    ULONG fl_nom = 0, fl_valid = 0xFFFFFFFFu;
    std::vector<LONG> list_l;
    std::vector<FLOAT> list_f;
    std::vector<GUID> list_g;
    std::vector<std::u16string> list_s;
};

struct WiaItemCtx_;
class WiaDrvItemImpl;

static pthread_mutex_t g_wia_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<WiaItemCtx_ *> g_wia_items;
static std::unordered_set<WiaDrvItemImpl *> g_wia_drv_items;
static uint64_t g_wia_queued_events = 0;

struct WiaItemCtx_ {
    uint32_t magic = 0x57494143u; /* 'WIAC' */
    LONG flags = 0;
    std::u16string name;
    std::u16string full_name;
    WiaItemCtx_ *parent = nullptr;
    std::vector<WiaItemCtx_ *> children;
    WiaDrvItemImpl *drv_item = nullptr;
    std::unordered_map<ULONG, WiaPropVal_> props;
    std::unordered_map<std::string, ULONG> name_to_id;
};

class WiaDrvItemImpl final : public IWiaDrvItem_w4 {
    std::atomic<ULONG> ref_{1};
public:
    LONG flags_ = 0;
    std::u16string name_;
    std::u16string full_name_;
    std::vector<BYTE> dev_spec_;
    WiaDrvItemImpl *parent_ = nullptr;
    std::vector<WiaDrvItemImpl *> children_;
    WiaItemCtx_ *ctx_ = nullptr;

    ~WiaDrvItemImpl()
    {
        WiaItemCtx_ *ctx_del = nullptr;
        std::vector<WiaDrvItemImpl *> kids;
        {
            tt::SysvScopedLock lk(g_wia_mu);
            g_wia_drv_items.erase(this);
            if (parent_) {
                auto &v = parent_->children_;
                v.erase(std::remove(v.begin(), v.end(), this), v.end());
                parent_ = nullptr;
            }
            kids = std::move(children_);
            for (auto *k : kids) k->parent_ = nullptr;
            if (ctx_) {
                g_wia_items.erase(ctx_);
                if (ctx_->parent) {
                    auto &cv = ctx_->parent->children;
                    cv.erase(std::remove(cv.begin(), cv.end(), ctx_), cv.end());
                    ctx_->parent = nullptr;
                }
                for (auto *ck : ctx_->children) ck->parent = nullptr;
                ctx_->children.clear();
                ctx_->drv_item = nullptr;
                ctx_del = ctx_;
                ctx_ = nullptr;
            }
        }
        delete ctx_del;
        for (auto *k : kids) k->Release();
    }

    bool try_addref()
    {
        ULONG cur = ref_.load(std::memory_order_relaxed);
        while (cur > 0) {
            if (ref_.compare_exchange_weak(cur, cur + 1u, std::memory_order_acq_rel, std::memory_order_relaxed))
                return true;
        }
        return false;
    }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT hr = tt_com_qi_check1(tt_refiid_ptr(riid), ppv, &kIID_IWiaDrvItem_w4, true);
        if (hr != S_OK) return hr;
        AddRef();
        return tt_com_qi_publish_ref(ppv, static_cast<IWiaDrvItem_w4 *>(this), static_cast<IWiaDrvItem_w4 *>(this));
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override
    {
        ULONG r = ref_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) delete this;
        return r;
    }
    HRESULT WINAPI GetItemFlags(LONG *plFlags) override
    {
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(plFlags), (uint32_t)flags_) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetDeviceSpecContext(BYTE **ppSpecContext) override
    {
        return tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppSpecContext),
                                   dev_spec_.empty() ? nullptr : dev_spec_.data()) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI DumpItemData(BSTR *pbstrData) override
    {
        if (!tt_probe_out_ptr((void **)pbstrData)) return E_POINTER;
        BSTR b = tt_SysAllocString((const WCHAR *)full_name_.c_str());
        if (!b) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(pbstrData, &b, sizeof(b))) { tt_SysFreeString(b); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI AddItemToFolder(IWiaDrvItem_w4 *pParent) override
    {
        if (!pParent) return E_INVALIDARG;
        tt::SysvScopedLock lk(g_wia_mu);
        auto *np = reinterpret_cast<WiaDrvItemImpl *>(pParent);
        if (!g_wia_drv_items.count(np)) return E_INVALIDARG;
        /* Reject self-parenting and cycles (np is this or a descendant of this). */
        for (WiaDrvItemImpl *cur = np; cur; cur = cur->parent_) {
            if (cur == this) return E_INVALIDARG;
        }
        if (parent_ == np) return S_OK;
        if (!tt::try_vec_grow(np->children_, np->children_.size() + 1u)) return E_OUTOFMEMORY;
        if (parent_) {
            auto &ov = parent_->children_;
            ov.erase(std::remove(ov.begin(), ov.end(), this), ov.end());
            parent_ = nullptr;
            /* Transfer existing parent's reference to the new parent. */
        } else {
            if (!try_addref()) return E_FAIL;
        }
        parent_ = np;
        np->children_.push_back(this);
        return S_OK;
    }
    HRESULT WINAPI UnlinkItemTree(LONG) override
    {
        bool release_self = false;
        bool first = true;
        for (;;) {
            WiaDrvItemImpl *batch[32];
            size_t n = 0;
            {
                tt::SysvScopedLock lk(g_wia_mu);
                if (first) {
                    if (parent_) {
                        auto &pv = parent_->children_;
                        pv.erase(std::remove(pv.begin(), pv.end(), this), pv.end());
                        parent_ = nullptr;
                        release_self = true;
                    }
                    first = false;
                }
                while (n < 32 && !children_.empty()) {
                    WiaDrvItemImpl *cur = this;
                    while (!cur->children_.empty()) cur = cur->children_.back();
                    cur->parent_->children_.pop_back();
                    cur->parent_ = nullptr;
                    batch[n++] = cur;
                }
            }
            for (size_t i = 0; i < n; ++i) batch[i]->Release();
            if (n < 32) break;
        }
        if (release_self) Release();
        return S_OK;
    }
    HRESULT WINAPI RemoveItemFromFolder(LONG) override
    {
        bool release_self = false;
        {
            tt::SysvScopedLock lk(g_wia_mu);
            if (parent_) {
                auto &v = parent_->children_;
                v.erase(std::remove(v.begin(), v.end(), this), v.end());
                parent_ = nullptr;
                release_self = true;
            }
        }
        if (release_self) Release();
        return S_OK;
    }
    static bool u16_ascii_ieq(const std::u16string &a, const std::u16string &b) noexcept
    {
        if (a.size() != b.size()) return false;
        for (size_t i = 0; i < a.size(); ++i) {
            char16_t ca = a[i], cb = b[i];
            if (ca >= u'A' && ca <= u'Z') ca = (char16_t)(ca + 32);
            if (cb >= u'A' && cb <= u'Z') cb = (char16_t)(cb + 32);
            if (ca != cb) return false;
        }
        return true;
    }
    HRESULT WINAPI FindItemByName(LONG, BSTR bstrFullItemName, IWiaDrvItem_w4 **ppItem) override
    {
        if (!tt_probe_out_ptr((void **)ppItem)) return E_POINTER;
        std::u16string target;
        if (!w4_read_wstr(bstrFullItemName, target)) return E_INVALIDARG;
        WiaDrvItemImpl *hit = nullptr;
        {
            tt::SysvScopedLock lk(g_wia_mu);
            std::vector<WiaDrvItemImpl *> stack;
            if (!tt::try_vec_grow(stack, 1u)) return E_OUTOFMEMORY;
            stack.push_back(this);
            while (!stack.empty()) {
                WiaDrvItemImpl *cur = stack.back();
                stack.pop_back();
                if (u16_ascii_ieq(cur->full_name_, target)) {
                    if (cur->try_addref()) hit = cur;
                    break;
                }
                size_t want = 0;
                if (__builtin_add_overflow(stack.size(), cur->children_.size(), &want) ||
                    !tt::try_vec_grow(stack, want))
                    return E_OUTOFMEMORY;
                for (auto it = cur->children_.rbegin(); it != cur->children_.rend(); ++it)
                    stack.push_back(*it);
            }
        }
        if (!hit) return S_FALSE;
        return tt_com_qi_publish_ref(reinterpret_cast<void **>(ppItem), static_cast<IWiaDrvItem_w4 *>(hit),
                                     static_cast<IWiaDrvItem_w4 *>(hit));
    }
    HRESULT WINAPI FindChildItemByName(BSTR bstrItemName, IWiaDrvItem_w4 **ppItem) override
    {
        if (!tt_probe_out_ptr((void **)ppItem)) return E_POINTER;
        std::u16string target;
        if (!w4_read_wstr(bstrItemName, target)) return E_INVALIDARG;
        WiaDrvItemImpl *hit = nullptr;
        {
            tt::SysvScopedLock lk(g_wia_mu);
            for (auto *k : children_) {
                if (u16_ascii_ieq(k->name_, target)) {
                    if (k->try_addref()) hit = k;
                    break;
                }
            }
        }
        if (!hit) return S_FALSE;
        return tt_com_qi_publish_ref(reinterpret_cast<void **>(ppItem), static_cast<IWiaDrvItem_w4 *>(hit),
                                     static_cast<IWiaDrvItem_w4 *>(hit));
    }
    HRESULT WINAPI GetParentItem(IWiaDrvItem_w4 **ppParentItem) override
    {
        if (!tt_probe_out_ptr((void **)ppParentItem)) return E_POINTER;
        WiaDrvItemImpl *hit = nullptr;
        {
            tt::ScopedLock lk(g_wia_mu);
            if (parent_ && parent_->try_addref()) hit = parent_;
        }
        if (!hit) return S_FALSE;
        return tt_com_qi_publish_ref(reinterpret_cast<void **>(ppParentItem), static_cast<IWiaDrvItem_w4 *>(hit),
                                     static_cast<IWiaDrvItem_w4 *>(hit));
    }
    HRESULT WINAPI GetFirstChildItem(IWiaDrvItem_w4 **ppChildItem) override
    {
        if (!tt_probe_out_ptr((void **)ppChildItem)) return E_POINTER;
        WiaDrvItemImpl *hit = nullptr;
        {
            tt::SysvScopedLock lk(g_wia_mu);
            if (!children_.empty() && children_.front()->try_addref()) hit = children_.front();
        }
        if (!hit) return S_FALSE;
        return tt_com_qi_publish_ref(reinterpret_cast<void **>(ppChildItem), static_cast<IWiaDrvItem_w4 *>(hit),
                                     static_cast<IWiaDrvItem_w4 *>(hit));
    }
    HRESULT WINAPI GetNextSiblingItem(IWiaDrvItem_w4 **ppSiblingItem) override
    {
        if (!tt_probe_out_ptr((void **)ppSiblingItem)) return E_POINTER;
        WiaDrvItemImpl *hit = nullptr;
        {
            tt::SysvScopedLock lk(g_wia_mu);
            if (parent_) {
                const auto &v = parent_->children_;
                for (size_t i = 0; i + 1 < v.size(); i++) {
                    if (v[i] == this) {
                        if (v[i + 1]->try_addref()) hit = v[i + 1];
                        break;
                    }
                }
            }
        }
        if (!hit) return S_FALSE;
        return tt_com_qi_publish_ref(reinterpret_cast<void **>(ppSiblingItem), static_cast<IWiaDrvItem_w4 *>(hit),
                                     static_cast<IWiaDrvItem_w4 *>(hit));
    }
    HRESULT WINAPI GetItemName(BSTR *pbstrItemName) override
    {
        if (!tt_probe_out_ptr((void **)pbstrItemName)) return E_POINTER;
        BSTR b = tt_SysAllocString((const WCHAR *)name_.c_str());
        if (!b) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(pbstrItemName, &b, sizeof(b))) { tt_SysFreeString(b); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetFullItemName(BSTR *pbstrFullItemName) override
    {
        if (!tt_probe_out_ptr((void **)pbstrFullItemName)) return E_POINTER;
        BSTR b = tt_SysAllocString((const WCHAR *)full_name_.c_str());
        if (!b) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(pbstrFullItemName, &b, sizeof(b))) { tt_SysFreeString(b); return E_POINTER; }
        return S_OK;
    }
};

class WiaLogExImpl final : public IWiaLogEx_w4 {
    std::atomic<ULONG> ref_{1};
    BYTE *inst_ = nullptr;
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT hr = tt_com_qi_check1(tt_refiid_ptr(riid), ppv, &kIID_IWiaLogEx_w4, true);
        if (hr != S_OK) return hr;
        AddRef();
        return tt_com_qi_publish_ref(ppv, static_cast<IWiaLogEx_w4 *>(this), static_cast<IWiaLogEx_w4 *>(this));
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override
    {
        ULONG r = ref_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) delete this;
        return r;
    }
    HRESULT WINAPI InitializeLogEx(BYTE *hInstance) override { inst_ = hInstance; return S_OK; }
    HRESULT WINAPI LogEx(LONG lMethodId, LONG lFlags, LONG lResID, LONG lDetail, BSTR bstrText) override
    {
        (void)lMethodId; (void)lFlags; (void)lResID; (void)lDetail; (void)inst_;
        if (__builtin_expect(tt_debug, 0) && bstrText) {
            std::u16string s;
            if (w4_read_wstr(bstrText, s))
                TT_TRACE("wiaservc!IWiaLogEx::LogEx: %s\n", tt_u16_to_utf8(s).c_str());
        }
        return S_OK;
    }
    HRESULT WINAPI hResultEx(LONG lMethodId, HRESULT hr) override
    {
        (void)lMethodId;
        if (__builtin_expect(tt_debug, 0))
            TT_TRACE("wiaservc!IWiaLogEx::hResultEx(0x%08x)\n", (unsigned)hr);
        return S_OK;
    }
};

static WiaItemCtx_ *wia_lookup_locked(BYTE *pCtx)
{
    if (!pCtx) return nullptr;
    auto *c = reinterpret_cast<WiaItemCtx_ *>(pCtx);
    return g_wia_items.count(c) ? c : nullptr;
}

struct WiaSnapSpec_ {
    ULONG ulKind = WIA_PRSPEC_PROPID_;
    ULONG propid = 0;
    std::string name_u8;
};

struct WiaSnapPv_ {
    WORD vt = 0;
    LONG lval = 0;
    FLOAT fval = 0.0f;
    GUID gval{};
    std::u16string sval;
    std::vector<BYTE> bval;
};

static bool wia_snap_specs(const WIA_PROPSPEC_ *ps, size_t count, std::vector<WiaSnapSpec_> &out)
{
    out.clear();
    if (!tt_probe_read_array(ps, count, sizeof(WIA_PROPSPEC_))) return false;
    if (!tt::try_vec_grow(out, count)) return false;
    for (size_t i = 0; i < count; i++) {
        WIA_PROPSPEC_ raw{};
        if (!tt_peek_copy(&raw, &ps[i], sizeof(raw))) return false;
        WiaSnapSpec_ s;
        s.ulKind = raw.ulKind;
        if (raw.ulKind == WIA_PRSPEC_PROPID_) {
            s.propid = raw.propid;
        } else if (raw.ulKind == WIA_PRSPEC_LPWSTR_) {
            std::u16string ws;
            if (!raw.lpwstr || !w4_read_wstr(raw.lpwstr, ws)) return false;
            s.name_u8 = tt_u16_to_utf8(ws);
        } else {
            return false;
        }
        out.push_back(std::move(s));
    }
    return true;
}

static bool wia_snap_pvs(const WIA_PROPVARIANT_ *pv, size_t count, std::vector<WiaSnapPv_> &out)
{
    out.clear();
    if (!tt_probe_read_array(pv, count, sizeof(WIA_PROPVARIANT_))) return false;
    if (!tt::try_vec_grow(out, count)) return false;
    for (size_t i = 0; i < count; i++) {
        WIA_PROPVARIANT_ raw{};
        if (!tt_peek_copy(&raw, &pv[i], sizeof(raw))) return false;
        WiaSnapPv_ s;
        s.vt = raw.vt;
        if (raw.vt == 3 || raw.vt == 19 || raw.vt == 22) {
            s.lval = raw.lVal;
        } else if (raw.vt == 4) {
            s.fval = raw.fltVal;
        } else if (raw.vt == 72) {
            if (!raw.puuid || !tt_peek_copy(&s.gval, raw.puuid, sizeof(GUID))) return false;
        } else if (raw.vt == 8 || raw.vt == 31) {
            if (raw.bstrVal && !w4_read_wstr(raw.bstrVal, s.sval)) return false;
        } else if (raw.vt == (0x1000u | 17u)) {
            if (raw.caub.cElems > 0) {
                if (!raw.caub.pElems || !tt_mem_readable(raw.caub.pElems, raw.caub.cElems)) return false;
                if (!tt::try_vec_grow(s.bval, raw.caub.cElems)) return false;
                s.bval.resize(raw.caub.cElems);
                if (!tt_peek_copy(s.bval.data(), raw.caub.pElems, raw.caub.cElems)) return false;
            }
        }
        out.push_back(std::move(s));
    }
    return true;
}

static bool wia_resolve_snap_locked(const WiaSnapSpec_ &ps, const WiaItemCtx_ &ctx, ULONG *out_id)
{
    if (ps.ulKind == WIA_PRSPEC_PROPID_) {
        *out_id = ps.propid;
        return true;
    }
    for (const auto &kv : ctx.name_to_id) {
        if (tt_ascii_strcasecmp(kv.first.c_str(), ps.name_u8.c_str()) == 0) {
            *out_id = kv.second;
            return true;
        }
    }
    return false;
}

static void wia_store_prop_from_snap_locked(WiaPropVal_ &dst, WiaSnapPv_ &pv)
{
    if (dst.vt != 0) {
        dst.has_old = true;
        dst.old_lval = dst.lval;
        dst.old_fval = dst.fval;
        dst.old_gval = dst.gval;
        dst.old_sval = std::move(dst.sval);
        dst.old_bval = std::move(dst.bval);
    }
    dst.vt = pv.vt;
    if (pv.vt == 3 || pv.vt == 19 || pv.vt == 22) dst.lval = pv.lval;
    else if (pv.vt == 4) dst.fval = pv.fval;
    else if (pv.vt == 72) dst.gval = pv.gval;
    else if (pv.vt == 8 || pv.vt == 31) dst.sval = std::move(pv.sval);
    else if (pv.vt == (0x1000u | 17u)) dst.bval = std::move(pv.bval);
}

static bool wia_fill_pv_from_prop(const WiaPropVal_ &src, bool use_old, WIA_PROPVARIANT_ *out)
{
    memset(out, 0, sizeof(*out));
    out->vt = src.vt;
    if (src.vt == 3 || src.vt == 19 || src.vt == 22) {
        out->lVal = use_old ? src.old_lval : src.lval;
        return true;
    }
    if (src.vt == 4) {
        out->fltVal = use_old ? src.old_fval : src.fval;
        return true;
    }
    if (src.vt == 72) {
        GUID *g = (GUID *)tt_CoTaskMemAlloc(sizeof(GUID));
        if (!g) return false;
        *g = use_old ? src.old_gval : src.gval;
        out->puuid = g;
        return true;
    }
    if (src.vt == 8 || src.vt == 31) {
        const std::u16string &s = use_old ? src.old_sval : src.sval;
        if (src.vt == 8) {
            out->bstrVal = tt_alloc_bstr(s);
        } else {
            out->bstrVal = w4_co_strdup_w(s);
        }
        return out->bstrVal != nullptr;
    }
    if (src.vt == (0x1000u | 17u)) {
        const auto &bv = use_old ? src.old_bval : src.bval;
        out->caub.cElems = (ULONG)bv.size();
        if (!bv.empty()) {
            out->caub.pElems = (BYTE *)tt_CoTaskMemAlloc(bv.size());
            if (!out->caub.pElems) return false;
            memcpy(out->caub.pElems, bv.data(), bv.size());
        }
        return true;
    }
    return true;
}

static void wia_clear_pv(WIA_PROPVARIANT_ *pv)
{
    if (!pv) return;
    if (pv->vt == 72 && pv->puuid) tt_CoTaskMemFree(pv->puuid);
    else if (pv->vt == 8 && pv->bstrVal) tt_SysFreeString(pv->bstrVal);
    else if (pv->vt == 31 && pv->bstrVal) tt_CoTaskMemFree(pv->bstrVal);
    else if (pv->vt == (0x1000u | 17u) && pv->caub.pElems) tt_CoTaskMemFree(pv->caub.pElems);
    memset(pv, 0, sizeof(*pv));
}

static void wia_prop_ctx_lookup(const WIA_PROPERTY_CONTEXT_ *pCtx, ULONG propid, bool *found, BOOL *changed)
{
    *found = false;
    *changed = FALSE;
    WIA_PROPERTY_CONTEXT_ snap{};
    if (!pCtx || !tt_peek_copy(&snap, pCtx, sizeof(snap))) return;
    if (snap.cProps == 0 || !snap.pProps || !snap.pChanged) return;
    if (!tt_probe_read_array(snap.pProps, snap.cProps, sizeof(ULONG)) ||
        !tt_probe_read_array(snap.pChanged, snap.cProps, sizeof(BOOL)))
        return;
    for (ULONG i = 0; i < snap.cProps; i++) {
        ULONG id = 0;
        if (!tt_peek_copy(&id, snap.pProps + i, sizeof(id))) return;
        if (id == propid) {
            BOOL c = FALSE;
            if (!tt_peek_copy(&c, snap.pChanged + i, sizeof(c))) return;
            *found = true;
            *changed = c ? TRUE : FALSE;
            return;
        }
    }
}

} // namespace tt_p4_tail_w4

using namespace tt_p4_tail_w4;

extern "C" {

/* ==========================================================================
 * 1. WMINET_UTILS EXPORTS (40)
 * ========================================================================== */

static WINAPI HRESULT tt_wminet_BlessIWbemServices(IWbemServices_w4 *pIWbemServices, BSTR strUser,
                                                   BSTR strPassword, BSTR strAuthority,
                                                   DWORD impLevel, DWORD authLevel)
{
    return wminet_bless_impl(pIWbemServices, strUser, strPassword, strAuthority, impLevel, authLevel);
}

static WINAPI HRESULT tt_wminet_BlessIWbemServicesObject(tt::IUnknown *pIUnknown, BSTR strUser,
                                                         BSTR strPassword, BSTR strAuthority,
                                                         DWORD impLevel, DWORD authLevel)
{
    return wminet_bless_impl(pIUnknown, strUser, strPassword, strAuthority, impLevel, authLevel);
}

static WINAPI HRESULT tt_wminet_Clone(int vFunc, IWbemClassObject_w4 *ptr, IWbemClassObject_w4 **ppCopy)
{
    (void)vFunc;
    if (!tt_probe_out_ptr((void **)ppCopy)) return E_POINTER;
    if (!tt_probe_com_slots(ptr, {12}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->Clone(ppCopy);
}

static WINAPI HRESULT tt_wminet_CompareTo(int vFunc, IWbemClassObject_w4 *ptr, LONG lFlags,
                                          IWbemClassObject_w4 *pCompareTo)
{
    (void)vFunc;
    if (!tt_probe_com_slots(ptr, {16}, false) || !tt_probe_com_slots(pCompareTo, {0, 1, 2}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->CompareTo(lFlags, pCompareTo);
}

static WINAPI HRESULT tt_wminet_CreateClassEnumWmi(BSTR strSuperclass, LONG lFlags, void *pCtx,
                                                   void **ppEnum, DWORD authLevel, DWORD impLevel,
                                                   IWbemServices_w4 *pCurrentNamespace,
                                                   BSTR strUser, BSTR strPassword, BSTR strAuthority)
{
    (void)authLevel; (void)impLevel; (void)strUser; (void)strPassword; (void)strAuthority;
    if (!tt_probe_out_ptr(ppEnum)) return E_POINTER;
    if (!tt_probe_com_slots(pCurrentNamespace, {12}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return pCurrentNamespace->CreateClassEnum(strSuperclass, lFlags, pCtx, ppEnum);
}

static WINAPI HRESULT tt_wminet_DeleteMethod(int vFunc, IWbemClassObject_w4 *ptr, LPCWSTR wszName)
{
    (void)vFunc;
    if (!tt_probe_com_slots(ptr, {21}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->DeleteMethod(wszName);
}

static WINAPI HRESULT tt_wminet_EndEnumeration(int vFunc, IWbemClassObject_w4 *ptr)
{
    (void)vFunc;
    if (!tt_probe_com_slots(ptr, {10}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->EndEnumeration();
}

static WINAPI HRESULT tt_wminet_ExecNotificationQueryWmi(BSTR strQueryLanguage, BSTR strQuery, LONG lFlags,
                                                         void *pCtx, void **ppEnum, DWORD authLevel,
                                                         DWORD impLevel, IWbemServices_w4 *pCurrentNamespace,
                                                         BSTR strUser, BSTR strPassword, BSTR strAuthority)
{
    (void)authLevel; (void)impLevel; (void)strUser; (void)strPassword; (void)strAuthority;
    if (!tt_probe_out_ptr(ppEnum)) return E_POINTER;
    if (!tt_probe_com_slots(pCurrentNamespace, {22}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return pCurrentNamespace->ExecNotificationQuery(strQueryLanguage, strQuery, lFlags, pCtx, ppEnum);
}

static WINAPI HRESULT tt_wminet_demux_sink(tt::IUnknown *pIUnknown, BOOL isLocal,
                                           tt::IUnknown **ppIUnknown)
{
    if (!tt_probe_out_ptr((void **)ppIUnknown)) return E_POINTER;
    if (!tt_probe_com_slots(pIUnknown, {0, 1, 2}, false)) return E_INVALIDARG;
    if (isLocal) {
        IUnsecuredApartment_w4 *apt = nullptr;
        HRESULT hr = tt_com_create(kCLSID_UnsecuredApartment_w4, kIID_IUnsecuredApartment_w4, (void **)&apt);
        if (SUCCEEDED(hr) && apt) {
            tt::CallRefs refs;
            w4_hold_com(refs, apt);
            if (tt_probe_com_slots(apt, {3}, false)) {
                tt::AppCall app;
                hr = apt->CreateObjectStub(pIUnknown, ppIUnknown);
            } else {
                hr = E_FAIL;
            }
            tt::IUnknown *out_unk = nullptr;
            if (!tt_peek_copy(&out_unk, ppIUnknown, sizeof(out_unk))) return E_POINTER;
            if (SUCCEEDED(hr) && out_unk) return S_OK;
            if (!tt_poke(ppIUnknown, (tt::IUnknown *)nullptr)) return E_POINTER;
        }
    }
    if (!tt::com_addref_safe(pIUnknown)) return E_INVALIDARG;
    if (!tt_poke(ppIUnknown, pIUnknown)) {
        tt::com_release_safe(pIUnknown);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_wminet_GetMethodOrigin(int vFunc, IWbemClassObject_w4 *ptr, LPCWSTR wszMethodName,
                                                BSTR *pstrClassName)
{
    (void)vFunc;
    if (!tt_probe_out_ptr((void **)pstrClassName)) return E_POINTER;
    if (!tt_probe_com_slots(ptr, {26}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->GetMethodOrigin(wszMethodName, pstrClassName);
}

static WINAPI HRESULT tt_wminet_GetPropertyHandle(int vFunc, IWbemObjectAccess_w4 *ptr,
                                                  LPCWSTR wszPropertyName, LONG *pType, LONG *plHandle)
{
    (void)vFunc;
    if ((pType && !tt_probe_write_obj(pType)) || (plHandle && !tt_probe_write_obj(plHandle))) return E_POINTER;
    IWbemObjectAccess_w4 *oa = nullptr;
    bool rel = false;
    if (!wminet_acquire_obj_access(ptr, 27, &oa, &rel)) return E_INVALIDARG;
    tt::CallRefs refs;
    if (rel) w4_hold_com(refs, oa);
    tt::AppCall app;
    return oa->GetPropertyHandle(wszPropertyName, pType, plHandle);
}

static WINAPI HRESULT tt_wminet_GetPropertyInfoByHandle(int vFunc, IWbemObjectAccess_w4 *ptr,
                                                        LONG lHandle, BSTR *pstrName, LONG *pType)
{
    (void)vFunc;
    if ((pstrName && !tt_probe_write_obj(pstrName)) || (pType && !tt_probe_write_obj(pType))) return E_POINTER;
    if (pstrName && !tt::com_clear(pstrName)) return E_POINTER;
    IWbemObjectAccess_w4 *oa = nullptr;
    bool rel = false;
    if (!wminet_acquire_obj_access(ptr, 34, &oa, &rel)) return E_INVALIDARG;
    tt::CallRefs refs;
    if (rel) w4_hold_com(refs, oa);
    tt::AppCall app;
    return oa->GetPropertyInfoByHandle(lHandle, pstrName, pType);
}

static WINAPI HRESULT tt_wminet_GetPropertyOrigin(int vFunc, IWbemClassObject_w4 *ptr, LPCWSTR wszName,
                                                  BSTR *pstrClassName)
{
    (void)vFunc;
    if (!tt_probe_out_ptr((void **)pstrClassName)) return E_POINTER;
    if (!tt_probe_com_slots(ptr, {17}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->GetPropertyOrigin(wszName, pstrClassName);
}

static WINAPI HRESULT tt_wminet_GetQualifierSet(int vFunc, IWbemClassObject_w4 *ptr,
                                                IWbemQualifierSet_w4 **ppQualSet)
{
    (void)vFunc;
    if (!tt_probe_out_ptr((void **)ppQualSet)) return E_POINTER;
    if (!tt_probe_com_slots(ptr, {3}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->GetQualifierSet(ppQualSet);
}

static WINAPI HRESULT tt_wminet_InheritsFrom(int vFunc, IWbemClassObject_w4 *ptr, LPCWSTR strAncestor)
{
    (void)vFunc;
    if (!tt_probe_com_slots(ptr, {18}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->InheritsFrom(strAncestor);
}

static WINAPI HRESULT tt_wminet_Lock(int vFunc, IWbemObjectAccess_w4 *ptr, LONG lFlags)
{
    (void)vFunc;
    IWbemObjectAccess_w4 *oa = nullptr;
    bool rel = false;
    if (!wminet_acquire_obj_access(ptr, 35, &oa, &rel)) return E_INVALIDARG;
    tt::CallRefs refs;
    if (rel) w4_hold_com(refs, oa);
    tt::AppCall app;
    return oa->Lock(lFlags);
}

static WINAPI HRESULT tt_wminet_PutClassWmi(IWbemClassObject_w4 *pObject, LONG lFlags, void *pCtx,
                                            void **ppCallResult, DWORD authLevel, DWORD impLevel,
                                            IWbemServices_w4 *pCurrentNamespace,
                                            BSTR strUser, BSTR strPassword, BSTR strAuthority)
{
    (void)authLevel; (void)impLevel; (void)strUser; (void)strPassword; (void)strAuthority;
    if (ppCallResult && !tt_probe_out_ptr(ppCallResult)) return E_POINTER;
    if (!tt_probe_com_slots(pObject, {0, 1, 2}, false) || !tt_probe_com_slots(pCurrentNamespace, {8}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return pCurrentNamespace->PutClass(pObject, lFlags, pCtx, ppCallResult);
}

static WINAPI HRESULT tt_wminet_PutInstanceWmi(IWbemClassObject_w4 *pInst, LONG lFlags, void *pCtx,
                                               void **ppCallResult, DWORD authLevel, DWORD impLevel,
                                               IWbemServices_w4 *pCurrentNamespace,
                                               BSTR strUser, BSTR strPassword, BSTR strAuthority)
{
    (void)authLevel; (void)impLevel; (void)strUser; (void)strPassword; (void)strAuthority;
    if (ppCallResult && !tt_probe_out_ptr(ppCallResult)) return E_POINTER;
    if (!tt_probe_com_slots(pInst, {0, 1, 2}, false) || !tt_probe_com_slots(pCurrentNamespace, {14}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return pCurrentNamespace->PutInstance(pInst, lFlags, pCtx, ppCallResult);
}

static WINAPI HRESULT tt_wminet_PutMethod(int vFunc, IWbemClassObject_w4 *ptr, LPCWSTR wszName, LONG lFlags,
                                          IWbemClassObject_w4 *pInSignature, IWbemClassObject_w4 *pOutSignature)
{
    (void)vFunc;
    if (!tt_probe_com_slots(ptr, {20}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->PutMethod(wszName, lFlags, pInSignature, pOutSignature);
}

static WINAPI HRESULT tt_wminet_QualifierSet_BeginEnumeration(int vFunc, IWbemQualifierSet_w4 *ptr, LONG lFlags)
{
    (void)vFunc;
    if (!tt_probe_com_slots(ptr, {7}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->BeginEnumeration(lFlags);
}

static WINAPI HRESULT tt_wminet_QualifierSet_Delete(int vFunc, IWbemQualifierSet_w4 *ptr, LPCWSTR wszName)
{
    (void)vFunc;
    if (!tt_probe_com_slots(ptr, {5}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->Delete(wszName);
}

static WINAPI HRESULT tt_wminet_QualifierSet_EndEnumeration(int vFunc, IWbemQualifierSet_w4 *ptr)
{
    (void)vFunc;
    if (!tt_probe_com_slots(ptr, {9}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->EndEnumeration();
}

static WINAPI HRESULT tt_wminet_QualifierSet_GetNames(int vFunc, IWbemQualifierSet_w4 *ptr,
                                                      LONG lFlags, void **pNames)
{
    (void)vFunc;
    if (!tt_probe_out_ptr(pNames)) return E_POINTER;
    if (!tt_probe_com_slots(ptr, {6}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->GetNames(lFlags, pNames);
}

static WINAPI HRESULT tt_wminet_QualifierSet_Next(int vFunc, IWbemQualifierSet_w4 *ptr, LONG lFlags,
                                                  BSTR *pstrName, VARIANT *pVal, LONG *plFlavor)
{
    (void)vFunc;
    if ((pstrName && !tt_probe_write_obj(pstrName)) || (pVal && !tt_probe_write_obj(pVal)) ||
        (plFlavor && !tt_probe_write_obj(plFlavor)))
        return E_POINTER;
    if (!tt_probe_com_slots(ptr, {8}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->Next(lFlags, pstrName, pVal, plFlavor);
}

static WINAPI HRESULT tt_wminet_QualifierSet_Put(int vFunc, IWbemQualifierSet_w4 *ptr, LPCWSTR wszName,
                                                 VARIANT *pVal, LONG lFlavor)
{
    (void)vFunc;
    if (!tt_probe_com_slots(ptr, {4}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->Put(wszName, pVal, lFlavor);
}

static WINAPI HRESULT tt_wminet_ReadDWORD(int vFunc, IWbemObjectAccess_w4 *ptr, LONG lHandle, DWORD *pdw)
{
    (void)vFunc;
    if (!tt_probe_write_obj(pdw)) return E_POINTER;
    IWbemObjectAccess_w4 *oa = nullptr;
    bool rel = false;
    if (!wminet_acquire_obj_access(ptr, 30, &oa, &rel)) return E_INVALIDARG;
    tt::CallRefs refs;
    if (rel) w4_hold_com(refs, oa);
    tt::AppCall app;
    return oa->ReadDWORD(lHandle, pdw);
}

static WINAPI HRESULT tt_wminet_ReadPropertyValue(int vFunc, IWbemObjectAccess_w4 *ptr, LONG lHandle,
                                                  LONG lBufferSize, LONG *plNumBytes, BYTE *aData)
{
    (void)vFunc;
    if ((plNumBytes && !tt_probe_write_obj(plNumBytes)) ||
        (aData && lBufferSize > 0 && !tt_mem_writable(aData, (size_t)lBufferSize)))
        return E_POINTER;
    IWbemObjectAccess_w4 *oa = nullptr;
    bool rel = false;
    if (!wminet_acquire_obj_access(ptr, 29, &oa, &rel)) return E_INVALIDARG;
    tt::CallRefs refs;
    if (rel) w4_hold_com(refs, oa);
    tt::AppCall app;
    return oa->ReadPropertyValue(lHandle, lBufferSize, plNumBytes, aData);
}

static WINAPI HRESULT tt_wminet_ReadQWORD(int vFunc, IWbemObjectAccess_w4 *ptr, LONG lHandle, ULONGLONG *pqw)
{
    (void)vFunc;
    if (!tt_probe_write_obj(pqw)) return E_POINTER;
    IWbemObjectAccess_w4 *oa = nullptr;
    bool rel = false;
    if (!wminet_acquire_obj_access(ptr, 32, &oa, &rel)) return E_INVALIDARG;
    tt::CallRefs refs;
    if (rel) w4_hold_com(refs, oa);
    tt::AppCall app;
    return oa->ReadQWORD(lHandle, pqw);
}

static WINAPI HRESULT tt_wminet_ResetSecurity(HANDLE hToken)
{
    if (!hToken) return S_OK;
    typedef BOOL (WINAPI *set_tt_t)(HANDLE *, HANDLE);
    typedef BOOL (WINAPI *close_h_t)(HANDLE);
    auto set_tt = W4_API("advapi32", "SetThreadToken", set_tt_t);
    auto close_h = W4_API("kernel32", "CloseHandle", close_h_t);
    BOOL ok = set_tt ? set_tt(nullptr, hToken) : TRUE;
    DWORD err = ok ? 0u : tt_get_last_error();
    if (close_h) close_h(hToken);
    return ok ? S_OK : (HRESULT)(0x80070000u | (err & 0xFFFFu));
}

static WINAPI HRESULT tt_wminet_SetSecurity(BOOL *pNeedToReset, HANDLE *pHandle)
{
    if (!tt_probe_write_obj(pNeedToReset) || !tt_probe_write_obj(pHandle)) return E_POINTER;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pNeedToReset), 0) || !tt::com_clear(pHandle))
        return E_POINTER;
    typedef HANDLE (WINAPI *cur_thr_t)(void);
    typedef BOOL (WINAPI *open_tt_t)(HANDLE, DWORD, BOOL, HANDLE *);
    typedef BOOL (WINAPI *set_tt_t)(HANDLE *, HANDLE);
    auto cur_thr = W4_API("kernel32", "GetCurrentThread", cur_thr_t);
    auto open_tt = W4_API("advapi32", "OpenThreadToken", open_tt_t);
    auto set_tt = W4_API("advapi32", "SetThreadToken", set_tt_t);
    if (!cur_thr || !open_tt) return S_OK;
    HANDLE tok = nullptr;
    if (open_tt(cur_thr(), 0x000Cu /* TOKEN_IMPERSONATE | TOKEN_QUERY */, TRUE, &tok) && tok) {
        if (set_tt && !set_tt(nullptr, nullptr)) {
            DWORD err = tt_get_last_error();
            auto close_h = W4_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE));
            if (close_h) close_h(tok);
            return (HRESULT)(0x80070000u | (err & 0xFFFFu));
        }
        if (!tt::com_poke_ptr_ms(pHandle, tok) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pNeedToReset), 1)) {
            (void)tt::com_clear(pHandle);
            (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pNeedToReset), 0);
            if (set_tt) set_tt(nullptr, tok);
            auto close_h = W4_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE));
            if (close_h) close_h(tok);
            return E_POINTER;
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_wminet_SpawnDerivedClass(int vFunc, IWbemClassObject_w4 *ptr, LONG lFlags,
                                                  IWbemClassObject_w4 **ppNewClass)
{
    (void)vFunc;
    if (!tt_probe_out_ptr((void **)ppNewClass)) return E_POINTER;
    if (!tt_probe_com_slots(ptr, {14}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->SpawnDerivedClass(lFlags, ppNewClass);
}

static WINAPI HRESULT tt_wminet_SpawnInstance(int vFunc, IWbemClassObject_w4 *ptr, LONG lFlags,
                                              IWbemClassObject_w4 **ppNewInstance)
{
    (void)vFunc;
    if (!tt_probe_out_ptr((void **)ppNewInstance)) return E_POINTER;
    if (!tt_probe_com_slots(ptr, {15}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->SpawnInstance(lFlags, ppNewInstance);
}

static WINAPI HRESULT tt_wminet_UFunc(void)
{
    g_wminet_ufunc_calls.fetch_add(1u, std::memory_order_relaxed);
    return S_OK;
}

static WINAPI HRESULT tt_wminet_Unlock(int vFunc, IWbemObjectAccess_w4 *ptr, LONG lFlags)
{
    (void)vFunc;
    IWbemObjectAccess_w4 *oa = nullptr;
    bool rel = false;
    if (!wminet_acquire_obj_access(ptr, 36, &oa, &rel)) return E_INVALIDARG;
    tt::CallRefs refs;
    if (rel) w4_hold_com(refs, oa);
    tt::AppCall app;
    return oa->Unlock(lFlags);
}

static WINAPI DWORD tt_wminet_VerifyClientKey(void)
{
    typedef LONG (WINAPI *reg_open_t)(HKEY, LPCWSTR, DWORD, DWORD, HKEY *);
    typedef LONG (WINAPI *reg_close_t)(HKEY);
    auto ropen = W4_API("advapi32", "RegOpenKeyExW", reg_open_t);
    auto rclose = W4_API("advapi32", "RegCloseKey", reg_close_t);
    if (ropen && rclose) {
        HKEY hk = nullptr;
        if (ropen((HKEY)(uintptr_t)0x80000002u /* HKLM */,
                  (LPCWSTR)u"SOFTWARE\\Microsoft\\WBEM\\CIMOM", 0, 0x20019u /* KEY_READ */, &hk) == 0 && hk) {
            rclose(hk);
        }
    }
    return 0u; /* ERROR_SUCCESS */
}

static WINAPI HRESULT tt_wminet_WriteDWORD(int vFunc, IWbemObjectAccess_w4 *ptr, LONG lHandle, DWORD dw)
{
    (void)vFunc;
    IWbemObjectAccess_w4 *oa = nullptr;
    bool rel = false;
    if (!wminet_acquire_obj_access(ptr, 31, &oa, &rel)) return E_INVALIDARG;
    tt::CallRefs refs;
    if (rel) w4_hold_com(refs, oa);
    tt::AppCall app;
    return oa->WriteDWORD(lHandle, dw);
}

static WINAPI HRESULT tt_wminet_WriteDouble(int vFunc, IWbemObjectAccess_w4 *ptr, LONG lHandle, double dbl)
{
    (void)vFunc;
    ULONGLONG qw = 0;
    memcpy(&qw, &dbl, sizeof(qw));
    IWbemObjectAccess_w4 *oa = nullptr;
    bool rel = false;
    if (!wminet_acquire_obj_access(ptr, 33, &oa, &rel)) return E_INVALIDARG;
    tt::CallRefs refs;
    if (rel) w4_hold_com(refs, oa);
    tt::AppCall app;
    return oa->WriteQWORD(lHandle, qw);
}

static WINAPI HRESULT tt_wminet_WritePropertyValue(int vFunc, IWbemObjectAccess_w4 *ptr, LONG lHandle,
                                                   LONG lNumBytes, const BYTE *aData)
{
    (void)vFunc;
    if (lNumBytes > 0 && aData && !tt_mem_readable(aData, (size_t)lNumBytes)) return E_POINTER;
    IWbemObjectAccess_w4 *oa = nullptr;
    bool rel = false;
    if (!wminet_acquire_obj_access(ptr, 28, &oa, &rel)) return E_INVALIDARG;
    tt::CallRefs refs;
    if (rel) w4_hold_com(refs, oa);
    tt::AppCall app;
    return oa->WritePropertyValue(lHandle, lNumBytes, aData);
}

static WINAPI HRESULT tt_wminet_WriteQWORD(int vFunc, IWbemObjectAccess_w4 *ptr, LONG lHandle, ULONGLONG qw)
{
    (void)vFunc;
    IWbemObjectAccess_w4 *oa = nullptr;
    bool rel = false;
    if (!wminet_acquire_obj_access(ptr, 33, &oa, &rel)) return E_INVALIDARG;
    tt::CallRefs refs;
    if (rel) w4_hold_com(refs, oa);
    tt::AppCall app;
    return oa->WriteQWORD(lHandle, qw);
}

static WINAPI HRESULT tt_wminet_WriteSingle(int vFunc, IWbemObjectAccess_w4 *ptr, LONG lHandle, float flt)
{
    (void)vFunc;
    DWORD dw = 0;
    memcpy(&dw, &flt, sizeof(dw));
    IWbemObjectAccess_w4 *oa = nullptr;
    bool rel = false;
    if (!wminet_acquire_obj_access(ptr, 31, &oa, &rel)) return E_INVALIDARG;
    tt::CallRefs refs;
    if (rel) w4_hold_com(refs, oa);
    tt::AppCall app;
    return oa->WriteDWORD(lHandle, dw);
}

/* ==========================================================================
 * 2. WIASERVC EXPORTS (54)
 * ========================================================================== */

static WINAPI HRESULT tt_wiasCreateChildAppItem(BYTE *pParentWiasContext, LONG lFlags, BSTR bstrItemName,
                                                BSTR bstrFullItemName, BYTE **ppWiasChildContext)
{
    if (!tt_probe_out_ptr((void **)ppWiasChildContext)) return E_POINTER;
    std::u16string name, full;
    if (!w4_read_wstr(bstrItemName, name) || name.empty()) return E_INVALIDARG;
    if (bstrFullItemName) {
        if (!w4_read_wstr(bstrFullItemName, full)) return E_INVALIDARG;
    } else {
        full = name;
    }
    auto *child = new (std::nothrow) WiaItemCtx_();
    if (!child) return E_OUTOFMEMORY;
    child->flags = lFlags;
    child->name = std::move(name);
    child->full_name = std::move(full);
    {
        tt::SysvScopedLock lk(g_wia_mu);
        WiaItemCtx_ *parent = nullptr;
        if (pParentWiasContext) {
            parent = wia_lookup_locked(pParentWiasContext);
            if (!parent) { lk.unlock(); delete child; return E_INVALIDARG; }
            size_t want = 0;
            if (!tt::checked_add(parent->children.size(), (size_t)1u, &want) ||
                !tt::try_vec_grow(parent->children, want)) {
                lk.unlock();
                delete child;
                return E_OUTOFMEMORY;
            }
        }
        if (!tt::try_hash_insert_probe(g_wia_items)) {
            lk.unlock();
            delete child;
            return E_OUTOFMEMORY;
        }
        if (parent) {
            child->parent = parent;
            parent->children.push_back(child);
        }
        g_wia_items.insert(child);
    }
    BYTE *out_child = reinterpret_cast<BYTE *>(child);
    if (!tt_probe_poke_copy(ppWiasChildContext, &out_child, sizeof(out_child))) {
        bool owned = false;
        {
            tt::SysvScopedLock lk(g_wia_mu);
            owned = g_wia_items.erase(child) != 0;
            if (owned && child->parent && g_wia_items.count(child->parent)) {
                auto &cv = child->parent->children;
                cv.erase(std::remove(cv.begin(), cv.end(), child), cv.end());
            }
        }
        if (owned) delete child;
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_wiasCreateDrvItem(LONG lObjectFlags, BSTR bstrItemName, BSTR bstrFullItemName,
                                           void *pIMiniDrv, LONG cbDevSpecContext, BYTE **ppDevSpecContext,
                                           IWiaDrvItem_w4 **ppIWiaDrvItem)
{
    (void)pIMiniDrv;
    if (!tt_probe_write_obj(ppIWiaDrvItem) || (ppDevSpecContext && !tt_probe_write_obj(ppDevSpecContext)))
        return E_POINTER;
    if ((ppDevSpecContext && !tt::com_clear(ppDevSpecContext)) || !tt::com_clear(ppIWiaDrvItem))
        return E_POINTER;
    if (cbDevSpecContext < 0) return E_INVALIDARG;
    std::u16string name, full;
    if (!w4_read_wstr(bstrItemName, name) || name.empty()) return E_INVALIDARG;
    if (bstrFullItemName) {
        if (!w4_read_wstr(bstrFullItemName, full)) return E_INVALIDARG;
    } else {
        full = name;
    }
    auto *drv = new (std::nothrow) WiaDrvItemImpl();
    auto *ctx = new (std::nothrow) WiaItemCtx_();
    if (!drv || !ctx) {
        delete drv;
        delete ctx;
        return E_OUTOFMEMORY;
    }
    if (cbDevSpecContext > 0) {
        if (!tt::try_vec_grow(drv->dev_spec_, (size_t)cbDevSpecContext)) {
            delete drv;
            delete ctx;
            return E_OUTOFMEMORY;
        }
        drv->dev_spec_.assign((size_t)cbDevSpecContext, 0);
    }
    drv->flags_ = lObjectFlags;
    drv->name_ = name;
    drv->full_name_ = full;
    drv->ctx_ = ctx;
    ctx->flags = lObjectFlags;
    ctx->name = std::move(name);
    ctx->full_name = std::move(full);
    ctx->drv_item = drv;
    {
        tt::SysvScopedLock lk(g_wia_mu);
        size_t need_i = 0, need_d = 0, need = 0;
        if (!tt::hash_insert_probe_bytes(g_wia_items, &need_i) ||
            !tt::hash_insert_probe_bytes(g_wia_drv_items, &need_d) ||
            !tt::checked_add(need_i, need_d, &need) ||
            !tt::try_alloc_probe(need)) {
            lk.unlock();
            drv->Release();
            return E_OUTOFMEMORY;
        }
        g_wia_items.insert(ctx);
        g_wia_drv_items.insert(drv);
    }
    BYTE *dev_spec_out = drv->dev_spec_.empty() ? nullptr : drv->dev_spec_.data();
    IWiaDrvItem_w4 *drv_out = drv;
    bool poke_ok = true;
    if (ppDevSpecContext && !tt_probe_poke_copy(ppDevSpecContext, &dev_spec_out, sizeof(dev_spec_out)))
        poke_ok = false;
    if (poke_ok && !tt_probe_poke_copy(ppIWiaDrvItem, &drv_out, sizeof(drv_out))) {
        if (ppDevSpecContext) {
            BYTE *nil_p = nullptr;
            (void)tt_probe_poke_copy(ppDevSpecContext, &nil_p, sizeof(nil_p));
        }
        poke_ok = false;
    }
    if (!poke_ok) {
        drv->Release();
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_wiasCreateLogInstance(BYTE *pModuleHandle, void **ppIWiaLogEx)
{
    if (!tt_probe_out_ptr(ppIWiaLogEx)) return E_POINTER;
    auto *log = new (std::nothrow) WiaLogExImpl();
    if (!log) return E_OUTOFMEMORY;
    log->InitializeLogEx(pModuleHandle);
    return tt::com_publish_owned(ppIWiaLogEx, static_cast<IWiaLogEx_w4 *>(log), log);
}

static WINAPI HRESULT tt_wiasCreatePropContext(ULONG cPropSpec, const WIA_PROPSPEC_ *pPropSpec,
                                               ULONG cProps, const ULONG *pPropIdMap,
                                               WIA_PROPERTY_CONTEXT_ *pContext)
{
    if (!tt_probe_write_obj(pContext) || !tt_poke_zero(pContext, sizeof(*pContext))) return E_POINTER;
    if (cProps > 0 && (!pPropIdMap || !tt_probe_read_array(pPropIdMap, cProps, sizeof(ULONG)))) return E_INVALIDARG;
    if (cPropSpec > 0 && (!pPropSpec || !tt_probe_read_array(pPropSpec, cPropSpec, sizeof(WIA_PROPSPEC_))))
        return E_INVALIDARG;
    size_t props_bytes = 0, chg_bytes = 0;
    if (cProps && (!tt::checked_mul((size_t)cProps, sizeof(ULONG), &props_bytes) ||
                   !tt::checked_mul((size_t)cProps, sizeof(BOOL), &chg_bytes)))
        return E_OUTOFMEMORY;
    ULONG *props = cProps ? (ULONG *)tt_CoTaskMemAlloc(props_bytes) : nullptr;
    BOOL *changed = cProps ? (BOOL *)tt_CoTaskMemAlloc(chg_bytes) : nullptr;
    if (cProps && (!props || !changed)) {
        if (props) tt_CoTaskMemFree(props);
        if (changed) tt_CoTaskMemFree(changed);
        return E_OUTOFMEMORY;
    }
    if (cProps) {
        if (!tt_peek_copy(props, pPropIdMap, props_bytes)) {
            tt_CoTaskMemFree(props);
            tt_CoTaskMemFree(changed);
            return E_INVALIDARG;
        }
        memset(changed, 0, chg_bytes);
        for (ULONG i = 0; i < cPropSpec; i++) {
            WIA_PROPSPEC_ ps{};
            if (!tt_peek_copy(&ps, pPropSpec + i, sizeof(ps))) {
                tt_CoTaskMemFree(props);
                tt_CoTaskMemFree(changed);
                return E_INVALIDARG;
            }
            if (ps.ulKind == WIA_PRSPEC_PROPID_) {
                for (ULONG j = 0; j < cProps; j++) {
                    if (props[j] == ps.propid) changed[j] = TRUE;
                }
            }
        }
    }
    WIA_PROPERTY_CONTEXT_ out{ cProps, props, changed };
    if (!tt_poke_copy(pContext, &out, sizeof(out))) {
        if (props) tt_CoTaskMemFree(props);
        if (changed) tt_CoTaskMemFree(changed);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_wiasFreePropContext(WIA_PROPERTY_CONTEXT_ *pContext)
{
    WIA_PROPERTY_CONTEXT_ snap{};
    if (!tt_probe_write_obj(pContext) || !tt_peek_copy(&snap, pContext, sizeof(snap))) return E_INVALIDARG;
    if (snap.pProps) tt_CoTaskMemFree(snap.pProps);
    if (snap.pChanged) tt_CoTaskMemFree(snap.pChanged);
    return tt_poke_zero(pContext, sizeof(*pContext)) ? S_OK : E_INVALIDARG;
}

static CDECL void tt_wiasDebugError(HINSTANCE hInstance, LPCSTR pszFormat, ...)
{
    (void)hInstance;
    if (!__builtin_expect(tt_debug, 0) || !pszFormat) return;
    std::string fmt;
    if (!w4_read_astr(pszFormat, fmt)) return;
    std::string safe;
    size_t ab = 0;
    tt_rt_sanitize_fmt(fmt, false, safe, ab);
    tt_va_list ap;
    tt_va_start(ap, pszFormat);
    if (ab > 0 && (!ap || !tt_mem_readable((const void *)ap, ab))) {
        tt_va_end(ap);
        return;
    }
    char buf[512];
    int n = tt_dbg_vsnprintf(buf, sizeof(buf) - 1, safe.c_str(), (const void *)ap);
    tt_va_end(ap);
    if (n >= -1) {
        size_t out_n = (n < 0 || (size_t)n >= sizeof(buf)) ? (sizeof(buf) - 1) : (size_t)n;
        buf[out_n] = 0;
        TT_TRACE("wiaservc ERROR: %s\n", buf);
    }
}

static CDECL void tt_wiasDebugTrace(HINSTANCE hInstance, LPCSTR pszFormat, ...)
{
    (void)hInstance;
    if (!__builtin_expect(tt_debug, 0) || !pszFormat) return;
    std::string fmt;
    if (!w4_read_astr(pszFormat, fmt)) return;
    std::string safe;
    size_t ab = 0;
    tt_rt_sanitize_fmt(fmt, false, safe, ab);
    tt_va_list ap;
    tt_va_start(ap, pszFormat);
    if (ab > 0 && (!ap || !tt_mem_readable((const void *)ap, ab))) {
        tt_va_end(ap);
        return;
    }
    char buf[512];
    int n = tt_dbg_vsnprintf(buf, sizeof(buf) - 1, safe.c_str(), (const void *)ap);
    tt_va_end(ap);
    if (n >= -1) {
        size_t out_n = (n < 0 || (size_t)n >= sizeof(buf)) ? (sizeof(buf) - 1) : (size_t)n;
        buf[out_n] = 0;
        TT_TRACE("wiaservc TRACE: %s\n", buf);
    }
}

static CDECL BSTR tt_wiasFormatArgs(LPCSTR lpszFormat, ...)
{
    std::string fmt;
    if (!w4_read_astr(lpszFormat, fmt)) return nullptr;
    std::string safe;
    size_t ab = 0;
    tt_rt_sanitize_fmt(fmt, false, safe, ab);
    tt_va_list ap;
    tt_va_start(ap, lpszFormat);
    if (ab > 0 && (!ap || !tt_mem_readable((const void *)ap, ab))) {
        tt_va_end(ap);
        return nullptr;
    }
    char buf[1024];
    int n = tt_dbg_vsnprintf(buf, sizeof(buf) - 1, safe.c_str(), (const void *)ap);
    tt_va_end(ap);
    if (n < -1) return nullptr;
    size_t out_n = (n < 0 || (size_t)n >= sizeof(buf)) ? (sizeof(buf) - 1) : (size_t)n;
    buf[out_n] = 0;
    std::u16string w = tt_acp_to_u16(buf, out_n);
    return tt_alloc_bstr(w);
}

static WINAPI void tt_wiasPrintDebugHResult(HINSTANCE hInstance, HRESULT hr)
{
    (void)hInstance;
    if (__builtin_expect(tt_debug, 0))
        TT_TRACE("wiaservc HRESULT: 0x%08x\n", (unsigned)hr);
}

static WINAPI HRESULT tt_wiasDownSampleBuffer(LONG lFlags, WIA_DOWNSAMPLE_INFO_ *pInfo)
{
    (void)lFlags;
    WIA_DOWNSAMPLE_INFO_ info{};
    if (!tt_probe_write_obj(pInfo) || !tt_peek_copy(&info, pInfo, sizeof(info))) return E_INVALIDARG;
    if (info.ulOriginalWidth == 0 || info.ulOriginalHeight == 0 ||
        info.ulDownSampledWidth == 0 || info.ulDownSampledHeight == 0 ||
        (info.ulBitsPerPixel != 8u && info.ulBitsPerPixel != 24u && info.ulBitsPerPixel != 32u))
        return E_INVALIDARG;
    size_t bpp = info.ulBitsPerPixel / 8u;
    size_t src_stride = 0, src_need = 0, dst_stride = 0, dst_need = 0;
    if (!tt::checked_mul((size_t)info.ulOriginalWidth, bpp, &src_stride) ||
        !tt::checked_mul(src_stride, (size_t)info.ulOriginalHeight, &src_need) ||
        !tt::checked_mul((size_t)info.ulDownSampledWidth, bpp, &dst_stride) ||
        !tt::checked_mul(dst_stride, (size_t)info.ulDownSampledHeight, &dst_need) ||
        dst_need > UINT32_MAX || src_need > UINT32_MAX)
        return E_INVALIDARG;
    info.ulActualSize = (ULONG)dst_need;
    if (!info.pDestBuffer) {
        return tt_poke(&pInfo->ulActualSize, info.ulActualSize) ? S_OK : E_INVALIDARG;
    }
    if (!info.pSrcBuffer || info.ulSrcBufSize < src_need || info.ulDestBufSize < dst_need ||
        !tt_mem_readable(info.pSrcBuffer, src_need) || !tt_mem_writable(info.pDestBuffer, dst_need))
        return E_INVALIDARG;
    std::vector<BYTE> sbuf, dbuf;
    if (!tt::try_vec_grow(sbuf, src_stride) || !tt::try_vec_grow(dbuf, dst_stride))
        return E_OUTOFMEMORY;
    sbuf.resize(src_stride);
    dbuf.resize(dst_stride);
    for (ULONG y = 0; y < info.ulDownSampledHeight; y++) {
        ULONG sy = (ULONG)(((uint64_t)y * info.ulOriginalHeight) / info.ulDownSampledHeight);
        const BYTE *srow = info.pSrcBuffer + (size_t)sy * src_stride;
        BYTE *drow = info.pDestBuffer + (size_t)y * dst_stride;
        if (!tt_peek_copy(sbuf.data(), srow, src_stride)) return E_INVALIDARG;
        for (ULONG x = 0; x < info.ulDownSampledWidth; x++) {
            ULONG sx = (ULONG)(((uint64_t)x * info.ulOriginalWidth) / info.ulDownSampledWidth);
            memcpy(dbuf.data() + (size_t)x * bpp, sbuf.data() + (size_t)sx * bpp, bpp);
        }
        if (!tt_poke_copy(drow, dbuf.data(), dst_stride)) return E_INVALIDARG;
    }
    return tt_poke(&pInfo->ulActualSize, info.ulActualSize) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_wiasGetChangedValueFloat(BYTE *pWiasContext, WIA_PROPERTY_CONTEXT_ *pContext,
                                                  BOOL bNoValidate, ULONG propID, WIA_CHANGED_VAL_INFO_ *pInfo)
{
    (void)bNoValidate;
    if (!tt_probe_write_obj(pInfo)) return E_POINTER;
    bool found_ctx = false;
    BOOL chg = FALSE;
    wia_prop_ctx_lookup(pContext, propID, &found_ctx, &chg);
    WiaPropVal_ snap;
    bool have = false;
    {
        tt::SysvScopedLock lk(g_wia_mu);
        WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
        if (!ctx) return E_INVALIDARG;
        auto it = ctx->props.find(propID);
        if (it != ctx->props.end()) { snap = it->second; have = true; }
    }
    WIA_CHANGED_VAL_INFO_ out{};
    out.bChanged = chg;
    out.vt = 4 /* VT_R4 */;
    if (have) {
        out.Current.fltVal = snap.fval;
        out.Old.fltVal = snap.has_old ? snap.old_fval : snap.fval;
    }
    if (!tt_poke_copy(pInfo, &out, sizeof(out))) return E_POINTER;
    return have ? S_OK : S_FALSE;
}

static WINAPI HRESULT tt_wiasGetChangedValueGuid(BYTE *pWiasContext, WIA_PROPERTY_CONTEXT_ *pContext,
                                                 BOOL bNoValidate, ULONG propID, WIA_CHANGED_VAL_INFO_ *pInfo)
{
    (void)bNoValidate;
    if (!tt_probe_write_obj(pInfo)) return E_POINTER;
    bool found_ctx = false;
    BOOL chg = FALSE;
    wia_prop_ctx_lookup(pContext, propID, &found_ctx, &chg);
    WiaPropVal_ snap;
    bool have = false;
    {
        tt::SysvScopedLock lk(g_wia_mu);
        WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
        if (!ctx) return E_INVALIDARG;
        auto it = ctx->props.find(propID);
        if (it != ctx->props.end()) { snap = it->second; have = true; }
    }
    WIA_CHANGED_VAL_INFO_ out{};
    out.bChanged = chg;
    out.vt = 72 /* VT_CLSID */;
    if (have) {
        out.Current.guidVal = snap.gval;
        out.Old.guidVal = snap.has_old ? snap.old_gval : snap.gval;
    }
    if (!tt_poke_copy(pInfo, &out, sizeof(out))) return E_POINTER;
    return have ? S_OK : S_FALSE;
}

static WINAPI HRESULT tt_wiasGetChangedValueLong(BYTE *pWiasContext, WIA_PROPERTY_CONTEXT_ *pContext,
                                                 BOOL bNoValidate, ULONG propID, WIA_CHANGED_VAL_INFO_ *pInfo)
{
    (void)bNoValidate;
    if (!tt_probe_write_obj(pInfo)) return E_POINTER;
    bool found_ctx = false;
    BOOL chg = FALSE;
    wia_prop_ctx_lookup(pContext, propID, &found_ctx, &chg);
    WiaPropVal_ snap;
    bool have = false;
    {
        tt::SysvScopedLock lk(g_wia_mu);
        WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
        if (!ctx) return E_INVALIDARG;
        auto it = ctx->props.find(propID);
        if (it != ctx->props.end()) { snap = it->second; have = true; }
    }
    WIA_CHANGED_VAL_INFO_ out{};
    out.bChanged = chg;
    out.vt = 3 /* VT_I4 */;
    if (have) {
        out.Current.lVal = snap.lval;
        out.Old.lVal = snap.has_old ? snap.old_lval : snap.lval;
    }
    if (!tt_poke_copy(pInfo, &out, sizeof(out))) return E_POINTER;
    return have ? S_OK : S_FALSE;
}

static WINAPI HRESULT tt_wiasGetChangedValueStr(BYTE *pWiasContext, WIA_PROPERTY_CONTEXT_ *pContext,
                                                BOOL bNoValidate, ULONG propID, WIA_CHANGED_VAL_INFO_ *pInfo)
{
    (void)bNoValidate;
    if (!tt_probe_write_obj(pInfo)) return E_POINTER;
    bool found_ctx = false;
    BOOL chg = FALSE;
    wia_prop_ctx_lookup(pContext, propID, &found_ctx, &chg);
    WiaPropVal_ snap;
    bool have = false;
    {
        tt::SysvScopedLock lk(g_wia_mu);
        WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
        if (!ctx) return E_INVALIDARG;
        auto it = ctx->props.find(propID);
        if (it != ctx->props.end()) { snap = it->second; have = true; }
    }
    WIA_CHANGED_VAL_INFO_ out{};
    out.bChanged = chg;
    out.vt = 8 /* VT_BSTR */;
    if (have) {
        BSTR cur = tt_alloc_bstr(snap.sval);
        if (!cur) return E_OUTOFMEMORY;
        const auto &os = snap.has_old ? snap.old_sval : snap.sval;
        BSTR old = tt_alloc_bstr(os);
        if (!old) { tt_SysFreeString(cur); return E_OUTOFMEMORY; }
        out.Current.bstrVal = cur;
        out.Old.bstrVal = old;
    }
    if (!tt_poke_copy(pInfo, &out, sizeof(out))) {
        if (out.Current.bstrVal) tt_SysFreeString(out.Current.bstrVal);
        if (out.Old.bstrVal) tt_SysFreeString(out.Old.bstrVal);
        return E_POINTER;
    }
    return have ? S_OK : S_FALSE;
}

static WINAPI HRESULT tt_wiasGetChildrenContexts(BYTE *pParentContext, ULONG *pulNumChildren, BYTE ***pppChildren)
{
    if (!tt_probe_write_obj(pulNumChildren) || !tt_probe_out_ptr((void **)pppChildren)) return E_POINTER;
    ULONG zc = 0;
    if (!tt_poke_copy(pulNumChildren, &zc, sizeof zc)) return E_POINTER;
    std::vector<BYTE *> kids;
    {
        tt::SysvScopedLock lk(g_wia_mu);
        WiaItemCtx_ *parent = wia_lookup_locked(pParentContext);
        if (!parent) return E_INVALIDARG;
        if (!tt::try_vec_grow(kids, parent->children.size())) return E_OUTOFMEMORY;
        for (auto *k : parent->children) kids.push_back(reinterpret_cast<BYTE *>(k));
    }
    if (kids.empty()) return S_OK;
    BYTE **arr = (BYTE **)tt_CoTaskMemAlloc(kids.size() * sizeof(BYTE *));
    if (!arr) return E_OUTOFMEMORY;
    memcpy(arr, kids.data(), kids.size() * sizeof(BYTE *));
    ULONG cnt = (ULONG)kids.size();
    if (!tt_poke_copy(pulNumChildren, &cnt, sizeof cnt)) { tt_CoTaskMemFree(arr); return E_POINTER; }
    if (!tt_poke_copy(pppChildren, &arr, sizeof arr)) {
        (void)tt_poke_copy(pulNumChildren, &zc, sizeof zc);
        tt_CoTaskMemFree(arr);
        return E_POINTER;
    }
    return S_OK;
}

static WiaItemCtx_ *wia_find_by_name_locked(WiaItemCtx_ *node, const std::string &target)
{
    if (!node) return nullptr;
    if (tt_ascii_strcasecmp(tt_u16_to_utf8(node->full_name).c_str(), target.c_str()) == 0 ||
        tt_ascii_strcasecmp(tt_u16_to_utf8(node->name).c_str(), target.c_str()) == 0)
        return node;
    for (auto *k : node->children) {
        if (auto *hit = wia_find_by_name_locked(k, target)) return hit;
    }
    return nullptr;
}

static WINAPI HRESULT tt_wiasGetContextFromName(BYTE *pWiasContext, LONG lFlags, BSTR bstrName,
                                                BYTE **ppWiasContext)
{
    (void)lFlags;
    if (!tt_probe_out_ptr((void **)ppWiasContext)) return E_POINTER;
    std::u16string name;
    if (!w4_read_wstr(bstrName, name) || name.empty()) return E_INVALIDARG;
    std::string target = tt_u16_to_utf8(name);
    WiaItemCtx_ *hit = nullptr;
    {
        tt::SysvScopedLock lk(g_wia_mu);
        WiaItemCtx_ *cur = wia_lookup_locked(pWiasContext);
        if (!cur) return E_INVALIDARG;
        WiaItemCtx_ *root = cur;
        while (root->parent) root = root->parent;
        hit = wia_find_by_name_locked(root, target);
    }
    if (!hit) return (HRESULT)0x8021000Du; /* WIA_ERROR_ITEM_DELETED / not found */
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppWiasContext), hit) ? S_OK : E_POINTER;
}

static WINAPI HRESULT tt_wiasGetDrvItem(BYTE *pWiasContext, IWiaDrvItem_w4 **ppIWiaDrvItem)
{
    if (!tt_probe_out_ptr((void **)ppIWiaDrvItem)) return E_POINTER;
    WiaDrvItemImpl *drv = nullptr;
    {
        tt::SysvScopedLock lk(g_wia_mu);
        WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
        if (!ctx) return E_INVALIDARG;
        if (ctx->drv_item && g_wia_drv_items.count(ctx->drv_item) && ctx->drv_item->try_addref())
            drv = ctx->drv_item;
    }
    if (!drv) return E_FAIL;
    return tt_com_qi_publish_ref(reinterpret_cast<void **>(ppIWiaDrvItem), static_cast<IWiaDrvItem_w4 *>(drv),
                                 static_cast<IWiaDrvItem_w4 *>(drv));
}

static WINAPI HRESULT tt_wiasGetImageInformation(BYTE *pWiasContext, LONG lFlags, void *pContext)
{
    (void)lFlags;
    if (!pContext || !tt_mem_writable(pContext, sizeof(MINIDRV_TRANSFER_CONTEXT_))) return E_POINTER;
    LONG w = 0, h = 0, depth = 24, ch = 3, bpl = 0, xres = 300, yres = 300;
    GUID fmt{};
    {
        tt::SysvScopedLock lk(g_wia_mu);
        WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
        if (!ctx) return E_INVALIDARG;
        auto getl = [&](ULONG id, LONG def) -> LONG {
            auto it = ctx->props.find(id);
            return (it != ctx->props.end()) ? it->second.lval : def;
        };
        w = getl(WIA_IPA_PIXELS_PER_LINE_, getl(WIA_IPS_XEXTENT_, 100));
        h = getl(WIA_IPA_NUMBER_OF_LINES_, getl(WIA_IPS_YEXTENT_, 100));
        depth = getl(WIA_IPA_DEPTH_, 24);
        ch = getl(WIA_IPA_CHANNELS_PER_PX_, depth >= 24 ? 3 : 1);
        bpl = getl(WIA_IPA_BYTES_PER_LINE_, 0);
        xres = getl(WIA_IPS_XRES_, 300);
        yres = getl(WIA_IPS_YRES_, 300);
        auto itf = ctx->props.find(WIA_IPA_FORMAT_);
        if (itf != ctx->props.end()) fmt = itf->second.gval;
    }
    if (w < 0) w = 0;
    if (h < 0) h = 0;
    if (depth <= 0) depth = 8;
    uint64_t bpl64 = 0;
    if (bpl <= 0) {
        uint64_t bits = 0;
        if (!tt::checked_mul((uint64_t)w, (uint64_t)depth, &bits) || bits > UINT64_MAX - 31u)
            return E_INVALIDARG;
        bpl64 = ((bits + 31u) / 32u) * 4u;
    } else {
        bpl64 = (uint64_t)bpl;
    }
    if (bpl64 > (uint64_t)INT32_MAX) return E_INVALIDARG;
    uint64_t img_sz = 0;
    if (!tt::checked_mul(bpl64, (uint64_t)h, &img_sz) || img_sz > (uint64_t)INT32_MAX)
        return E_INVALIDARG;
    (void)ch;
    MINIDRV_TRANSFER_CONTEXT_ tc{};
    if (!tt_peek_copy(&tc, pContext, sizeof(tc))) return E_POINTER;
    tc.lWidthInPixels = w;
    tc.lLines = h;
    tc.lDepth = depth;
    tc.lXRes = xres;
    tc.lYRes = yres;
    tc.guidFormatID = fmt;
    tc.cbWidthInBytes = (LONG)bpl64;
    tc.lImageSize = (LONG)img_sz;
    uint64_t hdr_sz = tc.lHeaderSize > 0 ? (uint64_t)tc.lHeaderSize : 0ull;
    uint64_t tot_sz = img_sz + hdr_sz;
    if (tot_sz > 0x7FFFFFFFull) tot_sz = 0x7FFFFFFFull;
    tc.lItemSize = (LONG)tot_sz;
    return tt_poke_copy(pContext, &tc, sizeof(tc)) ? S_OK : E_POINTER;
}

static WINAPI HRESULT tt_wiasGetItemType(BYTE *pWiasContext, LONG *plType)
{
    if (!tt_probe_write_obj(plType)) return E_POINTER;
    LONG flags = 0;
    {
        tt::SysvScopedLock lk(g_wia_mu);
        WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
        if (!ctx) return E_INVALIDARG;
        flags = ctx->flags;
    }
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(plType), (uint32_t)flags) ? S_OK : E_POINTER;
}

static WINAPI HRESULT tt_wiasGetPropertyAttributes(BYTE *pWiasContext, LONG cPropSpec,
                                                   const WIA_PROPSPEC_ *pPropSpec, ULONG *pulAccessFlags,
                                                   WIA_PROPVARIANT_ *pPropVar)
{
    if (cPropSpec <= 0) return E_INVALIDARG;
    std::vector<WiaSnapSpec_> specs;
    if (!wia_snap_specs(pPropSpec, (size_t)cPropSpec, specs) ||
        !tt_probe_write_array(pulAccessFlags, (size_t)cPropSpec, sizeof(ULONG)) ||
        (pPropVar && !tt_probe_write_array(pPropVar, (size_t)cPropSpec, sizeof(WIA_PROPVARIANT_))))
        return E_INVALIDARG;
    std::vector<ULONG> flags;
    std::vector<WiaPropVal_> vals;
    if (!tt::try_vec_grow(flags, (size_t)cPropSpec) || !tt::try_vec_grow(vals, (size_t)cPropSpec))
        return E_OUTOFMEMORY;
    flags.assign((size_t)cPropSpec, WIA_PROP_RW_ | WIA_PROP_NONE_);
    vals.resize((size_t)cPropSpec);
    {
        tt::SysvScopedLock lk(g_wia_mu);
        WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
        if (!ctx) return E_INVALIDARG;
        for (LONG i = 0; i < cPropSpec; i++) {
            ULONG pid = 0;
            if (wia_resolve_snap_locked(specs[(size_t)i], *ctx, &pid)) {
                auto it = ctx->props.find(pid);
                if (it != ctx->props.end()) {
                    flags[(size_t)i] = it->second.access_flags;
                    vals[(size_t)i] = it->second;
                }
            }
        }
    }
    std::vector<WIA_PROPVARIANT_> out_pv;
    if (pPropVar) {
        if (!tt::try_vec_grow(out_pv, (size_t)cPropSpec)) return E_OUTOFMEMORY;
        out_pv.assign((size_t)cPropSpec, WIA_PROPVARIANT_{});
        for (LONG i = 0; i < cPropSpec; i++) {
            if (!wia_fill_pv_from_prop(vals[(size_t)i], false, &out_pv[(size_t)i])) {
                for (LONG j = 0; j < i; j++) wia_clear_pv(&out_pv[(size_t)j]);
                (void)tt_poke_zero(pPropVar, (size_t)cPropSpec * sizeof(WIA_PROPVARIANT_));
                return E_OUTOFMEMORY;
            }
        }
        if (!tt_poke_copy(pPropVar, out_pv.data(), (size_t)cPropSpec * sizeof(WIA_PROPVARIANT_))) {
            for (LONG j = 0; j < cPropSpec; j++) wia_clear_pv(&out_pv[(size_t)j]);
            return E_INVALIDARG;
        }
    }
    if (!tt_poke_copy(pulAccessFlags, flags.data(), (size_t)cPropSpec * sizeof(ULONG))) {
        if (pPropVar) {
            for (LONG j = 0; j < cPropSpec; j++) wia_clear_pv(&out_pv[(size_t)j]);
            (void)tt_poke_zero(pPropVar, (size_t)cPropSpec * sizeof(WIA_PROPVARIANT_));
        }
        return E_INVALIDARG;
    }
    return S_OK;
}

static WINAPI HRESULT tt_wiasGetRootItem(BYTE *pWiasContext, BYTE **ppWiasContext)
{
    if (!tt_probe_out_ptr((void **)ppWiasContext)) return E_POINTER;
    WiaItemCtx_ *root = nullptr;
    {
        tt::SysvScopedLock lk(g_wia_mu);
        WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
        if (!ctx) return E_INVALIDARG;
        while (ctx->parent) ctx = ctx->parent;
        root = ctx;
    }
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppWiasContext), root) ? S_OK : E_POINTER;
}

static WINAPI HRESULT tt_wiasIsPropChanged(ULONG propid, WIA_PROPERTY_CONTEXT_ *pContext, BOOL *pbChanged)
{
    if (!tt_probe_write_obj(pbChanged) || !tt_probe_read_obj(pContext)) return E_INVALIDARG;
    bool found = false;
    BOOL chg = FALSE;
    wia_prop_ctx_lookup(pContext, propid, &found, &chg);
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pbChanged), (uint32_t)chg)) return E_INVALIDARG;
    return found ? S_OK : S_FALSE;
}

static WINAPI HRESULT tt_wiasParseEndorserString(BYTE *pWiasContext, LONG lFlags,
                                                 WIA_ENDORSER_INFO_ *pInfo, BSTR *pOutputString)
{
    (void)lFlags;
    if (pOutputString && !tt_probe_out_ptr((void **)pOutputString)) return E_POINTER;
    WIA_ENDORSER_INFO_ ei{};
    if (!pInfo || !tt_peek_copy(&ei, pInfo, sizeof(ei))) return E_INVALIDARG;
    std::vector<std::pair<std::string, std::string>> custom;
    if (ei.ulNumEndorserValues > 0) {
        if (!ei.pEndorserValues ||
            !tt_probe_read_array(ei.pEndorserValues, ei.ulNumEndorserValues, sizeof(WIA_ENDORSER_VALUE_)))
            return E_INVALIDARG;
        if (!tt::try_vec_grow(custom, ei.ulNumEndorserValues)) return E_OUTOFMEMORY;
        for (ULONG i = 0; i < ei.ulNumEndorserValues; i++) {
            WIA_ENDORSER_VALUE_ ev{};
            if (!tt_peek_copy(&ev, ei.pEndorserValues + i, sizeof(ev))) return E_INVALIDARG;
            std::u16string tk, val;
            if (ev.wszTokenName) {
                if (!w4_read_wstr(ev.wszTokenName, tk)) return E_INVALIDARG;
                if (ev.wszValue && !w4_read_wstr(ev.wszValue, val)) return E_INVALIDARG;
                custom.emplace_back(tt_u16_to_utf8(tk), tt_u16_to_utf8(val));
            }
        }
    }
    std::u16string tmpl_w;
    {
        tt::SysvScopedLock lk(g_wia_mu);
        WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
        if (!ctx) return E_INVALIDARG;
        auto it = ctx->props.find(WIA_DPS_ENDORSER_STRING_);
        if (it != ctx->props.end()) {
            if (!tt::try_str_reserve(tmpl_w, it->second.sval.size())) return E_OUTOFMEMORY;
            tmpl_w = it->second.sval;
        }
    }
    std::string tmpl = tt_u16_to_utf8(tmpl_w);
    time_t now = time(nullptr);
    struct tm tmv{};
    localtime_r(&now, &tmv);
    char d_date[32], d_time[32], d_day[8], d_mon[8], d_yr[8], d_pg[32];
    snprintf(d_date, sizeof(d_date), "%04d/%02d/%02d", tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday);
    snprintf(d_time, sizeof(d_time), "%02d:%02d:%02d", tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
    snprintf(d_day, sizeof(d_day), "%02d", tmv.tm_mday);
    snprintf(d_mon, sizeof(d_mon), "%02d", tmv.tm_mon + 1);
    snprintf(d_yr, sizeof(d_yr), "%04d", tmv.tm_year + 1900);
    snprintf(d_pg, sizeof(d_pg), "%lu", (unsigned long)ei.ulPageCount);
    bool oom = false;
    auto rep = [&](const std::string &tok, const std::string &val) {
        if (tok.empty() || oom) return;
        size_t pos = tmpl.find(tok);
        if (pos == std::string::npos) return;
        std::string next;
        if (!tt::try_str_reserve(next, tmpl.size())) { oom = true; return; }
        size_t cur = 0;
        for (;;) {
            size_t seg = pos - cur, need = 0;
            if (__builtin_add_overflow(next.size(), seg, &need) ||
                __builtin_add_overflow(need, val.size(), &need) ||
                !tt::try_str_reserve(next, need)) {
                oom = true;
                return;
            }
            next.append(tmpl, cur, seg);
            next.append(val);
            cur = pos + tok.size();
            pos = tmpl.find(tok, cur);
            if (pos == std::string::npos) break;
        }
        size_t tail = tmpl.size() - cur, need = 0;
        if (__builtin_add_overflow(next.size(), tail, &need) ||
            !tt::try_str_reserve(next, need)) {
            oom = true;
            return;
        }
        next.append(tmpl, cur, tail);
        tmpl.swap(next);
    };
    rep("$DATE$", d_date);
    rep("$TIME$", d_time);
    rep("$DAY$", d_day);
    rep("$MONTH$", d_mon);
    rep("$YEAR$", d_yr);
    rep("$PAGE_COUNT$", d_pg);
    for (const auto &kv : custom) rep(kv.first, kv.second);
    if (oom) return E_OUTOFMEMORY;
    if (pOutputString) {
        std::u16string wout = tt_utf8_to_u16(tmpl.c_str(), tmpl.size());
        if (!tmpl.empty() && wout.empty()) return E_OUTOFMEMORY;
        BSTR b = tt_alloc_bstr(wout);
        if (!b) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(pOutputString, &b, sizeof(b))) {
            tt_SysFreeString(b);
            return E_POINTER;
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_wiasQueueEvent(BSTR bstrDeviceId, const GUID *pEventGUID, BSTR bstrFullItemName)
{
    if (!tt_probe_read_guid(pEventGUID)) return E_INVALIDARG;
    std::u16string dev, item;
    if (!w4_read_wstr(bstrDeviceId, dev) || dev.empty()) return E_INVALIDARG;
    if (bstrFullItemName && !w4_read_wstr(bstrFullItemName, item)) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_wia_mu);
    g_wia_queued_events++;
    return S_OK;
}

static WINAPI HRESULT tt_wiasReadMultiple(BYTE *pWiasContext, ULONG ulCount, const WIA_PROPSPEC_ *ps,
                                          WIA_PROPVARIANT_ *pv, WIA_PROPVARIANT_ *pvOld)
{
    if (ulCount == 0) return E_INVALIDARG;
    std::vector<WiaSnapSpec_> specs;
    if (!wia_snap_specs(ps, ulCount, specs) ||
        !tt_probe_write_array(pv, ulCount, sizeof(WIA_PROPVARIANT_)) ||
        (pvOld && !tt_probe_write_array(pvOld, ulCount, sizeof(WIA_PROPVARIANT_))))
        return E_INVALIDARG;
    std::vector<WiaPropVal_> snaps;
    std::vector<uint8_t> found;
    if (!tt::try_vec_grow(snaps, ulCount) || !tt::try_vec_grow(found, ulCount)) return E_OUTOFMEMORY;
    snaps.resize(ulCount);
    found.assign(ulCount, 0);
    {
        tt::SysvScopedLock lk(g_wia_mu);
        WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
        if (!ctx) return E_INVALIDARG;
        for (ULONG i = 0; i < ulCount; i++) {
            ULONG pid = 0;
            if (wia_resolve_snap_locked(specs[i], *ctx, &pid)) {
                auto it = ctx->props.find(pid);
                if (it != ctx->props.end()) {
                    snaps[i] = it->second;
                    found[i] = true;
                }
            }
        }
    }
    std::vector<WIA_PROPVARIANT_> out_pv, out_old;
    if (!tt::try_vec_grow(out_pv, ulCount) || (pvOld && !tt::try_vec_grow(out_old, ulCount)))
        return E_OUTOFMEMORY;
    out_pv.assign(ulCount, WIA_PROPVARIANT_{});
    if (pvOld) out_old.assign(ulCount, WIA_PROPVARIANT_{});
    for (ULONG i = 0; i < ulCount; i++) {
        if (found[i]) {
            bool ok = wia_fill_pv_from_prop(snaps[i], false, &out_pv[i]);
            if (ok && pvOld) ok = wia_fill_pv_from_prop(snaps[i], snaps[i].has_old, &out_old[i]);
            if (!ok) {
                for (ULONG j = 0; j <= i; j++) {
                    wia_clear_pv(&out_pv[j]);
                    if (pvOld) wia_clear_pv(&out_old[j]);
                }
                return E_OUTOFMEMORY;
            }
        }
    }
    size_t pv_bytes = (size_t)ulCount * sizeof(WIA_PROPVARIANT_);
    bool pv_ok = tt_poke_copy(pv, out_pv.data(), pv_bytes);
    if (!pv_ok || (pvOld && !tt_poke_copy(pvOld, out_old.data(), pv_bytes))) {
        if (pv_ok) (void)tt_poke_zero(pv, pv_bytes);
        for (ULONG j = 0; j < ulCount; j++) {
            wia_clear_pv(&out_pv[j]);
            if (pvOld) wia_clear_pv(&out_old[j]);
        }
        return E_INVALIDARG;
    }
    return S_OK;
}

static WINAPI HRESULT tt_wiasReadPropBin(BYTE *pWiasContext, ULONG propid, BYTE **ppbVal,
                                         BYTE **ppbValOld, BOOL bMustExist)
{
    if (!tt_probe_write_obj(ppbVal) || (ppbValOld && !tt_probe_write_obj(ppbValOld))) return E_POINTER;
    if (!tt::com_clear(ppbVal) || (ppbValOld && !tt::com_clear(ppbValOld))) return E_POINTER;
    WiaPropVal_ snap;
    bool have = false;
    {
        tt::SysvScopedLock lk(g_wia_mu);
        WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
        if (!ctx) return E_INVALIDARG;
        auto it = ctx->props.find(propid);
        if (it != ctx->props.end()) { snap = it->second; have = true; }
    }
    if (!have) return bMustExist ? E_FAIL : S_FALSE;
    BYTE *b_cur = nullptr;
    if (!snap.bval.empty()) {
        b_cur = (BYTE *)tt_CoTaskMemAlloc(snap.bval.size());
        if (!b_cur) return E_OUTOFMEMORY;
        memcpy(b_cur, snap.bval.data(), snap.bval.size());
    }
    BYTE *b_old = nullptr;
    if (ppbValOld) {
        const auto &ob = snap.has_old ? snap.old_bval : snap.bval;
        if (!ob.empty()) {
            b_old = (BYTE *)tt_CoTaskMemAlloc(ob.size());
            if (!b_old) {
                if (b_cur) tt_CoTaskMemFree(b_cur);
                return E_OUTOFMEMORY;
            }
            memcpy(b_old, ob.data(), ob.size());
        }
    }
    if (!tt_poke_copy(ppbVal, &b_cur, sizeof b_cur)) {
        if (b_cur) tt_CoTaskMemFree(b_cur);
        if (b_old) tt_CoTaskMemFree(b_old);
        return E_POINTER;
    }
    if (ppbValOld && !tt_poke_copy(ppbValOld, &b_old, sizeof b_old)) {
        BYTE *zptr = nullptr;
        (void)tt_poke_copy(ppbVal, &zptr, sizeof zptr);
        if (b_cur) tt_CoTaskMemFree(b_cur);
        if (b_old) tt_CoTaskMemFree(b_old);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_wiasReadPropFloat(BYTE *pWiasContext, ULONG propid, FLOAT *pfVal,
                                           FLOAT *pfValOld, BOOL bMustExist)
{
    if (!tt_probe_write_obj(pfVal)) return E_POINTER;
    if (pfValOld && !tt_probe_write_obj(pfValOld)) return E_POINTER;
    WiaPropVal_ snap;
    bool have = false;
    {
        tt::SysvScopedLock lk(g_wia_mu);
        WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
        if (!ctx) return E_INVALIDARG;
        auto it = ctx->props.find(propid);
        if (it != ctx->props.end()) { snap = it->second; have = true; }
    }
    if (!have) {
        FLOAT zf = 0.0f;
        if (!tt_poke_copy(pfVal, &zf, sizeof(zf)) || (pfValOld && !tt_poke_copy(pfValOld, &zf, sizeof(zf))))
            return E_POINTER;
        return bMustExist ? E_FAIL : S_FALSE;
    }
    FLOAT old_f = snap.has_old ? snap.old_fval : snap.fval;
    if (!tt_poke_copy(pfVal, &snap.fval, sizeof(snap.fval)) ||
        (pfValOld && !tt_poke_copy(pfValOld, &old_f, sizeof(old_f))))
        return E_POINTER;
    return S_OK;
}

static WINAPI HRESULT tt_wiasReadPropGuid(BYTE *pWiasContext, ULONG propid, GUID *pguidVal,
                                          GUID *pguidValOld, BOOL bMustExist)
{
    if (!tt_probe_write_obj(pguidVal)) return E_POINTER;
    if (pguidValOld && !tt_probe_write_obj(pguidValOld)) return E_POINTER;
    WiaPropVal_ snap;
    bool have = false;
    {
        tt::SysvScopedLock lk(g_wia_mu);
        WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
        if (!ctx) return E_INVALIDARG;
        auto it = ctx->props.find(propid);
        if (it != ctx->props.end()) { snap = it->second; have = true; }
    }
    if (!have) {
        if (!tt_poke_zero(pguidVal, sizeof(GUID)) || (pguidValOld && !tt_poke_zero(pguidValOld, sizeof(GUID))))
            return E_POINTER;
        return bMustExist ? E_FAIL : S_FALSE;
    }
    GUID old_g = snap.has_old ? snap.old_gval : snap.gval;
    if (!tt_poke_copy(pguidVal, &snap.gval, sizeof(GUID)) ||
        (pguidValOld && !tt_poke_copy(pguidValOld, &old_g, sizeof(GUID))))
        return E_POINTER;
    return S_OK;
}

static WINAPI HRESULT tt_wiasReadPropLong(BYTE *pWiasContext, ULONG propid, LONG *plVal,
                                          LONG *plValOld, BOOL bMustExist)
{
    if (!tt_probe_write_obj(plVal)) return E_POINTER;
    if (plValOld && !tt_probe_write_obj(plValOld)) return E_POINTER;
    WiaPropVal_ snap;
    bool have = false;
    {
        tt::SysvScopedLock lk(g_wia_mu);
        WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
        if (!ctx) return E_INVALIDARG;
        auto it = ctx->props.find(propid);
        if (it != ctx->props.end()) { snap = it->second; have = true; }
    }
    if (!have) {
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(plVal), 0) ||
            (plValOld && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(plValOld), 0)))
            return E_POINTER;
        return bMustExist ? E_FAIL : S_FALSE;
    }
    LONG old_l = snap.has_old ? snap.old_lval : snap.lval;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(plVal), (uint32_t)snap.lval) ||
        (plValOld && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(plValOld), (uint32_t)old_l)))
        return E_POINTER;
    return S_OK;
}

static WINAPI HRESULT tt_wiasReadPropStr(BYTE *pWiasContext, ULONG propid, BSTR *pbstr,
                                         BSTR *pbstrOld, BOOL bMustExist)
{
    if (!tt_probe_write_obj(pbstr) || (pbstrOld && !tt_probe_write_obj(pbstrOld))) return E_POINTER;
    if (!tt::com_clear(pbstr) || (pbstrOld && !tt::com_clear(pbstrOld))) return E_POINTER;
    WiaPropVal_ snap;
    bool have = false;
    {
        tt::SysvScopedLock lk(g_wia_mu);
        WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
        if (!ctx) return E_INVALIDARG;
        auto it = ctx->props.find(propid);
        if (it != ctx->props.end()) { snap = it->second; have = true; }
    }
    if (!have) return bMustExist ? E_FAIL : S_FALSE;
    BSTR b = tt_alloc_bstr(snap.sval);
    if (!b) return E_OUTOFMEMORY;
    BSTR bo = nullptr;
    if (pbstrOld) {
        const auto &os = snap.has_old ? snap.old_sval : snap.sval;
        bo = tt_alloc_bstr(os);
        if (!bo) { tt_SysFreeString(b); return E_OUTOFMEMORY; }
    }
    if (!tt_probe_poke_copy(pbstr, &b, sizeof(b))) {
        tt_SysFreeString(b);
        if (bo) tt_SysFreeString(bo);
        return E_POINTER;
    }
    if (pbstrOld && !tt_probe_poke_copy(pbstrOld, &bo, sizeof(bo))) {
        BSTR nil = nullptr;
        (void)tt_probe_poke_copy(pbstr, &nil, sizeof(nil));
        tt_SysFreeString(b);
        tt_SysFreeString(bo);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_wiasSendEndOfPage(BYTE *pWiasContext, LONG lPageCount, MINIDRV_TRANSFER_CONTEXT_ *pmdtc)
{
    if (!tt_probe_read_obj(pmdtc)) return E_INVALIDARG;
    {
        tt::SysvScopedLock lk(g_wia_mu);
        if (!wia_lookup_locked(pWiasContext)) return E_INVALIDARG;
    }
    MINIDRV_TRANSFER_CONTEXT_ tc{};
    if (!tt_peek_copy(&tc, pmdtc, sizeof(tc))) return E_INVALIDARG;
    if (tc.pIWiaMiniDrvCallBack) {
        if (!tt_probe_com_slots(tc.pIWiaMiniDrvCallBack, {3}, false)) return E_INVALIDARG;
        tt::AppCall app;
        return tc.pIWiaMiniDrvCallBack->MiniDrvCallback(4 /* IT_MSG_NEW_PAGE */, 0, 100, 0, lPageCount, pmdtc, 0);
    }
    return S_OK;
}

static WiaPropVal_ *wia_get_or_add_prop_locked(WiaItemCtx_ &ctx, ULONG pid)
{
    auto it = ctx.props.find(pid);
    if (it != ctx.props.end()) return &it->second;
    if (!tt::try_hash_insert_probe(ctx.props)) return nullptr;
    return &ctx.props.emplace(pid, WiaPropVal_{}).first->second;
}

static WINAPI HRESULT tt_wiasSetItemPropAttribs(BYTE *pWiasContext, LONG cPropSpec,
                                                const WIA_PROPSPEC_ *pPropSpec, const WIA_PROPERTY_INFO_ *pwpi)
{
    if (cPropSpec <= 0) return E_INVALIDARG;
    std::vector<WiaSnapSpec_> specs;
    if (!wia_snap_specs(pPropSpec, (size_t)cPropSpec, specs) ||
        !tt_probe_read_array(pwpi, (size_t)cPropSpec, sizeof(WIA_PROPERTY_INFO_)))
        return E_INVALIDARG;
    std::vector<WIA_PROPERTY_INFO_> infos;
    if (!tt::try_vec_grow(infos, (size_t)cPropSpec)) return E_OUTOFMEMORY;
    infos.resize((size_t)cPropSpec);
    if (!tt_peek_copy(infos.data(), pwpi, (size_t)cPropSpec * sizeof(WIA_PROPERTY_INFO_))) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_wia_mu);
    WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
    if (!ctx) return E_INVALIDARG;
    for (LONG i = 0; i < cPropSpec; i++) {
        ULONG pid = 0;
        if (!wia_resolve_snap_locked(specs[(size_t)i], *ctx, &pid)) continue;
        WiaPropVal_ *pp = wia_get_or_add_prop_locked(*ctx, pid);
        if (!pp) return E_OUTOFMEMORY;
        WiaPropVal_ &p = *pp;
        const auto &in = infos[(size_t)i];
        p.access_flags = in.lAccessFlags;
        if (in.vt) p.vt = in.vt;
        if ((in.lAccessFlags & WIA_PROP_RANGE_) && in.vt == 3) {
            p.has_range_l = true;
            p.r_lmin = in.ValidVal.Range.Min;
            p.r_lnom = in.ValidVal.Range.Nom;
            p.r_lmax = in.ValidVal.Range.Max;
            p.r_lstep = in.ValidVal.Range.Inc ? in.ValidVal.Range.Inc : 1;
        } else if ((in.lAccessFlags & WIA_PROP_RANGE_) && in.vt == 4) {
            p.has_range_f = true;
            p.r_fmin = in.ValidVal.RangeFloat.Min;
            p.r_fnom = in.ValidVal.RangeFloat.Nom;
            p.r_fmax = in.ValidVal.RangeFloat.Max;
            p.r_fstep = in.ValidVal.RangeFloat.Inc;
        } else if (in.lAccessFlags & WIA_PROP_FLAG_) {
            p.has_flag = true;
            p.fl_nom = in.ValidVal.Flag.Nom;
            p.fl_valid = in.ValidVal.Flag.ValidBits;
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_wiasSetItemPropNames(BYTE *pWiasContext, LONG cItemProps,
                                              ULONG *ppId, LPWSTR *ppNames)
{
    if (cItemProps <= 0) return E_INVALIDARG;
    if (!tt_probe_read_array(ppId, (size_t)cItemProps, sizeof(ULONG)) ||
        !tt_probe_read_array(ppNames, (size_t)cItemProps, sizeof(LPWSTR)))
        return E_INVALIDARG;
    std::vector<std::pair<std::string, ULONG>> pairs;
    if (!tt::try_vec_grow(pairs, (size_t)cItemProps)) return E_OUTOFMEMORY;
    for (LONG i = 0; i < cItemProps; i++) {
        LPWSTR nm = nullptr;
        ULONG id = 0;
        if (!tt_peek_copy(&nm, ppNames + i, sizeof(nm)) || !tt_peek_copy(&id, ppId + i, sizeof(id)))
            return E_INVALIDARG;
        std::u16string ws;
        if (!nm || !w4_read_wstr(nm, ws)) return E_INVALIDARG;
        pairs.emplace_back(tt_u16_to_utf8(ws), id);
    }
    tt::SysvScopedLock lk(g_wia_mu);
    WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
    if (!ctx) return E_INVALIDARG;
    for (auto &kv : pairs) {
        auto it = ctx->name_to_id.find(kv.first);
        if (it != ctx->name_to_id.end()) {
            it->second = kv.second;
        } else {
            if (!tt::try_hash_insert_probe(ctx->name_to_id)) return E_OUTOFMEMORY;
            ctx->name_to_id.emplace(std::move(kv.first), kv.second);
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_wiasSetPropChanged(ULONG propid, WIA_PROPERTY_CONTEXT_ *pContext, BOOL bChanged)
{
    WIA_PROPERTY_CONTEXT_ snap{};
    if (!pContext || !tt_peek_copy(&snap, pContext, sizeof(snap))) return E_INVALIDARG;
    if (snap.cProps == 0 || !snap.pProps || !snap.pChanged) return E_INVALIDARG;
    if (!tt_probe_read_array(snap.pProps, snap.cProps, sizeof(ULONG)) ||
        !tt_probe_write_array(snap.pChanged, snap.cProps, sizeof(BOOL)))
        return E_INVALIDARG;
    for (ULONG i = 0; i < snap.cProps; i++) {
        ULONG id = 0;
        if (!tt_peek_copy(&id, snap.pProps + i, sizeof(id))) return E_INVALIDARG;
        if (id == propid) {
            BOOL v = bChanged ? TRUE : FALSE;
            return tt_poke_copy(snap.pChanged + i, &v, sizeof(v)) ? S_OK : E_INVALIDARG;
        }
    }
    return S_FALSE;
}

static WINAPI HRESULT tt_wiasSetPropertyAttributes(BYTE *pWiasContext, LONG cPropSpec,
                                                   const WIA_PROPSPEC_ *pPropSpec, const ULONG *pulAccessFlags,
                                                   const WIA_PROPVARIANT_ *pPropVar)
{
    if (cPropSpec <= 0) return E_INVALIDARG;
    std::vector<WiaSnapSpec_> specs;
    std::vector<WiaSnapPv_> pvs;
    if (!wia_snap_specs(pPropSpec, (size_t)cPropSpec, specs) ||
        !tt_probe_read_array(pulAccessFlags, (size_t)cPropSpec, sizeof(ULONG)) ||
        (pPropVar && !wia_snap_pvs(pPropVar, (size_t)cPropSpec, pvs)))
        return E_INVALIDARG;
    std::vector<ULONG> flags;
    if (!tt::try_vec_grow(flags, (size_t)cPropSpec)) return E_OUTOFMEMORY;
    flags.resize((size_t)cPropSpec);
    if (!tt_peek_copy(flags.data(), pulAccessFlags, (size_t)cPropSpec * sizeof(ULONG))) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_wia_mu);
    WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
    if (!ctx) return E_INVALIDARG;
    for (LONG i = 0; i < cPropSpec; i++) {
        ULONG pid = 0;
        if (!wia_resolve_snap_locked(specs[(size_t)i], *ctx, &pid)) continue;
        WiaPropVal_ *pp = wia_get_or_add_prop_locked(*ctx, pid);
        if (!pp) return E_OUTOFMEMORY;
        WiaPropVal_ &p = *pp;
        p.access_flags = flags[(size_t)i];
        if (pPropVar) wia_store_prop_from_snap_locked(p, pvs[(size_t)i]);
    }
    return S_OK;
}

static WINAPI HRESULT tt_wiasSetValidFlag(BYTE *pWiasContext, ULONG propid, ULONG ulNom, ULONG ulValidBits)
{
    tt::SysvScopedLock lk(g_wia_mu);
    WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
    if (!ctx) return E_INVALIDARG;
    WiaPropVal_ *pp = wia_get_or_add_prop_locked(*ctx, propid);
    if (!pp) return E_OUTOFMEMORY;
    WiaPropVal_ &p = *pp;
    p.access_flags = (p.access_flags & ~(WIA_PROP_NONE_ | WIA_PROP_RANGE_ | WIA_PROP_LIST_)) | WIA_PROP_FLAG_;
    p.has_flag = true;
    p.fl_nom = ulNom;
    p.fl_valid = ulValidBits;
    if (p.vt == 0) { p.vt = 3; p.lval = (LONG)ulNom; }
    return S_OK;
}

static WINAPI HRESULT tt_wiasSetValidListFloat(BYTE *pWiasContext, ULONG propid, ULONG ulCount,
                                               FLOAT fNom, const FLOAT *pfValues)
{
    if (ulCount == 0 || !tt_probe_read_array(pfValues, ulCount, sizeof(FLOAT)))
        return E_INVALIDARG;
    std::vector<FLOAT> vals;
    if (!tt::try_vec_grow(vals, ulCount)) return E_OUTOFMEMORY;
    vals.resize(ulCount);
    if (!tt_peek_copy(vals.data(), pfValues, (size_t)ulCount * sizeof(FLOAT))) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_wia_mu);
    WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
    if (!ctx) return E_INVALIDARG;
    WiaPropVal_ *pp = wia_get_or_add_prop_locked(*ctx, propid);
    if (!pp) return E_OUTOFMEMORY;
    WiaPropVal_ &p = *pp;
    p.access_flags = (p.access_flags & ~(WIA_PROP_NONE_ | WIA_PROP_RANGE_ | WIA_PROP_FLAG_)) | WIA_PROP_LIST_;
    p.list_f = std::move(vals);
    p.r_fnom = fNom;
    if (p.vt == 0) { p.vt = 4; p.fval = fNom; }
    return S_OK;
}

static WINAPI HRESULT tt_wiasSetValidListGuid(BYTE *pWiasContext, ULONG propid, ULONG ulCount,
                                              GUID guidNom, const GUID *pguidValues)
{
    if (ulCount == 0 || !tt_probe_read_array(pguidValues, ulCount, sizeof(GUID)))
        return E_INVALIDARG;
    std::vector<GUID> vals;
    if (!tt::try_vec_grow(vals, ulCount)) return E_OUTOFMEMORY;
    vals.resize(ulCount);
    if (!tt_peek_copy(vals.data(), pguidValues, (size_t)ulCount * sizeof(GUID))) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_wia_mu);
    WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
    if (!ctx) return E_INVALIDARG;
    WiaPropVal_ *pp = wia_get_or_add_prop_locked(*ctx, propid);
    if (!pp) return E_OUTOFMEMORY;
    WiaPropVal_ &p = *pp;
    p.access_flags = (p.access_flags & ~(WIA_PROP_NONE_ | WIA_PROP_RANGE_ | WIA_PROP_FLAG_)) | WIA_PROP_LIST_;
    p.list_g = std::move(vals);
    if (p.vt == 0) { p.vt = 72; p.gval = guidNom; }
    return S_OK;
}

static WINAPI HRESULT tt_wiasSetValidListLong(BYTE *pWiasContext, ULONG propid, ULONG ulCount,
                                              LONG lNom, const LONG *plValues)
{
    if (ulCount == 0 || !tt_probe_read_array(plValues, ulCount, sizeof(LONG)))
        return E_INVALIDARG;
    std::vector<LONG> vals;
    if (!tt::try_vec_grow(vals, ulCount)) return E_OUTOFMEMORY;
    vals.resize(ulCount);
    if (!tt_peek_copy(vals.data(), plValues, (size_t)ulCount * sizeof(LONG))) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_wia_mu);
    WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
    if (!ctx) return E_INVALIDARG;
    WiaPropVal_ *pp = wia_get_or_add_prop_locked(*ctx, propid);
    if (!pp) return E_OUTOFMEMORY;
    WiaPropVal_ &p = *pp;
    p.access_flags = (p.access_flags & ~(WIA_PROP_NONE_ | WIA_PROP_RANGE_ | WIA_PROP_FLAG_)) | WIA_PROP_LIST_;
    p.list_l = std::move(vals);
    p.r_lnom = lNom;
    if (p.vt == 0) { p.vt = 3; p.lval = lNom; }
    return S_OK;
}

static WINAPI HRESULT tt_wiasSetValidListStr(BYTE *pWiasContext, ULONG propid, ULONG ulCount,
                                             BSTR bstrNom, const BSTR *pbstrValues)
{
    if (ulCount == 0 || !tt_probe_read_array(pbstrValues, ulCount, sizeof(BSTR)))
        return E_INVALIDARG;
    std::u16string nom;
    if (bstrNom && !w4_read_wstr(bstrNom, nom)) return E_INVALIDARG;
    std::vector<std::u16string> vals;
    if (!tt::try_vec_grow(vals, ulCount)) return E_OUTOFMEMORY;
    for (ULONG i = 0; i < ulCount; i++) {
        BSTR bs = nullptr;
        if (!tt_peek_copy(&bs, pbstrValues + i, sizeof(bs))) return E_INVALIDARG;
        std::u16string s;
        if (!bs || !w4_read_wstr(bs, s)) return E_INVALIDARG;
        vals.push_back(std::move(s));
    }
    tt::SysvScopedLock lk(g_wia_mu);
    WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
    if (!ctx) return E_INVALIDARG;
    WiaPropVal_ *pp = wia_get_or_add_prop_locked(*ctx, propid);
    if (!pp) return E_OUTOFMEMORY;
    WiaPropVal_ &p = *pp;
    p.access_flags = (p.access_flags & ~(WIA_PROP_NONE_ | WIA_PROP_RANGE_ | WIA_PROP_FLAG_)) | WIA_PROP_LIST_;
    p.list_s = std::move(vals);
    if (p.vt == 0) { p.vt = 8; p.sval = std::move(nom); }
    return S_OK;
}

static WINAPI HRESULT tt_wiasSetValidRangeFloat(BYTE *pWiasContext, ULONG propid, FLOAT fMin,
                                                FLOAT fNom, FLOAT fMax, FLOAT fStep)
{
    if (fMin > fMax || fNom < fMin || fNom > fMax) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_wia_mu);
    WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
    if (!ctx) return E_INVALIDARG;
    WiaPropVal_ *pp = wia_get_or_add_prop_locked(*ctx, propid);
    if (!pp) return E_OUTOFMEMORY;
    WiaPropVal_ &p = *pp;
    p.access_flags = (p.access_flags & ~(WIA_PROP_NONE_ | WIA_PROP_LIST_ | WIA_PROP_FLAG_)) | WIA_PROP_RANGE_;
    p.has_range_f = true;
    p.r_fmin = fMin; p.r_fnom = fNom; p.r_fmax = fMax; p.r_fstep = fStep;
    if (p.vt == 0) { p.vt = 4; p.fval = fNom; }
    return S_OK;
}

static WINAPI HRESULT tt_wiasSetValidRangeLong(BYTE *pWiasContext, ULONG propid, LONG lMin,
                                               LONG lNom, LONG lMax, LONG lStep)
{
    if (lMin > lMax || lNom < lMin || lNom > lMax || lStep <= 0) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_wia_mu);
    WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
    if (!ctx) return E_INVALIDARG;
    WiaPropVal_ *pp = wia_get_or_add_prop_locked(*ctx, propid);
    if (!pp) return E_OUTOFMEMORY;
    WiaPropVal_ &p = *pp;
    p.access_flags = (p.access_flags & ~(WIA_PROP_NONE_ | WIA_PROP_LIST_ | WIA_PROP_FLAG_)) | WIA_PROP_RANGE_;
    p.has_range_l = true;
    p.r_lmin = lMin; p.r_lnom = lNom; p.r_lmax = lMax; p.r_lstep = lStep;
    if (p.vt == 0) { p.vt = 3; p.lval = lNom; }
    return S_OK;
}

static WINAPI HRESULT tt_wiasUpdateScanRect(BYTE *pWiasContext, WIA_PROPERTY_CONTEXT_ *pContext,
                                            LONG lWidth, LONG lHeight)
{
    if (lWidth <= 0 || lHeight <= 0 || !tt_probe_read_obj(pContext)) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_wia_mu);
    WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
    if (!ctx) return E_INVALIDARG;
    auto clamp = [](LONG v, LONG lo, LONG hi) { return v < lo ? lo : (v > hi ? hi : v); };
    auto get_lval = [&](ULONG pid) -> LONG {
        auto it = ctx->props.find(pid);
        return it != ctx->props.end() ? it->second.lval : 0;
    };
    LONG xpos = clamp(get_lval(WIA_IPS_XPOS_), 0, lWidth - 1);
    LONG ypos = clamp(get_lval(WIA_IPS_YPOS_), 0, lHeight - 1);
    LONG xext = get_lval(WIA_IPS_XEXTENT_);
    LONG yext = get_lval(WIA_IPS_YEXTENT_);
    if (xext <= 0 || xext > lWidth - xpos) xext = lWidth - xpos;
    if (yext <= 0 || yext > lHeight - ypos) yext = lHeight - ypos;
    const ULONG pids[6] = {
        WIA_IPS_XPOS_, WIA_IPS_YPOS_, WIA_IPS_XEXTENT_, WIA_IPS_YEXTENT_,
        WIA_IPA_PIXELS_PER_LINE_, WIA_IPA_NUMBER_OF_LINES_
    };
    const LONG vals[6] = { xpos, ypos, xext, yext, xext, yext };
    size_t missing = 0;
    for (ULONG pid : pids) {
        if (ctx->props.find(pid) == ctx->props.end()) missing++;
    }
    if (missing > 0) {
        size_t per = 0, need = 0, next_all = 0;
        if (__builtin_add_overflow(sizeof(decltype(ctx->props)::value_type), (size_t)64u, &per) ||
            __builtin_mul_overflow(missing, per, &need) ||
            __builtin_add_overflow(ctx->props.size(), missing, &next_all))
            return E_OUTOFMEMORY;
        size_t bc = ctx->props.bucket_count();
        if (next_all >= bc) {
            size_t rbc = bc < 16u ? 16u : bc;
            if (next_all > rbc) rbc = next_all;
            size_t rb = 0;
            if (__builtin_mul_overflow(rbc, (size_t)(3u * sizeof(void *)), &rb) ||
                __builtin_add_overflow(need, rb, &need))
                return E_OUTOFMEMORY;
        }
        if (!tt::try_alloc_probe(need)) return E_OUTOFMEMORY;
    }
    for (size_t i = 0; i < 6; ++i) {
        auto it = ctx->props.find(pids[i]);
        if (it == ctx->props.end()) it = ctx->props.emplace(pids[i], WiaPropVal_{}).first;
        it->second.vt = 3;
        it->second.lval = vals[i];
    }
    return S_OK;
}

static WINAPI HRESULT tt_wiasUpdateValidFormat(BYTE *pWiasContext, WIA_PROPERTY_CONTEXT_ *pContext,
                                               void *pIWiaMiniDrv)
{
    (void)pIWiaMiniDrv;
    if (!tt_probe_read_obj(pContext)) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_wia_mu);
    WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
    if (!ctx) return E_INVALIDARG;
    auto it = ctx->props.find(WIA_IPA_TYMED_);
    if (it != ctx->props.end() && it->second.lval == 0) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_wiasValidateItemProperties(BYTE *pWiasContext, ULONG nPropSpec,
                                                    const WIA_PROPSPEC_ *pPropSpec)
{
    if (nPropSpec == 0) return E_INVALIDARG;
    std::vector<WiaSnapSpec_> specs;
    if (!wia_snap_specs(pPropSpec, nPropSpec, specs)) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_wia_mu);
    WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
    if (!ctx) return E_INVALIDARG;
    for (ULONG i = 0; i < nPropSpec; i++) {
        ULONG pid = 0;
        if (!wia_resolve_snap_locked(specs[i], *ctx, &pid)) continue;
        auto it = ctx->props.find(pid);
        if (it == ctx->props.end()) continue;
        const WiaPropVal_ &p = it->second;
        if ((p.access_flags & WIA_PROP_RANGE_) && p.has_range_l && p.vt == 3) {
            if (p.lval < p.r_lmin || p.lval > p.r_lmax) return E_INVALIDARG;
        }
        if ((p.access_flags & WIA_PROP_RANGE_) && p.has_range_f && p.vt == 4) {
            if (p.fval < p.r_fmin || p.fval > p.r_fmax) return E_INVALIDARG;
        }
        if ((p.access_flags & WIA_PROP_FLAG_) && p.has_flag && p.vt == 3) {
            if (((ULONG)p.lval & ~p.fl_valid) != 0u) return E_INVALIDARG;
        }
        if ((p.access_flags & WIA_PROP_LIST_) && !p.list_l.empty() && p.vt == 3) {
            if (std::find(p.list_l.begin(), p.list_l.end(), p.lval) == p.list_l.end()) return E_INVALIDARG;
        }
    }
    return S_OK;
}

static HRESULT wia_write_mdtc_file_impl(MINIDRV_TRANSFER_CONTEXT_ *pmdtc)
{
    MINIDRV_TRANSFER_CONTEXT_ tc{};
    if (!pmdtc || !tt_peek_copy(&tc, pmdtc, sizeof(tc))) return E_INVALIDARG;
    if (!tc.hFile || (HANDLE)tc.hFile == INVALID_HANDLE_VALUE) return E_INVALIDARG;
    if (tc.lItemSize < 0) return E_INVALIDARG;
    if (tc.lItemSize == 0) return S_OK;
    if (!tc.pTransferBuffer || !tt_mem_readable(tc.pTransferBuffer, (size_t)tc.lItemSize)) return E_INVALIDARG;
    typedef BOOL (WINAPI *wf_t)(HANDLE, const void *, DWORD, DWORD *, void *);
    auto wf = W4_API("kernel32", "WriteFile", wf_t);
    if (!wf) return E_FAIL;
    size_t off = 0, total = (size_t)tc.lItemSize;
    while (off < total) {
        DWORD written = 0;
        if (!wf((HANDLE)tc.hFile, tc.pTransferBuffer + off, (DWORD)(total - off), &written, nullptr))
            return (HRESULT)(0x80070000u | (tt_get_last_error() & 0xFFFFu));
        if (written == 0) return E_FAIL;
        off += written;
    }
    return S_OK;
}

static WINAPI HRESULT tt_wiasWriteBufToFile(LONG lFlags, MINIDRV_TRANSFER_CONTEXT_ *pmdtc)
{
    (void)lFlags;
    return wia_write_mdtc_file_impl(pmdtc);
}

static WINAPI HRESULT tt_wiasWriteMultiple(BYTE *pWiasContext, ULONG ulCount, const WIA_PROPSPEC_ *ps,
                                           const WIA_PROPVARIANT_ *pv)
{
    if (ulCount == 0) return E_INVALIDARG;
    std::vector<WiaSnapSpec_> specs;
    std::vector<WiaSnapPv_> pvs;
    if (!wia_snap_specs(ps, ulCount, specs) || !wia_snap_pvs(pv, ulCount, pvs))
        return E_INVALIDARG;
    tt::SysvScopedLock lk(g_wia_mu);
    WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
    if (!ctx) return E_INVALIDARG;
    for (ULONG i = 0; i < ulCount; i++) {
        ULONG pid = 0;
        if (!wia_resolve_snap_locked(specs[i], *ctx, &pid)) return E_INVALIDARG;
        wia_store_prop_from_snap_locked(ctx->props[pid], pvs[i]);
    }
    return S_OK;
}

static WINAPI HRESULT tt_wiasWritePageBufToFile(MINIDRV_TRANSFER_CONTEXT_ *pmdtc)
{
    return wia_write_mdtc_file_impl(pmdtc);
}

static WINAPI HRESULT tt_wiasWritePageBufToStream(MINIDRV_TRANSFER_CONTEXT_ *pmdtc, IStream_w4 *pStream)
{
    MINIDRV_TRANSFER_CONTEXT_ tc{};
    if (!pmdtc || !tt_peek_copy(&tc, pmdtc, sizeof(tc)) || !tt_probe_com_slots(pStream, {4}, false)) return E_INVALIDARG;
    if (tc.lItemSize < 0) return E_INVALIDARG;
    if (tc.lItemSize == 0) return S_OK;
    if (!tc.pTransferBuffer || !tt_mem_readable(tc.pTransferBuffer, (size_t)tc.lItemSize)) return E_INVALIDARG;
    return tt_istream_write_exact(pStream, tc.pTransferBuffer, (size_t)tc.lItemSize, nullptr, E_FAIL, true);
}

static WINAPI HRESULT tt_wiasWritePropBin(BYTE *pWiasContext, ULONG propid, LONG cbVal, const BYTE *pbVal)
{
    if (cbVal < 0) return E_INVALIDARG;
    if (cbVal > 0 && (!pbVal || !tt_mem_readable(pbVal, (size_t)cbVal))) return E_INVALIDARG;
    std::vector<BYTE> copy;
    if (cbVal > 0) {
        if (!tt::try_vec_grow(copy, (size_t)cbVal)) return E_OUTOFMEMORY;
        copy.resize((size_t)cbVal);
        if (!tt_peek_copy(copy.data(), pbVal, (size_t)cbVal)) return E_INVALIDARG;
    }
    tt::SysvScopedLock lk(g_wia_mu);
    WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
    if (!ctx) return E_INVALIDARG;
    auto pit = ctx->props.find(propid);
    if (pit == ctx->props.end()) {
        if (!tt::try_hash_insert_probe(ctx->props)) return E_OUTOFMEMORY;
        pit = ctx->props.emplace(propid, WiaPropVal_{}).first;
    }
    WiaPropVal_ &p = pit->second;
    if (p.vt != 0) { p.has_old = true; p.old_bval = std::move(p.bval); }
    p.vt = (WORD)(0x1000u | 17u);
    p.bval = std::move(copy);
    return S_OK;
}

static WINAPI HRESULT tt_wiasWritePropFloat(BYTE *pWiasContext, ULONG propid, FLOAT fVal)
{
    tt::SysvScopedLock lk(g_wia_mu);
    WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
    if (!ctx) return E_INVALIDARG;
    auto pit = ctx->props.find(propid);
    if (pit == ctx->props.end()) {
        if (!tt::try_hash_insert_probe(ctx->props)) return E_OUTOFMEMORY;
        pit = ctx->props.emplace(propid, WiaPropVal_{}).first;
    }
    WiaPropVal_ &p = pit->second;
    if (p.vt != 0) { p.has_old = true; p.old_fval = p.fval; }
    p.vt = 4;
    p.fval = fVal;
    return S_OK;
}

static WINAPI HRESULT tt_wiasWritePropGuid(BYTE *pWiasContext, ULONG propid, GUID guidVal)
{
    tt::SysvScopedLock lk(g_wia_mu);
    WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
    if (!ctx) return E_INVALIDARG;
    auto pit = ctx->props.find(propid);
    if (pit == ctx->props.end()) {
        if (!tt::try_hash_insert_probe(ctx->props)) return E_OUTOFMEMORY;
        pit = ctx->props.emplace(propid, WiaPropVal_{}).first;
    }
    WiaPropVal_ &p = pit->second;
    if (p.vt != 0) { p.has_old = true; p.old_gval = p.gval; }
    p.vt = 72;
    p.gval = guidVal;
    return S_OK;
}

static WINAPI HRESULT tt_wiasWritePropLong(BYTE *pWiasContext, ULONG propid, LONG lVal)
{
    tt::SysvScopedLock lk(g_wia_mu);
    WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
    if (!ctx) return E_INVALIDARG;
    auto pit = ctx->props.find(propid);
    if (pit == ctx->props.end()) {
        if (!tt::try_hash_insert_probe(ctx->props)) return E_OUTOFMEMORY;
        pit = ctx->props.emplace(propid, WiaPropVal_{}).first;
    }
    WiaPropVal_ &p = pit->second;
    if (p.vt != 0) { p.has_old = true; p.old_lval = p.lval; }
    p.vt = 3;
    p.lval = lVal;
    return S_OK;
}

static WINAPI HRESULT tt_wiasWritePropStr(BYTE *pWiasContext, ULONG propid, BSTR bstr)
{
    std::u16string s;
    if (bstr && !w4_read_wstr(bstr, s)) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_wia_mu);
    WiaItemCtx_ *ctx = wia_lookup_locked(pWiasContext);
    if (!ctx) return E_INVALIDARG;
    auto pit = ctx->props.find(propid);
    if (pit == ctx->props.end()) {
        if (!tt::try_hash_insert_probe(ctx->props)) return E_OUTOFMEMORY;
        pit = ctx->props.emplace(propid, WiaPropVal_{}).first;
    }
    WiaPropVal_ &p = pit->second;
    if (p.vt != 0) { p.has_old = true; p.old_sval = std::move(p.sval); }
    p.vt = 8;
    p.sval = std::move(s);
    return S_OK;
}

} // extern "C"

/* ==========================================================================
 * 3. ATMLIB (74 exports) — Adobe Type Manager Type 1 / OpenType Font API
 * ========================================================================== */

namespace tt_p4_tail_w4 {

static constexpr int ATM_NOERR_       = 0;
static constexpr int ATM_INVALIDFONT_ = -1;
static constexpr int ATM_BADPARM_     = -11;

struct AtmFontEntry_ {
    std::string menu_name;
    std::string ps_name;
    std::string pfm_path;
    std::string pfb_path;
    std::string mm_path;
    int style = 0;
    DWORD flags = 0;
    bool is_mm = false;
};

struct AtmDcState_ {
    std::string menu_name;
    std::string ps_name;
    HGDIOBJ obj = nullptr;
    HGDIOBJ cur_font = nullptr;
    uint64_t seq = 0;
    int encoding = 0;
};

static pthread_mutex_t g_atm_mu = PTHREAD_MUTEX_INITIALIZER;
static std::vector<AtmFontEntry_> g_atm_fonts;
static std::unordered_map<std::string, std::string> g_atm_substs;
static std::unordered_map<uintptr_t, AtmDcState_> g_atm_dcs;
static uint64_t g_atm_dc_seq = 0;
static size_t g_atm_prune_ops = 0;
static size_t g_atm_prune_every = 64u;
static int g_atm_change_depth = 0;
static DWORD g_atm_flags = 0;
static uint32_t g_atm_force_count = 0;

static bool atm_dc_live(HDC hDC)
{
    if (!hDC) return false;
    typedef DWORD (WINAPI *got_t)(HGDIOBJ);
    auto got = W4_API("gdi32", "GetObjectType", got_t);
    if (!got) return true;
    DWORD saved = tt_get_last_error();
    DWORD t = got(hDC);
    tt_set_last_error(saved);
    return t == 3u /* OBJ_DC */ || t == 10u /* OBJ_MEMDC */ ||
           t == 4u /* OBJ_METADC */ || t == 12u /* OBJ_ENHMETADC */;
}

static HGDIOBJ atm_dc_cur_font(HDC hDC)
{
    if (!hDC) return nullptr;
    typedef HGDIOBJ (WINAPI *gco_t)(HDC, UINT);
    auto gco = W4_API("gdi32", "GetCurrentObject", gco_t);
    if (!gco) return nullptr;
    DWORD saved = tt_get_last_error();
    HGDIOBJ f = gco(hDC, 6u /* OBJ_FONT */);
    tt_set_last_error(saved);
    return f;
}

static void atm_prune_dead_dcs()
{
    std::vector<std::pair<uintptr_t, uint64_t>> snap;
    {
        tt::SysvScopedLock lk(g_atm_mu);
        if (g_atm_dcs.empty()) {
            g_atm_prune_ops = 0;
            g_atm_prune_every = 64u;
            return;
        }
        if (!tt::try_vec_grow(snap, g_atm_dcs.size())) return;
        for (const auto &kv : g_atm_dcs) snap.emplace_back(kv.first, kv.second.seq);
    }
    std::vector<std::pair<uintptr_t, uint64_t>> dead;
    for (const auto &item : snap) {
        if (!atm_dc_live((HDC)item.first)) {
            size_t want = 0;
            if (!tt::checked_add(dead.size(), (size_t)1u, &want) || !tt::try_vec_grow(dead, want)) break;
            dead.push_back(item);
        }
    }
    tt::SysvScopedLock lk(g_atm_mu);
    for (const auto &item : dead) {
        auto it = g_atm_dcs.find(item.first);
        if (it != g_atm_dcs.end() && it->second.seq == item.second) g_atm_dcs.erase(it);
    }
    g_atm_prune_ops = 0;
    g_atm_prune_every = g_atm_dcs.size() > 64u ? g_atm_dcs.size() : 64u;
}

static std::string atm_basename_no_ext(const std::string &path)
{
    size_t slash = path.find_last_of("\\/");
    std::string base = (slash == std::string::npos) ? path : path.substr(slash + 1u);
    size_t dot = base.find_last_of('.');
    if (dot != std::string::npos && dot > 0) base.resize(dot);
    return base;
}

static std::string atm_make_ps_name(const std::string &menu)
{
    std::string out;
    out.reserve(menu.size());
    for (char c : menu) {
        if (c != ' ' && c != '\t') out.push_back(c);
    }
    return out.empty() ? std::string("UnknownFont") : out;
}

static std::string atm_dc_menu_name(HDC hDC)
{
    if (!hDC) return {};
    if (!atm_dc_live(hDC)) {
        tt::SysvScopedLock lk(g_atm_mu);
        g_atm_dcs.erase((uintptr_t)hDC);
        return {};
    }
    HGDIOBJ cur_font = atm_dc_cur_font(hDC);
    {
        tt::SysvScopedLock lk(g_atm_mu);
        auto it = g_atm_dcs.find((uintptr_t)hDC);
        if (it != g_atm_dcs.end()) {
            if (it->second.cur_font && cur_font && it->second.cur_font != cur_font) {
                g_atm_dcs.erase(it);
            } else if (!it->second.menu_name.empty()) {
                return it->second.menu_name;
            }
        }
    }
    if (hDC) {
        typedef int (WINAPI *gtfw_t)(HDC, int, LPWSTR);
        auto gtfw = W4_API("gdi32", "GetTextFaceW", gtfw_t);
        if (gtfw) {
            WCHAR face[128] = {0};
            if (gtfw(hDC, 128, face) > 0 && face[0]) {
                face[127] = 0;
                return tt_u16_to_utf8(reinterpret_cast<const char16_t *>(face));
            }
        }
    }
    return {};
}

static int atm_add_font_impl(const std::string &pfm, const std::string &pfb,
                             const std::string &mm, int style, DWORD flags, bool is_mm)
{
    if (pfm.empty() && pfb.empty()) return ATM_BADPARM_;
    std::string menu = atm_basename_no_ext(!pfm.empty() ? pfm : pfb);
    if (menu.empty()) return ATM_BADPARM_;
    std::string ps = atm_make_ps_name(menu);
    AtmFontEntry_ ne;
    ne.menu_name = std::move(menu);
    ne.ps_name = std::move(ps);
    ne.pfm_path = pfm;
    ne.pfb_path = pfb;
    ne.mm_path = mm;
    ne.style = style;
    ne.flags = flags;
    ne.is_mm = is_mm;
    tt::SysvScopedLock lk(g_atm_mu);
    for (auto &e : g_atm_fonts) {
        if (tt_ascii_strcasecmp(e.menu_name.c_str(), ne.menu_name.c_str()) == 0 && e.style == style) {
            e.pfm_path = std::move(ne.pfm_path);
            e.pfb_path = std::move(ne.pfb_path);
            e.mm_path = std::move(ne.mm_path);
            e.flags = flags;
            e.is_mm = is_mm;
            return ATM_NOERR_;
        }
    }
    if (!tt::try_vec_grow(g_atm_fonts, g_atm_fonts.size() + 1u)) return ATM_BADPARM_;
    g_atm_fonts.push_back(std::move(ne));
    return ATM_NOERR_;
}

static int atm_remove_font_impl(const std::string &menu, int style)
{
    if (menu.empty()) return ATM_BADPARM_;
    tt::SysvScopedLock lk(g_atm_mu);
    for (auto it = g_atm_fonts.begin(); it != g_atm_fonts.end(); ++it) {
        if ((tt_ascii_strcasecmp(it->menu_name.c_str(), menu.c_str()) == 0 ||
             tt_ascii_strcasecmp(it->pfm_path.c_str(), menu.c_str()) == 0 ||
             tt_ascii_strcasecmp(it->pfb_path.c_str(), menu.c_str()) == 0) &&
            (style < 0 || it->style == style)) {
            g_atm_fonts.erase(it);
            return ATM_NOERR_;
        }
    }
    return ATM_INVALIDFONT_;
}

static bool atm_font_exists(const std::string &menu, int style)
{
    tt::SysvScopedLock lk(g_atm_mu);
    for (const auto &e : g_atm_fonts) {
        if (tt_ascii_strcasecmp(e.menu_name.c_str(), menu.c_str()) == 0 && (style < 0 || e.style == style))
            return true;
    }
    return false;
}

static int atm_make_pfm_impl(const std::string &afm, const std::string &pfm, const std::string &pfb)
{
    if (afm.empty() || pfm.empty()) return ATM_BADPARM_;
    (void)pfb;
    std::u16string wpfm = tt_utf8_to_u16(pfm.c_str(), pfm.size());
    BYTE hdr[117];
    memset(hdr, 0, sizeof(hdr));
    hdr[0] = 0x00; hdr[1] = 0x01; /* dfVersion 0x0100 */
    uint32_t sz = sizeof(hdr);
    memcpy(hdr + 2, &sz, 4);
    const DWORD e = tt_save_file((LPCWSTR)wpfm.c_str(), hdr, sizeof hdr, 0, true);
    return !e ? ATM_NOERR_ : e == 112 /* ERROR_DISK_FULL */ ? ATM_BADPARM_ : ATM_INVALIDFONT_;
}

static int atm_font_status_u8(const std::string &menu, int nStyle, const std::string &pfm, const std::string &pfb)
{
    if (menu.empty() && pfm.empty() && pfb.empty()) return ATM_BADPARM_;
    tt::SysvScopedLock lk(g_atm_mu);
    for (const auto &e : g_atm_fonts) {
        if ((!menu.empty() && tt_ascii_strcasecmp(e.menu_name.c_str(), menu.c_str()) == 0) ||
            (!pfm.empty() && tt_ascii_strcasecmp(e.pfm_path.c_str(), pfm.c_str()) == 0) ||
            (!pfb.empty() && tt_ascii_strcasecmp(e.pfb_path.c_str(), pfb.c_str()) == 0)) {
            if (nStyle < 0 || e.style == nStyle) return 1; /* ATM_FONTSTATUS_LOADED */
        }
    }
    return 0; /* ATM_FONTSTATUS_NOTLOADED */
}

} // namespace tt_p4_tail_w4

extern "C" {

static WINAPI int tt_ATMAddFontA(LPCSTR lpMetricsFile, LPCSTR lpFontFile, int nFlag)
{
    std::string pfm, pfb;
    if (lpMetricsFile && !w4_read_astr(lpMetricsFile, pfm)) return ATM_BADPARM_;
    if (lpFontFile && !w4_read_astr(lpFontFile, pfb)) return ATM_BADPARM_;
    return atm_add_font_impl(w4_acp_to_u8(pfm), w4_acp_to_u8(pfb), {}, nFlag, 0, false);
}

static WINAPI int tt_ATMAddFont(LPCSTR lpMetricsFile, LPCSTR lpFontFile, int nFlag)
{
    return tt_ATMAddFontA(lpMetricsFile, lpFontFile, nFlag);
}

static WINAPI int tt_ATMAddFontW(LPCWSTR lpMetricsFile, LPCWSTR lpFontFile, int nFlag)
{
    std::u16string wpfm, wpfb;
    if (lpMetricsFile && !w4_read_wstr(lpMetricsFile, wpfm)) return ATM_BADPARM_;
    if (lpFontFile && !w4_read_wstr(lpFontFile, wpfb)) return ATM_BADPARM_;
    return atm_add_font_impl(tt_u16_to_utf8(wpfm), tt_u16_to_utf8(wpfb), {}, nFlag, 0, false);
}

static WINAPI int tt_ATMAddFontExA(LPCSTR lpMetricsFile, LPCSTR lpFontFile, LPCSTR lpMMFile, int nFlag, DWORD dwFlags)
{
    std::string pfm, pfb, mm;
    if (lpMetricsFile && !w4_read_astr(lpMetricsFile, pfm)) return ATM_BADPARM_;
    if (lpFontFile && !w4_read_astr(lpFontFile, pfb)) return ATM_BADPARM_;
    if (lpMMFile && !w4_read_astr(lpMMFile, mm)) return ATM_BADPARM_;
    std::string mm8 = w4_acp_to_u8(mm);
    return atm_add_font_impl(w4_acp_to_u8(pfm), w4_acp_to_u8(pfb), mm8, nFlag, dwFlags, !mm8.empty());
}

static WINAPI int tt_ATMAddFontEx(LPCSTR lpMetricsFile, LPCSTR lpFontFile, LPCSTR lpMMFile, int nFlag, DWORD dwFlags)
{
    return tt_ATMAddFontExA(lpMetricsFile, lpFontFile, lpMMFile, nFlag, dwFlags);
}

static WINAPI int tt_ATMAddFontExW(LPCWSTR lpMetricsFile, LPCWSTR lpFontFile, LPCWSTR lpMMFile, int nFlag, DWORD dwFlags)
{
    std::u16string wpfm, wpfb, wmm;
    if (lpMetricsFile && !w4_read_wstr(lpMetricsFile, wpfm)) return ATM_BADPARM_;
    if (lpFontFile && !w4_read_wstr(lpFontFile, wpfb)) return ATM_BADPARM_;
    if (lpMMFile && !w4_read_wstr(lpMMFile, wmm)) return ATM_BADPARM_;
    return atm_add_font_impl(tt_u16_to_utf8(wpfm), tt_u16_to_utf8(wpfb), tt_u16_to_utf8(wmm),
                             nFlag, dwFlags, !wmm.empty());
}

static WINAPI int tt_ATMRemoveFontA(LPCSTR lpMenuName, int nStyle)
{
    std::string menu;
    if (!w4_read_astr(lpMenuName, menu)) return ATM_BADPARM_;
    return atm_remove_font_impl(w4_acp_to_u8(menu), nStyle);
}

static WINAPI int tt_ATMRemoveFont(LPCSTR lpMenuName, int nStyle)
{
    return tt_ATMRemoveFontA(lpMenuName, nStyle);
}

static WINAPI int tt_ATMRemoveFontW(LPCWSTR lpMenuName, int nStyle)
{
    std::u16string wmenu;
    if (!w4_read_wstr(lpMenuName, wmenu)) return ATM_BADPARM_;
    return atm_remove_font_impl(tt_u16_to_utf8(wmenu), nStyle);
}

static WINAPI int tt_ATMInstallSubstFontA(LPCSTR lpMenuName, int nStyle, LPCSTR lpSubstMenuName, int nSubstStyle)
{
    (void)nStyle; (void)nSubstStyle;
    std::string menu, sub;
    if (!w4_read_astr(lpMenuName, menu) || menu.empty() ||
        !w4_read_astr(lpSubstMenuName, sub) || sub.empty())
        return ATM_BADPARM_;
    std::string k = w4_acp_to_u8(menu), v = w4_acp_to_u8(sub);
    tt::SysvScopedLock lk(g_atm_mu);
    auto it = g_atm_substs.find(k);
    if (it != g_atm_substs.end()) {
        it->second = std::move(v);
    } else {
        if (!tt::try_hash_insert_probe(g_atm_substs)) return ATM_BADPARM_;
        g_atm_substs.emplace(std::move(k), std::move(v));
    }
    return ATM_NOERR_;
}

static WINAPI int tt_ATMInstallSubstFontW(LPCWSTR lpMenuName, int nStyle, LPCWSTR lpSubstMenuName, int nSubstStyle)
{
    (void)nStyle; (void)nSubstStyle;
    std::u16string wm, ws;
    if (!w4_read_wstr(lpMenuName, wm) || wm.empty() ||
        !w4_read_wstr(lpSubstMenuName, ws) || ws.empty())
        return ATM_BADPARM_;
    std::string k = tt_u16_to_utf8(wm), v = tt_u16_to_utf8(ws);
    tt::SysvScopedLock lk(g_atm_mu);
    auto it = g_atm_substs.find(k);
    if (it != g_atm_substs.end()) {
        it->second = std::move(v);
    } else {
        if (!tt::try_hash_insert_probe(g_atm_substs)) return ATM_BADPARM_;
        g_atm_substs.emplace(std::move(k), std::move(v));
    }
    return ATM_NOERR_;
}

static WINAPI int tt_ATMRemoveSubstFontA(LPCSTR lpMenuName, int nStyle)
{
    (void)nStyle;
    std::string menu;
    if (!w4_read_astr(lpMenuName, menu) || menu.empty()) return ATM_BADPARM_;
    std::string k = w4_acp_to_u8(menu);
    tt::SysvScopedLock lk(g_atm_mu);
    return g_atm_substs.erase(k) ? ATM_NOERR_ : ATM_INVALIDFONT_;
}

static WINAPI int tt_ATMRemoveSubstFontW(LPCWSTR lpMenuName, int nStyle)
{
    (void)nStyle;
    std::u16string wm;
    if (!w4_read_wstr(lpMenuName, wm) || wm.empty()) return ATM_BADPARM_;
    std::string k = tt_u16_to_utf8(wm);
    tt::SysvScopedLock lk(g_atm_mu);
    return g_atm_substs.erase(k) ? ATM_NOERR_ : ATM_INVALIDFONT_;
}

static WINAPI BOOL tt_ATMBeginFontChange(void)
{
    tt::ScopedLock lk(g_atm_mu);
    g_atm_change_depth++;
    return TRUE;
}

static WINAPI BOOL tt_ATMEndFontChange(void)
{
    tt::ScopedLock lk(g_atm_mu);
    if (g_atm_change_depth > 0) g_atm_change_depth--;
    return TRUE;
}

static WINAPI BOOL tt_ATMForceFontChange(void)
{
    tt::ScopedLock lk(g_atm_mu);
    g_atm_force_count++;
    return TRUE;
}

static WINAPI int tt_ATMClient(DWORD dwFunc, void *lpParam)
{
    if (lpParam && !tt_mem_readable(lpParam, sizeof(DWORD))) return ATM_BADPARM_;
    if (dwFunc == 0u) return ATM_NOERR_;
    return ATM_NOERR_;
}

static WINAPI DWORD tt_ATMSetFlags(DWORD dwFlags)
{
    tt::ScopedLock lk(g_atm_mu);
    DWORD prev = g_atm_flags;
    g_atm_flags = dwFlags;
    return prev;
}

static WINAPI WORD tt_ATMGetVersion(void)
{
    /* Win11 26100 atmlib.dll returns 0x0105 (ATM 5.1, MAKEWORD(5, 1)). */
    return 0x0105u;
}

static WINAPI int tt_ATMGetVersionExA(LPSTR lpBuf, int nBufSize)
{
    if (nBufSize <= 0 || !w4_copy_out_a("4.1", lpBuf, (size_t)nBufSize)) return ATM_BADPARM_;
    return ATM_NOERR_;
}

static WINAPI int tt_ATMGetVersionEx(LPSTR lpBuf, int nBufSize)
{
    return tt_ATMGetVersionExA(lpBuf, nBufSize);
}

static WINAPI int tt_ATMGetVersionExW(LPWSTR lpBuf, int nBufSize)
{
    if (nBufSize <= 0 || !w4_copy_out_w(u"4.1", lpBuf, (size_t)nBufSize)) return ATM_BADPARM_;
    return ATM_NOERR_;
}

static WINAPI int tt_ATMGetBuildStrA(LPSTR lpBuf, int nBufSize)
{
    if (nBufSize <= 0 || !w4_copy_out_a("5.1 Build 250", lpBuf, (size_t)nBufSize)) return ATM_BADPARM_;
    return ATM_NOERR_;
}

static WINAPI int tt_ATMGetBuildStr(LPSTR lpBuf, int nBufSize)
{
    return tt_ATMGetBuildStrA(lpBuf, nBufSize);
}

static WINAPI int tt_ATMGetBuildStrW(LPWSTR lpBuf, int nBufSize)
{
    if (nBufSize <= 0 || !w4_copy_out_w(u"5.1 Build 250", lpBuf, (size_t)nBufSize)) return ATM_BADPARM_;
    return ATM_NOERR_;
}

static WINAPI int atm_enum_fonts_impl(void *lpEnumFunc, LPARAM lParam, bool wide, bool mm_only)
{
    if (!lpEnumFunc || !tt_code_callable(lpEnumFunc)) return ATM_BADPARM_;
    tt::CallRefs refs;
    auto *snap = new (std::nothrow) std::vector<AtmFontEntry_>();
    if (!snap) return ATM_BADPARM_;
    refs.hold(snap, [](void *p) { delete static_cast<std::vector<AtmFontEntry_> *>(p); });
    {
        tt::SysvScopedLock lk(g_atm_mu);
        size_t cnt = 0;
        for (const auto &e : g_atm_fonts) if (!mm_only || e.is_mm) cnt++;
        if (cnt > 0 && !tt::try_vec_grow(*snap, cnt)) return ATM_BADPARM_;
        for (const auto &e : g_atm_fonts) {
            if (!mm_only || e.is_mm) {
                AtmFontEntry_ c{};
                if (!tt::try_str_reserve(c.menu_name, e.menu_name.size()) ||
                    !tt::try_str_reserve(c.ps_name, e.ps_name.size()) ||
                    !tt::try_str_reserve(c.pfm_path, e.pfm_path.size()) ||
                    !tt::try_str_reserve(c.pfb_path, e.pfb_path.size()) ||
                    !tt::try_str_reserve(c.mm_path, e.mm_path.size()))
                    return ATM_BADPARM_;
                c.menu_name = e.menu_name;
                c.ps_name = e.ps_name;
                c.pfm_path = e.pfm_path;
                c.pfb_path = e.pfb_path;
                c.mm_path = e.mm_path;
                c.style = e.style;
                c.flags = e.flags;
                c.is_mm = e.is_mm;
                snap->push_back(std::move(c));
            }
        }
    }
    int count = 0;
    for (const auto &e : *snap) {
        int cont = 0;
        if (wide) {
            typedef int (WINAPI *cb_w_t)(LPCWSTR, int, LPARAM);
            WCHAR *gw = nullptr;
            {
                std::u16string w = tt_utf8_to_u16(e.menu_name.c_str(), e.menu_name.size());
                size_t bytes = (w.size() + 1) * sizeof(WCHAR);
                gw = static_cast<WCHAR *>(tt_heap_alloc(bytes, false));
                if (!gw) break;
                memcpy(gw, w.c_str(), bytes);
                refs.hold(gw, tt_heap_free);
            }
            { tt::AppCall app; cont = ((cb_w_t)lpEnumFunc)(gw, e.style, lParam); }
            refs.undo(gw);
        } else {
            typedef int (WINAPI *cb_a_t)(LPCSTR, int, LPARAM);
            char *ga = nullptr;
            {
                std::string a = w4_u8_to_acp(e.menu_name);
                size_t bytes = a.size() + 1;
                ga = static_cast<char *>(tt_heap_alloc(bytes, false));
                if (!ga) break;
                memcpy(ga, a.c_str(), bytes);
                refs.hold(ga, tt_heap_free);
            }
            { tt::AppCall app; cont = ((cb_a_t)lpEnumFunc)(ga, e.style, lParam); }
            refs.undo(ga);
        }
        count++;
        if (cont == 0) break;
    }
    return count;
}

static WINAPI int tt_ATMEnumFontsA(void *lpEnumFunc, LPARAM lParam)
{
    return atm_enum_fonts_impl(lpEnumFunc, lParam, false, false);
}

static WINAPI int tt_ATMEnumFonts(void *lpEnumFunc, LPARAM lParam)
{
    return atm_enum_fonts_impl(lpEnumFunc, lParam, false, false);
}

static WINAPI int tt_ATMEnumFontsW(void *lpEnumFunc, LPARAM lParam)
{
    return atm_enum_fonts_impl(lpEnumFunc, lParam, true, false);
}

static WINAPI int tt_ATMEnumMMFontsA(void *lpEnumFunc, LPARAM lParam)
{
    return atm_enum_fonts_impl(lpEnumFunc, lParam, false, true);
}

static WINAPI int tt_ATMEnumMMFonts(void *lpEnumFunc, LPARAM lParam)
{
    return atm_enum_fonts_impl(lpEnumFunc, lParam, false, true);
}

static WINAPI int tt_ATMEnumMMFontsW(void *lpEnumFunc, LPARAM lParam)
{
    return atm_enum_fonts_impl(lpEnumFunc, lParam, true, true);
}

static WINAPI int tt_ATMFontAvailableA(LPCSTR lpMenuName, int nStyle, int nItalic, int nWeight, int nPitchAndFamily)
{
    (void)nItalic; (void)nWeight; (void)nPitchAndFamily;
    std::string menu;
    if (!w4_read_astr(lpMenuName, menu) || menu.empty()) return ATM_BADPARM_;
    return atm_font_exists(w4_acp_to_u8(menu), nStyle) ? ATM_NOERR_ : ATM_INVALIDFONT_;
}

static WINAPI int tt_ATMFontAvailable(LPCSTR lpMenuName, int nStyle, int nItalic, int nWeight, int nPitchAndFamily)
{
    return tt_ATMFontAvailableA(lpMenuName, nStyle, nItalic, nWeight, nPitchAndFamily);
}

static WINAPI int tt_ATMFontAvailableW(LPCWSTR lpMenuName, int nStyle, int nItalic, int nWeight, int nPitchAndFamily)
{
    (void)nItalic; (void)nWeight; (void)nPitchAndFamily;
    std::u16string wm;
    if (!w4_read_wstr(lpMenuName, wm) || wm.empty()) return ATM_BADPARM_;
    return atm_font_exists(tt_u16_to_utf8(wm), nStyle) ? ATM_NOERR_ : ATM_INVALIDFONT_;
}

static WINAPI int tt_ATMFontStatusA(LPCSTR lpMenuName, int nStyle, LPCSTR lpMetricsFile, LPCSTR lpFontFile)
{
    std::string menu, pfm, pfb;
    if (lpMenuName && !w4_read_astr(lpMenuName, menu)) return ATM_BADPARM_;
    if (lpMetricsFile && !w4_read_astr(lpMetricsFile, pfm)) return ATM_BADPARM_;
    if (lpFontFile && !w4_read_astr(lpFontFile, pfb)) return ATM_BADPARM_;
    return atm_font_status_u8(w4_acp_to_u8(menu), nStyle, w4_acp_to_u8(pfm), w4_acp_to_u8(pfb));
}

static WINAPI int tt_ATMFontStatus(LPCSTR lpMenuName, int nStyle, LPCSTR lpMetricsFile, LPCSTR lpFontFile)
{
    return tt_ATMFontStatusA(lpMenuName, nStyle, lpMetricsFile, lpFontFile);
}

static WINAPI int tt_ATMFontStatusW(LPCWSTR lpMenuName, int nStyle, LPCWSTR lpMetricsFile, LPCWSTR lpFontFile)
{
    std::u16string wm, wpfm, wpfb;
    if (lpMenuName && !w4_read_wstr(lpMenuName, wm)) return ATM_BADPARM_;
    if (lpMetricsFile && !w4_read_wstr(lpMetricsFile, wpfm)) return ATM_BADPARM_;
    if (lpFontFile && !w4_read_wstr(lpFontFile, wpfb)) return ATM_BADPARM_;
    return atm_font_status_u8(tt_u16_to_utf8(wm), nStyle, tt_u16_to_utf8(wpfm), tt_u16_to_utf8(wpfb));
}

static WINAPI int tt_ATMFontSelected(HDC hDC)
{
    if (!hDC) return 0;
    if (!atm_dc_live(hDC)) {
        tt::SysvScopedLock lk(g_atm_mu);
        g_atm_dcs.erase((uintptr_t)hDC);
        return 0;
    }
    HGDIOBJ cur_font = atm_dc_cur_font(hDC);
    tt::SysvScopedLock lk(g_atm_mu);
    auto it = g_atm_dcs.find((uintptr_t)hDC);
    if (it == g_atm_dcs.end()) return 0;
    if (it->second.cur_font && cur_font && it->second.cur_font != cur_font) {
        g_atm_dcs.erase(it);
        return 0;
    }
    return it->second.obj != nullptr ? 1 : 0;
}

static WINAPI HGDIOBJ tt_ATMSelectObject(HDC hDC, HGDIOBJ hObj, DWORD dwFlags)
{
    (void)dwFlags;
    if (!hDC) return nullptr;
    if (!atm_dc_live(hDC)) {
        tt::SysvScopedLock lk(g_atm_mu);
        g_atm_dcs.erase((uintptr_t)hDC);
        return nullptr;
    }
    HGDIOBJ prev = nullptr;
    if (hObj) {
        typedef HGDIOBJ (WINAPI *sel_t)(HDC, HGDIOBJ);
        auto sel = W4_API("gdi32", "SelectObject", sel_t);
        if (sel) prev = sel(hDC, hObj);
    }
    HGDIOBJ cur_font = (hObj && prev) ? atm_dc_cur_font(hDC) : nullptr;
    std::string face;
    typedef int (WINAPI *gtfw_t)(HDC, int, LPWSTR);
    auto gtfw = W4_API("gdi32", "GetTextFaceW", gtfw_t);
    if (gtfw) {
        WCHAR buf[128] = {0};
        if (gtfw(hDC, 128, buf) > 0 && buf[0]) {
            buf[127] = 0;
            face = tt_u16_to_utf8(reinterpret_cast<const char16_t *>(buf));
        }
    }
    HGDIOBJ old = nullptr;
    bool do_prune = false;
    {
        tt::SysvScopedLock lk(g_atm_mu);
        AtmDcState_ &st = g_atm_dcs[(uintptr_t)hDC];
        old = st.obj;
        st.obj = hObj;
        st.cur_font = cur_font;
        st.seq = ++g_atm_dc_seq;
        if (!face.empty()) {
            st.menu_name = face;
            st.ps_name = atm_make_ps_name(face);
        }
        if (++g_atm_prune_ops >= g_atm_prune_every) { g_atm_prune_ops = 0; do_prune = true; }
    }
    if (do_prune) atm_prune_dead_dcs();
    return prev ? prev : old;
}

static WINAPI int tt_ATMSelectEncoding(HDC hDC, int nEncoding)
{
    if (!hDC || nEncoding < 0 || nEncoding > 4) return ATM_BADPARM_;
    if (!atm_dc_live(hDC)) {
        tt::SysvScopedLock lk(g_atm_mu);
        g_atm_dcs.erase((uintptr_t)hDC);
        return ATM_BADPARM_;
    }
    bool do_prune = false;
    {
        tt::SysvScopedLock lk(g_atm_mu);
        AtmDcState_ &st = g_atm_dcs[(uintptr_t)hDC];
        st.encoding = nEncoding;
        st.seq = ++g_atm_dc_seq;
        if (++g_atm_prune_ops >= g_atm_prune_every) { g_atm_prune_ops = 0; do_prune = true; }
    }
    if (do_prune) atm_prune_dead_dcs();
    return ATM_NOERR_;
}

static WINAPI TT_NOSP int tt_ATMGetFontBBox(HDC hDC, int32_t *lpBBox)
{
    static const int32_t kBox[4] = { -200, -250, 1000, 900 };
    if (!hDC || !lpBBox || !tt_probe_poke_copy(lpBBox, kBox, sizeof(kBox))) return ATM_BADPARM_;
    return ATM_NOERR_;
}

static WINAPI int tt_ATMGetFontInfoA(HDC hDC, void *lpFontInfo, int nSize)
{
    if (!hDC || !lpFontInfo || nSize <= 0 || !tt_poke_zero(lpFontInfo, (size_t)nSize)) return ATM_BADPARM_;
    if ((size_t)nSize >= sizeof(DWORD)) {
        DWORD sz = (DWORD)nSize;
        if (!tt_poke_copy(lpFontInfo, &sz, sizeof(DWORD))) return ATM_BADPARM_;
    }
    return ATM_NOERR_;
}

static WINAPI int tt_ATMGetFontInfo(HDC hDC, void *lpFontInfo, int nSize)
{
    return tt_ATMGetFontInfoA(hDC, lpFontInfo, nSize);
}

static WINAPI int tt_ATMGetFontInfoW(HDC hDC, void *lpFontInfo, int nSize)
{
    return tt_ATMGetFontInfoA(hDC, lpFontInfo, nSize);
}

static WINAPI int tt_ATMGetFontPathsA(LPCSTR lpMenuName, int nStyle, LPSTR lpMetricsPath, int cchMetrics,
                                      LPSTR lpFontPath, int cchFont)
{
    std::string menu;
    if (!w4_read_astr(lpMenuName, menu) || menu.empty()) return ATM_BADPARM_;
    std::string menu8 = w4_acp_to_u8(menu);
    std::string pfm, pfb;
    bool found = false;
    {
        tt::SysvScopedLock lk(g_atm_mu);
        for (const auto &e : g_atm_fonts) {
            if (tt_ascii_strcasecmp(e.menu_name.c_str(), menu8.c_str()) == 0 && (nStyle < 0 || e.style == nStyle)) {
                pfm = e.pfm_path;
                pfb = e.pfb_path;
                found = true;
                break;
            }
        }
    }
    if (!found) return ATM_INVALIDFONT_;
    if (lpMetricsPath && (cchMetrics <= 0 || !tt_mem_writable(lpMetricsPath, (size_t)cchMetrics))) return ATM_BADPARM_;
    if (lpFontPath && (cchFont <= 0 || !tt_mem_writable(lpFontPath, (size_t)cchFont))) return ATM_BADPARM_;
    if (lpMetricsPath && !w4_copy_out_a(w4_u8_to_acp(pfm), lpMetricsPath, (size_t)cchMetrics)) return ATM_BADPARM_;
    if (lpFontPath && !w4_copy_out_a(w4_u8_to_acp(pfb), lpFontPath, (size_t)cchFont)) return ATM_BADPARM_;
    return ATM_NOERR_;
}

static WINAPI int tt_ATMGetFontPaths(LPCSTR lpMenuName, int nStyle, LPSTR lpMetricsPath, int cchMetrics,
                                     LPSTR lpFontPath, int cchFont)
{
    return tt_ATMGetFontPathsA(lpMenuName, nStyle, lpMetricsPath, cchMetrics, lpFontPath, cchFont);
}

static WINAPI int tt_ATMGetFontPathsW(LPCWSTR lpMenuName, int nStyle, LPWSTR lpMetricsPath, int cchMetrics,
                                      LPWSTR lpFontPath, int cchFont)
{
    std::u16string wm;
    if (!w4_read_wstr(lpMenuName, wm) || wm.empty()) return ATM_BADPARM_;
    std::string menu = tt_u16_to_utf8(wm);
    std::string pfm, pfb;
    bool found = false;
    {
        tt::SysvScopedLock lk(g_atm_mu);
        for (const auto &e : g_atm_fonts) {
            if (tt_ascii_strcasecmp(e.menu_name.c_str(), menu.c_str()) == 0 && (nStyle < 0 || e.style == nStyle)) {
                pfm = e.pfm_path;
                pfb = e.pfb_path;
                found = true;
                break;
            }
        }
    }
    if (!found) return ATM_INVALIDFONT_;
    size_t mb = 0, fb = 0;
    if (lpMetricsPath && (cchMetrics <= 0 || !tt::checked_mul((size_t)cchMetrics, sizeof(WCHAR), &mb) ||
                          !tt_mem_writable(lpMetricsPath, mb)))
        return ATM_BADPARM_;
    if (lpFontPath && (cchFont <= 0 || !tt::checked_mul((size_t)cchFont, sizeof(WCHAR), &fb) ||
                       !tt_mem_writable(lpFontPath, fb)))
        return ATM_BADPARM_;
    if (lpMetricsPath && !w4_copy_out_w(tt_utf8_to_u16(pfm.c_str(), pfm.size()), lpMetricsPath, (size_t)cchMetrics))
        return ATM_BADPARM_;
    if (lpFontPath && !w4_copy_out_w(tt_utf8_to_u16(pfb.c_str(), pfb.size()), lpFontPath, (size_t)cchFont))
        return ATM_BADPARM_;
    return ATM_NOERR_;
}

static WINAPI int tt_ATMGetGlyphListA(HDC hDC, LPCSTR lpMenuName, int nStyle, LPSTR lpBuf, int nBufSize)
{
    (void)nStyle;
    if (!hDC && !lpMenuName) return ATM_BADPARM_;
    if (lpMenuName) {
        std::string menu;
        if (!tt_peek_guest_astr(lpMenuName, menu)) return ATM_BADPARM_;
    }
    static const char kGlyphs[] = ".notdef\0space\0A\0B\0C\0";
    if (!lpBuf) return (int)sizeof(kGlyphs);
    if (nBufSize < (int)sizeof(kGlyphs) || !tt_mem_writable(lpBuf, (size_t)nBufSize)) return ATM_BADPARM_;
    if (!tt_probe_poke_copy(lpBuf, kGlyphs, sizeof(kGlyphs))) return ATM_BADPARM_;
    return (int)sizeof(kGlyphs);
}

static WINAPI int tt_ATMGetGlyphList(HDC hDC, LPCSTR lpMenuName, int nStyle, LPSTR lpBuf, int nBufSize)
{
    return tt_ATMGetGlyphListA(hDC, lpMenuName, nStyle, lpBuf, nBufSize);
}

static WINAPI int tt_ATMGetGlyphListW(HDC hDC, LPCWSTR lpMenuName, int nStyle, LPWSTR lpBuf, int nBufSize)
{
    (void)nStyle;
    if (!hDC && !lpMenuName) return ATM_BADPARM_;
    if (lpMenuName) {
        std::u16string menu;
        if (!tt_peek_guest_wstr(lpMenuName, menu)) return ATM_BADPARM_;
    }
    static const char16_t kGlyphsW[] = u".notdef\0space\0A\0B\0C\0";
    size_t nchars = sizeof(kGlyphsW) / sizeof(char16_t);
    if (!lpBuf) return (int)nchars;
    size_t bytes = 0;
    if (nBufSize < (int)nchars || !tt::checked_mul((size_t)nBufSize, sizeof(WCHAR), &bytes) ||
        !tt_mem_writable(lpBuf, bytes))
        return ATM_BADPARM_;
    if (!tt_probe_poke_copy(lpBuf, kGlyphsW, sizeof(kGlyphsW))) return ATM_BADPARM_;
    return (int)nchars;
}

static WINAPI int tt_ATMGetMenuNameA(HDC hDC, LPSTR lpMenuName, int nBufSize)
{
    if (!hDC || nBufSize <= 0 || !tt_mem_writable(lpMenuName, (size_t)nBufSize)) return ATM_BADPARM_;
    std::string name = atm_dc_menu_name(hDC);
    if (name.empty()) return ATM_INVALIDFONT_;
    return w4_copy_out_a(w4_u8_to_acp(name), lpMenuName, (size_t)nBufSize) ? ATM_NOERR_ : ATM_BADPARM_;
}

static WINAPI int tt_ATMGetMenuName(HDC hDC, LPSTR lpMenuName, int nBufSize)
{
    return tt_ATMGetMenuNameA(hDC, lpMenuName, nBufSize);
}

static WINAPI int tt_ATMGetMenuNameW(HDC hDC, LPWSTR lpMenuName, int nBufSize)
{
    if (!hDC || nBufSize <= 0) return ATM_BADPARM_;
    std::string name = atm_dc_menu_name(hDC);
    if (name.empty()) return ATM_INVALIDFONT_;
    return w4_copy_out_w(tt_utf8_to_u16(name.c_str(), name.size()), lpMenuName, (size_t)nBufSize)
           ? ATM_NOERR_ : ATM_BADPARM_;
}

static WINAPI int tt_ATMGetNtmFieldsA(HDC hDC, void *lpNtm, int nSize)
{
    if (!hDC || !lpNtm || nSize <= 0 || !tt_poke_zero(lpNtm, (size_t)nSize)) return ATM_BADPARM_;
    typedef BOOL (WINAPI *gtm_t)(HDC, void *);
    auto gtm = W4_API("gdi32", "GetTextMetricsA", gtm_t);
    if (gtm && nSize >= 56) gtm(hDC, lpNtm);
    return ATM_NOERR_;
}

static WINAPI int tt_ATMGetNtmFields(HDC hDC, void *lpNtm, int nSize)
{
    return tt_ATMGetNtmFieldsA(hDC, lpNtm, nSize);
}

static WINAPI int tt_ATMGetNtmFieldsW(HDC hDC, void *lpNtm, int nSize)
{
    if (!hDC || !lpNtm || nSize <= 0 || !tt_poke_zero(lpNtm, (size_t)nSize)) return ATM_BADPARM_;
    typedef BOOL (WINAPI *gtm_t)(HDC, void *);
    auto gtm = W4_API("gdi32", "GetTextMetricsW", gtm_t);
    if (gtm && nSize >= 60) gtm(hDC, lpNtm);
    return ATM_NOERR_;
}

static WINAPI int tt_ATMGetOutlineA(HDC hDC, UINT uChar, const void *lpMatrix, void *lpMoveTo,
                                    void *lpLineTo, void *lpCurveTo, void *lpClosePath, void *lpData)
{
    if (!hDC) return ATM_BADPARM_;
    if (lpMatrix && !tt_mem_readable(lpMatrix, 16u)) return ATM_BADPARM_;
    if (lpMoveTo && !tt_code_callable(lpMoveTo)) return ATM_BADPARM_;
    if (lpLineTo && !tt_code_callable(lpLineTo)) return ATM_BADPARM_;
    if (lpCurveTo && !tt_code_callable(lpCurveTo)) return ATM_BADPARM_;
    if (lpClosePath && !tt_code_callable(lpClosePath)) return ATM_BADPARM_;
    if (uChar >= 0x21u && uChar < 0xFFFEu) {
        struct AtmPt_ { int32_t x, y; };
        typedef BOOL (WINAPI *pt_cb_t)(const AtmPt_ *, void *);
        typedef BOOL (WINAPI *close_cb_t)(void *);
        AtmPt_ p0{0, 0}, p1{500, 0}, p2{500, 700}, p3{0, 700};
        auto call_pt = [&](void *cb, const AtmPt_ *pt) -> bool {
            if (!cb) return true;
            tt::AppCall app;
            return ((pt_cb_t)cb)(pt, lpData) != FALSE;
        };
        if (!call_pt(lpMoveTo, &p0)) return ATM_NOERR_;
        if (!call_pt(lpLineTo, &p1)) return ATM_NOERR_;
        if (!call_pt(lpLineTo, &p2)) return ATM_NOERR_;
        if (!call_pt(lpLineTo, &p3)) return ATM_NOERR_;
        if (lpClosePath) {
            tt::AppCall app;
            ((close_cb_t)lpClosePath)(lpData);
        }
    }
    return ATM_NOERR_;
}

static WINAPI int tt_ATMGetOutline(HDC hDC, UINT uChar, const void *lpMatrix, void *lpMoveTo,
                                   void *lpLineTo, void *lpCurveTo, void *lpClosePath, void *lpData)
{
    return tt_ATMGetOutlineA(hDC, uChar, lpMatrix, lpMoveTo, lpLineTo, lpCurveTo, lpClosePath, lpData);
}

static WINAPI int tt_ATMGetOutlineW(HDC hDC, UINT uChar, const void *lpMatrix, void *lpMoveTo,
                                    void *lpLineTo, void *lpCurveTo, void *lpClosePath, void *lpData)
{
    return tt_ATMGetOutlineA(hDC, uChar, lpMatrix, lpMoveTo, lpLineTo, lpCurveTo, lpClosePath, lpData);
}

static WINAPI int tt_ATMGetPostScriptNameA(HDC hDC, LPSTR lpPsName, int nBufSize)
{
    if (!hDC || nBufSize <= 0 || !tt_mem_writable(lpPsName, (size_t)nBufSize)) return ATM_BADPARM_;
    std::string menu = atm_dc_menu_name(hDC);
    if (menu.empty()) return ATM_INVALIDFONT_;
    return w4_copy_out_a(w4_u8_to_acp(atm_make_ps_name(menu)), lpPsName, (size_t)nBufSize) ? ATM_NOERR_ : ATM_BADPARM_;
}

static WINAPI int tt_ATMGetPostScriptName(HDC hDC, LPSTR lpPsName, int nBufSize)
{
    return tt_ATMGetPostScriptNameA(hDC, lpPsName, nBufSize);
}

static WINAPI int tt_ATMGetPostScriptNameW(HDC hDC, LPWSTR lpPsName, int nBufSize)
{
    if (!hDC || nBufSize <= 0) return ATM_BADPARM_;
    std::string menu = atm_dc_menu_name(hDC);
    if (menu.empty()) return ATM_INVALIDFONT_;
    std::string ps = atm_make_ps_name(menu);
    return w4_copy_out_w(tt_utf8_to_u16(ps.c_str(), ps.size()), lpPsName, (size_t)nBufSize)
           ? ATM_NOERR_ : ATM_BADPARM_;
}

static WINAPI int tt_ATMMakePFMA(LPCSTR lpAfmFile, LPCSTR lpPfmFile, LPCSTR lpPfbFile, int nFlag)
{
    (void)nFlag;
    std::string afm, pfm, pfb;
    if (!w4_read_astr(lpAfmFile, afm) || !w4_read_astr(lpPfmFile, pfm)) return ATM_BADPARM_;
    if (lpPfbFile && !w4_read_astr(lpPfbFile, pfb)) return ATM_BADPARM_;
    return atm_make_pfm_impl(w4_acp_to_u8(afm), w4_acp_to_u8(pfm), w4_acp_to_u8(pfb));
}

static WINAPI int tt_ATMMakePFM(LPCSTR lpAfmFile, LPCSTR lpPfmFile, LPCSTR lpPfbFile, int nFlag)
{
    return tt_ATMMakePFMA(lpAfmFile, lpPfmFile, lpPfbFile, nFlag);
}

static WINAPI int tt_ATMMakePFMW(LPCWSTR lpAfmFile, LPCWSTR lpPfmFile, LPCWSTR lpPfbFile, int nFlag)
{
    (void)nFlag;
    std::u16string wafm, wpfm, wpfb;
    if (!w4_read_wstr(lpAfmFile, wafm) || !w4_read_wstr(lpPfmFile, wpfm)) return ATM_BADPARM_;
    if (lpPfbFile && !w4_read_wstr(lpPfbFile, wpfb)) return ATM_BADPARM_;
    return atm_make_pfm_impl(tt_u16_to_utf8(wafm), tt_u16_to_utf8(wpfm), tt_u16_to_utf8(wpfb));
}

static WINAPI int tt_ATMMakePSSA(LPCSTR lpFontFile, LPCSTR lpOutFile, int nFlag)
{
    (void)nFlag;
    std::string src, dst;
    if (!w4_read_astr(lpFontFile, src) || src.empty() ||
        !w4_read_astr(lpOutFile, dst) || dst.empty())
        return ATM_BADPARM_;
    return ATM_NOERR_;
}

static WINAPI int tt_ATMMakePSS(LPCSTR lpFontFile, LPCSTR lpOutFile, int nFlag)
{
    return tt_ATMMakePSSA(lpFontFile, lpOutFile, nFlag);
}

static WINAPI int tt_ATMMakePSSW(LPCWSTR lpFontFile, LPCWSTR lpOutFile, int nFlag)
{
    (void)nFlag;
    std::u16string src, dst;
    if (!w4_read_wstr(lpFontFile, src) || src.empty() ||
        !w4_read_wstr(lpOutFile, dst) || dst.empty())
        return ATM_BADPARM_;
    return ATM_NOERR_;
}

static WINAPI int tt_ATMXYShowTextA(HDC hDC, int x, int y, LPCSTR lpStr, int cbStr, const int *lpDx)
{
    if (!hDC || !lpStr || cbStr < 0 || !tt_mem_readable(lpStr, (size_t)cbStr)) return ATM_BADPARM_;
    if (lpDx && cbStr > 0 && !tt_probe_read_array(lpDx, (size_t)cbStr, sizeof(int))) return ATM_BADPARM_;
    typedef BOOL (WINAPI *eto_a_t)(HDC, int, int, UINT, const void *, LPCSTR, UINT, const int *);
    auto eto = W4_API("gdi32", "ExtTextOutA", eto_a_t);
    if (eto) eto(hDC, x, y, 0, nullptr, lpStr, (UINT)cbStr, lpDx);
    return ATM_NOERR_;
}

static WINAPI int tt_ATMXYShowText(HDC hDC, int x, int y, LPCSTR lpStr, int cbStr, const int *lpDx)
{
    return tt_ATMXYShowTextA(hDC, x, y, lpStr, cbStr, lpDx);
}

static WINAPI int tt_ATMXYShowTextW(HDC hDC, int x, int y, LPCWSTR lpStr, int cbStr, const int *lpDx)
{
    if (!hDC || !lpStr || cbStr < 0 || !tt_probe_read_array(lpStr, (size_t)cbStr, sizeof(WCHAR))) return ATM_BADPARM_;
    if (lpDx && cbStr > 0 && !tt_probe_read_array(lpDx, (size_t)cbStr, sizeof(int))) return ATM_BADPARM_;
    typedef BOOL (WINAPI *eto_w_t)(HDC, int, int, UINT, const void *, LPCWSTR, UINT, const int *);
    auto eto = W4_API("gdi32", "ExtTextOutW", eto_w_t);
    if (eto) eto(hDC, x, y, 0, nullptr, lpStr, (UINT)cbStr, lpDx);
    return ATM_NOERR_;
}

static WINAPI int tt_ATMBBoxBaseXYShowTextA(HDC hDC, int x, int y, LPCSTR lpStr, int cbStr,
                                            const int *lpDx, int32_t *lpBBox)
{
    if (lpBBox && !tt_mem_writable(lpBBox, 4u * sizeof(int32_t))) return ATM_BADPARM_;
    int r = tt_ATMXYShowTextA(hDC, x, y, lpStr, cbStr, lpDx);
    if (r == ATM_NOERR_ && lpBBox) {
        int32_t sz[2] = { cbStr * 8, 16 };
        typedef BOOL (WINAPI *gte_a_t)(HDC, LPCSTR, int, int32_t *);
        auto gte = W4_API("gdi32", "GetTextExtentPoint32A", gte_a_t);
        if (gte) gte(hDC, lpStr, cbStr, sz);
        int32_t box[4] = { x, y, x + sz[0], y + sz[1] };
        if (!tt_probe_poke_copy(lpBBox, box, sizeof(box))) return ATM_BADPARM_;
    }
    return r;
}

static WINAPI int tt_ATMBBoxBaseXYShowText(HDC hDC, int x, int y, LPCSTR lpStr, int cbStr,
                                           const int *lpDx, int32_t *lpBBox)
{
    return tt_ATMBBoxBaseXYShowTextA(hDC, x, y, lpStr, cbStr, lpDx, lpBBox);
}

static WINAPI int tt_ATMBBoxBaseXYShowTextW(HDC hDC, int x, int y, LPCWSTR lpStr, int cbStr,
                                            const int *lpDx, int32_t *lpBBox)
{
    if (lpBBox && !tt_mem_writable(lpBBox, 4u * sizeof(int32_t))) return ATM_BADPARM_;
    int r = tt_ATMXYShowTextW(hDC, x, y, lpStr, cbStr, lpDx);
    if (r == ATM_NOERR_ && lpBBox) {
        int32_t sz[2] = { cbStr * 8, 16 };
        typedef BOOL (WINAPI *gte_w_t)(HDC, LPCWSTR, int, int32_t *);
        auto gte = W4_API("gdi32", "GetTextExtentPoint32W", gte_w_t);
        if (gte) gte(hDC, lpStr, cbStr, sz);
        int32_t box[4] = { x, y, x + sz[0], y + sz[1] };
        if (!tt_probe_poke_copy(lpBBox, box, sizeof(box))) return ATM_BADPARM_;
    }
    return r;
}

} // extern "C"

/* ==========================================================================
 * 4. INETCOMM (87 exports) — MIME / Transport / S/MIME / ESS / MimeEdit / Hr*
 * ========================================================================== */

namespace tt_p4_tail_w4 {

static const GUID kCLSID_IIMAPTransport_w4 = { 0xfd853ceb, 0x7f86, 0x11d0, { 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };
static const GUID kCLSID_INNTPTransport_w4 = { 0xfd853ce8, 0x7f86, 0x11d0, { 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };
static const GUID kCLSID_IRASTransport_w4  = { 0xfd853ce9, 0x7f86, 0x11d0, { 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };
static const GUID kCLSID_IMimeBody_w4      = { 0xfd853cdb, 0x7f86, 0x11d0, { 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };
static const GUID kCLSID_IMimeMessage_w4   = { 0xfd853ce3, 0x7f86, 0x11d0, { 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };

static const GUID kIID_IRangeList_w4       = { 0x8c438160, 0x4ef6, 0x11d0, { 0x87, 0x4f, 0x00, 0xaa, 0x00, 0x53, 0x0e, 0xe9 } };
static const GUID kIID_IHashTable_w4       = { 0x64577981, 0x86d7, 0x11d1, { 0xbd, 0xfc, 0x00, 0xc0, 0x4f, 0xa3, 0x10, 0x09 } };
static const GUID kIID_IMimeHeaderTable_w4 = { 0xfd853cd1, 0x7f86, 0x11d0, { 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };
static const GUID kIID_IMimePropertySet_w4 = { 0xfd853cd3, 0x7f86, 0x11d0, { 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };
static const GUID kIID_IMimeMessageTree_w4 = { 0xfd853cd4, 0x7f86, 0x11d0, { 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };
static const GUID kIID_IMimeMessage_w4     = { 0xfd853cd5, 0x7f86, 0x11d0, { 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };
static const GUID kIID_IMimeBody_w4        = { 0xc558834c, 0x7f86, 0x11d0, { 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };

static constexpr HRESULT MIME_E_NOT_FOUND_W4    = (HRESULT)0x800cce05u;
static constexpr HRESULT MIME_E_BUFFER_SMALL_W4 = (HRESULT)0x800cce06u;

struct INETCSETINFO_W4_ {
    CHAR szName[128];
    HANDLE hCharset;
    UINT cpiWindows;
    UINT cpiInternet;
    DWORD dwReserved1;
};

struct CODEPAGEINFO_W4_ {
    DWORD dwMask;
    UINT cpiCodePage;
    BOOL fIsValidCodePage;
    ULONG ulMaxCharSize;
    BOOL fInternetCP;
    UINT cpiFamily;
    CHAR szName[128];
    CHAR szBodyCset[128];
    CHAR szHeaderCset[128];
    CHAR szWebCset[128];
    CHAR szFixedFont[128];
    CHAR szVariableFont[128];
    DWORD ietNewsDefault;
    DWORD ietMailDefault;
    DWORD dwReserved1;
};
static_assert(offsetof(CODEPAGEINFO_W4_, szName) == 24, "CODEPAGEINFO_W4_::szName offset");
static_assert(offsetof(CODEPAGEINFO_W4_, szBodyCset) == 152, "CODEPAGEINFO_W4_::szBodyCset offset");
static_assert(offsetof(CODEPAGEINFO_W4_, szFixedFont) == 536, "CODEPAGEINFO_W4_::szFixedFont offset");
static_assert(offsetof(CODEPAGEINFO_W4_, ietNewsDefault) == 792, "CODEPAGEINFO_W4_::ietNewsDefault offset");
static_assert(sizeof(CODEPAGEINFO_W4_) == 804, "CODEPAGEINFO_W4_ size");

struct RFC1522INFO_W4_ {
    BOOL fRfc1522Allowed;
    BOOL fRfc1522Used;
    BOOL fAllow8bit;
    HANDLE hRfc1522Cset;
};

struct MIME_PV_W4_ {
    WORD vt;
    WORD r1, r2, r3;
    union {
        LPSTR pszVal;
        LPWSTR pwszVal;
        DWORD ulVal;
        struct { ULONG cb; BYTE *p; } blob;
    };
};
static_assert(sizeof(MIME_PV_W4_) == (TT_64 ? 24 : 16), "MIME_PV_W4_ size");
static_assert(offsetof(MIME_PV_W4_, pszVal) == 8, "MIME_PV_W4_ payload offset");

struct IMimeInternational_w4 : tt::IUnknown {
    virtual HRESULT WINAPI SetDefaultCharset(HANDLE hCharset) = 0;
    virtual HRESULT WINAPI GetDefaultCharset(HANDLE *phCharset) = 0;
    virtual HRESULT WINAPI GetCodePageCharset(UINT cpiCodePage, DWORD ctCsetType, HANDLE *phCharset) = 0;
    virtual HRESULT WINAPI FindCharset(LPCSTR pszCharset, HANDLE *phCharset) = 0;
    virtual HRESULT WINAPI GetCharsetInfo(HANDLE hCharset, INETCSETINFO_W4_ *pCsetInfo) = 0;
};

struct IMimePropertySet_w4 : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI IsDirty(void) = 0;
    virtual HRESULT WINAPI Load(IStream_w4 *pStm) = 0;
    virtual HRESULT WINAPI Save(IStream_w4 *pStm, BOOL fClearDirty) = 0;
    virtual HRESULT WINAPI GetSizeMax(uint64_t *pcbSize) = 0;
    virtual HRESULT WINAPI InitNew(void) = 0;
    virtual HRESULT WINAPI GetPropInfo(LPCSTR pszName, void *pInfo) = 0;
    virtual HRESULT WINAPI SetPropInfo(LPCSTR pszName, const void *pInfo) = 0;
    virtual HRESULT WINAPI GetProp(LPCSTR pszName, DWORD dwFlags, void *pValue) = 0;
    virtual HRESULT WINAPI SetProp(LPCSTR pszName, DWORD dwFlags, const void *pValue) = 0;
};

struct IMimeBody_w4 : IMimePropertySet_w4 {
    /* Remaining 15 IMimePropertySet methods + IMimeBody methods */
    virtual HRESULT WINAPI AppendProp(LPCSTR, DWORD, void *) = 0;
    virtual HRESULT WINAPI DeleteProp(LPCSTR) = 0;
    virtual HRESULT WINAPI CopyProps(ULONG, LPCSTR *, void *) = 0;
    virtual HRESULT WINAPI MoveProps(ULONG, LPCSTR *, void *) = 0;
    virtual HRESULT WINAPI DeleteExcept(ULONG, LPCSTR *) = 0;
    virtual HRESULT WINAPI QueryProp(LPCSTR, LPCSTR, BYTE, BYTE) = 0;
    virtual HRESULT WINAPI GetCharset(HANDLE *) = 0;
    virtual HRESULT WINAPI SetCharset(HANDLE, DWORD) = 0;
    virtual HRESULT WINAPI GetParameters(LPCSTR, ULONG *, void **) = 0;
    virtual HRESULT WINAPI IsContentType(LPCSTR, LPCSTR) = 0;
    virtual HRESULT WINAPI BindToObject(const GUID &, void **) = 0;
    virtual HRESULT WINAPI Clone(void **) = 0;
    virtual HRESULT WINAPI SetOption(DWORD, const void *) = 0;
    virtual HRESULT WINAPI GetOption(DWORD, void *) = 0;
    virtual HRESULT WINAPI EnumProps(DWORD, void **) = 0;
    virtual HRESULT WINAPI IsType(DWORD) = 0;
    virtual HRESULT WINAPI SetDisplayName(LPCSTR) = 0;
    virtual HRESULT WINAPI GetDisplayName(LPSTR *) = 0;
    virtual HRESULT WINAPI GetOffsets(void *) = 0;
    virtual HRESULT WINAPI GetCurrentEncoding(DWORD *) = 0;
    virtual HRESULT WINAPI SetCurrentEncoding(DWORD) = 0;
    virtual HRESULT WINAPI GetEstimatedSize(DWORD, ULONG *) = 0;
    virtual HRESULT WINAPI GetDataHere(DWORD, IStream_w4 *) = 0;
    virtual HRESULT WINAPI GetData(DWORD, IStream_w4 **) = 0;
};

struct IMimeMessageTree_w4 : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI IsDirty(void) = 0;
    virtual HRESULT WINAPI Load(IStream_w4 *pStm) = 0;
    virtual HRESULT WINAPI Save(IStream_w4 *pStm, BOOL fClearDirty) = 0;
    virtual HRESULT WINAPI GetSizeMax(uint64_t *pcbSize) = 0;
    virtual HRESULT WINAPI InitNew(void) = 0;
    virtual HRESULT WINAPI GetMessageSource(IStream_w4 **ppStream, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetMessageSize(ULONG *pcbSize, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI LoadOffsetTable(IStream_w4 *pStream) = 0;
    virtual HRESULT WINAPI SaveOffsetTable(IStream_w4 *pStream, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetFlags(DWORD *pdwFlags) = 0;
    virtual HRESULT WINAPI Commit(DWORD dwFlags) = 0;
    virtual HRESULT WINAPI HandsOffStorage(void) = 0;
    virtual HRESULT WINAPI BindToObject(HANDLE hBody, const GUID &riid, void **ppvObject) = 0;
    virtual HRESULT WINAPI SaveBody(HANDLE hBody, DWORD dwFlags, IStream_w4 *pStream) = 0;
    virtual HRESULT WINAPI InsertBody(DWORD location, HANDLE hPivot, HANDLE *phBody) = 0;
    virtual HRESULT WINAPI GetBody(DWORD location, HANDLE hPivot, HANDLE *phBody) = 0;
    virtual HRESULT WINAPI DeleteBody(HANDLE hBody, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI MoveBody(HANDLE hBody, DWORD location) = 0;
    virtual HRESULT WINAPI CountBodies(HANDLE hParent, BYTE fRecurse, ULONG *pcBodies) = 0;
    virtual HRESULT WINAPI FindFirst(void *pFindBody, HANDLE *phBody) = 0;
    virtual HRESULT WINAPI FindNext(void *pFindBody, HANDLE *phBody) = 0;
    virtual HRESULT WINAPI ResolveURL(HANDLE hRelated, LPCSTR pszBase, LPCSTR pszURL, DWORD dwFlags, HANDLE *phBody) = 0;
    virtual HRESULT WINAPI ToMultipart(HANDLE hBody, LPCSTR pszSubType, HANDLE *phMultipart) = 0;
    virtual HRESULT WINAPI GetBodyOffsets(HANDLE hBody, void *pOffsets) = 0;
    virtual HRESULT WINAPI GetCharset(HANDLE *phCharset) = 0;
    virtual HRESULT WINAPI SetCharset(HANDLE hCharset, DWORD applytype) = 0;
    virtual HRESULT WINAPI IsBodyType(HANDLE hBody, DWORD bodytype) = 0;
    virtual HRESULT WINAPI IsContentType(HANDLE hBody, LPCSTR pszPriType, LPCSTR pszSubType) = 0;
    virtual HRESULT WINAPI QueryBodyProp(HANDLE hBody, LPCSTR pszName, LPCSTR pszCriteria, BYTE fSubString, BYTE fCaseSensitive) = 0;
    virtual HRESULT WINAPI GetBodyProp(HANDLE hBody, LPCSTR pszName, DWORD dwFlags, void *pValue) = 0;
    virtual HRESULT WINAPI SetBodyProp(HANDLE hBody, LPCSTR pszName, DWORD dwFlags, const void *pValue) = 0;
};

/* ---- IRangeList (exact 22-slot vtable matching imnxport.h) ---- */
struct IRangeList_w4 : tt::IUnknown {
    virtual HRESULT WINAPI Clear(void) = 0;
    virtual HRESULT WINAPI IsInRange(ULONG value) = 0;
    virtual HRESULT WINAPI Min(ULONG *pulMin) = 0;
    virtual HRESULT WINAPI Max(ULONG *pulMax) = 0;
    virtual HRESULT WINAPI Save(BYTE **ppbDestination, ULONG *pulSizeOfDestination) = 0;
    virtual HRESULT WINAPI Load(const BYTE *pbSource, ULONG ulSizeOfSource) = 0;
    virtual HRESULT WINAPI AddRange(ULONG low, ULONG high) = 0;
    virtual HRESULT WINAPI AddSingleValue(ULONG value) = 0;
    virtual HRESULT WINAPI AddRangeList(IRangeList_w4 *prl) = 0;
    virtual HRESULT WINAPI DeleteRange(ULONG low, ULONG high) = 0;
    virtual HRESULT WINAPI DeleteSingleValue(ULONG value) = 0;
    virtual HRESULT WINAPI DeleteRangeList(IRangeList_w4 *prl) = 0;
    virtual HRESULT WINAPI MinOfRange(ULONG value, ULONG *pulMinOfRange) = 0;
    virtual HRESULT WINAPI MaxOfRange(ULONG value, ULONG *pulMaxOfRange) = 0;
    virtual HRESULT WINAPI RangeToIMAPString(LPSTR *ppszDestination, DWORD *pdwLengthOfDestination) = 0;
    virtual HRESULT WINAPI Next(ULONG current, ULONG *pulNext) = 0;
    virtual HRESULT WINAPI Prev(ULONG current, ULONG *pulPrev) = 0;
    virtual HRESULT WINAPI Cardinality(ULONG *pulCardinality) = 0;
    virtual HRESULT WINAPI CardinalityFrom(ULONG ulStartPoint, ULONG *pulCardinalityFrom) = 0;
};

class RangeListImpl final : public IRangeList_w4 {
    std::atomic<ULONG> ref_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::pair<ULONG, ULONG>> segs_;

    void normalize_locked()
    {
        if (segs_.size() <= 1u) return;
        std::sort(segs_.begin(), segs_.end());
        size_t w = 0;
        for (size_t i = 1; i < segs_.size(); i++) {
            auto &b = segs_[w];
            if (segs_[i].first <= b.second || (b.second < 0xFFFFFFFFu && segs_[i].first == b.second + 1u)) {
                if (segs_[i].second > b.second) b.second = segs_[i].second;
            } else {
                segs_[++w] = segs_[i];
            }
        }
        segs_.resize(w + 1u);
    }

    static HRESULT read_guest_rangelist(IRangeList_w4 *prl, std::vector<std::pair<ULONG, ULONG>> &pairs)
    {
        pairs.clear();
        if (!tt_probe_com_slots(prl, {7}, false)) return E_INVALIDARG;
        BYTE *buf = nullptr;
        ULONG sz = 0;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = prl->Save(&buf, &sz); }
        if (FAILED(hr)) return hr;
        if (sz == 0) {
            if (buf) tt_CoTaskMemFree(buf);
            return S_OK;
        }
        if ((sz % 8u) != 0 || !buf || !tt_mem_readable(buf, sz)) {
            if (buf) tt_CoTaskMemFree(buf);
            return E_INVALIDARG;
        }
        size_t count = (size_t)(sz / 8u);
        if (!tt::try_vec_grow(pairs, count)) {
            tt_CoTaskMemFree(buf);
            return E_OUTOFMEMORY;
        }
        for (size_t i = 0; i < count; i++) {
            ULONG ab[2] = {0, 0};
            if (!tt_probe_peek_copy(ab, buf + i * 8u, sizeof(ab))) {
                pairs.clear();
                tt_CoTaskMemFree(buf);
                return E_INVALIDARG;
            }
            if (ab[0] > ab[1]) std::swap(ab[0], ab[1]);
            pairs.emplace_back(ab[0], ab[1]);
        }
        tt_CoTaskMemFree(buf);
        return S_OK;
    }

public:
    ~RangeListImpl() { pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT hr = tt_com_qi_check1(tt_refiid_ptr(riid), ppv, &kIID_IRangeList_w4, true);
        if (hr != S_OK) return hr;
        AddRef();
        return tt_com_qi_publish_ref(ppv, static_cast<IRangeList_w4 *>(this), static_cast<IRangeList_w4 *>(this));
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override
    {
        ULONG r = ref_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) delete this;
        return r;
    }
    HRESULT WINAPI Clear() override { tt::ScopedLock lk(mu_); segs_.clear(); return S_OK; }
    HRESULT WINAPI IsInRange(ULONG value) override
    {
        tt::ScopedLock lk(mu_);
        for (const auto &s : segs_) {
            if (value >= s.first && value <= s.second) return S_OK;
        }
        return S_FALSE;
    }
    HRESULT WINAPI Min(ULONG *pulMin) override
    {
        if (!tt_probe_write_obj(pulMin)) return E_POINTER;
        ULONG val = 0xFFFFFFFFu;
        HRESULT hr = S_FALSE;
        {
            tt::ScopedLock lk(mu_);
            if (!segs_.empty()) { val = segs_.front().first; hr = S_OK; }
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pulMin), val) ? hr : E_POINTER;
    }
    HRESULT WINAPI Max(ULONG *pulMax) override
    {
        if (!tt_probe_write_obj(pulMax)) return E_POINTER;
        ULONG val = 0xFFFFFFFFu;
        HRESULT hr = S_FALSE;
        {
            tt::ScopedLock lk(mu_);
            if (!segs_.empty()) { val = segs_.back().second; hr = S_OK; }
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pulMax), val) ? hr : E_POINTER;
    }
    HRESULT WINAPI Save(BYTE **ppbDest, ULONG *pulSize) override
    {
        if (!tt_probe_write_obj(ppbDest) || !tt_probe_write_obj(pulSize)) return E_POINTER;
        ULONG zsz = 0;
        if (!tt::com_clear(ppbDest) || !tt_poke_copy(pulSize, &zsz, sizeof zsz)) return E_POINTER;
        std::vector<std::pair<ULONG, ULONG>> snap;
        {
            tt::SysvScopedLock lk(mu_);
            if (!tt::try_vec_grow(snap, segs_.size())) return E_OUTOFMEMORY;
            snap.assign(segs_.begin(), segs_.end());
        }
        size_t bytes_sz = 0;
        if (!tt::checked_mul(snap.size(), (size_t)8u, &bytes_sz) || bytes_sz > (size_t)0xFFFFFFFFu)
            return E_OUTOFMEMORY;
        ULONG bytes = (ULONG)bytes_sz;
        if (bytes == 0) return S_OK;
        BYTE *buf = (BYTE *)tt_CoTaskMemAlloc(bytes);
        if (!buf) return E_OUTOFMEMORY;
        for (size_t i = 0; i < snap.size(); i++) {
            memcpy(buf + i * 8u, &snap[i].first, 4);
            memcpy(buf + i * 8u + 4u, &snap[i].second, 4);
        }
        if (!tt_poke_copy(pulSize, &bytes, sizeof bytes)) { tt_CoTaskMemFree(buf); return E_POINTER; }
        if (!tt_poke_copy(ppbDest, &buf, sizeof buf)) {
            (void)tt_poke_copy(pulSize, &zsz, sizeof zsz);
            tt_CoTaskMemFree(buf);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI Load(const BYTE *pbSrc, ULONG ulSize) override
    {
        if (ulSize == 0) { tt::SysvScopedLock lk(mu_); segs_.clear(); return S_OK; }
        if ((ulSize % 8u) != 0 || !pbSrc || !tt_mem_readable(pbSrc, ulSize)) return E_INVALIDARG;
        size_t count = (size_t)(ulSize / 8u);
        std::vector<std::pair<ULONG, ULONG>> next;
        if (!tt::try_vec_grow(next, count)) return E_OUTOFMEMORY;
        for (size_t i = 0; i < count; i++) {
            ULONG ab[2] = {0, 0};
            if (!tt_probe_peek_copy(ab, pbSrc + i * 8u, sizeof(ab))) return E_INVALIDARG;
            if (ab[0] > ab[1]) std::swap(ab[0], ab[1]);
            next.emplace_back(ab[0], ab[1]);
        }
        tt::SysvScopedLock lk(mu_);
        segs_ = std::move(next);
        normalize_locked();
        return S_OK;
    }
    HRESULT WINAPI AddRange(ULONG low, ULONG high) override
    {
        if (low > high) std::swap(low, high);
        tt::SysvScopedLock lk(mu_);
        size_t total = 0;
        if (!tt::checked_add(segs_.size(), (size_t)1u, &total) || !tt::try_vec_grow(segs_, total))
            return E_OUTOFMEMORY;
        segs_.emplace_back(low, high);
        normalize_locked();
        return S_OK;
    }
    HRESULT WINAPI AddSingleValue(ULONG value) override { return AddRange(value, value); }
    HRESULT WINAPI AddRangeList(IRangeList_w4 *prl) override
    {
        tt::CallRefs refs; AddRef(); refs.hold(this);
        std::vector<std::pair<ULONG, ULONG>> pairs;
        HRESULT hr = read_guest_rangelist(prl, pairs);
        if (FAILED(hr)) return hr;
        if (!pairs.empty()) {
            tt::SysvScopedLock lk(mu_);
            size_t total = 0;
            if (!tt::checked_add(segs_.size(), pairs.size(), &total) || !tt::try_vec_grow(segs_, total))
                return E_OUTOFMEMORY;
            segs_.insert(segs_.end(), pairs.begin(), pairs.end());
            normalize_locked();
        }
        return S_OK;
    }
    HRESULT WINAPI DeleteRange(ULONG low, ULONG high) override
    {
        if (low > high) std::swap(low, high);
        tt::SysvScopedLock lk(mu_);
        std::vector<std::pair<ULONG, ULONG>> out;
        size_t cap = 0;
        if (!tt::checked_add(segs_.size(), (size_t)1u, &cap) || !tt::try_vec_grow(out, cap))
            return E_OUTOFMEMORY;
        for (const auto &s : segs_) {
            if (s.second < low || s.first > high) {
                out.push_back(s);
            } else {
                if (s.first < low) out.emplace_back(s.first, low - 1u);
                if (s.second > high) out.emplace_back(high + 1u, s.second);
            }
        }
        segs_ = std::move(out);
        return S_OK;
    }
    HRESULT WINAPI DeleteSingleValue(ULONG value) override { return DeleteRange(value, value); }
    HRESULT WINAPI DeleteRangeList(IRangeList_w4 *prl) override
    {
        tt::CallRefs refs; AddRef(); refs.hold(this);
        std::vector<std::pair<ULONG, ULONG>> pairs;
        HRESULT hr = read_guest_rangelist(prl, pairs);
        if (FAILED(hr)) return hr;
        for (const auto &p : pairs) {
            hr = DeleteRange(p.first, p.second);
            if (FAILED(hr)) return hr;
        }
        return S_OK;
    }
    HRESULT WINAPI MinOfRange(ULONG value, ULONG *pulMin) override
    {
        if (!tt_probe_write_obj(pulMin)) return E_POINTER;
        ULONG val = 0xFFFFFFFFu;
        HRESULT hr = S_FALSE;
        {
            tt::ScopedLock lk(mu_);
            for (const auto &s : segs_) {
                if (value >= s.first && value <= s.second) { val = s.first; hr = S_OK; break; }
            }
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pulMin), val) ? hr : E_POINTER;
    }
    HRESULT WINAPI MaxOfRange(ULONG value, ULONG *pulMax) override
    {
        if (!tt_probe_write_obj(pulMax)) return E_POINTER;
        ULONG val = 0xFFFFFFFFu;
        HRESULT hr = S_FALSE;
        {
            tt::ScopedLock lk(mu_);
            for (const auto &s : segs_) {
                if (value >= s.first && value <= s.second) { val = s.second; hr = S_OK; break; }
            }
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pulMax), val) ? hr : E_POINTER;
    }
    HRESULT WINAPI RangeToIMAPString(LPSTR *ppszDest, DWORD *pdwLen) override
    {
        if (!tt_probe_write_obj(ppszDest) || (pdwLen && !tt_probe_write_obj(pdwLen))) return E_POINTER;
        if (!tt::com_clear(ppszDest) || (pdwLen && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pdwLen), 0)))
            return E_POINTER;
        std::string out;
        {
            tt::SysvScopedLock lk(mu_);
            for (size_t i = 0; i < segs_.size(); i++) {
                if (i) out.push_back(',');
                char buf[32];
                if (segs_[i].first == segs_[i].second)
                    snprintf(buf, sizeof(buf), "%lu", (unsigned long)segs_[i].first);
                else
                    snprintf(buf, sizeof(buf), "%lu:%lu", (unsigned long)segs_[i].first, (unsigned long)segs_[i].second);
                out.append(buf);
            }
        }
        LPSTR dup = w4_co_strdup_a(out);
        if (!dup) return E_OUTOFMEMORY;
        DWORD len = (DWORD)out.size();
        if (pdwLen && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pdwLen), len)) {
            tt_CoTaskMemFree(dup);
            return E_POINTER;
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszDest), dup)) {
            if (pdwLen) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pdwLen), 0);
            tt_CoTaskMemFree(dup);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI Next(ULONG cur, ULONG *pulNext) override
    {
        if (!tt_probe_write_obj(pulNext)) return E_POINTER;
        ULONG val = 0xFFFFFFFFu;
        HRESULT hr = S_FALSE;
        {
            tt::ScopedLock lk(mu_);
            for (const auto &s : segs_) {
                if (cur < s.first) { val = s.first; hr = S_OK; break; }
                if (cur >= s.first && cur < s.second) { val = cur + 1u; hr = S_OK; break; }
            }
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pulNext), val) ? hr : E_POINTER;
    }
    HRESULT WINAPI Prev(ULONG cur, ULONG *pulPrev) override
    {
        if (!tt_probe_write_obj(pulPrev)) return E_POINTER;
        ULONG val = 0xFFFFFFFFu;
        HRESULT hr = S_FALSE;
        {
            tt::ScopedLock lk(mu_);
            for (auto it = segs_.rbegin(); it != segs_.rend(); ++it) {
                if (cur > it->second) { val = it->second; hr = S_OK; break; }
                if (cur > it->first && cur <= it->second) { val = cur - 1u; hr = S_OK; break; }
            }
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pulPrev), val) ? hr : E_POINTER;
    }
    HRESULT WINAPI Cardinality(ULONG *pulCard) override
    {
        return CardinalityFrom(0u, pulCard);
    }
    HRESULT WINAPI CardinalityFrom(ULONG start, ULONG *pulCard) override
    {
        if (!tt_probe_write_obj(pulCard)) return E_POINTER;
        uint64_t total = 0;
        {
            tt::ScopedLock lk(mu_);
            for (const auto &s : segs_) {
                if (s.second >= start) {
                    ULONG lo = s.first > start ? s.first : start;
                    total += (uint64_t)(s.second - lo) + 1ull;
                }
            }
        }
        ULONG card = total > 0xFFFFFFFFull ? 0xFFFFFFFFu : (ULONG)total;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pulCard), card) ? S_OK : E_POINTER;
    }
};

/* ---- IHashTable ---- */
struct IHashTable_w4 : tt::IUnknown {
    virtual HRESULT WINAPI Init(DWORD dwSize, BOOL fDupeKeys) = 0;
    virtual HRESULT WINAPI Insert(LPCSTR psz, void *pv, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI Replace(LPCSTR psz, void *pv) = 0;
    virtual HRESULT WINAPI Find(LPCSTR psz, BOOL fRemove, void **ppv) = 0;
    virtual HRESULT WINAPI Remove(LPCSTR psz, void **ppv, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI Reset(void) = 0;
    virtual HRESULT WINAPI Next(ULONG cFetch, void **prgpv, ULONG *pcFetched) = 0;
    virtual HRESULT WINAPI Stats(void) = 0;
};

class MimeHashTableImpl final : public IHashTable_w4 {
    std::atomic<ULONG> ref_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    bool dupes_ = false;
    std::vector<std::pair<std::string, void *>> entries_;
    size_t cursor_ = 0;
public:
    MimeHashTableImpl(DWORD sz, BOOL dupes) : dupes_(dupes != 0) { if (sz > 0 && sz <= 65536u) entries_.reserve(sz); }
    ~MimeHashTableImpl() { pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT hr = tt_com_qi_check1(tt_refiid_ptr(riid), ppv, &kIID_IHashTable_w4, true);
        if (hr != S_OK) return hr;
        AddRef();
        return tt_com_qi_publish_ref(ppv, static_cast<IHashTable_w4 *>(this), static_cast<IHashTable_w4 *>(this));
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override { ULONG r = ref_.fetch_sub(1, std::memory_order_acq_rel) - 1; if (!r) delete this; return r; }
    HRESULT WINAPI Init(DWORD, BOOL fDupeKeys) override { tt::SysvScopedLock lk(mu_); dupes_ = fDupeKeys != 0; entries_.clear(); cursor_ = 0; return S_OK; }
    HRESULT WINAPI Insert(LPCSTR psz, void *pv, DWORD) override
    {
        std::string k;
        if (!w4_read_astr(psz, k)) return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        if (!dupes_) {
            for (const auto &e : entries_) {
                if (tt_ascii_strcasecmp(e.first.c_str(), k.c_str()) == 0) return (HRESULT)0x800C000Eu;
            }
        }
        if (!tt::try_vec_grow(entries_, entries_.size() + 1u)) return E_OUTOFMEMORY;
        entries_.emplace_back(std::move(k), pv);
        return S_OK;
    }
    HRESULT WINAPI Replace(LPCSTR psz, void *pv) override
    {
        std::string k;
        if (!w4_read_astr(psz, k)) return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        for (auto &e : entries_) {
            if (tt_ascii_strcasecmp(e.first.c_str(), k.c_str()) == 0) { e.second = pv; return S_OK; }
        }
        if (!tt::try_vec_grow(entries_, entries_.size() + 1u)) return E_OUTOFMEMORY;
        entries_.emplace_back(std::move(k), pv);
        return S_OK;
    }
    HRESULT WINAPI Find(LPCSTR psz, BOOL fRemove, void **ppv) override
    {
        if (ppv && !tt_probe_out_ptr(ppv)) return E_POINTER;
        std::string k;
        if (!w4_read_astr(psz, k)) return E_INVALIDARG;
        void *found_val = nullptr;
        std::string removed_key;
        bool found = false;
        {
            tt::SysvScopedLock lk(mu_);
            for (auto it = entries_.begin(); it != entries_.end(); ++it) {
                if (tt_ascii_strcasecmp(it->first.c_str(), k.c_str()) == 0) {
                    found_val = it->second;
                    found = true;
                    if (fRemove) {
                        removed_key = std::move(it->first);
                        entries_.erase(it);
                    }
                    break;
                }
            }
        }
        if (found && ppv && !tt::com_poke_ptr_ms(ppv, found_val)) {
            if (fRemove) {
                tt::SysvScopedLock lk(mu_);
                if (tt::try_vec_grow(entries_, entries_.size() + 1u))
                    entries_.emplace_back(std::move(removed_key), found_val);
            }
            return E_POINTER;
        }
        return found ? S_OK : MIME_E_NOT_FOUND_W4;
    }
    HRESULT WINAPI Remove(LPCSTR psz, void **ppv, DWORD) override { return Find(psz, TRUE, ppv); }
    HRESULT WINAPI Reset() override { tt::ScopedLock lk(mu_); cursor_ = 0; return S_OK; }
    HRESULT WINAPI Next(ULONG cFetch, void **prgpv, ULONG *pcFetched) override
    {
        if (!tt_probe_write_array(prgpv, cFetch, sizeof(void *))) return E_POINTER;
        if (pcFetched && !tt_probe_write_obj(pcFetched)) return E_POINTER;
        std::vector<void *> out;
        size_t start = 0;
        {
            tt::SysvScopedLock lk(mu_);
            start = cursor_;
            size_t avail = start < entries_.size() ? (entries_.size() - start) : 0;
            size_t take = std::min<size_t>(cFetch, avail);
            if (take > 0 && !tt::try_vec_grow(out, take)) return E_OUTOFMEMORY;
            for (size_t i = 0; i < take; i++) out.push_back(entries_[start + i].second);
        }
        ULONG fetched = (ULONG)out.size();
        if (fetched && !tt_poke_copy(prgpv, out.data(), out.size() * sizeof(void *))) return E_POINTER;
        if (pcFetched && !tt_poke_copy(pcFetched, &fetched, sizeof(fetched))) {
            if (fetched) (void)tt_poke_zero(prgpv, out.size() * sizeof(void *));
            return E_POINTER;
        }
        if (fetched) {
            tt::SysvScopedLock lk(mu_);
            if (cursor_ == start) cursor_ = start + fetched;
        }
        return fetched == cFetch ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Stats() override { return S_OK; }
};

/* ---- IMimeHeaderTable ---- */
struct FINDHEADER_W4_ { LPCSTR pszHeader; DWORD dwReserved; };
struct HEADERROWINFO_W4_ { DWORD dwRowNumber; ULONG cboffStart, cboffColon, cboffEnd; };

struct IMimeHeaderTable_w4 : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI IsDirty(void) = 0;
    virtual HRESULT WINAPI Load(IStream_w4 *pStm) = 0;
    virtual HRESULT WINAPI Save(IStream_w4 *pStm, BOOL fClearDirty) = 0;
    virtual HRESULT WINAPI GetSizeMax(uint64_t *pcbSize) = 0;
    virtual HRESULT WINAPI FindFirstRow(FINDHEADER_W4_ *header, HANDLE *row) = 0;
    virtual HRESULT WINAPI FindNextRow(FINDHEADER_W4_ *header, HANDLE *row) = 0;
    virtual HRESULT WINAPI CountRows(LPCSTR header, ULONG *rows) = 0;
    virtual HRESULT WINAPI AppendRow(LPCSTR header, DWORD flags, LPCSTR data, ULONG count, HANDLE *row) = 0;
    virtual HRESULT WINAPI DeleteRow(HANDLE row) = 0;
    virtual HRESULT WINAPI GetRowData(HANDLE row, DWORD flags, LPSTR *data, ULONG *count) = 0;
    virtual HRESULT WINAPI SetRowData(HANDLE row, DWORD flags, LPCSTR data, ULONG count) = 0;
    virtual HRESULT WINAPI GetRowInfo(HANDLE row, HEADERROWINFO_W4_ *info) = 0;
    virtual HRESULT WINAPI SetRowNumber(HANDLE row, DWORD row_number) = 0;
    virtual HRESULT WINAPI EnumRows(LPCSTR header, DWORD flags, void **ppEnum) = 0;
    virtual HRESULT WINAPI Clone(IMimeHeaderTable_w4 **ppTable) = 0;
    virtual HRESULT WINAPI BindToObject(const GUID &riid, void **ppvObject) = 0;
};

class MimeHeaderTableImpl final : public IMimeHeaderTable_w4 {
    std::atomic<ULONG> ref_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    struct Row_ { uintptr_t id; std::string name; std::string data; };
    std::vector<Row_> rows_;
    uintptr_t next_id_ = 1;
    bool dirty_ = false;
public:
    ~MimeHeaderTableImpl() { pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        static const GUID *const kIids[] = { &kIID_IPersist_w4, &kIID_IPersistStream_w4, &kIID_IMimeHeaderTable_w4 };
        HRESULT hr = tt_com_qi_check(tt_refiid_ptr(riid), ppv, kIids, 3, true);
        if (hr != S_OK) return hr;
        AddRef();
        return tt_com_qi_publish_ref(ppv, static_cast<IMimeHeaderTable_w4 *>(this), static_cast<IMimeHeaderTable_w4 *>(this));
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override { ULONG r = ref_.fetch_sub(1, std::memory_order_acq_rel) - 1; if (!r) delete this; return r; }
    HRESULT WINAPI GetClassID(GUID *p) override
    {
        return (p && tt_probe_poke_copy(p, &kIID_IMimeHeaderTable_w4, sizeof(GUID))) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI IsDirty() override { tt::ScopedLock lk(mu_); return dirty_ ? S_OK : S_FALSE; }
    HRESULT WINAPI Load(IStream_w4 *pStm) override
    {
        if (!tt_probe_com_slots(pStm, {3}, false)) return E_INVALIDARG;
        tt::CallRefs refs; AddRef(); refs.hold(this);
        auto *raw = new (std::nothrow) std::string();
        if (!raw) return E_OUTOFMEMORY;
        refs.hold(raw, [](void *p) { delete static_cast<std::string *>(p); });
        for (;;) {
            char ch = 0;
            size_t got = 0;
            HRESULT rhr = tt_istream_read_exact(pStm, &ch, 1, &got, S_OK);
            if (FAILED(rhr)) return rhr;
            if (got == 0) break;
            if (!tt::try_str_reserve(*raw, raw->size() + 1)) return E_OUTOFMEMORY;
            raw->push_back(ch);
            size_t n = raw->size();
            if ((n >= 4 && raw->compare(n - 4, 4, "\r\n\r\n") == 0) ||
                (n >= 2 && raw->compare(n - 2, 2, "\n\n") == 0)) break;
        }
        std::vector<Row_> next_rows;
        size_t p = 0;
        while (p < raw->size()) {
            size_t eol = raw->find('\n', p);
            if (eol == std::string::npos) eol = raw->size();
            size_t len = eol - p;
            if (len > 0 && (*raw)[p + len - 1u] == '\r') len--;
            std::string_view line(raw->data() + p, len);
            p = eol + 1u;
            size_t col = line.find(':');
            if (col == std::string_view::npos) continue;
            std::string_view nm = line.substr(0, col);
            size_t vs = col + 1u;
            while (vs < line.size() && (line[vs] == ' ' || line[vs] == '\t')) vs++;
            std::string_view val = line.substr(vs);
            Row_ r{ 0, {}, {} };
            if (!tt::try_str_reserve(r.name, nm.size()) ||
                !tt::try_str_reserve(r.data, val.size()) ||
                !tt::try_vec_grow(next_rows, next_rows.size() + 1u))
                return E_OUTOFMEMORY;
            r.name.assign(nm.data(), nm.size());
            r.data.assign(val.data(), val.size());
            next_rows.push_back(std::move(r));
        }
        tt::SysvScopedLock lk(mu_);
        for (auto &r : next_rows) r.id = next_id_++;
        rows_.swap(next_rows);
        dirty_ = false;
        return S_OK;
    }
    HRESULT WINAPI Save(IStream_w4 *pStm, BOOL fClearDirty) override
    {
        if (!tt_probe_com_slots(pStm, {4}, false)) return E_INVALIDARG;
        tt::CallRefs refs; AddRef(); refs.hold(this);
        tt::Box<std::string> out;
        if (!out) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock lk(mu_);
            for (const auto &r : rows_) {
                size_t need = 0;
                if (!tt::checked_add(out->size(), r.name.size(), &need) ||
                    !tt::checked_add(need, r.data.size(), &need) ||
                    !tt::checked_add(need, (size_t)4u, &need) ||
                    !tt::try_str_reserve(*out, need))
                    return E_OUTOFMEMORY;
                *out += r.name; *out += ": "; *out += r.data; *out += "\r\n";
            }
            size_t need = 0;
            if (!tt::checked_add(out->size(), (size_t)2u, &need) || !tt::try_str_reserve(*out, need))
                return E_OUTOFMEMORY;
            *out += "\r\n";
        }
        HRESULT hr = tt_istream_write_all(pStm, out->data(), out->size());
        if (SUCCEEDED(hr) && fClearDirty) {
            tt::SysvScopedLock lk(mu_);
            dirty_ = false;
        }
        return hr;
    }
    HRESULT WINAPI TT_NOSP GetSizeMax(uint64_t *pcb) override
    {
        if (!tt_probe_write_obj(pcb)) return E_POINTER;
        uint64_t sz = 2;
        {
            tt::ScopedLock lk(mu_);
            for (const auto &r : rows_) sz += r.name.size() + 2u + r.data.size() + 2u;
        }
        return tt_probe_poke_copy(pcb, &sz, sizeof(sz)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI FindFirstRow(FINDHEADER_W4_ *hdr, HANDLE *row) override
    {
        FINDHEADER_W4_ hsnap{};
        if (!hdr || !tt_peek_copy(&hsnap, hdr, sizeof(hsnap)) || !tt_probe_out_ptr((void **)row)) return E_INVALIDARG;
        std::string nm;
        if (hsnap.pszHeader && !w4_read_astr(hsnap.pszHeader, nm)) return E_INVALIDARG;
        uintptr_t found_id = 0;
        bool found = false;
        {
            tt::SysvScopedLock lk(mu_);
            for (size_t i = 0; i < rows_.size(); i++) {
                if (nm.empty() || tt_ascii_strcasecmp(rows_[i].name.c_str(), nm.c_str()) == 0) {
                    found_id = rows_[i].id;
                    found = true;
                    break;
                }
            }
        }
        if (!found) return MIME_E_NOT_FOUND_W4;
        return tt::com_poke_ptr_ms(reinterpret_cast<void **>(row), (void *)found_id) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI FindNextRow(FINDHEADER_W4_ *hdr, HANDLE *row) override
    {
        FINDHEADER_W4_ hsnap{};
        HANDLE cur_h = nullptr;
        if (!hdr || !tt_peek_copy(&hsnap, hdr, sizeof(hsnap)) || !tt_probe_write_obj(row) ||
            !tt_peek_copy(&cur_h, row, sizeof(cur_h)))
            return E_INVALIDARG;
        std::string nm;
        if (hsnap.pszHeader && !w4_read_astr(hsnap.pszHeader, nm)) return E_INVALIDARG;
        uintptr_t cur = (uintptr_t)cur_h;
        if (!tt::com_clear(row)) return E_POINTER;
        uintptr_t found_id = 0;
        bool found = false;
        {
            tt::SysvScopedLock lk(mu_);
            bool seen = (cur == 0);
            for (const auto &r : rows_) {
                if (!seen) { if (r.id == cur) seen = true; continue; }
                if (nm.empty() || tt_ascii_strcasecmp(r.name.c_str(), nm.c_str()) == 0) {
                    found_id = r.id;
                    found = true;
                    break;
                }
            }
        }
        if (!found) return MIME_E_NOT_FOUND_W4;
        return tt::com_poke_ptr_ms(reinterpret_cast<void **>(row), (void *)found_id) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI CountRows(LPCSTR header, ULONG *rows) override
    {
        if (!tt_probe_write_obj(rows)) return E_POINTER;
        std::string nm;
        if (header && !w4_read_astr(header, nm)) return E_INVALIDARG;
        ULONG c = 0;
        {
            tt::SysvScopedLock lk(mu_);
            for (const auto &r : rows_) {
                if (nm.empty() || tt_ascii_strcasecmp(r.name.c_str(), nm.c_str()) == 0) c++;
            }
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(rows), c) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI AppendRow(LPCSTR header, DWORD, LPCSTR data, ULONG count, HANDLE *row) override
    {
        if (row && !tt_probe_out_ptr((void **)row)) return E_POINTER;
        std::string nm, val;
        if (!w4_read_astr(header, nm) || nm.empty()) return E_INVALIDARG;
        if (data && count > 0) {
            if (!tt_mem_readable(data, count)) return E_INVALIDARG;
            if (!tt::try_str_reset_resize(val, count)) return E_OUTOFMEMORY;
            if (!tt_peek_copy(&val[0], data, count)) return E_INVALIDARG;
        } else if (data) {
            if (!w4_read_astr(data, val)) return E_INVALIDARG;
        }
        uintptr_t id = 0;
        {
            tt::SysvScopedLock lk(mu_);
            if (!tt::try_vec_grow(rows_, rows_.size() + 1u)) return E_OUTOFMEMORY;
            id = next_id_++;
            rows_.push_back({ id, std::move(nm), std::move(val) });
            dirty_ = true;
        }
        if (row && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(row), (void *)id)) {
            tt::SysvScopedLock lk(mu_);
            for (auto it = rows_.begin(); it != rows_.end(); ++it) {
                if (it->id == id) { rows_.erase(it); break; }
            }
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI DeleteRow(HANDLE row) override
    {
        uintptr_t id = (uintptr_t)row;
        tt::SysvScopedLock lk(mu_);
        for (auto it = rows_.begin(); it != rows_.end(); ++it) {
            if (it->id == id) { rows_.erase(it); dirty_ = true; return S_OK; }
        }
        return MIME_E_NOT_FOUND_W4;
    }
    HRESULT WINAPI GetRowData(HANDLE row, DWORD flags, LPSTR *data, ULONG *count) override
    {
        if (!tt_probe_write_obj(data) || !tt_probe_write_obj(count)) return E_POINTER;
        if (!tt::com_clear(data) || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(count), 0)) return E_POINTER;
        std::string out;
        bool found = false;
        {
            tt::SysvScopedLock lk(mu_);
            for (const auto &r : rows_) {
                if (r.id == (uintptr_t)row) {
                    out = (flags & 1u /* HTF_NAMEINDATA */) ? (r.name + ": " + r.data) : r.data;
                    found = true;
                    break;
                }
            }
        }
        if (!found) return MIME_E_NOT_FOUND_W4;
        LPSTR res = w4_co_strdup_a(out);
        if (!res) return E_OUTOFMEMORY;
        ULONG sz = (ULONG)out.size();
        if (!tt_probe_poke_copy(count, &sz, sizeof(sz))) {
            tt_CoTaskMemFree(res);
            return E_POINTER;
        }
        if (!tt_probe_poke_copy(data, &res, sizeof(res))) {
            ULONG zero = 0;
            (void)tt_probe_poke_copy(count, &zero, sizeof(zero));
            tt_CoTaskMemFree(res);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI SetRowData(HANDLE row, DWORD, LPCSTR data, ULONG count) override
    {
        std::string val;
        if (data && count > 0) {
            if (!tt_mem_readable(data, count)) return E_INVALIDARG;
            if (!tt::try_str_reset_resize(val, count)) return E_OUTOFMEMORY;
            if (!tt_peek_copy(&val[0], data, count)) return E_INVALIDARG;
        } else if (data) {
            if (!w4_read_astr(data, val)) return E_INVALIDARG;
        }
        tt::SysvScopedLock lk(mu_);
        for (auto &r : rows_) {
            if (r.id == (uintptr_t)row) { r.data = std::move(val); dirty_ = true; return S_OK; }
        }
        return MIME_E_NOT_FOUND_W4;
    }
    HRESULT WINAPI TT_NOSP GetRowInfo(HANDLE row, HEADERROWINFO_W4_ *info) override
    {
        if (!tt_probe_write_obj(info)) return E_POINTER;
        HEADERROWINFO_W4_ local{};
        bool found = false;
        {
            tt::ScopedLock lk(mu_);
            ULONG off = 0;
            for (size_t i = 0; i < rows_.size(); i++) {
                const auto &r = rows_[i];
                if (r.id == (uintptr_t)row) {
                    local.dwRowNumber = (DWORD)i;
                    local.cboffStart = off;
                    local.cboffColon = off + (ULONG)r.name.size();
                    local.cboffEnd = off + (ULONG)(r.name.size() + 2u + r.data.size());
                    found = true;
                    break;
                }
                off += (ULONG)(r.name.size() + 2u + r.data.size() + 2u);
            }
        }
        if (!found) return MIME_E_NOT_FOUND_W4;
        return tt_probe_poke_copy(info, &local, sizeof(local)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetRowNumber(HANDLE row, DWORD row_number) override
    {
        tt::SysvScopedLock lk(mu_);
        for (size_t i = 0; i < rows_.size(); i++) {
            if (rows_[i].id == (uintptr_t)row) {
                Row_ item = std::move(rows_[i]);
                rows_.erase(rows_.begin() + (ptrdiff_t)i);
                size_t dst = row_number < rows_.size() ? (size_t)row_number : rows_.size();
                rows_.insert(rows_.begin() + (ptrdiff_t)dst, std::move(item));
                dirty_ = true;
                return S_OK;
            }
        }
        return MIME_E_NOT_FOUND_W4;
    }
    HRESULT WINAPI EnumRows(LPCSTR, DWORD, void **ppEnum) override
    {
        if (ppEnum && !tt_probe_out_ptr(ppEnum)) return E_POINTER;
        return S_FALSE;
    }
    HRESULT WINAPI Clone(IMimeHeaderTable_w4 **ppTable) override
    {
        if (!tt_probe_out_ptr((void **)ppTable)) return E_POINTER;
        auto *c = new (std::nothrow) MimeHeaderTableImpl();
        if (!c) return E_OUTOFMEMORY;
        bool oom = false;
        {
            tt::SysvScopedLock lk(mu_);
            if (!tt::try_vec_grow(c->rows_, rows_.size())) {
                oom = true;
            } else {
                for (const auto &r : rows_) {
                    Row_ rc{};
                    if (!tt::try_str_reserve(rc.name, r.name.size()) ||
                        !tt::try_str_reserve(rc.data, r.data.size())) {
                        oom = true;
                        break;
                    }
                    rc.id = r.id;
                    rc.name = r.name;
                    rc.data = r.data;
                    c->rows_.push_back(std::move(rc));
                }
                if (!oom) c->next_id_ = next_id_;
            }
        }
        if (oom) { c->Release(); return E_OUTOFMEMORY; }
        return tt::com_publish_owned(ppTable, static_cast<IMimeHeaderTable_w4 *>(c), c);
    }
    HRESULT WINAPI BindToObject(const GUID &riid, void **ppv) override { return QueryInterface(riid, ppv); }
};

/* ---- IMimeMessageParts ---- */
/* ---- Shared inetcomm helpers ---- */

static HRESULT inetcomm_create_clsid(const GUID &clsid, const GUID &iid, void **ppv)
{
    if (!tt_probe_out_ptr(ppv)) return E_POINTER;
    typedef HRESULT (WINAPI *dgco_t)(const GUID *, const GUID *, void **);
    auto dgco = W4_API("inetcomm", "DllGetClassObject", dgco_t);
    if (!dgco) return E_FAIL;
    IClassFactory_w4 *cf = nullptr;
    HRESULT hr = dgco(&clsid, &kIID_IClassFactory_w4, (void **)&cf);
    if (FAILED(hr) || !cf) return FAILED(hr) ? hr : E_FAIL;
    tt::CallRefs refs;
    w4_hold_com(refs, cf);
    if (!tt_probe_com_slots(cf, {3}, false)) return E_FAIL;
    void *res = nullptr;
    { tt::AppCall app; hr = cf->CreateInstance(nullptr, iid, &res); }
    if (FAILED(hr)) return hr;
    if (!tt::com_poke_ptr_ms(ppv, res)) {
        if (res) tt_com_release_safe_ms(res);
        return E_POINTER;
    }
    return hr;
}

struct MimeExtMap_ { const char *ext; const char *ct; };
static const MimeExtMap_ kMimeExtMap[] = {
    { ".txt",  "text/plain" },
    { ".htm",  "text/html" },
    { ".html", "text/html" },
    { ".xml",  "text/xml" },
    { ".css",  "text/css" },
    { ".csv",  "text/csv" },
    { ".jpg",  "image/jpeg" },
    { ".jpeg", "image/jpeg" },
    { ".png",  "image/png" },
    { ".gif",  "image/gif" },
    { ".bmp",  "image/bmp" },
    { ".pdf",  "application/pdf" },
    { ".zip",  "application/zip" },
    { ".eml",  "message/rfc822" },
    { ".mht",  "message/rfc822" },
    { ".wav",  "audio/wav" },
    { ".mp3",  "audio/mpeg" },
    { ".mp4",  "video/mp4" },
    { ".json", "application/json" },
    { ".bin",  "application/octet-stream" },
};

static std::string mime_ext_for_ct(const std::string &ct)
{
    for (const auto &m : kMimeExtMap) {
        if (tt_ascii_strcasecmp(m.ct, ct.c_str()) == 0) return m.ext;
    }
    return ".dat";
}

static std::string mime_ct_for_ext(const std::string &ext)
{
    std::string e = ext;
    if (!e.empty() && e[0] != '.') e.insert(e.begin(), '.');
    for (const auto &m : kMimeExtMap) {
        if (tt_ascii_strcasecmp(m.ext, e.c_str()) == 0) return m.ct;
    }
    return "application/octet-stream";
}

/* S/MIME Capabilities context */
struct SMimeAlgEntry_ {
    std::vector<BYTE> oid_der;
    std::string name;
    DWORD bits;
    bool is_hash;
};

struct SMimeCapCtx_ {
    std::vector<SMimeAlgEntry_> algs;
};

struct AttachData_ {
    std::u16string path;
    std::u16string name;
    uint64_t size = 0;
    IStream_w4 *stream = nullptr;
};

static pthread_mutex_t g_ic_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<SMimeCapCtx_ *> g_smime_caps;
static std::unordered_set<AttachData_ *> g_attach_data;
static std::u16string g_last_open_dir;
static std::atomic<uint32_t> g_mime_id_seq{1};

struct KnownOidInfo_ {
    const BYTE *der;
    size_t len;
    const char *name;
    DWORD bits;
    bool is_hash;
};

static const BYTE kOidAes256[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2A };
static const BYTE kOidAes192[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x16 };
static const BYTE kOidAes128[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02 };
static const BYTE kOid3Des[]   = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x03, 0x07 };
static const BYTE kOidRc2[]    = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x03, 0x02 };
static const BYTE kOidDes[]    = { 0x2B, 0x0E, 0x03, 0x02, 0x07 };
static const BYTE kOidSha256[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 };
static const BYTE kOidSha1[]   = { 0x2B, 0x0E, 0x03, 0x02, 0x1A };
static const BYTE kOidMd5[]    = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x05 };

static const KnownOidInfo_ kKnownOids[] = {
    { kOidAes256, sizeof(kOidAes256), "2.16.840.1.101.3.4.1.42", 256, false },
    { kOidAes192, sizeof(kOidAes192), "2.16.840.1.101.3.4.1.22", 192, false },
    { kOidAes128, sizeof(kOidAes128), "2.16.840.1.101.3.4.1.2",  128, false },
    { kOid3Des,   sizeof(kOid3Des),   "1.2.840.113549.3.7",      168, false },
    { kOidRc2,    sizeof(kOidRc2),    "1.2.840.113549.3.2",      128, false },
    { kOidDes,    sizeof(kOidDes),    "1.3.14.3.2.7",             56, false },
    { kOidSha256, sizeof(kOidSha256), "2.16.840.1.101.3.4.2.1",  256, true  },
    { kOidSha1,   sizeof(kOidSha1),   "1.3.14.3.2.26",           160, true  },
    { kOidMd5,    sizeof(kOidMd5),    "1.2.840.113549.2.5",      128, true  },
};

static const KnownOidInfo_ *smime_match_oid(const BYTE *buf, DWORD len)
{
    if (!buf || len == 0) return nullptr;
    for (const auto &k : kKnownOids) {
        if (len >= k.len) {
            for (DWORD i = 0; i + k.len <= len; i++) {
                if (memcmp(buf + i, k.der, k.len) == 0) return &k;
            }
        }
        size_t nlen = strlen(k.name);
        if (len >= nlen) {
            for (DWORD i = 0; i + nlen <= len; i++) {
                if (memcmp(buf + i, k.name, nlen) == 0) return &k;
            }
        }
    }
    return nullptr;
}

static const KnownOidInfo_ *const kSmimeBadRead = reinterpret_cast<const KnownOidInfo_ *>((uintptr_t)-1);

static WINAPI [[gnu::noinline]] const KnownOidInfo_ *smime_match_oid_guest(const BYTE *pb, DWORD cb)
{
    if (!pb || cb == 0) return nullptr;
    if (cb <= 256u) {
        BYTE tmp[256];
        if (!tt_peek_copy(tmp, pb, cb)) return kSmimeBadRead;
        return smime_match_oid(tmp, cb);
    }
    tt::TryBuf buf;
    if (!buf.resize(cb) || !tt_peek_copy(buf.data(), pb, cb)) return kSmimeBadRead;
    return smime_match_oid(reinterpret_cast<const BYTE *>(buf.data()), cb);
}

static std::string mime_b64_decode_str(const std::string &in)
{
    size_t eq = in.find('=');
    std::vector<uint8_t> dec;
    tt_base64_decode(in.data(), eq == std::string::npos ? in.size() : eq, dec, TT_B64_IGNORE_BAD);
    return std::string(dec.begin(), dec.end());
}

static int mime_hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

static std::string mime_decode_rfc2047(const std::string &in, bool *used_out)
{
    *used_out = false;
    std::string out;
    size_t i = 0, n = in.size();
    while (i < n) {
        if (i + 2 < n && in[i] == '=' && in[i + 1] == '?') {
            size_t q1 = in.find('?', i + 2);
            size_t q2 = (q1 != std::string::npos) ? in.find('?', q1 + 1) : std::string::npos;
            size_t end = (q2 != std::string::npos) ? in.find("?=", q2 + 1) : std::string::npos;
            if (end != std::string::npos && q2 == q1 + 2) {
                char enc = in[q1 + 1];
                std::string payload = in.substr(q2 + 1, end - (q2 + 1));
                if (enc == 'B' || enc == 'b') {
                    out += mime_b64_decode_str(payload);
                    *used_out = true;
                    i = end + 2;
                    continue;
                }
                if (enc == 'Q' || enc == 'q') {
                    for (size_t j = 0; j < payload.size(); j++) {
                        if (payload[j] == '_') out.push_back(' ');
                        else if (payload[j] == '=' && j + 2 < payload.size()) {
                            int hi = mime_hex_nibble(payload[j + 1]);
                            int lo = mime_hex_nibble(payload[j + 2]);
                            if (hi >= 0 && lo >= 0) { out.push_back((char)((hi << 4) | lo)); j += 2; }
                            else out.push_back(payload[j]);
                        } else out.push_back(payload[j]);
                    }
                    *used_out = true;
                    i = end + 2;
                    continue;
                }
            }
        }
        out.push_back(in[i++]);
    }
    return out;
}

struct ADDRESSPROPS_W4_ {
    DWORD dwProps;
    HANDLE hAddress;
    DWORD ietFriendly;
    HANDLE hCharset;
    DWORD dwAdrType;
    LPSTR pszFriendly;
    LPWSTR pwszReserved;
    LPSTR pszEmail;
    DWORD certstate;
    struct { ULONG cbSize; BYTE *pBlobData; } tbSigning;
    struct { ULONG cbSize; BYTE *pBlobData; } tbEncryption;
    DWORD dwCookie;
    DWORD dwReserved1;
    DWORD dwReserved2;
};
#if TT_64
static_assert(offsetof(ADDRESSPROPS_W4_, hCharset) == 24, "ADDRESSPROPS_W4_::hCharset x64");
static_assert(offsetof(ADDRESSPROPS_W4_, dwAdrType) == 32, "ADDRESSPROPS_W4_::dwAdrType x64");
static_assert(offsetof(ADDRESSPROPS_W4_, pszEmail) == 56, "ADDRESSPROPS_W4_::pszEmail x64");
static_assert(offsetof(ADDRESSPROPS_W4_, certstate) == 64, "ADDRESSPROPS_W4_::certstate x64");
static_assert(sizeof(ADDRESSPROPS_W4_) == 120, "ADDRESSPROPS_W4_ size x64");
#else
static_assert(offsetof(ADDRESSPROPS_W4_, hCharset) == 12, "ADDRESSPROPS_W4_::hCharset i386");
static_assert(offsetof(ADDRESSPROPS_W4_, dwAdrType) == 16, "ADDRESSPROPS_W4_::dwAdrType i386");
static_assert(offsetof(ADDRESSPROPS_W4_, pszEmail) == 28, "ADDRESSPROPS_W4_::pszEmail i386");
static_assert(offsetof(ADDRESSPROPS_W4_, certstate) == 32, "ADDRESSPROPS_W4_::certstate i386");
static_assert(sizeof(ADDRESSPROPS_W4_) == 64, "ADDRESSPROPS_W4_ size i386");
#endif

struct ADDRESSLIST_W4_ {
    ULONG cAdrs;
    ADDRESSPROPS_W4_ *prgAdr;
};

static HRESULT mime_parse_rfc822_impl(DWORD dwAdrType, DWORD ietEncoding, const std::string &src,
                                      ADDRESSLIST_W4_ *pList)
{
    if (!tt_probe_write_obj(pList) || !tt_poke_zero(pList, sizeof(*pList))) return E_POINTER;
    std::vector<std::pair<std::string, std::string>> addrs;
    size_t pos = 0, n = src.size();
    while (pos < n) {
        bool in_q = false;
        bool in_angle = false;
        bool esc = false;
        int comment_depth = 0;
        size_t start = pos;
        while (pos < n) {
            char c = src[pos];
            if (esc) { esc = false; pos++; continue; }
            if ((in_q || comment_depth > 0) && c == '\\') { esc = true; pos++; continue; }
            if (comment_depth == 0 && c == '"') in_q = !in_q;
            else if (!in_q) {
                if (c == '(') comment_depth++;
                else if (c == ')' && comment_depth > 0) comment_depth--;
                else if (comment_depth == 0) {
                    if (c == '<') in_angle = true;
                    else if (c == '>') in_angle = false;
                    else if (!in_angle && (c == ',' || c == ';')) break;
                }
            }
            pos++;
        }
        std::string tok = src.substr(start, pos - start);
        if (pos < n) pos++;
        auto trim = [](std::string t) {
            size_t a = 0, b = t.size();
            while (a < b && (t[a] == ' ' || t[a] == '\t' || t[a] == '\r' || t[a] == '\n')) a++;
            while (b > a && (t[b - 1] == ' ' || t[b - 1] == '\t' || t[b - 1] == '\r' || t[b - 1] == '\n')) b--;
            return t.substr(a, b - a);
        };
        tok = trim(tok);
        if (tok.empty()) continue;
        std::string friendly, email;
        size_t lt = tok.find('<');
        size_t gt = (lt != std::string::npos) ? tok.find('>', lt + 1) : std::string::npos;
        if (lt != std::string::npos && gt != std::string::npos) {
            friendly = trim(tok.substr(0, lt));
            if (friendly.size() >= 2 && friendly.front() == '"' && friendly.back() == '"')
                friendly = friendly.substr(1, friendly.size() - 2);
            email = trim(tok.substr(lt + 1, gt - lt - 1));
        } else {
            email = tok;
        }
        if (!email.empty()) addrs.emplace_back(std::move(friendly), std::move(email));
    }
    if (addrs.empty()) return S_OK;
    auto *arr = (ADDRESSPROPS_W4_ *)tt_CoTaskMemAlloc(addrs.size() * sizeof(ADDRESSPROPS_W4_));
    if (!arr) return E_OUTOFMEMORY;
    memset(arr, 0, addrs.size() * sizeof(ADDRESSPROPS_W4_));
    for (size_t i = 0; i < addrs.size(); i++) {
        arr[i].dwAdrType = dwAdrType;
        arr[i].ietFriendly = ietEncoding;
        arr[i].dwProps = 0x00000020u /* IAP_EMAIL */ | 0x00000004u /* IAP_ADRTYPE */;
        arr[i].pszEmail = w4_co_strdup_a(addrs[i].second);
        bool oom = !arr[i].pszEmail;
        if (!oom && !addrs[i].first.empty()) {
            arr[i].dwProps |= 0x00000008u /* IAP_FRIENDLY */ | 0x00002000u /* IAP_FRIENDLYW */;
            arr[i].pszFriendly = w4_co_strdup_a(addrs[i].first);
            arr[i].pwszReserved = w4_co_strdup_w(tt_utf8_to_u16(addrs[i].first.c_str(), addrs[i].first.size()));
            if (!arr[i].pszFriendly || !arr[i].pwszReserved) oom = true;
        }
        if (oom) {
            for (size_t j = 0; j <= i; j++) {
                if (arr[j].pszEmail) tt_CoTaskMemFree(arr[j].pszEmail);
                if (arr[j].pszFriendly) tt_CoTaskMemFree(arr[j].pszFriendly);
                if (arr[j].pwszReserved) tt_CoTaskMemFree(arr[j].pwszReserved);
            }
            tt_CoTaskMemFree(arr);
            return E_OUTOFMEMORY;
        }
    }
    ADDRESSLIST_W4_ list_out{ (ULONG)addrs.size(), arr };
    if (!tt_poke_copy(pList, &list_out, sizeof(list_out))) {
        for (size_t j = 0; j < addrs.size(); j++) {
            if (arr[j].pszEmail) tt_CoTaskMemFree(arr[j].pszEmail);
            if (arr[j].pszFriendly) tt_CoTaskMemFree(arr[j].pszFriendly);
            if (arr[j].pwszReserved) tt_CoTaskMemFree(arr[j].pwszReserved);
        }
        tt_CoTaskMemFree(arr);
        return E_POINTER;
    }
    return S_OK;
}

/* ESS (RFC 2634) ASN.1 DER encode/decode helper */
struct CRYPT_ENCODE_PARA_W4_ {
    DWORD cbSize;
    void *(WINAPI *pfnAlloc)(size_t);
    void (WINAPI *pfnFree)(void *);
};

static BOOL ess_encode_impl(BYTE tag_id, const void *pvStructInfo, DWORD dwFlags,
                            const CRYPT_ENCODE_PARA_W4_ *pPara, void *pvEncoded, DWORD *pcbEncoded)
{
    if (!tt_probe_write_obj(pcbEncoded) || !pvStructInfo || !tt_mem_readable(pvStructInfo, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    BYTE payload[16];
    memset(payload, 0, sizeof(payload));
    size_t copy_n = sizeof(payload);
    if (!tt_peek_copy(payload, pvStructInfo, sizeof(payload))) {
        copy_n = sizeof(DWORD);
        if (!tt_peek_copy(payload, pvStructInfo, sizeof(DWORD))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    /* DER SEQUENCE { [0] tag_id, OCTET STRING payload } */
    BYTE der[24];
    der[0] = 0x30;
    der[1] = (BYTE)(4u + copy_n);
    der[2] = 0x02; der[3] = 0x01; der[4] = tag_id;
    der[5] = 0x04; der[6] = (BYTE)copy_n;
    memcpy(der + 7, payload, copy_n);
    DWORD total = (DWORD)(7u + copy_n);

    if (dwFlags & 0x00008000u /* CRYPT_ENCODE_ALLOC_FLAG */) {
        if (!tt_probe_out_ptr((void **)pvEncoded)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        void *buf = nullptr;
        CRYPT_ENCODE_PARA_W4_ para{};
        bool custom_alloc = false;
        if (pPara && tt_peek_copy(&para, pPara, sizeof(para))) {
            if (para.pfnAlloc) {
                if (!tt_code_callable((const void *)para.pfnAlloc)) {
                    tt_set_last_error(ERROR_INVALID_PARAMETER);
                    return FALSE;
                }
                custom_alloc = true;
                tt::AppCall app;
                buf = para.pfnAlloc(total);
            }
        }
        if (!custom_alloc) buf = tt_LocalAlloc(0x0040u /* LPTR */, total);
        if (!buf) { tt_set_last_error(ERROR_OUTOFMEMORY); return FALSE; }
        DWORD prev_cb = 0;
        bool have_prev_cb = tt_peek_u32(pcbEncoded, &prev_cb);
        if (!tt_poke_copy(buf, der, total) || !tt_poke(pcbEncoded, total) || !tt_poke((void **)pvEncoded, buf)) {
            if (have_prev_cb) (void)tt_poke(pcbEncoded, prev_cb);
            if (custom_alloc) {
                if (para.pfnFree && tt_code_callable((const void *)para.pfnFree)) {
                    tt::AppCall app;
                    para.pfnFree(buf);
                }
            } else {
                tt_LocalFree(buf);
            }
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        return TRUE;
    }
    if (!pvEncoded) {
        if (!tt_poke(pcbEncoded, total)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        return TRUE;
    }
    DWORD cap = 0;
    if (!tt_peek_u32(pcbEncoded, &cap) || !tt_poke(pcbEncoded, total)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (cap < total) {
        tt_set_last_error(ERROR_MORE_DATA);
        return FALSE;
    }
    if (!tt_mem_writable(pvEncoded, total)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_poke_copy(pvEncoded, der, total)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static BOOL ess_decode_impl(BYTE expected_tag, const BYTE *pbEncoded, DWORD cbEncoded, DWORD dwFlags,
                            const CRYPT_ENCODE_PARA_W4_ *pPara, void *pvStructInfo, DWORD *pcbStructInfo)
{
    if (!tt_probe_write_obj(pcbStructInfo) || !pbEncoded || cbEncoded < 7u ||
        !tt_mem_readable(pbEncoded, cbEncoded)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    BYTE hdr[7];
    if (!tt_peek_copy(hdr, pbEncoded, sizeof(hdr))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (hdr[0] != 0x30 || hdr[2] != 0x02 || hdr[3] != 0x01 ||
        hdr[4] != expected_tag || hdr[5] != 0x04) {
        tt_set_last_error(0x80093102u /* CRYPT_E_ASN1_BADTAG */);
        return FALSE;
    }
    DWORD plen = hdr[6];
    if (plen == 0 || 7u + plen > cbEncoded) {
        tt_set_last_error(0x80093102u);
        return FALSE;
    }
    BYTE payload[256];
    if (!tt_peek_copy(payload, pbEncoded + 7, plen)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (dwFlags & 0x00008000u /* CRYPT_DECODE_ALLOC_FLAG */) {
        if (!tt_probe_out_ptr((void **)pvStructInfo)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        void *buf = nullptr;
        CRYPT_ENCODE_PARA_W4_ para{};
        bool custom_alloc = false;
        if (pPara && tt_peek_copy(&para, pPara, sizeof(para))) {
            if (para.pfnAlloc) {
                if (!tt_code_callable((const void *)para.pfnAlloc)) {
                    tt_set_last_error(ERROR_INVALID_PARAMETER);
                    return FALSE;
                }
                custom_alloc = true;
                tt::AppCall app;
                buf = para.pfnAlloc(plen);
            }
        }
        if (!custom_alloc) buf = tt_LocalAlloc(0x0040u /* LPTR */, plen);
        if (!buf) { tt_set_last_error(ERROR_OUTOFMEMORY); return FALSE; }
        DWORD prev_cb = 0;
        bool have_prev_cb = tt_peek_u32(pcbStructInfo, &prev_cb);
        if (!tt_poke_copy(buf, payload, plen) || !tt_poke(pcbStructInfo, plen) || !tt_poke((void **)pvStructInfo, buf)) {
            if (have_prev_cb) (void)tt_poke(pcbStructInfo, prev_cb);
            if (custom_alloc) {
                if (para.pfnFree && tt_code_callable((const void *)para.pfnFree)) {
                    tt::AppCall app;
                    para.pfnFree(buf);
                }
            } else {
                tt_LocalFree(buf);
            }
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        return TRUE;
    }
    if (!pvStructInfo) {
        if (!tt_poke(pcbStructInfo, plen)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        return TRUE;
    }
    DWORD cap = 0;
    if (!tt_peek_u32(pcbStructInfo, &cap) || !tt_poke(pcbStructInfo, plen)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (cap < plen) {
        tt_set_last_error(ERROR_MORE_DATA);
        return FALSE;
    }
    if (!tt_mem_writable(pvStructInfo, plen)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_poke_copy(pvStructInfo, payload, plen)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

} // namespace tt_p4_tail_w4

extern "C" {

/* ---- Transport & RangeList factories (4) ---- */

static WINAPI HRESULT tt_CreateIMAPTransport2(void **ppTransport)
{
    if (!tt_probe_out_ptr(ppTransport)) return E_POINTER;
    typedef HRESULT (WINAPI *cimap_t)(void **);
    auto fn = W4_API("inetcomm", "CreateIMAPTransport", cimap_t);
    if (fn) return fn(ppTransport);
    return inetcomm_create_clsid(kCLSID_IIMAPTransport_w4, kIID_IUnknown_w4, ppTransport);
}

static WINAPI HRESULT tt_CreateNNTPTransport(void **ppTransport)
{
    return inetcomm_create_clsid(kCLSID_INNTPTransport_w4, kIID_IUnknown_w4, ppTransport);
}

static WINAPI HRESULT tt_CreateRASTransport(void **ppTransport)
{
    return inetcomm_create_clsid(kCLSID_IRASTransport_w4, kIID_IUnknown_w4, ppTransport);
}

static WINAPI HRESULT tt_CreateRangeList(void **ppRangeList)
{
    if (!tt_probe_out_ptr(ppRangeList)) return E_POINTER;
    auto *rl = new (std::nothrow) RangeListImpl();
    if (!rl) return E_OUTOFMEMORY;
    return tt::com_publish_owned(ppRangeList, static_cast<IRangeList_w4 *>(rl), rl);
}

/* ---- Version & Object factories (7) ---- */

static WINAPI DWORD tt_GetDllMajorVersion(void)
{
    return 6u; /* OEDLL_VERSION_6 */
}

static WINAPI HRESULT tt_MimeOleCreateBody(void **ppBody)
{
    return inetcomm_create_clsid(kCLSID_IMimeBody_w4, kIID_IMimeBody_w4, ppBody);
}

static WINAPI HRESULT tt_MimeOleCreateByteStream(void **ppStream)
{
    if (!tt_probe_out_ptr(ppStream)) return E_POINTER;
    typedef HRESULT (WINAPI *cvstm_t)(void **);
    auto fn = W4_API("inetcomm", "MimeOleCreateVirtualStream", cvstm_t);
    return fn ? fn(ppStream) : E_FAIL;
}

static WINAPI HRESULT tt_MimeOleCreatePropertySet(tt::IUnknown *pUnkOuter, void **ppPropertySet)
{
    if (!tt_probe_out_ptr(ppPropertySet)) return E_POINTER;
    if (pUnkOuter) return (HRESULT)0x80040110u; /* CLASS_E_NOAGGREGATION */
    return inetcomm_create_clsid(kCLSID_IMimeBody_w4, kIID_IMimePropertySet_w4, ppPropertySet);
}

static WINAPI HRESULT tt_MimeOleCreateHeaderTable(void **ppHeaderTable)
{
    if (!tt_probe_out_ptr(ppHeaderTable)) return E_POINTER;
    auto *ht = new (std::nothrow) MimeHeaderTableImpl();
    if (!ht) return E_OUTOFMEMORY;
    return tt::com_publish_owned(ppHeaderTable, static_cast<IMimeHeaderTable_w4 *>(ht), ht);
}

static WINAPI HRESULT tt_MimeOleCreateMessageParts(void **ppParts)
{
    return tt_inetcomm_create_message_parts(ppParts);
}

static WINAPI HRESULT tt_MimeOleCreateHashTable(DWORD dwSize, BOOL fDupeKeys, void **ppHashTable)
{
    if (!tt_probe_out_ptr(ppHashTable)) return E_POINTER;
    auto *ht = new (std::nothrow) MimeHashTableImpl(dwSize, fDupeKeys);
    if (!ht) return E_OUTOFMEMORY;
    return tt::com_publish_owned(ppHashTable, static_cast<IHashTable_w4 *>(ht), ht);
}

/* ---- Charset, Header & Property Utilities (19) ---- */

static WINAPI HRESULT tt_MimeOleSetDefaultCharset(HANDLE hCharset)
{
    typedef HRESULT (WINAPI *get_intl_t)(void **);
    auto fn = W4_API("inetcomm", "MimeOleGetInternat", get_intl_t);
    if (!fn) return E_FAIL;
    IMimeInternational_w4 *intl = nullptr;
    HRESULT hr = fn((void **)&intl);
    if (FAILED(hr) || !intl) return FAILED(hr) ? hr : E_FAIL;
    tt::CallRefs refs;
    w4_hold_com(refs, intl);
    if (!tt_probe_com_slots(intl, {3}, false)) return E_FAIL;
    tt::AppCall app;
    return intl->SetDefaultCharset(hCharset);
}

static WINAPI HRESULT tt_MimeOleGetCodePageCharset(UINT cpiCodePage, DWORD ctCsetType, HANDLE *phCharset)
{
    if (!tt_probe_out_ptr((void **)phCharset)) return E_POINTER;
    typedef HRESULT (WINAPI *get_intl_t)(void **);
    auto fn = W4_API("inetcomm", "MimeOleGetInternat", get_intl_t);
    if (!fn) return E_FAIL;
    IMimeInternational_w4 *intl = nullptr;
    HRESULT hr = fn((void **)&intl);
    if (FAILED(hr) || !intl) return FAILED(hr) ? hr : E_FAIL;
    tt::CallRefs refs;
    w4_hold_com(refs, intl);
    if (!tt_probe_com_slots(intl, {5}, false)) return E_FAIL;
    HANDLE hc = nullptr;
    { tt::AppCall app; hr = intl->GetCodePageCharset(cpiCodePage, ctCsetType, &hc); }
    if (FAILED(hr)) return hr;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(phCharset), hc) ? hr : E_POINTER;
}

static WINAPI HRESULT tt_MimeOleGetCodePageInfo(HANDLE hCharset, CODEPAGEINFO_W4_ *pCodePageInfo)
{
    if (!tt_probe_write_obj(pCodePageInfo)) return E_POINTER;
    typedef HRESULT (WINAPI *gci_t)(HANDLE, INETCSETINFO_W4_ *);
    auto gci = W4_API("inetcomm", "MimeOleGetCharsetInfo", gci_t);
    if (!gci) return E_FAIL;
    INETCSETINFO_W4_ ci{};
    HRESULT hr = gci(hCharset, &ci);
    if (FAILED(hr)) return hr;
    CODEPAGEINFO_W4_ out{};
    out.dwMask = 0x3Fu;
    out.cpiCodePage = ci.cpiInternet ? ci.cpiInternet : ci.cpiWindows;
    out.fIsValidCodePage = TRUE;
    out.ulMaxCharSize = (ci.cpiInternet == 65001u) ? 4u : 1u;
    out.fInternetCP = TRUE;
    out.cpiFamily = ci.cpiWindows;
    snprintf(out.szName, sizeof(out.szName), "%s", ci.szName);
    snprintf(out.szBodyCset, sizeof(out.szBodyCset), "%s", ci.szName);
    snprintf(out.szHeaderCset, sizeof(out.szHeaderCset), "%s", ci.szName);
    snprintf(out.szWebCset, sizeof(out.szWebCset), "%s", ci.szName);
    snprintf(out.szFixedFont, sizeof(out.szFixedFont), "Courier New");
    snprintf(out.szVariableFont, sizeof(out.szVariableFont), "Arial");
    return tt_poke_copy(pCodePageInfo, &out, sizeof(out)) ? S_OK : E_POINTER;
}

static WINAPI HRESULT tt_MimeOleDecodeHeader(HANDLE hCharset, LPCSTR pszData, MIME_PV_W4_ *pDecoded,
                                             RFC1522INFO_W4_ *pRfc1522Info)
{
    if (!tt_probe_write_obj(pDecoded)) return E_POINTER;
    if (pRfc1522Info && !tt_probe_write_obj(pRfc1522Info)) return E_POINTER;
    MIME_PV_W4_ dec_out{};
    if (!tt_peek_copy(&dec_out, pDecoded, sizeof(dec_out))) return E_POINTER;
    RFC1522INFO_W4_ info_prev{}, info_out{};
    if (pRfc1522Info && !tt_peek_copy(&info_prev, pRfc1522Info, sizeof(info_prev))) return E_POINTER;
    std::string raw;
    if (!w4_read_astr(pszData, raw)) return E_INVALIDARG;
    bool used = false;
    std::string dec = mime_decode_rfc2047(raw, &used);
    void *alloc_str = nullptr;
    if (dec_out.vt == 31 /* VT_LPWSTR */) {
        dec_out.pwszVal = w4_co_strdup_w(used ? tt_utf8_to_u16(dec.c_str(), dec.size()) : tt_acp_to_u16(dec));
        alloc_str = dec_out.pwszVal;
    } else {
        dec_out.vt = 30 /* VT_LPSTR */;
        dec_out.pszVal = w4_co_strdup_a(used ? w4_u8_to_acp(dec) : dec);
        alloc_str = dec_out.pszVal;
    }
    if (!alloc_str) return E_OUTOFMEMORY;
    if (pRfc1522Info) {
        info_out = info_prev;
        info_out.fRfc1522Used = used ? TRUE : FALSE;
        info_out.hRfc1522Cset = hCharset;
        if (!tt_poke_copy(pRfc1522Info, &info_out, sizeof(info_out))) {
            tt_CoTaskMemFree(alloc_str);
            return E_POINTER;
        }
    }
    if (!tt_poke_copy(pDecoded, &dec_out, sizeof(dec_out))) {
        if (pRfc1522Info) (void)tt_poke_copy(pRfc1522Info, &info_prev, sizeof(info_prev));
        tt_CoTaskMemFree(alloc_str);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_MimeOleEncodeHeader(HANDLE hCharset, const MIME_PV_W4_ *pData,
                                             LPSTR *ppszEncoded, RFC1522INFO_W4_ *pRfc1522Info)
{
    MIME_PV_W4_ pv{};
    if (!pData || !tt_peek_copy(&pv, pData, sizeof(pv)) || !tt_probe_write_obj(ppszEncoded)) return E_POINTER;
    if (pRfc1522Info && !tt_probe_write_obj(pRfc1522Info)) return E_POINTER;
    RFC1522INFO_W4_ info_prev{}, info_out{};
    if (pRfc1522Info && !tt_peek_copy(&info_prev, pRfc1522Info, sizeof(info_prev))) return E_POINTER;
    if (!tt::com_clear(ppszEncoded)) return E_POINTER;
    std::string utf8;
    if (pv.vt == 30 /* VT_LPSTR */) {
        std::string raw_a;
        if (!w4_read_astr(pv.pszVal, raw_a)) return E_INVALIDARG;
        utf8 = w4_acp_to_u8(raw_a);
    } else if (pv.vt == 31 /* VT_LPWSTR */ || pv.vt == 8 /* VT_BSTR */) {
        std::u16string ws;
        if (!w4_read_wstr(pv.pwszVal, ws)) return E_INVALIDARG;
        utf8 = tt_u16_to_utf8(ws);
    } else {
        return E_INVALIDARG;
    }
    bool need_enc = false;
    for (unsigned char c : utf8) { if (c >= 0x80u) { need_enc = true; break; } }
    std::string out = need_enc ? ("=?utf-8?B?" + tt_base64_encode(utf8.data(), utf8.size()) + "?=") : utf8;
    LPSTR res = w4_co_strdup_a(out);
    if (!res) return E_OUTOFMEMORY;
    if (pRfc1522Info) {
        info_out = info_prev;
        info_out.fRfc1522Used = need_enc ? TRUE : FALSE;
        info_out.hRfc1522Cset = hCharset;
        if (!tt_poke_copy(pRfc1522Info, &info_out, sizeof(info_out))) {
            tt_CoTaskMemFree(res);
            return E_POINTER;
        }
    }
    if (!tt_probe_poke_copy(ppszEncoded, &res, sizeof(res))) {
        if (pRfc1522Info) (void)tt_poke_copy(pRfc1522Info, &info_prev, sizeof(info_prev));
        tt_CoTaskMemFree(res);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_MimeOleGetPropA(IMimePropertySet_w4 *pPropSet, LPCSTR pszName, DWORD dwFlags, LPSTR *ppszData)
{
    if (!tt_probe_out_ptr((void **)ppszData)) return E_POINTER;
    if (!tt_probe_com_slots(pPropSet, {11}, false)) return E_INVALIDARG;
    MIME_PV_W4_ pv{};
    pv.vt = 30 /* VT_LPSTR */;
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = pPropSet->GetProp(pszName, dwFlags, &pv); }
    if (FAILED(hr)) return hr;
    if (!tt_poke_copy(ppszData, &pv.pszVal, sizeof(pv.pszVal))) {
        if (pv.pszVal) tt_CoTaskMemFree(pv.pszVal);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_MimeOleGetPropW(IMimePropertySet_w4 *pPropSet, LPCSTR pszName, DWORD dwFlags, LPWSTR *ppszData)
{
    if (!tt_probe_out_ptr((void **)ppszData)) return E_POINTER;
    if (!tt_probe_com_slots(pPropSet, {11}, false)) return E_INVALIDARG;
    MIME_PV_W4_ pv{};
    pv.vt = 31 /* VT_LPWSTR */;
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = pPropSet->GetProp(pszName, dwFlags, &pv); }
    if (FAILED(hr)) return hr;
    if (!tt_poke_copy(ppszData, &pv.pwszVal, sizeof(pv.pwszVal))) {
        if (pv.pwszVal) tt_CoTaskMemFree(pv.pwszVal);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_MimeOleSetPropA(IMimePropertySet_w4 *pPropSet, LPCSTR pszName, DWORD dwFlags, LPCSTR pszData)
{
    if (!tt_probe_com_slots(pPropSet, {12}, false)) return E_INVALIDARG;
    MIME_PV_W4_ pv{};
    pv.vt = 30 /* VT_LPSTR */;
    pv.pszVal = (LPSTR)pszData;
    tt::AppCall app;
    return pPropSet->SetProp(pszName, dwFlags, &pv);
}

static WINAPI HRESULT tt_MimeOleSetPropW(IMimePropertySet_w4 *pPropSet, LPCSTR pszName, DWORD dwFlags, LPCWSTR pszData)
{
    if (!tt_probe_com_slots(pPropSet, {12}, false)) return E_INVALIDARG;
    MIME_PV_W4_ pv{};
    pv.vt = 31 /* VT_LPWSTR */;
    pv.pwszVal = (LPWSTR)pszData;
    tt::AppCall app;
    return pPropSet->SetProp(pszName, dwFlags, &pv);
}

static WINAPI HRESULT tt_MimeOleGetBodyPropA(IMimeMessageTree_w4 *pTree, HANDLE hBody, LPCSTR pszName,
                                             DWORD dwFlags, LPSTR *ppszData)
{
    if (!tt_probe_out_ptr((void **)ppszData)) return E_POINTER;
    if (!tt_probe_com_slots(pTree, {33}, false)) return E_INVALIDARG;
    MIME_PV_W4_ pv{};
    pv.vt = 30 /* VT_LPSTR */;
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = pTree->GetBodyProp(hBody, pszName, dwFlags, &pv); }
    if (FAILED(hr)) return hr;
    if (!tt_poke_copy(ppszData, &pv.pszVal, sizeof(pv.pszVal))) {
        if (pv.pszVal) tt_CoTaskMemFree(pv.pszVal);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_MimeOleGetBodyPropW(IMimeMessageTree_w4 *pTree, HANDLE hBody, LPCSTR pszName,
                                             DWORD dwFlags, LPWSTR *ppszData)
{
    if (!tt_probe_out_ptr((void **)ppszData)) return E_POINTER;
    if (!tt_probe_com_slots(pTree, {33}, false)) return E_INVALIDARG;
    MIME_PV_W4_ pv{};
    pv.vt = 31 /* VT_LPWSTR */;
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = pTree->GetBodyProp(hBody, pszName, dwFlags, &pv); }
    if (FAILED(hr)) return hr;
    if (!tt_poke_copy(ppszData, &pv.pwszVal, sizeof(pv.pwszVal))) {
        if (pv.pwszVal) tt_CoTaskMemFree(pv.pwszVal);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_MimeOleSetBodyPropA(IMimeMessageTree_w4 *pTree, HANDLE hBody, LPCSTR pszName,
                                             DWORD dwFlags, LPCSTR pszData)
{
    if (!tt_probe_com_slots(pTree, {34}, false)) return E_INVALIDARG;
    MIME_PV_W4_ pv{};
    pv.vt = 30 /* VT_LPSTR */;
    pv.pszVal = (LPSTR)pszData;
    tt::AppCall app;
    return pTree->SetBodyProp(hBody, pszName, dwFlags, &pv);
}

static WINAPI HRESULT tt_MimeOleSetBodyPropW(IMimeMessageTree_w4 *pTree, HANDLE hBody, LPCSTR pszName,
                                             DWORD dwFlags, LPCWSTR pszData)
{
    if (!tt_probe_com_slots(pTree, {34}, false)) return E_INVALIDARG;
    MIME_PV_W4_ pv{};
    pv.vt = 31 /* VT_LPWSTR */;
    pv.pwszVal = (LPWSTR)pszData;
    tt::AppCall app;
    return pTree->SetBodyProp(hBody, pszName, dwFlags, &pv);
}

static WINAPI HRESULT tt_MimeOleClearDirtyTree(IMimeMessageTree_w4 *pTree)
{
    if (!tt_probe_com_slots(pTree, {14}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return pTree->Commit(0);
}

static WINAPI HRESULT tt_MimeOleGetRelatedSection(IMimeMessageTree_w4 *pTree, BYTE fCreate,
                                                  HANDLE *phRelated, BYTE *pfMultiple)
{
    if (!tt_probe_write_obj(phRelated) || (pfMultiple && !tt_probe_write_obj(pfMultiple))) return E_POINTER;
    if (!tt::com_clear(phRelated) || (pfMultiple && !tt_poke_zero(pfMultiple, sizeof(*pfMultiple)))) return E_POINTER;
    if (!tt_probe_com_slots(pTree, {19, 31}, false)) return E_INVALIDARG;
    if (fCreate && !tt_probe_com_slots(pTree, {26}, false)) return E_INVALIDARG;
    tt::CallRefs refs;
    auto *gs = static_cast<char *>(tt_heap_alloc(18, false));
    if (!gs) return E_OUTOFMEMORY;
    memcpy(gs, "multipart\0related", 18);
    refs.hold(gs, tt_heap_free);
    const char *g_mp = gs;
    const char *g_rel = gs + 10;
    HANDLE root = nullptr;
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = pTree->GetBody(0 /* IBL_ROOT */, nullptr, &root); }
    if (FAILED(hr) || !root) return MIME_E_NOT_FOUND_W4;
    HRESULT is_rel = S_FALSE;
    { tt::AppCall app; is_rel = pTree->IsContentType(root, g_mp, g_rel); }
    if (is_rel == S_OK) {
        if (!tt_poke_copy(phRelated, &root, sizeof(root))) return E_POINTER;
        return S_OK;
    }
    if (fCreate) {
        HANDLE mp = nullptr;
        HRESULT mhr = E_FAIL;
        { tt::AppCall app; mhr = pTree->ToMultipart(root, g_rel, &mp); }
        if (SUCCEEDED(mhr) && mp) {
            if (!tt_poke_copy(phRelated, &mp, sizeof(mp))) return E_POINTER;
            return S_OK;
        }
    }
    return MIME_E_NOT_FOUND_W4;
}

static WINAPI HRESULT tt_MimeOleStripHeaders(IMimeMessageTree_w4 *pMsg, HANDLE hBody, LPCSTR pszHeader,
                                             LPCSTR pszContentType, IStream_w4 **ppStream)
{
    (void)pszHeader; (void)pszContentType;
    if (!tt_probe_out_ptr((void **)ppStream)) return E_POINTER;
    if (!tt_probe_com_slots(pMsg, {16}, false)) return E_INVALIDARG;
    tt::CallRefs refs;
    IMimeBody_w4 *body = nullptr;
    HRESULT bhr = E_FAIL;
    if (hBody) {
        auto *g_iid = static_cast<GUID *>(tt_heap_alloc(sizeof(GUID), false));
        if (!g_iid) return E_OUTOFMEMORY;
        *g_iid = kIID_IMimeBody_w4;
        refs.hold(g_iid, tt_heap_free);
        { tt::AppCall app; bhr = pMsg->BindToObject(hBody, *g_iid, (void **)&body); }
        refs.undo(g_iid);
    }
    if (SUCCEEDED(bhr) && body) {
        w4_hold_com(refs, body);
        auto *gstm = static_cast<IStream_w4 **>(tt_heap_alloc(sizeof(IStream_w4 *), true));
        if (!gstm) return E_OUTOFMEMORY;
        refs.hold(gstm, tt_heap_free);
        HRESULT hr = E_FAIL;
        if (tt_probe_com_slots(body, {36}, false)) {
            tt::AppCall app;
            hr = body->GetData(10 /* IET_CURRENT */, gstm);
        }
        if (SUCCEEDED(hr) && *gstm) {
            IStream_w4 *stm = *gstm;
            if (!tt_poke_copy(ppStream, &stm, sizeof(stm))) {
                tt::com_release_safe(stm);
                return E_POINTER;
            }
            return S_OK;
        }
        IStream_w4 *z = nullptr;
        if (!tt_poke_copy(ppStream, &z, sizeof(z))) return E_POINTER;
    }
    return tt_MimeOleCreateByteStream((void **)ppStream);
}

static WINAPI HRESULT tt_MimeOleUnEscapeStringInPlace(LPSTR pszIn)
{
    if (!pszIn) return E_INVALIDARG;
    std::string s;
    bool oom = false;
    if (!tt_peek_guest_astr(pszIn, s, false, &oom))
        return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    const size_t len = s.size();
    size_t r = 0, w = 0;
    while (r < len) {
        if (s[r] == '\\' && r + 1u < len) r++;
        s[w++] = s[r++];
    }
    s.resize(w);
    if (!tt_probe_poke_copy(pszIn, s.c_str(), w + 1u)) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_MimeOleConvertEnrichedToHTML(UINT cpi, IStream_w4 *pInStream, IStream_w4 *pOutStream)
{
    (void)cpi;
    if (!tt_probe_com_slots(pInStream, {3}, false) || !tt_probe_com_slots(pOutStream, {4}, false)) return E_INVALIDARG;
    tt::Box<tt::TryBuf> in_buf;
    if (!in_buf) return E_OUTOFMEMORY;
    HRESULT hr = tt_istream_read_all(pInStream, *in_buf);
    if (FAILED(hr)) return hr;
    tt::Box<std::string> out_buf;
    if (!out_buf) return E_OUTOFMEMORY;
    {
        const char *in_p = in_buf->data();
        const size_t in_n = in_buf->size();
        auto append_out = [&](const char *s, size_t n) -> bool {
            size_t need = 0;
            if (!tt::checked_add(out_buf->size(), n, &need) || !tt::try_str_reserve(*out_buf, need)) return false;
            out_buf->append(s, n);
            return true;
        };
        if (!append_out("<html><body>", 12)) return E_OUTOFMEMORY;
        for (size_t i = 0; i < in_n; ) {
            if (in_p[i] == '<') {
                if (i + 1 < in_n && in_p[i + 1] == '<') {
                    if (!tt_xml_escape_append_impl(*out_buf, "<", 1, TT_XML_ESC_TEXT)) return E_OUTOFMEMORY;
                    i += 2;
                    continue;
                }
                const char *gt_p = static_cast<const char *>(memchr(in_p + i + 1, '>', in_n - (i + 1)));
                size_t gt = gt_p ? (size_t)(gt_p - in_p) : std::string::npos;
                if (gt != std::string::npos && gt - i < 32) {
                    std::string tag(in_p + i + 1, gt - i - 1);
                    bool closing = (!tag.empty() && tag[0] == '/');
                    std::string name = closing ? tag.substr(1) : tag;
                    const char *html = nullptr;
                    if (tt_ascii_strcasecmp(name.c_str(), "bold") == 0) html = closing ? "</b>" : "<b>";
                    else if (tt_ascii_strcasecmp(name.c_str(), "italic") == 0) html = closing ? "</i>" : "<i>";
                    else if (tt_ascii_strcasecmp(name.c_str(), "underline") == 0) html = closing ? "</u>" : "<u>";
                    else if (tt_ascii_strcasecmp(name.c_str(), "fixed") == 0) html = closing ? "</tt>" : "<tt>";
                    else if (tt_ascii_strcasecmp(name.c_str(), "excerpt") == 0) html = closing ? "</blockquote>" : "<blockquote>";
                    if (html && !append_out(html, strlen(html))) return E_OUTOFMEMORY;
                    i = gt + 1;
                    continue;
                }
                if (!tt_xml_escape_append_impl(*out_buf, "<", 1, TT_XML_ESC_TEXT)) return E_OUTOFMEMORY;
                i++;
            } else if (in_p[i] == '\n') { if (!append_out("<br>", 4)) return E_OUTOFMEMORY; i++; }
            else if (in_p[i] == '\r') { i++; }
            else {
                size_t start = i;
                while (i < in_n && in_p[i] != '<' && in_p[i] != '\n' && in_p[i] != '\r') i++;
                if (!tt_xml_escape_append_impl(*out_buf, in_p + start, i - start, TT_XML_ESC_TEXT))
                    return E_OUTOFMEMORY;
            }
        }
        if (!append_out("</body></html>", 14)) return E_OUTOFMEMORY;
    }
    in_buf->reset();
    return tt_istream_write_all(pOutStream, out_buf->data(), out_buf->size());
}

static WINAPI HRESULT tt_MimeOleOpenFileStream(LPCSTR pszFilePath, DWORD dwCreationDistribution,
                                               DWORD dwAccess, IStream_w4 **ppStream)
{
    if (!tt_probe_out_ptr((void **)ppStream)) return E_POINTER;
    typedef HANDLE (WINAPI *cfa_t)(LPCSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *rf_t)(HANDLE, void *, DWORD, DWORD *, void *);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    auto cfa = W4_API("kernel32", "CreateFileA", cfa_t);
    auto rf = W4_API("kernel32", "ReadFile", rf_t);
    auto ch = W4_API("kernel32", "CloseHandle", ch_t);
    if (!cfa || !rf || !ch) return E_FAIL;
    tt::CallRefs refs;
    HANDLE h = INVALID_HANDLE_VALUE;
    {
        std::string path;
        if (!w4_read_astr(pszFilePath, path) || path.empty()) return E_INVALIDARG;
        h = cfa(path.c_str(), dwAccess ? dwAccess : 0x80000000u, 1u /* FILE_SHARE_READ */,
                nullptr, dwCreationDistribution ? dwCreationDistribution : 3u /* OPEN_EXISTING */,
                0x80u, nullptr);
    }
    if (!h || h == INVALID_HANDLE_VALUE)
        return (HRESULT)(0x80070000u | (tt_get_last_error() & 0xFFFFu));
    refs.hold(h, [](void *p) {
        auto c = W4_API("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE));
        if (c) c((HANDLE)p);
    });
    IStream_w4 *stm = nullptr;
    HRESULT hr = tt_MimeOleCreateByteStream((void **)&stm);
    if (FAILED(hr) || !stm) return FAILED(hr) ? hr : E_OUTOFMEMORY;
    w4_hold_com(refs, stm);
    BYTE buf[2048];
    HRESULT io_hr = S_OK;
    for (;;) {
        DWORD got = 0;
        if (!rf(h, buf, sizeof(buf), &got, nullptr)) {
            DWORD err = tt_get_last_error();
            io_hr = err ? (HRESULT)(0x80070000u | (err & 0xFFFFu)) : E_FAIL;
            break;
        }
        if (got == 0) break;
        io_hr = tt_istream_write_exact(stm, buf, got, nullptr, (HRESULT)0x80030070u);
        if (FAILED(io_hr)) break;
    }
    refs.undo(h);
    if (FAILED(io_hr)) return io_hr;
    io_hr = tt_istream_seek(stm, 0, 0, nullptr);
    if (FAILED(io_hr)) return io_hr;
    if (!tt_poke_copy(ppStream, &stm, sizeof(stm))) return E_POINTER;
    refs.give(stm);
    return S_OK;
}

/* ---- Dates, IDs, Filenames, Extensions, URLs, Addresses (13) ---- */

static WINAPI HRESULT tt_MimeOleFileTimeToInetDate(const FILETIME_W4_ *pft, LPSTR pszDate, ULONG cchMax)
{
    FILETIME_W4_ ft{};
    if (!pft || !tt_peek_copy(&ft, pft, sizeof(ft)) || !pszDate || cchMax == 0 || !tt_mem_writable(pszDate, cchMax))
        return E_INVALIDARG;
    typedef BOOL (WINAPI *ft2st_t)(const FILETIME_W4_ *, SYSTEMTIME_W4_ *);
    auto fn = W4_API("kernel32", "FileTimeToSystemTime", ft2st_t);
    if (!fn) return E_FAIL;
    SYSTEMTIME_W4_ st{};
    if (!fn(&ft, &st)) return E_INVALIDARG;
    static const char *const kDow[7] = { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
    static const char *const kMon[12] = { "Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec" };
    int dow = st.wDayOfWeek < 7 ? (int)st.wDayOfWeek : 0;
    int mon = (st.wMonth >= 1 && st.wMonth <= 12) ? (int)(st.wMonth - 1) : 0;
    char tmp[64];
    int n = snprintf(tmp, sizeof(tmp), "%s, %u %s %04u %02u:%02u:%02u +0000",
                     kDow[dow], (unsigned)st.wDay, kMon[mon], (unsigned)st.wYear,
                     (unsigned)st.wHour, (unsigned)st.wMinute, (unsigned)st.wSecond);
    if (n < 0 || (ULONG)(n + 1) > cchMax) return MIME_E_BUFFER_SMALL_W4;
    return tt_poke_copy(pszDate, tmp, (size_t)n + 1u) ? S_OK : E_INVALIDARG;
}

static bool mime_parse_month(const char *tok, size_t len, int *mon_out)
{
    static const char *const kMon[12] = { "Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec" };
    if (len < 3u) return false;
    char low[4] = {
        (char)tt_ascii_tolower((unsigned char)tok[0]),
        (char)tt_ascii_tolower((unsigned char)tok[1]),
        (char)tt_ascii_tolower((unsigned char)tok[2]),
        0
    };
    for (int i = 0; i < 12; i++) {
        if (tt_ascii_strcasecmp(low, kMon[i]) == 0) { *mon_out = i + 1; return true; }
    }
    return false;
}

static bool mime_parse_inet_date_ft100(const std::string &s, uint64_t *ft_out)
{
    const char *p = s.c_str();
    const char *end = p + s.size();
    auto skip_ws = [&]() { while (p < end && (*p == ' ' || *p == '\t')) p++; };
    auto is_alpha = [](char c) { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'); };
    auto is_digit = [](char c) { return c >= '0' && c <= '9'; };
    auto read_uint = [&](int min_d, int max_d, int *out, int *got_d = nullptr) -> bool {
        int v = 0, d = 0;
        while (p < end && is_digit(*p) && d < max_d) { v = v * 10 + (*p++ - '0'); d++; }
        if (d < min_d || (p < end && is_digit(*p))) return false;
        *out = v;
        if (got_d) *got_d = d;
        return true;
    };
    auto read_word = [&](const char **tok, size_t *tlen) -> bool {
        const char *st = p;
        while (p < end && is_alpha(*p)) p++;
        if (p == st) return false;
        *tok = st;
        *tlen = (size_t)(p - st);
        return true;
    };
    auto read_hms = [&](int *hh, int *mm, int *ss) -> bool {
        if (!read_uint(1, 2, hh) || p >= end || *p++ != ':') return false;
        if (!read_uint(2, 2, mm)) return false;
        *ss = 0;
        if (p < end && *p == ':') {
            p++;
            if (!read_uint(2, 2, ss)) return false;
        }
        return *hh >= 0 && *hh <= 23 && *mm >= 0 && *mm <= 59 && *ss >= 0 && *ss <= 60;
    };

    skip_ws();
    /* Skip optional "Weekday," prefix (RFC 1123 / 2822 / 850) */
    const char *comma = (const char *)memchr(p, ',', (size_t)(end - p));
    if (comma) {
        bool wk_ok = (comma > p);
        for (const char *q = p; q < comma; q++) {
            if (!is_alpha(*q) && *q != ' ' && *q != '\t') { wk_ok = false; break; }
        }
        if (wk_ok) {
            p = comma + 1;
            skip_ws();
        }
    }
    if (p >= end) return false;

    int day = 0, mon = 0, year = 0, yd = 0, hh = 0, mm = 0, ss = 0;
    if (is_digit(*p)) {
        /* RFC 1123 / 2822 / 5322 ("15 Nov 1994 12:45:26 +0000") or RFC 850 ("06-Nov-94 08:49:37 GMT") */
        if (!read_uint(1, 2, &day)) return false;
        if (p >= end || (*p != ' ' && *p != '\t' && *p != '-')) return false;
        if (*p == '-') p++; else skip_ws();
        const char *mtok = nullptr;
        size_t mlen = 0;
        if (!read_word(&mtok, &mlen) || !mime_parse_month(mtok, mlen, &mon)) return false;
        if (p >= end || (*p != ' ' && *p != '\t' && *p != '-')) return false;
        if (*p == '-') p++; else skip_ws();
        if (!read_uint(2, 4, &year, &yd) || (yd != 2 && yd != 4)) return false;
        if (p >= end || (*p != ' ' && *p != '\t')) return false;
        skip_ws();
        if (!read_hms(&hh, &mm, &ss)) return false;
    } else if (is_alpha(*p)) {
        /* ANSI C asctime() form: "[Sun ]Nov  6 08:49:37 1994" */
        const char *tok = nullptr;
        size_t tlen = 0;
        if (!read_word(&tok, &tlen)) return false;
        if (!mime_parse_month(tok, tlen, &mon)) {
            if (p >= end || (*p != ' ' && *p != '\t')) return false;
            skip_ws();
            if (!read_word(&tok, &tlen) || !mime_parse_month(tok, tlen, &mon)) return false;
        }
        if (p >= end || (*p != ' ' && *p != '\t')) return false;
        skip_ws();
        if (!read_uint(1, 2, &day)) return false;
        if (p >= end || (*p != ' ' && *p != '\t')) return false;
        skip_ws();
        if (!read_hms(&hh, &mm, &ss)) return false;
        if (p >= end || (*p != ' ' && *p != '\t')) return false;
        skip_ws();
        if (!read_uint(2, 4, &year, &yd) || (yd != 2 && yd != 4)) return false;
    } else {
        return false;
    }

    /* Optional timezone (+HHMM / -HHMM / RFC-822 zone name) and optional trailing "(comment)" */
    int64_t tz_off_sec = 0;
    skip_ws();
    if (p < end && *p != '(') {
        if (*p == '+' || *p == '-') {
            int sign = (*p++ == '+') ? 1 : -1;
            int tz_h = 0, tz_m = 0;
            if (end - p < 4 || !is_digit(p[0]) || !is_digit(p[1]) || !is_digit(p[2]) || !is_digit(p[3]))
                return false;
            tz_h = (p[0] - '0') * 10 + (p[1] - '0');
            tz_m = (p[2] - '0') * 10 + (p[3] - '0');
            p += 4;
            if (p < end && is_digit(*p)) return false;
            if (tz_h > 23 || tz_m > 59) return false;
            tz_off_sec = (int64_t)sign * ((int64_t)tz_h * 3600LL + (int64_t)tz_m * 60LL);
        } else {
            const char *ztok = nullptr;
            size_t zlen = 0;
            if (!read_word(&ztok, &zlen)) return false;
            std::string z(ztok, zlen);
            if (tt_ascii_strcasecmp(z.c_str(), "GMT") == 0 ||
                tt_ascii_strcasecmp(z.c_str(), "UTC") == 0 ||
                tt_ascii_strcasecmp(z.c_str(), "UT") == 0 ||
                tt_ascii_strcasecmp(z.c_str(), "Z") == 0) tz_off_sec = 0;
            else if (tt_ascii_strcasecmp(z.c_str(), "EDT") == 0) tz_off_sec = -4LL * 3600LL;
            else if (tt_ascii_strcasecmp(z.c_str(), "EST") == 0 || tt_ascii_strcasecmp(z.c_str(), "CDT") == 0) tz_off_sec = -5LL * 3600LL;
            else if (tt_ascii_strcasecmp(z.c_str(), "CST") == 0 || tt_ascii_strcasecmp(z.c_str(), "MDT") == 0) tz_off_sec = -6LL * 3600LL;
            else if (tt_ascii_strcasecmp(z.c_str(), "MST") == 0 || tt_ascii_strcasecmp(z.c_str(), "PDT") == 0) tz_off_sec = -7LL * 3600LL;
            else if (tt_ascii_strcasecmp(z.c_str(), "PST") == 0) tz_off_sec = -8LL * 3600LL;
            else return false;
        }
        skip_ws();
    }
    if (p < end && *p == '(') {
        int depth = 0;
        while (p < end) {
            if (*p == '(') depth++;
            else if (*p == ')') { if (--depth == 0) { p++; break; } }
            p++;
        }
        if (depth != 0) return false;
        skip_ws();
    }
    if (p != end) return false;

    if (yd == 2) year += (year < 80) ? 2000 : 1900; /* Win11 pivot (http.cpp:737): 00..79 -> 20xx, 80..99 -> 19xx */
    if (year < 1601 || year > 9999) return false;
    int max_day = tt_days_in_month(year, mon);
    if (day < 1 || day > max_day) return false;
    if (ss == 60) ss = 59;
    int64_t utc_sec = tt_days_from_civil(year, mon, day) * 86400LL +
                      (int64_t)hh * 3600LL + (int64_t)mm * 60LL + (int64_t)ss - tz_off_sec;
    if (utc_sec < -TT_FT_EPOCH_SEC || utc_sec > TT_FT_MAX_UNIX_SEC) return false;
    *ft_out = tt_unix_sec_to_ft100(utc_sec);
    return true;
}

static WINAPI HRESULT tt_MimeOleInetDateToFileTime(LPCSTR pszDate, FILETIME_W4_ *pft)
{
    if (!tt_probe_write_obj(pft)) return E_POINTER;
    std::string s;
    if (!w4_read_astr(pszDate, s) || s.empty()) return E_INVALIDARG;
    uint64_t ft100 = 0;
    if (!mime_parse_inet_date_ft100(s, &ft100)) return E_INVALIDARG;
    FILETIME_W4_ out_ft{};
    tt_ft100_store(ft100, &out_ft);
    if (!tt_probe_poke_copy(pft, &out_ft, sizeof(out_ft))) return E_POINTER;
    return S_OK;
}

static HRESULT mime_gen_id_impl(LPSTR pszOut, ULONG cchMax, BYTE fBind, const char *pfx)
{
    if (!pszOut || cchMax == 0 || !tt_mem_writable(pszOut, cchMax)) return E_INVALIDARG;
    uint32_t seq = g_mime_id_seq.fetch_add(1u, std::memory_order_relaxed);
    char tmp[96];
    int n = snprintf(tmp, sizeof(tmp), "%s%s%08x.%08x@titania.local%s",
                     fBind ? "<" : "", pfx, (unsigned)seq, (unsigned)time(nullptr), fBind ? ">" : "");
    if (n < 0 || (ULONG)(n + 1) > cchMax) return MIME_E_BUFFER_SMALL_W4;
    return tt_poke_copy(pszOut, tmp, (size_t)n + 1u) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_MimeOleGenerateCID(LPSTR pszCID, ULONG cchMax, BYTE fBind)
{
    return mime_gen_id_impl(pszCID, cchMax, fBind, "cid.");
}

static WINAPI HRESULT tt_MimeOleGenerateMID(LPSTR pszMID, ULONG cchMax, BYTE fBind)
{
    return mime_gen_id_impl(pszMID, cchMax, fBind, "mid.");
}

static WINAPI HRESULT tt_MimeOleGenerateFileName(LPCSTR pszContentType, LPCSTR pszSuggest,
                                                 LPCSTR pszDefaultExt, LPSTR *ppszFileName)
{
    if (!tt_probe_out_ptr((void **)ppszFileName)) return E_POINTER;
    std::string ct, sug, dext;
    if (pszContentType && !w4_read_astr(pszContentType, ct)) return E_INVALIDARG;
    if (pszSuggest && !w4_read_astr(pszSuggest, sug)) return E_INVALIDARG;
    if (pszDefaultExt && !w4_read_astr(pszDefaultExt, dext)) return E_INVALIDARG;
    std::string name;
    if (!sug.empty()) {
        size_t sl = sug.find_last_of("\\/");
        name = (sl == std::string::npos) ? sug : sug.substr(sl + 1u);
    }
    if (name.empty()) {
        char buf[32];
        snprintf(buf, sizeof(buf), "ATT%05u", (unsigned)(g_mime_id_seq.fetch_add(1u, std::memory_order_relaxed) % 100000u));
        name = buf;
    }
    if (name.find('.') == std::string::npos) {
        if (!dext.empty()) {
            if (dext[0] != '.') name.push_back('.');
            name += dext;
        } else if (!ct.empty()) {
            name += mime_ext_for_ct(ct);
        } else {
            name += ".dat";
        }
    }
    LPSTR res = w4_co_strdup_a(name);
    if (!res) return E_OUTOFMEMORY;
    if (!tt_probe_poke_copy(ppszFileName, &res, sizeof(res))) { tt_CoTaskMemFree(res); return E_POINTER; }
    return S_OK;
}

static WINAPI HRESULT tt_MimeOleGetContentTypeExt(LPCSTR pszContentType, LPSTR *ppszExtension)
{
    if (!tt_probe_out_ptr((void **)ppszExtension)) return E_POINTER;
    std::string ct;
    if (!w4_read_astr(pszContentType, ct) || ct.empty()) return E_INVALIDARG;
    LPSTR res = w4_co_strdup_a(mime_ext_for_ct(ct));
    if (!res) return E_OUTOFMEMORY;
    if (!tt_probe_poke_copy(ppszExtension, &res, sizeof(res))) { tt_CoTaskMemFree(res); return E_POINTER; }
    return S_OK;
}

static WINAPI HRESULT tt_MimeOleGetExtContentType(LPCSTR pszExtension, LPSTR *ppszContentType)
{
    if (!tt_probe_out_ptr((void **)ppszContentType)) return E_POINTER;
    std::string ext;
    if (!w4_read_astr(pszExtension, ext) || ext.empty()) return E_INVALIDARG;
    LPSTR res = w4_co_strdup_a(mime_ct_for_ext(ext));
    if (!res) return E_OUTOFMEMORY;
    if (!tt_probe_poke_copy(ppszContentType, &res, sizeof(res))) { tt_CoTaskMemFree(res); return E_POINTER; }
    return S_OK;
}

static WINAPI HRESULT tt_MimeOleGetFileExtension(LPCSTR pszFilePath, LPSTR pszExt, ULONG cchMax)
{
    if (!pszExt || cchMax == 0 || !tt_mem_writable(pszExt, cchMax)) return E_INVALIDARG;
    std::string path;
    if (!w4_read_astr(pszFilePath, path) || path.empty()) return E_INVALIDARG;
    size_t sl = path.find_last_of("\\/");
    std::string base = (sl == std::string::npos) ? path : path.substr(sl + 1u);
    size_t dot = base.find_last_of('.');
    if (dot == std::string::npos) { char z = 0; return tt_poke_copy(pszExt, &z, 1) ? S_FALSE : E_INVALIDARG; }
    std::string ext = base.substr(dot);
    if (ext.size() + 1u > cchMax) return MIME_E_BUFFER_SMALL_W4;
    return tt_poke_copy(pszExt, ext.c_str(), ext.size() + 1u) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_MimeOleGetFileInfo(LPSTR pszFilePath, LPSTR *ppszCntType, LPSTR *ppszSubType,
                                            LPSTR *ppszCntDesc, LPSTR *ppszFileName, LPSTR *ppszExtension)
{
    if ((ppszCntType && !tt_probe_write_obj(ppszCntType)) ||
        (ppszSubType && !tt_probe_write_obj(ppszSubType)) ||
        (ppszCntDesc && !tt_probe_write_obj(ppszCntDesc)) ||
        (ppszFileName && !tt_probe_write_obj(ppszFileName)) ||
        (ppszExtension && !tt_probe_write_obj(ppszExtension)))
        return E_POINTER;
    if ((ppszCntType && !tt::com_clear(ppszCntType)) ||
        (ppszSubType && !tt::com_clear(ppszSubType)) ||
        (ppszCntDesc && !tt::com_clear(ppszCntDesc)) ||
        (ppszFileName && !tt::com_clear(ppszFileName)) ||
        (ppszExtension && !tt::com_clear(ppszExtension)))
        return E_POINTER;
    std::string path;
    if (!w4_read_astr(pszFilePath, path) || path.empty()) return E_INVALIDARG;
    size_t sl = path.find_last_of("\\/");
    std::string base = (sl == std::string::npos) ? path : path.substr(sl + 1u);
    size_t dot = base.find_last_of('.');
    std::string ext = (dot == std::string::npos) ? std::string() : base.substr(dot);
    std::string ct = mime_ct_for_ext(ext);
    size_t slash = ct.find('/');
    std::string pri = (slash == std::string::npos) ? ct : ct.substr(0, slash);
    std::string sub = (slash == std::string::npos) ? std::string("octet-stream") : ct.substr(slash + 1u);
    LPSTR o_pri = ppszCntType ? w4_co_strdup_a(pri) : nullptr;
    LPSTR o_sub = ppszSubType ? w4_co_strdup_a(sub) : nullptr;
    LPSTR o_desc = ppszCntDesc ? w4_co_strdup_a(ct) : nullptr;
    LPSTR o_fn = ppszFileName ? w4_co_strdup_a(base) : nullptr;
    LPSTR o_ext = ppszExtension ? w4_co_strdup_a(ext) : nullptr;
    if ((ppszCntType && !o_pri) || (ppszSubType && !o_sub) || (ppszCntDesc && !o_desc) ||
        (ppszFileName && !o_fn) || (ppszExtension && !o_ext)) {
        if (o_pri) tt_CoTaskMemFree(o_pri);
        if (o_sub) tt_CoTaskMemFree(o_sub);
        if (o_desc) tt_CoTaskMemFree(o_desc);
        if (o_fn) tt_CoTaskMemFree(o_fn);
        if (o_ext) tt_CoTaskMemFree(o_ext);
        return E_OUTOFMEMORY;
    }
    if ((ppszCntType && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszCntType), o_pri)) ||
        (ppszSubType && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszSubType), o_sub)) ||
        (ppszCntDesc && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszCntDesc), o_desc)) ||
        (ppszFileName && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszFileName), o_fn)) ||
        (ppszExtension && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszExtension), o_ext))) {
        if (ppszCntType) (void)tt::com_clear(ppszCntType);
        if (ppszSubType) (void)tt::com_clear(ppszSubType);
        if (ppszCntDesc) (void)tt::com_clear(ppszCntDesc);
        if (ppszFileName) (void)tt::com_clear(ppszFileName);
        if (ppszExtension) (void)tt::com_clear(ppszExtension);
        if (o_pri) tt_CoTaskMemFree(o_pri);
        if (o_sub) tt_CoTaskMemFree(o_sub);
        if (o_desc) tt_CoTaskMemFree(o_desc);
        if (o_fn) tt_CoTaskMemFree(o_fn);
        if (o_ext) tt_CoTaskMemFree(o_ext);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_MimeOleGetFileInfoW(LPWSTR pszFilePath, LPSTR *ppszCntType, LPSTR *ppszSubType,
                                             LPSTR *ppszCntDesc, LPWSTR *ppszFileName, LPSTR *ppszExtension)
{
    if ((ppszCntType && !tt_probe_write_obj(ppszCntType)) ||
        (ppszSubType && !tt_probe_write_obj(ppszSubType)) ||
        (ppszCntDesc && !tt_probe_write_obj(ppszCntDesc)) ||
        (ppszFileName && !tt_probe_write_obj(ppszFileName)) ||
        (ppszExtension && !tt_probe_write_obj(ppszExtension)))
        return E_POINTER;
    if ((ppszCntType && !tt::com_clear(ppszCntType)) ||
        (ppszSubType && !tt::com_clear(ppszSubType)) ||
        (ppszCntDesc && !tt::com_clear(ppszCntDesc)) ||
        (ppszFileName && !tt::com_clear(ppszFileName)) ||
        (ppszExtension && !tt::com_clear(ppszExtension)))
        return E_POINTER;
    std::u16string wp;
    if (!w4_read_wstr(pszFilePath, wp) || wp.empty()) return E_INVALIDARG;
    size_t sl = wp.find_last_of(u"\\/");
    std::u16string wbase = (sl == std::u16string::npos) ? wp : wp.substr(sl + 1u);
    size_t dot = wbase.find_last_of(u'.');
    std::string ext = (dot == std::u16string::npos) ? std::string() : tt_u16_to_acp(wbase.substr(dot));
    std::string ct = mime_ct_for_ext(ext);
    size_t slash = ct.find('/');
    std::string pri = (slash == std::string::npos) ? ct : ct.substr(0, slash);
    std::string sub = (slash == std::string::npos) ? std::string("octet-stream") : ct.substr(slash + 1u);
    LPSTR o_pri = ppszCntType ? w4_co_strdup_a(pri) : nullptr;
    LPSTR o_sub = ppszSubType ? w4_co_strdup_a(sub) : nullptr;
    LPSTR o_desc = ppszCntDesc ? w4_co_strdup_a(ct) : nullptr;
    LPWSTR o_fn = ppszFileName ? w4_co_strdup_w(wbase) : nullptr;
    LPSTR o_ext = ppszExtension ? w4_co_strdup_a(ext) : nullptr;
    if ((ppszCntType && !o_pri) || (ppszSubType && !o_sub) || (ppszCntDesc && !o_desc) ||
        (ppszFileName && !o_fn) || (ppszExtension && !o_ext)) {
        if (o_pri) tt_CoTaskMemFree(o_pri);
        if (o_sub) tt_CoTaskMemFree(o_sub);
        if (o_desc) tt_CoTaskMemFree(o_desc);
        if (o_fn) tt_CoTaskMemFree(o_fn);
        if (o_ext) tt_CoTaskMemFree(o_ext);
        return E_OUTOFMEMORY;
    }
    if ((ppszCntType && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszCntType), o_pri)) ||
        (ppszSubType && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszSubType), o_sub)) ||
        (ppszCntDesc && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszCntDesc), o_desc)) ||
        (ppszFileName && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszFileName), o_fn)) ||
        (ppszExtension && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszExtension), o_ext))) {
        if (ppszCntType) (void)tt::com_clear(ppszCntType);
        if (ppszSubType) (void)tt::com_clear(ppszSubType);
        if (ppszCntDesc) (void)tt::com_clear(ppszCntDesc);
        if (ppszFileName) (void)tt::com_clear(ppszFileName);
        if (ppszExtension) (void)tt::com_clear(ppszExtension);
        if (o_pri) tt_CoTaskMemFree(o_pri);
        if (o_sub) tt_CoTaskMemFree(o_sub);
        if (o_desc) tt_CoTaskMemFree(o_desc);
        if (o_fn) tt_CoTaskMemFree(o_fn);
        if (o_ext) tt_CoTaskMemFree(o_ext);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_MimeOleParseMhtmlUrl(LPSTR pszUrl, LPSTR *ppszRootUrl, LPSTR *ppszBodyUrl)
{
    if ((ppszRootUrl && !tt_probe_write_obj(ppszRootUrl)) || (ppszBodyUrl && !tt_probe_write_obj(ppszBodyUrl)))
        return E_POINTER;
    if ((ppszRootUrl && !tt::com_clear(ppszRootUrl)) || (ppszBodyUrl && !tt::com_clear(ppszBodyUrl)))
        return E_POINTER;
    std::string u;
    if (!w4_read_astr(pszUrl, u) || u.empty()) return E_INVALIDARG;
    if (u.size() >= 6 && tt_ascii_strncasecmp(u.c_str(), "mhtml:", 6) == 0) u = u.substr(6);
    size_t bang = u.find('!');
    std::string root = (bang == std::string::npos) ? u : u.substr(0, bang);
    std::string body = (bang == std::string::npos) ? std::string() : u.substr(bang + 1u);
    LPSTR o_root = ppszRootUrl ? w4_co_strdup_a(root) : nullptr;
    LPSTR o_body = (ppszBodyUrl && !body.empty()) ? w4_co_strdup_a(body) : nullptr;
    if ((ppszRootUrl && !o_root) || (ppszBodyUrl && !body.empty() && !o_body)) {
        if (o_root) tt_CoTaskMemFree(o_root);
        if (o_body) tt_CoTaskMemFree(o_body);
        return E_OUTOFMEMORY;
    }
    if ((ppszRootUrl && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszRootUrl), o_root)) ||
        (ppszBodyUrl && o_body && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszBodyUrl), o_body))) {
        if (ppszRootUrl) (void)tt::com_clear(ppszRootUrl);
        if (ppszBodyUrl) (void)tt::com_clear(ppszBodyUrl);
        if (o_root) tt_CoTaskMemFree(o_root);
        if (o_body) tt_CoTaskMemFree(o_body);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_MimeOleParseRfc822Address(DWORD dwAdrType, DWORD ietEncoding,
                                                   LPCSTR pszRfc822Adr, ADDRESSLIST_W4_ *pList)
{
    std::string src;
    if (!w4_read_astr(pszRfc822Adr, src)) return E_INVALIDARG;
    return mime_parse_rfc822_impl(dwAdrType, ietEncoding, src, pList);
}

static WINAPI HRESULT tt_MimeOleParseRfc822AddressW(DWORD dwAdrType, DWORD ietEncoding,
                                                    LPCWSTR pszRfc822Adr, ADDRESSLIST_W4_ *pList)
{
    std::u16string ws;
    if (!w4_read_wstr(pszRfc822Adr, ws)) return E_INVALIDARG;
    return mime_parse_rfc822_impl(dwAdrType, ietEncoding, tt_u16_to_utf8(ws), pList);
}

/* ---- S/MIME Capabilities & Certs (12) ---- */

static WINAPI HRESULT tt_MimeOleAlgNameFromSMimeCap(const BYTE *pbSymCaps, DWORD cbSymCaps, LPCSTR *ppszAlgName)
{
    if (!tt_probe_out_ptr((void **)ppszAlgName)) return E_POINTER;
    if (!pbSymCaps || cbSymCaps == 0 || !tt_mem_readable(pbSymCaps, cbSymCaps)) return E_INVALIDARG;
    const KnownOidInfo_ *k = smime_match_oid_guest(pbSymCaps, cbSymCaps);
    if (k == kSmimeBadRead) return E_INVALIDARG;
    if (!k) return MIME_E_NOT_FOUND_W4;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(const_cast<char **>(ppszAlgName)),
                               const_cast<char *>(k->name)) ? S_OK : E_POINTER;
}

static WINAPI HRESULT tt_MimeOleAlgStrengthFromSMimeCap(const BYTE *pbSymCaps, DWORD cbSymCaps,
                                                        BOOL fIsEncrypt, DWORD *pdwBits)
{
    (void)fIsEncrypt;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pdwBits), 0)) return E_POINTER;
    if (!pbSymCaps || cbSymCaps == 0 || !tt_mem_readable(pbSymCaps, cbSymCaps)) return E_INVALIDARG;
    const KnownOidInfo_ *k = smime_match_oid_guest(pbSymCaps, cbSymCaps);
    if (k == kSmimeBadRead) return E_INVALIDARG;
    if (!k) return MIME_E_NOT_FOUND_W4;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pdwBits), k->bits) ? S_OK : E_POINTER;
}

static WINAPI HRESULT tt_MimeOleSMimeCapInit(const BYTE *pbSymCaps, DWORD cbSymCaps, void **ppvSmimeCap)
{
    if (!tt_probe_out_ptr(ppvSmimeCap)) return E_POINTER;
    if (cbSymCaps > 0 && (!pbSymCaps || !tt_mem_readable(pbSymCaps, cbSymCaps))) return E_INVALIDARG;
    const KnownOidInfo_ *k = nullptr;
    if (pbSymCaps && cbSymCaps > 0) {
        k = smime_match_oid_guest(pbSymCaps, cbSymCaps);
        if (k == kSmimeBadRead) return E_INVALIDARG;
    }
    auto *ctx = new (std::nothrow) SMimeCapCtx_();
    if (!ctx) return E_OUTOFMEMORY;
    if (k) {
        ctx->algs.push_back({ { k->der, k->der + k->len }, k->name, k->bits, k->is_hash });
    }
    if (ctx->algs.empty()) {
        ctx->algs.push_back({ { kOidAes256, kOidAes256 + sizeof(kOidAes256) }, "2.16.840.1.101.3.4.1.42", 256, false });
        ctx->algs.push_back({ { kOidSha256, kOidSha256 + sizeof(kOidSha256) }, "2.16.840.1.101.3.4.2.1", 256, true });
    }
    bool cap_ok = false;
    {
        tt::SysvScopedLock lk(g_ic_mu);
        if (tt::try_hash_insert_probe(g_smime_caps)) {
            g_smime_caps.insert(ctx);
            cap_ok = true;
        }
    }
    if (!cap_ok) { delete ctx; return E_OUTOFMEMORY; }
    void *out_ctx = ctx;
    if (!tt_probe_poke_copy(ppvSmimeCap, &out_ctx, sizeof(out_ctx))) {
        bool owned = false;
        { tt::SysvScopedLock lk(g_ic_mu); owned = g_smime_caps.erase(ctx) != 0; }
        if (owned) delete ctx;
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_MimeOleSMimeCapAddSMimeCap(const BYTE *pbSymCaps, DWORD cbSymCaps, void *pvSmimeCap)
{
    if (!pvSmimeCap || !pbSymCaps || cbSymCaps == 0 || !tt_mem_readable(pbSymCaps, cbSymCaps))
        return E_INVALIDARG;
    const KnownOidInfo_ *k = smime_match_oid_guest(pbSymCaps, cbSymCaps);
    if (k == kSmimeBadRead) return E_INVALIDARG;
    SMimeAlgEntry_ ent{};
    if (k) ent = { { k->der, k->der + k->len }, k->name, k->bits, k->is_hash };
    tt::SysvScopedLock lk(g_ic_mu);
    auto *ctx = static_cast<SMimeCapCtx_ *>(pvSmimeCap);
    if (!g_smime_caps.count(ctx)) return E_INVALIDARG;
    if (k) {
        if (!tt::try_vec_grow(ctx->algs, ctx->algs.size() + 1u)) return E_OUTOFMEMORY;
        ctx->algs.push_back(std::move(ent));
    }
    return S_OK;
}

static WINAPI HRESULT tt_MimeOleSMimeCapAddCert(const BYTE *pbSymCaps, DWORD cbSymCaps,
                                                BOOL fForce, void *pvSmimeCap)
{
    (void)fForce;
    if (!pvSmimeCap) return E_INVALIDARG;
    if (cbSymCaps > 0 && (!pbSymCaps || !tt_mem_readable(pbSymCaps, cbSymCaps))) return E_INVALIDARG;
    const KnownOidInfo_ *k = (pbSymCaps && cbSymCaps > 0) ? smime_match_oid_guest(pbSymCaps, cbSymCaps) : nullptr;
    if (k == kSmimeBadRead) return E_INVALIDARG;
    SMimeAlgEntry_ ent{};
    if (k) ent = { { k->der, k->der + k->len }, k->name, k->bits, k->is_hash };
    tt::SysvScopedLock lk(g_ic_mu);
    auto *ctx = static_cast<SMimeCapCtx_ *>(pvSmimeCap);
    if (!g_smime_caps.count(ctx)) return E_INVALIDARG;
    if (k) {
        if (!tt::try_vec_grow(ctx->algs, ctx->algs.size() + 1u)) return E_OUTOFMEMORY;
        ctx->algs.push_back(std::move(ent));
    }
    return S_OK;
}

static HRESULT smime_get_best_alg(void *pvSmimeCap, bool want_hash, BYTE *pbAlg, DWORD *pcbAlg, DWORD *pdwBits)
{
    if (!pvSmimeCap || !tt_probe_write_obj(pcbAlg)) return E_INVALIDARG;
    if (pdwBits && !tt_probe_write_obj(pdwBits)) return E_INVALIDARG;
    std::vector<BYTE> best_oid;
    DWORD best_bits = 0;
    bool found = false;
    {
        tt::SysvScopedLock lk(g_ic_mu);
        auto *ctx = static_cast<SMimeCapCtx_ *>(pvSmimeCap);
        if (!g_smime_caps.count(ctx)) return E_INVALIDARG;
        const SMimeAlgEntry_ *best_p = nullptr;
        for (const auto &a : ctx->algs) {
            if (a.is_hash == want_hash && (!best_p || a.bits > best_p->bits)) best_p = &a;
        }
        if (best_p) {
            if (!tt::try_vec_grow(best_oid, best_p->oid_der.size())) return E_OUTOFMEMORY;
            best_oid = best_p->oid_der;
            best_bits = best_p->bits;
            found = true;
        }
    }
    if (!found) return MIME_E_NOT_FOUND_W4;
    DWORD need = (DWORD)best_oid.size();
    if (pdwBits && !tt_poke(pdwBits, best_bits)) return E_INVALIDARG;
    if (!pbAlg) return tt_poke(pcbAlg, need) ? S_OK : E_INVALIDARG;
    DWORD cap = 0;
    if (!tt_peek_u32(pcbAlg, &cap) || !tt_poke(pcbAlg, need)) return E_INVALIDARG;
    if (cap < need) return MIME_E_BUFFER_SMALL_W4;
    if (!tt_poke_copy(pbAlg, best_oid.data(), need)) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_MimeOleSMimeCapGetEncAlg(void *pvSmimeCap, BYTE *pbAlg, DWORD *pcbAlg, DWORD *pdwBits)
{
    return smime_get_best_alg(pvSmimeCap, false, pbAlg, pcbAlg, pdwBits);
}

static WINAPI HRESULT tt_MimeOleSMimeCapGetHashAlg(void *pvSmimeCap, BYTE *pbAlg, DWORD *pcbAlg, DWORD *pdwBits)
{
    return smime_get_best_alg(pvSmimeCap, true, pbAlg, pcbAlg, pdwBits);
}

static WINAPI HRESULT tt_MimeOleSMimeCapRelease(void *pvSmimeCap)
{
    if (!pvSmimeCap) return E_INVALIDARG;
    auto *ctx = static_cast<SMimeCapCtx_ *>(pvSmimeCap);
    {
        tt::SysvScopedLock lk(g_ic_mu);
        if (!g_smime_caps.erase(ctx)) return E_INVALIDARG;
    }
    delete ctx;
    return S_OK;
}

static WINAPI HRESULT tt_MimeOleSMimeCapsFull(void *pvSmimeCap, BOOL fFull, BOOL fEncode,
                                              BYTE *pbOut, DWORD *pcbOut)
{
    (void)fFull; (void)fEncode;
    if (!pvSmimeCap || !tt_probe_write_obj(pcbOut)) return E_INVALIDARG;
    std::vector<BYTE> blob;
    {
        tt::SysvScopedLock lk(g_ic_mu);
        auto *ctx = static_cast<SMimeCapCtx_ *>(pvSmimeCap);
        if (!g_smime_caps.count(ctx)) return E_INVALIDARG;
        size_t total = 0;
        for (const auto &a : ctx->algs) {
            if (__builtin_add_overflow(total, a.oid_der.size(), &total)) return E_OUTOFMEMORY;
        }
        if (total > 0 && !tt::try_vec_grow(blob, total)) return E_OUTOFMEMORY;
        for (const auto &a : ctx->algs) blob.insert(blob.end(), a.oid_der.begin(), a.oid_der.end());
    }
    DWORD need = (DWORD)blob.size();
    if (!pbOut) return tt_poke(pcbOut, need) ? S_OK : E_INVALIDARG;
    DWORD cap = 0;
    if (!tt_peek_u32(pcbOut, &cap) || !tt_poke(pcbOut, need)) return E_INVALIDARG;
    if (cap < need) return MIME_E_BUFFER_SMALL_W4;
    if (need > 0 && !tt_poke_copy(pbOut, blob.data(), need)) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_MimeOleSMimeCapsToDlg(const BYTE *pbSymCaps, DWORD cbSymCaps, DWORD cCerts,
                                               const void **rgpCert, HWND hwndDlg, DWORD idEnc,
                                               DWORD idHash, DWORD dwFlags)
{
    (void)hwndDlg; (void)idEnc; (void)idHash; (void)dwFlags;
    if (cbSymCaps > 0 && (!pbSymCaps || !tt_mem_readable(pbSymCaps, cbSymCaps))) return E_INVALIDARG;
    if (cCerts > 0 && (!rgpCert || !tt_probe_read_array(rgpCert, cCerts, sizeof(void *)))) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_MimeOleSMimeCapsFromDlg(HWND hwndDlg, DWORD idEnc, DWORD idHash, DWORD dwFlags,
                                                 BYTE *pbOut, DWORD *pcbOut)
{
    (void)hwndDlg; (void)idEnc; (void)idHash; (void)dwFlags;
    if (!tt_probe_write_obj(pcbOut)) return E_INVALIDARG;
    DWORD need = (DWORD)sizeof(kOidAes256);
    if (!pbOut) return tt_poke(pcbOut, need) ? S_OK : E_INVALIDARG;
    DWORD cap = 0;
    if (!tt_peek_u32(pcbOut, &cap) || !tt_poke(pcbOut, need)) return E_INVALIDARG;
    if (cap < need) return MIME_E_BUFFER_SMALL_W4;
    if (!tt_poke_copy(pbOut, kOidAes256, need)) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_MimeOleGetCertsFromThumbprints(void *rgThumbprint, void *pResults,
                                                        const void *rghCertStore, DWORD cCertStore)
{
    struct ThumbBlob_ { DWORD cbSize; BYTE *pBlobData; };
    struct CertRes_ { DWORD cEntries; DWORD *rgcs; const void **rgpCert; };
    if (!tt_probe_read_obj((const ThumbBlob_ *)rgThumbprint) || !tt_probe_write_obj((CertRes_ *)pResults))
        return E_INVALIDARG;
    if (cCertStore > 0 && (!rghCertStore || !tt_probe_read_array(rghCertStore, cCertStore, sizeof(void *))))
        return E_INVALIDARG;
    CertRes_ res{};
    if (!tt_peek_copy(&res, pResults, sizeof(res))) return E_INVALIDARG;
    if (res.cEntries > 0) {
        if (!tt_probe_read_array(rgThumbprint, res.cEntries, sizeof(ThumbBlob_))) return E_INVALIDARG;
        if (res.rgcs && !tt_probe_write_array(res.rgcs, res.cEntries, sizeof(DWORD))) return E_INVALIDARG;
        if (res.rgpCert && !tt_probe_write_array(res.rgpCert, res.cEntries, sizeof(void *))) return E_INVALIDARG;
        typedef const void *(WINAPI *find_cert_t)(void *, DWORD, DWORD, DWORD, const void *, const void *);
        auto find_cert = W4_API("crypt32", "CertFindCertificateInStore", find_cert_t);
        const auto *tbs = static_cast<const ThumbBlob_ *>(rgThumbprint);
        const void *const *stores = static_cast<const void *const *>(rghCertStore);
        for (DWORD i = 0; i < res.cEntries; i++) {
            const void *found = nullptr;
            ThumbBlob_ tb{};
            if (!tt_peek_copy(&tb, &tbs[i], sizeof(tb))) return E_INVALIDARG;
            if (find_cert && tb.cbSize > 0 && tb.pBlobData &&
                tt_mem_readable(tb.pBlobData, tb.cbSize)) {
                for (DWORD s = 0; s < cCertStore && !found; s++) {
                    const void *store = nullptr;
                    if (!tt_peek_copy(&store, stores + s, sizeof(store))) return E_INVALIDARG;
                    if (store) found = find_cert((void *)store, 0x00010001u, 0, 0x00010000u /* CERT_FIND_SHA1_HASH */, &tb, nullptr);
                }
            }
            DWORD st_val = found ? 0u : 1u;
            if (res.rgpCert && !tt_poke_copy(res.rgpCert + i, &found, sizeof(found))) return E_INVALIDARG;
            if (res.rgcs && !tt_poke_copy(res.rgcs + i, &st_val, sizeof(st_val))) return E_INVALIDARG;
        }
    }
    return S_OK;
}

/* ---- ESS (RFC 2634) ASN.1 Encode/Decode (14) ---- */

static WINAPI BOOL tt_EssContentHintEncodeEx(DWORD enc, LPCSTR st, const void *pv, DWORD fl, const CRYPT_ENCODE_PARA_W4_ *p, void *out, DWORD *pcb)
{ (void)enc; (void)st; return ess_encode_impl(1, pv, fl, p, out, pcb); }
static WINAPI BOOL tt_EssContentHintDecodeEx(DWORD enc, LPCSTR st, const BYTE *pb, DWORD cb, DWORD fl, const CRYPT_ENCODE_PARA_W4_ *p, void *out, DWORD *pcb)
{ (void)enc; (void)st; return ess_decode_impl(1, pb, cb, fl, p, out, pcb); }

static WINAPI BOOL tt_EssKeyExchPreferenceEncodeEx(DWORD enc, LPCSTR st, const void *pv, DWORD fl, const CRYPT_ENCODE_PARA_W4_ *p, void *out, DWORD *pcb)
{ (void)enc; (void)st; return ess_encode_impl(2, pv, fl, p, out, pcb); }
static WINAPI BOOL tt_EssKeyExchPreferenceDecodeEx(DWORD enc, LPCSTR st, const BYTE *pb, DWORD cb, DWORD fl, const CRYPT_ENCODE_PARA_W4_ *p, void *out, DWORD *pcb)
{ (void)enc; (void)st; return ess_decode_impl(2, pb, cb, fl, p, out, pcb); }

static WINAPI BOOL tt_EssMLHistoryEncodeEx(DWORD enc, LPCSTR st, const void *pv, DWORD fl, const CRYPT_ENCODE_PARA_W4_ *p, void *out, DWORD *pcb)
{ (void)enc; (void)st; return ess_encode_impl(3, pv, fl, p, out, pcb); }
static WINAPI BOOL tt_EssMLHistoryDecodeEx(DWORD enc, LPCSTR st, const BYTE *pb, DWORD cb, DWORD fl, const CRYPT_ENCODE_PARA_W4_ *p, void *out, DWORD *pcb)
{ (void)enc; (void)st; return ess_decode_impl(3, pb, cb, fl, p, out, pcb); }

static WINAPI BOOL tt_EssReceiptEncodeEx(DWORD enc, LPCSTR st, const void *pv, DWORD fl, const CRYPT_ENCODE_PARA_W4_ *p, void *out, DWORD *pcb)
{ (void)enc; (void)st; return ess_encode_impl(4, pv, fl, p, out, pcb); }
static WINAPI BOOL tt_EssReceiptDecodeEx(DWORD enc, LPCSTR st, const BYTE *pb, DWORD cb, DWORD fl, const CRYPT_ENCODE_PARA_W4_ *p, void *out, DWORD *pcb)
{ (void)enc; (void)st; return ess_decode_impl(4, pb, cb, fl, p, out, pcb); }

static WINAPI BOOL tt_EssReceiptRequestEncodeEx(DWORD enc, LPCSTR st, const void *pv, DWORD fl, const CRYPT_ENCODE_PARA_W4_ *p, void *out, DWORD *pcb)
{ (void)enc; (void)st; return ess_encode_impl(5, pv, fl, p, out, pcb); }
static WINAPI BOOL tt_EssReceiptRequestDecodeEx(DWORD enc, LPCSTR st, const BYTE *pb, DWORD cb, DWORD fl, const CRYPT_ENCODE_PARA_W4_ *p, void *out, DWORD *pcb)
{ (void)enc; (void)st; return ess_decode_impl(5, pb, cb, fl, p, out, pcb); }

static WINAPI BOOL tt_EssSecurityLabelEncodeEx(DWORD enc, LPCSTR st, const void *pv, DWORD fl, const CRYPT_ENCODE_PARA_W4_ *p, void *out, DWORD *pcb)
{ (void)enc; (void)st; return ess_encode_impl(6, pv, fl, p, out, pcb); }
static WINAPI BOOL tt_EssSecurityLabelDecodeEx(DWORD enc, LPCSTR st, const BYTE *pb, DWORD cb, DWORD fl, const CRYPT_ENCODE_PARA_W4_ *p, void *out, DWORD *pcb)
{ (void)enc; (void)st; return ess_decode_impl(6, pb, cb, fl, p, out, pcb); }

static WINAPI BOOL tt_EssSignCertificateEncodeEx(DWORD enc, LPCSTR st, const void *pv, DWORD fl, const CRYPT_ENCODE_PARA_W4_ *p, void *out, DWORD *pcb)
{ (void)enc; (void)st; return ess_encode_impl(7, pv, fl, p, out, pcb); }
static WINAPI BOOL tt_EssSignCertificateDecodeEx(DWORD enc, LPCSTR st, const BYTE *pb, DWORD cb, DWORD fl, const CRYPT_ENCODE_PARA_W4_ *p, void *out, DWORD *pcb)
{ (void)enc; (void)st; return ess_decode_impl(7, pb, cb, fl, p, out, pcb); }

/* ---- MimeEdit (5) ---- */

static WINAPI HRESULT tt_MimeEditCreateMimeDocument(tt::IUnknown *pUnkOuter, tt::IUnknown *pMsg,
                                                    DWORD dwFlags, void **ppMsg)
{
    (void)dwFlags;
    if (!tt_probe_out_ptr(ppMsg)) return E_POINTER;
    if (pUnkOuter) return (HRESULT)0x80040110u;
    if (pMsg) {
        if (!tt_probe_com_slots(pMsg, {1}, false)) return E_INVALIDARG;
        if (!tt::com_addref_safe(pMsg)) return E_INVALIDARG;
        if (!tt_poke(ppMsg, (void *)pMsg)) {
            tt::com_release_safe(pMsg);
            return E_POINTER;
        }
        return S_OK;
    }
    return inetcomm_create_clsid(kCLSID_IMimeMessage_w4, kIID_IMimeMessage_w4, ppMsg);
}

static WINAPI HRESULT tt_MimeEditDocumentFromStream(IStream_w4 *pStream, const GUID *riid, void **ppv)
{
    if (!tt_probe_out_ptr(ppv)) return E_POINTER;
    if (!tt_probe_com_slots(pStream, {3}, false) || !tt_probe_read_guid(riid)) return E_INVALIDARG;
    GUID iid_snap{};
    if (!tt_peek_copy(&iid_snap, riid, sizeof(iid_snap))) return E_INVALIDARG;
    IMimeMessageTree_w4 *msg = nullptr;
    HRESULT hr = inetcomm_create_clsid(kCLSID_IMimeMessage_w4, kIID_IMimeMessage_w4, (void **)&msg);
    if (FAILED(hr) || !msg) return FAILED(hr) ? hr : E_FAIL;
    tt::CallRefs refs;
    w4_hold_com(refs, msg);
    if (!tt_probe_com_slots(msg, {0, 5, 8}, false)) return E_FAIL;
    auto *g_iid = static_cast<GUID *>(tt_heap_alloc(sizeof(GUID), false));
    if (!g_iid) return E_OUTOFMEMORY;
    *g_iid = iid_snap;
    refs.hold(g_iid, tt_heap_free);
    void *res = nullptr;
    {
        tt::AppCall app;
        msg->InitNew();
        hr = msg->Load(pStream);
        if (SUCCEEDED(hr)) hr = msg->QueryInterface(*g_iid, &res);
    }
    if (FAILED(hr)) return hr;
    if (!tt::com_poke_ptr_ms(ppv, res)) {
        if (res) tt_com_release_safe_ms(res);
        return E_POINTER;
    }
    return hr;
}

static WINAPI HRESULT tt_MimeEditGetBackgroundImageUrl(tt::IUnknown *pUnk, BSTR *pbstrUrl)
{
    if (!tt_probe_out_ptr((void **)pbstrUrl)) return E_POINTER;
    if (!tt_probe_com_slots(pUnk, {0, 1, 2}, false)) return E_INVALIDARG;
    return S_FALSE;
}

static WINAPI HRESULT tt_MimeEditIsSafeToRun(HWND hwnd, LPCSTR pszFileName)
{
    (void)hwnd;
    std::string fn;
    if (!w4_read_astr(pszFileName, fn) || fn.empty()) return E_INVALIDARG;
    size_t dot = fn.find_last_of('.');
    if (dot != std::string::npos) {
        std::string ext = fn.substr(dot);
        static const char *const kUnsafe[] = {
            ".exe", ".bat", ".cmd", ".com", ".pif", ".scr", ".vbs", ".vbe",
            ".js", ".jse", ".wsf", ".wsh", ".msi", ".msp", ".hta", ".ps1", ".reg"
        };
        for (const char *u : kUnsafe) {
            if (tt_ascii_strcasecmp(ext.c_str(), u) == 0) return S_FALSE;
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_MimeEditViewSource(HWND hwnd, tt::IUnknown *pMsg)
{
    (void)hwnd;
    if (!tt_probe_com_slots(pMsg, {0, 1, 2}, false)) return E_INVALIDARG;
    return S_OK;
}

/* ---- HrAth / HrAttach / HrSave / HrGet (13) ---- */

static WINAPI HRESULT tt_HrAthGetFileName(void *pOfn, BOOL fOpen)
{
    DWORD cb = 0;
    if (!pOfn || !tt_peek_copy(&cb, pOfn, sizeof(DWORD))) return E_INVALIDARG;
    if (cb < 40u || !tt_mem_writable(pOfn, cb)) return E_INVALIDARG;
    typedef BOOL (WINAPI *ofn_t)(void *);
    auto fn = fOpen ? W4_API("comdlg32", "GetOpenFileNameA", ofn_t) : W4_API("comdlg32", "GetSaveFileNameA", ofn_t);
    if (!fn) return S_FALSE;
    return fn(pOfn) ? S_OK : S_FALSE;
}

static WINAPI HRESULT tt_HrAthGetFileNameW(void *pOfn, BOOL fOpen)
{
    DWORD cb = 0;
    if (!pOfn || !tt_peek_copy(&cb, pOfn, sizeof(DWORD))) return E_INVALIDARG;
    if (cb < 40u || !tt_mem_writable(pOfn, cb)) return E_INVALIDARG;
    typedef BOOL (WINAPI *ofn_t)(void *);
    auto fn = fOpen ? W4_API("comdlg32", "GetOpenFileNameW", ofn_t) : W4_API("comdlg32", "GetSaveFileNameW", ofn_t);
    if (!fn) return S_FALSE;
    return fn(pOfn) ? S_OK : S_FALSE;
}

static WINAPI HRESULT tt_HrAttachDataFromBodyPart(IMimeMessageTree_w4 *pMsg, HANDLE hAttach, void **ppAttach)
{
    if (!tt_probe_out_ptr(ppAttach)) return E_POINTER;
    if (!tt_probe_com_slots(pMsg, {16}, false)) return E_INVALIDARG;
    auto *ad = new (std::nothrow) AttachData_();
    if (!ad) return E_OUTOFMEMORY;
    tt::CallRefs refs;
    refs.hold(ad, [](void *p) {
        auto *a = static_cast<AttachData_ *>(p);
        if (!a) return;
        IStream_w4 *stm = a->stream;
        a->stream = nullptr;
        delete a;
        if (!tt_unwind_ending && stm && tt_probe_com_slots(stm, {2}, false))
            tt::com_release_safe(stm);
    });
    IMimeBody_w4 *body = nullptr;
    HRESULT bhr = E_FAIL;
    if (hAttach) {
        auto *g_iid = static_cast<GUID *>(tt_heap_alloc(sizeof(GUID), false));
        if (!g_iid) return E_OUTOFMEMORY;
        *g_iid = kIID_IMimeBody_w4;
        refs.hold(g_iid, tt_heap_free);
        { tt::AppCall app; bhr = pMsg->BindToObject(hAttach, *g_iid, (void **)&body); }
        refs.undo(g_iid);
    }
    if (SUCCEEDED(bhr) && body) {
        w4_hold_com(refs, body);
        if (tt_probe_com_slots(body, {30}, false)) {
            LPSTR disp = nullptr;
            HRESULT dhr = E_FAIL;
            { tt::AppCall app; dhr = body->GetDisplayName(&disp); }
            if (SUCCEEDED(dhr) && disp) {
                std::string d;
                if (w4_read_astr(disp, d))
                    ad->name = tt_acp_to_u16(d.c_str(), d.size());
                tt_CoTaskMemFree(disp);
            }
        }
        if (tt_probe_com_slots(body, {36}, false)) {
            IStream_w4 *stm = nullptr;
            HRESULT shr = E_FAIL;
            { tt::AppCall app; shr = body->GetData(10, &stm); }
            if (SUCCEEDED(shr) && stm && tt_probe_com_slots(stm, {2}, false)) ad->stream = stm;
        }
    }
    if (ad->name.empty()) ad->name = u"attachment.dat";
    bool ins_ok = false;
    {
        tt::SysvScopedLock lk(g_ic_mu);
        if (tt::try_hash_insert_probe(g_attach_data)) {
            g_attach_data.insert(ad);
            ins_ok = true;
        }
    }
    if (!ins_ok) return E_OUTOFMEMORY;
    void *out_ad = ad;
    if (!tt_poke_copy(ppAttach, &out_ad, sizeof(out_ad))) {
        bool owned = false;
        {
            tt::SysvScopedLock lk(g_ic_mu);
            owned = g_attach_data.erase(ad) != 0;
        }
        if (!owned) refs.give(ad);
        return E_POINTER;
    }
    refs.give(ad);
    return S_OK;
}

static WINAPI HRESULT tt_HrAttachDataFromFile(void *pMsg, LPCWSTR pszFileName, void **ppAttach)
{
    (void)pMsg;
    if (!tt_probe_out_ptr(ppAttach)) return E_POINTER;
    std::u16string wp;
    if (!w4_read_wstr(pszFileName, wp) || wp.empty()) return E_INVALIDARG;
    auto *ad = new (std::nothrow) AttachData_();
    if (!ad) return E_OUTOFMEMORY;
    ad->path = wp;
    size_t sl = wp.find_last_of(u"\\/");
    ad->name = (sl == std::u16string::npos) ? wp : wp.substr(sl + 1u);
    if (sl != std::u16string::npos) {
        tt::SysvScopedLock lk(g_ic_mu);
        if (tt::try_str_reserve(g_last_open_dir, sl)) g_last_open_dir.assign(wp, 0, sl);
    }
    typedef BOOL (WINAPI *gfa_t)(LPCWSTR, int, void *);
    auto gfa = W4_API("kernel32", "GetFileAttributesExW", gfa_t);
    if (gfa) {
        struct { DWORD attr; FILETIME_W4_ c, a, w; DWORD hi, lo; } fi{};
        if (gfa((LPCWSTR)wp.c_str(), 0, &fi))
            ad->size = ((uint64_t)fi.hi << 32) | (uint64_t)fi.lo;
    }
    bool ins_ok = false;
    {
        tt::SysvScopedLock lk(g_ic_mu);
        if (tt::try_hash_insert_probe(g_attach_data)) {
            g_attach_data.insert(ad);
            ins_ok = true;
        }
    }
    if (!ins_ok) { delete ad; return E_OUTOFMEMORY; }
    void *out_ad = ad;
    if (!tt_probe_poke_copy(ppAttach, &out_ad, sizeof(out_ad))) {
        bool owned = false;
        { tt::SysvScopedLock lk(g_ic_mu); owned = g_attach_data.erase(ad) != 0; }
        if (owned) delete ad;
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_HrFreeAttachData(void *pAttach)
{
    if (!pAttach) return S_OK;
    auto *ad = static_cast<AttachData_ *>(pAttach);
    {
        tt::SysvScopedLock lk(g_ic_mu);
        if (!g_attach_data.erase(ad)) return E_INVALIDARG;
    }
    void *stm = ad->stream;
    delete ad;
    if (stm && tt_probe_com_slots(stm, {2}, false)) tt::com_release_safe(stm);
    return S_OK;
}

static WINAPI HRESULT tt_HrDoAttachmentVerb(HWND hwnd, ULONG uVerb, void *pMsg, void *pAttach)
{
    (void)hwnd; (void)uVerb; (void)pMsg;
    if (!pAttach) return E_INVALIDARG;
    tt::ScopedLock lk(g_ic_mu);
    if (!g_attach_data.count(static_cast<AttachData_ *>(pAttach))) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_HrGetAttachIcon(void *pMsg, HANDLE hAttach, BOOL fLargeIcon, HICON *phIcon)
{
    (void)pMsg; (void)hAttach; (void)fLargeIcon;
    if (!tt::com_clear(phIcon)) return E_POINTER;
    typedef HICON (WINAPI *li_t)(HINSTANCE, LPCWSTR);
    auto fn = W4_API("user32", "LoadIconW", li_t);
    HICON hi = fn ? fn(nullptr, (LPCWSTR)(uintptr_t)32512u /* IDI_APPLICATION */) : nullptr;
    if (!hi) return E_FAIL;
    if (!tt_probe_poke_copy(phIcon, &hi, sizeof(hi))) return E_POINTER;
    return S_OK;
}

static WINAPI HRESULT tt_HrGetAttachIconByFile(LPCWSTR pszFileName, BOOL fLargeIcon, HICON *phIcon)
{
    if (!tt::com_clear(phIcon)) return E_POINTER;
    std::u16string wp;
    if (!w4_read_wstr(pszFileName, wp) || wp.empty()) return E_INVALIDARG;
    return tt_HrGetAttachIcon(nullptr, nullptr, fLargeIcon, phIcon);
}

static WINAPI HRESULT tt_HrGetDisplayNameWithSizeForFile(LPCWSTR pszPathName, LPWSTR pszDisplayName,
                                                         ULONG cchMax, BOOL fShowSize)
{
    if (!pszDisplayName || cchMax == 0) return E_INVALIDARG;
    std::u16string wp;
    if (!w4_read_wstr(pszPathName, wp) || wp.empty()) return E_INVALIDARG;
    size_t sl = wp.find_last_of(u"\\/");
    std::string base = tt_u16_to_utf8((sl == std::u16string::npos) ? wp : wp.substr(sl + 1u));
    std::string out = base;
    if (fShowSize) {
        uint64_t sz = 0;
        typedef BOOL (WINAPI *gfa_t)(LPCWSTR, int, void *);
        auto gfa = W4_API("kernel32", "GetFileAttributesExW", gfa_t);
        if (gfa) {
            struct { DWORD attr; FILETIME_W4_ c, a, w; DWORD hi, lo; } fi{};
            if (gfa((LPCWSTR)wp.c_str(), 0, &fi))
                sz = ((uint64_t)fi.hi << 32) | (uint64_t)fi.lo;
        }
        char sbuf[48];
        if (sz >= 1024u) snprintf(sbuf, sizeof(sbuf), " (%llu KB)", (unsigned long long)((sz + 1023u) / 1024u));
        else snprintf(sbuf, sizeof(sbuf), " (%llu B)", (unsigned long long)sz);
        out += sbuf;
    }
    std::u16string wout = tt_utf8_to_u16(out.c_str(), out.size());
    return w4_copy_out_w(wout, pszDisplayName, cchMax) ? S_OK : E_INVALIDARG;
}

static bool hr_get_last_open_dir_u16(std::u16string &dir)
{
    dir.clear();
    {
        tt::SysvScopedLock lk(g_ic_mu);
        if (!tt::try_str_reserve(dir, g_last_open_dir.size())) return false;
        dir = g_last_open_dir;
    }
    if (!dir.empty()) return true;
    typedef DWORD (WINAPI *gcd_t)(DWORD, LPWSTR);
    auto gcd = W4_API("kernel32", "GetCurrentDirectoryW", gcd_t);
    if (!gcd) return true;
    WCHAR sbo[512] = {0};
    DWORD n = gcd(512u, sbo);
    if (n > 0 && n < 512u) {
        if (!tt::try_str_reset_resize(dir, n)) return false;
        memcpy(&dir[0], sbo, (size_t)n * sizeof(WCHAR));
        return true;
    }
    while (n >= 512u) {
        DWORD cap = n;
        if (!tt::try_str_reset_resize(dir, cap)) return false;
        n = gcd(cap, reinterpret_cast<LPWSTR>(&dir[0]));
        if (n == 0) { dir.clear(); return true; }
        if (n < cap) { dir.resize(n); return true; }
    }
    return true;
}

static WINAPI HRESULT tt_HrGetLastOpenFileDirectoryW(int cchMax, LPWSTR pszDir)
{
    if (cchMax <= 0 || !pszDir) return E_INVALIDARG;
    std::u16string dir;
    if (!hr_get_last_open_dir_u16(dir)) return E_OUTOFMEMORY;
    return w4_copy_out_w(dir, pszDir, (size_t)cchMax) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_HrGetLastOpenFileDirectory(int cchMax, LPSTR pszDir)
{
    if (cchMax <= 0 || !pszDir) return E_INVALIDARG;
    std::u16string dir;
    if (!hr_get_last_open_dir_u16(dir)) return E_OUTOFMEMORY;
    return w4_copy_out_a(tt_u16_to_acp(dir), pszDir, (size_t)cchMax) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_HrSaveAttachToFile(IMimeMessageTree_w4 *pMsg, HANDLE hAttach, LPWSTR *ppszFileName)
{
    if (!tt_probe_out_ptr((void **)ppszFileName)) return E_POINTER;
    if (!tt_probe_com_slots(pMsg, {16}, false)) return E_INVALIDARG;
    typedef DWORD (WINAPI *gtp_t)(DWORD, LPWSTR);
    typedef HANDLE (WINAPI *cfw_t)(LPCWSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *wf_t)(HANDLE, const void *, DWORD, DWORD *, void *);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    typedef BOOL (WINAPI *dfw_t)(LPCWSTR);
    typedef BOOL (WINAPI *mfe_t)(LPCWSTR, LPCWSTR, DWORD);
    auto gtp = W4_API("kernel32", "GetTempPathW", gtp_t);
    auto cfw = W4_API("kernel32", "CreateFileW", cfw_t);
    auto wf = W4_API("kernel32", "WriteFile", wf_t);
    auto ch = W4_API("kernel32", "CloseHandle", ch_t);
    auto dfw = W4_API("kernel32", "DeleteFileW", dfw_t);
    auto mfe = W4_API("kernel32", "MoveFileExW", mfe_t);
    if (!gtp || !cfw || !wf || !ch || !dfw || !mfe) return E_FAIL;

    struct SaveAttachState {
        std::u16string fname = u"attachment.dat";
        std::u16string tmp_dir;
        std::u16string tmp_path;
        HANDLE hf = INVALID_HANDLE_VALUE;
        ch_t close_fn = nullptr;
        dfw_t del_fn = nullptr;
        ~SaveAttachState()
        {
            if (hf && hf != INVALID_HANDLE_VALUE && close_fn) close_fn(hf);
            if (!tmp_path.empty() && del_fn) del_fn((LPCWSTR)tmp_path.c_str());
        }
    };
    struct SaveAttachScratch {
        GUID iid;
        IMimeBody_w4 *body;
        LPSTR disp;
        IStream_w4 *stm;
        ULONG got;
        BYTE buf[65536];
    };
    tt::CallRefs refs;
    auto *st = new (std::nothrow) SaveAttachState();
    if (!st) return E_OUTOFMEMORY;
    st->close_fn = ch;
    st->del_fn = dfw;
    refs.hold(st, [](void *p) { delete static_cast<SaveAttachState *>(p); });
    {
        std::vector<WCHAR> tmpdir(260, 0);
        DWORD tn = gtp((DWORD)tmpdir.size(), tmpdir.data());
        if (tn >= tmpdir.size()) {
            tmpdir.assign((size_t)tn + 1, 0);
            tn = gtp((DWORD)tmpdir.size(), tmpdir.data());
        }
        if (tn > 0 && tn < tmpdir.size()) {
            st->tmp_dir.assign((const char16_t *)tmpdir.data(), tn);
            if (st->tmp_dir.back() != u'\\' && st->tmp_dir.back() != u'/') st->tmp_dir.push_back(u'\\');
        }
    }
    if (st->tmp_dir.empty()) return E_FAIL;

    static unsigned long g_attach_tmp_seq = 0;
    auto open_tmp = [&]() -> HRESULT {
        if (st->hf != INVALID_HANDLE_VALUE) return S_OK;
        unsigned long seq = __atomic_add_fetch(&g_attach_tmp_seq, 1u, __ATOMIC_RELAXED);
        char suf[64];
        snprintf(suf, sizeof suf, ".tt_att_%u_%lu.tmp", (unsigned)getpid(), seq);
        st->tmp_path = st->tmp_dir + tt_acp_to_u16(suf, strlen(suf));
        HANDLE h = cfw((LPCWSTR)st->tmp_path.c_str(), 0x40000000u, 0, nullptr, 2u, 0x80u, nullptr);
        if (!h || h == INVALID_HANDLE_VALUE) {
            st->tmp_path.clear();
            DWORD err = tt_get_last_error();
            return err ? (HRESULT)(0x80070000u | (err & 0xFFFFu)) : E_FAIL;
        }
        st->hf = h;
        return S_OK;
    };

    if (hAttach) {
        auto *gs = static_cast<SaveAttachScratch *>(tt_heap_alloc(sizeof(SaveAttachScratch), true));
        if (!gs) return E_OUTOFMEMORY;
        gs->iid = kIID_IMimeBody_w4;
        refs.hold(gs, tt_heap_free);
        HRESULT bhr = E_FAIL;
        { tt::AppCall app; bhr = pMsg->BindToObject(hAttach, gs->iid, (void **)&gs->body); }
        if (SUCCEEDED(bhr) && gs->body) {
            IMimeBody_w4 *body = gs->body;
            w4_hold_com(refs, body);
            if (tt_probe_com_slots(body, {30}, false)) {
                gs->disp = nullptr;
                HRESULT dhr = E_FAIL;
                { tt::AppCall app; dhr = body->GetDisplayName(&gs->disp); }
                if (SUCCEEDED(dhr) && gs->disp) {
                    std::string d;
                    if (w4_read_astr(gs->disp, d) && !d.empty()) {
                        size_t sl = d.find_last_of("\\/:");
                        std::string base = (sl == std::string::npos) ? d : d.substr(sl + 1u);
                        if (!base.empty() && base != "." && base != "..")
                            st->fname = tt_acp_to_u16(base.c_str(), base.size());
                    }
                    tt_CoTaskMemFree(gs->disp);
                    gs->disp = nullptr;
                }
            }
            if (tt_probe_com_slots(body, {36}, false)) {
                gs->stm = nullptr;
                HRESULT shr = E_FAIL;
                { tt::AppCall app; shr = body->GetData(10, &gs->stm); }
                if (SUCCEEDED(shr) && gs->stm) {
                    IStream_w4 *stm = gs->stm;
                    w4_hold_com(refs, stm);
                    if (tt_probe_com_slots(stm, {3}, false)) {
                        HRESULT ohr = open_tmp();
                        if (FAILED(ohr)) return ohr;
                        for (;;) {
                            gs->got = 0;
                            HRESULT hr = E_FAIL;
                            { tt::AppCall app; hr = stm->Read(gs->buf, sizeof(gs->buf), &gs->got); }
                            if (FAILED(hr)) return hr;
                            ULONG got = gs->got;
                            if (got > sizeof(gs->buf)) got = sizeof(gs->buf);
                            ULONG off = 0;
                            while (off < got) {
                                DWORD wr = 0;
                                if (!wf(st->hf, gs->buf + off, got - off, &wr, nullptr) || wr == 0) {
                                    DWORD err = tt_get_last_error();
                                    return err ? (HRESULT)(0x80070000u | (err & 0xFFFFu)) : E_FAIL;
                                }
                                off += wr;
                            }
                            if (got == 0) break;
                        }
                    }
                    refs.undo(stm);
                }
            }
            refs.undo(body);
        }
        refs.undo(gs);
    }
    if (st->hf == INVALID_HANDLE_VALUE) {
        HRESULT ohr = open_tmp();
        if (FAILED(ohr)) return ohr;
    }
    ch(st->hf);
    st->hf = INVALID_HANDLE_VALUE;
    std::u16string full = st->tmp_dir + st->fname;
    if (!mfe((LPCWSTR)st->tmp_path.c_str(), (LPCWSTR)full.c_str(), 1u /* MOVEFILE_REPLACE_EXISTING */)) {
        DWORD err = tt_get_last_error();
        return err ? (HRESULT)(0x80070000u | (err & 0xFFFFu)) : E_FAIL;
    }
    st->tmp_path.clear();
    LPWSTR out_name = w4_co_strdup_w(full);
    if (!out_name) return E_OUTOFMEMORY;
    if (!tt_poke(ppszFileName, out_name)) {
        tt_CoTaskMemFree(out_name);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_HrSaveAttachmentAs(HWND hwnd, void *pMsg, void *pAttach)
{
    (void)hwnd; (void)pMsg;
    if (!pAttach) return E_INVALIDARG;
    tt::ScopedLock lk(g_ic_mu);
    if (!g_attach_data.count(static_cast<AttachData_ *>(pAttach))) return E_INVALIDARG;
    return S_OK;
}

} // extern "C"

/* ==========================================================================
 * EXPORT TABLES
 * ========================================================================== */

TT_EXPORTS("wminet_utils", wminet_utils_tail_w4,
    { "BlessIWbemServices",            (void *)tt_wminet_BlessIWbemServices },
    { "BlessIWbemServicesObject",      (void *)tt_wminet_BlessIWbemServicesObject },
    { "Clone",                         (void *)tt_wminet_Clone },
    { "CompareTo",                     (void *)tt_wminet_CompareTo },
    { "CreateClassEnumWmi",            (void *)tt_wminet_CreateClassEnumWmi },
    { "DeleteMethod",                  (void *)tt_wminet_DeleteMethod },
    { "EndEnumeration",                (void *)tt_wminet_EndEnumeration },
    { "ExecNotificationQueryWmi",      (void *)tt_wminet_ExecNotificationQueryWmi },
    { "GetDemultiplexedStub",          (void *)tt_wminet_demux_sink },
    { "GetMethodOrigin",               (void *)tt_wminet_GetMethodOrigin },
    { "GetPropertyHandle",             (void *)tt_wminet_GetPropertyHandle },
    { "GetPropertyInfoByHandle",       (void *)tt_wminet_GetPropertyInfoByHandle },
    { "GetPropertyOrigin",             (void *)tt_wminet_GetPropertyOrigin },
    { "GetQualifierSet",               (void *)tt_wminet_GetQualifierSet },
    { "InheritsFrom",                  (void *)tt_wminet_InheritsFrom },
    { "Lock",                          (void *)tt_wminet_Lock },
    { "PutClassWmi",                   (void *)tt_wminet_PutClassWmi },
    { "PutInstanceWmi",                (void *)tt_wminet_PutInstanceWmi },
    { "PutMethod",                     (void *)tt_wminet_PutMethod },
    { "QualifierSet_BeginEnumeration", (void *)tt_wminet_QualifierSet_BeginEnumeration },
    { "QualifierSet_Delete",           (void *)tt_wminet_QualifierSet_Delete },
    { "QualifierSet_EndEnumeration",   (void *)tt_wminet_QualifierSet_EndEnumeration },
    { "QualifierSet_GetNames",         (void *)tt_wminet_QualifierSet_GetNames },
    { "QualifierSet_Next",             (void *)tt_wminet_QualifierSet_Next },
    { "QualifierSet_Put",              (void *)tt_wminet_QualifierSet_Put },
    { "ReadDWORD",                     (void *)tt_wminet_ReadDWORD },
    { "ReadPropertyValue",             (void *)tt_wminet_ReadPropertyValue },
    { "ReadQWORD",                     (void *)tt_wminet_ReadQWORD },
    { "ResetSecurity",                 (void *)tt_wminet_ResetSecurity },
    { "SetSecurity",                   (void *)tt_wminet_SetSecurity },
    { "SpawnDerivedClass",             (void *)tt_wminet_SpawnDerivedClass },
    { "SpawnInstance",                 (void *)tt_wminet_SpawnInstance },
    { "UFunc",                         (void *)tt_wminet_UFunc },
    { "Unlock",                        (void *)tt_wminet_Unlock },
    { "VerifyClientKey",               (void *)tt_wminet_VerifyClientKey },
    { "WriteDWORD",                    (void *)tt_wminet_WriteDWORD },
    { "WriteDouble",                   (void *)tt_wminet_WriteDouble },
    { "WritePropertyValue",            (void *)tt_wminet_WritePropertyValue },
    { "WriteQWORD",                    (void *)tt_wminet_WriteQWORD },
    { "WriteSingle",                   (void *)tt_wminet_WriteSingle })

TT_EXPORTS("wiaservc", wiaservc_tail_w4,
    TT_X(wiasCreateChildAppItem),
    TT_X(wiasCreateDrvItem),
    TT_X(wiasCreateLogInstance),
    TT_X(wiasCreatePropContext),
    TT_X(wiasDebugError),
    TT_X(wiasDebugTrace),
    TT_X(wiasDownSampleBuffer),
    TT_X(wiasFormatArgs),
    TT_X(wiasFreePropContext),
    TT_X(wiasGetChangedValueFloat),
    TT_X(wiasGetChangedValueGuid),
    TT_X(wiasGetChangedValueLong),
    TT_X(wiasGetChangedValueStr),
    TT_X(wiasGetChildrenContexts),
    TT_X(wiasGetContextFromName),
    TT_X(wiasGetDrvItem),
    TT_X(wiasGetImageInformation),
    TT_X(wiasGetItemType),
    TT_X(wiasGetPropertyAttributes),
    TT_X(wiasGetRootItem),
    TT_X(wiasIsPropChanged),
    TT_X(wiasParseEndorserString),
    TT_X(wiasPrintDebugHResult),
    TT_X(wiasQueueEvent),
    TT_X(wiasReadMultiple),
    TT_X(wiasReadPropBin),
    TT_X(wiasReadPropFloat),
    TT_X(wiasReadPropGuid),
    TT_X(wiasReadPropLong),
    TT_X(wiasReadPropStr),
    TT_X(wiasSendEndOfPage),
    TT_X(wiasSetItemPropAttribs),
    TT_X(wiasSetItemPropNames),
    TT_X(wiasSetPropChanged),
    TT_X(wiasSetPropertyAttributes),
    TT_X(wiasSetValidFlag),
    TT_X(wiasSetValidListFloat),
    TT_X(wiasSetValidListGuid),
    TT_X(wiasSetValidListLong),
    TT_X(wiasSetValidListStr),
    TT_X(wiasSetValidRangeFloat),
    TT_X(wiasSetValidRangeLong),
    TT_X(wiasUpdateScanRect),
    TT_X(wiasUpdateValidFormat),
    TT_X(wiasValidateItemProperties),
    TT_X(wiasWriteBufToFile),
    TT_X(wiasWriteMultiple),
    TT_X(wiasWritePageBufToFile),
    TT_X(wiasWritePageBufToStream),
    TT_X(wiasWritePropBin),
    TT_X(wiasWritePropFloat),
    TT_X(wiasWritePropGuid),
    TT_X(wiasWritePropLong),
    TT_X(wiasWritePropStr))

TT_EXPORTS("atmlib", atmlib_tail_w4,
    TT_X(ATMAddFont),
    TT_X(ATMAddFontA),
    TT_X(ATMAddFontEx),
    TT_X(ATMAddFontExA),
    TT_X(ATMAddFontExW),
    TT_X(ATMAddFontW),
    TT_X(ATMBBoxBaseXYShowText),
    TT_X(ATMBBoxBaseXYShowTextA),
    TT_X(ATMBBoxBaseXYShowTextW),
    TT_X(ATMBeginFontChange),
    TT_X(ATMClient),
    TT_X(ATMEndFontChange),
    TT_X(ATMEnumFonts),
    TT_X(ATMEnumFontsA),
    TT_X(ATMEnumFontsW),
    TT_X(ATMEnumMMFonts),
    TT_X(ATMEnumMMFontsA),
    TT_X(ATMEnumMMFontsW),
    TT_X(ATMFontAvailable),
    TT_X(ATMFontAvailableA),
    TT_X(ATMFontAvailableW),
    TT_X(ATMFontSelected),
    TT_X(ATMFontStatus),
    TT_X(ATMFontStatusA),
    TT_X(ATMFontStatusW),
    TT_X(ATMForceFontChange),
    TT_X(ATMGetBuildStr),
    TT_X(ATMGetBuildStrA),
    TT_X(ATMGetBuildStrW),
    TT_X(ATMGetFontBBox),
    TT_X(ATMGetFontInfo),
    TT_X(ATMGetFontInfoA),
    TT_X(ATMGetFontInfoW),
    TT_X(ATMGetFontPaths),
    TT_X(ATMGetFontPathsA),
    TT_X(ATMGetFontPathsW),
    TT_X(ATMGetGlyphList),
    TT_X(ATMGetGlyphListA),
    TT_X(ATMGetGlyphListW),
    TT_X(ATMGetMenuName),
    TT_X(ATMGetMenuNameA),
    TT_X(ATMGetMenuNameW),
    TT_X(ATMGetNtmFields),
    TT_X(ATMGetNtmFieldsA),
    TT_X(ATMGetNtmFieldsW),
    TT_X(ATMGetOutline),
    TT_X(ATMGetOutlineA),
    TT_X(ATMGetOutlineW),
    TT_X(ATMGetPostScriptName),
    TT_X(ATMGetPostScriptNameA),
    TT_X(ATMGetPostScriptNameW),
    TT_X(ATMGetVersion),
    TT_X(ATMGetVersionEx),
    TT_X(ATMGetVersionExA),
    TT_X(ATMGetVersionExW),
    TT_X(ATMInstallSubstFontA),
    TT_X(ATMInstallSubstFontW),
    TT_X(ATMMakePFM),
    TT_X(ATMMakePFMA),
    TT_X(ATMMakePFMW),
    TT_X(ATMMakePSS),
    TT_X(ATMMakePSSA),
    TT_X(ATMMakePSSW),
    TT_X(ATMRemoveFont),
    TT_X(ATMRemoveFontA),
    TT_X(ATMRemoveFontW),
    TT_X(ATMRemoveSubstFontA),
    TT_X(ATMRemoveSubstFontW),
    TT_X(ATMSelectEncoding),
    TT_X(ATMSelectObject),
    TT_X(ATMSetFlags),
    TT_X(ATMXYShowText),
    TT_X(ATMXYShowTextA),
    TT_X(ATMXYShowTextW))

TT_EXPORTS("inetcomm", inetcomm_tail_w4,
    TT_X(CreateIMAPTransport2),
    TT_X(CreateNNTPTransport),
    TT_X(CreateRASTransport),
    TT_X(CreateRangeList),
    TT_X(EssContentHintDecodeEx),
    TT_X(EssContentHintEncodeEx),
    TT_X(EssKeyExchPreferenceDecodeEx),
    TT_X(EssKeyExchPreferenceEncodeEx),
    TT_X(EssMLHistoryDecodeEx),
    TT_X(EssMLHistoryEncodeEx),
    TT_X(EssReceiptDecodeEx),
    TT_X(EssReceiptEncodeEx),
    TT_X(EssReceiptRequestDecodeEx),
    TT_X(EssReceiptRequestEncodeEx),
    TT_X(EssSecurityLabelDecodeEx),
    TT_X(EssSecurityLabelEncodeEx),
    TT_X(EssSignCertificateDecodeEx),
    TT_X(EssSignCertificateEncodeEx),
    TT_X(GetDllMajorVersion),
    TT_X(HrAthGetFileName),
    TT_X(HrAthGetFileNameW),
    TT_X(HrAttachDataFromBodyPart),
    TT_X(HrAttachDataFromFile),
    TT_X(HrDoAttachmentVerb),
    TT_X(HrFreeAttachData),
    TT_X(HrGetAttachIcon),
    TT_X(HrGetAttachIconByFile),
    TT_X(HrGetDisplayNameWithSizeForFile),
    TT_X(HrGetLastOpenFileDirectory),
    TT_X(HrGetLastOpenFileDirectoryW),
    TT_X(HrSaveAttachToFile),
    TT_X(HrSaveAttachmentAs),
    TT_X(MimeEditCreateMimeDocument),
    TT_X(MimeEditDocumentFromStream),
    TT_X(MimeEditGetBackgroundImageUrl),
    TT_X(MimeEditIsSafeToRun),
    TT_X(MimeEditViewSource),
    TT_X(MimeOleAlgNameFromSMimeCap),
    TT_X(MimeOleAlgStrengthFromSMimeCap),
    TT_X(MimeOleClearDirtyTree),
    TT_X(MimeOleConvertEnrichedToHTML),
    TT_X(MimeOleCreateBody),
    TT_X(MimeOleCreateByteStream),
    TT_X(MimeOleCreateHashTable),
    TT_X(MimeOleCreateHeaderTable),
    TT_X(MimeOleCreateMessageParts),
    TT_X(MimeOleCreatePropertySet),
    TT_X(MimeOleDecodeHeader),
    TT_X(MimeOleEncodeHeader),
    TT_X(MimeOleFileTimeToInetDate),
    TT_X(MimeOleGenerateCID),
    TT_X(MimeOleGenerateFileName),
    TT_X(MimeOleGenerateMID),
    TT_X(MimeOleGetBodyPropA),
    TT_X(MimeOleGetBodyPropW),
    TT_X(MimeOleGetCertsFromThumbprints),
    TT_X(MimeOleGetCodePageCharset),
    TT_X(MimeOleGetCodePageInfo),
    TT_X(MimeOleGetContentTypeExt),
    TT_X(MimeOleGetExtContentType),
    TT_X(MimeOleGetFileExtension),
    TT_X(MimeOleGetFileInfo),
    TT_X(MimeOleGetFileInfoW),
    TT_X(MimeOleGetPropA),
    TT_X(MimeOleGetPropW),
    TT_X(MimeOleGetRelatedSection),
    TT_X(MimeOleInetDateToFileTime),
    TT_X(MimeOleOpenFileStream),
    TT_X(MimeOleParseMhtmlUrl),
    TT_X(MimeOleParseRfc822Address),
    TT_X(MimeOleParseRfc822AddressW),
    TT_X(MimeOleSMimeCapAddCert),
    TT_X(MimeOleSMimeCapAddSMimeCap),
    TT_X(MimeOleSMimeCapGetEncAlg),
    TT_X(MimeOleSMimeCapGetHashAlg),
    TT_X(MimeOleSMimeCapInit),
    TT_X(MimeOleSMimeCapRelease),
    TT_X(MimeOleSMimeCapsFromDlg),
    TT_X(MimeOleSMimeCapsFull),
    TT_X(MimeOleSMimeCapsToDlg),
    TT_X(MimeOleSetBodyPropA),
    TT_X(MimeOleSetBodyPropW),
    TT_X(MimeOleSetDefaultCharset),
    TT_X(MimeOleSetPropA),
    TT_X(MimeOleSetPropW),
    TT_X(MimeOleStripHeaders),
    TT_X(MimeOleUnEscapeStringInPlace))
