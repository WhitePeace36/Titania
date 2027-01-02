/*
 * adsldpc.dll: Active Directory LDAP Provider Client (175 exports, isolated builtin).
 *
 * Implements the complete Win11 26100 adsldpc.dll surface:
 *  - CLexer C++ path tokenizer (7 methods, x64 ms_abi + i386 __thiscall)
 *  - ADs/LDAP path & OBJECTINFO parsing, building, escaping, and splitting
 *  - ADs <-> LDAP syntax mapping and typed value conversion (DNWithBinary,
 *    DNWithString, GeneralizedTime, UTCTime, OctetString, Integer, Boolean, etc.)
 *  - SID/U2Trustee conversion, BER quota control encoding, OID deduplication
 *  - Stateful in-memory directory store, LDAP session/message/search/paging layer
 *  - Stateful AD schema cache (classes, properties, syntax, container checks)
 *  - High-level ADSI* & ADs* object/attribute/search row/column operations
 *  - Cross-DLL ADs memory, string, binary codec, and error helpers (delegating
 *    to activeds.dll so allocations and last-error state interoperate)
 */
#include "titania.h"
#define TT_CACHED_FN(dll, name) ({ \
    static void *slot_ = nullptr; \
    tt_cached_builtin(&slot_, "" dll, "" name); \
})
#include "util/ascii.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guid.h"
#include "util/k32_alloc.h"
#include "util/peek_len.h"
#include "util/sid.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "security_internal.h"
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <algorithm>
#include <atomic>
#include <map>
#include <memory>
#include <new>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

extern int tt_dbg_vsnprintf(char *buf, size_t size, const char *fmt, const void *args);

#ifdef __x86_64__
#define ADS_THISCALL WINAPI
#else
#define ADS_THISCALL __attribute__((thiscall))
#endif

namespace tt_p3_adsldpc {

/* ---- HRESULT / ADSI / LDAP status constants ---- */
static constexpr HRESULT S_OK_                     = (HRESULT)0x00000000;
static constexpr HRESULT S_FALSE_                  = (HRESULT)0x00000001;
static constexpr HRESULT E_POINTER_                = (HRESULT)0x80004003;
static constexpr HRESULT E_FAIL_                   = (HRESULT)0x80004005;
static constexpr HRESULT E_INVALIDARG_             = (HRESULT)0x80070057;
static constexpr HRESULT E_OUTOFMEMORY_            = (HRESULT)0x8007000E;
static constexpr HRESULT S_ADS_NOMORE_ROWS_        = (HRESULT)0x00005012;
static constexpr HRESULT S_ADS_NOMORE_COLUMNS_     = (HRESULT)0x00005013;
static constexpr HRESULT E_ADS_BAD_PATHNAME_       = (HRESULT)0x80005000;
static constexpr HRESULT E_ADS_INVALID_DOMAIN_OBJ_ = (HRESULT)0x80005001;
static constexpr HRESULT E_ADS_BAD_PARAMETER_      = (HRESULT)0x80005008;
static constexpr HRESULT E_ADS_OBJECT_UNBOUND_     = (HRESULT)0x80005009;
static constexpr HRESULT E_ADS_PROPERTY_NOT_FOUND_ = (HRESULT)0x8000500D;
static constexpr HRESULT E_ADS_COLUMN_NOT_SET_     = (HRESULT)0x80005010;
static constexpr HRESULT E_ADS_CANT_CONVERT_DATATYPE_ = (HRESULT)0x8000500C;
static constexpr HRESULT E_ADS_OBJECT_EXISTS_      = (HRESULT)0x80071392;
static constexpr HRESULT E_ADS_NO_SUCH_OBJECT_     = (HRESULT)0x80072030;
static constexpr HRESULT E_ADS_SCHEMA_VIOLATION_   = (HRESULT)0x80072014;
static constexpr HRESULT HR_ERROR_INVALID_SID_     = (HRESULT)0x80070539;

/* LDAP error codes (WinLDAP) */
static constexpr DWORD LDAP_SUCCESS_               = 0x00;
static constexpr DWORD LDAP_COMPARE_FALSE_         = 0x05;
static constexpr DWORD LDAP_COMPARE_TRUE_          = 0x06;
static constexpr DWORD LDAP_NO_SUCH_ATTRIBUTE_     = 0x10;
static constexpr DWORD LDAP_NO_SUCH_OBJECT_        = 0x20;
static constexpr DWORD LDAP_INVALID_DN_SYNTAX_     = 0x22;
static constexpr DWORD LDAP_ALREADY_EXISTS_        = 0x44;
static constexpr DWORD LDAP_PARAM_ERROR_           = 0x59;
static constexpr DWORD LDAP_NO_MEMORY_             = 0x5A;
static constexpr DWORD LDAP_NO_RESULTS_RETURNED_   = 0x5E;

/* ADSTYPEENUM values */
enum ADSTYPE_ {
    ADSTYPE_INVALID_               = 0,
    ADSTYPE_DN_STRING_             = 1,
    ADSTYPE_CASE_EXACT_STRING_     = 2,
    ADSTYPE_CASE_IGNORE_STRING_    = 3,
    ADSTYPE_PRINTABLE_STRING_      = 4,
    ADSTYPE_NUMERIC_STRING_        = 5,
    ADSTYPE_BOOLEAN_               = 6,
    ADSTYPE_INTEGER_               = 7,
    ADSTYPE_OCTET_STRING_          = 8,
    ADSTYPE_UTC_TIME_              = 9,
    ADSTYPE_LARGE_INTEGER_         = 10,
    ADSTYPE_PROV_SPECIFIC_         = 11,
    ADSTYPE_OBJECT_CLASS_          = 12,
    ADSTYPE_CASEIGNORE_LIST_       = 13,
    ADSTYPE_OCTET_LIST_            = 14,
    ADSTYPE_PATH_                  = 15,
    ADSTYPE_POSTALADDRESS_         = 16,
    ADSTYPE_TIMESTAMP_             = 17,
    ADSTYPE_BACKLINK_              = 18,
    ADSTYPE_TYPEDNAME_             = 19,
    ADSTYPE_HOLD_                  = 20,
    ADSTYPE_NETADDRESS_            = 21,
    ADSTYPE_REPLICAPOINTER_        = 22,
    ADSTYPE_FAXNUMBER_             = 23,
    ADSTYPE_EMAIL_                 = 24,
    ADSTYPE_NT_SECURITY_DESCRIPTOR_= 25,
    ADSTYPE_UNKNOWN_               = 26,
    ADSTYPE_DN_WITH_BINARY_        = 27,
    ADSTYPE_DN_WITH_STRING_        = 28,
};

/* Internal LDAPTYPE IDs (matching Windows adsldpc) */
enum LDAPTYPE_ {
    LDAPTYPE_UNKNOWN_              = 0,
    LDAPTYPE_DN_                   = 1,
    LDAPTYPE_CASEEXACTSTRING_      = 2,
    LDAPTYPE_CASEIGNORESTRING_     = 3,
    LDAPTYPE_PRINTABLESTRING_      = 4,
    LDAPTYPE_NUMERICSTRING_        = 5,
    LDAPTYPE_BOOLEAN_              = 6,
    LDAPTYPE_INTEGER_              = 7,
    LDAPTYPE_OCTETSTRING_          = 8,
    LDAPTYPE_UTCTIME_              = 9,
    LDAPTYPE_INTEGER8_             = 10,
    LDAPTYPE_GENERALIZEDTIME_      = 11,
    LDAPTYPE_OID_                  = 12,
    LDAPTYPE_SECURITY_DESCRIPTOR_  = 25,
    LDAPTYPE_DNWITHBINARY_         = 27,
    LDAPTYPE_DNWITHSTRING_         = 28,
};

/* ADSI modify operations */
static constexpr DWORD ADS_ATTR_CLEAR_  = 1;
static constexpr DWORD ADS_ATTR_UPDATE_ = 2;
static constexpr DWORD ADS_ATTR_APPEND_ = 3;
static constexpr DWORD ADS_ATTR_DELETE_ = 4;

/* ---- ABI structures ---- */
struct ADS_OCTET_STRING_ {
    DWORD dwLength;
    BYTE *lpValue;
};
struct ADS_NT_SECURITY_DESCRIPTOR_ {
    DWORD dwLength;
    BYTE *lpValue;
};
struct ADS_DN_WITH_BINARY_ {
    DWORD dwLength;
    BYTE *lpBinaryValue;
    WCHAR *pszDNString;
};
struct ADS_DN_WITH_STRING_ {
    WCHAR *pszStringValue;
    WCHAR *pszDNString;
};
struct ADS_SYSTEMTIME_ {
    WORD wYear, wMonth, wDayOfWeek, wDay;
    WORD wHour, wMinute, wSecond, wMilliseconds;
};
struct alignas(8) ADSVALUE_ {
    DWORD dwType;
    union alignas(8) {
        WCHAR *DNString;
        WCHAR *CaseExactString;
        WCHAR *CaseIgnoreString;
        WCHAR *PrintableString;
        WCHAR *NumericString;
        DWORD Boolean;
        LONG Integer;
        ADS_OCTET_STRING_ OctetString;
        ADS_SYSTEMTIME_ UTCTime;
        alignas(8) int64_t LargeInteger;
        WCHAR *ClassName;
        ADS_NT_SECURITY_DESCRIPTOR_ SecurityDescriptor;
        ADS_DN_WITH_BINARY_ *pDNWithBinary;
        ADS_DN_WITH_STRING_ *pDNWithString;
    };
};
static_assert(sizeof(ADSVALUE_) == 24, "ADSVALUE ABI size");
static_assert(offsetof(ADSVALUE_, LargeInteger) == 8, "ADSVALUE union offset");
struct ADS_ATTR_INFO_ {
    WCHAR *pszAttrName;
    DWORD dwControlCode;
    DWORD dwADsType;
    ADSVALUE_ *pADsValues;
    DWORD dwNumValues;
};
static_assert(sizeof(ADS_ATTR_INFO_) == (TT_64 ? 32 : 20), "ADS_ATTR_INFO ABI size");
struct ADS_SEARCH_COLUMN_ {
    WCHAR *pszAttrName;
    DWORD dwADsType;
    ADSVALUE_ *pADsValues;
    DWORD dwNumValues;
    void *hReserved;
};
static_assert(sizeof(ADS_SEARCH_COLUMN_) == (TT_64 ? 40 : 20), "ADS_SEARCH_COLUMN ABI size");
struct alignas(8) ADS_SEARCHPREF_INFO_ {
    DWORD dwSearchPref;
    ADSVALUE_ vValue;
    DWORD dwStatus;
};
static_assert(sizeof(ADS_SEARCHPREF_INFO_) == 40, "ADS_SEARCHPREF_INFO ABI size");
static_assert(offsetof(ADS_SEARCHPREF_INFO_, vValue) == 8, "ADS_SEARCHPREF_INFO vValue offset");
static_assert(offsetof(ADS_SEARCHPREF_INFO_, dwStatus) == 32, "ADS_SEARCHPREF_INFO dwStatus offset");
struct ADS_OBJECT_COMPONENT_ {
    WCHAR *szComponent;
    WCHAR *szValue;
};
struct ADS_OBJECTINFO_ {
    WCHAR *ProviderName;
    WCHAR *TreeName;
    WCHAR *DisplayTreeName;
    DWORD dwPathType;
    DWORD NumComponents;
    DWORD MaxComponents;
    DWORD PortNumber;
    ADS_OBJECT_COMPONENT_ *ComponentArray;
    ADS_OBJECT_COMPONENT_ *DisplayComponentArray;
    WCHAR *NamespaceName;
};
struct BERVAL_ {
    ULONG bv_len;
    char *bv_val;
};
struct LDAPOBJECT_ {
    union {
        WCHAR *strVal;
        BERVAL_ bvVal;
    };
};
struct LDAPOBJECTARRAY_ {
    BOOL fIsString;
    DWORD dwCount;
    LDAPOBJECT_ *pLdapObjects;
};
struct LDAPMODW_ {
    ULONG mod_op;
    WCHAR *mod_type;
    union {
        WCHAR **modv_strvals;
        BERVAL_ **modv_bvals;
    } mod_vals;
};
struct LDAPCONTROLW_ {
    WCHAR *ldctl_oid;
    BERVAL_ ldctl_value;
    BOOLEAN ldctl_iscritical;
};
struct ADS_SEARCH_PREF_STATE_ {
    DWORD dwSearchScope;
    DWORD dwPageSize;
    DWORD dwSizeLimit;
    DWORD dwTimeLimit;
    DWORD dwChaseReferrals;
    BOOL  fAsynchronous;
    BOOL  fDerefAliases;
    BOOL  fCacheResults;
    BOOL  fTombstone;
    BOOL  fAttrTypesOnly;
};
/* For ADsExecuteSearch@124 (31 DWORD slots on i386: 8 ptr/dword args + 23 DWORDs of prefs) */
struct ADS_EXEC_SEARCH_PREFS_ {
    DWORD raw[23];
};

/* ---- Safe string/memory helpers ---- */
static bool read_wstr(const WCHAR *s, std::u16string &out)
{
    return tt_peek_guest_wstr(s, out);
}

static bool read_wstr_unbounded(const WCHAR *s, std::u16string &out)
{
    return tt_peek_guest_wstr(s, out);
}

static std::u16string u16_lower(const std::u16string &s) { return tt_u16_ascii_lower(s); }
static bool u16_ieq(const std::u16string &a, const std::u16string &b) { return tt_u16_ieq(a, b); }

static bool u16_istarts(const std::u16string &s, const char16_t *prefix)
{
    size_t i = 0;
    while (prefix[i]) {
        if (i >= s.size()) return false;
        char16_t a = s[i], b = prefix[i];
        if (a >= 'A' && a <= 'Z') a = (char16_t)(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = (char16_t)(b - 'A' + 'a');
        if (a != b) return false;
        i++;
    }
    return true;
}

/* ==================================================================
 * 1. Cross-DLL ADs memory, string, binary codec, and error helpers (11)
 *    Delegates to activeds.dll so callers can mix AllocADsMem/FreeADsMem
 *    and ADsSetLastError/ADsGetLastError across both DLLs seamlessly.
 * ================================================================== */

static WINAPI void *tt_AllocADsMem(DWORD cb)
{
    using fn_t = void *(WINAPI *)(DWORD);
    auto fn = (fn_t)TT_CACHED_FN("activeds", "AllocADsMem");
    if (fn) return fn(cb);
    return tt_local_alloc(cb ? cb : 1, true);
}

static WINAPI BOOL tt_FreeADsMem(void *pMem)
{
    using fn_t = BOOL (WINAPI *)(void *);
    auto fn = (fn_t)TT_CACHED_FN("activeds", "FreeADsMem");
    if (fn) return fn(pMem);
    if (!pMem) return TRUE;
    return !tt_LocalFree(pMem);
}

static WINAPI void *tt_ReallocADsMem(void *pOldMem, DWORD cbOld, DWORD cbNew)
{
    using fn_t = void *(WINAPI *)(void *, DWORD, DWORD);
    auto fn = (fn_t)TT_CACHED_FN("activeds", "ReallocADsMem");
    if (fn) return fn(pOldMem, cbOld, cbNew);
    void *n = tt_AllocADsMem(cbNew);
    if (!n) return nullptr;
    if (pOldMem && cbOld) memcpy(n, pOldMem, std::min(cbOld, cbNew));
    if (pOldMem) tt_FreeADsMem(pOldMem);
    return n;
}

static WINAPI WCHAR *tt_AllocADsStr(const WCHAR *pStr)
{
    using fn_t = WCHAR *(WINAPI *)(const WCHAR *);
    auto fn = (fn_t)TT_CACHED_FN("activeds", "AllocADsStr");
    if (fn) return fn(pStr);
    if (!pStr) return nullptr;
    std::u16string s;
    if (!read_wstr_unbounded(pStr, s)) return nullptr;
    size_t units = 0, bytes = 0;
    if (!tt::checked_add(s.size(), (size_t)1, &units) ||
        !tt::checked_mul(units, sizeof(WCHAR), &bytes) ||
        bytes > UINT32_MAX)
        return nullptr;
    WCHAR *r = (WCHAR *)tt_AllocADsMem((DWORD)bytes);
    if (r) {
        if (!s.empty()) memcpy(r, s.data(), s.size() * sizeof(WCHAR));
        r[s.size()] = 0;
    }
    return r;
}

static WINAPI BOOL tt_FreeADsStr(WCHAR *pStr)
{
    if (!pStr) return FALSE;
    using fn_t = BOOL (WINAPI *)(WCHAR *);
    auto fn = (fn_t)TT_CACHED_FN("activeds", "FreeADsStr");
    if (fn) return fn(pStr);
    return tt_FreeADsMem(pStr);
}

static WINAPI BOOL tt_ReallocADsStr(WCHAR **ppStr, const WCHAR *pStr)
{
    using fn_t = BOOL (WINAPI *)(WCHAR **, const WCHAR *);
    auto fn = (fn_t)TT_CACHED_FN("activeds", "ReallocADsStr");
    if (fn) return fn(ppStr, pStr);
    if (!ppStr || !tt_mem_writable(ppStr, sizeof(*ppStr))) return FALSE;
    WCHAR *n = pStr ? tt_AllocADsStr(pStr) : nullptr;
    if (pStr && !n) return FALSE;
    if (*ppStr) tt_FreeADsStr(*ppStr);
    *ppStr = n;
    return TRUE;
}

static WCHAR *alloc_ads_u16(const std::u16string &s)
{
    size_t units = 0, bytes = 0;
    if (!tt::checked_add(s.size(), (size_t)1, &units) ||
        !tt::checked_mul(units, sizeof(WCHAR), &bytes) ||
        bytes > UINT32_MAX)
        return nullptr;
    WCHAR *r = (WCHAR *)tt_AllocADsMem((DWORD)bytes);
    if (!r) return nullptr;
    if (!s.empty()) memcpy(r, s.data(), s.size() * sizeof(WCHAR));
    r[s.size()] = 0;
    return r;
}

static WINAPI HRESULT tt_ADsEncodeBinaryData(const BYTE *pbSrcData, DWORD dwSrcLen, WCHAR **ppszDestData)
{
    using fn_t = HRESULT (WINAPI *)(const BYTE *, DWORD, WCHAR **);
    auto fn = (fn_t)TT_CACHED_FN("activeds", "ADsEncodeBinaryData");
    if (fn) return fn(pbSrcData, dwSrcLen, ppszDestData);
    return E_FAIL_;
}

static WINAPI HRESULT tt_ADsDecodeBinaryData(const WCHAR *szSrcData, BYTE **ppbDestData, ULONG *pdwDestLen)
{
    using fn_t = HRESULT (WINAPI *)(const WCHAR *, BYTE **, ULONG *);
    auto fn = (fn_t)TT_CACHED_FN("activeds", "ADsDecodeBinaryData");
    if (fn) return fn(szSrcData, ppbDestData, pdwDestLen);
    return E_FAIL_;
}

static WINAPI void tt_ADsSetLastError(DWORD dwErr, const WCHAR *pszError, const WCHAR *pszProvider)
{
    using fn_t = void (WINAPI *)(DWORD, const WCHAR *, const WCHAR *);
    auto fn = (fn_t)TT_CACHED_FN("activeds", "ADsSetLastError");
    if (fn) fn(dwErr, pszError, pszProvider);
}

static WINAPI HRESULT tt_ADsGetLastError(DWORD *lpError, WCHAR *lpErrorBuf, DWORD dwErrorBufLen,
                                         WCHAR *lpNameBuf, DWORD dwNameBufLen)
{
    using fn_t = HRESULT (WINAPI *)(DWORD *, WCHAR *, DWORD, WCHAR *, DWORD);
    auto fn = (fn_t)TT_CACHED_FN("activeds", "ADsGetLastError");
    if (fn) return fn(lpError, lpErrorBuf, dwErrorBufLen, lpNameBuf, dwNameBufLen);
    return E_FAIL_;
}

static void free_ads_value_contents(ADSVALUE_ &v)
{
    switch (v.dwType) {
    case ADSTYPE_DN_STRING_:
    case ADSTYPE_CASE_EXACT_STRING_:
    case ADSTYPE_CASE_IGNORE_STRING_:
    case ADSTYPE_PRINTABLE_STRING_:
    case ADSTYPE_NUMERIC_STRING_:
    case ADSTYPE_OBJECT_CLASS_:
        if (v.DNString) { tt_FreeADsStr(v.DNString); v.DNString = nullptr; }
        break;
    case ADSTYPE_OCTET_STRING_:
    case ADSTYPE_PROV_SPECIFIC_:
    case ADSTYPE_NT_SECURITY_DESCRIPTOR_:
        if (v.OctetString.lpValue) { tt_FreeADsMem(v.OctetString.lpValue); v.OctetString.lpValue = nullptr; }
        v.OctetString.dwLength = 0;
        break;
    case ADSTYPE_DN_WITH_BINARY_:
        if (v.pDNWithBinary) {
            if (v.pDNWithBinary->lpBinaryValue) tt_FreeADsMem(v.pDNWithBinary->lpBinaryValue);
            if (v.pDNWithBinary->pszDNString) tt_FreeADsStr(v.pDNWithBinary->pszDNString);
            tt_FreeADsMem(v.pDNWithBinary);
            v.pDNWithBinary = nullptr;
        }
        break;
    case ADSTYPE_DN_WITH_STRING_:
        if (v.pDNWithString) {
            if (v.pDNWithString->pszStringValue) tt_FreeADsStr(v.pDNWithString->pszStringValue);
            if (v.pDNWithString->pszDNString) tt_FreeADsStr(v.pDNWithString->pszDNString);
            tt_FreeADsMem(v.pDNWithString);
            v.pDNWithString = nullptr;
        }
        break;
    default:
        break;
    }
    v.dwType = ADSTYPE_INVALID_;
}

static WINAPI void tt_AdsTypeFreeAdsObjects(ADSVALUE_ *pAdsDestValues, DWORD dwNumValues)
{
    if (!pAdsDestValues || !tt_mem_writable(pAdsDestValues, sizeof(ADSVALUE_))) return;
    for (DWORD i = 0; i < dwNumValues; i++) {
        if (!tt_mem_writable(pAdsDestValues + i, sizeof(ADSVALUE_))) break;
        free_ads_value_contents(pAdsDestValues[i]);
    }
    tt_FreeADsMem(pAdsDestValues);
}

/* ==================================================================
 * 2. CLexer C++ class (7 mangled exports, x64 ms_abi + i386 __thiscall)
 * ================================================================== */

enum CLexerToken_ : DWORD {
    TOKEN_END_          = 0,
    TOKEN_IDENTIFIER_   = 1,
    TOKEN_COMMA_        = 2,
    TOKEN_BSLASH_       = 3,
    TOKEN_EQUAL_        = 4,
    TOKEN_SEMICOLON_    = 5,
    TOKEN_FSLASH_       = 6,
    TOKEN_ATSIGN_       = 7,
    TOKEN_EXCLAMATION_  = 8,
    TOKEN_LT_           = 9,
    TOKEN_GT_           = 10,
    TOKEN_COLON_        = 13,
};

struct CLexerObj_ {
    WCHAR *ptr;
    WCHAR *buf;
    DWORD last_token;
    DWORD last_token_len;
    DWORD end_of_string;
    BOOL  at_disabled;
    BOOL  excl_disabled;
    BOOL  fslash_disabled;
};

static pthread_mutex_t g_lexer_mu = PTHREAD_MUTEX_INITIALIZER;
struct LexerSideState {
    std::u16string path;
    size_t pos = 0;
    bool at_dis = false;
    bool excl_dis = false;
    bool fslash_dis = false;
};
static std::unordered_map<void *, LexerSideState> g_lexers;

static ADS_THISCALL CLexerObj_ *tt_CLexer_ctor(CLexerObj_ *self)
{
    if (!self || !tt_mem_writable(self, sizeof(void *))) return self;
    if (tt_mem_writable(self, sizeof(CLexerObj_))) memset(self, 0, sizeof(CLexerObj_));
    pthread_mutex_lock(&g_lexer_mu);
    auto it = g_lexers.find(self);
    if (it != g_lexers.end()) it->second = LexerSideState{};
    else if (tt::try_hash_insert_probe(g_lexers)) g_lexers.emplace(self, LexerSideState{});
    pthread_mutex_unlock(&g_lexer_mu);
    return self;
}

static ADS_THISCALL void tt_CLexer_dtor(CLexerObj_ *self)
{
    if (!self) return;
    pthread_mutex_lock(&g_lexer_mu);
    g_lexers.erase(self);
    pthread_mutex_unlock(&g_lexer_mu);
}

static ADS_THISCALL HRESULT tt_CLexer_InitializePath(CLexerObj_ *self, WCHAR *szBuffer)
{
    if (!self) return E_POINTER_;
    std::u16string path;
    if (!szBuffer || !read_wstr(szBuffer, path)) return E_ADS_BAD_PATHNAME_;
    pthread_mutex_lock(&g_lexer_mu);
    auto it = g_lexers.find(self);
    if (it == g_lexers.end()) {
        if (!tt::try_hash_insert_probe(g_lexers)) {
            pthread_mutex_unlock(&g_lexer_mu);
            return E_OUTOFMEMORY_;
        }
        it = g_lexers.emplace(self, LexerSideState{}).first;
    }
    it->second.path = std::move(path);
    it->second.pos = 0;
    pthread_mutex_unlock(&g_lexer_mu);
    return S_OK_;
}

static ADS_THISCALL void tt_CLexer_SetAtDisabler(CLexerObj_ *self, BOOL bFlag)
{
    if (!self) return;
    pthread_mutex_lock(&g_lexer_mu);
    auto it = g_lexers.find(self);
    if (it == g_lexers.end()) {
        if (!tt::try_hash_insert_probe(g_lexers)) { pthread_mutex_unlock(&g_lexer_mu); return; }
        it = g_lexers.emplace(self, LexerSideState{}).first;
    }
    it->second.at_dis = (bFlag != 0);
    pthread_mutex_unlock(&g_lexer_mu);
}

static ADS_THISCALL void tt_CLexer_SetExclaimnationDisabler(CLexerObj_ *self, BOOL bFlag)
{
    if (!self) return;
    pthread_mutex_lock(&g_lexer_mu);
    auto it = g_lexers.find(self);
    if (it == g_lexers.end()) {
        if (!tt::try_hash_insert_probe(g_lexers)) { pthread_mutex_unlock(&g_lexer_mu); return; }
        it = g_lexers.emplace(self, LexerSideState{}).first;
    }
    it->second.excl_dis = (bFlag != 0);
    pthread_mutex_unlock(&g_lexer_mu);
}

static ADS_THISCALL void tt_CLexer_SetFSlashDisabler(CLexerObj_ *self, BOOL bFlag)
{
    if (!self) return;
    pthread_mutex_lock(&g_lexer_mu);
    auto it = g_lexers.find(self);
    if (it == g_lexers.end()) {
        if (!tt::try_hash_insert_probe(g_lexers)) { pthread_mutex_unlock(&g_lexer_mu); return; }
        it = g_lexers.emplace(self, LexerSideState{}).first;
    }
    it->second.fslash_dis = (bFlag != 0);
    pthread_mutex_unlock(&g_lexer_mu);
}

static HRESULT lexer_get_next_token(CLexerObj_ *self, std::u16string &tok, DWORD *pdwToken)
{
    tok.clear();
    if (!self || !pdwToken) return E_POINTER_;

    pthread_mutex_lock(&g_lexer_mu);
    auto it = g_lexers.find(self);
    if (it == g_lexers.end()) {
        pthread_mutex_unlock(&g_lexer_mu);
        *pdwToken = TOKEN_END_;
        return E_ADS_BAD_PATHNAME_;
    }
    auto &st = it->second;
    const auto &p = st.path;
    while (st.pos < p.size() && (p[st.pos] == ' ' || p[st.pos] == '\t')) st.pos++;
    if (st.pos >= p.size()) {
        pthread_mutex_unlock(&g_lexer_mu);
        *pdwToken = TOKEN_END_;
        return S_OK_;
    }

    auto is_delim = [&](char16_t c) -> DWORD {
        switch (c) {
        case ',':  return TOKEN_COMMA_;
        case ':':  return TOKEN_COLON_;
        case ';':  return TOKEN_SEMICOLON_;
        case '=':  return TOKEN_EQUAL_;
        case '<':  return TOKEN_LT_;
        case '>':  return TOKEN_GT_;
        case '/':  return st.fslash_dis ? 0u : (DWORD)TOKEN_FSLASH_;
        case '@':  return st.at_dis ? 0u : (DWORD)TOKEN_ATSIGN_;
        case '!':  return st.excl_dis ? 0u : (DWORD)TOKEN_EXCLAMATION_;
        default:   return 0u;
        }
    };

    DWORD d = is_delim(p[st.pos]);
    if (d) {
        if (!tt::try_str_reserve(tok, 1)) {
            pthread_mutex_unlock(&g_lexer_mu);
            return E_OUTOFMEMORY_;
        }
        tok.push_back(p[st.pos++]);
        pthread_mutex_unlock(&g_lexer_mu);
        *pdwToken = d;
        return S_OK_;
    }

    size_t start = st.pos;
    size_t scan = start;
    while (scan < p.size()) {
        char16_t c = p[scan];
        if (c == '\\' && scan + 1 < p.size()) {
            scan += 2;
            continue;
        }
        if (is_delim(c)) break;
        scan++;
    }
    if (!tt::try_str_reserve(tok, scan - start)) {
        pthread_mutex_unlock(&g_lexer_mu);
        return E_OUTOFMEMORY_;
    }
    tok.assign(p.data() + start, scan - start);
    st.pos = scan;
    pthread_mutex_unlock(&g_lexer_mu);

    while (!tok.empty() && (tok.back() == ' ' || tok.back() == '\t')) tok.pop_back();
    *pdwToken = TOKEN_IDENTIFIER_;
    return S_OK_;
}

static ADS_THISCALL HRESULT tt_CLexer_GetNextToken(CLexerObj_ *self, WCHAR *szToken, DWORD *pdwToken)
{
    if (!self || !szToken || !pdwToken) return E_POINTER_;
    if (!tt_mem_writable(szToken, sizeof(WCHAR)) || !tt_mem_writable(pdwToken, sizeof(DWORD)))
        return E_POINTER_;

    std::u16string tok;
    DWORD ttype = TOKEN_END_;
    HRESULT hr = lexer_get_next_token(self, tok, &ttype);
    if (hr != S_OK_) {
        *pdwToken = ttype;
        szToken[0] = 0;
        return hr;
    }
    if (!tt_mem_writable(szToken, (tok.size() + 1) * sizeof(WCHAR))) return E_POINTER_;
    if (!tok.empty()) memcpy(szToken, tok.data(), tok.size() * sizeof(WCHAR));
    szToken[tok.size()] = 0;
    *pdwToken = ttype;
    return S_OK_;
}

/* ==================================================================
 * 3. ADs Path & OBJECTINFO Parsing / Building (16 exports)
 * ================================================================== */

static void parse_dn_components(const std::u16string &dn,
                                std::vector<std::pair<std::u16string, std::u16string>> &comps)
{
    comps.clear();
    size_t i = 0, n = dn.size();
    while (i < n) {
        while (i < n && (dn[i] == ' ' || dn[i] == ',' || dn[i] == '/')) i++;
        if (i >= n) break;
        std::u16string part;
        while (i < n) {
            if (dn[i] == '\\' && i + 1 < n) {
                part.push_back(dn[i]);
                part.push_back(dn[i + 1]);
                i += 2;
                continue;
            }
            if (dn[i] == ',' || dn[i] == '/') { i++; break; }
            part.push_back(dn[i++]);
        }
        while (!part.empty() && part.back() == ' ') part.pop_back();
        if (part.empty()) continue;
        size_t eq = part.find(u'=');
        if (eq != std::u16string::npos) {
            comps.emplace_back(part.substr(0, eq), part.substr(eq + 1));
        } else {
            comps.emplace_back(part, std::u16string{});
        }
    }
}

static bool split_ads_path(const std::u16string &path,
                           std::u16string &provider,
                           std::u16string &server,
                           DWORD &port,
                           std::u16string &dn)
{
    provider.clear();
    server.clear();
    port = 389;
    dn.clear();
    size_t colon = path.find(u':');
    if (colon == std::u16string::npos || colon == 0) return false;
    provider = path.substr(0, colon);
    if (u16_ieq(provider, u"GC")) port = 3268;
    size_t pos = colon + 1;
    if (pos + 1 >= path.size() || path[pos] != '/' || path[pos + 1] != '/') {
        if (pos == path.size()) return true; /* Namespace root like "LDAP:" */
        return false;
    }
    pos += 2;
    if (pos >= path.size()) return true;

    /* Check if first segment is a server[:port] (contains no '=' and isn't a <GUID=...> / <SID=...>) */
    size_t slash = path.find(u'/', pos);
    std::u16string first = (slash == std::u16string::npos) ? path.substr(pos) : path.substr(pos, slash - pos);
    bool looks_like_dn = (first.find(u'=') != std::u16string::npos) ||
                         (!first.empty() && first[0] == '<');
    if (!looks_like_dn && !first.empty()) {
        size_t pcol = first.rfind(u':');
        if (pcol != std::u16string::npos) {
            server = first.substr(0, pcol);
            std::string ps = tt_u16_to_ascii(first.substr(pcol + 1));
            unsigned long pval = strtoul(ps.c_str(), nullptr, 10);
            if (pval > 0 && pval <= 65535) port = (DWORD)pval;
        } else {
            server = first;
        }
        if (slash != std::u16string::npos) dn = path.substr(slash + 1);
    } else {
        dn = path.substr(pos);
    }
    return true;
}

static WINAPI void tt_FreeObjectInfo(ADS_OBJECTINFO_ *pObjectInfo)
{
    if (!pObjectInfo || !tt_mem_writable(pObjectInfo, sizeof(ADS_OBJECTINFO_))) return;
    ADS_OBJECTINFO_ oi{};
    memcpy(&oi, pObjectInfo, sizeof(oi));
    memset(pObjectInfo, 0, sizeof(ADS_OBJECTINFO_));
    if (oi.ProviderName) tt_FreeADsStr(oi.ProviderName);
    if (oi.TreeName) tt_FreeADsStr(oi.TreeName);
    if (oi.DisplayTreeName) tt_FreeADsStr(oi.DisplayTreeName);
    if (oi.NamespaceName) tt_FreeADsStr(oi.NamespaceName);
    auto free_comp_arr = [](ADS_OBJECT_COMPONENT_ *arr, DWORD cnt) {
        if (!arr) return;
        size_t bytes = 0;
        if (cnt > 0 && tt::checked_mul((size_t)cnt, sizeof(ADS_OBJECT_COMPONENT_), &bytes) &&
            tt_mem_readable(arr, bytes)) {
            for (DWORD i = 0; i < cnt; i++) {
                ADS_OBJECT_COMPONENT_ c{};
                memcpy(&c, arr + i, sizeof(c));
                if (c.szComponent) tt_FreeADsStr(c.szComponent);
                if (c.szValue) tt_FreeADsStr(c.szValue);
            }
            tt_FreeADsMem(arr);
        } else if (cnt == 0 && tt_mem_readable(arr, 1)) {
            tt_FreeADsMem(arr);
        }
    };
    free_comp_arr(oi.ComponentArray, oi.NumComponents);
    free_comp_arr(oi.DisplayComponentArray, oi.NumComponents);
}

static WINAPI HRESULT tt_InitObjectInfo(const WCHAR *szBuffer, ADS_OBJECTINFO_ *pObjectInfo)
{
    if (!pObjectInfo || !tt_mem_writable(pObjectInfo, sizeof(ADS_OBJECTINFO_))) return E_POINTER_;
    memset(pObjectInfo, 0, sizeof(ADS_OBJECTINFO_));
    std::u16string path;
    if (!szBuffer || !read_wstr(szBuffer, path) || path.empty())
        return E_ADS_BAD_PATHNAME_;

    std::u16string prov, srv, dn;
    DWORD port = 389;
    if (!split_ads_path(path, prov, srv, port, dn)) return E_ADS_BAD_PATHNAME_;

    pObjectInfo->ProviderName = alloc_ads_u16(prov);
    pObjectInfo->NamespaceName = alloc_ads_u16(prov);
    if (!srv.empty()) {
        pObjectInfo->TreeName = alloc_ads_u16(srv);
        pObjectInfo->DisplayTreeName = alloc_ads_u16(srv);
    }
    pObjectInfo->PortNumber = port;

    std::vector<std::pair<std::u16string, std::u16string>> comps;
    parse_dn_components(dn, comps);
    if (!comps.empty()) {
        pObjectInfo->ComponentArray = (ADS_OBJECT_COMPONENT_ *)tt_AllocADsMem(
            (DWORD)(comps.size() * sizeof(ADS_OBJECT_COMPONENT_)));
        pObjectInfo->DisplayComponentArray = (ADS_OBJECT_COMPONENT_ *)tt_AllocADsMem(
            (DWORD)(comps.size() * sizeof(ADS_OBJECT_COMPONENT_)));
        if (!pObjectInfo->ComponentArray || !pObjectInfo->DisplayComponentArray) {
            tt_FreeObjectInfo(pObjectInfo);
            return E_OUTOFMEMORY_;
        }
        pObjectInfo->NumComponents = (DWORD)comps.size();
        pObjectInfo->MaxComponents = (DWORD)comps.size();
        for (size_t i = 0; i < comps.size(); i++) {
            pObjectInfo->ComponentArray[i].szComponent = alloc_ads_u16(comps[i].first);
            pObjectInfo->ComponentArray[i].szValue = alloc_ads_u16(comps[i].second);
            pObjectInfo->DisplayComponentArray[i].szComponent = alloc_ads_u16(comps[i].first);
            pObjectInfo->DisplayComponentArray[i].szValue = alloc_ads_u16(comps[i].second);
        }
    }
    pObjectInfo->dwPathType = comps.empty() ? 2u /* namespace */ : 1u /* object */;
    return S_OK_;
}

static WINAPI HRESULT tt_ADsObject(CLexerObj_ *pLexer, ADS_OBJECTINFO_ *pObjectInfo)
{
    if (!pLexer || !pObjectInfo || !tt_mem_writable(pObjectInfo, sizeof(ADS_OBJECTINFO_)))
        return E_POINTER_;
    std::u16string path;
    pthread_mutex_lock(&g_lexer_mu);
    auto it = g_lexers.find(pLexer);
    if (it != g_lexers.end()) path = it->second.path;
    pthread_mutex_unlock(&g_lexer_mu);
    if (path.empty()) return E_ADS_BAD_PATHNAME_;
    std::vector<WCHAR> w(path.size() + 1, 0);
    memcpy(w.data(), path.data(), path.size() * sizeof(WCHAR));
    return tt_InitObjectInfo(w.data(), pObjectInfo);
}

static WINAPI HRESULT tt_Component(CLexerObj_ *pLexer, ADS_OBJECTINFO_ *pObjectInfo)
{
    ADS_OBJECTINFO_ info{};
    if (!pLexer || !pObjectInfo || !tt_mem_writable(pObjectInfo, sizeof(info)) ||
        !tt_peek_copy(&info, pObjectInfo, sizeof(info)))
        return E_POINTER_;
    std::u16string key, sep, val;
    DWORD ttype = 0;
    HRESULT hr = lexer_get_next_token(pLexer, key, &ttype);
    if (hr != S_OK_ || ttype != TOKEN_IDENTIFIER_) return E_ADS_BAD_PATHNAME_;
    hr = lexer_get_next_token(pLexer, sep, &ttype);
    if (hr == S_OK_ && ttype == TOKEN_EQUAL_) {
        if (lexer_get_next_token(pLexer, val, &ttype) != S_OK_ || ttype != TOKEN_IDENTIFIER_)
            val.clear();
    }
    DWORD idx = info.NumComponents;
    if (idx == UINT32_MAX) return E_OUTOFMEMORY_;
    DWORD new_max = idx + 1u;
    size_t old_cb = 0, new_cb = 0;
    if (!tt::checked_mul((size_t)idx, sizeof(ADS_OBJECT_COMPONENT_), &old_cb) ||
        !tt::checked_mul((size_t)new_max, sizeof(ADS_OBJECT_COMPONENT_), &new_cb) ||
        new_cb > UINT32_MAX)
        return E_OUTOFMEMORY_;
    if (idx && (!info.ComponentArray || !tt_mem_readable(info.ComponentArray, old_cb)))
        return E_INVALIDARG_;
    if (idx && info.DisplayComponentArray && !tt_mem_readable(info.DisplayComponentArray, old_cb))
        return E_INVALIDARG_;
    auto *arr = (ADS_OBJECT_COMPONENT_ *)tt_ReallocADsMem(info.ComponentArray, (DWORD)old_cb, (DWORD)new_cb);
    if (!arr) return E_OUTOFMEMORY_;
    info.ComponentArray = arr;
    ADS_OBJECT_COMPONENT_ *darr = nullptr;
    if (info.DisplayComponentArray) {
        darr = (ADS_OBJECT_COMPONENT_ *)tt_ReallocADsMem(info.DisplayComponentArray, (DWORD)old_cb, (DWORD)new_cb);
        if (!darr) {
            (void)tt_poke_copy(&pObjectInfo->ComponentArray, &info.ComponentArray, sizeof(info.ComponentArray));
            return E_OUTOFMEMORY_;
        }
        info.DisplayComponentArray = darr;
    }
    arr[idx].szComponent = alloc_ads_u16(key);
    arr[idx].szValue = alloc_ads_u16(val);
    if (darr) {
        darr[idx].szComponent = alloc_ads_u16(key);
        darr[idx].szValue = alloc_ads_u16(val);
    }
    info.NumComponents = new_max;
    info.MaxComponents = new_max;
    if (!tt_poke_copy(pObjectInfo, &info, sizeof(info))) return E_POINTER_;
    return S_OK_;
}

static WINAPI HRESULT tt_PathName(CLexerObj_ *pLexer, ADS_OBJECTINFO_ *pObjectInfo)
{
    return tt_ADsObject(pLexer, pObjectInfo);
}

static WINAPI HRESULT tt_BuildADsPathFromLDAPPath2(BOOL bServerPresent, const WCHAR *szLDAPServer,
                                                   const WCHAR *szNamespace, DWORD dwPort,
                                                   const WCHAR *szLDAPDn, WCHAR **ppszADsPath)
{
    if (!ppszADsPath || !tt_mem_writable(ppszADsPath, sizeof(*ppszADsPath))) {
        tt_raise_av(1, ppszADsPath);
        return E_POINTER_;
    }
    *ppszADsPath = nullptr;
    /* Win11 26100 adsldpc concatenates szNamespace verbatim before "//" (expects "LDAP:" / "GC:"). */
    std::u16string ns = u"LDAP:";
    if (szNamespace && read_wstr(szNamespace, ns) && !ns.empty()) {
        /* keep verbatim */
    } else {
        ns = u"LDAP:";
    }
    std::u16string out = ns + u"//";
    std::u16string srv;
    if (bServerPresent && szLDAPServer && read_wstr(szLDAPServer, srv) && !srv.empty()) {
        out += srv;
        bool is_gc = u16_ieq(ns, u"GC:") || u16_ieq(ns, u"GC");
        DWORD def_port = is_gc ? 3268u : 389u;
        if (dwPort != 0 && dwPort != (DWORD)-1 && dwPort != def_port) {
            char pbuf[32];
            snprintf(pbuf, sizeof(pbuf), ":%u", (unsigned)dwPort);
            out += tt_ascii_to_u16(pbuf);
        }
        std::u16string dn;
        if (szLDAPDn && read_wstr(szLDAPDn, dn) && !dn.empty()) {
            out.push_back('/');
            out += dn;
        }
    } else {
        std::u16string dn;
        if (szLDAPDn && read_wstr(szLDAPDn, dn) && !dn.empty()) out += dn;
    }
    WCHAR *res = alloc_ads_u16(out);
    if (!res) return E_OUTOFMEMORY_;
    if (!tt_probe_poke_copy(ppszADsPath, &res, sizeof(res))) { tt_FreeADsMem(res); return E_POINTER_; }
    return S_OK_;
}

static WINAPI HRESULT tt_BuildADsPathFromLDAPPath(const WCHAR *szLDAPServer, const WCHAR *szLDAPDn,
                                                  WCHAR **ppszADsPath)
{
    if (!ppszADsPath || !tt_mem_writable(ppszADsPath, sizeof(*ppszADsPath))) {
        tt_raise_av(1, ppszADsPath);
        return E_POINTER_;
    }
    BOOL has_srv = (szLDAPServer != nullptr);
    return tt_BuildADsPathFromLDAPPath2(has_srv, szLDAPServer, (const WCHAR *)u"LDAP:", 389, szLDAPDn, ppszADsPath);
}

static WINAPI HRESULT tt_BuildLDAPPathFromADsPath2(const WCHAR *szADsPathName, WCHAR **ppszLDAPServer,
                                                   WCHAR **ppszLDAPDn, DWORD *pdwPort)
{
    if (ppszLDAPServer && tt_mem_writable(ppszLDAPServer, sizeof(*ppszLDAPServer))) *ppszLDAPServer = nullptr;
    if (ppszLDAPDn && tt_mem_writable(ppszLDAPDn, sizeof(*ppszLDAPDn))) *ppszLDAPDn = nullptr;
    std::u16string path;
    if (!szADsPathName || !read_wstr(szADsPathName, path) || path.empty())
        return E_ADS_BAD_PATHNAME_;
    std::u16string prov, srv, dn;
    DWORD port = 389;
    if (!split_ads_path(path, prov, srv, port, dn)) return E_ADS_BAD_PATHNAME_;
    if (ppszLDAPServer && tt_mem_writable(ppszLDAPServer, sizeof(*ppszLDAPServer)))
        *ppszLDAPServer = srv.empty() ? nullptr : alloc_ads_u16(srv);
    if (ppszLDAPDn && tt_mem_writable(ppszLDAPDn, sizeof(*ppszLDAPDn)))
        *ppszLDAPDn = alloc_ads_u16(dn);
    if (pdwPort && tt_mem_writable(pdwPort, sizeof(*pdwPort)))
        *pdwPort = port;
    return S_OK_;
}

static WINAPI HRESULT tt_BuildLDAPPathFromADsPath(const WCHAR *szADsPathName, WCHAR **ppszLDAPPathName)
{
    if (!ppszLDAPPathName || !tt_mem_writable(ppszLDAPPathName, sizeof(*ppszLDAPPathName))) return E_POINTER_;
    *ppszLDAPPathName = nullptr;
    WCHAR *srv = nullptr, *dn = nullptr;
    DWORD port = 389;
    HRESULT hr = tt_BuildLDAPPathFromADsPath2(szADsPathName, &srv, &dn, &port);
    if (srv) tt_FreeADsStr(srv);
    if (hr != S_OK_) {
        if (dn) tt_FreeADsStr(dn);
        return hr;
    }
    *ppszLDAPPathName = dn;
    return S_OK_;
}

static WINAPI HRESULT tt_BuildADsPathFromParent(const WCHAR *szParent, const WCHAR *szName, WCHAR **ppszADsPath)
{
    if (!ppszADsPath || !tt_mem_writable(ppszADsPath, sizeof(*ppszADsPath))) return E_POINTER_;
    *ppszADsPath = nullptr;
    std::u16string parent, name;
    if (!szParent || !read_wstr(szParent, parent) ||
        !szName || !read_wstr(szName, name) || parent.empty() || name.empty())
        return E_ADS_BAD_PATHNAME_;

    std::u16string prov, srv, dn;
    DWORD port = 389;
    if (!split_ads_path(parent, prov, srv, port, dn)) return E_ADS_BAD_PATHNAME_;
    std::u16string prov_c = prov + u":";
    std::u16string full_dn = dn.empty() ? name : (name + u"," + dn);
    std::vector<WCHAR> w_srv(srv.size() + 1, 0), w_prov(prov_c.size() + 1, 0), w_dn(full_dn.size() + 1, 0);
    if (!srv.empty()) memcpy(w_srv.data(), srv.data(), srv.size() * sizeof(WCHAR));
    memcpy(w_prov.data(), prov_c.data(), prov_c.size() * sizeof(WCHAR));
    memcpy(w_dn.data(), full_dn.data(), full_dn.size() * sizeof(WCHAR));
    return tt_BuildADsPathFromLDAPPath2(!srv.empty(), srv.empty() ? nullptr : w_srv.data(),
                                        w_prov.data(), port, w_dn.data(), ppszADsPath);
}

static WINAPI HRESULT tt_BuildADsParentPath(const WCHAR *szBuffer, WCHAR **ppszParent, WCHAR **ppszCommonName)
{
    if (ppszParent && tt_mem_writable(ppszParent, sizeof(*ppszParent))) *ppszParent = nullptr;
    if (ppszCommonName && tt_mem_writable(ppszCommonName, sizeof(*ppszCommonName))) *ppszCommonName = nullptr;
    if (!szBuffer) {
        tt_raise_av(0, nullptr);
        return E_ADS_BAD_PATHNAME_;
    }
    std::u16string path;
    if (!read_wstr(szBuffer, path) || path.empty()) return E_ADS_BAD_PATHNAME_;
    std::u16string prov, srv, dn;
    DWORD port = 389;
    if (!split_ads_path(path, prov, srv, port, dn)) return E_ADS_BAD_PATHNAME_;

    std::vector<std::pair<std::u16string, std::u16string>> comps;
    parse_dn_components(dn, comps);
    if (comps.empty()) return E_ADS_BAD_PATHNAME_;

    std::u16string cn = comps[0].second.empty() ? comps[0].first : (comps[0].first + u"=" + comps[0].second);
    std::u16string parent_dn;
    for (size_t i = 1; i < comps.size(); i++) {
        if (!parent_dn.empty()) parent_dn.push_back(',');
        parent_dn += comps[i].first;
        if (!comps[i].second.empty()) { parent_dn.push_back('='); parent_dn += comps[i].second; }
    }
    if (ppszCommonName && tt_mem_writable(ppszCommonName, sizeof(*ppszCommonName)))
        *ppszCommonName = alloc_ads_u16(cn);
    if (ppszParent && tt_mem_writable(ppszParent, sizeof(*ppszParent))) {
        std::u16string prov_c = prov + u":";
        std::vector<WCHAR> w_srv(srv.size() + 1, 0), w_prov(prov_c.size() + 1, 0), w_dn(parent_dn.size() + 1, 0);
        if (!srv.empty()) memcpy(w_srv.data(), srv.data(), srv.size() * sizeof(WCHAR));
        memcpy(w_prov.data(), prov_c.data(), prov_c.size() * sizeof(WCHAR));
        if (!parent_dn.empty()) memcpy(w_dn.data(), parent_dn.data(), parent_dn.size() * sizeof(WCHAR));
        return tt_BuildADsPathFromLDAPPath2(!srv.empty(), srv.empty() ? nullptr : w_srv.data(),
                                            w_prov.data(), port, w_dn.data(), ppszParent);
    }
    return S_OK_;
}

static WINAPI HRESULT tt_BuildADsParentPathFromObjectInfo2(ADS_OBJECTINFO_ *pObjectInfo,
                                                           WCHAR **ppszParent,
                                                           WCHAR **ppszCommonName)
{
    if (!pObjectInfo || !tt_mem_readable(pObjectInfo, sizeof(ADS_OBJECTINFO_))) return E_POINTER_;
    if (ppszParent && tt_mem_writable(ppszParent, sizeof(*ppszParent))) *ppszParent = nullptr;
    if (ppszCommonName && tt_mem_writable(ppszCommonName, sizeof(*ppszCommonName))) *ppszCommonName = nullptr;
    ADS_OBJECTINFO_ oi{};
    if (!tt_probe_peek_copy(&oi, pObjectInfo, sizeof(oi))) return E_POINTER_;
    if (oi.NumComponents == 0 || !oi.ComponentArray) return E_ADS_BAD_PATHNAME_;
    size_t comp_bytes = 0;
    if (!tt::checked_mul((size_t)oi.NumComponents, sizeof(ADS_OBJECT_COMPONENT_), &comp_bytes) ||
        !tt_mem_readable(oi.ComponentArray, comp_bytes))
        return E_INVALIDARG_;
    std::vector<ADS_OBJECT_COMPONENT_> comps;
    if (!tt::try_vec_grow(comps, (size_t)oi.NumComponents)) return E_OUTOFMEMORY_;
    comps.resize((size_t)oi.NumComponents);
    if (!tt_probe_peek_copy(comps.data(), oi.ComponentArray, comp_bytes)) return E_INVALIDARG_;

    std::u16string prov = u"LDAP", srv, cn, parent_dn;
    if (oi.ProviderName) read_wstr(oi.ProviderName, prov);
    if (oi.TreeName) read_wstr(oi.TreeName, srv);

    std::u16string k0, v0;
    if (comps[0].szComponent) read_wstr(comps[0].szComponent, k0);
    if (comps[0].szValue) read_wstr(comps[0].szValue, v0);
    cn = v0.empty() ? k0 : (k0 + u"=" + v0);

    for (DWORD i = 1; i < oi.NumComponents; i++) {
        std::u16string ki, vi;
        if (comps[i].szComponent) read_wstr(comps[i].szComponent, ki);
        if (comps[i].szValue) read_wstr(comps[i].szValue, vi);
        if (!parent_dn.empty()) parent_dn.push_back(',');
        parent_dn += ki;
        if (!vi.empty()) { parent_dn.push_back('='); parent_dn += vi; }
    }
    if (ppszCommonName && tt_mem_writable(ppszCommonName, sizeof(*ppszCommonName)))
        *ppszCommonName = alloc_ads_u16(cn);
    if (ppszParent && tt_mem_writable(ppszParent, sizeof(*ppszParent))) {
        std::u16string prov_c = (!prov.empty() && prov.back() == ':') ? prov : (prov + u":");
        std::vector<WCHAR> w_srv(srv.size() + 1, 0), w_prov(prov_c.size() + 1, 0), w_dn(parent_dn.size() + 1, 0);
        if (!srv.empty()) memcpy(w_srv.data(), srv.data(), srv.size() * sizeof(WCHAR));
        memcpy(w_prov.data(), prov_c.data(), prov_c.size() * sizeof(WCHAR));
        if (!parent_dn.empty()) memcpy(w_dn.data(), parent_dn.data(), parent_dn.size() * sizeof(WCHAR));
        return tt_BuildADsPathFromLDAPPath2(!srv.empty(), srv.empty() ? nullptr : w_srv.data(),
                                            w_prov.data(), oi.PortNumber, w_dn.data(), ppszParent);
    }
    return S_OK_;
}

static WINAPI HRESULT tt_BuildADsParentPathFromObjectInfo(ADS_OBJECTINFO_ *pObjectInfo,
                                                          WCHAR *szParent, DWORD dwParentLen,
                                                          WCHAR *szCommonName, DWORD dwCommonLen)
{
    WCHAR *p = nullptr, *c = nullptr;
    HRESULT hr = tt_BuildADsParentPathFromObjectInfo2(pObjectInfo, &p, &c);
    if (hr != S_OK_) return hr;
    if (szParent && dwParentLen && p) {
        std::u16string ps;
        read_wstr(p, ps);
        size_t n = std::min<size_t>(ps.size(), dwParentLen - 1);
        if (tt_mem_writable(szParent, (n + 1) * sizeof(WCHAR))) {
            memcpy(szParent, ps.data(), n * sizeof(WCHAR));
            szParent[n] = 0;
        }
    }
    if (szCommonName && dwCommonLen && c) {
        std::u16string cs;
        read_wstr(c, cs);
        size_t n = std::min<size_t>(cs.size(), dwCommonLen - 1);
        if (tt_mem_writable(szCommonName, (n + 1) * sizeof(WCHAR))) {
            memcpy(szCommonName, cs.data(), n * sizeof(WCHAR));
            szCommonName[n] = 0;
        }
    }
    if (p) tt_FreeADsStr(p);
    if (c) tt_FreeADsStr(c);
    return S_OK_;
}

static WINAPI HRESULT tt_ChangeSeparator(WCHAR *szDN)
{
    if (!szDN || !tt_mem_writable(szDN, sizeof(WCHAR))) return E_INVALIDARG_;
    std::u16string s;
    if (!read_wstr(szDN, s)) return E_INVALIDARG_;
    bool in_escape = false;
    for (size_t i = 0; i < s.size(); i++) {
        if (in_escape) { in_escape = false; continue; }
        if (s[i] == '\\') { in_escape = true; continue; }
        if (s[i] == ',') s[i] = '/';
        else if (s[i] == '/') s[i] = ',';
    }
    if (!tt_mem_writable(szDN, (s.size() + 1) * sizeof(WCHAR))) return E_POINTER_;
    memcpy(szDN, s.data(), s.size() * sizeof(WCHAR));
    szDN[s.size()] = 0;
    return S_OK_;
}

static WINAPI HRESULT tt_GetDisplayName(const WCHAR *szName, WCHAR **ppszDisplayName)
{
    if (!ppszDisplayName || !tt_mem_writable(ppszDisplayName, sizeof(*ppszDisplayName))) return E_POINTER_;
    *ppszDisplayName = nullptr;
    std::u16string in;
    if (!szName || !read_wstr(szName, in)) return E_INVALIDARG_;
    std::u16string out;
    out.reserve(in.size());
    for (size_t i = 0; i < in.size(); i++) {
        if (in[i] == '\\' && i + 1 < in.size()) {
            out.push_back(in[++i]);
        } else {
            out.push_back(in[i]);
        }
    }
    WCHAR *res = alloc_ads_u16(out);
    if (!res) return E_OUTOFMEMORY_;
    if (!tt_probe_poke_copy(ppszDisplayName, &res, sizeof(res))) { tt_FreeADsMem(res); return E_POINTER_; }
    return S_OK_;
}

static WINAPI HRESULT tt_GetServerAndPort(const WCHAR *szServerAndPort, WCHAR **ppszServer, DWORD *pdwPort)
{
    if (ppszServer && tt_mem_writable(ppszServer, sizeof(*ppszServer))) *ppszServer = nullptr;
    if (pdwPort && tt_mem_writable(pdwPort, sizeof(*pdwPort))) *pdwPort = (DWORD)-1;
    std::u16string s;
    if (!szServerAndPort || !read_wstr(szServerAndPort, s) || s.empty()) return E_INVALIDARG_;
    size_t col = s.rfind(u':');
    std::u16string srv = s;
    DWORD port = (DWORD)-1;
    if (col != std::u16string::npos && s.find(u']') == std::u16string::npos) {
        srv = s.substr(0, col);
        std::string ps = tt_u16_to_ascii(s.substr(col + 1));
        if (!ps.empty()) {
            char *endp = nullptr;
            unsigned long v = strtoul(ps.c_str(), &endp, 10);
            if (endp && *endp == 0 && v <= 65535) port = (DWORD)v;
        }
    }
    if (ppszServer && tt_mem_writable(ppszServer, sizeof(*ppszServer)))
        *ppszServer = alloc_ads_u16(srv);
    if (pdwPort && tt_mem_writable(pdwPort, sizeof(*pdwPort)))
        *pdwPort = port;
    return S_OK_;
}

static WINAPI BOOL tt_IsGCNamespace(const WCHAR *szADsPath)
{
    std::u16string s;
    if (!szADsPath || !read_wstr(szADsPath, s)) return FALSE;
    return u16_istarts(s, u"GC:") ? TRUE : FALSE;
}

/* ==================================================================
 * 4. ADs <-> LDAP Syntax Mapping & Type Conversion (18 exports)
 * ================================================================== */

static WINAPI DWORD tt_MapADSTypeToLDAPType(DWORD dwAdsType)
{
    switch (dwAdsType) {
    case ADSTYPE_DN_STRING_:              return LDAPTYPE_DN_;
    case ADSTYPE_CASE_EXACT_STRING_:      return LDAPTYPE_CASEEXACTSTRING_;
    case ADSTYPE_CASE_IGNORE_STRING_:     return LDAPTYPE_CASEIGNORESTRING_;
    case ADSTYPE_PRINTABLE_STRING_:       return LDAPTYPE_PRINTABLESTRING_;
    case ADSTYPE_NUMERIC_STRING_:         return LDAPTYPE_NUMERICSTRING_;
    case ADSTYPE_BOOLEAN_:                return LDAPTYPE_BOOLEAN_;
    case ADSTYPE_INTEGER_:                return LDAPTYPE_INTEGER_;
    case ADSTYPE_OCTET_STRING_:           return LDAPTYPE_OCTETSTRING_;
    case ADSTYPE_UTC_TIME_:               return LDAPTYPE_UTCTIME_;
    case ADSTYPE_LARGE_INTEGER_:          return LDAPTYPE_INTEGER8_;
    case ADSTYPE_OBJECT_CLASS_:           return LDAPTYPE_OID_;
    case ADSTYPE_NT_SECURITY_DESCRIPTOR_: return LDAPTYPE_SECURITY_DESCRIPTOR_;
    case ADSTYPE_DN_WITH_BINARY_:         return LDAPTYPE_DNWITHBINARY_;
    case ADSTYPE_DN_WITH_STRING_:         return LDAPTYPE_DNWITHSTRING_;
    default:                              return LDAPTYPE_CASEIGNORESTRING_;
    }
}

static WINAPI DWORD tt_MapLDAPTypeToADSType(DWORD dwLdapType)
{
    switch (dwLdapType) {
    case LDAPTYPE_DN_:                  return ADSTYPE_DN_STRING_;
    case LDAPTYPE_CASEEXACTSTRING_:     return ADSTYPE_CASE_EXACT_STRING_;
    case LDAPTYPE_CASEIGNORESTRING_:    return ADSTYPE_CASE_IGNORE_STRING_;
    case LDAPTYPE_PRINTABLESTRING_:     return ADSTYPE_PRINTABLE_STRING_;
    case LDAPTYPE_NUMERICSTRING_:       return ADSTYPE_NUMERIC_STRING_;
    case LDAPTYPE_BOOLEAN_:             return ADSTYPE_BOOLEAN_;
    case LDAPTYPE_INTEGER_:             return ADSTYPE_INTEGER_;
    case LDAPTYPE_OCTETSTRING_:         return ADSTYPE_OCTET_STRING_;
    case LDAPTYPE_UTCTIME_:
    case LDAPTYPE_GENERALIZEDTIME_:     return ADSTYPE_UTC_TIME_;
    case LDAPTYPE_INTEGER8_:            return ADSTYPE_LARGE_INTEGER_;
    case LDAPTYPE_OID_:                 return ADSTYPE_OBJECT_CLASS_;
    case LDAPTYPE_SECURITY_DESCRIPTOR_: return ADSTYPE_NT_SECURITY_DESCRIPTOR_;
    case LDAPTYPE_DNWITHBINARY_:        return ADSTYPE_DN_WITH_BINARY_;
    case LDAPTYPE_DNWITHSTRING_:        return ADSTYPE_DN_WITH_STRING_;
    default:                            return ADSTYPE_CASE_IGNORE_STRING_;
    }
}

static const char16_t *ldap_type_name_u16(DWORD id)
{
    switch (id) {
    case LDAPTYPE_DN_:                  return u"DN";
    case LDAPTYPE_CASEEXACTSTRING_:     return u"CaseExactString";
    case LDAPTYPE_CASEIGNORESTRING_:    return u"CaseIgnoreString";
    case LDAPTYPE_PRINTABLESTRING_:     return u"PrintableString";
    case LDAPTYPE_NUMERICSTRING_:       return u"NumericString";
    case LDAPTYPE_BOOLEAN_:             return u"Boolean";
    case LDAPTYPE_INTEGER_:             return u"Integer";
    case LDAPTYPE_OCTETSTRING_:         return u"OctetString";
    case LDAPTYPE_UTCTIME_:             return u"UTCTime";
    case LDAPTYPE_INTEGER8_:            return u"INTEGER8";
    case LDAPTYPE_GENERALIZEDTIME_:     return u"GeneralizedTime";
    case LDAPTYPE_OID_:                 return u"OID";
    case LDAPTYPE_SECURITY_DESCRIPTOR_: return u"NTSecurityDescriptor";
    case LDAPTYPE_DNWITHBINARY_:        return u"DNWithBinary";
    case LDAPTYPE_DNWITHSTRING_:        return u"DNWithString";
    default:                            return u"DirectoryString";
    }
}

static WINAPI HRESULT tt_GetLDAPTypeName(DWORD dwSyntaxId, WCHAR **ppszTypeName)
{
    if (!tt_probe_out_ptr((void **)ppszTypeName)) return E_POINTER_;
    WCHAR *res = alloc_ads_u16(ldap_type_name_u16(dwSyntaxId));
    if (!res) return E_OUTOFMEMORY_;
    if (!tt_probe_poke_copy(ppszTypeName, &res, sizeof(res))) { tt_FreeADsMem(res); return E_POINTER_; }
    return S_OK_;
}

static DWORD syntax_for_attr_name(const std::u16string &attr)
{
    std::u16string lo = u16_lower(attr);
    if (lo == u"distinguishedname" || lo == u"member" || lo == u"memberof" ||
        lo == u"manager" || lo == u"objectcategory" || lo == u"defaultnamingcontext" ||
        lo == u"schemanamingcontext" || lo == u"configurationnamingcontext" ||
        lo == u"subschemasubentry")
        return LDAPTYPE_DN_;
    if (lo == u"objectsid" || lo == u"objectguid" || lo == u"usercertificate" ||
        lo == u"thumbnailphoto" || lo == u"jpegphoto")
        return LDAPTYPE_OCTETSTRING_;
    if (lo == u"ntsecuritydescriptor") return LDAPTYPE_SECURITY_DESCRIPTOR_;
    if (lo == u"whencreated" || lo == u"whenchanged") return LDAPTYPE_GENERALIZEDTIME_;
    if (lo == u"useraccountcontrol" || lo == u"primarygroupid" || lo == u"grouptype" ||
        lo == u"instancetype" || lo == u"samaccounttype" || lo == u"systemflags")
        return LDAPTYPE_INTEGER_;
    if (lo == u"usncreated" || lo == u"usnchanged" || lo == u"lastlogon" ||
        lo == u"pwdlastset" || lo == u"accountexpires" || lo == u"maxpwdage")
        return LDAPTYPE_INTEGER8_;
    if (lo == u"isdeleted" || lo == u"issinglevalued" || lo == u"iscriticalsystemobject")
        return LDAPTYPE_BOOLEAN_;
    if (lo == u"objectclass" || lo == u"governsid" || lo == u"attributeid")
        return LDAPTYPE_OID_;
    if (lo == u"wellknownobjects") return LDAPTYPE_DNWITHBINARY_;
    return LDAPTYPE_CASEIGNORESTRING_;
}

static WINAPI DWORD tt_LdapGetSyntaxIdOfAttribute(const WCHAR *szAttrName)
{
    std::u16string s;
    if (!szAttrName || !read_wstr(szAttrName, s)) return LDAPTYPE_UNKNOWN_;
    return syntax_for_attr_name(s);
}

static WINAPI HRESULT tt_GetSyntaxOfAttribute(const WCHAR *szAttrName, DWORD *pdwSyntaxId)
{
    if (!pdwSyntaxId || !tt_mem_writable(pdwSyntaxId, sizeof(*pdwSyntaxId))) return E_POINTER_;
    std::u16string s;
    if (!szAttrName || !read_wstr(szAttrName, s) || s.empty()) {
        *pdwSyntaxId = LDAPTYPE_UNKNOWN_;
        return E_INVALIDARG_;
    }
    *pdwSyntaxId = syntax_for_attr_name(s);
    return S_OK_;
}

static WINAPI HRESULT tt_LdapTypeBinaryToString(const BYTE *pbData, DWORD dwLen, WCHAR **ppszOut)
{
    if (!ppszOut || !tt_mem_writable(ppszOut, sizeof(*ppszOut))) return E_POINTER_;
    *ppszOut = nullptr;
    if (dwLen && (!pbData || !tt_mem_readable(pbData, dwLen))) return E_INVALIDARG_;
    size_t nchars = 0, total_chars = 0, alloc_bytes = 0;
    if (!tt::checked_mul((size_t)dwLen, (size_t)2u, &nchars) ||
        !tt::checked_add(nchars, (size_t)1u, &total_chars) ||
        !tt::checked_mul(total_chars, sizeof(WCHAR), &alloc_bytes) ||
        alloc_bytes > UINT32_MAX)
        return E_OUTOFMEMORY_;
    WCHAR *out = (WCHAR *)tt_AllocADsMem((DWORD)alloc_bytes);
    if (!out) return E_OUTOFMEMORY_;
    static const char hex[] = "0123456789ABCDEF";
    for (DWORD i = 0; i < dwLen; i++) {
        out[(size_t)i * 2u]      = (WCHAR)(unsigned char)hex[pbData[i] >> 4];
        out[(size_t)i * 2u + 1u] = (WCHAR)(unsigned char)hex[pbData[i] & 0xF];
    }
    out[nchars] = 0;
    *ppszOut = out;
    return S_OK_;
}

static WINAPI HRESULT tt_AdsTypeToLdapTypeCopyTime(const ADSVALUE_ *pAdsSrc, LDAPOBJECT_ *pLdapDest, BOOL fGeneralized)
{
    if (!pAdsSrc || !pLdapDest ||
        !tt_mem_readable(pAdsSrc, sizeof(ADSVALUE_)) ||
        !tt_mem_writable(pLdapDest, sizeof(LDAPOBJECT_)))
        return E_POINTER_;
    const auto &st = pAdsSrc->UTCTime;
    char buf[32];
    if (fGeneralized) {
        snprintf(buf, sizeof(buf), "%04u%02u%02u%02u%02u%02u.0Z",
                 (unsigned)st.wYear, (unsigned)st.wMonth, (unsigned)st.wDay,
                 (unsigned)st.wHour, (unsigned)st.wMinute, (unsigned)st.wSecond);
    } else {
        snprintf(buf, sizeof(buf), "%02u%02u%02u%02u%02u%02uZ",
                 (unsigned)(st.wYear % 100), (unsigned)st.wMonth, (unsigned)st.wDay,
                 (unsigned)st.wHour, (unsigned)st.wMinute, (unsigned)st.wSecond);
    }
    pLdapDest->strVal = alloc_ads_u16(tt_ascii_to_u16(buf));
    return pLdapDest->strVal ? S_OK_ : E_OUTOFMEMORY_;
}

static WINAPI HRESULT tt_AdsTypeToLdapTypeCopyGeneralizedTime(const ADSVALUE_ *pAdsSrc, LDAPOBJECT_ *pLdapDest, DWORD *pdwStatus)
{
    HRESULT hr = tt_AdsTypeToLdapTypeCopyTime(pAdsSrc, pLdapDest, TRUE);
    if (pdwStatus && tt_mem_writable(pdwStatus, sizeof(DWORD))) *pdwStatus = (hr == S_OK_) ? 1u : 0u;
    return hr;
}

static std::u16string bytes_to_hex_u16(const BYTE *data, DWORD len)
{
    std::u16string out;
    size_t nchars = 0;
    if (!len || !data || !tt::checked_mul((size_t)len, (size_t)2u, &nchars) ||
        !tt::try_str_reset_resize(out, nchars))
        return {};
    static const char hex[] = "0123456789ABCDEF";
    for (DWORD i = 0; i < len; i++) {
        out[(size_t)i * 2u]      = (char16_t)hex[data[i] >> 4];
        out[(size_t)i * 2u + 1u] = (char16_t)hex[data[i] & 0xF];
    }
    return out;
}

static WINAPI HRESULT tt_AdsTypeToLdapTypeCopyDNWithBinary(const ADSVALUE_ *pAdsSrc, LDAPOBJECT_ *pLdapDest, DWORD *pdwStatus)
{
    if (!pAdsSrc || !pLdapDest ||
        !tt_mem_readable(pAdsSrc, sizeof(ADSVALUE_)) ||
        !tt_mem_writable(pLdapDest, sizeof(LDAPOBJECT_)))
        return E_POINTER_;
    const ADS_DN_WITH_BINARY_ *dwb_p = pAdsSrc->pDNWithBinary;
    if (!dwb_p || !tt_mem_readable(dwb_p, sizeof(ADS_DN_WITH_BINARY_))) return E_INVALIDARG_;
    ADS_DN_WITH_BINARY_ dwb{};
    memcpy(&dwb, dwb_p, sizeof(dwb));
    if (dwb.dwLength && (!dwb.lpBinaryValue || !tt_mem_readable(dwb.lpBinaryValue, dwb.dwLength)))
        return E_INVALIDARG_;
    size_t dn_len = 0;
    if (dwb.pszDNString && !tt_safe_cwcsnlen(dwb.pszDNString, (size_t)INT_MAX, &dn_len))
        return E_INVALIDARG_;
    uint64_t hex_len64 = (uint64_t)dwb.dwLength * 2ull;
    char hdr[32];
    int hlen = snprintf(hdr, sizeof(hdr), "B:%llu:", (unsigned long long)hex_len64);
    if (hlen < 0) return E_FAIL_;
    size_t hex_len = 0, total_chars = 0, alloc_bytes = 0;
    if (!tt::checked_mul((size_t)dwb.dwLength, (size_t)2u, &hex_len) ||
        !tt::checked_add((size_t)hlen, hex_len, &total_chars) ||
        !tt::checked_add(total_chars, (size_t)1u, &total_chars) ||
        !tt::checked_add(total_chars, dn_len, &total_chars) ||
        !tt::checked_add(total_chars, (size_t)1u, &total_chars) ||
        !tt::checked_mul(total_chars, sizeof(WCHAR), &alloc_bytes) ||
        alloc_bytes > UINT32_MAX) {
        if (pdwStatus && tt_mem_writable(pdwStatus, sizeof(DWORD))) *pdwStatus = 0u;
        return E_OUTOFMEMORY_;
    }
    WCHAR *out = (WCHAR *)tt_AllocADsMem((DWORD)alloc_bytes);
    if (!out) {
        if (pdwStatus && tt_mem_writable(pdwStatus, sizeof(DWORD))) *pdwStatus = 0u;
        return E_OUTOFMEMORY_;
    }
    size_t pos = 0;
    for (int i = 0; i < hlen; i++) out[pos++] = (WCHAR)(unsigned char)hdr[i];
    static const char hex[] = "0123456789ABCDEF";
    for (DWORD i = 0; i < dwb.dwLength; i++) {
        out[pos++] = (WCHAR)(unsigned char)hex[dwb.lpBinaryValue[i] >> 4];
        out[pos++] = (WCHAR)(unsigned char)hex[dwb.lpBinaryValue[i] & 0xF];
    }
    out[pos++] = (WCHAR)':';
    if (dn_len) {
        memcpy(out + pos, dwb.pszDNString, dn_len * sizeof(WCHAR));
        pos += dn_len;
    }
    out[pos] = 0;
    pLdapDest->strVal = out;
    if (pdwStatus && tt_mem_writable(pdwStatus, sizeof(DWORD))) *pdwStatus = 1u;
    return S_OK_;
}

static WINAPI HRESULT tt_AdsTypeToLdapTypeCopyDNWithString(const ADSVALUE_ *pAdsSrc, LDAPOBJECT_ *pLdapDest, DWORD *pdwStatus)
{
    if (!pAdsSrc || !pLdapDest ||
        !tt_mem_readable(pAdsSrc, sizeof(ADSVALUE_)) ||
        !tt_mem_writable(pLdapDest, sizeof(LDAPOBJECT_)))
        return E_POINTER_;
    const auto *dws = pAdsSrc->pDNWithString;
    if (!dws || !tt_mem_readable(dws, sizeof(ADS_DN_WITH_STRING_))) return E_INVALIDARG_;
    std::u16string sv, dn;
    if (dws->pszStringValue) read_wstr(dws->pszStringValue, sv);
    if (dws->pszDNString) read_wstr(dws->pszDNString, dn);
    char hdr[32];
    snprintf(hdr, sizeof(hdr), "S:%u:", (unsigned)sv.size());
    std::u16string full = tt_ascii_to_u16(hdr) + sv + u":" + dn;
    pLdapDest->strVal = alloc_ads_u16(full);
    if (pdwStatus && tt_mem_writable(pdwStatus, sizeof(DWORD))) *pdwStatus = pLdapDest->strVal ? 1u : 0u;
    return pLdapDest->strVal ? S_OK_ : E_OUTOFMEMORY_;
}

static WINAPI void tt_LdapTypeFreeLdapObjects(LDAPOBJECTARRAY_ *pLdapObjects)
{
    if (!pLdapObjects || !tt_mem_writable(pLdapObjects, sizeof(LDAPOBJECTARRAY_))) return;
    LDAPOBJECTARRAY_ oa{};
    memcpy(&oa, pLdapObjects, sizeof(oa));
    pLdapObjects->pLdapObjects = nullptr;
    pLdapObjects->dwCount = 0;
    if (oa.pLdapObjects) {
        size_t bytes = 0;
        if (oa.dwCount > 0 && tt::checked_mul((size_t)oa.dwCount, sizeof(LDAPOBJECT_), &bytes) &&
            tt_mem_readable(oa.pLdapObjects, bytes)) {
            for (DWORD i = 0; i < oa.dwCount; i++) {
                LDAPOBJECT_ o{};
                memcpy(&o, oa.pLdapObjects + i, sizeof(o));
                if (oa.fIsString) {
                    if (o.strVal) tt_FreeADsStr(o.strVal);
                } else {
                    if (o.bvVal.bv_val) tt_FreeADsMem(o.bvVal.bv_val);
                }
            }
            tt_FreeADsMem(oa.pLdapObjects);
        } else if (oa.dwCount == 0 && tt_mem_readable(oa.pLdapObjects, 1)) {
            tt_FreeADsMem(oa.pLdapObjects);
        }
    }
}

static WINAPI void tt_LdapTypeFreeLdapModObject(LDAPMODW_ *pMod)
{
    if (!pMod || !tt_mem_readable(pMod, sizeof(LDAPMODW_))) return;
    LDAPMODW_ m{};
    memcpy(&m, pMod, sizeof(m));
    if (m.mod_type) tt_FreeADsStr(m.mod_type);
    if (m.mod_op & 0x80u /* LDAP_MOD_BVALUES */) {
        if (m.mod_vals.modv_bvals && tt_mem_readable(m.mod_vals.modv_bvals, sizeof(void *))) {
            for (size_t i = 0;; i++) {
                void *vp = nullptr;
                if (!tt_peek_ptr(m.mod_vals.modv_bvals + i, &vp) || !vp) break;
                BERVAL_ *bv = (BERVAL_ *)vp;
                if (tt_mem_readable(bv, sizeof(BERVAL_))) {
                    if (bv->bv_val) tt_FreeADsMem(bv->bv_val);
                    tt_FreeADsMem(bv);
                }
            }
            tt_FreeADsMem(m.mod_vals.modv_bvals);
        }
    } else if (m.mod_vals.modv_strvals && tt_mem_readable(m.mod_vals.modv_strvals, sizeof(void *))) {
        for (size_t i = 0;; i++) {
            void *vp = nullptr;
            if (!tt_peek_ptr(m.mod_vals.modv_strvals + i, &vp) || !vp) break;
            tt_FreeADsStr((WCHAR *)vp);
        }
        tt_FreeADsMem(m.mod_vals.modv_strvals);
    }
    tt_FreeADsMem(pMod);
}

static WINAPI void tt_LdapTypeFreeLdapModList(LDAPMODW_ **ppModList)
{
    if (!ppModList || !tt_mem_readable(ppModList, sizeof(void *))) return;
    for (size_t i = 0; tt_mem_readable(ppModList + i, sizeof(void *)) && ppModList[i]; i++)
        tt_LdapTypeFreeLdapModObject(ppModList[i]);
    tt_FreeADsMem(ppModList);
}

static WINAPI HRESULT tt_AdsTypeToLdapTypeCopyConstruct(const ADSVALUE_ *pAdsSrc, DWORD dwNumObjects,
                                                        LDAPOBJECTARRAY_ *pLdapDest, DWORD *pdwSyntaxId,
                                                        BOOL fGenTime)
{
    if (!pLdapDest || !tt_mem_writable(pLdapDest, sizeof(LDAPOBJECTARRAY_))) return E_POINTER_;
    memset(pLdapDest, 0, sizeof(LDAPOBJECTARRAY_));
    if (!pAdsSrc || dwNumObjects == 0) return E_INVALIDARG_;
    size_t src_bytes = 0, dst_bytes = 0;
    if (!tt::checked_mul((size_t)dwNumObjects, sizeof(ADSVALUE_), &src_bytes)) return E_POINTER_;
    if (!tt_mem_readable(pAdsSrc, src_bytes)) return E_POINTER_;
    if (!tt::checked_mul((size_t)dwNumObjects, sizeof(LDAPOBJECT_), &dst_bytes) || dst_bytes > UINT32_MAX)
        return E_OUTOFMEMORY_;

    DWORD ads_type = pAdsSrc[0].dwType;
    DWORD syn = tt_MapADSTypeToLDAPType(ads_type);
    if (pdwSyntaxId && tt_mem_writable(pdwSyntaxId, sizeof(DWORD))) *pdwSyntaxId = syn;

    bool is_bin = (ads_type == ADSTYPE_OCTET_STRING_ || ads_type == ADSTYPE_PROV_SPECIFIC_ ||
                   ads_type == ADSTYPE_NT_SECURITY_DESCRIPTOR_);
    pLdapDest->fIsString = is_bin ? FALSE : TRUE;
    pLdapDest->pLdapObjects = (LDAPOBJECT_ *)tt_AllocADsMem((DWORD)dst_bytes);
    if (!pLdapDest->pLdapObjects) return E_OUTOFMEMORY_;
    pLdapDest->dwCount = dwNumObjects;

    for (DWORD i = 0; i < dwNumObjects; i++) {
        const ADSVALUE_ &v = pAdsSrc[i];
        LDAPOBJECT_ &dst = pLdapDest->pLdapObjects[i];
        HRESULT hr = S_OK_;
        if (is_bin) {
            DWORD len = v.OctetString.dwLength;
            dst.bvVal.bv_len = len;
            dst.bvVal.bv_val = (char *)tt_AllocADsMem(len ? len : 1);
            if (!dst.bvVal.bv_val) { tt_LdapTypeFreeLdapObjects(pLdapDest); return E_OUTOFMEMORY_; }
            if (len && v.OctetString.lpValue && tt_mem_readable(v.OctetString.lpValue, len))
                memcpy(dst.bvVal.bv_val, v.OctetString.lpValue, len);
        } else {
            switch (v.dwType) {
            case ADSTYPE_DN_STRING_:
            case ADSTYPE_CASE_EXACT_STRING_:
            case ADSTYPE_CASE_IGNORE_STRING_:
            case ADSTYPE_PRINTABLE_STRING_:
            case ADSTYPE_NUMERIC_STRING_:
            case ADSTYPE_OBJECT_CLASS_:
                dst.strVal = v.DNString ? tt_AllocADsStr(v.DNString) : alloc_ads_u16(u"");
                break;
            case ADSTYPE_BOOLEAN_:
                dst.strVal = alloc_ads_u16(v.Boolean ? u"TRUE" : u"FALSE");
                break;
            case ADSTYPE_INTEGER_: {
                char buf[32];
                snprintf(buf, sizeof(buf), "%ld", (long)v.Integer);
                dst.strVal = alloc_ads_u16(tt_ascii_to_u16(buf));
                break;
            }
            case ADSTYPE_LARGE_INTEGER_: {
                char buf[48];
                snprintf(buf, sizeof(buf), "%lld", (long long)v.LargeInteger);
                dst.strVal = alloc_ads_u16(tt_ascii_to_u16(buf));
                break;
            }
            case ADSTYPE_UTC_TIME_:
                hr = tt_AdsTypeToLdapTypeCopyTime(&v, &dst, fGenTime);
                break;
            case ADSTYPE_DN_WITH_BINARY_:
                hr = tt_AdsTypeToLdapTypeCopyDNWithBinary(&v, &dst, nullptr);
                break;
            case ADSTYPE_DN_WITH_STRING_:
                hr = tt_AdsTypeToLdapTypeCopyDNWithString(&v, &dst, nullptr);
                break;
            default:
                hr = E_ADS_CANT_CONVERT_DATATYPE_;
                break;
            }
            if (hr != S_OK_ || !dst.strVal) {
                tt_LdapTypeFreeLdapObjects(pLdapDest);
                return hr != S_OK_ ? hr : E_OUTOFMEMORY_;
            }
        }
    }
    return S_OK_;
}

static bool parse_time_digits(const std::string &s, size_t off, size_t len, WORD &out)
{
    if (off + len > s.size()) return false;
    unsigned v = 0;
    for (size_t i = 0; i < len; i++) {
        char c = s[off + i];
        if (c < '0' || c > '9') return false;
        v = v * 10u + (unsigned)(c - '0');
    }
    out = (WORD)v;
    return true;
}

static WINAPI HRESULT tt_LdapTypeToAdsTypeGeneralizedTime(const LDAPOBJECT_ *pLdapSrc, ADSVALUE_ *pAdsDest)
{
    if (!pLdapSrc || !pAdsDest ||
        !tt_mem_readable(pLdapSrc, sizeof(LDAPOBJECT_)) ||
        !tt_mem_writable(pAdsDest, sizeof(ADSVALUE_)))
        return E_POINTER_;
    std::u16string ws;
    if (!pLdapSrc->strVal || !read_wstr(pLdapSrc->strVal, ws)) return E_ADS_CANT_CONVERT_DATATYPE_;
    std::string s = tt_u16_to_ascii(ws);
    ADS_SYSTEMTIME_ st{};
    if (!parse_time_digits(s, 0, 4, st.wYear) ||
        !parse_time_digits(s, 4, 2, st.wMonth) ||
        !parse_time_digits(s, 6, 2, st.wDay) ||
        !parse_time_digits(s, 8, 2, st.wHour) ||
        !parse_time_digits(s, 10, 2, st.wMinute))
        return E_ADS_CANT_CONVERT_DATATYPE_;
    if (s.size() >= 14 && s[12] >= '0' && s[12] <= '9') parse_time_digits(s, 12, 2, st.wSecond);
    pAdsDest->dwType = ADSTYPE_UTC_TIME_;
    pAdsDest->UTCTime = st;
    return S_OK_;
}

static WINAPI HRESULT tt_LdapTypeToAdsTypeUTCTime(const LDAPOBJECT_ *pLdapSrc, ADSVALUE_ *pAdsDest)
{
    if (!pLdapSrc || !pAdsDest ||
        !tt_mem_readable(pLdapSrc, sizeof(LDAPOBJECT_)) ||
        !tt_mem_writable(pAdsDest, sizeof(ADSVALUE_)))
        return E_POINTER_;
    std::u16string ws;
    if (!pLdapSrc->strVal || !read_wstr(pLdapSrc->strVal, ws)) return E_ADS_CANT_CONVERT_DATATYPE_;
    std::string s = tt_u16_to_ascii(ws);
    ADS_SYSTEMTIME_ st{};
    WORD yy = 0;
    if (!parse_time_digits(s, 0, 2, yy) ||
        !parse_time_digits(s, 2, 2, st.wMonth) ||
        !parse_time_digits(s, 4, 2, st.wDay) ||
        !parse_time_digits(s, 6, 2, st.wHour) ||
        !parse_time_digits(s, 8, 2, st.wMinute))
        return E_ADS_CANT_CONVERT_DATATYPE_;
    st.wYear = (WORD)((yy >= 50) ? (1900 + yy) : (2000 + yy));
    if (s.size() >= 12 && s[10] >= '0' && s[10] <= '9') parse_time_digits(s, 10, 2, st.wSecond);
    pAdsDest->dwType = ADSTYPE_UTC_TIME_;
    pAdsDest->UTCTime = st;
    return S_OK_;
}

static bool parse_dn_len(const std::u16string &s, size_t c2, size_t &len_out)
{
    if (c2 <= 2 || c2 + 1 >= s.size()) return false;
    size_t avail = s.size() - c2 - 1;
    size_t v = 0;
    for (size_t i = 2; i < c2; i++) {
        if (s[i] < u'0' || s[i] > u'9') return false;
        size_t d = (size_t)(s[i] - u'0');
        if (d > avail || v > (avail - d) / 10u) return false;
        v = v * 10u + d;
    }
    size_t pos = c2 + 1 + v;
    if (pos >= s.size() || s[pos] != u':') return false;
    len_out = v;
    return true;
}

static WINAPI HRESULT tt_LdapTypeToAdsTypeDNWithBinary(const LDAPOBJECT_ *pLdapSrc, ADSVALUE_ *pAdsDest)
{
    if (!pLdapSrc || !pAdsDest ||
        !tt_mem_readable(pLdapSrc, sizeof(LDAPOBJECT_)) ||
        !tt_mem_writable(pAdsDest, sizeof(ADSVALUE_)))
        return E_POINTER_;
    std::u16string s;
    if (!pLdapSrc->strVal || !read_wstr_unbounded(pLdapSrc->strVal, s)) return E_ADS_CANT_CONVERT_DATATYPE_;
    if (s.size() < 5 || (s[0] != 'B' && s[0] != 'b') || s[1] != ':') return E_ADS_CANT_CONVERT_DATATYPE_;
    size_t c2 = s.find(u':', 2);
    if (c2 == std::u16string::npos) return E_ADS_CANT_CONVERT_DATATYPE_;
    size_t hexlen = 0;
    if (!parse_dn_len(s, c2, hexlen) || (hexlen & 1u) != 0)
        return E_ADS_CANT_CONVERT_DATATYPE_;
    if (hexlen / 2 > UINT32_MAX) return E_OUTOFMEMORY_;
    DWORD blen = (DWORD)(hexlen / 2);
    auto *dwb = (ADS_DN_WITH_BINARY_ *)tt_AllocADsMem(sizeof(ADS_DN_WITH_BINARY_));
    if (!dwb) return E_OUTOFMEMORY_;
    dwb->dwLength = blen;
    dwb->lpBinaryValue = (BYTE *)tt_AllocADsMem(blen ? blen : 1);
    if (!dwb->lpBinaryValue) { tt_FreeADsMem(dwb); return E_OUTOFMEMORY_; }
    for (DWORD i = 0; i < blen; i++) {
        int hi = tt_hex_val(s[c2 + 1 + i * 2]);
        int lo = tt_hex_val(s[c2 + 2 + i * 2]);
        if (hi < 0 || lo < 0) {
            tt_FreeADsMem(dwb->lpBinaryValue);
            tt_FreeADsMem(dwb);
            return E_ADS_CANT_CONVERT_DATATYPE_;
        }
        dwb->lpBinaryValue[i] = (BYTE)((hi << 4) | lo);
    }
    dwb->pszDNString = alloc_ads_u16(s.substr(c2 + 2 + hexlen));
    if (!dwb->pszDNString) {
        tt_FreeADsMem(dwb->lpBinaryValue);
        tt_FreeADsMem(dwb);
        return E_OUTOFMEMORY_;
    }
    pAdsDest->dwType = ADSTYPE_DN_WITH_BINARY_;
    pAdsDest->pDNWithBinary = dwb;
    return S_OK_;
}

static WINAPI HRESULT tt_LdapTypeToAdsTypeDNWithString(const LDAPOBJECT_ *pLdapSrc, ADSVALUE_ *pAdsDest)
{
    if (!pLdapSrc || !pAdsDest ||
        !tt_mem_readable(pLdapSrc, sizeof(LDAPOBJECT_)) ||
        !tt_mem_writable(pAdsDest, sizeof(ADSVALUE_)))
        return E_POINTER_;
    std::u16string s;
    if (!pLdapSrc->strVal || !read_wstr_unbounded(pLdapSrc->strVal, s)) return E_ADS_CANT_CONVERT_DATATYPE_;
    if (s.size() < 5 || (s[0] != 'S' && s[0] != 's') || s[1] != ':') return E_ADS_CANT_CONVERT_DATATYPE_;
    size_t c2 = s.find(u':', 2);
    if (c2 == std::u16string::npos) return E_ADS_CANT_CONVERT_DATATYPE_;
    size_t slen = 0;
    if (!parse_dn_len(s, c2, slen)) return E_ADS_CANT_CONVERT_DATATYPE_;
    auto *dws = (ADS_DN_WITH_STRING_ *)tt_AllocADsMem(sizeof(ADS_DN_WITH_STRING_));
    if (!dws) return E_OUTOFMEMORY_;
    dws->pszStringValue = alloc_ads_u16(s.substr(c2 + 1, slen));
    dws->pszDNString = alloc_ads_u16(s.substr(c2 + 2 + slen));
    if (!dws->pszStringValue || !dws->pszDNString) {
        if (dws->pszStringValue) tt_FreeADsStr(dws->pszStringValue);
        if (dws->pszDNString) tt_FreeADsStr(dws->pszDNString);
        tt_FreeADsMem(dws);
        return E_OUTOFMEMORY_;
    }
    pAdsDest->dwType = ADSTYPE_DN_WITH_STRING_;
    pAdsDest->pDNWithString = dws;
    return S_OK_;
}

static WINAPI HRESULT tt_LdapTypeCopyConstruct(const LDAPOBJECTARRAY_ *pSrc, DWORD dwSyntaxId,
                                               LDAPOBJECTARRAY_ *pDest, DWORD *pdwStatus)
{
    (void)dwSyntaxId;
    LDAPOBJECTARRAY_ src{};
    if (!pSrc || !pDest ||
        !tt_mem_readable(pSrc, sizeof(LDAPOBJECTARRAY_)) ||
        !tt_mem_writable(pDest, sizeof(LDAPOBJECTARRAY_)) ||
        !tt_peek_copy(&src, pSrc, sizeof src))
        return E_POINTER_;
    LDAPOBJECTARRAY_ dest{};
    dest.fIsString = src.fIsString;
    if (!tt_poke_copy(pDest, &dest, sizeof dest)) return E_POINTER_;
    DWORD count = src.dwCount;
    BOOL is_str = src.fIsString;
    const LDAPOBJECT_ *src_objs = src.pLdapObjects;
    if (count == 0 || !src_objs) {
        DWORD zero = 0;
        if (pdwStatus && tt_mem_writable(pdwStatus, sizeof(DWORD)))
            (void)tt_poke_copy(pdwStatus, &zero, sizeof zero);
        return S_OK_;
    }
    size_t arr_bytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(LDAPOBJECT_), &arr_bytes)) return E_POINTER_;
    if (!tt_mem_readable(src_objs, arr_bytes)) return E_POINTER_;
    if (arr_bytes > UINT32_MAX) return E_OUTOFMEMORY_;
    auto *objs = (LDAPOBJECT_ *)tt_AllocADsMem((DWORD)arr_bytes);
    if (!objs) return E_OUTOFMEMORY_;
    auto free_objs = [&](DWORD n) {
        for (DWORD j = 0; j < n; j++) {
            if (is_str) { if (objs[j].strVal) tt_FreeADsStr(objs[j].strVal); }
            else { if (objs[j].bvVal.bv_val) tt_FreeADsMem(objs[j].bvVal.bv_val); }
        }
        tt_FreeADsMem(objs);
    };
    for (DWORD i = 0; i < count; i++) {
        LDAPOBJECT_ item{};
        if (!tt_peek_copy(&item, src_objs + i, sizeof item)) { free_objs(i); return E_POINTER_; }
        if (is_str) {
            objs[i].strVal = item.strVal ? tt_AllocADsStr(item.strVal) : alloc_ads_u16(u"");
            if (!objs[i].strVal) { free_objs(i); return E_OUTOFMEMORY_; }
        } else {
            ULONG l = item.bvVal.bv_len;
            objs[i].bvVal.bv_len = l;
            objs[i].bvVal.bv_val = (char *)tt_AllocADsMem(l ? l : 1);
            if (!objs[i].bvVal.bv_val) { free_objs(i); return E_OUTOFMEMORY_; }
            if (l && item.bvVal.bv_val && tt_mem_readable(item.bvVal.bv_val, l)) {
                if (!tt_peek_copy(objs[i].bvVal.bv_val, item.bvVal.bv_val, l))
                    memset(objs[i].bvVal.bv_val, 0, l);
            }
        }
    }
    dest.pLdapObjects = objs;
    dest.dwCount = count;
    if (!tt_poke_copy(pDest, &dest, sizeof dest)) { free_objs(count); return E_POINTER_; }
    if (pdwStatus && tt_mem_writable(pdwStatus, sizeof(DWORD)))
        (void)tt_poke_copy(pdwStatus, &count, sizeof count);
    return S_OK_;
}

static WINAPI HRESULT tt_LdapTypeToAdsTypeCopyConstruct(const LDAPOBJECTARRAY_ *pLdapSrc,
                                                        DWORD dwSyntaxId,
                                                        ADSVALUE_ **ppAdsDest,
                                                        DWORD *pdwNumValues,
                                                        DWORD *pdwAdsType,
                                                        const WCHAR *szServer,
                                                        DWORD dwPort)
{
    (void)szServer; (void)dwPort;
    if (!pLdapSrc || !ppAdsDest || !pdwNumValues ||
        !tt_mem_readable(pLdapSrc, sizeof(LDAPOBJECTARRAY_)) ||
        !tt_mem_writable(ppAdsDest, sizeof(*ppAdsDest)) ||
        !tt_mem_writable(pdwNumValues, sizeof(*pdwNumValues)))
        return E_POINTER_;
    if (!pdwAdsType || !tt_mem_writable(pdwAdsType, sizeof(DWORD))) {
        tt_raise_av(1, pdwAdsType);
        return E_POINTER_;
    }
    *ppAdsDest = nullptr;
    *pdwNumValues = 0;
    DWORD ads_type = tt_MapLDAPTypeToADSType(dwSyntaxId);
    DWORD count = pLdapSrc->dwCount;
    BOOL is_str = pLdapSrc->fIsString;
    bool is_oct_type = (ads_type == ADSTYPE_OCTET_STRING_ || ads_type == ADSTYPE_PROV_SPECIFIC_ ||
                        ads_type == ADSTYPE_NT_SECURITY_DESCRIPTOR_);
    DWORD out_type = (!is_str && !is_oct_type) ? (DWORD)ADSTYPE_OCTET_STRING_ : ads_type;
    *pdwAdsType = out_type;
    const LDAPOBJECT_ *src_objs = pLdapSrc->pLdapObjects;
    if (count == 0 || !src_objs) return S_OK_;
    size_t src_bytes = 0, dst_bytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(LDAPOBJECT_), &src_bytes)) return E_POINTER_;
    if (!tt_mem_readable(src_objs, src_bytes)) return E_POINTER_;
    if (!tt::checked_mul((size_t)count, sizeof(ADSVALUE_), &dst_bytes) || dst_bytes > UINT32_MAX)
        return E_OUTOFMEMORY_;

    auto *arr = (ADSVALUE_ *)tt_AllocADsMem((DWORD)dst_bytes);
    if (!arr) return E_OUTOFMEMORY_;
    for (DWORD i = 0; i < count; i++) {
        const LDAPOBJECT_ &src = src_objs[i];
        ADSVALUE_ &dst = arr[i];
        dst.dwType = out_type;
        if (!is_str) {
            DWORD len = src.bvVal.bv_len;
            dst.OctetString.dwLength = len;
            dst.OctetString.lpValue = (BYTE *)tt_AllocADsMem(len ? len : 1);
            if (!dst.OctetString.lpValue) { tt_AdsTypeFreeAdsObjects(arr, i); return E_OUTOFMEMORY_; }
            if (len && src.bvVal.bv_val && tt_mem_readable(src.bvVal.bv_val, len))
                memcpy(dst.OctetString.lpValue, src.bvVal.bv_val, len);
        } else if (is_oct_type) {
            std::u16string s;
            if (src.strVal) read_wstr_unbounded(src.strVal, s);
            std::string bytes = tt_u16_to_utf8(s);
            if (bytes.size() > UINT32_MAX) { tt_AdsTypeFreeAdsObjects(arr, i); return E_OUTOFMEMORY_; }
            DWORD len = (DWORD)bytes.size();
            dst.OctetString.dwLength = len;
            dst.OctetString.lpValue = (BYTE *)tt_AllocADsMem(len ? len : 1);
            if (!dst.OctetString.lpValue) { tt_AdsTypeFreeAdsObjects(arr, i); return E_OUTOFMEMORY_; }
            if (len) memcpy(dst.OctetString.lpValue, bytes.data(), len);
        } else {
            std::u16string s;
            if (src.strVal) read_wstr_unbounded(src.strVal, s);
            switch (dwSyntaxId) {
            case LDAPTYPE_BOOLEAN_:
                dst.Boolean = u16_ieq(s, u"TRUE") ? 1u : 0u;
                break;
            case LDAPTYPE_INTEGER_:
                dst.Integer = (LONG)strtol(tt_u16_to_ascii(s).c_str(), nullptr, 10);
                break;
            case LDAPTYPE_INTEGER8_:
                dst.LargeInteger = strtoll(tt_u16_to_ascii(s).c_str(), nullptr, 10);
                break;
            case LDAPTYPE_GENERALIZEDTIME_: {
                HRESULT hr = tt_LdapTypeToAdsTypeGeneralizedTime(&src, &dst);
                if (hr != S_OK_) hr = tt_LdapTypeToAdsTypeUTCTime(&src, &dst);
                if (hr != S_OK_) { tt_AdsTypeFreeAdsObjects(arr, i); return hr; }
                break;
            }
            case LDAPTYPE_UTCTIME_: {
                HRESULT hr = tt_LdapTypeToAdsTypeUTCTime(&src, &dst);
                if (hr != S_OK_) hr = tt_LdapTypeToAdsTypeGeneralizedTime(&src, &dst);
                if (hr != S_OK_) { tt_AdsTypeFreeAdsObjects(arr, i); return hr; }
                break;
            }
            case LDAPTYPE_DNWITHBINARY_: {
                HRESULT hr = tt_LdapTypeToAdsTypeDNWithBinary(&src, &dst);
                if (hr != S_OK_) { tt_AdsTypeFreeAdsObjects(arr, i); return hr; }
                break;
            }
            case LDAPTYPE_DNWITHSTRING_: {
                HRESULT hr = tt_LdapTypeToAdsTypeDNWithString(&src, &dst);
                if (hr != S_OK_) { tt_AdsTypeFreeAdsObjects(arr, i); return hr; }
                break;
            }
            default:
                dst.CaseIgnoreString = alloc_ads_u16(s);
                if (!dst.CaseIgnoreString) { tt_AdsTypeFreeAdsObjects(arr, i); return E_OUTOFMEMORY_; }
                break;
            }
        }
    }
    *ppAdsDest = arr;
    *pdwNumValues = count;
    return S_OK_;
}

static WINAPI HRESULT tt_UnMarshallLDAPToLDAPSynID(const WCHAR *szAttrName,
                                                   const LDAPOBJECTARRAY_ *pLdapSrc,
                                                   DWORD dwSyntaxId,
                                                   ADSVALUE_ **ppAdsDest,
                                                   DWORD *pdwNumValues)
{
    DWORD syn = dwSyntaxId ? dwSyntaxId : tt_LdapGetSyntaxIdOfAttribute(szAttrName);
    DWORD ads_type_out = 0;
    return tt_LdapTypeToAdsTypeCopyConstruct(pLdapSrc, syn, ppAdsDest, pdwNumValues, &ads_type_out, nullptr, 389);
}

/* ==================================================================
 * 5. SID, Trustee, BER Quota Control, OID, Domain & Util Helpers (11)
 * ================================================================== */

static WINAPI HRESULT tt_ConvertSidToString(const BYTE *pSid, WCHAR *szString, DWORD *pdwLen)
{
    tt_sec::sid_buf sb{};
    if (!tt_sec::sid_copy(sb, pSid)) return HR_ERROR_INVALID_SID_;
    char *s = tt_sec::sid_string(sb.b);
    if (!s) return HR_ERROR_INVALID_SID_;
    std::u16string ws = tt_ascii_to_u16(s);
    free(s);
    DWORD need = (DWORD)(ws.size() + 1);
    if (pdwLen && tt_mem_writable(pdwLen, sizeof(DWORD))) {
        if (!szString || *pdwLen < need) {
            *pdwLen = need;
            return szString ? E_ADS_BAD_PARAMETER_ : S_OK_;
        }
        *pdwLen = need;
    }
    if (!szString || !tt_mem_writable(szString, need * sizeof(WCHAR))) return E_POINTER_;
    memcpy(szString, ws.data(), ws.size() * sizeof(WCHAR));
    szString[ws.size()] = 0;
    return S_OK_;
}

static bool parse_sid_string_u16(const std::u16string &s, std::vector<BYTE> &sid)
{
    sid.clear();
    BYTE buf[8 + 4 * 15];
    size_t len = 0;
    if (!tt_sid_parse_w(s, buf, &len)) return false;
    sid.assign(buf, buf + len);
    return true;
}

static WINAPI HRESULT tt_ConvertSidToU2Trustee(const WCHAR *szServer, void *pCreds,
                                               const BYTE *pSid, WCHAR *szTrustee, DWORD *pdwLen)
{
    (void)szServer; (void)pCreds;
    tt_sec::sid_buf sb{};
    if (!tt_sec::sid_copy(sb, pSid)) return E_INVALIDARG_;
    /* Try advapi32!LookupAccountSidW first; fall back to canonical S-1-... string */
    using lookup_t = BOOL (WINAPI *)(const WCHAR *, const void *, WCHAR *, DWORD *, WCHAR *, DWORD *, DWORD *);
    auto lookup = (lookup_t)TT_CACHED_FN("advapi32", "LookupAccountSidW");
    std::u16string result;
    if (lookup) {
        WCHAR name[128] = {}, dom[128] = {};
        DWORD nlen = 128, dlen = 128, use = 0;
        if (lookup(nullptr, sb.b, name, &nlen, dom, &dlen, &use)) {
            std::u16string ns, ds;
            read_wstr(name, ns);
            read_wstr(dom, ds);
            result = ds.empty() ? ns : (ds + u"\\" + ns);
        }
    }
    if (result.empty()) {
        char *s = tt_sec::sid_string(sb.b);
        if (!s) return E_INVALIDARG_;
        result = tt_ascii_to_u16(s);
        free(s);
    }
    DWORD need = (DWORD)(result.size() + 1);
    if (pdwLen && tt_mem_writable(pdwLen, sizeof(DWORD))) {
        if (!szTrustee || *pdwLen < need) {
            *pdwLen = need;
            return szTrustee ? E_ADS_BAD_PARAMETER_ : S_OK_;
        }
        *pdwLen = need;
    }
    if (!szTrustee || !tt_mem_writable(szTrustee, need * sizeof(WCHAR))) return E_POINTER_;
    memcpy(szTrustee, result.data(), result.size() * sizeof(WCHAR));
    szTrustee[result.size()] = 0;
    return S_OK_;
}

static WINAPI HRESULT tt_ConvertU2TrusteeToSid(const WCHAR *szServer, void *pCreds,
                                               const WCHAR *szTrustee, BYTE **ppSid, DWORD *pdwSidLen)
{
    (void)szServer; (void)pCreds;
    if (!szTrustee || !ppSid || !tt_mem_writable(ppSid, sizeof(*ppSid))) return E_POINTER_;
    *ppSid = nullptr;
    if (pdwSidLen && tt_mem_writable(pdwSidLen, sizeof(DWORD))) *pdwSidLen = 0;
    std::u16string t;
    if (!read_wstr(szTrustee, t) || t.empty()) return E_INVALIDARG_;

    std::vector<BYTE> sid;
    if (!parse_sid_string_u16(t, sid)) {
        using lookup_t = BOOL (WINAPI *)(const WCHAR *, const WCHAR *, void *, DWORD *, WCHAR *, DWORD *, DWORD *);
        auto lookup = (lookup_t)TT_CACHED_FN("advapi32", "LookupAccountNameW");
        if (lookup) {
            BYTE buf[128] = {};
            WCHAR dom[128] = {};
            DWORD slen = sizeof(buf), dlen = 128, use = 0;
            if (lookup(nullptr, szTrustee, buf, &slen, dom, &dlen, &use) && slen >= 8)
                sid.assign(buf, buf + slen);
        }
    }
    if (sid.empty()) return E_ADS_NO_SUCH_OBJECT_;
    BYTE *out = (BYTE *)tt_AllocADsMem((DWORD)sid.size());
    if (!out) return E_OUTOFMEMORY_;
    memcpy(out, sid.data(), sid.size());
    *ppSid = out;
    if (pdwSidLen && tt_mem_writable(pdwSidLen, sizeof(DWORD))) *pdwSidLen = (DWORD)sid.size();
    return S_OK_;
}

static bool ber_push_len(std::vector<BYTE> &out, size_t len)
{
    if (len < 0x80u) {
        if (!tt::try_vec_grow(out, out.size() + 1u)) return false;
        out.push_back((BYTE)len);
        return true;
    }
    BYTE tmp[sizeof(uint64_t)];
    size_t n = 0;
    uint64_t v = (uint64_t)len;
    while (v) {
        tmp[n++] = (BYTE)(v & 0xFFu);
        v >>= 8;
    }
    size_t total = 0;
    if (!tt::checked_add(out.size(), 1u + n, &total) || !tt::try_vec_grow(out, total))
        return false;
    out.push_back((BYTE)(0x80u | n));
    while (n--) out.push_back(tmp[n]);
    return true;
}

static WINAPI HRESULT tt_BerEncodingQuotaControl(const BYTE *pSid, DWORD dwSidLen, BERVAL_ **ppBerVal)
{
    if (!tt_probe_out_ptr((void **)ppBerVal)) return E_POINTER_;
    if (dwSidLen > 65530u) return E_INVALIDARG_;
    if (dwSidLen && (!pSid || !tt_mem_readable(pSid, dwSidLen))) return E_INVALIDARG_;

    /* ASN.1 BER SEQUENCE { OCTET STRING <sid> } */
    std::vector<BYTE> inner;
    if (!tt::try_vec_grow(inner, (size_t)dwSidLen + 6u)) return E_OUTOFMEMORY_;
    inner.push_back(0x04); /* OCTET STRING */
    if (!ber_push_len(inner, dwSidLen)) return E_OUTOFMEMORY_;
    if (dwSidLen) {
        size_t off = inner.size();
        inner.resize(off + dwSidLen);
        if (!tt_probe_peek_copy(inner.data() + off, pSid, dwSidLen)) return E_INVALIDARG_;
    }

    std::vector<BYTE> seq;
    if (!tt::try_vec_grow(seq, inner.size() + 6u)) return E_OUTOFMEMORY_;
    seq.push_back(0x30); /* SEQUENCE */
    if (!ber_push_len(seq, inner.size())) return E_OUTOFMEMORY_;
    seq.insert(seq.end(), inner.begin(), inner.end());

    auto *bv = (BERVAL_ *)tt_AllocADsMem(sizeof(BERVAL_));
    if (!bv) return E_OUTOFMEMORY_;
    bv->bv_len = (ULONG)seq.size();
    bv->bv_val = (char *)tt_AllocADsMem((DWORD)seq.size());
    if (!bv->bv_val) { tt_FreeADsMem(bv); return E_OUTOFMEMORY_; }
    memcpy(bv->bv_val, seq.data(), seq.size());
    if (!tt_probe_poke_copy(ppBerVal, &bv, sizeof(bv))) {
        tt_FreeADsMem(bv->bv_val);
        tt_FreeADsMem(bv);
        return E_POINTER_;
    }
    return S_OK_;
}

static WINAPI void tt_BerBvFree(BERVAL_ *pBerVal)
{
    if (!pBerVal || !tt_mem_readable(pBerVal, sizeof(BERVAL_))) return;
    if (pBerVal->bv_val) tt_FreeADsMem(pBerVal->bv_val);
    tt_FreeADsMem(pBerVal);
}

static WINAPI HRESULT tt_SortAndRemoveDuplicateOIDs(WCHAR **ppszOids, DWORD *pdwCount)
{
    if (!ppszOids) {
        tt_raise_av(0, nullptr);
        return E_POINTER_;
    }
    if (!pdwCount || !tt_mem_writable(pdwCount, sizeof(DWORD))) return E_POINTER_;
    DWORD cnt = *pdwCount;
    if (cnt == 0) return S_OK_;
    size_t arr_bytes = 0;
    if (!tt::checked_mul((size_t)cnt, sizeof(WCHAR *), &arr_bytes)) return E_POINTER_;
    if (!tt_mem_readable(ppszOids, arr_bytes) || !tt_mem_writable(ppszOids, arr_bytes))
        return E_POINTER_;
    std::vector<std::pair<std::u16string, WCHAR *>> items;
    if (!tt::try_vec_grow(items, cnt)) return E_OUTOFMEMORY_;
    for (DWORD i = 0; i < cnt; i++) {
        void *vp = nullptr;
        if (!tt_peek_ptr(ppszOids + i, &vp)) return E_POINTER_;
        WCHAR *ptr = (WCHAR *)vp;
        std::u16string s;
        if (ptr && read_wstr_unbounded(ptr, s))
            items.emplace_back(std::move(s), ptr);
    }
    std::sort(items.begin(), items.end(),
              [](const auto &a, const auto &b) { return a.first < b.first; });
    DWORD out_n = 0;
    for (size_t i = 0; i < items.size(); i++) {
        if (i > 0 && items[i].first == items[i - 1].first) continue;
        ppszOids[out_n++] = items[i].second;
    }
    *pdwCount = out_n;
    return S_OK_;
}

static CDECL int tt_intcmp(const void *a, const void *b)
{
    if (!a || !b || !tt_mem_readable(a, sizeof(int)) || !tt_mem_readable(b, sizeof(int))) return 0;
    int va = *(const int *)a, vb = *(const int *)b;
    return (va > vb) - (va < vb);
}

static CDECL int tt_ADSIPrint(DWORD dwLevel, DWORD dwFlags, const char *pszFormat, ...)
{
    (void)dwLevel; (void)dwFlags;
    if (!pszFormat) return 0;
    std::string fmt;
    if (!tt_peek_guest_astr(pszFormat, fmt)) return 0;
    int n = -1;
    if (fmt.size() < 512u) {
        char buf[512];
        tt_va_list ap;
        tt_va_start(ap, pszFormat);
        n = tt_dbg_vsnprintf(buf, sizeof(buf), fmt.c_str(), (const void *)ap);
        tt_va_end(ap);
        if (n != -1) return n > 0 ? n : 0;
    }
    size_t cap = fmt.size() + 256u;
    if (cap < 1024u) cap = 1024u;
    if (cap > (size_t)0x7FFFFFFFu) cap = (size_t)0x7FFFFFFFu;
    std::vector<char> dyn;
    for (;;) {
        if (!tt::try_vec_grow(dyn, cap)) return 0;
        dyn.resize(cap);
        tt_va_list ap;
        tt_va_start(ap, pszFormat);
        n = tt_dbg_vsnprintf(dyn.data(), dyn.size(), fmt.c_str(), (const void *)ap);
        tt_va_end(ap);
        if (n != -1) return n > 0 ? n : 0;
        if (cap >= (size_t)0x7FFFFFFFu) return 0;
        cap = (cap > (size_t)0x7FFFFFFFu / 2u) ? (size_t)0x7FFFFFFFu : cap * 2u;
    }
}

static std::u16string local_computer_dns()
{
    using fn_t = BOOL (WINAPI *)(DWORD, WCHAR *, DWORD *);
    auto fn = (fn_t)TT_CACHED_FN("kernel32", "GetComputerNameExW");
    if (fn) {
        WCHAR buf[256] = {};
        DWORD sz = 256;
        if (fn(5 /* ComputerNameDnsFullyQualified */, buf, &sz) && sz > 0)
            return std::u16string((const char16_t *)buf, sz);
        sz = 256;
        if (fn(0 /* ComputerNameNetBIOS */, buf, &sz) && sz > 0)
            return std::u16string((const char16_t *)buf, sz);
    }
    return u"localhost";
}

static WINAPI HRESULT tt_GetDefaultServer(DWORD dwPort, DWORD dwFlags, const WCHAR *szDomain,
                                          const WCHAR *szSite, WCHAR **ppszServer,
                                          WCHAR **ppszDomain, DWORD *pdwFlags)
{
    (void)dwPort; (void)dwFlags; (void)szSite;
    std::u16string dom;
    if (szDomain) read_wstr(szDomain, dom);
    if (dom.empty()) dom = local_computer_dns();
    if (ppszServer && tt_mem_writable(ppszServer, sizeof(*ppszServer)))
        *ppszServer = alloc_ads_u16(dom);
    if (ppszDomain && tt_mem_writable(ppszDomain, sizeof(*ppszDomain)))
        *ppszDomain = alloc_ads_u16(dom);
    if (pdwFlags && tt_mem_writable(pdwFlags, sizeof(DWORD)))
        *pdwFlags = 0;
    return S_OK_;
}

static WINAPI HRESULT tt_GetDomainDNSNameForDomain(const WCHAR *szDomain, DWORD dwFlags,
                                                   WCHAR **ppszDnsDomain, WCHAR **ppszDcName,
                                                   WCHAR **ppszSite, DWORD *pdwOutFlags, void *pReserved)
{
    (void)dwFlags; (void)pReserved;
    std::u16string dom;
    if (szDomain) read_wstr(szDomain, dom);
    if (dom.empty()) dom = local_computer_dns();
    if (ppszDnsDomain && tt_mem_writable(ppszDnsDomain, sizeof(*ppszDnsDomain)))
        *ppszDnsDomain = alloc_ads_u16(dom);
    if (ppszDcName && tt_mem_writable(ppszDcName, sizeof(*ppszDcName)))
        *ppszDcName = alloc_ads_u16(dom);
    if (ppszSite && tt_mem_writable(ppszSite, sizeof(*ppszSite)))
        *ppszSite = alloc_ads_u16(u"Default-First-Site-Name");
    if (pdwOutFlags && tt_mem_writable(pdwOutFlags, sizeof(DWORD)))
        *pdwOutFlags = 0;
    return S_OK_;
}

static WINAPI HRESULT tt_LdapCrackUserDNtoNTLMUser2(const WCHAR *szUserDN, WCHAR **ppszDomain, WCHAR **ppszUser)
{
    if (ppszDomain && tt_mem_writable(ppszDomain, sizeof(*ppszDomain))) *ppszDomain = nullptr;
    if (ppszUser && tt_mem_writable(ppszUser, sizeof(*ppszUser))) *ppszUser = nullptr;
    std::u16string in;
    if (!szUserDN || !read_wstr(szUserDN, in) || in.empty()) return E_INVALIDARG_;

    std::u16string dom, usr;
    size_t bs = in.find(u'\\');
    size_t at = in.find(u'@');
    if (bs != std::u16string::npos) {
        dom = in.substr(0, bs);
        usr = in.substr(bs + 1);
    } else if (at != std::u16string::npos) {
        usr = in.substr(0, at);
        dom = in.substr(at + 1);
        size_t dot = dom.find(u'.');
        if (dot != std::u16string::npos) dom = dom.substr(0, dot);
    } else {
        std::vector<std::pair<std::u16string, std::u16string>> comps;
        parse_dn_components(in, comps);
        for (const auto &c : comps) {
            std::u16string k = u16_lower(c.first);
            if ((k == u"cn" || k == u"uid") && usr.empty()) usr = c.second;
            else if (k == u"dc" && dom.empty()) dom = c.second;
        }
        if (usr.empty()) usr = in;
    }
    if (ppszDomain && tt_mem_writable(ppszDomain, sizeof(*ppszDomain)))
        *ppszDomain = dom.empty() ? nullptr : alloc_ads_u16(dom);
    if (ppszUser && tt_mem_writable(ppszUser, sizeof(*ppszUser)))
        *ppszUser = alloc_ads_u16(usr);
    return S_OK_;
}

/* ==================================================================
 * 6. Stateful In-Memory Directory, LDAP Session, Search & Paging (60)
 * ================================================================== */

struct DirEntry {
    std::u16string dn;
    /* attr_lower -> (canonical_name, values) */
    std::map<std::u16string, std::pair<std::u16string, std::vector<std::u16string>>> attrs;
};

struct AdsLdpSession {
    std::atomic<LONG> ref{1};
    bool keep_around = false;
    std::u16string server;
    DWORD port = 389;
    std::u16string domain;
    std::u16string subschema_dn = u"CN=Schema,CN=Configuration,DC=local";
    /* dn_lower -> DirEntry */
    std::map<std::u16string, DirEntry> entries;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;

    AdsLdpSession() {
        DirEntry root;
        root.dn = u"";
        root.attrs[u"defaultnamingcontext"] = { u"defaultNamingContext", { u"DC=local" } };
        root.attrs[u"schemanamingcontext"] = { u"schemaNamingContext", { u"CN=Schema,CN=Configuration,DC=local" } };
        root.attrs[u"subschemasubentry"] = { u"subschemaSubentry", { u"CN=Aggregate,CN=Schema,CN=Configuration,DC=local" } };
        root.attrs[u"supportedcontrol"] = { u"supportedControl", {
            u"1.2.840.113556.1.4.319", /* paged results */
            u"1.2.840.113556.1.4.801", /* SD flags */
            u"1.2.840.113556.1.4.800"  /* Active Directory */
        } };
        root.attrs[u"supportedcapabilities"] = { u"supportedCapabilities", {
            u"1.2.840.113556.1.4.800"  /* LDAP_CAP_ACTIVE_DIRECTORY_OID */
        } };
        root.attrs[u"objectclass"] = { u"objectClass", { u"top" } };
        entries[u""] = std::move(root);

        DirEntry dc;
        dc.dn = u"DC=local";
        dc.attrs[u"distinguishedname"] = { u"distinguishedName", { u"DC=local" } };
        dc.attrs[u"dc"] = { u"dc", { u"local" } };
        dc.attrs[u"objectclass"] = { u"objectClass", { u"top", u"domain", u"domainDNS" } };
        entries[u"dc=local"] = std::move(dc);
    }
    ~AdsLdpSession() { pthread_mutex_destroy(&mu); }
};

struct AdsLdapMsg {
    ULONG msg_id = 0;
    std::vector<DirEntry> results;
    DWORD ldap_err = LDAP_SUCCESS_;
    std::u16string matched_dn;
    std::u16string err_msg;
};

struct AdsLdapEntryCursor {
    AdsLdapMsg *msg = nullptr;
    size_t index = 0;
};

struct AdsAttrIter {
    std::vector<std::u16string> names;
    size_t next_idx = 0;
};

struct AdsPageSearch {
    std::weak_ptr<AdsLdpSession> ld;
    std::vector<DirEntry> all_results;
    size_t offset = 0;
    DWORD page_size = 100;
};

struct AdsSearchHandle {
    std::weak_ptr<AdsLdpSession> ld;
    std::vector<DirEntry> rows;
    int64_t cur_row = -1;
    std::vector<std::u16string> col_names;
    size_t col_idx = 0;
    ADS_SEARCH_PREF_STATE_ prefs{};
};

static pthread_mutex_t g_ldap_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<void *, std::shared_ptr<AdsLdpSession>> g_sessions;
static std::unordered_map<void *, std::unique_ptr<AdsLdapMsg>> g_msgs;
static std::unordered_map<void *, std::unique_ptr<AdsLdapEntryCursor>> g_entry_cursors;
static std::unordered_map<void *, std::unique_ptr<AdsAttrIter>> g_attr_iters;
static std::unordered_map<void *, std::unique_ptr<AdsPageSearch>> g_pages;
static std::unordered_map<void *, std::unique_ptr<AdsSearchHandle>> g_searches;
static std::unordered_map<std::u16string, std::u16string> g_sticky_servers;

static std::shared_ptr<AdsLdpSession> find_session(void *h)
{
    if (!h) return nullptr;
    pthread_mutex_lock(&g_ldap_mu);
    auto it = g_sessions.find(h);
    auto sp = (it != g_sessions.end()) ? it->second : nullptr;
    pthread_mutex_unlock(&g_ldap_mu);
    return sp;
}

static bool u16_ieq_sv(std::u16string_view a, std::u16string_view b) noexcept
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

static bool u16_imatch_star(std::u16string_view hay, std::u16string_view pat) noexcept
{
    size_t nlen = 0;
    for (char16_t c : pat) if (c != u'*') nlen++;
    if (nlen == 0) return true;
    if (nlen > hay.size()) return false;
    for (size_t start = 0; start + nlen <= hay.size(); ++start) {
        size_t hi = start;
        bool ok = true;
        for (char16_t pc : pat) {
            if (pc == u'*') continue;
            char16_t hc = hay[hi++];
            if (pc >= u'A' && pc <= u'Z') pc = (char16_t)(pc + 32);
            if (hc >= u'A' && hc <= u'Z') hc = (char16_t)(hc + 32);
            if (hc != pc) { ok = false; break; }
        }
        if (ok) return true;
    }
    return false;
}

static bool entry_matches_filter(const DirEntry &e, std::u16string_view raw_filter, int rec_depth = 0)
{
    if (rec_depth >= 64) return false;
    size_t lo = 0, hi = raw_filter.size();
    while (lo < hi && raw_filter[lo] == u' ') lo++;
    while (hi > lo && raw_filter[hi - 1] == u' ') hi--;
    std::u16string_view f = raw_filter.substr(lo, hi - lo);
    if (f.empty() || f == u"*" || f == u"(objectClass=*)" || f == u"(objectclass=*)") return true;
    size_t max_strip = 0;
    while (max_strip + 1 < f.size() - max_strip && f[max_strip] == u'(' && f[f.size() - 1 - max_strip] == u')')
        max_strip++;
    if (max_strip > 0) {
        size_t depth = max_strip, min_depth = max_strip;
        for (size_t i = max_strip; i < f.size() - max_strip; i++) {
            if (f[i] == u'(') depth++;
            else if (f[i] == u')') {
                if (depth == 0) { min_depth = 0; break; }
                depth--;
                if (depth < min_depth) min_depth = depth;
            }
        }
        size_t strip = (depth >= max_strip && min_depth > 0) ? std::min(max_strip, min_depth) : 0;
        f = f.substr(strip, f.size() - 2 * strip);
    }
    if (f.empty()) return true;
    if (f[0] == u'&' || f[0] == u'|' || f[0] == u'!') {
        char16_t op = f[0];
        size_t i = 1;
        bool any_sub = false;
        while (i < f.size()) {
            if (f[i] == u'(') {
                int depth = 1;
                size_t start = i++;
                while (i < f.size() && depth > 0) {
                    if (f[i] == u'(') depth++;
                    else if (f[i] == u')') depth--;
                    i++;
                }
                any_sub = true;
                bool m = entry_matches_filter(e, f.substr(start, i - start), rec_depth + 1);
                if (op == u'!') return !m;
                if (op == u'&' && !m) return false;
                if (op == u'|' && m) return true;
            } else {
                i++;
            }
        }
        if (op == u'!') return !any_sub;
        return op == u'&';
    }
    size_t eq = f.find(u'=');
    if (eq == std::u16string_view::npos) return true;
    std::u16string_view attr = f.substr(0, eq);
    std::u16string_view val = f.substr(eq + 1);
    const std::vector<std::u16string> *vals = nullptr;
    for (const auto &akv : e.attrs) {
        if (u16_ieq_sv(akv.first, attr)) { vals = &akv.second.second; break; }
    }
    if (!vals) return false;
    if (val == u"*") return !vals->empty();
    bool has_star = val.find(u'*') != std::u16string_view::npos;
    for (const auto &v : *vals) {
        if (has_star) {
            if (u16_imatch_star(v, val)) return true;
        } else if (u16_ieq_sv(v, val)) {
            return true;
        }
    }
    return false;
}

static bool dn_in_scope(const std::u16string &base_lo, const std::u16string &cand_lo, ULONG scope)
{
    if (scope == 0 /* LDAP_SCOPE_BASE */) return cand_lo == base_lo;
    if (base_lo.empty()) {
        if (scope == 2 /* SUBTREE */) return true;
        return !cand_lo.empty() && cand_lo.find(u',') == std::u16string::npos;
    }
    if (cand_lo == base_lo) return scope == 2;
    if (cand_lo.size() <= base_lo.size() + 1) return false;
    if (cand_lo.compare(cand_lo.size() - base_lo.size(), base_lo.size(), base_lo) != 0) return false;
    if (cand_lo[cand_lo.size() - base_lo.size() - 1] != ',') return false;
    if (scope == 2) return true;
    /* ONELEVEL: prefix before ",<base>" has no unescaped commas */
    size_t pos = cand_lo.size() - base_lo.size() - 1;
    size_t comma = cand_lo.find(u',');
    return comma == std::u16string::npos || comma >= pos;
}

static bool try_copy_u16_vec(const std::vector<std::u16string> &src, std::vector<std::u16string> &dst) noexcept
{
    dst.clear();
    if (!tt::try_vec_grow(dst, src.size())) return false;
    for (const auto &s : src) {
        std::u16string c;
        if (!tt::try_str_reserve(c, s.size())) return false;
        c = s;
        dst.push_back(std::move(c));
    }
    return true;
}

static bool try_copy_dir_entry(const DirEntry &src, const std::set<std::u16string> *want_attrs,
                               bool attrs_only, DirEntry &dst) noexcept
{
    dst.dn.clear();
    dst.attrs.clear();
    if (!tt::try_str_reserve(dst.dn, src.dn.size())) return false;
    dst.dn = src.dn;
    for (const auto &akv : src.attrs) {
        if (want_attrs && !want_attrs->empty() && want_attrs->find(akv.first) == want_attrs->end()) continue;
        std::u16string k, cname;
        std::vector<std::u16string> vals;
        if (!tt::try_str_reserve(k, akv.first.size()) ||
            !tt::try_str_reserve(cname, akv.second.first.size()))
            return false;
        k = akv.first;
        cname = akv.second.first;
        if (!attrs_only && !try_copy_u16_vec(akv.second.second, vals))
            return false;
        if (!tt::try_alloc_probe(sizeof(decltype(dst.attrs)::value_type) + sizeof(void *) * 4u + 64u))
            return false;
        dst.attrs.emplace(std::move(k), std::make_pair(std::move(cname), std::move(vals)));
    }
    return true;
}

static bool run_session_search(AdsLdpSession &sess, const std::u16string &base,
                               ULONG scope, const std::u16string &filter,
                               WCHAR **attrs_req, ULONG attrs_only,
                               std::vector<DirEntry> &out)
{
    out.clear();
    std::u16string base_lo = u16_lower(base);
    std::set<std::u16string> want_attrs;
    if (attrs_req && tt_mem_readable(attrs_req, sizeof(WCHAR *))) {
        for (size_t i = 0; i < 256 && tt_mem_readable(attrs_req + i, sizeof(WCHAR *)) && attrs_req[i]; i++) {
            std::u16string a;
            if (read_wstr(attrs_req[i], a) && !a.empty() && a != u"*")
                want_attrs.insert(u16_lower(a));
        }
    }
    bool ok = true;
    pthread_mutex_lock(&sess.mu);
    for (const auto &kv : sess.entries) {
        if (!dn_in_scope(base_lo, kv.first, scope)) continue;
        if (!entry_matches_filter(kv.second, filter)) continue;
        DirEntry copy;
        if (!try_copy_dir_entry(kv.second, &want_attrs, attrs_only != 0, copy) ||
            !tt::try_vec_grow(out, out.size() + 1u)) {
            ok = false;
            break;
        }
        out.push_back(std::move(copy));
    }
    pthread_mutex_unlock(&sess.mu);
    if (!ok) out.clear();
    return ok;
}

static std::atomic<ULONG> g_next_msg_id{1};
static AdsLdapMsg *store_msg(std::unique_ptr<AdsLdapMsg> m)
{
    m->msg_id = g_next_msg_id.fetch_add(1, std::memory_order_relaxed);
    AdsLdapMsg *raw = m.get();
    pthread_mutex_lock(&g_ldap_mu);
    if (!tt::try_hash_insert_probe(g_msgs)) {
        pthread_mutex_unlock(&g_ldap_mu);
        return nullptr;
    }
    g_msgs.emplace(raw, std::move(m));
    pthread_mutex_unlock(&g_ldap_mu);
    return raw;
}

static WINAPI HRESULT tt_LdapOpenObject2(const WCHAR *szDomainName, const WCHAR *szServerName,
                                         const WCHAR *szDn, void **ppLdapHandle,
                                         void *pCredentials, DWORD dwPort)
{
    (void)szDn; (void)pCredentials;
    if (!tt_probe_out_ptr(ppLdapHandle)) return E_POINTER_;
    auto sp = tt::try_make_shared<AdsLdpSession>();
    if (!sp) return E_OUTOFMEMORY_;
    if (szServerName) read_wstr(szServerName, sp->server);
    if (szDomainName) read_wstr(szDomainName, sp->domain);
    if (sp->server.empty()) sp->server = sp->domain.empty() ? local_computer_dns() : sp->domain;
    sp->port = (dwPort && dwPort != (DWORD)-1) ? dwPort : 389u;
    void *key = sp.get();
    pthread_mutex_lock(&g_ldap_mu);
    if (!tt::try_hash_insert_probe(g_sessions)) {
        pthread_mutex_unlock(&g_ldap_mu);
        return E_OUTOFMEMORY_;
    }
    g_sessions[key] = sp;
    pthread_mutex_unlock(&g_ldap_mu);
    if (!tt_probe_poke_copy(ppLdapHandle, &key, sizeof(key))) {
        pthread_mutex_lock(&g_ldap_mu);
        g_sessions.erase(key);
        pthread_mutex_unlock(&g_ldap_mu);
        return E_POINTER_;
    }
    return S_OK_;
}

static WINAPI HRESULT tt_LdapOpenObject(const WCHAR *szDomainName, const WCHAR *szServerName,
                                        void **ppLdapHandle, void *pCredentials, DWORD dwPort)
{
    return tt_LdapOpenObject2(szDomainName, szServerName, nullptr, ppLdapHandle, pCredentials, dwPort);
}

static WINAPI void tt_LdapCacheAddRef(void *hLdap)
{
    auto sp = find_session(hLdap);
    if (sp) sp->ref.fetch_add(1, std::memory_order_relaxed);
}

static WINAPI void tt_LdapcKeepHandleAround(void *hLdap)
{
    auto sp = find_session(hLdap);
    if (sp) sp->keep_around = true;
}

static WINAPI void tt_LdapCloseObject(void *hLdap)
{
    if (!hLdap) return;
    pthread_mutex_lock(&g_ldap_mu);
    auto it = g_sessions.find(hLdap);
    if (it != g_sessions.end()) {
        if (it->second->ref.fetch_sub(1, std::memory_order_acq_rel) <= 1)
            g_sessions.erase(it);
    }
    pthread_mutex_unlock(&g_ldap_mu);
}

static WINAPI HRESULT tt_LdapcSetStickyServer(const WCHAR *szDomain, const WCHAR *szServer)
{
    std::u16string d, s;
    if (!szDomain || !read_wstr(szDomain, d) || d.empty()) return E_INVALIDARG_;
    if (szServer) read_wstr(szServer, s);
    std::u16string dk = u16_lower(d);
    pthread_mutex_lock(&g_ldap_mu);
    if (s.empty()) {
        g_sticky_servers.erase(dk);
    } else {
        auto it = g_sticky_servers.find(dk);
        if (it != g_sticky_servers.end()) {
            it->second = std::move(s);
        } else {
            size_t db = 0, sb = 0, extra = 0;
            if (!tt::checked_mul(dk.size(), sizeof(char16_t), &db) ||
                !tt::checked_mul(s.size(), sizeof(char16_t), &sb) ||
                !tt::checked_add(db, sb, &extra) ||
                !tt::try_hash_insert_probe(g_sticky_servers, extra)) {
                pthread_mutex_unlock(&g_ldap_mu);
                return E_OUTOFMEMORY_;
            }
            g_sticky_servers.emplace(std::move(dk), std::move(s));
        }
    }
    pthread_mutex_unlock(&g_ldap_mu);
    return S_OK_;
}

static WINAPI void tt_LdapMemFree(void *pMem)
{
    if (pMem) tt_FreeADsMem(pMem);
}

struct LdapModSnap {
    std::u16string aname;
    std::u16string alo;
    ULONG op = 0;
    std::vector<std::u16string> vals;
};

static std::vector<LdapModSnap> snapshot_ldap_mods(LDAPMODW_ **mods)
{
    std::vector<LdapModSnap> out;
    if (!mods || !tt_mem_readable(mods, sizeof(void *))) return out;
    for (size_t i = 0;; i++) {
        void *mp_raw = nullptr;
        if (!tt_peek_ptr(mods + i, &mp_raw) || !mp_raw) break;
        const LDAPMODW_ *mp = (const LDAPMODW_ *)mp_raw;
        if (!tt_mem_readable(mp, sizeof(LDAPMODW_))) continue;
        LDAPMODW_ m{};
        memcpy(&m, mp, sizeof(m));
        if (!m.mod_type) continue;
        std::u16string aname;
        if (!read_wstr_unbounded(m.mod_type, aname) || aname.empty()) continue;
        LdapModSnap snap;
        snap.aname = aname;
        snap.alo = u16_lower(aname);
        snap.op = m.mod_op & 0x7Fu;
        bool is_bval = (m.mod_op & 0x80u) != 0;

        if (!is_bval && m.mod_vals.modv_strvals && tt_mem_readable(m.mod_vals.modv_strvals, sizeof(void *))) {
            for (size_t j = 0;; j++) {
                void *svp_raw = nullptr;
                if (!tt_peek_ptr(m.mod_vals.modv_strvals + j, &svp_raw) || !svp_raw) break;
                std::u16string v;
                if (read_wstr_unbounded((WCHAR *)svp_raw, v) && tt::try_vec_grow(snap.vals, snap.vals.size() + 1u))
                    snap.vals.push_back(std::move(v));
            }
        } else if (is_bval && m.mod_vals.modv_bvals && tt_mem_readable(m.mod_vals.modv_bvals, sizeof(void *))) {
            for (size_t j = 0;; j++) {
                void *bvp_raw = nullptr;
                if (!tt_peek_ptr(m.mod_vals.modv_bvals + j, &bvp_raw) || !bvp_raw) break;
                const BERVAL_ *bvp = (const BERVAL_ *)bvp_raw;
                if (!tt_mem_readable(bvp, sizeof(BERVAL_))) continue;
                BERVAL_ bv{};
                memcpy(&bv, bvp, sizeof(bv));
                if (bv.bv_val && bv.bv_len && tt_mem_readable(bv.bv_val, bv.bv_len) &&
                    tt::try_vec_grow(snap.vals, snap.vals.size() + 1u))
                    snap.vals.push_back(bytes_to_hex_u16((const BYTE *)bv.bv_val, bv.bv_len));
            }
        }
        if (!tt::try_vec_grow(out, out.size() + 1u)) break;
        out.push_back(std::move(snap));
    }
    return out;
}

static bool apply_ldap_mods_snap(DirEntry &entry, const std::vector<LdapModSnap> &snaps, bool is_add)
{
    for (const auto &s : snaps) {
        if (is_add || s.op == 2 /* LDAP_MOD_REPLACE */) {
            if (s.vals.empty()) {
                entry.attrs.erase(s.alo);
            } else {
                std::u16string cname;
                std::vector<std::u16string> vals;
                if (!tt::try_str_reserve(cname, s.aname.size()) || !try_copy_u16_vec(s.vals, vals))
                    return false;
                cname = s.aname;
                auto it = entry.attrs.find(s.alo);
                if (it != entry.attrs.end()) {
                    it->second = { std::move(cname), std::move(vals) };
                } else {
                    std::u16string k;
                    if (!tt::try_str_reserve(k, s.alo.size())) return false;
                    k = s.alo;
                    if (!tt::try_alloc_probe(sizeof(decltype(entry.attrs)::value_type) + sizeof(void *) * 4u + 64u))
                        return false;
                    entry.attrs.emplace(std::move(k), std::make_pair(std::move(cname), std::move(vals)));
                }
            }
        } else if (s.op == 0 /* LDAP_MOD_ADD */) {
            auto it = entry.attrs.find(s.alo);
            if (it == entry.attrs.end()) {
                std::u16string k, cname;
                std::vector<std::u16string> vals;
                if (!tt::try_str_reserve(k, s.alo.size()) ||
                    !tt::try_str_reserve(cname, s.aname.size()) ||
                    !try_copy_u16_vec(s.vals, vals))
                    return false;
                k = s.alo;
                cname = s.aname;
                if (!tt::try_alloc_probe(sizeof(decltype(entry.attrs)::value_type) + sizeof(void *) * 4u + 64u))
                    return false;
                entry.attrs.emplace(std::move(k), std::make_pair(std::move(cname), std::move(vals)));
            } else {
                auto &slot = it->second;
                if (slot.first.empty()) {
                    if (!tt::try_str_reserve(slot.first, s.aname.size())) return false;
                    slot.first = s.aname;
                }
                size_t need = 0;
                if (__builtin_add_overflow(slot.second.size(), s.vals.size(), &need) ||
                    !tt::try_vec_grow(slot.second, need))
                    return false;
                for (const auto &v : s.vals) {
                    std::u16string vc;
                    if (!tt::try_str_reserve(vc, v.size())) return false;
                    vc = v;
                    slot.second.push_back(std::move(vc));
                }
            }
        } else if (s.op == 1 /* LDAP_MOD_DELETE */) {
            if (s.vals.empty()) {
                entry.attrs.erase(s.alo);
            } else {
                auto it = entry.attrs.find(s.alo);
                if (it != entry.attrs.end()) {
                    auto &vec = it->second.second;
                    for (const auto &rm : s.vals)
                        vec.erase(std::remove_if(vec.begin(), vec.end(),
                                                 [&](const std::u16string &x) { return u16_ieq(x, rm); }),
                                  vec.end());
                    if (vec.empty()) entry.attrs.erase(it);
                }
            }
        }
    }
    return true;
}

static WINAPI HRESULT tt_LdapAddExtS(void *hLdap, const WCHAR *dn, LDAPMODW_ **attrs,
                                     LDAPCONTROLW_ **serverctrls, LDAPCONTROLW_ **clientctrls)
{
    (void)serverctrls; (void)clientctrls;
    auto sp = find_session(hLdap);
    if (!sp) return E_INVALIDARG_;
    std::u16string d;
    if (!dn || !read_wstr(dn, d) || d.empty()) return E_ADS_BAD_PATHNAME_;
    std::u16string dlo = u16_lower(d);
    auto snaps = snapshot_ldap_mods(attrs);
    DirEntry e;
    e.dn = d;
    e.attrs[u"distinguishedname"] = { u"distinguishedName", { d } };
    if (!apply_ldap_mods_snap(e, snaps, true)) return E_OUTOFMEMORY_;
    if (!e.attrs.count(u"objectclass"))
        e.attrs[u"objectclass"] = { u"objectClass", { u"top" } };
    pthread_mutex_lock(&sp->mu);
    if (sp->entries.count(dlo)) {
        pthread_mutex_unlock(&sp->mu);
        return E_ADS_OBJECT_EXISTS_;
    }
    if (!tt::try_alloc_probe(sizeof(decltype(sp->entries)::value_type) + sizeof(void *) * 4u + 64u)) {
        pthread_mutex_unlock(&sp->mu);
        return E_OUTOFMEMORY_;
    }
    sp->entries.emplace(std::move(dlo), std::move(e));
    pthread_mutex_unlock(&sp->mu);
    return S_OK_;
}

static WINAPI HRESULT tt_LdapAddS(void *hLdap, const WCHAR *dn, LDAPMODW_ **attrs)
{
    return tt_LdapAddExtS(hLdap, dn, attrs, nullptr, nullptr);
}

static WINAPI HRESULT tt_LdapModifyExtS(void *hLdap, const WCHAR *dn, LDAPMODW_ **mods,
                                        LDAPCONTROLW_ **serverctrls, LDAPCONTROLW_ **clientctrls)
{
    (void)serverctrls; (void)clientctrls;
    auto sp = find_session(hLdap);
    if (!sp) return E_INVALIDARG_;
    std::u16string d;
    if (!dn || !read_wstr(dn, d) || d.empty()) return E_ADS_BAD_PATHNAME_;
    std::u16string dlo = u16_lower(d);
    auto snaps = snapshot_ldap_mods(mods);
    pthread_mutex_lock(&sp->mu);
    auto it = sp->entries.find(dlo);
    if (it == sp->entries.end()) {
        pthread_mutex_unlock(&sp->mu);
        return E_ADS_NO_SUCH_OBJECT_;
    }
    bool ok = apply_ldap_mods_snap(it->second, snaps, false);
    pthread_mutex_unlock(&sp->mu);
    return ok ? S_OK_ : E_OUTOFMEMORY_;
}

static WINAPI HRESULT tt_LdapModifyS(void *hLdap, const WCHAR *dn, LDAPMODW_ **mods)
{
    return tt_LdapModifyExtS(hLdap, dn, mods, nullptr, nullptr);
}

static WINAPI HRESULT tt_LdapDeleteExtS(void *hLdap, const WCHAR *dn,
                                        LDAPCONTROLW_ **serverctrls, LDAPCONTROLW_ **clientctrls)
{
    (void)serverctrls; (void)clientctrls;
    auto sp = find_session(hLdap);
    if (!sp) return E_INVALIDARG_;
    std::u16string d;
    if (!dn || !read_wstr(dn, d) || d.empty()) return E_ADS_BAD_PATHNAME_;
    std::u16string dlo = u16_lower(d);
    pthread_mutex_lock(&sp->mu);
    size_t erased = sp->entries.erase(dlo);
    pthread_mutex_unlock(&sp->mu);
    return erased ? S_OK_ : E_ADS_NO_SUCH_OBJECT_;
}

static WINAPI HRESULT tt_LdapDeleteS(void *hLdap, const WCHAR *dn)
{
    return tt_LdapDeleteExtS(hLdap, dn, nullptr, nullptr);
}

static WINAPI HRESULT tt_LdapRenameExtS(void *hLdap, const WCHAR *dn, const WCHAR *new_rdn,
                                        const WCHAR *new_parent, INT delete_old_rdn,
                                        LDAPCONTROLW_ **serverctrls, LDAPCONTROLW_ **clientctrls)
{
    (void)delete_old_rdn; (void)serverctrls; (void)clientctrls;
    auto sp = find_session(hLdap);
    if (!sp) return E_INVALIDARG_;
    std::u16string d, rdn, np;
    if (!dn || !read_wstr(dn, d) || !new_rdn || !read_wstr(new_rdn, rdn))
        return E_INVALIDARG_;
    if (new_parent) read_wstr(new_parent, np);
    if (np.empty()) {
        size_t comma = d.find(u',');
        if (comma != std::u16string::npos) np = d.substr(comma + 1);
    }
    std::u16string new_dn = np.empty() ? rdn : (rdn + u"," + np);
    std::u16string old_lo = u16_lower(d), new_lo = u16_lower(new_dn);
    std::u16string dn_key = u"distinguishedname", dn_cname = u"distinguishedName";
    std::vector<std::u16string> dn_vals{ new_dn };
    bool has_rdn = false;
    std::u16string rk_lo, rk_cname;
    std::vector<std::u16string> rk_vals;
    size_t eq = rdn.find(u'=');
    if (eq != std::u16string::npos) {
        has_rdn = true;
        rk_cname = rdn.substr(0, eq);
        rk_lo = u16_lower(rk_cname);
        rk_vals.push_back(rdn.substr(eq + 1));
    }

    pthread_mutex_lock(&sp->mu);
    auto it = sp->entries.find(old_lo);
    if (it == sp->entries.end()) {
        pthread_mutex_unlock(&sp->mu);
        return E_ADS_NO_SUCH_OBJECT_;
    }
    if (old_lo != new_lo && sp->entries.count(new_lo)) {
        pthread_mutex_unlock(&sp->mu);
        return E_ADS_OBJECT_EXISTS_;
    }
    size_t need_nodes = 0;
    auto dn_it = it->second.attrs.find(dn_key);
    if (dn_it == it->second.attrs.end()) need_nodes++;
    bool add_rk = has_rdn && rk_lo != dn_key && it->second.attrs.find(rk_lo) == it->second.attrs.end();
    if (add_rk) need_nodes++;
    if (need_nodes > 0 &&
        !tt::try_alloc_probe(need_nodes * (sizeof(decltype(it->second.attrs)::value_type) + sizeof(void *) * 4u + 64u))) {
        pthread_mutex_unlock(&sp->mu);
        return E_OUTOFMEMORY_;
    }
    it->second.dn = std::move(new_dn);
    if (dn_it != it->second.attrs.end())
        dn_it->second = { std::move(dn_cname), std::move(dn_vals) };
    else
        it->second.attrs.emplace(std::move(dn_key), std::make_pair(std::move(dn_cname), std::move(dn_vals)));
    if (has_rdn) {
        auto rit = it->second.attrs.find(rk_lo);
        if (rit != it->second.attrs.end())
            rit->second = { std::move(rk_cname), std::move(rk_vals) };
        else
            it->second.attrs.emplace(std::move(rk_lo), std::make_pair(std::move(rk_cname), std::move(rk_vals)));
    }
    if (old_lo != new_lo) {
        auto nh = sp->entries.extract(it);
        nh.key() = std::move(new_lo);
        sp->entries.insert(std::move(nh));
    }
    pthread_mutex_unlock(&sp->mu);
    return S_OK_;
}

static WINAPI HRESULT tt_LdapModDnS(void *hLdap, const WCHAR *dn, const WCHAR *new_rdn, INT delete_old)
{
    return tt_LdapRenameExtS(hLdap, dn, new_rdn, nullptr, delete_old, nullptr, nullptr);
}

static WINAPI HRESULT tt_LdapCompareExt(void *hLdap, const WCHAR *dn, const WCHAR *attr,
                                        const WCHAR *val, BERVAL_ *bval,
                                        LDAPCONTROLW_ **serverctrls, LDAPCONTROLW_ **clientctrls)
{
    (void)bval; (void)serverctrls; (void)clientctrls;
    auto sp = find_session(hLdap);
    if (!sp) return E_INVALIDARG_;
    std::u16string d, a, v;
    if (!dn || !read_wstr(dn, d) || !attr || !read_wstr(attr, a)) return E_INVALIDARG_;
    if (val) read_wstr(val, v);
    std::u16string d_lo = u16_lower(d), a_lo = u16_lower(a);
    pthread_mutex_lock(&sp->mu);
    auto it = sp->entries.find(d_lo);
    if (it == sp->entries.end()) {
        pthread_mutex_unlock(&sp->mu);
        return (HRESULT)(0x80072000u + LDAP_NO_SUCH_OBJECT_);
    }
    auto ait = it->second.attrs.find(a_lo);
    bool matched = false;
    if (ait != it->second.attrs.end()) {
        for (const auto &cur : ait->second.second)
            if (u16_ieq(cur, v)) { matched = true; break; }
    }
    pthread_mutex_unlock(&sp->mu);
    return matched ? (HRESULT)LDAP_COMPARE_TRUE_ : (HRESULT)LDAP_COMPARE_FALSE_;
}

static WINAPI HRESULT tt_LdapSearchExtS(void *hLdap, const WCHAR *base, ULONG scope,
                                        const WCHAR *filter, WCHAR **attrs, ULONG attrsonly,
                                        LDAPCONTROLW_ **sctrls, LDAPCONTROLW_ **cctrls,
                                        void *timeout, ULONG sizelimit, void **res)
{
    (void)sctrls; (void)cctrls; (void)timeout;
    if (!tt_probe_out_ptr(res)) return E_POINTER_;
    auto sp = find_session(hLdap);
    if (!sp) return E_INVALIDARG_;
    std::u16string b, f;
    if (base) read_wstr(base, b);
    if (filter) read_wstr(filter, f);
    std::unique_ptr<AdsLdapMsg> m(new (std::nothrow) AdsLdapMsg());
    if (!m) return E_OUTOFMEMORY_;
    if (!run_session_search(*sp, b, scope, f, attrs, attrsonly, m->results))
        return E_OUTOFMEMORY_;
    if (sizelimit && m->results.size() > sizelimit) m->results.resize(sizelimit);
    AdsLdapMsg *stored = store_msg(std::move(m));
    if (!stored) return E_OUTOFMEMORY_;
    void *out_p = stored;
    if (!tt_probe_poke_copy(res, &out_p, sizeof(out_p))) {
        pthread_mutex_lock(&g_ldap_mu);
        g_msgs.erase(stored);
        pthread_mutex_unlock(&g_ldap_mu);
        return E_POINTER_;
    }
    return S_OK_;
}

static WINAPI HRESULT tt_LdapSearchS(void *hLdap, const WCHAR *base, ULONG scope,
                                     const WCHAR *filter, WCHAR **attrs, ULONG attrsonly, void **res)
{
    return tt_LdapSearchExtS(hLdap, base, scope, filter, attrs, attrsonly, nullptr, nullptr, nullptr, 0, res);
}

static WINAPI HRESULT tt_LdapSearchST(void *hLdap, const WCHAR *base, ULONG scope,
                                      const WCHAR *filter, WCHAR **attrs, ULONG attrsonly,
                                      void *timeout, void **res)
{
    return tt_LdapSearchExtS(hLdap, base, scope, filter, attrs, attrsonly, nullptr, nullptr, timeout, 0, res);
}

static WINAPI HRESULT tt_LdapSearch(void *hLdap, const WCHAR *base, ULONG scope,
                                    const WCHAR *filter, WCHAR **attrs, ULONG attrsonly, ULONG *msg_id)
{
    void *msg = nullptr;
    HRESULT hr = tt_LdapSearchS(hLdap, base, scope, filter, attrs, attrsonly, &msg);
    if (msg_id && tt_mem_writable(msg_id, sizeof(ULONG))) {
        ULONG id = 0;
        if (msg) {
            pthread_mutex_lock(&g_ldap_mu);
            auto it = g_msgs.find(msg);
            if (it != g_msgs.end()) id = it->second->msg_id;
            pthread_mutex_unlock(&g_ldap_mu);
        }
        *msg_id = id;
    }
    return hr;
}

static WINAPI HRESULT tt_LdapResult(void *hLdap, ULONG msg_id, ULONG all, void *timeout,
                                    void **res, DWORD *pResType)
{
    (void)all; (void)timeout;
    if (!find_session(hLdap)) return E_INVALIDARG_;
    if (res && tt_mem_writable(res, sizeof(*res))) {
        void *found = nullptr;
        pthread_mutex_lock(&g_ldap_mu);
        for (const auto &kv : g_msgs) {
            if (kv.second->msg_id == msg_id || msg_id == (ULONG)-1) {
                found = kv.first;
                break;
            }
        }
        pthread_mutex_unlock(&g_ldap_mu);
        *res = found;
    }
    if (pResType && tt_mem_writable(pResType, sizeof(DWORD))) *pResType = 0x65 /* LDAP_RES_SEARCH_RESULT */;
    return S_OK_;
}

static void erase_msg_locked(void *res)
{
    for (auto it = g_entry_cursors.begin(); it != g_entry_cursors.end(); ) {
        if (it->second->msg == res) it = g_entry_cursors.erase(it);
        else ++it;
    }
    g_msgs.erase(res);
}

static WINAPI HRESULT tt_LdapParseResult(void *hLdap, void *res, DWORD *err_code,
                                         WCHAR **matched_dn, WCHAR **err_msg,
                                         WCHAR ***referrals, LDAPCONTROLW_ ***serverctrls,
                                         BOOL freeit)
{
    (void)hLdap;
    if (referrals && tt_mem_writable(referrals, sizeof(*referrals))) *referrals = nullptr;
    if (serverctrls && tt_mem_writable(serverctrls, sizeof(*serverctrls))) *serverctrls = nullptr;
    DWORD ec = LDAP_SUCCESS_;
    std::u16string mdn, emsg;
    pthread_mutex_lock(&g_ldap_mu);
    auto it = g_msgs.find(res);
    if (it != g_msgs.end()) {
        ec = it->second->ldap_err;
        mdn = it->second->matched_dn;
        emsg = it->second->err_msg;
        if (freeit) erase_msg_locked(res);
    }
    pthread_mutex_unlock(&g_ldap_mu);
    if (err_code && tt_mem_writable(err_code, sizeof(DWORD))) *err_code = ec;
    if (matched_dn && tt_mem_writable(matched_dn, sizeof(*matched_dn)))
        *matched_dn = mdn.empty() ? nullptr : alloc_ads_u16(mdn);
    if (err_msg && tt_mem_writable(err_msg, sizeof(*err_msg)))
        *err_msg = emsg.empty() ? nullptr : alloc_ads_u16(emsg);
    return S_OK_;
}

static WINAPI HRESULT tt_LdapCreatePageControl(void *hLdap, ULONG page_size, BERVAL_ *cookie,
                                               UCHAR is_critical, LDAPCONTROLW_ **ctrl)
{
    (void)hLdap;
    if (!ctrl || !tt_mem_writable(ctrl, sizeof(*ctrl))) return E_POINTER_;
    *ctrl = nullptr;
    BERVAL_ cbv{};
    if (cookie) {
        if (!tt_mem_readable(cookie, sizeof(BERVAL_))) return E_INVALIDARG_;
        memcpy(&cbv, cookie, sizeof(cbv));
        if (cbv.bv_len > UINT32_MAX - 8u) return E_INVALIDARG_;
        if (cbv.bv_len && (!cbv.bv_val || !tt_mem_readable(cbv.bv_val, cbv.bv_len))) return E_INVALIDARG_;
    }
    DWORD clen = (DWORD)cbv.bv_len;
    auto *c = (LDAPCONTROLW_ *)tt_AllocADsMem(sizeof(LDAPCONTROLW_));
    if (!c) return E_OUTOFMEMORY_;
    c->ldctl_oid = alloc_ads_u16(u"1.2.840.113556.1.4.319");
    if (!c->ldctl_oid) { tt_FreeADsMem(c); return E_OUTOFMEMORY_; }
    c->ldctl_iscritical = is_critical ? 1 : 0;
    /* Encode simple 8-byte header [page_size:4][cookie_len:4][cookie] */
    c->ldctl_value.bv_len = 8u + clen;
    c->ldctl_value.bv_val = (char *)tt_AllocADsMem(8u + clen);
    if (!c->ldctl_value.bv_val) { tt_FreeADsStr(c->ldctl_oid); tt_FreeADsMem(c); return E_OUTOFMEMORY_; }
    memcpy(c->ldctl_value.bv_val, &page_size, 4);
    memcpy(c->ldctl_value.bv_val + 4, &clen, 4);
    if (clen && !tt_peek_copy(c->ldctl_value.bv_val + 8, cbv.bv_val, clen)) {
        tt_FreeADsMem(c->ldctl_value.bv_val);
        tt_FreeADsStr(c->ldctl_oid);
        tt_FreeADsMem(c);
        return E_INVALIDARG_;
    }
    *ctrl = c;
    return S_OK_;
}

static WINAPI HRESULT tt_LdapParsePageControl(void *hLdap, LDAPCONTROLW_ **ctrls,
                                              ULONG *total_count, BERVAL_ **cookie)
{
    (void)hLdap;
    if (total_count && tt_mem_writable(total_count, sizeof(ULONG))) *total_count = 0;
    if (cookie && tt_mem_writable(cookie, sizeof(*cookie))) *cookie = nullptr;
    if (!ctrls || !tt_mem_readable(ctrls, sizeof(void *))) return S_OK_;
    for (size_t i = 0; i < 64 && tt_mem_readable(ctrls + i, sizeof(void *)) && ctrls[i]; i++) {
        const LDAPCONTROLW_ *cp = ctrls[i];
        if (!tt_mem_readable(cp, sizeof(LDAPCONTROLW_))) return E_INVALIDARG_;
        LDAPCONTROLW_ c{};
        memcpy(&c, cp, sizeof(c));
        std::u16string oid;
        if (c.ldctl_oid && read_wstr(c.ldctl_oid, oid) && oid == u"1.2.840.113556.1.4.319") {
            if (c.ldctl_value.bv_len >= 8) {
                if (!c.ldctl_value.bv_val || !tt_mem_readable(c.ldctl_value.bv_val, c.ldctl_value.bv_len))
                    return E_INVALIDARG_;
                ULONG tc = 0, clen = 0;
                memcpy(&tc, c.ldctl_value.bv_val, 4);
                memcpy(&clen, c.ldctl_value.bv_val + 4, 4);
                if (clen > c.ldctl_value.bv_len - 8) return E_INVALIDARG_;
                if (total_count && tt_mem_writable(total_count, sizeof(ULONG))) *total_count = tc;
                if (cookie && tt_mem_writable(cookie, sizeof(*cookie))) {
                    auto *bv = (BERVAL_ *)tt_AllocADsMem(sizeof(BERVAL_));
                    if (!bv) return E_OUTOFMEMORY_;
                    bv->bv_len = clen;
                    if (clen) {
                        bv->bv_val = (char *)tt_AllocADsMem(clen);
                        if (!bv->bv_val) { tt_FreeADsMem(bv); return E_OUTOFMEMORY_; }
                        memcpy(bv->bv_val, c.ldctl_value.bv_val + 8, clen);
                    } else {
                        bv->bv_val = nullptr;
                    }
                    *cookie = bv;
                }
            }
            return S_OK_;
        }
    }
    return S_OK_;
}

static WINAPI void tt_LdapControlFree(LDAPCONTROLW_ *ctrl)
{
    if (!ctrl || !tt_mem_readable(ctrl, sizeof(LDAPCONTROLW_))) return;
    if (ctrl->ldctl_oid) tt_FreeADsStr(ctrl->ldctl_oid);
    if (ctrl->ldctl_value.bv_val) tt_FreeADsMem(ctrl->ldctl_value.bv_val);
    tt_FreeADsMem(ctrl);
}

static WINAPI void tt_LdapControlsFree(LDAPCONTROLW_ **ctrls)
{
    if (!ctrls || !tt_mem_readable(ctrls, sizeof(void *))) return;
    for (size_t i = 0; tt_mem_readable(ctrls + i, sizeof(void *)) && ctrls[i]; i++)
        tt_LdapControlFree(ctrls[i]);
    tt_FreeADsMem(ctrls);
}

static WINAPI HRESULT tt_LdapSearchInitPage(void *hLdap, const WCHAR *base, ULONG scope,
                                            const WCHAR *filter, WCHAR **attrs, ULONG attrsonly,
                                            LDAPCONTROLW_ **sctrls, LDAPCONTROLW_ **cctrls,
                                            ULONG timelimit, ULONG sizelimit, void *sortkeys,
                                            void **pSearch)
{
    (void)sctrls; (void)cctrls; (void)timelimit; (void)sortkeys;
    if (!tt_probe_out_ptr(pSearch)) return E_POINTER_;
    auto sp = find_session(hLdap);
    if (!sp) return E_INVALIDARG_;
    std::u16string b, f;
    if (base) read_wstr(base, b);
    if (filter) read_wstr(filter, f);
    std::unique_ptr<AdsPageSearch> ps(new (std::nothrow) AdsPageSearch());
    if (!ps) return E_OUTOFMEMORY_;
    ps->ld = sp;
    if (!run_session_search(*sp, b, scope, f, attrs, attrsonly, ps->all_results))
        return E_OUTOFMEMORY_;
    if (sizelimit && ps->all_results.size() > sizelimit) ps->all_results.resize(sizelimit);
    void *key = ps.get();
    pthread_mutex_lock(&g_ldap_mu);
    if (!tt::try_hash_insert_probe(g_pages)) {
        pthread_mutex_unlock(&g_ldap_mu);
        return E_OUTOFMEMORY_;
    }
    g_pages[key] = std::move(ps);
    pthread_mutex_unlock(&g_ldap_mu);
    if (!tt_probe_poke_copy(pSearch, &key, sizeof(key))) {
        pthread_mutex_lock(&g_ldap_mu);
        g_pages.erase(key);
        pthread_mutex_unlock(&g_ldap_mu);
        return E_POINTER_;
    }
    return S_OK_;
}

static WINAPI HRESULT tt_LdapGetNextPageS(void *hLdap, void *hSearch, void *timeout,
                                          ULONG page_size, ULONG *total_count, void **res)
{
    (void)hLdap; (void)timeout;
    if (!tt_probe_out_ptr(res)) return E_POINTER_;
    ULONG total = 0;
    size_t took = 0;
    bool exhausted = false;
    AdsLdapMsg *raw_msg = nullptr;
    pthread_mutex_lock(&g_ldap_mu);
    auto it = g_pages.find(hSearch);
    if (it == g_pages.end()) {
        pthread_mutex_unlock(&g_ldap_mu);
        return E_INVALIDARG_;
    }
    auto &ps = *it->second;
    total = (ULONG)ps.all_results.size();
    if (ps.offset >= ps.all_results.size()) {
        exhausted = true;
    } else {
        size_t take = page_size ? std::min<size_t>(page_size, ps.all_results.size() - ps.offset)
                                : (ps.all_results.size() - ps.offset);
        std::unique_ptr<AdsLdapMsg> m(new (std::nothrow) AdsLdapMsg());
        if (!m || !tt::try_vec_grow(m->results, take)) {
            pthread_mutex_unlock(&g_ldap_mu);
            return E_OUTOFMEMORY_;
        }
        m->results.assign(ps.all_results.begin() + ps.offset, ps.all_results.begin() + ps.offset + take);
        if (!tt::try_hash_insert_probe(g_msgs)) {
            pthread_mutex_unlock(&g_ldap_mu);
            return E_OUTOFMEMORY_;
        }
        m->msg_id = g_next_msg_id.fetch_add(1, std::memory_order_relaxed);
        raw_msg = m.get();
        g_msgs.emplace(raw_msg, std::move(m));
        ps.offset += take;
        took = take;
    }
    pthread_mutex_unlock(&g_ldap_mu);
    if (total_count) tt_probe_poke_copy(total_count, &total, sizeof(total));
    if (exhausted)
        return (HRESULT)(0x80072000u + LDAP_NO_RESULTS_RETURNED_);
    void *out_p = raw_msg;
    if (!tt_probe_poke_copy(res, &out_p, sizeof(out_p))) {
        pthread_mutex_lock(&g_ldap_mu);
        erase_msg_locked(raw_msg);
        auto pit = g_pages.find(hSearch);
        if (pit != g_pages.end() && pit->second->offset >= took) pit->second->offset -= took;
        pthread_mutex_unlock(&g_ldap_mu);
        return E_POINTER_;
    }
    return S_OK_;
}

static WINAPI HRESULT tt_LdapSearchAbandonPage(void *hLdap, void *hSearch)
{
    (void)hLdap;
    pthread_mutex_lock(&g_ldap_mu);
    size_t erased = g_pages.erase(hSearch);
    pthread_mutex_unlock(&g_ldap_mu);
    return erased ? S_OK_ : E_INVALIDARG_;
}

static WINAPI HRESULT tt_LdapFirstEntry(void *hLdap, void *res, void **ppEntry)
{
    (void)hLdap;
    if (!tt_probe_out_ptr(ppEntry)) return E_POINTER_;
    pthread_mutex_lock(&g_ldap_mu);
    auto it = g_msgs.find(res);
    if (it == g_msgs.end() || it->second->results.empty()) {
        pthread_mutex_unlock(&g_ldap_mu);
        return S_OK_;
    }
    std::unique_ptr<AdsLdapEntryCursor> cur(new (std::nothrow) AdsLdapEntryCursor());
    if (!cur) { pthread_mutex_unlock(&g_ldap_mu); return E_OUTOFMEMORY_; }
    cur->msg = it->second.get();
    cur->index = 0;
    void *key = cur.get();
    if (!tt::try_hash_insert_probe(g_entry_cursors)) {
        pthread_mutex_unlock(&g_ldap_mu);
        return E_OUTOFMEMORY_;
    }
    g_entry_cursors[key] = std::move(cur);
    pthread_mutex_unlock(&g_ldap_mu);
    if (!tt_probe_poke_copy(ppEntry, &key, sizeof(key))) {
        pthread_mutex_lock(&g_ldap_mu);
        g_entry_cursors.erase(key);
        pthread_mutex_unlock(&g_ldap_mu);
        return E_POINTER_;
    }
    return S_OK_;
}

static WINAPI HRESULT tt_LdapNextEntry(void *hLdap, void *pEntry, void **ppNextEntry)
{
    (void)hLdap;
    if (!tt_probe_out_ptr(ppNextEntry)) return E_POINTER_;
    pthread_mutex_lock(&g_ldap_mu);
    auto it = g_entry_cursors.find(pEntry);
    if (it == g_entry_cursors.end() || !it->second->msg ||
        it->second->index + 1 >= it->second->msg->results.size()) {
        pthread_mutex_unlock(&g_ldap_mu);
        return S_OK_;
    }
    std::unique_ptr<AdsLdapEntryCursor> cur(new (std::nothrow) AdsLdapEntryCursor());
    if (!cur) { pthread_mutex_unlock(&g_ldap_mu); return E_OUTOFMEMORY_; }
    cur->msg = it->second->msg;
    cur->index = it->second->index + 1;
    void *key = cur.get();
    if (!tt::try_hash_insert_probe(g_entry_cursors)) {
        pthread_mutex_unlock(&g_ldap_mu);
        return E_OUTOFMEMORY_;
    }
    g_entry_cursors[key] = std::move(cur);
    pthread_mutex_unlock(&g_ldap_mu);
    if (!tt_probe_poke_copy(ppNextEntry, &key, sizeof(key))) {
        pthread_mutex_lock(&g_ldap_mu);
        g_entry_cursors.erase(key);
        pthread_mutex_unlock(&g_ldap_mu);
        return E_POINTER_;
    }
    return S_OK_;
}

static WINAPI int tt_LdapCountEntries(void *hLdap, void *res)
{
    (void)hLdap;
    pthread_mutex_lock(&g_ldap_mu);
    auto it = g_msgs.find(res);
    int n = (it != g_msgs.end()) ? (int)it->second->results.size() : 0;
    pthread_mutex_unlock(&g_ldap_mu);
    return n;
}

static const DirEntry *lookup_entry_locked(void *pEntry)
{
    auto it = g_entry_cursors.find(pEntry);
    if (it != g_entry_cursors.end() && it->second->msg &&
        it->second->index < it->second->msg->results.size())
        return &it->second->msg->results[it->second->index];
    auto mit = g_msgs.find(pEntry);
    if (mit != g_msgs.end() && !mit->second->results.empty())
        return &mit->second->results[0];
    return nullptr;
}

static WINAPI HRESULT tt_LdapGetDn(void *hLdap, void *pEntry, WCHAR **ppszDn)
{
    (void)hLdap;
    if (!ppszDn || !tt_mem_writable(ppszDn, sizeof(*ppszDn))) return E_POINTER_;
    *ppszDn = nullptr;
    pthread_mutex_lock(&g_ldap_mu);
    const DirEntry *e = lookup_entry_locked(pEntry);
    std::u16string dn = e ? e->dn : std::u16string{};
    bool ok = (e != nullptr);
    pthread_mutex_unlock(&g_ldap_mu);
    if (!ok) return E_INVALIDARG_;
    WCHAR *res = alloc_ads_u16(dn);
    if (!res) return E_OUTOFMEMORY_;
    if (!tt_probe_poke_copy(ppszDn, &res, sizeof(res))) { tt_FreeADsMem(res); return E_POINTER_; }
    return S_OK_;
}

static WINAPI HRESULT tt_LdapFirstAttribute(void *hLdap, void *pEntry, void **ppIter, WCHAR **ppszAttr)
{
    (void)hLdap;
    bool want_iter = tt_probe_out_ptr(ppIter);
    if (!tt_probe_out_ptr((void **)ppszAttr)) return E_POINTER_;
    pthread_mutex_lock(&g_ldap_mu);
    const DirEntry *e = lookup_entry_locked(pEntry);
    if (!e || e->attrs.empty()) {
        pthread_mutex_unlock(&g_ldap_mu);
        return S_OK_;
    }
    std::u16string first;
    void *key = nullptr;
    if (!want_iter) {
        first = e->attrs.begin()->second.first;
    } else {
        std::unique_ptr<AdsAttrIter> iter(new (std::nothrow) AdsAttrIter());
        if (!iter || !tt::try_vec_grow(iter->names, e->attrs.size())) {
            pthread_mutex_unlock(&g_ldap_mu);
            return E_OUTOFMEMORY_;
        }
        for (const auto &akv : e->attrs) iter->names.push_back(akv.second.first);
        first = iter->names[0];
        iter->next_idx = 1;
        key = iter.get();
        if (!tt::try_hash_insert_probe(g_attr_iters)) {
            pthread_mutex_unlock(&g_ldap_mu);
            return E_OUTOFMEMORY_;
        }
        g_attr_iters.emplace(key, std::move(iter));
    }
    pthread_mutex_unlock(&g_ldap_mu);
    WCHAR *attr_str = alloc_ads_u16(first);
    if (!attr_str) {
        if (key) {
            pthread_mutex_lock(&g_ldap_mu);
            g_attr_iters.erase(key);
            pthread_mutex_unlock(&g_ldap_mu);
        }
        return E_OUTOFMEMORY_;
    }
    if (want_iter && !tt_probe_poke_copy(ppIter, &key, sizeof(key))) {
        tt_FreeADsStr(attr_str);
        pthread_mutex_lock(&g_ldap_mu);
        g_attr_iters.erase(key);
        pthread_mutex_unlock(&g_ldap_mu);
        return E_POINTER_;
    }
    if (!tt_probe_poke_copy(ppszAttr, &attr_str, sizeof(attr_str))) {
        tt_FreeADsStr(attr_str);
        if (key) {
            void *z = nullptr;
            tt_probe_poke_copy(ppIter, &z, sizeof(z));
            pthread_mutex_lock(&g_ldap_mu);
            g_attr_iters.erase(key);
            pthread_mutex_unlock(&g_ldap_mu);
        }
        return E_POINTER_;
    }
    return S_OK_;
}

static WINAPI HRESULT tt_LdapNextAttribute(void *hLdap, void *pEntry, void *pIter, WCHAR **ppszAttr)
{
    (void)hLdap; (void)pEntry;
    if (!ppszAttr || !tt_mem_writable(ppszAttr, sizeof(*ppszAttr))) return E_POINTER_;
    *ppszAttr = nullptr;
    pthread_mutex_lock(&g_ldap_mu);
    auto it = g_attr_iters.find(pIter);
    if (it == g_attr_iters.end()) {
        pthread_mutex_unlock(&g_ldap_mu);
        return S_OK_;
    }
    if (it->second->next_idx >= it->second->names.size()) {
        g_attr_iters.erase(it);
        pthread_mutex_unlock(&g_ldap_mu);
        return S_OK_;
    }
    std::u16string next = it->second->names[it->second->next_idx++];
    if (it->second->next_idx >= it->second->names.size()) {
        g_attr_iters.erase(it);
    }
    pthread_mutex_unlock(&g_ldap_mu);
    *ppszAttr = alloc_ads_u16(next);
    return S_OK_;
}

static WINAPI void tt_LdapAttributeFree(WCHAR *pszAttr)
{
    if (pszAttr) tt_FreeADsStr(pszAttr);
}

static WINAPI HRESULT tt_LdapGetValues(void *hLdap, void *pEntry, const WCHAR *pszAttr,
                                       WCHAR ***pppszValues, int *pnCount)
{
    (void)hLdap;
    bool want_out = pppszValues && tt_mem_writable(pppszValues, sizeof(*pppszValues));
    if (want_out) *pppszValues = nullptr;
    if (pnCount && tt_mem_writable(pnCount, sizeof(int))) *pnCount = 0;
    std::u16string aname;
    if (!pszAttr || !read_wstr_unbounded(pszAttr, aname)) return E_INVALIDARG_;
    std::u16string aname_lo = u16_lower(aname);
    std::vector<std::u16string> vals;
    pthread_mutex_lock(&g_ldap_mu);
    const DirEntry *e = lookup_entry_locked(pEntry);
    if (e) {
        auto it = e->attrs.find(aname_lo);
        if (it != e->attrs.end() && !try_copy_u16_vec(it->second.second, vals)) {
            pthread_mutex_unlock(&g_ldap_mu);
            return E_OUTOFMEMORY_;
        }
    }
    pthread_mutex_unlock(&g_ldap_mu);
    if (vals.empty()) return S_OK_;
    if (want_out) {
        size_t slots = 0, arr_bytes = 0;
        if (!tt::checked_add(vals.size(), (size_t)1, &slots) ||
            !tt::checked_mul(slots, sizeof(WCHAR *), &arr_bytes) ||
            arr_bytes > UINT32_MAX)
            return E_OUTOFMEMORY_;
        auto **arr = (WCHAR **)tt_AllocADsMem((DWORD)arr_bytes);
        if (!arr) return E_OUTOFMEMORY_;
        for (size_t i = 0; i < vals.size(); i++) {
            arr[i] = alloc_ads_u16(vals[i]);
            if (!arr[i]) {
                for (size_t j = 0; j < i; j++) tt_FreeADsStr(arr[j]);
                tt_FreeADsMem(arr);
                return E_OUTOFMEMORY_;
            }
        }
        arr[vals.size()] = nullptr;
        if (tt_mem_writable(pppszValues, sizeof(*pppszValues))) *pppszValues = arr;
        else {
            for (size_t i = 0; i < vals.size(); i++) tt_FreeADsStr(arr[i]);
            tt_FreeADsMem(arr);
        }
    }
    if (pnCount && tt_mem_writable(pnCount, sizeof(int))) *pnCount = (int)vals.size();
    return S_OK_;
}

static WINAPI void tt_LdapValueFreeLen(BERVAL_ **ppBvals);

static WINAPI HRESULT tt_LdapGetValuesLen(void *hLdap, void *pEntry, const WCHAR *pszAttr,
                                          BERVAL_ ***pppBvals, int *pnCount)
{
    (void)hLdap;
    bool want_out = pppBvals && tt_mem_writable(pppBvals, sizeof(*pppBvals));
    if (want_out) *pppBvals = nullptr;
    if (pnCount && tt_mem_writable(pnCount, sizeof(int))) *pnCount = 0;
    std::u16string aname;
    if (!pszAttr || !read_wstr_unbounded(pszAttr, aname)) return E_INVALIDARG_;
    std::u16string aname_lo = u16_lower(aname);
    std::vector<std::u16string> vals;
    pthread_mutex_lock(&g_ldap_mu);
    const DirEntry *e = lookup_entry_locked(pEntry);
    if (e) {
        auto it = e->attrs.find(aname_lo);
        if (it != e->attrs.end() && !try_copy_u16_vec(it->second.second, vals)) {
            pthread_mutex_unlock(&g_ldap_mu);
            return E_OUTOFMEMORY_;
        }
    }
    pthread_mutex_unlock(&g_ldap_mu);
    if (vals.empty()) return S_OK_;
    if (want_out) {
        size_t slots = 0, arr_bytes = 0;
        if (!tt::checked_add(vals.size(), (size_t)1, &slots) ||
            !tt::checked_mul(slots, sizeof(BERVAL_ *), &arr_bytes) ||
            arr_bytes > UINT32_MAX)
            return E_OUTOFMEMORY_;
        auto **arr = (BERVAL_ **)tt_AllocADsMem((DWORD)arr_bytes);
        if (!arr) return E_OUTOFMEMORY_;
        auto free_partial = [&](size_t n) {
            for (size_t j = 0; j < n; j++) tt_BerBvFree(arr[j]);
            tt_FreeADsMem(arr);
        };
        for (size_t i = 0; i < vals.size(); i++) {
            std::string a = tt_u16_to_ascii(vals[i]);
            size_t bv_bytes = 0;
            if (!tt::checked_add(a.size(), (size_t)1, &bv_bytes) || bv_bytes > UINT32_MAX) {
                free_partial(i);
                return E_OUTOFMEMORY_;
            }
            arr[i] = (BERVAL_ *)tt_AllocADsMem(sizeof(BERVAL_));
            if (!arr[i]) { free_partial(i); return E_OUTOFMEMORY_; }
            arr[i]->bv_len = (ULONG)a.size();
            arr[i]->bv_val = (char *)tt_AllocADsMem((DWORD)bv_bytes);
            if (!arr[i]->bv_val) { free_partial(i + 1); return E_OUTOFMEMORY_; }
            memcpy(arr[i]->bv_val, a.data(), bv_bytes);
        }
        arr[vals.size()] = nullptr;
        if (tt_mem_writable(pppBvals, sizeof(*pppBvals))) *pppBvals = arr;
        else free_partial(vals.size());
    }
    if (pnCount && tt_mem_writable(pnCount, sizeof(int))) *pnCount = (int)vals.size();
    return S_OK_;
}

static WINAPI void tt_LdapValueFree(WCHAR **ppszValues)
{
    if (!ppszValues || !tt_mem_readable(ppszValues, sizeof(void *))) return;
    for (size_t i = 0; tt_mem_readable(ppszValues + i, sizeof(void *)) && ppszValues[i]; i++)
        tt_FreeADsStr(ppszValues[i]);
    tt_FreeADsMem(ppszValues);
}

static WINAPI void tt_LdapValueFreeLen(BERVAL_ **ppBvals)
{
    if (!ppBvals || !tt_mem_readable(ppBvals, sizeof(void *))) return;
    for (size_t i = 0; tt_mem_readable(ppBvals + i, sizeof(void *)) && ppBvals[i]; i++)
        tt_BerBvFree(ppBvals[i]);
    tt_FreeADsMem(ppBvals);
}

static WINAPI void tt_LdapMsgFree(void *res)
{
    if (!res) return;
    pthread_mutex_lock(&g_ldap_mu);
    erase_msg_locked(res);
    pthread_mutex_unlock(&g_ldap_mu);
}

static WINAPI HRESULT tt_LdapReadAttributeFast(void *hLdap, const WCHAR *dn, const WCHAR *attr,
                                               WCHAR ***ppValues, int *pnCount)
{
    auto sp = find_session(hLdap);
    if (!sp) return E_INVALIDARG_;
    bool want_out = ppValues && tt_mem_writable(ppValues, sizeof(*ppValues));
    if (want_out) *ppValues = nullptr;
    if (pnCount && tt_mem_writable(pnCount, sizeof(int))) *pnCount = 0;
    std::u16string d, a;
    if (dn && !read_wstr_unbounded(dn, d)) return E_INVALIDARG_;
    if (!attr || !read_wstr_unbounded(attr, a)) return E_INVALIDARG_;
    std::u16string d_lo = u16_lower(d), a_lo = u16_lower(a);
    std::vector<std::u16string> vals;
    pthread_mutex_lock(&sp->mu);
    auto it = sp->entries.find(d_lo);
    if (it != sp->entries.end()) {
        auto ait = it->second.attrs.find(a_lo);
        if (ait != it->second.attrs.end() && !try_copy_u16_vec(ait->second.second, vals)) {
            pthread_mutex_unlock(&sp->mu);
            return E_OUTOFMEMORY_;
        }
    }
    pthread_mutex_unlock(&sp->mu);
    if (vals.empty()) return E_ADS_PROPERTY_NOT_FOUND_;
    if (want_out) {
        size_t slots = 0, arr_bytes = 0;
        if (!tt::checked_add(vals.size(), (size_t)1, &slots) ||
            !tt::checked_mul(slots, sizeof(WCHAR *), &arr_bytes) ||
            arr_bytes > UINT32_MAX)
            return E_OUTOFMEMORY_;
        auto **arr = (WCHAR **)tt_AllocADsMem((DWORD)arr_bytes);
        if (!arr) return E_OUTOFMEMORY_;
        for (size_t i = 0; i < vals.size(); i++) {
            arr[i] = alloc_ads_u16(vals[i]);
            if (!arr[i]) {
                for (size_t j = 0; j < i; j++) tt_FreeADsStr(arr[j]);
                tt_FreeADsMem(arr);
                return E_OUTOFMEMORY_;
            }
        }
        arr[vals.size()] = nullptr;
        if (tt_mem_writable(ppValues, sizeof(*ppValues))) *ppValues = arr;
        else {
            for (size_t i = 0; i < vals.size(); i++) tt_FreeADsStr(arr[i]);
            tt_FreeADsMem(arr);
        }
    }
    if (pnCount && tt_mem_writable(pnCount, sizeof(int))) *pnCount = (int)vals.size();
    return S_OK_;
}

static WINAPI HRESULT tt_LdapReadAttribute(const WCHAR *szServer, const WCHAR *szDn, const WCHAR *szAttr,
                                           WCHAR ***ppValues, int *pnCount, void *pCreds, DWORD dwPort)
{
    void *h = nullptr;
    HRESULT hr = tt_LdapOpenObject(nullptr, szServer, &h, pCreds, dwPort);
    if (hr != S_OK_) return hr;
    hr = tt_LdapReadAttributeFast(h, szDn, szAttr, ppValues, pnCount);
    tt_LdapCloseObject(h);
    return hr;
}

static WINAPI HRESULT tt_LdapReadAttribute2(const WCHAR *szServer, const WCHAR *szDn, const WCHAR *szAttr,
                                            WCHAR ***ppValues, int *pnCount, void *pCreds, DWORD dwPort,
                                            BOOL fUseGC, DWORD dwFlags)
{
    (void)fUseGC; (void)dwFlags;
    return tt_LdapReadAttribute(szServer, szDn, szAttr, ppValues, pnCount, pCreds, dwPort);
}

static WINAPI HRESULT tt_LdapGetSubSchemaSubEntryPath(const WCHAR *szServer, WCHAR **ppszPath,
                                                      void *pCreds, DWORD dwPort)
{
    (void)szServer; (void)pCreds; (void)dwPort;
    if (!ppszPath || !tt_mem_writable(ppszPath, sizeof(*ppszPath))) return E_POINTER_;
    WCHAR *res = alloc_ads_u16(u"CN=Aggregate,CN=Schema,CN=Configuration,DC=local");
    if (!res) return E_OUTOFMEMORY_;
    if (!tt_probe_poke_copy(ppszPath, &res, sizeof(res))) { tt_FreeADsMem(res); return E_POINTER_; }
    return S_OK_;
}

static WINAPI void tt_LdapInitializeSearchPreferences(ADS_SEARCH_PREF_STATE_ *pPrefs, BOOL fDefault)
{
    if (!pPrefs || !tt_mem_writable(pPrefs, sizeof(ADS_SEARCH_PREF_STATE_))) return;
    memset(pPrefs, 0, sizeof(ADS_SEARCH_PREF_STATE_));
    if (fDefault) {
        pPrefs->dwSearchScope = 2; /* SUBTREE */
        pPrefs->dwChaseReferrals = 0x20; /* EXTERNAL */
        pPrefs->fCacheResults = TRUE;
    }
}

static WINAPI HRESULT tt_ReadPagingSupportedAttr(const WCHAR *szServer, BOOL *pfSupported,
                                                 void *pCreds, DWORD dwPort)
{
    (void)szServer; (void)pCreds; (void)dwPort;
    if (!pfSupported || !tt_mem_writable(pfSupported, sizeof(BOOL))) return E_POINTER_;
    *pfSupported = TRUE;
    return S_OK_;
}

static WINAPI HRESULT tt_ReadSecurityDescriptorControlType(const WCHAR *szServer, DWORD *pdwControlType,
                                                           void *pCreds, DWORD dwPort)
{
    (void)szServer; (void)pCreds; (void)dwPort;
    if (!pdwControlType || !tt_mem_writable(pdwControlType, sizeof(DWORD))) return E_POINTER_;
    *pdwControlType = 1; /* NT Security Descriptor control supported */
    return S_OK_;
}

static WINAPI HRESULT tt_ReadServerSupportsIsADControl(const WCHAR *szServer, BOOL *pfSupported,
                                                       void *pCreds, DWORD dwPort)
{
    (void)szServer; (void)pCreds; (void)dwPort;
    if (!pfSupported || !tt_mem_writable(pfSupported, sizeof(BOOL))) return E_POINTER_;
    *pfSupported = TRUE;
    return S_OK_;
}

static WINAPI HRESULT tt_ReadServerSupportsIsADAMControl(const WCHAR *szServer, BOOL *pfSupported,
                                                         void *pCreds, DWORD dwPort)
{
    (void)szServer; (void)pCreds; (void)dwPort;
    if (!pfSupported || !tt_mem_writable(pfSupported, sizeof(BOOL))) return E_POINTER_;
    *pfSupported = FALSE;
    return S_OK_;
}

/* ==================================================================
 * 7. Stateful Schema Cache & Definitions (23 exports)
 * ================================================================== */

struct SchemaClassInfo_ {
    WCHAR *pszName;
    WCHAR *pszOID;
    WCHAR *pszSuperior;
    DWORD  dwFlags;
    BOOL   fContainer;
};

struct SchemaPropInfo_ {
    WCHAR *pszName;
    WCHAR *pszOID;
    DWORD  dwSyntaxId;
    BOOL   fSingleValued;
};

struct SchemaCacheObj {
    std::atomic<LONG> ref{1};
    std::u16string server;
    struct ClassRec { std::u16string name, oid, sup; bool container; };
    struct PropRec  { std::u16string name, oid; DWORD syntax; bool single; };
    std::vector<ClassRec> classes;
    std::vector<PropRec> props;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;

    SchemaCacheObj() {
        classes = {
            { u"top",                u"2.5.6.0",                 u"",          false },
            { u"container",          u"1.2.840.113556.1.3.23",   u"top",       true  },
            { u"organizationalUnit", u"2.5.6.5",                 u"top",       true  },
            { u"domainDNS",          u"1.2.840.113556.1.5.67",   u"top",       true  },
            { u"user",               u"1.2.840.113556.1.5.9",    u"top",       false },
            { u"group",              u"1.2.840.113556.1.5.8",    u"top",       false },
            { u"computer",           u"1.2.840.113556.1.3.30",   u"user",      false },
        };
        props = {
            { u"cn",                   u"2.5.4.3",                 LDAPTYPE_CASEIGNORESTRING_,    true  },
            { u"ou",                   u"2.5.4.11",                LDAPTYPE_CASEIGNORESTRING_,    true  },
            { u"dc",                   u"0.9.2342.19200300.100.1.25", LDAPTYPE_CASEIGNORESTRING_, true  },
            { u"objectClass",          u"2.5.4.0",                 LDAPTYPE_OID_,                 false },
            { u"distinguishedName",    u"2.5.4.49",                LDAPTYPE_DN_,                  true  },
            { u"sAMAccountName",       u"1.2.840.113556.1.4.221",  LDAPTYPE_CASEIGNORESTRING_,    true  },
            { u"objectSid",            u"1.2.840.113556.1.4.146",  LDAPTYPE_OCTETSTRING_,         true  },
            { u"objectGUID",           u"1.2.840.113556.1.4.2",    LDAPTYPE_OCTETSTRING_,         true  },
            { u"member",               u"2.5.4.31",                LDAPTYPE_DN_,                  false },
            { u"description",          u"2.5.4.13",                LDAPTYPE_CASEIGNORESTRING_,    false },
            { u"whenCreated",          u"1.2.840.113556.1.2.2",    LDAPTYPE_GENERALIZEDTIME_,     true  },
            { u"userAccountControl",   u"1.2.840.113556.1.4.8",    LDAPTYPE_INTEGER_,             true  },
            { u"nTSecurityDescriptor", u"1.2.840.113556.1.2.281",  LDAPTYPE_SECURITY_DESCRIPTOR_, true  },
        };
    }
    ~SchemaCacheObj() { pthread_mutex_destroy(&mu); }
};

static pthread_mutex_t g_schema_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<void *, std::shared_ptr<SchemaCacheObj>> g_schemas;
static std::unordered_map<std::u16string, std::shared_ptr<SchemaCacheObj>> g_schemas_by_server;

static std::shared_ptr<SchemaCacheObj> find_schema(void *h)
{
    pthread_mutex_lock(&g_schema_mu);
    auto it = g_schemas.find(h);
    auto sp = (it != g_schemas.end()) ? it->second : nullptr;
    pthread_mutex_unlock(&g_schema_mu);
    return sp;
}

static std::shared_ptr<SchemaCacheObj> get_or_create_schema(const std::u16string &srv, bool bump_handle_ref = false)
{
    std::u16string key = u16_lower(srv.empty() ? u"localhost" : srv);
    pthread_mutex_lock(&g_schema_mu);
    auto it = g_schemas_by_server.find(key);
    if (it != g_schemas_by_server.end()) {
        auto sp = it->second;
        if (g_schemas.find(sp.get()) == g_schemas.end()) {
            if (!tt::try_hash_insert_probe(g_schemas)) {
                pthread_mutex_unlock(&g_schema_mu);
                return nullptr;
            }
            g_schemas.emplace(sp.get(), sp);
        }
        if (bump_handle_ref) sp->ref.fetch_add(1, std::memory_order_relaxed);
        pthread_mutex_unlock(&g_schema_mu);
        return sp;
    }
    size_t kb = 0, b1 = 0, b2 = 0, total = 0;
    if (!tt::checked_mul(key.size(), sizeof(char16_t), &kb)) {
        pthread_mutex_unlock(&g_schema_mu);
        return nullptr;
    }
    auto sp = tt::try_make_shared<SchemaCacheObj>();
    if (!sp || !tt::try_str_reserve(sp->server, key.size())) {
        pthread_mutex_unlock(&g_schema_mu);
        return nullptr;
    }
    sp->server.assign(key);
    if (!tt::hash_insert_probe_bytes(g_schemas_by_server, &b1, kb) ||
        !tt::hash_insert_probe_bytes(g_schemas, &b2) ||
        !tt::checked_add(b1, b2, &total) ||
        !tt::try_alloc_probe(total)) {
        pthread_mutex_unlock(&g_schema_mu);
        return nullptr;
    }
    g_schemas_by_server.emplace(std::move(key), sp);
    g_schemas.emplace(sp.get(), sp);
    pthread_mutex_unlock(&g_schema_mu);
    return sp;
}

static WINAPI HRESULT tt_SchemaClose(void *hSchema);

static WINAPI HRESULT tt_SchemaOpen(const WCHAR *szServer, void **phSchema, void *pCreds, DWORD dwPort)
{
    (void)pCreds; (void)dwPort;
    if (!tt_probe_out_ptr(phSchema)) return E_POINTER_;
    std::u16string srv;
    if (szServer) read_wstr(szServer, srv);
    auto sp = get_or_create_schema(srv, true);
    if (!sp) return E_OUTOFMEMORY_;
    void *h = sp.get();
    if (!tt_probe_poke_copy(phSchema, &h, sizeof(h))) {
        tt_SchemaClose(h);
        return E_POINTER_;
    }
    return S_OK_;
}

static WINAPI HRESULT tt_SchemaAddRef(void *hSchema)
{
    auto sp = find_schema(hSchema);
    if (!sp) return E_INVALIDARG_;
    sp->ref.fetch_add(1, std::memory_order_relaxed);
    return S_OK_;
}

static WINAPI HRESULT tt_SchemaClose(void *hSchema)
{
    if (!hSchema) return E_INVALIDARG_;
    pthread_mutex_lock(&g_schema_mu);
    auto it = g_schemas.find(hSchema);
    if (it == g_schemas.end()) {
        pthread_mutex_unlock(&g_schema_mu);
        return E_INVALIDARG_;
    }
    if (it->second->ref.fetch_sub(1, std::memory_order_acq_rel) <= 1) {
        g_schemas_by_server.erase(it->second->server);
        g_schemas.erase(it);
    }
    pthread_mutex_unlock(&g_schema_mu);
    return S_OK_;
}

static WINAPI HRESULT tt_SchemaGetObjectCount(void *hSchema, DWORD *pdwClasses, DWORD *pdwProps)
{
    if (!hSchema) { tt_raise_av(0, nullptr); return E_INVALIDARG_; }
    auto sp = find_schema(hSchema);
    if (!sp) return E_INVALIDARG_;
    pthread_mutex_lock(&sp->mu);
    DWORD nc = (DWORD)sp->classes.size();
    DWORD np = (DWORD)sp->props.size();
    pthread_mutex_unlock(&sp->mu);
    if (pdwClasses && tt_mem_writable(pdwClasses, sizeof(DWORD))) *pdwClasses = nc;
    if (pdwProps && tt_mem_writable(pdwProps, sizeof(DWORD))) *pdwProps = np;
    return S_OK_;
}

static void free_schema_class_info(SchemaClassInfo_ *ci)
{
    if (!ci) return;
    if (ci->pszName) tt_FreeADsMem(ci->pszName);
    if (ci->pszOID) tt_FreeADsMem(ci->pszOID);
    if (ci->pszSuperior) tt_FreeADsMem(ci->pszSuperior);
    tt_FreeADsMem(ci);
}

static void free_schema_prop_info(SchemaPropInfo_ *pi)
{
    if (!pi) return;
    if (pi->pszName) tt_FreeADsMem(pi->pszName);
    if (pi->pszOID) tt_FreeADsMem(pi->pszOID);
    tt_FreeADsMem(pi);
}

static WINAPI HRESULT tt_SchemaGetClassInfo(void *hSchema, const WCHAR *szClassName, SchemaClassInfo_ **ppInfo)
{
    SchemaClassInfo_ *zero = nullptr;
    if (!ppInfo || !tt_poke_copy(ppInfo, &zero, sizeof zero)) return E_POINTER_;
    auto sp = find_schema(hSchema);
    std::u16string name;
    if (!sp || !szClassName || !read_wstr(szClassName, name)) return E_INVALIDARG_;
    SchemaCacheObj::ClassRec rec;
    bool found = false;
    pthread_mutex_lock(&sp->mu);
    for (const auto &c : sp->classes) {
        if (u16_ieq(c.name, name)) { rec = c; found = true; break; }
    }
    pthread_mutex_unlock(&sp->mu);
    if (!found) return E_ADS_NO_SUCH_OBJECT_;
    auto *ci = (SchemaClassInfo_ *)tt_AllocADsMem(sizeof(SchemaClassInfo_));
    if (!ci) return E_OUTOFMEMORY_;
    ci->pszName = alloc_ads_u16(rec.name);
    ci->pszOID = alloc_ads_u16(rec.oid);
    ci->pszSuperior = alloc_ads_u16(rec.sup);
    ci->fContainer = rec.container ? TRUE : FALSE;
    if (!tt_poke_copy(ppInfo, &ci, sizeof ci)) {
        free_schema_class_info(ci);
        return E_POINTER_;
    }
    return S_OK_;
}

static WINAPI HRESULT tt_SchemaGetClassInfoByIndex(void *hSchema, DWORD dwIndex, SchemaClassInfo_ **ppInfo)
{
    SchemaClassInfo_ *zero = nullptr;
    if (!ppInfo || !tt_poke_copy(ppInfo, &zero, sizeof zero)) return E_POINTER_;
    auto sp = find_schema(hSchema);
    if (!sp) return E_INVALIDARG_;
    SchemaCacheObj::ClassRec rec;
    pthread_mutex_lock(&sp->mu);
    if (dwIndex >= sp->classes.size()) {
        pthread_mutex_unlock(&sp->mu);
        return E_ADS_NO_SUCH_OBJECT_;
    }
    rec = sp->classes[dwIndex];
    pthread_mutex_unlock(&sp->mu);
    auto *ci = (SchemaClassInfo_ *)tt_AllocADsMem(sizeof(SchemaClassInfo_));
    if (!ci) return E_OUTOFMEMORY_;
    ci->pszName = alloc_ads_u16(rec.name);
    ci->pszOID = alloc_ads_u16(rec.oid);
    ci->pszSuperior = alloc_ads_u16(rec.sup);
    ci->fContainer = rec.container ? TRUE : FALSE;
    if (!tt_poke_copy(ppInfo, &ci, sizeof ci)) {
        free_schema_class_info(ci);
        return E_POINTER_;
    }
    return S_OK_;
}

static WINAPI HRESULT tt_SchemaGetPropertyInfo(void *hSchema, const WCHAR *szPropName, SchemaPropInfo_ **ppInfo)
{
    SchemaPropInfo_ *zero = nullptr;
    if (!ppInfo || !tt_poke_copy(ppInfo, &zero, sizeof zero)) return E_POINTER_;
    auto sp = find_schema(hSchema);
    std::u16string name;
    if (!sp || !szPropName || !read_wstr(szPropName, name)) return E_INVALIDARG_;
    SchemaCacheObj::PropRec rec;
    bool found = false;
    pthread_mutex_lock(&sp->mu);
    for (const auto &p : sp->props) {
        if (u16_ieq(p.name, name)) { rec = p; found = true; break; }
    }
    pthread_mutex_unlock(&sp->mu);
    if (!found) return E_ADS_NO_SUCH_OBJECT_;
    auto *pi = (SchemaPropInfo_ *)tt_AllocADsMem(sizeof(SchemaPropInfo_));
    if (!pi) return E_OUTOFMEMORY_;
    pi->pszName = alloc_ads_u16(rec.name);
    pi->pszOID = alloc_ads_u16(rec.oid);
    pi->dwSyntaxId = rec.syntax;
    pi->fSingleValued = rec.single ? TRUE : FALSE;
    if (!tt_poke_copy(ppInfo, &pi, sizeof pi)) {
        free_schema_prop_info(pi);
        return E_POINTER_;
    }
    return S_OK_;
}

static WINAPI HRESULT tt_SchemaGetPropertyInfoByIndex(void *hSchema, DWORD dwIndex, SchemaPropInfo_ **ppInfo)
{
    SchemaPropInfo_ *zero = nullptr;
    if (!ppInfo || !tt_poke_copy(ppInfo, &zero, sizeof zero)) return E_POINTER_;
    auto sp = find_schema(hSchema);
    if (!sp) return E_INVALIDARG_;
    SchemaCacheObj::PropRec rec;
    pthread_mutex_lock(&sp->mu);
    if (dwIndex >= sp->props.size()) {
        pthread_mutex_unlock(&sp->mu);
        return E_ADS_NO_SUCH_OBJECT_;
    }
    rec = sp->props[dwIndex];
    pthread_mutex_unlock(&sp->mu);
    auto *pi = (SchemaPropInfo_ *)tt_AllocADsMem(sizeof(SchemaPropInfo_));
    if (!pi) return E_OUTOFMEMORY_;
    pi->pszName = alloc_ads_u16(rec.name);
    pi->pszOID = alloc_ads_u16(rec.oid);
    pi->dwSyntaxId = rec.syntax;
    pi->fSingleValued = rec.single ? TRUE : FALSE;
    if (!tt_poke_copy(ppInfo, &pi, sizeof pi)) {
        free_schema_prop_info(pi);
        return E_POINTER_;
    }
    return S_OK_;
}

static WINAPI HRESULT tt_SchemaGetSyntaxOfAttribute(void *hSchema, const WCHAR *szAttr, DWORD *pdwSyntax)
{
    if (!pdwSyntax || !tt_mem_writable(pdwSyntax, sizeof(DWORD))) return E_POINTER_;
    auto sp = find_schema(hSchema);
    std::u16string name;
    if (!sp || !szAttr || !read_wstr(szAttr, name)) return E_INVALIDARG_;
    DWORD syn = 0;
    bool found = false;
    pthread_mutex_lock(&sp->mu);
    for (const auto &p : sp->props) {
        if (u16_ieq(p.name, name)) { syn = p.syntax; found = true; break; }
    }
    pthread_mutex_unlock(&sp->mu);
    DWORD out_syn = found ? syn : syntax_for_attr_name(name);
    if (!tt_poke_copy(pdwSyntax, &out_syn, sizeof out_syn)) return E_POINTER_;
    return S_OK_;
}

static WINAPI HRESULT tt_SchemaIsClassAContainer(void *hSchema, const WCHAR *szClass, BOOL *pfContainer)
{
    if (!hSchema) { tt_raise_av(0, nullptr); return E_INVALIDARG_; }
    BOOL zero = FALSE;
    if (!pfContainer || !tt_poke_copy(pfContainer, &zero, sizeof zero)) return E_POINTER_;
    auto sp = find_schema(hSchema);
    std::u16string name;
    if (!sp || !szClass || !read_wstr(szClass, name)) return E_INVALIDARG_;
    bool found = false, cont = false;
    pthread_mutex_lock(&sp->mu);
    for (const auto &c : sp->classes) {
        if (u16_ieq(c.name, name)) { cont = c.container; found = true; break; }
    }
    pthread_mutex_unlock(&sp->mu);
    if (!found) return E_ADS_NO_SUCH_OBJECT_;
    BOOL out_cont = cont ? TRUE : FALSE;
    if (!tt_poke_copy(pfContainer, &out_cont, sizeof out_cont)) return E_POINTER_;
    return S_OK_;
}

static WINAPI HRESULT tt_SchemaGetStringsFromStringTable(void *hSchema, const DWORD *pdwIds,
                                                         DWORD dwCount, WCHAR ***pppszStrings)
{
    WCHAR **zero = nullptr;
    if (!pppszStrings || !tt_poke_copy(pppszStrings, &zero, sizeof zero)) return E_POINTER_;
    auto sp = find_schema(hSchema);
    if (!sp) return E_INVALIDARG_;
    if (dwCount == 0) return S_OK_;
    size_t ids_bytes = 0, arr_slots = 0, arr_bytes = 0;
    if (!pdwIds || !tt::checked_mul((size_t)dwCount, sizeof(DWORD), &ids_bytes) ||
        !tt_mem_readable(pdwIds, ids_bytes))
        return E_POINTER_;
    if (!tt::checked_add((size_t)dwCount, (size_t)1, &arr_slots) ||
        !tt::checked_mul(arr_slots, sizeof(WCHAR *), &arr_bytes) ||
        arr_bytes > UINT32_MAX)
        return E_OUTOFMEMORY_;
    std::vector<DWORD> ids;
    if (!tt::try_vec_grow(ids, dwCount)) return E_OUTOFMEMORY_;
    ids.resize(dwCount);
    if (!tt_peek_copy(ids.data(), pdwIds, ids_bytes)) return E_POINTER_;
    std::vector<std::u16string> snap;
    if (!tt::try_vec_grow(snap, dwCount)) return E_OUTOFMEMORY_;
    pthread_mutex_lock(&sp->mu);
    for (DWORD id : ids) {
        if (id < sp->props.size()) snap.push_back(sp->props[id].name);
        else if (id - sp->props.size() < sp->classes.size())
            snap.push_back(sp->classes[id - sp->props.size()].name);
        else snap.emplace_back();
    }
    pthread_mutex_unlock(&sp->mu);
    auto **arr = (WCHAR **)tt_AllocADsMem((DWORD)arr_bytes);
    if (!arr) return E_OUTOFMEMORY_;
    for (DWORD i = 0; i < dwCount; i++) {
        arr[i] = alloc_ads_u16(snap[i]);
        if (!arr[i]) {
            for (DWORD j = 0; j < i; j++) tt_FreeADsStr(arr[j]);
            tt_FreeADsMem(arr);
            return E_OUTOFMEMORY_;
        }
    }
    arr[dwCount] = nullptr;
    if (!tt_poke_copy(pppszStrings, &arr, sizeof arr)) {
        for (DWORD j = 0; j < dwCount; j++) tt_FreeADsStr(arr[j]);
        tt_FreeADsMem(arr);
        return E_POINTER_;
    }
    return S_OK_;
}

static WINAPI HRESULT tt_LdapGetSchemaObjectCount(const WCHAR *szServer, DWORD *pdwClasses,
                                                  DWORD *pdwProps, void *pCreds, DWORD dwPort)
{
    void *hs = nullptr;
    HRESULT hr = tt_SchemaOpen(szServer, &hs, pCreds, dwPort);
    if (hr != S_OK_) return hr;
    hr = tt_SchemaGetObjectCount(hs, pdwClasses, pdwProps);
    tt_SchemaClose(hs);
    return hr;
}

static WINAPI HRESULT tt_LdapGetSyntaxOfAttributeOnServer(const WCHAR *szServer, const WCHAR *szAttr,
                                                          DWORD *pdwSyntax, void *pCreds,
                                                          DWORD dwPort, BOOL fForce)
{
    (void)fForce;
    void *hs = nullptr;
    HRESULT hr = tt_SchemaOpen(szServer, &hs, pCreds, dwPort);
    if (hr != S_OK_) return hr;
    hr = tt_SchemaGetSyntaxOfAttribute(hs, szAttr, pdwSyntax);
    tt_SchemaClose(hs);
    return hr;
}

static WINAPI HRESULT tt_LdapIsClassNameValidOnServer(const WCHAR *szServer, const WCHAR *szClass,
                                                      BOOL *pfValid, void *pCreds, DWORD dwPort)
{
    if (!pfValid || !tt_mem_writable(pfValid, sizeof(BOOL))) return E_POINTER_;
    *pfValid = FALSE;
    void *hs = nullptr;
    HRESULT hr = tt_SchemaOpen(szServer, &hs, pCreds, dwPort);
    if (hr != S_OK_) return hr;
    SchemaClassInfo_ *ci = nullptr;
    hr = tt_SchemaGetClassInfo(hs, szClass, &ci);
    if (hr == S_OK_ && ci) {
        *pfValid = TRUE;
        if (ci->pszName) tt_FreeADsStr(ci->pszName);
        if (ci->pszOID) tt_FreeADsStr(ci->pszOID);
        if (ci->pszSuperior) tt_FreeADsStr(ci->pszSuperior);
        tt_FreeADsMem(ci);
    }
    tt_SchemaClose(hs);
    return S_OK_;
}

static WINAPI HRESULT tt_LdapMakeSchemaCacheObsolete(const WCHAR *szServer, void *pCreds, DWORD dwPort)
{
    (void)pCreds; (void)dwPort;
    std::u16string srv;
    if (szServer) read_wstr(szServer, srv);
    std::u16string key = u16_lower(srv.empty() ? u"localhost" : srv);
    pthread_mutex_lock(&g_schema_mu);
    auto it = g_schemas_by_server.find(key);
    if (it != g_schemas_by_server.end()) {
        g_schemas.erase(it->second.get());
        g_schemas_by_server.erase(it);
    }
    pthread_mutex_unlock(&g_schema_mu);
    return S_OK_;
}

/* Custom schema definition APIs */
static WINAPI HRESULT tt_ADsCreateAttributeDefinition(const WCHAR *pszAttrName, const void *pAttrDef)
{
    std::u16string name;
    if (!pszAttrName || !read_wstr(pszAttrName, name) || name.empty() || !pAttrDef)
        return E_INVALIDARG_;
    auto sp = get_or_create_schema(u"localhost");
    if (!sp) return E_OUTOFMEMORY_;
    SchemaCacheObj::PropRec entry{ std::move(name), u"1.2.840.113556.1.4.9999", LDAPTYPE_CASEIGNORESTRING_, false };
    pthread_mutex_lock(&sp->mu);
    for (const auto &p : sp->props) {
        if (u16_ieq(p.name, entry.name)) {
            pthread_mutex_unlock(&sp->mu);
            return E_ADS_OBJECT_EXISTS_;
        }
    }
    if (!tt::try_vec_grow(sp->props, sp->props.size() + 1u)) {
        pthread_mutex_unlock(&sp->mu);
        return E_OUTOFMEMORY_;
    }
    sp->props.push_back(std::move(entry));
    pthread_mutex_unlock(&sp->mu);
    return S_OK_;
}

static WINAPI HRESULT tt_ADsWriteAttributeDefinition(const WCHAR *pszAttrName, const void *pAttrDef)
{
    std::u16string name;
    if (!pszAttrName || !read_wstr(pszAttrName, name) || name.empty() || !pAttrDef)
        return E_INVALIDARG_;
    auto sp = get_or_create_schema(u"localhost");
    if (!sp) return E_OUTOFMEMORY_;
    SchemaCacheObj::PropRec entry{ std::move(name), u"1.2.840.113556.1.4.9999", LDAPTYPE_CASEIGNORESTRING_, false };
    pthread_mutex_lock(&sp->mu);
    for (auto &p : sp->props) {
        if (u16_ieq(p.name, entry.name)) {
            pthread_mutex_unlock(&sp->mu);
            return S_OK_;
        }
    }
    if (!tt::try_vec_grow(sp->props, sp->props.size() + 1u)) {
        pthread_mutex_unlock(&sp->mu);
        return E_OUTOFMEMORY_;
    }
    sp->props.push_back(std::move(entry));
    pthread_mutex_unlock(&sp->mu);
    return S_OK_;
}

static WINAPI HRESULT tt_ADsDeleteAttributeDefinition(const WCHAR *pszAttrName)
{
    std::u16string name;
    if (!pszAttrName || !read_wstr(pszAttrName, name) || name.empty())
        return E_INVALIDARG_;
    auto sp = get_or_create_schema(u"localhost");
    if (!sp) return E_OUTOFMEMORY_;
    pthread_mutex_lock(&sp->mu);
    auto it = std::find_if(sp->props.begin(), sp->props.end(),
                           [&](const auto &p) { return u16_ieq(p.name, name); });
    if (it == sp->props.end()) {
        pthread_mutex_unlock(&sp->mu);
        return E_ADS_NO_SUCH_OBJECT_;
    }
    sp->props.erase(it);
    pthread_mutex_unlock(&sp->mu);
    return S_OK_;
}

static WINAPI HRESULT tt_ADsCreateClassDefinition(const WCHAR *pszClassName, const void *pClassDef)
{
    std::u16string name;
    if (!pszClassName || !read_wstr(pszClassName, name) || name.empty() || !pClassDef)
        return E_INVALIDARG_;
    auto sp = get_or_create_schema(u"localhost");
    if (!sp) return E_OUTOFMEMORY_;
    SchemaCacheObj::ClassRec entry{ std::move(name), u"1.2.840.113556.1.5.9999", u"top", false };
    pthread_mutex_lock(&sp->mu);
    for (const auto &c : sp->classes) {
        if (u16_ieq(c.name, entry.name)) {
            pthread_mutex_unlock(&sp->mu);
            return E_ADS_OBJECT_EXISTS_;
        }
    }
    if (!tt::try_vec_grow(sp->classes, sp->classes.size() + 1u)) {
        pthread_mutex_unlock(&sp->mu);
        return E_OUTOFMEMORY_;
    }
    sp->classes.push_back(std::move(entry));
    pthread_mutex_unlock(&sp->mu);
    return S_OK_;
}

static WINAPI HRESULT tt_ADsWriteClassDefinition(const WCHAR *pszClassName, const void *pClassDef)
{
    std::u16string name;
    if (!pszClassName || !read_wstr(pszClassName, name) || name.empty() || !pClassDef)
        return E_INVALIDARG_;
    auto sp = get_or_create_schema(u"localhost");
    if (!sp) return E_OUTOFMEMORY_;
    SchemaCacheObj::ClassRec entry{ std::move(name), u"1.2.840.113556.1.5.9999", u"top", false };
    pthread_mutex_lock(&sp->mu);
    for (auto &c : sp->classes) {
        if (u16_ieq(c.name, entry.name)) {
            pthread_mutex_unlock(&sp->mu);
            return S_OK_;
        }
    }
    if (!tt::try_vec_grow(sp->classes, sp->classes.size() + 1u)) {
        pthread_mutex_unlock(&sp->mu);
        return E_OUTOFMEMORY_;
    }
    sp->classes.push_back(std::move(entry));
    pthread_mutex_unlock(&sp->mu);
    return S_OK_;
}

static WINAPI HRESULT tt_ADsDeleteClassDefinition(const WCHAR *pszClassName)
{
    std::u16string name;
    if (!pszClassName || !read_wstr(pszClassName, name) || name.empty())
        return E_INVALIDARG_;
    auto sp = get_or_create_schema(u"localhost");
    if (!sp) return E_OUTOFMEMORY_;
    pthread_mutex_lock(&sp->mu);
    auto it = std::find_if(sp->classes.begin(), sp->classes.end(),
                           [&](const auto &c) { return u16_ieq(c.name, name); });
    if (it == sp->classes.end()) {
        pthread_mutex_unlock(&sp->mu);
        return E_ADS_NO_SUCH_OBJECT_;
    }
    sp->classes.erase(it);
    pthread_mutex_unlock(&sp->mu);
    return S_OK_;
}

static HRESULT emit_ads_name_list(const std::vector<std::u16string> &snap,
                                  void **ppDef, DWORD *pdwNumRet)
{
    size_t n1 = 0, arr_bytes = 0;
    WCHAR **names = nullptr;
    if (tt::checked_add(snap.size(), (size_t)1, &n1) &&
        tt::checked_mul(n1, sizeof(WCHAR *), &arr_bytes) &&
        arr_bytes <= UINT32_MAX) {
        names = (WCHAR **)tt_AllocADsMem((DWORD)arr_bytes);
    }
    auto fail_oom = [&]() -> HRESULT {
        void *nil = nullptr;
        DWORD zero = 0;
        if (!tt_poke_copy(ppDef, &nil, sizeof nil) || !tt_poke_copy(pdwNumRet, &zero, sizeof zero))
            return E_POINTER_;
        return E_OUTOFMEMORY_;
    };
    if (!names) return fail_oom();
    DWORD cnt = (DWORD)snap.size();
    for (DWORD i = 0; i < cnt; i++) {
        names[i] = alloc_ads_u16(snap[i]);
        if (!names[i]) {
            for (DWORD j = 0; j < i; j++) tt_FreeADsStr(names[j]);
            tt_FreeADsMem(names);
            return fail_oom();
        }
    }
    names[cnt] = nullptr;
    void *def_ptr = names;
    if (!tt_poke_copy(pdwNumRet, &cnt, sizeof cnt) || !tt_poke_copy(ppDef, &def_ptr, sizeof def_ptr)) {
        DWORD zero = 0;
        (void)tt_poke_copy(pdwNumRet, &zero, sizeof zero);
        for (DWORD j = 0; j < cnt; j++) tt_FreeADsStr(names[j]);
        tt_FreeADsMem(names);
        return E_POINTER_;
    }
    return S_OK_;
}

static WINAPI HRESULT tt_ADsEnumAttributes(const WCHAR *szServer, const WCHAR *szAttr,
                                           void *pCreds, DWORD dwPort,
                                           WCHAR **pAttrNames, DWORD dwNumAttrs,
                                           void **ppAttrDef, DWORD *pdwNumRet,
                                           DWORD dwFlags, void *pReserved1, void *pReserved2)
{
    (void)szAttr; (void)pCreds; (void)dwPort; (void)pAttrNames; (void)dwNumAttrs;
    (void)dwFlags; (void)pReserved1; (void)pReserved2;
    if (!ppAttrDef || !pdwNumRet ||
        !tt_mem_writable(ppAttrDef, sizeof(*ppAttrDef)) ||
        !tt_mem_writable(pdwNumRet, sizeof(DWORD)))
        return E_POINTER_;
    std::u16string srv;
    if (szServer) read_wstr(szServer, srv);
    auto sp = get_or_create_schema(srv);
    if (!sp) return E_OUTOFMEMORY_;
    std::vector<std::u16string> snap;
    pthread_mutex_lock(&sp->mu);
    if (!tt::try_vec_grow(snap, sp->props.size())) {
        pthread_mutex_unlock(&sp->mu);
        return E_OUTOFMEMORY_;
    }
    for (const auto &p : sp->props) {
        std::u16string s;
        if (!tt::try_str_reserve(s, p.name.size())) {
            pthread_mutex_unlock(&sp->mu);
            return E_OUTOFMEMORY_;
        }
        s = p.name;
        snap.push_back(std::move(s));
    }
    pthread_mutex_unlock(&sp->mu);
    return emit_ads_name_list(snap, ppAttrDef, pdwNumRet);
}

static WINAPI HRESULT tt_ADsEnumClasses(WCHAR **pClassNames, DWORD dwNumClasses,
                                        void **ppClassDef, DWORD *pdwNumRet)
{
    (void)pClassNames; (void)dwNumClasses;
    if (!ppClassDef || !pdwNumRet ||
        !tt_mem_writable(ppClassDef, sizeof(*ppClassDef)) ||
        !tt_mem_writable(pdwNumRet, sizeof(DWORD)))
        return E_POINTER_;
    auto sp = get_or_create_schema(u"localhost");
    if (!sp) return E_OUTOFMEMORY_;
    std::vector<std::u16string> snap;
    pthread_mutex_lock(&sp->mu);
    if (!tt::try_vec_grow(snap, sp->classes.size())) {
        pthread_mutex_unlock(&sp->mu);
        return E_OUTOFMEMORY_;
    }
    for (const auto &c : sp->classes) {
        std::u16string s;
        if (!tt::try_str_reserve(s, c.name.size())) {
            pthread_mutex_unlock(&sp->mu);
            return E_OUTOFMEMORY_;
        }
        s = c.name;
        snap.push_back(std::move(s));
    }
    pthread_mutex_unlock(&sp->mu);
    return emit_ads_name_list(snap, ppClassDef, pdwNumRet);
}

/* ==================================================================
 * 8. High-Level ADSI* & ADs* Object / Attribute / Search Layer (35)
 * ================================================================== */

struct AdsiObjectHandle {
    std::shared_ptr<AdsLdpSession> sess;
    std::u16string ads_path;
    std::u16string dn;
    ADS_SEARCH_PREF_STATE_ prefs{};
};

static pthread_mutex_t g_adsi_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<void *, std::unique_ptr<AdsiObjectHandle>> g_adsi_objs;

static AdsiObjectHandle *find_adsi_obj_locked(void *h)
{
    auto it = g_adsi_objs.find(h);
    return (it != g_adsi_objs.end()) ? it->second.get() : nullptr;
}

static std::u16string adsvalue_to_u16(const ADSVALUE_ &v)
{
    switch (v.dwType) {
    case ADSTYPE_DN_STRING_:
    case ADSTYPE_CASE_EXACT_STRING_:
    case ADSTYPE_CASE_IGNORE_STRING_:
    case ADSTYPE_PRINTABLE_STRING_:
    case ADSTYPE_NUMERIC_STRING_:
    case ADSTYPE_OBJECT_CLASS_: {
        std::u16string s;
        if (v.DNString) read_wstr_unbounded(v.DNString, s);
        return s;
    }
    case ADSTYPE_BOOLEAN_:
        return v.Boolean ? u"TRUE" : u"FALSE";
    case ADSTYPE_INTEGER_: {
        char buf[32];
        snprintf(buf, sizeof(buf), "%ld", (long)v.Integer);
        return tt_ascii_to_u16(buf);
    }
    case ADSTYPE_LARGE_INTEGER_: {
        char buf[48];
        snprintf(buf, sizeof(buf), "%lld", (long long)v.LargeInteger);
        return tt_ascii_to_u16(buf);
    }
    case ADSTYPE_OCTET_STRING_:
    case ADSTYPE_NT_SECURITY_DESCRIPTOR_: {
        if (v.OctetString.dwLength &&
            v.OctetString.lpValue && tt_mem_readable(v.OctetString.lpValue, v.OctetString.dwLength))
            return bytes_to_hex_u16(v.OctetString.lpValue, v.OctetString.dwLength);
        return {};
    }
    default:
        return {};
    }
}

struct AdsAttrSnap {
    std::u16string name;
    std::u16string lo;
    DWORD control_code = 0;
    std::vector<std::u16string> vals;
};

static std::vector<AdsAttrSnap> snapshot_ads_attr_info(const ADS_ATTR_INFO_ *attrs, DWORD num_attrs)
{
    std::vector<AdsAttrSnap> out;
    size_t attrs_bytes = 0;
    if (!attrs || !num_attrs ||
        !tt::checked_mul((size_t)num_attrs, sizeof(ADS_ATTR_INFO_), &attrs_bytes) ||
        !tt_mem_readable(attrs, attrs_bytes))
        return out;
    for (DWORD i = 0; i < num_attrs; i++) {
        ADS_ATTR_INFO_ ai{};
        memcpy(&ai, attrs + i, sizeof(ai));
        std::u16string name;
        if (!ai.pszAttrName || !read_wstr_unbounded(ai.pszAttrName, name) || name.empty()) continue;
        AdsAttrSnap snap;
        snap.name = name;
        snap.lo = u16_lower(name);
        snap.control_code = ai.dwControlCode;
        size_t vals_bytes = 0;
        if (ai.pADsValues && ai.dwNumValues &&
            tt::checked_mul((size_t)ai.dwNumValues, sizeof(ADSVALUE_), &vals_bytes) &&
            tt_mem_readable(ai.pADsValues, vals_bytes) &&
            tt::try_vec_grow(snap.vals, ai.dwNumValues)) {
            for (DWORD j = 0; j < ai.dwNumValues; j++) {
                ADSVALUE_ v{};
                memcpy(&v, ai.pADsValues + j, sizeof(v));
                snap.vals.push_back(adsvalue_to_u16(v));
            }
        }
        if (!tt::try_vec_grow(out, out.size() + 1u)) break;
        out.push_back(std::move(snap));
    }
    return out;
}

static bool apply_ads_attr_snap(DirEntry &e, const std::vector<AdsAttrSnap> &snaps, DWORD *modified_out)
{
    DWORD mod_cnt = 0;
    for (const auto &s : snaps) {
        switch (s.control_code) {
        case ADS_ATTR_CLEAR_:
            e.attrs.erase(s.lo);
            mod_cnt++;
            break;
        case ADS_ATTR_APPEND_: {
            auto it = e.attrs.find(s.lo);
            if (it == e.attrs.end()) {
                std::u16string k, cname;
                std::vector<std::u16string> vals;
                if (!tt::try_str_reserve(k, s.lo.size()) ||
                    !tt::try_str_reserve(cname, s.name.size()) ||
                    !try_copy_u16_vec(s.vals, vals))
                    return false;
                k = s.lo;
                cname = s.name;
                if (!tt::try_alloc_probe(sizeof(decltype(e.attrs)::value_type) + sizeof(void *) * 4u + 64u))
                    return false;
                e.attrs.emplace(std::move(k), std::make_pair(std::move(cname), std::move(vals)));
            } else {
                std::u16string cname;
                if (it->second.first.empty()) {
                    if (!tt::try_str_reserve(cname, s.name.size())) return false;
                    cname = s.name;
                }
                std::vector<std::u16string> add;
                if (!try_copy_u16_vec(s.vals, add)) return false;
                size_t need = 0;
                if (__builtin_add_overflow(it->second.second.size(), add.size(), &need) ||
                    !tt::try_vec_grow(it->second.second, need))
                    return false;
                if (it->second.first.empty()) it->second.first = std::move(cname);
                for (auto &v : add) it->second.second.push_back(std::move(v));
            }
            mod_cnt++;
            break;
        }
        case ADS_ATTR_DELETE_: {
            auto it = e.attrs.find(s.lo);
            if (it != e.attrs.end()) {
                for (const auto &rm : s.vals)
                    it->second.second.erase(
                        std::remove_if(it->second.second.begin(), it->second.second.end(),
                                       [&](const std::u16string &x) { return u16_ieq(x, rm); }),
                        it->second.second.end());
                if (it->second.second.empty()) e.attrs.erase(it);
                mod_cnt++;
            }
            break;
        }
        case ADS_ATTR_UPDATE_:
        default: {
            std::u16string cname;
            std::vector<std::u16string> vals;
            if (!tt::try_str_reserve(cname, s.name.size()) || !try_copy_u16_vec(s.vals, vals))
                return false;
            cname = s.name;
            auto it = e.attrs.find(s.lo);
            if (it != e.attrs.end()) {
                it->second.first = std::move(cname);
                it->second.second = std::move(vals);
            } else {
                std::u16string k;
                if (!tt::try_str_reserve(k, s.lo.size())) return false;
                k = s.lo;
                if (!tt::try_alloc_probe(sizeof(decltype(e.attrs)::value_type) + sizeof(void *) * 4u + 64u))
                    return false;
                e.attrs.emplace(std::move(k), std::make_pair(std::move(cname), std::move(vals)));
            }
            mod_cnt++;
            break;
        }
        }
    }
    if (modified_out) *modified_out = mod_cnt;
    return true;
}

static void fill_ads_values_from_strings(const std::u16string &attr_name,
                                         const std::vector<std::u16string> &vals,
                                         DWORD &ads_type_out,
                                         ADSVALUE_ *&arr_out,
                                         DWORD &cnt_out)
{
    DWORD syn = syntax_for_attr_name(attr_name);
    ads_type_out = tt_MapLDAPTypeToADSType(syn);
    cnt_out = (DWORD)vals.size();
    if (vals.empty()) { arr_out = nullptr; return; }
    arr_out = (ADSVALUE_ *)tt_AllocADsMem(cnt_out * (DWORD)sizeof(ADSVALUE_));
    if (!arr_out) { cnt_out = 0; return; }
    for (DWORD i = 0; i < cnt_out; i++) {
        arr_out[i].dwType = ads_type_out;
        if (ads_type_out == ADSTYPE_INTEGER_)
            arr_out[i].Integer = (LONG)strtol(tt_u16_to_ascii(vals[i]).c_str(), nullptr, 10);
        else if (ads_type_out == ADSTYPE_LARGE_INTEGER_)
            arr_out[i].LargeInteger = strtoll(tt_u16_to_ascii(vals[i]).c_str(), nullptr, 10);
        else if (ads_type_out == ADSTYPE_BOOLEAN_)
            arr_out[i].Boolean = u16_ieq(vals[i], u"TRUE") ? 1u : 0u;
        else if (ads_type_out == ADSTYPE_OCTET_STRING_ || ads_type_out == ADSTYPE_NT_SECURITY_DESCRIPTOR_) {
            std::string a = tt_u16_to_ascii(vals[i]);
            arr_out[i].OctetString.dwLength = (DWORD)a.size();
            arr_out[i].OctetString.lpValue = (BYTE *)tt_AllocADsMem((DWORD)(a.size() + 1));
            if (arr_out[i].OctetString.lpValue) memcpy(arr_out[i].OctetString.lpValue, a.data(), a.size());
        } else {
            arr_out[i].CaseIgnoreString = alloc_ads_u16(vals[i]);
        }
    }
}

static WINAPI HRESULT tt_ADSIOpenDSObject(const WCHAR *pszDNName, const WCHAR *pszUserName,
                                          const WCHAR *pszPassword, DWORD dwReserved, void **phDSObject)
{
    (void)pszUserName; (void)pszPassword; (void)dwReserved;
    if (!tt_probe_out_ptr(phDSObject)) return E_POINTER_;
    std::u16string path;
    if (!pszDNName || !read_wstr(pszDNName, path) || path.empty()) return E_ADS_BAD_PATHNAME_;

    std::u16string prov, srv, dn;
    DWORD port = 389;
    if (!split_ads_path(path, prov, srv, port, dn)) {
        /* Allow raw DN as well */
        dn = path;
    }

    std::unique_ptr<AdsiObjectHandle> obj(new (std::nothrow) AdsiObjectHandle());
    if (!obj) return E_OUTOFMEMORY_;
    obj->sess = tt::try_make_shared<AdsLdpSession>();
    if (!obj->sess) return E_OUTOFMEMORY_;
    obj->sess->server = srv.empty() ? local_computer_dns() : srv;
    obj->sess->port = port;
    obj->ads_path = path;
    obj->dn = dn;
    tt_LdapInitializeSearchPreferences(&obj->prefs, TRUE);

    /* Ensure the target DN exists as a container if opened */
    std::u16string dlo = u16_lower(dn);
    if (!obj->sess->entries.count(dlo)) {
        DirEntry e;
        e.dn = dn;
        e.attrs[u"distinguishedname"] = { u"distinguishedName", { dn } };
        e.attrs[u"objectclass"] = { u"objectClass", { u"top", u"container" } };
        obj->sess->entries[dlo] = std::move(e);
    }

    void *key = obj.get();
    pthread_mutex_lock(&g_adsi_mu);
    if (!tt::try_hash_insert_probe(g_adsi_objs)) {
        pthread_mutex_unlock(&g_adsi_mu);
        return E_OUTOFMEMORY_;
    }
    g_adsi_objs.emplace(key, std::move(obj));
    pthread_mutex_unlock(&g_adsi_mu);
    if (!tt_probe_poke_copy(phDSObject, &key, sizeof(key))) {
        pthread_mutex_lock(&g_adsi_mu);
        g_adsi_objs.erase(key);
        pthread_mutex_unlock(&g_adsi_mu);
        return E_POINTER_;
    }
    return S_OK_;
}

static WINAPI HRESULT tt_ADSICloseDSObject(void *hDSObject)
{
    if (!hDSObject) return E_INVALIDARG_;
    pthread_mutex_lock(&g_adsi_mu);
    size_t erased = g_adsi_objs.erase(hDSObject);
    pthread_mutex_unlock(&g_adsi_mu);
    return erased ? S_OK_ : E_INVALIDARG_;
}

static WINAPI HRESULT tt_ADSICreateDSObject(void *hDSObject, const WCHAR *pszRDNName,
                                            ADS_ATTR_INFO_ *pAttributeEntries, DWORD dwNumAttributes)
{
    std::u16string rdn;
    if (!pszRDNName || !read_wstr(pszRDNName, rdn) || rdn.empty()) return E_INVALIDARG_;
    std::u16string base;
    pthread_mutex_lock(&g_adsi_mu);
    auto *o = find_adsi_obj_locked(hDSObject);
    auto sess = o ? o->sess : nullptr;
    if (o) {
        if (!tt::try_str_reserve(base, o->dn.size())) {
            pthread_mutex_unlock(&g_adsi_mu);
            return E_OUTOFMEMORY_;
        }
        base = o->dn;
    }
    pthread_mutex_unlock(&g_adsi_mu);
    if (!sess) return E_INVALIDARG_;

    std::u16string full_dn = base.empty() ? rdn : (rdn + u"," + base);
    std::u16string lo = u16_lower(full_dn);
    auto snaps = snapshot_ads_attr_info(pAttributeEntries, dwNumAttributes);
    DirEntry e;
    e.dn = full_dn;
    e.attrs[u"distinguishedname"] = { u"distinguishedName", { full_dn } };
    size_t eq = rdn.find(u'=');
    if (eq != std::u16string::npos)
        e.attrs[u16_lower(rdn.substr(0, eq))] = { rdn.substr(0, eq), { rdn.substr(eq + 1) } };
    if (!apply_ads_attr_snap(e, snaps, nullptr)) return E_OUTOFMEMORY_;
    if (!e.attrs.count(u"objectclass"))
        e.attrs[u"objectclass"] = { u"objectClass", { u"top" } };
    pthread_mutex_lock(&sess->mu);
    if (sess->entries.count(lo)) {
        pthread_mutex_unlock(&sess->mu);
        return E_ADS_OBJECT_EXISTS_;
    }
    if (!tt::try_alloc_probe(sizeof(decltype(sess->entries)::value_type) + sizeof(void *) * 4u + 64u)) {
        pthread_mutex_unlock(&sess->mu);
        return E_OUTOFMEMORY_;
    }
    sess->entries.emplace(std::move(lo), std::move(e));
    pthread_mutex_unlock(&sess->mu);
    return S_OK_;
}

static WINAPI HRESULT tt_ADSIDeleteDSObject(void *hDSObject, const WCHAR *pszRDNName)
{
    std::u16string rdn;
    if (!pszRDNName || !read_wstr(pszRDNName, rdn) || rdn.empty()) return E_INVALIDARG_;
    std::u16string base;
    pthread_mutex_lock(&g_adsi_mu);
    auto *o = find_adsi_obj_locked(hDSObject);
    auto sess = o ? o->sess : nullptr;
    if (o) {
        if (!tt::try_str_reserve(base, o->dn.size())) {
            pthread_mutex_unlock(&g_adsi_mu);
            return E_OUTOFMEMORY_;
        }
        base = o->dn;
    }
    pthread_mutex_unlock(&g_adsi_mu);
    if (!sess) return E_INVALIDARG_;
    std::u16string full_dn = base.empty() ? rdn : (rdn + u"," + base);
    std::u16string full_lo = u16_lower(full_dn);
    pthread_mutex_lock(&sess->mu);
    size_t erased = sess->entries.erase(full_lo);
    pthread_mutex_unlock(&sess->mu);
    return erased ? S_OK_ : E_ADS_NO_SUCH_OBJECT_;
}

static WINAPI HRESULT tt_ADSIModifyRdn(void *hDSObject, const WCHAR *pszOldRdn, const WCHAR *pszNewRdn)
{
    std::u16string old_r, new_r;
    if (!pszOldRdn || !read_wstr(pszOldRdn, old_r) ||
        !pszNewRdn || !read_wstr(pszNewRdn, new_r))
        return E_INVALIDARG_;
    std::u16string base;
    pthread_mutex_lock(&g_adsi_mu);
    auto *o = find_adsi_obj_locked(hDSObject);
    auto sess = o ? o->sess : nullptr;
    if (o) {
        if (!tt::try_str_reserve(base, o->dn.size())) {
            pthread_mutex_unlock(&g_adsi_mu);
            return E_OUTOFMEMORY_;
        }
        base = o->dn;
    }
    pthread_mutex_unlock(&g_adsi_mu);
    if (!sess) return E_INVALIDARG_;
    std::u16string old_dn = base.empty() ? old_r : (old_r + u"," + base);
    std::u16string new_dn = base.empty() ? new_r : (new_r + u"," + base);
    std::u16string old_lo = u16_lower(old_dn), new_lo = u16_lower(new_dn);
    std::u16string dn_key = u"distinguishedname", dn_cname = u"distinguishedName";
    std::vector<std::u16string> dn_vals{ new_dn };
    pthread_mutex_lock(&sess->mu);
    auto it = sess->entries.find(old_lo);
    if (it == sess->entries.end()) {
        pthread_mutex_unlock(&sess->mu);
        return E_ADS_NO_SUCH_OBJECT_;
    }
    auto dn_it = it->second.attrs.find(dn_key);
    if (dn_it == it->second.attrs.end() &&
        !tt::try_alloc_probe(sizeof(decltype(it->second.attrs)::value_type) + sizeof(void *) * 4u + 64u)) {
        pthread_mutex_unlock(&sess->mu);
        return E_OUTOFMEMORY_;
    }
    it->second.dn = std::move(new_dn);
    if (dn_it != it->second.attrs.end())
        dn_it->second = { std::move(dn_cname), std::move(dn_vals) };
    else
        it->second.attrs.emplace(std::move(dn_key), std::make_pair(std::move(dn_cname), std::move(dn_vals)));
    if (old_lo != new_lo) {
        sess->entries.erase(new_lo);
        auto nh = sess->entries.extract(it);
        nh.key() = std::move(new_lo);
        sess->entries.insert(std::move(nh));
    }
    pthread_mutex_unlock(&sess->mu);
    return S_OK_;
}

static WINAPI HRESULT tt_ADSIGetObjectAttributes(void *hDSObject, WCHAR **pAttributeNames,
                                                 DWORD dwNumberAttributes,
                                                 ADS_ATTR_INFO_ **ppAttributeEntries,
                                                 DWORD *pdwNumAttributesReturned)
{
    if (!ppAttributeEntries || !pdwNumAttributesReturned ||
        !tt_mem_writable(ppAttributeEntries, sizeof(*ppAttributeEntries)) ||
        !tt_mem_writable(pdwNumAttributesReturned, sizeof(DWORD)))
        return E_POINTER_;
    *ppAttributeEntries = nullptr;
    *pdwNumAttributesReturned = 0;

    std::u16string dn;
    pthread_mutex_lock(&g_adsi_mu);
    auto *o = find_adsi_obj_locked(hDSObject);
    auto sess = o ? o->sess : nullptr;
    if (o) {
        if (!tt::try_str_reserve(dn, o->dn.size())) {
            pthread_mutex_unlock(&g_adsi_mu);
            return E_OUTOFMEMORY_;
        }
        dn = o->dn;
    }
    pthread_mutex_unlock(&g_adsi_mu);
    if (!sess) return E_INVALIDARG_;

    std::set<std::u16string> want;
    if (pAttributeNames && dwNumberAttributes != (DWORD)-1 && dwNumberAttributes > 0) {
        size_t bytes = 0;
        if (__builtin_mul_overflow((size_t)dwNumberAttributes, sizeof(WCHAR *), &bytes) ||
            !tt_mem_readable(pAttributeNames, bytes))
            return E_POINTER_;
        for (DWORD i = 0; i < dwNumberAttributes; i++) {
            WCHAR *nm = pAttributeNames[i];
            if (!nm) continue;
            std::u16string a;
            if (!read_wstr(nm, a)) return E_POINTER_;
            want.insert(u16_lower(a));
        }
    }

    std::u16string dn_lo = u16_lower(dn);
    std::vector<std::pair<std::u16string, std::vector<std::u16string>>> found;
    pthread_mutex_lock(&sess->mu);
    auto it = sess->entries.find(dn_lo);
    if (it != sess->entries.end()) {
        for (const auto &akv : it->second.attrs) {
            if (!want.empty() && want.find(akv.first) == want.end()) continue;
            std::u16string cname;
            std::vector<std::u16string> vals;
            if (!tt::try_str_reserve(cname, akv.second.first.size()) ||
                !try_copy_u16_vec(akv.second.second, vals) ||
                !tt::try_vec_grow(found, found.size() + 1u)) {
                pthread_mutex_unlock(&sess->mu);
                return E_OUTOFMEMORY_;
            }
            cname = akv.second.first;
            found.emplace_back(std::move(cname), std::move(vals));
        }
    }
    pthread_mutex_unlock(&sess->mu);

    if (found.empty()) return S_OK_;
    auto *out = (ADS_ATTR_INFO_ *)tt_AllocADsMem((DWORD)(found.size() * sizeof(ADS_ATTR_INFO_)));
    if (!out) return E_OUTOFMEMORY_;
    for (size_t i = 0; i < found.size(); i++) {
        out[i].pszAttrName = alloc_ads_u16(found[i].first);
        out[i].dwControlCode = ADS_ATTR_UPDATE_;
        fill_ads_values_from_strings(found[i].first, found[i].second,
                                     out[i].dwADsType, out[i].pADsValues, out[i].dwNumValues);
    }
    *ppAttributeEntries = out;
    *pdwNumAttributesReturned = (DWORD)found.size();
    return S_OK_;
}

static WINAPI HRESULT tt_ADSISetObjectAttributes(void *hDSObject, const ADS_ATTR_INFO_ *pAttributeEntries,
                                                 DWORD dwNumAttributes, DWORD *pdwNumAttributesModified)
{
    if (pdwNumAttributesModified && tt_mem_writable(pdwNumAttributesModified, sizeof(DWORD)))
        *pdwNumAttributesModified = 0;
    pthread_mutex_lock(&g_adsi_mu);
    auto *o = find_adsi_obj_locked(hDSObject);
    auto sess = o ? o->sess : nullptr;
    std::u16string dn;
    if (o) {
        if (!tt::try_str_reserve(dn, o->dn.size())) {
            pthread_mutex_unlock(&g_adsi_mu);
            return E_OUTOFMEMORY_;
        }
        dn = o->dn;
    }
    pthread_mutex_unlock(&g_adsi_mu);
    if (!sess) return E_INVALIDARG_;

    DWORD mod = 0;
    auto snaps = snapshot_ads_attr_info(pAttributeEntries, dwNumAttributes);
    std::u16string dn_lo = u16_lower(dn);
    pthread_mutex_lock(&sess->mu);
    auto it = sess->entries.find(dn_lo);
    if (it == sess->entries.end()) {
        pthread_mutex_unlock(&sess->mu);
        return E_ADS_NO_SUCH_OBJECT_;
    }
    if (!apply_ads_attr_snap(it->second, snaps, &mod)) {
        pthread_mutex_unlock(&sess->mu);
        return E_OUTOFMEMORY_;
    }
    pthread_mutex_unlock(&sess->mu);
    if (pdwNumAttributesModified && tt_mem_writable(pdwNumAttributesModified, sizeof(DWORD)))
        *pdwNumAttributesModified = mod;
    return S_OK_;
}

static std::vector<ADS_SEARCHPREF_INFO_> snapshot_search_prefs(ADS_SEARCHPREF_INFO_ *pSearchPrefs, DWORD dwNumPrefs)
{
    std::vector<ADS_SEARCHPREF_INFO_> out;
    if (!pSearchPrefs || !dwNumPrefs) return out;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)dwNumPrefs, sizeof(ADS_SEARCHPREF_INFO_), &bytes) ||
        !tt_mem_readable(pSearchPrefs, bytes) || !tt_mem_writable(pSearchPrefs, bytes))
        return out;
    if (!tt::try_vec_grow(out, (size_t)dwNumPrefs)) return out;
    out.resize((size_t)dwNumPrefs);
    if (!tt_probe_peek_copy(out.data(), pSearchPrefs, bytes)) out.clear();
    return out;
}

static void apply_search_prefs_snap(ADS_SEARCH_PREF_STATE_ &prefs, const std::vector<ADS_SEARCHPREF_INFO_> &snaps)
{
    for (const auto &sp : snaps) {
        switch (sp.dwSearchPref) {
        case 0 /* ASYNCHRONOUS */:    prefs.fAsynchronous = (sp.vValue.Boolean != 0); break;
        case 1 /* DEREF_ALIASES */:   prefs.fDerefAliases = (sp.vValue.Integer != 0); break;
        case 2 /* SIZE_LIMIT */:      prefs.dwSizeLimit = (DWORD)sp.vValue.Integer; break;
        case 3 /* TIME_LIMIT */:      prefs.dwTimeLimit = (DWORD)sp.vValue.Integer; break;
        case 4 /* ATTRIBTYPES_ONLY */:prefs.fAttrTypesOnly = (sp.vValue.Boolean != 0); break;
        case 5 /* SEARCH_SCOPE */:    prefs.dwSearchScope = (DWORD)sp.vValue.Integer; break;
        case 7 /* PAGESIZE */:        prefs.dwPageSize = (DWORD)sp.vValue.Integer; break;
        case 9 /* CHASE_REFERRALS */: prefs.dwChaseReferrals = (DWORD)sp.vValue.Integer; break;
        case 11 /* CACHE_RESULTS */:  prefs.fCacheResults = (sp.vValue.Boolean != 0); break;
        case 14 /* TOMBSTONE */:      prefs.fTombstone = (sp.vValue.Boolean != 0); break;
        default: break;
        }
    }
}

static void write_search_prefs_ok(ADS_SEARCHPREF_INFO_ *pSearchPrefs, size_t n)
{
    DWORD ok = 0 /* ADS_STATUS_S_OK */;
    for (size_t i = 0; i < n; i++)
        tt_poke(&pSearchPrefs[i].dwStatus, ok);
}

static WINAPI HRESULT tt_ADSISetSearchPreference(void *hDSObject, ADS_SEARCHPREF_INFO_ *pSearchPrefs, DWORD dwNumPrefs)
{
    auto snaps = snapshot_search_prefs(pSearchPrefs, dwNumPrefs);
    pthread_mutex_lock(&g_adsi_mu);
    auto *o = find_adsi_obj_locked(hDSObject);
    if (!o) {
        pthread_mutex_unlock(&g_adsi_mu);
        return E_INVALIDARG_;
    }
    apply_search_prefs_snap(o->prefs, snaps);
    pthread_mutex_unlock(&g_adsi_mu);
    write_search_prefs_ok(pSearchPrefs, snaps.size());
    return S_OK_;
}

static WINAPI HRESULT tt_ADSIExecuteSearch(void *hDSObject, const WCHAR *pszSearchFilter,
                                           WCHAR **pAttributeNames, DWORD dwNumberAttributes,
                                           void **phSearchResult)
{
    if (!hDSObject) { tt_raise_av(0, nullptr); return E_INVALIDARG_; }
    if (!tt_probe_out_ptr(phSearchResult)) return E_POINTER_;
    pthread_mutex_lock(&g_adsi_mu);
    auto *o = find_adsi_obj_locked(hDSObject);
    auto sess = o ? o->sess : nullptr;
    std::u16string base = o ? o->dn : std::u16string{};
    ADS_SEARCH_PREF_STATE_ prefs = o ? o->prefs : ADS_SEARCH_PREF_STATE_{};
    pthread_mutex_unlock(&g_adsi_mu);
    if (!sess) return E_INVALIDARG_;

    std::u16string filt;
    if (pszSearchFilter) read_wstr(pszSearchFilter, filt);

    std::vector<WCHAR *> attr_ptrs;
    if (pAttributeNames && dwNumberAttributes != (DWORD)-1) {
        if (dwNumberAttributes > 0) {
            size_t bytes = 0;
            if (__builtin_mul_overflow((size_t)dwNumberAttributes, sizeof(WCHAR *), &bytes) ||
                !tt_mem_readable(pAttributeNames, bytes))
                return E_POINTER_;
            for (DWORD i = 0; i < dwNumberAttributes; i++) {
                WCHAR *nm = pAttributeNames[i];
                if (!nm) continue;
                std::u16string tmp;
                if (!read_wstr(nm, tmp)) return E_POINTER_;
                attr_ptrs.push_back(nm);
            }
        }
        attr_ptrs.push_back(nullptr);
    }

    std::unique_ptr<AdsSearchHandle> sh(new (std::nothrow) AdsSearchHandle());
    if (!sh) return E_OUTOFMEMORY_;
    sh->ld = sess;
    sh->prefs = prefs;
    if (!run_session_search(*sess, base, prefs.dwSearchScope, filt,
                            attr_ptrs.empty() ? nullptr : attr_ptrs.data(),
                            prefs.fAttrTypesOnly ? 1u : 0u, sh->rows))
        return E_OUTOFMEMORY_;
    if (prefs.dwSizeLimit && sh->rows.size() > prefs.dwSizeLimit) sh->rows.resize(prefs.dwSizeLimit);
    void *key = sh.get();
    pthread_mutex_lock(&g_ldap_mu);
    if (!tt::try_hash_insert_probe(g_searches)) {
        pthread_mutex_unlock(&g_ldap_mu);
        return E_OUTOFMEMORY_;
    }
    g_searches.emplace(key, std::move(sh));
    pthread_mutex_unlock(&g_ldap_mu);
    if (!tt_probe_poke_copy(phSearchResult, &key, sizeof(key))) {
        pthread_mutex_lock(&g_ldap_mu);
        g_searches.erase(key);
        pthread_mutex_unlock(&g_ldap_mu);
        return E_POINTER_;
    }
    return S_OK_;
}

static WINAPI HRESULT tt_ADsCloseSearchHandle(void *hSearchHandle)
{
    if (!hSearchHandle) return E_INVALIDARG_;
    pthread_mutex_lock(&g_ldap_mu);
    size_t erased = g_searches.erase(hSearchHandle);
    pthread_mutex_unlock(&g_ldap_mu);
    return erased ? S_OK_ : E_INVALIDARG_;
}

static WINAPI HRESULT tt_ADsAbandonSearch(void *hSearchHandle)
{
    if (!hSearchHandle) return E_INVALIDARG_;
    pthread_mutex_lock(&g_ldap_mu);
    auto it = g_searches.find(hSearchHandle);
    if (it == g_searches.end()) {
        pthread_mutex_unlock(&g_ldap_mu);
        return E_INVALIDARG_;
    }
    it->second->rows.clear();
    it->second->cur_row = -1;
    pthread_mutex_unlock(&g_ldap_mu);
    return S_OK_;
}

static bool ads_load_col_names_locked(AdsSearchHandle &sh, size_t row_idx)
{
    const auto &attrs = sh.rows[row_idx].attrs;
    std::vector<std::u16string> names;
    if (!tt::try_vec_grow(names, attrs.size())) return false;
    for (const auto &akv : attrs) {
        std::u16string s;
        if (!tt::try_str_reserve(s, akv.second.first.size())) return false;
        s.assign(akv.second.first);
        names.push_back(std::move(s));
    }
    sh.col_names.swap(names);
    return true;
}

static WINAPI HRESULT tt_ADsGetFirstRow(void *hSearchHandle, void *pReserved)
{
    (void)pReserved;
    if (!hSearchHandle) return E_INVALIDARG_;
    pthread_mutex_lock(&g_ldap_mu);
    auto it = g_searches.find(hSearchHandle);
    if (it == g_searches.end()) {
        pthread_mutex_unlock(&g_ldap_mu);
        return E_INVALIDARG_;
    }
    auto &sh = *it->second;
    if (sh.rows.empty()) {
        sh.cur_row = -1;
        pthread_mutex_unlock(&g_ldap_mu);
        return S_ADS_NOMORE_ROWS_;
    }
    if (!ads_load_col_names_locked(sh, 0)) {
        pthread_mutex_unlock(&g_ldap_mu);
        return E_OUTOFMEMORY_;
    }
    sh.cur_row = 0;
    sh.col_idx = 0;
    pthread_mutex_unlock(&g_ldap_mu);
    return S_OK_;
}

static WINAPI HRESULT tt_ADsGetNextRow(void *hSearchHandle, void *pReserved)
{
    (void)pReserved;
    if (!hSearchHandle) return E_INVALIDARG_;
    pthread_mutex_lock(&g_ldap_mu);
    auto it = g_searches.find(hSearchHandle);
    if (it == g_searches.end()) {
        pthread_mutex_unlock(&g_ldap_mu);
        return E_INVALIDARG_;
    }
    auto &sh = *it->second;
    int64_t next = sh.cur_row + 1;
    if (next < 0 || (size_t)next >= sh.rows.size()) {
        pthread_mutex_unlock(&g_ldap_mu);
        return S_ADS_NOMORE_ROWS_;
    }
    if (!ads_load_col_names_locked(sh, (size_t)next)) {
        pthread_mutex_unlock(&g_ldap_mu);
        return E_OUTOFMEMORY_;
    }
    sh.cur_row = next;
    sh.col_idx = 0;
    pthread_mutex_unlock(&g_ldap_mu);
    return S_OK_;
}

static WINAPI HRESULT tt_ADsGetPreviousRow(void *hSearchHandle, void *pReserved)
{
    (void)pReserved;
    if (!hSearchHandle) return E_INVALIDARG_;
    pthread_mutex_lock(&g_ldap_mu);
    auto it = g_searches.find(hSearchHandle);
    if (it == g_searches.end()) {
        pthread_mutex_unlock(&g_ldap_mu);
        return E_INVALIDARG_;
    }
    auto &sh = *it->second;
    if (sh.cur_row <= 0 || (size_t)sh.cur_row > sh.rows.size()) {
        pthread_mutex_unlock(&g_ldap_mu);
        return S_ADS_NOMORE_ROWS_;
    }
    if (!ads_load_col_names_locked(sh, (size_t)(sh.cur_row - 1))) {
        pthread_mutex_unlock(&g_ldap_mu);
        return E_OUTOFMEMORY_;
    }
    sh.cur_row--;
    sh.col_idx = 0;
    pthread_mutex_unlock(&g_ldap_mu);
    return S_OK_;
}

static WINAPI HRESULT tt_ADsGetNextColumnName(void *hSearchHandle, WCHAR **ppszColumnName)
{
    if (!ppszColumnName || !tt_mem_writable(ppszColumnName, sizeof(*ppszColumnName))) return E_POINTER_;
    *ppszColumnName = nullptr;
    pthread_mutex_lock(&g_ldap_mu);
    auto it = g_searches.find(hSearchHandle);
    if (it == g_searches.end()) {
        pthread_mutex_unlock(&g_ldap_mu);
        return E_INVALIDARG_;
    }
    auto &sh = *it->second;
    if (sh.cur_row < 0 || sh.col_idx >= sh.col_names.size()) {
        pthread_mutex_unlock(&g_ldap_mu);
        return S_ADS_NOMORE_COLUMNS_;
    }
    std::u16string cname = sh.col_names[sh.col_idx++];
    pthread_mutex_unlock(&g_ldap_mu);
    WCHAR *res = alloc_ads_u16(cname);
    if (!res) return E_OUTOFMEMORY_;
    if (!tt_probe_poke_copy(ppszColumnName, &res, sizeof(res))) { tt_FreeADsMem(res); return E_POINTER_; }
    return S_OK_;
}

static WINAPI HRESULT tt_ADsGetColumn(void *hSearchHandle, const WCHAR *szColumnName,
                                      void *pCreds, DWORD dwPort, ADS_SEARCH_COLUMN_ *pColumn)
{
    (void)pCreds; (void)dwPort;
    if (!pColumn || !tt_mem_writable(pColumn, sizeof(ADS_SEARCH_COLUMN_))) return E_POINTER_;
    memset(pColumn, 0, sizeof(ADS_SEARCH_COLUMN_));
    std::u16string cname;
    if (!szColumnName || !read_wstr(szColumnName, cname)) return E_INVALIDARG_;

    std::u16string cname_lo = u16_lower(cname);
    std::u16string canonical;
    std::vector<std::u16string> vals;
    bool found = false;
    pthread_mutex_lock(&g_ldap_mu);
    auto it = g_searches.find(hSearchHandle);
    if (it != g_searches.end() && it->second->cur_row >= 0 &&
        (size_t)it->second->cur_row < it->second->rows.size()) {
        const auto &row = it->second->rows[(size_t)it->second->cur_row];
        auto ait = row.attrs.find(cname_lo);
        if (ait != row.attrs.end()) {
            if (!tt::try_str_reserve(canonical, ait->second.first.size()) ||
                !try_copy_u16_vec(ait->second.second, vals)) {
                pthread_mutex_unlock(&g_ldap_mu);
                return E_OUTOFMEMORY_;
            }
            canonical = ait->second.first;
            found = true;
        }
    }
    pthread_mutex_unlock(&g_ldap_mu);
    if (!found) return E_ADS_COLUMN_NOT_SET_;

    pColumn->pszAttrName = alloc_ads_u16(canonical);
    fill_ads_values_from_strings(canonical, vals, pColumn->dwADsType, pColumn->pADsValues, pColumn->dwNumValues);
    return S_OK_;
}

static WINAPI HRESULT tt_ADsFreeColumn(ADS_SEARCH_COLUMN_ *pColumn)
{
    if (!pColumn || !tt_mem_writable(pColumn, sizeof(ADS_SEARCH_COLUMN_))) return E_POINTER_;
    if (pColumn->pszAttrName) tt_FreeADsStr(pColumn->pszAttrName);
    if (pColumn->pADsValues) tt_AdsTypeFreeAdsObjects(pColumn->pADsValues, pColumn->dwNumValues);
    memset(pColumn, 0, sizeof(ADS_SEARCH_COLUMN_));
    return S_OK_;
}

static WINAPI HRESULT tt_ADsHelperGetCurrentRowMessage(void *hSearchHandle, void **ppLdapHandle, void **ppMessage)
{
    tt_probe_out_ptr(ppLdapHandle);
    tt_probe_out_ptr(ppMessage);
    pthread_mutex_lock(&g_ldap_mu);
    auto it = g_searches.find(hSearchHandle);
    if (it == g_searches.end() || it->second->cur_row < 0 ||
        (size_t)it->second->cur_row >= it->second->rows.size()) {
        pthread_mutex_unlock(&g_ldap_mu);
        return E_INVALIDARG_;
    }
    auto sp = it->second->ld.lock();
    if (!sp) {
        pthread_mutex_unlock(&g_ldap_mu);
        return E_INVALIDARG_;
    }
    void *ld = sp.get();
    std::unique_ptr<AdsLdapMsg> m(new (std::nothrow) AdsLdapMsg());
    if (!m) { pthread_mutex_unlock(&g_ldap_mu); return E_OUTOFMEMORY_; }
    DirEntry row_copy;
    if (!try_copy_dir_entry(it->second->rows[(size_t)it->second->cur_row], nullptr, false, row_copy) ||
        !tt::try_vec_grow(m->results, 1u)) {
        pthread_mutex_unlock(&g_ldap_mu);
        return E_OUTOFMEMORY_;
    }
    m->results.push_back(std::move(row_copy));
    pthread_mutex_unlock(&g_ldap_mu);
    AdsLdapMsg *stored = nullptr;
    bool want_msg = ppMessage && tt_mem_writable(ppMessage, sizeof(*ppMessage));
    if (want_msg) {
        stored = store_msg(std::move(m));
        if (!stored) return E_OUTOFMEMORY_;
    }
    if (ppLdapHandle) tt_probe_poke_copy(ppLdapHandle, &ld, sizeof(ld));
    if (want_msg) {
        void *out_p = stored;
        if (!tt_probe_poke_copy(ppMessage, &out_p, sizeof(out_p))) {
            pthread_mutex_lock(&g_ldap_mu);
            erase_msg_locked(stored);
            pthread_mutex_unlock(&g_ldap_mu);
            return E_POINTER_;
        }
    }
    return S_OK_;
}

/* ADSI* search wrappers (exact @N counts from libadsldpc.a) */
static WINAPI HRESULT tt_ADSIAbandonSearch(void *hDSObject, void *hSearchResult)
{
    (void)hDSObject;
    return tt_ADsAbandonSearch(hSearchResult);
}
static WINAPI HRESULT tt_ADSICloseSearchHandle(void *hDSObject, void *hSearchResult)
{
    (void)hDSObject;
    return tt_ADsCloseSearchHandle(hSearchResult);
}
static WINAPI HRESULT tt_ADSIGetFirstRow(void *hDSObject, void *hSearchResult)
{
    (void)hDSObject;
    return tt_ADsGetFirstRow(hSearchResult, nullptr);
}
static WINAPI HRESULT tt_ADSIGetNextRow(void *hDSObject, void *hSearchResult)
{
    (void)hDSObject;
    return tt_ADsGetNextRow(hSearchResult, nullptr);
}
static WINAPI HRESULT tt_ADSIGetPreviousRow(void *hDSObject, void *hSearchResult)
{
    (void)hDSObject;
    return tt_ADsGetPreviousRow(hSearchResult, nullptr);
}
static WINAPI HRESULT tt_ADSIGetNextColumnName(void *hDSObject, void *hSearchResult, WCHAR **ppszColumnName)
{
    (void)hDSObject;
    return tt_ADsGetNextColumnName(hSearchResult, ppszColumnName);
}
static WINAPI HRESULT tt_ADSIGetColumn(void *hDSObject, void *hSearchResult, const WCHAR *szColumnName,
                                       ADS_SEARCH_COLUMN_ *pSearchColumn)
{
    (void)hDSObject;
    return tt_ADsGetColumn(hSearchResult, szColumnName, nullptr, 389, pSearchColumn);
}
static WINAPI HRESULT tt_ADSIFreeColumn(void *hDSObject, ADS_SEARCH_COLUMN_ *pSearchColumn)
{
    (void)hDSObject;
    return tt_ADsFreeColumn(pSearchColumn);
}

/* Low-level ADs* object/search APIs matching libadsldpc.a @N counts */
static WINAPI HRESULT tt_ADsCreateDSObjectExt(void *hLdap, const WCHAR *szPath, const WCHAR *szServer,
                                              const WCHAR *szDn, ADS_ATTR_INFO_ *pAttrs,
                                              DWORD dwNumAttrs, void *pCreds)
{
    (void)szPath; (void)szServer; (void)pCreds;
    auto sp = find_session(hLdap);
    if (!sp) return E_INVALIDARG_;
    std::u16string d;
    if (!szDn || !read_wstr(szDn, d) || d.empty()) return E_ADS_BAD_PATHNAME_;
    std::u16string lo = u16_lower(d);
    auto snaps = snapshot_ads_attr_info(pAttrs, dwNumAttrs);
    DirEntry e;
    e.dn = d;
    e.attrs[u"distinguishedname"] = { u"distinguishedName", { d } };
    if (!apply_ads_attr_snap(e, snaps, nullptr)) return E_OUTOFMEMORY_;
    if (!e.attrs.count(u"objectclass"))
        e.attrs[u"objectclass"] = { u"objectClass", { u"top" } };
    pthread_mutex_lock(&sp->mu);
    if (sp->entries.count(lo)) {
        pthread_mutex_unlock(&sp->mu);
        return E_ADS_OBJECT_EXISTS_;
    }
    if (!tt::try_alloc_probe(sizeof(decltype(sp->entries)::value_type) + sizeof(void *) * 4u + 64u)) {
        pthread_mutex_unlock(&sp->mu);
        return E_OUTOFMEMORY_;
    }
    sp->entries.emplace(std::move(lo), std::move(e));
    pthread_mutex_unlock(&sp->mu);
    return S_OK_;
}

static WINAPI HRESULT tt_ADsCreateDSObject(void *hLdap, const WCHAR *szDn,
                                           ADS_ATTR_INFO_ *pAttrs, DWORD dwNumAttrs, void *pCreds)
{
    return tt_ADsCreateDSObjectExt(hLdap, nullptr, nullptr, szDn, pAttrs, dwNumAttrs, pCreds);
}

static WINAPI HRESULT tt_ADsDeleteDSObject(void *hLdap, const WCHAR *szDn, void *pCreds)
{
    (void)pCreds;
    return tt_LdapDeleteS(hLdap, szDn);
}

static WINAPI HRESULT tt_ADsGetObjectAttributes(void *hLdap, const WCHAR *szServer, const WCHAR *szDn,
                                                void *pCreds, DWORD dwPort,
                                                WCHAR **pAttrNames, DWORD dwNumAttrs,
                                                ADS_ATTR_INFO_ **ppAttrEntries, DWORD *pdwNumRet,
                                                DWORD dwFlags, void *pRes1, void *pRes2, void *pRes3)
{
    (void)szServer; (void)pCreds; (void)dwPort; (void)dwFlags; (void)pRes1; (void)pRes2; (void)pRes3;
    if (!ppAttrEntries || !pdwNumRet ||
        !tt_mem_writable(ppAttrEntries, sizeof(*ppAttrEntries)) ||
        !tt_mem_writable(pdwNumRet, sizeof(DWORD)))
        return E_POINTER_;
    *ppAttrEntries = nullptr;
    *pdwNumRet = 0;
    auto sp = find_session(hLdap);
    std::u16string d;
    if (!sp || !szDn || !read_wstr(szDn, d)) return E_INVALIDARG_;

    std::set<std::u16string> want;
    if (pAttrNames && dwNumAttrs != (DWORD)-1 && dwNumAttrs > 0) {
        size_t bytes = 0;
        if (__builtin_mul_overflow((size_t)dwNumAttrs, sizeof(WCHAR *), &bytes) ||
            !tt_mem_readable(pAttrNames, bytes))
            return E_POINTER_;
        for (DWORD i = 0; i < dwNumAttrs; i++) {
            WCHAR *nm = pAttrNames[i];
            if (!nm) continue;
            std::u16string a;
            if (!read_wstr(nm, a)) return E_POINTER_;
            want.insert(u16_lower(a));
        }
    }
    std::u16string d_lo = u16_lower(d);
    std::vector<std::pair<std::u16string, std::vector<std::u16string>>> found;
    pthread_mutex_lock(&sp->mu);
    auto it = sp->entries.find(d_lo);
    if (it != sp->entries.end()) {
        for (const auto &akv : it->second.attrs) {
            if (!want.empty() && want.find(akv.first) == want.end()) continue;
            std::u16string cname;
            std::vector<std::u16string> vals;
            if (!tt::try_str_reserve(cname, akv.second.first.size()) ||
                !try_copy_u16_vec(akv.second.second, vals) ||
                !tt::try_vec_grow(found, found.size() + 1u)) {
                pthread_mutex_unlock(&sp->mu);
                return E_OUTOFMEMORY_;
            }
            cname = akv.second.first;
            found.emplace_back(std::move(cname), std::move(vals));
        }
    }
    pthread_mutex_unlock(&sp->mu);
    if (found.empty()) return S_OK_;
    auto *out = (ADS_ATTR_INFO_ *)tt_AllocADsMem((DWORD)(found.size() * sizeof(ADS_ATTR_INFO_)));
    if (!out) return E_OUTOFMEMORY_;
    for (size_t i = 0; i < found.size(); i++) {
        out[i].pszAttrName = alloc_ads_u16(found[i].first);
        out[i].dwControlCode = ADS_ATTR_UPDATE_;
        fill_ads_values_from_strings(found[i].first, found[i].second,
                                     out[i].dwADsType, out[i].pADsValues, out[i].dwNumValues);
    }
    *ppAttrEntries = out;
    *pdwNumRet = (DWORD)found.size();
    return S_OK_;
}

static WINAPI HRESULT tt_ADsSetObjectAttributes(void *hLdap, const WCHAR *szServer, const WCHAR *szDn,
                                                void *pCreds, DWORD dwPort,
                                                const ADS_ATTR_INFO_ *pAttrs, DWORD dwNumAttrs,
                                                DWORD *pdwNumMod, DWORD dwFlags,
                                                void *pRes1, void *pRes2, void *pRes3)
{
    (void)szServer; (void)pCreds; (void)dwPort; (void)dwFlags; (void)pRes1; (void)pRes2; (void)pRes3;
    auto sp = find_session(hLdap);
    std::u16string d;
    if (!sp || !szDn || !read_wstr(szDn, d)) return E_INVALIDARG_;
    DWORD mod = 0;
    auto snaps = snapshot_ads_attr_info(pAttrs, dwNumAttrs);
    std::u16string d_lo = u16_lower(d);
    pthread_mutex_lock(&sp->mu);
    auto it = sp->entries.find(d_lo);
    if (it == sp->entries.end()) {
        pthread_mutex_unlock(&sp->mu);
        return E_ADS_NO_SUCH_OBJECT_;
    }
    if (!apply_ads_attr_snap(it->second, snaps, &mod)) {
        pthread_mutex_unlock(&sp->mu);
        return E_OUTOFMEMORY_;
    }
    pthread_mutex_unlock(&sp->mu);
    if (pdwNumMod && tt_mem_writable(pdwNumMod, sizeof(DWORD))) *pdwNumMod = mod;
    return S_OK_;
}

static WINAPI HRESULT tt_ADsSetSearchPreference(ADS_SEARCHPREF_INFO_ *pSearchPrefs, DWORD dwNumPrefs,
                                                ADS_SEARCH_PREF_STATE_ *pOutPrefs,
                                                const WCHAR *szServer, const WCHAR *szDn,
                                                void *pCreds, DWORD dwPort)
{
    (void)szServer; (void)szDn; (void)pCreds; (void)dwPort;
    if (!pOutPrefs || !tt_mem_writable(pOutPrefs, sizeof(ADS_SEARCH_PREF_STATE_))) return E_POINTER_;
    auto snaps = snapshot_search_prefs(pSearchPrefs, dwNumPrefs);
    ADS_SEARCH_PREF_STATE_ st{};
    memcpy(&st, pOutPrefs, sizeof(st));
    apply_search_prefs_snap(st, snaps);
    memcpy(pOutPrefs, &st, sizeof(st));
    write_search_prefs_ok(pSearchPrefs, snaps.size());
    return S_OK_;
}

static WINAPI HRESULT tt_ADsExecuteSearch(void *hLdap, const WCHAR *szPath, const WCHAR *szServer,
                                          const WCHAR *szDn, const WCHAR *szFilter,
                                          WCHAR **pAttrNames, DWORD dwNumAttrs,
                                          ADS_EXEC_SEARCH_PREFS_ prefs_raw,
                                          void **phSearchHandle)
{
    (void)szPath; (void)szServer; (void)prefs_raw;
    if (!tt_probe_out_ptr(phSearchHandle)) return E_POINTER_;
    auto sp = find_session(hLdap);
    if (!sp) return E_INVALIDARG_;
    std::u16string base, filt;
    if (szDn) read_wstr(szDn, base);
    if (szFilter) read_wstr(szFilter, filt);
    std::vector<WCHAR *> attr_ptrs;
    if (pAttrNames && dwNumAttrs != (DWORD)-1) {
        if (dwNumAttrs > 0) {
            size_t bytes = 0;
            if (__builtin_mul_overflow((size_t)dwNumAttrs, sizeof(WCHAR *), &bytes) ||
                !tt_mem_readable(pAttrNames, bytes))
                return E_POINTER_;
            for (DWORD i = 0; i < dwNumAttrs; i++) {
                WCHAR *nm = pAttrNames[i];
                if (!nm) continue;
                std::u16string tmp;
                if (!read_wstr(nm, tmp)) return E_POINTER_;
                attr_ptrs.push_back(nm);
            }
        }
        attr_ptrs.push_back(nullptr);
    }
    std::unique_ptr<AdsSearchHandle> sh(new (std::nothrow) AdsSearchHandle());
    if (!sh) return E_OUTOFMEMORY_;
    sh->ld = sp;
    tt_LdapInitializeSearchPreferences(&sh->prefs, TRUE);
    if (!run_session_search(*sp, base, 2 /* SUBTREE */, filt,
                            attr_ptrs.empty() ? nullptr : attr_ptrs.data(), 0, sh->rows))
        return E_OUTOFMEMORY_;
    void *key = sh.get();
    pthread_mutex_lock(&g_ldap_mu);
    if (!tt::try_hash_insert_probe(g_searches)) {
        pthread_mutex_unlock(&g_ldap_mu);
        return E_OUTOFMEMORY_;
    }
    g_searches.emplace(key, std::move(sh));
    pthread_mutex_unlock(&g_ldap_mu);
    if (!tt_probe_poke_copy(phSearchHandle, &key, sizeof(key))) {
        pthread_mutex_lock(&g_ldap_mu);
        g_searches.erase(key);
        pthread_mutex_unlock(&g_ldap_mu);
        return E_POINTER_;
    }
    return S_OK_;
}

struct SearchTableEntry_ {
    WCHAR *pszKey;
    void  *pValue;
};

static WINAPI HRESULT tt_FindSearchTableIndex(const WCHAR *szKey, const SearchTableEntry_ *pTable, DWORD *pdwIndex)
{
    DWORD invalid_idx = (DWORD)-1;
    if (!pdwIndex || !tt_probe_poke_copy(pdwIndex, &invalid_idx, sizeof(invalid_idx))) return E_POINTER_;
    std::u16string key;
    if (!szKey || !read_wstr(szKey, key) || !pTable) return E_INVALIDARG_;
    for (DWORD i = 0; ; i++) {
        SearchTableEntry_ ent{};
        if (!tt_probe_peek_copy(&ent, pTable + i, sizeof(ent))) break;
        if (!ent.pszKey) break;
        std::u16string cur;
        if (read_wstr(ent.pszKey, cur) && u16_ieq(cur, key)) {
            return tt_probe_poke_copy(pdwIndex, &i, sizeof(i)) ? S_OK_ : E_POINTER_;
        }
        if (i == UINT32_MAX) break;
    }
    return E_ADS_NO_SUCH_OBJECT_;
}

static WINAPI HRESULT tt_FindEntryInSearchTable(const WCHAR *szKey, const SearchTableEntry_ *pTable, void **ppEntry)
{
    if (!tt_probe_out_ptr(ppEntry)) return E_POINTER_;
    DWORD idx = (DWORD)-1;
    HRESULT hr = tt_FindSearchTableIndex(szKey, pTable, &idx);
    if (hr != S_OK_) return hr;
    SearchTableEntry_ ent{};
    if (!tt_probe_peek_copy(&ent, pTable + idx, sizeof(ent))) return E_POINTER_;
    return tt_probe_poke_copy(ppEntry, &ent.pValue, sizeof(ent.pValue)) ? S_OK_ : E_POINTER_;
}

} /* namespace tt_p3_adsldpc */

using namespace tt_p3_adsldpc;

TT_EXPORTS("adsldpc", adsldpc_p3,
#ifdef __x86_64__
    { "??0CLexer@@QEAA@XZ", (void *)tt_CLexer_ctor },
    { "??1CLexer@@QEAA@XZ", (void *)tt_CLexer_dtor },
    { "?GetNextToken@CLexer@@QEAAJPEAGPEAK@Z", (void *)tt_CLexer_GetNextToken },
    { "?InitializePath@CLexer@@QEAAJPEAG@Z", (void *)tt_CLexer_InitializePath },
    { "?SetAtDisabler@CLexer@@QEAAXH@Z", (void *)tt_CLexer_SetAtDisabler },
    { "?SetExclaimnationDisabler@CLexer@@QEAAXH@Z", (void *)tt_CLexer_SetExclaimnationDisabler },
    { "?SetFSlashDisabler@CLexer@@QEAAXH@Z", (void *)tt_CLexer_SetFSlashDisabler },
#else
    { "??0CLexer@@QAE@XZ", (void *)tt_CLexer_ctor },
    { "??1CLexer@@QAE@XZ", (void *)tt_CLexer_dtor },
    { "?GetNextToken@CLexer@@QAEJPAGPAK@Z", (void *)tt_CLexer_GetNextToken },
    { "?InitializePath@CLexer@@QAEJPAG@Z", (void *)tt_CLexer_InitializePath },
    { "?SetAtDisabler@CLexer@@QAEXH@Z", (void *)tt_CLexer_SetAtDisabler },
    { "?SetExclaimnationDisabler@CLexer@@QAEXH@Z", (void *)tt_CLexer_SetExclaimnationDisabler },
    { "?SetFSlashDisabler@CLexer@@QAEXH@Z", (void *)tt_CLexer_SetFSlashDisabler },
#endif
    TT_X(ADSIPrint),
    TT_X(ADsAbandonSearch),
    TT_X(ADsCloseSearchHandle),
    TT_X(ADsCreateAttributeDefinition),
    TT_X(ADsCreateClassDefinition),
    TT_X(ADsCreateDSObject),
    TT_X(ADsCreateDSObjectExt),
    TT_X(ADsDeleteAttributeDefinition),
    TT_X(ADsDeleteClassDefinition),
    TT_X(ADsDeleteDSObject),
    TT_X(ADsEnumAttributes),
    TT_X(ADsEnumClasses),
    TT_X(ADsExecuteSearch),
    TT_X(ADsFreeColumn),
    TT_X(ADsGetColumn),
    TT_X(ADsGetFirstRow),
    TT_X(ADsGetNextColumnName),
    TT_X(ADsGetNextRow),
    TT_X(ADsGetObjectAttributes),
    TT_X(ADsGetPreviousRow),
    TT_X(ADsHelperGetCurrentRowMessage),
    TT_X(ADsObject),
    TT_X(ADsSetObjectAttributes),
    TT_X(ADsSetSearchPreference),
    TT_X(ADsWriteAttributeDefinition),
    TT_X(ADsWriteClassDefinition),
    TT_X(AdsTypeToLdapTypeCopyConstruct),
    TT_X(AdsTypeToLdapTypeCopyDNWithBinary),
    TT_X(AdsTypeToLdapTypeCopyDNWithString),
    TT_X(AdsTypeToLdapTypeCopyGeneralizedTime),
    TT_X(AdsTypeToLdapTypeCopyTime),
    TT_X(BerBvFree),
    TT_X(BerEncodingQuotaControl),
    TT_X(BuildADsParentPath),
    TT_X(BuildADsParentPathFromObjectInfo2),
    TT_X(BuildADsParentPathFromObjectInfo),
    TT_X(BuildADsPathFromLDAPPath2),
    TT_X(BuildADsPathFromLDAPPath),
    TT_X(BuildADsPathFromParent),
    TT_X(BuildLDAPPathFromADsPath2),
    TT_X(BuildLDAPPathFromADsPath),
    TT_X(ChangeSeparator),
    TT_X(Component),
    TT_X(ConvertSidToString),
    TT_X(ConvertSidToU2Trustee),
    TT_X(ConvertU2TrusteeToSid),
    TT_X(FindEntryInSearchTable),
    TT_X(FindSearchTableIndex),
    TT_X(FreeObjectInfo),
    TT_X(GetDefaultServer),
    TT_X(GetDisplayName),
    TT_X(GetDomainDNSNameForDomain),
    TT_X(GetLDAPTypeName),
    TT_X(GetServerAndPort),
    TT_X(GetSyntaxOfAttribute),
    TT_X(InitObjectInfo),
    TT_X(IsGCNamespace),
    TT_X(LdapAddExtS),
    TT_X(LdapAddS),
    TT_X(LdapAttributeFree),
    TT_X(LdapCacheAddRef),
    TT_X(LdapCloseObject),
    TT_X(LdapCompareExt),
    TT_X(LdapControlFree),
    TT_X(LdapControlsFree),
    TT_X(LdapCountEntries),
    TT_X(LdapCrackUserDNtoNTLMUser2),
    TT_X(LdapCreatePageControl),
    TT_X(LdapDeleteExtS),
    TT_X(LdapDeleteS),
    TT_X(LdapFirstAttribute),
    TT_X(LdapFirstEntry),
    TT_X(LdapGetDn),
    TT_X(LdapGetNextPageS),
    TT_X(LdapGetSchemaObjectCount),
    TT_X(LdapGetSubSchemaSubEntryPath),
    TT_X(LdapGetSyntaxIdOfAttribute),
    TT_X(LdapGetSyntaxOfAttributeOnServer),
    TT_X(LdapGetValues),
    TT_X(LdapGetValuesLen),
    TT_X(LdapInitializeSearchPreferences),
    TT_X(LdapIsClassNameValidOnServer),
    TT_X(LdapMakeSchemaCacheObsolete),
    TT_X(LdapMemFree),
    TT_X(LdapModDnS),
    TT_X(LdapModifyExtS),
    TT_X(LdapModifyS),
    TT_X(LdapMsgFree),
    TT_X(LdapNextAttribute),
    TT_X(LdapNextEntry),
    TT_X(LdapOpenObject2),
    TT_X(LdapOpenObject),
    TT_X(LdapParsePageControl),
    TT_X(LdapParseResult),
    TT_X(LdapReadAttribute2),
    TT_X(LdapReadAttribute),
    TT_X(LdapReadAttributeFast),
    TT_X(LdapRenameExtS),
    TT_X(LdapResult),
    TT_X(LdapSearch),
    TT_X(LdapSearchAbandonPage),
    TT_X(LdapSearchExtS),
    TT_X(LdapSearchInitPage),
    TT_X(LdapSearchS),
    TT_X(LdapSearchST),
    TT_X(LdapTypeBinaryToString),
    TT_X(LdapTypeCopyConstruct),
    TT_X(LdapTypeFreeLdapModList),
    TT_X(LdapTypeFreeLdapModObject),
    TT_X(LdapTypeFreeLdapObjects),
    TT_X(LdapTypeToAdsTypeDNWithBinary),
    TT_X(LdapTypeToAdsTypeDNWithString),
    TT_X(LdapTypeToAdsTypeGeneralizedTime),
    TT_X(LdapTypeToAdsTypeUTCTime),
    TT_X(LdapValueFree),
    TT_X(LdapValueFreeLen),
    TT_X(LdapcKeepHandleAround),
    TT_X(LdapcSetStickyServer),
    TT_X(PathName),
    TT_X(ReadPagingSupportedAttr),
    TT_X(ReadSecurityDescriptorControlType),
    TT_X(ReadServerSupportsIsADAMControl),
    TT_X(ReadServerSupportsIsADControl),
    TT_X(SchemaAddRef),
    TT_X(SchemaClose),
    TT_X(SchemaGetClassInfo),
    TT_X(SchemaGetClassInfoByIndex),
    TT_X(SchemaGetObjectCount),
    TT_X(SchemaGetPropertyInfo),
    TT_X(SchemaGetPropertyInfoByIndex),
    TT_X(SchemaGetStringsFromStringTable),
    TT_X(SchemaGetSyntaxOfAttribute),
    TT_X(SchemaIsClassAContainer),
    TT_X(SchemaOpen),
    TT_X(SortAndRemoveDuplicateOIDs),
    TT_X(UnMarshallLDAPToLDAPSynID),
    TT_X(intcmp),
    TT_X(ADSIAbandonSearch),
    TT_X(ADSICloseDSObject),
    TT_X(ADSICloseSearchHandle),
    TT_X(ADSICreateDSObject),
    TT_X(ADSIDeleteDSObject),
    TT_X(ADSIExecuteSearch),
    TT_X(ADSIFreeColumn),
    TT_X(ADSIGetColumn),
    TT_X(ADSIGetFirstRow),
    TT_X(ADSIGetNextColumnName),
    TT_X(ADSIGetNextRow),
    TT_X(ADSIGetObjectAttributes),
    TT_X(ADSIGetPreviousRow),
    TT_X(ADSIModifyRdn),
    TT_X(ADSIOpenDSObject),
    TT_X(ADSISetObjectAttributes),
    TT_X(ADSISetSearchPreference),
    TT_X(ADsDecodeBinaryData),
    TT_X(ADsEncodeBinaryData),
    TT_X(ADsGetLastError),
    TT_X(ADsSetLastError),
    TT_X(AdsTypeFreeAdsObjects),
    TT_X(AllocADsMem),
    TT_X(AllocADsStr),
    TT_X(FreeADsMem),
    TT_X(FreeADsStr),
    TT_X(LdapTypeToAdsTypeCopyConstruct),
    TT_X(MapADSTypeToLDAPType),
    TT_X(MapLDAPTypeToADSType),
    TT_X(ReallocADsMem),
    TT_X(ReallocADsStr))
