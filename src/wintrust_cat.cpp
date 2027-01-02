/*
 * Wintrust catalog administration (CryptCATAdmin*), Security Catalog file parsing & construction
 * (CryptCAT*, IsCatalogFile), WinTrust policy registration & helpers (Wintrust*, WTHelper*),
 * and softpub.dll Authenticode policy provider entry points.
 */
#include "crypt_int.h"
#include "util/ascii.h"
#include "util/box_vec.h"
#include "util/code_ptr.h"
#include "util/endian.h"
#include "util/fd_io.h"
#include "util/fd_sync.h"
#include "util/file_save.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guest_raise.h"
#include "util/guid.h"
#include "util/handle_rights.h"
#include "util/host_io.h"
#include "util/k32_alloc.h"
#include "util/keep_errno.h"
#include "util/pe_view.h"
#include "util/reg_set.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <algorithm>
#include <atomic>
#include <cstring>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <memory>
#include <new>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>

using namespace cr;

#define WT_BUILTIN(dll, name) \
    ({ static void *tt_cached_slot_; tt_cached_builtin(&tt_cached_slot_, "" dll, "" name); })

namespace {

constexpr DWORD MAX_PATH_ = 260;
constexpr DWORD ERROR_INSUFFICIENT_BUFFER_ = 122;
constexpr DWORD ERROR_NOT_FOUND_ = 1168;
constexpr DWORD ERROR_FILE_NOT_FOUND_ = 2;
constexpr DWORD ERROR_INVALID_DATA_ = 13;
constexpr DWORD ERROR_FILENAME_EXCED_RANGE_ = 206;
constexpr DWORD ERROR_CANCELLED_ = 1223;
constexpr DWORD ERROR_INVALID_WINDOW_HANDLE_ = 1400;
constexpr DWORD ERROR_NOT_SUPPORTED_ = 50;
constexpr DWORD CRYPT_E_ASN1_ERROR_ = 0x80093100;
constexpr DWORD TRUST_E_NOSIGNATURE_ = 0x800B0100;
constexpr DWORD TRUST_E_SUBJECT_FORM_UNKNOWN_ = 0x800B0003;
constexpr DWORD TRUST_E_BAD_DIGEST_ = 0x80096010;
constexpr DWORD WTPF_DEFAULT_STATE = 0x00023C00;
constexpr DWORD CRYPTCAT_OPEN_EXCLUDE_PAGE_HASHES_ = 0x00010000;
constexpr DWORD CRYPTCAT_OPEN_INCLUDE_PAGE_HASHES_ = 0x00020000;
constexpr DWORD WT_TRUSTDBDIALOG_NO_UI_FLAG_             = 0x00000001;
constexpr DWORD WT_TRUSTDBDIALOG_ONLY_PUB_TAB_FLAG_      = 0x00000002;
constexpr DWORD WT_TRUSTDBDIALOG_WRITE_LEGACY_REG_FLAG_  = 0x00000100;
constexpr DWORD WT_TRUSTDBDIALOG_WRITE_IEAK_STORE_FLAG_  = 0x00000200;
constexpr DWORD WT_TRUSTDBDIALOG_KNOWN_MASK_             = 0x00000303;
constexpr DWORD DWACTION_ALLOCANDFILL_ = 1;
constexpr DWORD DWACTION_FREE_ = 2;
constexpr DWORD SPC_URL_LINK_CHOICE_ = 1;
constexpr DWORD SPC_MONIKER_LINK_CHOICE_ = 2;
constexpr DWORD SPC_FILE_LINK_CHOICE_ = 3;

constexpr char OID_CTL[] = "1.3.6.1.4.1.311.10.1";
constexpr char OID_CAT_LIST[] = "1.3.6.1.4.1.311.12.1.1";
constexpr char OID_CAT_LIST_MEMBER[] = "1.3.6.1.4.1.311.12.1.2";
constexpr char OID_CAT_LIST_MEMBER2[] = "1.3.6.1.4.1.311.12.1.3";
constexpr char OID_CAT_NAMEVALUE[] = "1.3.6.1.4.1.311.12.2.1";
constexpr char OID_CAT_MEMBERINFO[] = "1.3.6.1.4.1.311.12.2.2";
constexpr char OID_SPC_INDIRECT_DATA[] = "1.3.6.1.4.1.311.2.1.4";
constexpr char OID_PKCS7_SIGNED[] = "1.2.840.113549.1.7.2";

const GUID_ GUID_DRIVER_ACTION_VERIFY = { 0xf750e6c3, 0x38ee, 0x11d1, { 0x85, 0xe5, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee } };
const GUID_ GUID_GENERIC_VERIFY_V2    = { 0x00aac56b, 0xcd44, 0x11d0, { 0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee } };
const GUID_ GUID_TRUSTPROVIDER_TEST   = { 0x573e31f8, 0xddba, 0x11d0, { 0x8c, 0xcb, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee } };
const GUID_ GUID_GENERIC_CERT_VERIFY  = { 0x189a3842, 0x3041, 0x11d1, { 0x85, 0xe1, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee } };
const GUID_ GUID_GENERIC_CHAIN_VERIFY = { 0xfc451c16, 0xac75, 0x11d1, { 0xb4, 0xb8, 0x00, 0xc0, 0x4f, 0xb6, 0x6e, 0xa0 } };
const GUID_ GUID_HTTPSPROV_ACTION     = { 0x573e31f8, 0xaaba, 0x11d0, { 0x8c, 0xcb, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee } };
const GUID_ GUID_OFFICESIGN_ACTION_VERIFY = { 0x5555c2cd, 0x17fb, 0x11d1, { 0x85, 0xc4, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee } };

#pragma pack(push, 8)
struct CATALOG_INFO_ {
    DWORD cbStruct;
    WCHAR wszCatalogFile[MAX_PATH_];
};
struct SIP_INDIRECT_DATA_ {
    struct { char *pszObjId; BLOB Value; } Data;
    ALGID DigestAlgorithm;
    BLOB Digest;
};
struct CRYPTCATATTRIBUTE_ {
    DWORD cbStruct;
    WCHAR *pwszReferenceTag;
    DWORD dwAttrTypeAndAction;
    DWORD cbValue;
    BYTE *pbValue;
    DWORD dwReserved;
};
struct CRYPTCATMEMBER_ {
    DWORD cbStruct;
    WCHAR *pwszReferenceTag;
    WCHAR *pwszFileName;
    GUID_ gSubjectType;
    DWORD fdwMemberFlags;
    SIP_INDIRECT_DATA_ *pIndirectData;
    DWORD dwCertVersion;
    DWORD dwReserved;
    HANDLE hReserved;
    BLOB sEncodedIndirectData;
    BLOB sEncodedMemberInfo;
};
struct CRYPTCATCDF_ {
    DWORD cbStruct;
    HANDLE hFile;
    DWORD dwCurFilePos;
    DWORD dwLastMemberOffset;
    BOOL fEOF;
    WCHAR *pwszResultDir;
    HANDLE hCATStore;
};
struct CRYPTCATSTORE_ {
    DWORD cbStruct;
    DWORD dwPublicVersion;
    WCHAR *pwszP7File;
    ULONG_PTR hProv;
    DWORD dwEncodingType;
    DWORD fdwStoreFlags;
    HANDLE hReserved;
    HANDLE hAttrs;
    void *hCryptMsg;
    HANDLE hSorted;
};
struct CRYPT_PROVIDER_DEFUSAGE_ {
    DWORD cbStruct;
    GUID_ gActionID;
    void *pDefPolicyCallbackData;
    void *pDefSIPClientData;
};
struct CERT_CHAIN_ {
    DWORD cCerts;
    BLOB *certs;
    KEY_PROV_INFO keyLocatorInfo;
};
struct CAT_MEMBERINFO_ {
    WCHAR *pwszSubjGuid;
    DWORD dwCertVersion;
};
struct CAT_NAMEVALUE_ {
    WCHAR *pwszTag;
    DWORD fdwFlags;
    BLOB Value;
};
struct SPC_FINANCIAL_CRITERIA_ {
    BOOL fFinancialInfoAvailable;
    BOOL fMeetsCriteria;
};
struct SPC_SERIALIZED_OBJECT_ {
    BYTE ClassId[16];
    BLOB SerializedData;
};
struct SPC_LINK_ {
    DWORD dwLinkChoice;
    union {
        WCHAR *pwszUrl;
        SPC_SERIALIZED_OBJECT_ Moniker;
        WCHAR *pwszFile;
    };
};
struct SPC_PE_IMAGE_DATA_ {
    BITBLOB Flags;
    SPC_LINK_ *pFile;
};
struct SPC_SP_OPUS_INFO_ {
    const WCHAR *pwszProgramName;
    SPC_LINK_ *pMoreInfo;
    SPC_LINK_ *pPublisherInfo;
};
struct SIP_ADD_NEWPROVIDER_WT_ {
    DWORD cbStruct;
    GUID_ *pgSubject;
    WCHAR *pwszDLLFileName;
    WCHAR *pwszMagicNumber;
    WCHAR *pwszIsFunctionName;
    WCHAR *pwszGetFuncName;
    WCHAR *pwszPutFuncName;
    WCHAR *pwszCreateFuncName;
    WCHAR *pwszVerifyFuncName;
    WCHAR *pwszRemoveFuncName;
    WCHAR *pwszIsFunctionNameFmt2;
    WCHAR *pwszGetCapFuncName;
};
struct CRYPT_TRUST_REG_ENTRY_ {
    DWORD cbStruct;
    WCHAR *pwszDLLName;
    WCHAR *pwszFunctionName;
};
struct CRYPT_REGISTER_ACTIONID_ {
    DWORD cbStruct;
    CRYPT_TRUST_REG_ENTRY_ sInitProvider;
    CRYPT_TRUST_REG_ENTRY_ sObjectProvider;
    CRYPT_TRUST_REG_ENTRY_ sSignatureProvider;
    CRYPT_TRUST_REG_ENTRY_ sCertificateProvider;
    CRYPT_TRUST_REG_ENTRY_ sCertificatePolicyProvider;
    CRYPT_TRUST_REG_ENTRY_ sFinalPolicyProvider;
    CRYPT_TRUST_REG_ENTRY_ sTestPolicyProvider;
    CRYPT_TRUST_REG_ENTRY_ sCleanupProvider;
};
struct CRYPT_PROVIDER_REGDEFUSAGE_ {
    DWORD cbStruct;
    GUID_ *pgActionID;
    WCHAR *pwszDllName;
    char *pwszLoadCallbackDataFunctionName;
    char *pwszFreeCallbackDataFunctionName;
};
struct CRYPT_PROVIDER_FUNCTIONS_ {
    DWORD cbStruct;
    void *(WINAPI *pfnAlloc)(DWORD);
    void (WINAPI *pfnFree)(void *);
    BOOL (WINAPI *pfnAddStore2Chain)(PROV_DATA *, void *);
    BOOL (WINAPI *pfnAddSgnr2Chain)(PROV_DATA *, BOOL, DWORD, PROV_SGNR *);
    BOOL (WINAPI *pfnAddCert2Chain)(PROV_DATA *, DWORD, BOOL, DWORD, const CERT_CONTEXT *);
    BOOL (WINAPI *pfnAddPrivData2Chain)(PROV_DATA *, PROV_PRIVDATA *);
    LONG (WINAPI *pfnInitialize)(PROV_DATA *);
    LONG (WINAPI *pfnObjectTrust)(PROV_DATA *);
    LONG (WINAPI *pfnSignatureTrust)(PROV_DATA *);
    LONG (WINAPI *pfnCertificateTrust)(PROV_DATA *);
    LONG (WINAPI *pfnFinalPolicy)(PROV_DATA *);
    BOOL (WINAPI *pfnCertCheckPolicy)(PROV_DATA *, DWORD, BOOL, DWORD);
    LONG (WINAPI *pfnTestFinalPolicy)(PROV_DATA *);
    void *psUIpfns;
    LONG (WINAPI *pfnCleanupPolicy)(PROV_DATA *);
};
#pragma pack(pop)

static_assert(sizeof(CATALOG_INFO_) == 4 + MAX_PATH_ * 2, "CATALOG_INFO size");
static_assert(sizeof(CRYPTCATCDF_) == (TT_64 ? 48 : 28), "CRYPTCATCDF size");
static_assert(offsetof(CRYPTCATCDF_, cbStruct) == 0);
static_assert(offsetof(CRYPTCATCDF_, hFile) == (TT_64 ? 8 : 4));
static_assert(offsetof(CRYPTCATCDF_, dwCurFilePos) == (TT_64 ? 16 : 8));
static_assert(offsetof(CRYPTCATCDF_, dwLastMemberOffset) == (TT_64 ? 20 : 12));
static_assert(offsetof(CRYPTCATCDF_, fEOF) == (TT_64 ? 24 : 16));
static_assert(offsetof(CRYPTCATCDF_, pwszResultDir) == (TT_64 ? 32 : 20));
static_assert(offsetof(CRYPTCATCDF_, hCATStore) == (TT_64 ? 40 : 24));
static_assert(sizeof(CRYPTCATSTORE_) == (TT_64 ? 64 : 40), "CRYPTCATSTORE size");
static_assert(offsetof(CRYPTCATSTORE_, pwszP7File) == 8);
static_assert(offsetof(CRYPTCATSTORE_, hProv) == (TT_64 ? 16 : 12));
static_assert(offsetof(CRYPTCATSTORE_, dwEncodingType) == (TT_64 ? 24 : 16));
static_assert(sizeof(CRYPT_PROVIDER_DEFUSAGE_) == (TT_64 ? 40 : 28), "CRYPT_PROVIDER_DEFUSAGE size");
static_assert(offsetof(CRYPT_PROVIDER_DEFUSAGE_, gActionID) == 4);
static_assert(offsetof(CRYPT_PROVIDER_DEFUSAGE_, pDefPolicyCallbackData) == (TT_64 ? 24 : 20));
static_assert(sizeof(CAT_MEMBERINFO_) == (TT_64 ? 16 : 8), "CAT_MEMBERINFO size");
static_assert(sizeof(CAT_NAMEVALUE_) == (TT_64 ? 32 : 16), "CAT_NAMEVALUE size");
static_assert(offsetof(CAT_NAMEVALUE_, Value) == (TT_64 ? 16 : 8));
static_assert(sizeof(SPC_FINANCIAL_CRITERIA_) == 8, "SPC_FINANCIAL_CRITERIA size");
static_assert(sizeof(SPC_SERIALIZED_OBJECT_) == (TT_64 ? 32 : 24), "SPC_SERIALIZED_OBJECT size");
static_assert(sizeof(SPC_LINK_) == (TT_64 ? 40 : 28), "SPC_LINK size");
static_assert(offsetof(SPC_LINK_, Moniker) == (TT_64 ? 8 : 4));
static_assert(sizeof(SPC_PE_IMAGE_DATA_) == (TT_64 ? 32 : 16), "SPC_PE_IMAGE_DATA size");
static_assert(offsetof(SPC_PE_IMAGE_DATA_, pFile) == (TT_64 ? 24 : 12));
static_assert(sizeof(SPC_SP_OPUS_INFO_) == (TT_64 ? 24 : 12), "SPC_SP_OPUS_INFO size");
static_assert(sizeof(SIP_INDIRECT_DATA_) == (TT_64 ? 64 : 32), "SPC_INDIRECT_DATA_CONTENT size");

typedef void (WINAPI *PFN_CDF_PARSE_ERROR_CALLBACK_)(DWORD dwErrorArea, DWORD dwLocalError, WCHAR *pwszLine);

constexpr DWORD CRYPTCAT_E_AREA_HEADER_           = 0x00000000;
constexpr DWORD CRYPTCAT_E_AREA_MEMBER_           = 0x00010000;
constexpr DWORD CRYPTCAT_E_AREA_ATTRIBUTE_        = 0x00020000;
constexpr DWORD CRYPTCAT_E_CDF_UNSUPPORTED_       = 0x00000001;
constexpr DWORD CRYPTCAT_E_CDF_DUPLICATE_         = 0x00000002;
constexpr DWORD CRYPTCAT_E_CDF_TAGNOTFOUND_       = 0x00000004;
constexpr DWORD CRYPTCAT_E_CDF_MEMBER_FILE_PATH_  = 0x00010001;
constexpr DWORD CRYPTCAT_E_CDF_MEMBER_INDIRECTDATA_ = 0x00010002;
constexpr DWORD CRYPTCAT_E_CDF_MEMBER_FILENOTFOUND_ = 0x00010004;
constexpr DWORD CRYPTCAT_E_CDF_BAD_GUID_CONV_     = 0x00020001;
constexpr DWORD CRYPTCAT_E_CDF_ATTR_TOOFEWVALUES_ = 0x00020002;
constexpr DWORD CRYPTCAT_E_CDF_ATTR_TYPECOMBO_    = 0x00020004;

constexpr DWORD CRYPTCAT_ATTR_NAMEASCII_          = 0x00000001;
constexpr DWORD CRYPTCAT_ATTR_NAMEOBJID_          = 0x00000002;
constexpr DWORD CRYPTCAT_ATTR_DATAASCII_          = 0x00010000;
constexpr DWORD CRYPTCAT_ATTR_DATAOBJID_          = 0x00020000;
constexpr DWORD CRYPTCAT_ATTR_DATAREPLACE_        = 0x00040000;
constexpr DWORD CRYPTCAT_ATTR_NO_AUTO_COMPAT_     = 0x01000000;
constexpr DWORD CRYPTCAT_ATTR_AUTHENTICATED_      = 0x10000000;
constexpr DWORD CRYPTCAT_ATTR_UNAUTHENTICATED_    = 0x20000000;
constexpr DWORD CRYPTCAT_ATTR_KNOWN_MASK_         =
    CRYPTCAT_ATTR_NAMEASCII_ | CRYPTCAT_ATTR_NAMEOBJID_ |
    CRYPTCAT_ATTR_DATAASCII_ | CRYPTCAT_ATTR_DATAOBJID_ |
    CRYPTCAT_ATTR_DATAREPLACE_ | CRYPTCAT_ATTR_NO_AUTO_COMPAT_ |
    CRYPTCAT_ATTR_AUTHENTICATED_ | CRYPTCAT_ATTR_UNAUTHENTICATED_;

constexpr DWORD CATCDF_MAGIC       = 0x46444343;
/* CDF parsing has no artificial file-size, line-count, or attribute-count caps; it streams in 64 KiB chunks into TryBuf. */

/* ---- Guest-heap (<2 GiB on non-LAA i386) helpers for public CRYPTCAT* object graphs ---- */
struct GuestDeleter {
    void operator()(void *p) const noexcept { if (p) tt_heap_free(p); }
};
template <typename T>
using GuestPtr = std::unique_ptr<T, GuestDeleter>;

template <typename T>
GuestPtr<T> guest_new_zero() noexcept
{
    return GuestPtr<T>((T *)tt_heap_alloc(sizeof(T), true));
}

template <typename T>
struct GuestBuf {
    T *p_ = nullptr;
    size_t n_ = 0;

    GuestBuf() = default;
    GuestBuf(const GuestBuf &) = delete;
    GuestBuf &operator=(const GuestBuf &) = delete;
    GuestBuf(GuestBuf &&o) noexcept : p_(o.p_), n_(o.n_) { o.p_ = nullptr; o.n_ = 0; }
    GuestBuf &operator=(GuestBuf &&o) noexcept {
        if (this != &o) { reset(); p_ = o.p_; n_ = o.n_; o.p_ = nullptr; o.n_ = 0; }
        return *this;
    }
    ~GuestBuf() { reset(); }

    void reset() noexcept { if (p_) { tt_heap_free(p_); p_ = nullptr; } n_ = 0; }
    T *data() const noexcept { return p_; }
    size_t size() const noexcept { return n_; }
    bool empty() const noexcept { return n_ == 0; }
    T &operator[](size_t i) noexcept { return p_[i]; }
    const T &operator[](size_t i) const noexcept { return p_[i]; }

    bool resize(size_t count) noexcept {
        if (!count) { reset(); return true; }
        size_t bytes = 0;
        if (!tt::checked_mul(count, sizeof(T), &bytes)) return false;
        T *nb = (T *)tt_heap_alloc(bytes, false);
        if (!nb) return false;
        reset();
        p_ = nb;
        n_ = count;
        return true;
    }

    bool assign(const T *src, size_t count) noexcept {
        if (!count) { reset(); return true; }
        if (!src) return false;
        if (!resize(count)) return false;
        memcpy(p_, src, count * sizeof(T));
        return true;
    }

    bool assign_vec(const std::vector<T> &v) noexcept {
        return assign(v.data(), v.size());
    }

    bool assign_cstr(const std::string &s) noexcept {
        if (s.empty()) { reset(); return true; }
        size_t n1 = 0;
        if (!tt::checked_add(s.size(), (size_t)1u, &n1)) return false;
        if (!resize(n1)) return false;
        memcpy(p_, s.data(), s.size());
        p_[s.size()] = 0;
        return true;
    }

    bool copy_from(const GuestBuf &o) noexcept {
        return assign(o.p_, o.n_);
    }
};

struct CdfRawAttr {
    std::string value;
    std::string full_line;
};
struct CdfMemberEntry {
    std::string tag;
    std::string file_path;
    std::string full_line;
    GuestBuf<WCHAR> tag_w;
    DWORD offset = 0;
    bool has_alt_sip = false;
    GUID_ alt_sip{};
    std::vector<CdfRawAttr> raw_attrs;
    CRYPTCATMEMBER_ *emitted_member = nullptr;
    std::vector<CRYPTCATATTRIBUTE_ *> emitted_attrs;
    size_t next_raw_attr = 0;
    bool resolved = false;
    bool failed = false;
};
struct CatCdf {
    GuestPtr<CRYPTCATCDF_> pub;
    DWORD magic = CATCDF_MAGIC;
    uint64_t id = 0;
    uint64_t owned_hcat_id = 0;
    HANDLE owned_hfile = (HANDLE)(intptr_t)-1;
    HANDLE owned_hcat = (HANDLE)(intptr_t)-1;
    std::string cdf_dir;
    std::string hash_alg;
    DWORD pub_ver = 0x100;
    GuestBuf<WCHAR> result_dir_w;
    std::vector<CdfRawAttr> raw_cat_attrs;
    std::vector<CRYPTCATATTRIBUTE_ *> emitted_attrs;
    size_t next_raw_attr = 0;
    std::vector<CdfMemberEntry> members;
    size_t next_member = 0;
    bool init() noexcept { if (!pub) pub = guest_new_zero<CRYPTCATCDF_>(); return (bool)pub; }
};

pthread_mutex_t catcdf_lock = PTHREAD_MUTEX_INITIALIZER;
uint64_t g_next_cat_cdf_id = 1;
std::vector<CatCdf *> *g_cat_cdfs;

CatCdf *find_cat_cdf_locked(CRYPTCATCDF_ *p)
{
    if (!p || !g_cat_cdfs) return nullptr;
    for (CatCdf *c : *g_cat_cdfs) if (c->pub.get() == p) return c;
    return nullptr;
}

std::string cdf_trim(const std::string &s)
{
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r')) b--;
    return s.substr(a, b - a);
}

void invoke_cdf_error(PFN_CDF_PARSE_ERROR_CALLBACK_ cb, DWORD area, DWORD code, const std::string &line)
{
    if (!cb || !tt_code_callable((const void *)cb)) return;
    std::vector<WCHAR> wtmp = u2w(line);
    size_t nbytes = wtmp.size() * sizeof(WCHAR);
    WCHAR *wbuf = (WCHAR *)tt_heap_alloc(nbytes ? nbytes : sizeof(WCHAR), false);
    if (!wbuf) return;
    if (nbytes) memcpy(wbuf, wtmp.data(), nbytes);
    else wbuf[0] = 0;
    wtmp.clear();
    wtmp.shrink_to_fit();
    tt::UnwindUndo w_undo(wbuf, tt_heap_free);
    { tt::AppCall app; cb(area, code, wbuf); }
    w_undo.end();
    tt_heap_free(wbuf);
}

bool cdf_parse_u32(const std::string &s, DWORD &out)
{
    tt::KeepErrno keep_errno;
    if (s.empty() || s[0] == '-' || s[0] == '+' || isspace((unsigned char)s[0])) return false;
    errno = 0;
    char *end = nullptr;
    unsigned long v = strtoul(s.c_str(), &end, 0);
    if (errno == ERANGE || !end || *end != '\0' || v > 0xFFFFFFFFul) return false;
    out = (DWORD)v;
    return true;
}

bool cdf_is_abs_path(const std::string &p)
{
    if (p.empty()) return false;
    if (p[0] == '\\' || p[0] == '/') return true;
    return p.size() >= 2 && isalpha((unsigned char)p[0]) && p[1] == ':';
}

std::string cdf_join_path(const std::string &dir, const std::string &name)
{
    if (dir.empty()) return name;
    char last = dir.back();
    if (last == '\\' || last == '/') return dir + name;
    return dir + "\\" + name;
}

bool parse_braced_guid(const std::string &s, GUID_ &g)
{
    return tt_guid_parse_a(s.data(), s.size(), &g, TT_GUID_BRACES_OPT);
}

/* ---- DER helpers for BMPString (UTF-16BE), CatNameValue, CatMemberInfo, SpcIndirectDataContent ---- */
std::vector<BYTE> der_bmpstring(const WCHAR *w, size_t len)
{
    /* w is NUL-terminated; encode characters without trailing NUL as BMPString (0x1E, big-endian) */
    size_t n = (!w || !len) ? 0 : (w[len - 1] == 0 ? len - 1 : len);
    std::vector<BYTE> be(n * 2);
    for (size_t i = 0; i < n; i++) { be[i * 2] = (BYTE)(w[i] >> 8); be[i * 2 + 1] = (BYTE)(w[i] & 0xFF); }
    return der_wrap(0x1E, be);
}

std::vector<BYTE> der_bmpstring(const std::vector<WCHAR> &w)
{
    return der_bmpstring(w.data(), w.size());
}

bool decode_bmpstring(const tlv &t, std::vector<WCHAR> &out)
{
    if (t.tag != 0x1E || (t.len & 1)) return false;
    size_t n = t.len / 2;
    out.resize(n + 1);
    for (size_t i = 0; i < n; i++) out[i] = (WCHAR)((t.v[i * 2] << 8) | t.v[i * 2 + 1]);
    out[n] = 0;
    return true;
}

std::vector<BYTE> der_uint32(DWORD v)
{
    BYTE be[4] = { (BYTE)(v >> 24), (BYTE)(v >> 16), (BYTE)(v >> 8), (BYTE)(v & 0xFF) };
    size_t i = 0;
    while (i < 3 && be[i] == 0) i++;
    return der_uint_be(be + i, 4 - i);
}

std::vector<BYTE> encode_cat_namevalue(const WCHAR *tag, size_t tag_len, DWORD flags, const BYTE *val, size_t val_len)
{
    std::vector<BYTE> body;
    append(body, der_bmpstring(tag, tag_len));
    append(body, der_uint32(flags));
    der_put(body, 0x04, val, val_len);
    return der_wrap(0x30, body);
}

bool decode_cat_namevalue(const BYTE *d, size_t n, std::vector<WCHAR> &tag, DWORD &flags, std::vector<BYTE> &val)
{
    tlv seq, t_tag, t_flags, t_val;
    DWORD err = 0;
    if (!der_read(d, n, seq, &err) || seq.tag != 0x30) return false;
    der_reader r(seq.v, seq.len);
    if (!r.expect(0x1E, t_tag) || !r.expect(0x02, t_flags) || !r.expect(0x04, t_val)) return false;
    if (!decode_bmpstring(t_tag, tag)) return false;
    DWORD fl = 0;
    for (size_t i = 0; i < t_flags.len; i++) fl = (fl << 8) | t_flags.v[i];
    flags = fl;
    val.assign(t_val.v, t_val.v + t_val.len);
    return true;
}

std::vector<BYTE> encode_cat_memberinfo(const GUID_ &subj, DWORD cert_ver)
{
    std::vector<BYTE> body;
    std::vector<WCHAR> gw = u2w(guid_to_braced_upper(subj));
    append(body, der_bmpstring(gw));
    append(body, der_uint32(cert_ver));
    return der_wrap(0x30, body);
}

bool decode_cat_memberinfo(const BYTE *d, size_t n, GUID_ &subj, DWORD &cert_ver)
{
    tlv seq, t_guid, t_ver;
    DWORD err = 0;
    if (!der_read(d, n, seq, &err) || seq.tag != 0x30) return false;
    der_reader r(seq.v, seq.len);
    if (!r.expect(0x1E, t_guid) || !r.expect(0x02, t_ver)) return false;
    std::vector<WCHAR> gw;
    if (!decode_bmpstring(t_guid, gw)) return false;
    if (!parse_braced_guid(w2u(gw.data()), subj)) return false;
    DWORD v = 0;
    for (size_t i = 0; i < t_ver.len; i++) v = (v << 8) | t_ver.v[i];
    cert_ver = v;
    return true;
}

struct OwnedIndirectData {
    GuestPtr<SIP_INDIRECT_DATA_> pub;
    GuestBuf<char> data_oid, alg_oid;
    GuestBuf<BYTE> data_val, alg_params, digest;
    bool init() noexcept { if (!pub) pub = guest_new_zero<SIP_INDIRECT_DATA_>(); return (bool)pub; }
    void bind()
    {
        if (!pub) return;
        pub->Data.pszObjId = data_oid.empty() ? nullptr : data_oid.data();
        pub->Data.Value.cbData = (DWORD)data_val.size();
        pub->Data.Value.pbData = data_val.empty() ? nullptr : data_val.data();
        pub->DigestAlgorithm.pszObjId = alg_oid.empty() ? nullptr : alg_oid.data();
        pub->DigestAlgorithm.Parameters.cbData = (DWORD)alg_params.size();
        pub->DigestAlgorithm.Parameters.pbData = alg_params.empty() ? nullptr : alg_params.data();
        pub->Digest.cbData = (DWORD)digest.size();
        pub->Digest.pbData = digest.empty() ? nullptr : digest.data();
    }
};

bool encode_spc_indirect(const OwnedIndirectData &id, std::vector<BYTE> &out)
{
    out.clear();
    auto try_reserve = [](std::vector<BYTE> &v, size_t n) -> bool {
        if (n <= v.capacity()) return true;
        if (!tt::try_alloc_probe(n)) return false;
        v.reserve(n);
        return true;
    };
    std::vector<BYTE> data_oid_der = der_oid(id.data_oid.empty() ? "1.3.6.1.4.1.311.2.1.18" : id.data_oid.data());
    size_t n = 0;
    if (!tt::checked_add(data_oid_der.size(), id.data_val.size(), &n)) return false;
    std::vector<BYTE> data_body;
    if (!try_reserve(data_body, n)) return false;
    append(data_body, data_oid_der);
    if (!id.data_val.empty()) data_body.insert(data_body.end(), id.data_val.data(), id.data_val.data() + id.data_val.size());

    std::vector<BYTE> alg_oid_der = der_oid(id.alg_oid.empty() ? "1.3.14.3.2.26" : id.alg_oid.data());
    size_t ap_len = id.alg_params.empty() ? 2u : id.alg_params.size();
    if (!tt::checked_add(alg_oid_der.size(), ap_len, &n)) return false;
    std::vector<BYTE> alg_body;
    if (!try_reserve(alg_body, n)) return false;
    append(alg_body, alg_oid_der);
    if (!id.alg_params.empty()) alg_body.insert(alg_body.end(), id.alg_params.data(), id.alg_params.data() + id.alg_params.size());
    else { static const BYTE der_null[2] = { 0x05, 0x00 }; alg_body.insert(alg_body.end(), der_null, der_null + 2); }

    if (!tt::checked_add(alg_body.size(), id.digest.size(), &n) || !tt::checked_add(n, (size_t)24, &n)) return false;
    std::vector<BYTE> di_body;
    if (!try_reserve(di_body, n)) return false;
    der_put(di_body, 0x30, alg_body);
    der_put(di_body, 0x04, id.digest.data(), id.digest.size());

    if (!tt::checked_add(data_body.size(), di_body.size(), &n) || !tt::checked_add(n, (size_t)24, &n)) return false;
    std::vector<BYTE> outer;
    if (!try_reserve(outer, n)) return false;
    der_put(outer, 0x30, data_body);
    der_put(outer, 0x30, di_body);

    if (!tt::checked_add(outer.size(), (size_t)12, &n) || !try_reserve(out, n)) return false;
    der_put(out, 0x30, outer);
    return true;
}

bool decode_spc_indirect(const BYTE *d, size_t n, OwnedIndirectData &out)
{
    tlv seq, t_data, t_di;
    DWORD err = 0;
    if (!der_read(d, n, seq, &err) || seq.tag != 0x30) return false;
    der_reader r(seq.v, seq.len);
    if (!r.expect(0x30, t_data) || !r.expect(0x30, t_di)) return false;
    der_reader rd(t_data.v, t_data.len);
    tlv t_doid, t_dval;
    if (!rd.expect(0x06, t_doid)) return false;
    OwnedIndirectData tmp;
    if (!tmp.init()) return false;
    if (!tmp.data_oid.assign_cstr(oid_decode(t_doid.v, t_doid.len))) return false;
    if (rd.more() && rd.next(t_dval) && t_dval.total) {
        if (!tmp.data_val.assign(t_dval.start, t_dval.total)) return false;
    }
    der_reader rdi(t_di.v, t_di.len);
    tlv t_alg, t_dig;
    if (!rdi.expect(0x30, t_alg) || !rdi.expect(0x04, t_dig)) return false;
    der_reader ra(t_alg.v, t_alg.len);
    tlv t_aoid, t_aparam;
    if (!ra.expect(0x06, t_aoid)) return false;
    if (!tmp.alg_oid.assign_cstr(oid_decode(t_aoid.v, t_aoid.len))) return false;
    if (ra.more() && ra.next(t_aparam) && t_aparam.total) {
        if (!tmp.alg_params.assign(t_aparam.start, t_aparam.total)) return false;
    }
    if (t_dig.len) {
        if (!tmp.digest.assign(t_dig.v, t_dig.len)) return false;
    }
    out = std::move(tmp);
    out.bind();
    return true;
}

/* Extract and decode the CertificateTrustList (CTL_INFO) from a DER PKCS#7 / CMS SignedData (.cat).
 * Caller frees the returned block with tt_heap_free(). */
CTL_INFO *decode_ctl_from_cat(Bytes f)
{
    if (f.size() < 16 || f.size() > 0xFFFFFFFFu || f[0] != 0x30) return nullptr;
    DWORD err = 0;
    void *m = msg_decode(f.data(), f.size(), true, &err);
    if (!m) return nullptr;
    char oid[64] = {};
    DWORD ol = sizeof oid, len = 0;
    bool ok = msg_get_param(m, 4 /* CMSG_INNER_CONTENT_TYPE_PARAM */, 0, oid, &ol) &&
              !strcmp(oid, OID_CTL) &&
              msg_get_param(m, 2 /* CMSG_CONTENT_PARAM */, 0, nullptr, &len) &&
              len > 0 && tt::try_alloc_probe(len);
    std::vector<unsigned char> ctl_der;
    if (ok) {
        ctl_der.resize(len);
        ok = msg_get_param(m, 2 /* CMSG_CONTENT_PARAM */, 0, ctl_der.data(), &len) != 0 && len > 0;
        if (ok) ctl_der.resize(len);
    }
    msg_close(m);
    if (!ok) return nullptr;
    return (CTL_INFO *)decode_alloc(x509_type(PKCS_CTL_ID), ctl_der.data(), ctl_der.size(), &err);
}

std::vector<BYTE> wrap_ctl_in_pkcs7(const std::vector<BYTE> &ctl_der)
{
    /* encapContentInfo: SEQUENCE { OID szOID_CTL, [0] EXPLICIT ctl_der } */
    std::vector<BYTE> eci;
    append(eci, der_oid(OID_CTL));
    append(eci, der_wrap(0xA0, ctl_der));
    /* SignedData: SEQUENCE { version 1, digestAlgorithms SET{}, encapContentInfo, signerInfos SET{} } */
    std::vector<BYTE> sd;
    append(sd, der_int(1));
    der_put(sd, 0x31, nullptr, 0);
    append(sd, der_wrap(0x30, eci));
    der_put(sd, 0x31, nullptr, 0);
    /* ContentInfo: SEQUENCE { OID signedData, [0] EXPLICIT SignedData } */
    std::vector<BYTE> ci;
    append(ci, der_oid(OID_PKCS7_SIGNED));
    append(ci, der_wrap(0xA0, der_wrap(0x30, sd)));
    return der_wrap(0x30, ci);
}

bool hex_match_bytes(const BYTE *buf, size_t n, const BYTE *hash, DWORD hash_len)
{
    if (!buf || !n || !hash || !hash_len) return false;
    auto to_hex = [](const BYTE *h, DWORD l) {
        static const char hx[] = "0123456789abcdef";
        std::string s; s.reserve(l * 2);
        for (DWORD i = 0; i < l; i++) { s += hx[h[i] >> 4]; s += hx[h[i] & 0xF]; }
        return s;
    };
    std::string want = to_hex(hash, hash_len);
    /* Check UTF-16LE hex string (with or without trailing NUL) */
    if ((n & 1) == 0) {
        size_t chars = n / 2;
        while (chars && buf[(chars - 1) * 2] == 0 && buf[(chars - 1) * 2 + 1] == 0) chars--;
        if (chars == want.size()) {
            bool match = true;
            for (size_t i = 0; i < chars; i++) {
                if (buf[i * 2 + 1] != 0 || (char)tt_ascii_tolower(buf[i * 2]) != want[i]) { match = false; break; }
            }
            if (match) return true;
        }
    }
    /* Check ASCII hex string (with or without trailing NUL) */
    size_t an = n;
    while (an && buf[an - 1] == 0) an--;
    if (an == want.size()) {
        bool match = true;
        for (size_t i = 0; i < an; i++) if ((char)tt_ascii_tolower(buf[i]) != want[i]) { match = false; break; }
        if (match) return true;
    }
    return false;
}

bool is_safe_cat_filename(const WCHAR *name)
{
    if (!name || !*name || name[0] == '.') return false;
    size_t len = 0;
    while (name[len]) {
        WCHAR c = name[len];
        if (c < 0x20 || c == '/' || c == '\\' || c == ':' || c == '*' || c == '?' ||
            c == '"' || c == '<' || c == '>' || c == '|') return false;
        len++;
        if (len > 200) return false;
    }
    for (size_t i = 0; i + 1 < len; i++) if (name[i] == '.' && name[i + 1] == '.') return false;
    return true;
}

bool is_safe_cat_basename_u8(const std::string &name)
{
    if (name.empty() || name == "." || name == ".." || name[0] == '.') return false;
    for (unsigned char c : name) {
        if (c < 0x20 || c == '/' || c == '\\' || c == ':' || c == '*' || c == '?' ||
            c == '"' || c == '<' || c == '>' || c == '|') return false;
    }
    return name.find("..") == std::string::npos;
}

/* Open a prefix-relative CatRoot directory safely component-by-component with O_DIRECTORY | O_NOFOLLOW
 * so symlinks anywhere inside the prefix cannot redirect catalog writes/unlinks outside CatRoot. */
int open_catroot_dirfd(const std::string &unix_dir, bool create)
{
    if (unix_dir.empty() || !tt_prefix || !*tt_prefix) { errno = ENOENT; return -1; }
    size_t pl = strlen(tt_prefix);
    while (pl > 1 && tt_prefix[pl - 1] == '/') pl--;
    if (unix_dir.size() <= pl || unix_dir.compare(0, pl, tt_prefix, pl) != 0 || unix_dir[pl] != '/') {
        errno = EACCES;
        return -1;
    }
    std::string root(tt_prefix, pl);
    int cur = -1;
    do { cur = open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC); } while (cur < 0 && errno == EINTR);
    if (cur < 0) return -1;
    size_t pos = pl + 1;
    while (pos < unix_dir.size()) {
        size_t sl = unix_dir.find('/', pos);
        std::string comp = (sl == std::string::npos) ? unix_dir.substr(pos) : unix_dir.substr(pos, sl - pos);
        pos = (sl == std::string::npos) ? unix_dir.size() : sl + 1;
        if (comp.empty() || comp == "." || comp == "..") { close(cur); errno = EINVAL; return -1; }
        int next = -1;
        do { next = openat(cur, comp.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (next < 0 && errno == EINTR);
        if (next < 0 && errno == ENOENT && create) {
            if (mkdirat(cur, comp.c_str(), 0755) == 0 || errno == EEXIST) {
                do { next = openat(cur, comp.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (next < 0 && errno == EINTR);
            }
        }
        close(cur);
        if (next < 0) return -1;
        cur = next;
    }
    return cur;
}

std::string find_ci_entry_in_dirfd(int dirfd, const std::string &name)
{
    int dfd = fcntl(dirfd, F_DUPFD_CLOEXEC, 0);
    if (dfd < 0) return name;
    DIR *d = fdopendir(dfd);
    if (!d) { close(dfd); return name; }
    rewinddir(d);
    std::string matched = name;
    while (struct dirent *de = readdir(d)) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0 || strchr(de->d_name, '/')) continue;
        if (!strcasecmp(de->d_name, name.c_str())) { matched = de->d_name; break; }
    }
    closedir(d);
    return matched;
}

bool write_file_atomic_at(int dirfd, const char *name, const void *buf, size_t n, unsigned default_mode)
{
    if (dirfd < 0 || !name || !*name || strcmp(name, ".") == 0 || strcmp(name, "..") == 0 || strchr(name, '/') || (n && !buf)) {
        errno = EINVAL;
        return false;
    }
    unsigned mode = default_mode & 0777u;
    struct stat st{};
    if (fstatat(dirfd, name, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISREG(st.st_mode)) { errno = S_ISDIR(st.st_mode) ? EISDIR : EPERM; return false; }
        mode = (unsigned)(st.st_mode & 0777u);
    } else if (errno != ENOENT) {
        return false;
    }
    std::string tmp;
    int fd = -1;
    for (int tries = 0; tries < 16; tries++) {
        BYTE rnd[8] = {};
        if (RAND_bytes(rnd, sizeof rnd) != 1) { ERR_clear_error(); errno = EIO; return false; }
        char sfx[40];
        snprintf(sfx, sizeof sfx, ".tt-cat-%02x%02x%02x%02x%02x%02x%02x%02x",
                 rnd[0], rnd[1], rnd[2], rnd[3], rnd[4], rnd[5], rnd[6], rnd[7]);
        tmp = sfx;
        do {
            fd = openat(dirfd, tmp.c_str(), O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, (mode_t)mode);
        } while (fd < 0 && errno == EINTR);
        if (fd >= 0) break;
        if (errno != EEXIST) return false;
    }
    if (fd < 0) { errno = EEXIST; return false; }
    const uint8_t *p = (const uint8_t *)buf;
    size_t done = 0;
    int saved_err = 0;
    bool ok = true;
    while (ok && done < n) {
        ssize_t w = write(fd, p + done, n - done);
        if (w < 0) {
            if (errno == EINTR) continue;
            saved_err = errno; ok = false; break;
        }
        if (w == 0) { saved_err = EIO; ok = false; break; }
        done += (size_t)w;
    }
    if (ok) {
        int e = tt_fd_sync(fd, false);
        if (e) { saved_err = e; ok = false; }
    }
    if (close(fd) != 0 && ok) { saved_err = errno; ok = false; }
    if (!ok) {
        unlinkat(dirfd, tmp.c_str(), 0);
        errno = saved_err ? saved_err : EIO;
        return false;
    }
    if (renameat(dirfd, tmp.c_str(), dirfd, name) != 0) {
        saved_err = errno;
        unlinkat(dirfd, tmp.c_str(), 0);
        errno = saved_err;
        return false;
    }
    (void)tt_fd_sync(dirfd, true);
    return true;
}

bool catroot_paths(const GUID_ &sub, std::string &unix_dir, std::string &win_dir)
{
    std::string g = guid_to_braced_upper(sub);
    win_dir = "C:\\Windows\\System32\\CatRoot\\" + g;
    std::unique_ptr<char[]> base(new (std::nothrow) char[4096]);
    if (!base) return false;
    std::string rel = "drive_c/windows/system32/CatRoot/" + g;
    const char *dir = tt_prefix_path(base.get(), 4096, nullptr, rel.c_str());
    if (!dir || !*dir) return false;
    unix_dir = dir;
    return true;
}
void ensure_catroot_dirs(const GUID_ &sub)
{
    tt::KeepErrno keep_errno;
    std::string g = guid_to_braced_upper(sub);
    std::unique_ptr<char[]> base(new (std::nothrow) char[4096]);
    if (!base) return;
    const char *d1 = tt_prefix_path(base.get(), 4096, nullptr, ("drive_c/windows/system32/CatRoot/" + g).c_str());
    if (d1 && *d1) ensure_dir_unix_nofollow(d1, 0755);
    const char *d2 = tt_prefix_path(base.get(), 4096, nullptr, ("drive_c/windows/system32/CatRoot2/" + g).c_str());
    if (d2 && *d2) ensure_dir_unix_nofollow(d2, 0755);
}

/* ---- Catalog Admin handles & HCATINFO contexts (thread-safe, ABA-safe) ---- */
constexpr DWORD CATADMIN_MAGIC = 0x54414343;
constexpr DWORD CATINFO_MAGIC  = 0x49544143;

struct cat_admin {
    DWORD magic = CATADMIN_MAGIC;
    uint64_t id = 0;
    GUID_ subsystem = GUID_DRIVER_ACTION_VERIFY;
    const EVP_MD *md = EVP_sha1();
};

struct cat_info {
    DWORD magic = CATINFO_MAGIC;
    uint64_t owner_id = 0;
    std::vector<WCHAR> win_path;
    std::vector<std::vector<WCHAR>> matches;
    size_t next_idx = 0;
    cat_info *orphan_next = nullptr;
};

pthread_mutex_t cat_lock = PTHREAD_MUTEX_INITIALIZER;
uint64_t g_next_cat_admin_id = 1;
std::vector<cat_admin *> *g_cat_admins;
std::vector<cat_info *> *g_cat_infos;

cat_admin *find_cat_admin_locked(void *h)
{
    if (!h || !g_cat_admins) return nullptr;
    for (cat_admin *c : *g_cat_admins) if (c == h) return c;
    return nullptr;
}

cat_info *find_cat_info_locked(void *h)
{
    if (!h || !g_cat_infos) return nullptr;
    for (cat_info *ci : *g_cat_infos) if (ci == h) return ci;
    return nullptr;
}

bool cab_signature_fd(int fd, uint64_t fsize, uint32_t *pos)
{
    if (fsize < 60) return false;
    unsigned char h[60];
    if (!tt_pread_all(fd, h, sizeof h, 0) || memcmp(h, "MSCF", 4) != 0 ||
        !(tt_rd16_le(h + 30) & 4u) || tt_rd32_le(h + 36) != 20u || tt_rd32_le(h + 40) != 0x00100000u)
        return false;
    uint32_t off = tt_rd32_le(h + 44), len = tt_rd32_le(h + 48);
    if (off < 60 || !len || (uint64_t)len > fsize || (uint64_t)off > fsize - (uint64_t)len) return false;
    if (pos) *pos = off;
    return true;
}

bool cab_image_hash_fd(int fd, uint64_t fsize, const EVP_MD *md, std::vector<unsigned char> &out)
{
    uint32_t pos = 0;
    if (!cab_signature_fd(fd, fsize, &pos)) return false;
    unsigned char hdr[56];
    if (!tt_pread_all(fd, hdr, sizeof hdr, 0)) return false;
    constexpr size_t CHUNK = 64u << 10;
    std::unique_ptr<unsigned char[]> buf(new (std::nothrow) unsigned char[CHUNK]);
    if (!buf) return false;
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    if (!c) return false;
    bool ok = EVP_DigestInit_ex(c, md, nullptr) == 1 &&
              EVP_DigestUpdate(c, hdr, 4) == 1 &&
              EVP_DigestUpdate(c, hdr + 8, 26) == 1;
    uint64_t off = 56, end = pos;
    while (ok && off < end) {
        size_t n = (end - off) < CHUNK ? (size_t)(end - off) : CHUNK;
        if (!tt_pread_all(fd, buf.get(), n, off) || EVP_DigestUpdate(c, buf.get(), n) != 1) ok = false;
        off += n;
    }
    struct stat st2{};
    if (ok && (fstat(fd, &st2) != 0 || st2.st_size < 0 || (uint64_t)st2.st_size < end)) ok = false;
    unsigned char h[EVP_MAX_MD_SIZE]; unsigned hl = 0;
    if (ok && EVP_DigestFinal_ex(c, h, &hl) == 1) out.assign(h, h + hl);
    else ok = false;
    EVP_MD_CTX_free(c);
    return ok;
}

BOOL calc_hash(const EVP_MD *md, HANDLE file, DWORD *len, BYTE *out, DWORD flags)
{
    tt::KeepErrno keep_errno;
    if (!file || file == (HANDLE)(intptr_t)-1 || !len || flags) return fail(ERROR_INVALID_PARAMETER);
    DWORD cur_len = 0;
    if (!tt_mem_writable(len, sizeof *len) || !tt_peek_copy(&cur_len, len, sizeof cur_len))
        return fail(ERROR_INVALID_PARAMETER);
    DWORD acc = 0;
    tt::Ref fo = tt_ref_rights(file, TT_OBJ_FILE, &acc);
    if (!fo) return fail(ERROR_INVALID_HANDLE);
    if (acc && !(acc & 1u /* FILE_READ_DATA */)) return fail(ERROR_ACCESS_DENIED);
    struct stat fst{};
    if (fo->u.file.fd < 0 || fstat(fo->u.file.fd, &fst) != 0)
        return fail(ERROR_INVALID_HANDLE);
    DWORD need = (DWORD)EVP_MD_get_size(md);
    if (!out) {
        if (!tt_poke(len, need)) return fail(ERROR_INVALID_PARAMETER);
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_);
        return TRUE;
    }
    if (cur_len < need) {
        if (!tt_poke(len, need)) return fail(ERROR_INVALID_PARAMETER);
        return fail(ERROR_INSUFFICIENT_BUFFER_);
    }
    if (!tt_mem_writable(out, need)) return fail(ERROR_INVALID_PARAMETER);
    SubjectFd sf;
    if (!sf.open_handle(file)) return fail(ERROR_INVALID_HANDLE);
    std::vector<unsigned char> h;
    /* a cabinet without the signature reserve has no Authenticode digest: ERROR_BAD_FORMAT (Win11 26100) */
    unsigned char head[4] = {};
    if (sf.size >= 36 && tt_pread_all(sf.fd, head, sizeof head, 0) && memcmp(head, "MSCF", 4) == 0) {
        if (!cab_image_hash_fd(sf.fd, sf.size, md, h)) return fail(11 /* ERROR_BAD_FORMAT */);
    }
    if (h.empty()) h = file_hash_auth_fd(sf.fd, sf.size, md);
    if (h.size() != need) return fail(ERROR_NOT_ENOUGH_MEMORY);
    if (!tt_mem_writable(out, need) || !tt_mem_writable(len, sizeof *len))
        return fail(ERROR_INVALID_PARAMETER);
    if (!tt_poke_copy(out, h.data(), need) || !tt_poke(len, need))
        return fail(ERROR_INVALID_PARAMETER);
    tt_set_last_error(0);
    return TRUE;
}

/* ---- CryptCATOpen / catalog store handle (thread-safe, stable element addresses) ---- */
constexpr DWORD CATSTORE_MAGIC = 0x53544143;

struct CatAttrEntry {
    GuestPtr<CRYPTCATATTRIBUTE_> pub;
    GuestBuf<WCHAR> tag;
    GuestBuf<BYTE> val;
    bool init() noexcept { if (!pub) pub = guest_new_zero<CRYPTCATATTRIBUTE_>(); return (bool)pub; }
    void bind()
    {
        if (!pub) return;
        pub->cbStruct = sizeof *pub;
        pub->pwszReferenceTag = tag.empty() ? nullptr : tag.data();
        pub->cbValue = (DWORD)val.size();
        pub->pbValue = val.empty() ? nullptr : val.data();
    }
};

struct CatMemberEntry {
    GuestPtr<CRYPTCATMEMBER_> pub;
    GuestBuf<WCHAR> tag;
    GuestBuf<WCHAR> filename;
    std::unique_ptr<OwnedIndirectData> indirect;
    GuestBuf<BYTE> enc_indirect;
    GuestBuf<BYTE> enc_memberinfo;
    std::vector<std::unique_ptr<CatAttrEntry>> attrs;
    bool init() noexcept { if (!pub) pub = guest_new_zero<CRYPTCATMEMBER_>(); return (bool)pub; }
    void bind()
    {
        if (!pub) return;
        pub->cbStruct = sizeof *pub;
        pub->pwszReferenceTag = tag.empty() ? nullptr : tag.data();
        pub->pwszFileName = filename.empty() ? nullptr : filename.data();
        pub->pIndirectData = indirect ? indirect->pub.get() : nullptr;
        pub->sEncodedIndirectData.cbData = (DWORD)enc_indirect.size();
        pub->sEncodedIndirectData.pbData = enc_indirect.empty() ? nullptr : enc_indirect.data();
        pub->sEncodedMemberInfo.cbData = (DWORD)enc_memberinfo.size();
        pub->sEncodedMemberInfo.pbData = enc_memberinfo.empty() ? nullptr : enc_memberinfo.data();
    }
};

struct CatStore {
    GuestPtr<CRYPTCATSTORE_> pub;
    uint64_t id = 0;
    DWORD magic = CATSTORE_MAGIC;
    GuestBuf<WCHAR> path_w;
    std::string unix_path;
    ULONG_PTR hprov = 0;
    DWORD open_flags = 0;
    DWORD version = 0x100;
    DWORD encoding = 0x10001;
    std::vector<std::unique_ptr<CatMemberEntry>> members;
    std::vector<std::unique_ptr<CatAttrEntry>> cat_attrs;
    bool init() noexcept { if (!pub) pub = guest_new_zero<CRYPTCATSTORE_>(); return (bool)pub; }
    void bind()
    {
        if (!pub) return;
        pub->cbStruct = sizeof *pub;
        pub->dwPublicVersion = version;
        pub->pwszP7File = path_w.empty() ? nullptr : path_w.data();
        pub->hProv = hprov;
        pub->dwEncodingType = encoding;
        pub->fdwStoreFlags = open_flags;
    }
};

std::atomic<bool> g_default_include_pe_page_hashes{ false };
std::atomic<bool> g_cat_backup_paused{ false };

struct SortedMemberAlloc {
    uint64_t store_id = 0;
    CatMemberEntry entry;
};
pthread_mutex_t sorted_member_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<SortedMemberAlloc *> *g_sorted_members;

pthread_mutex_t catstore_lock = PTHREAD_MUTEX_INITIALIZER;
uint64_t g_next_cat_store_id = 1;
std::vector<CatStore *> *g_cat_stores;

CatStore *find_cat_store_locked(HANDLE h)
{
    if (!h || h == (HANDLE)(intptr_t)-1 || !g_cat_stores) return nullptr;
    for (CatStore *s : *g_cat_stores) if (s == h) return s;
    return nullptr;
}

CatMemberEntry *find_member_in_store(CatStore *s, const CRYPTCATMEMBER_ *m)
{
    for (auto &up : s->members) if (up->pub.get() == m) return up.get();
    return nullptr;
}

std::vector<WCHAR> ctl_entry_tag_w(const CTL_ENTRY &e)
{
    const BYTE *sb = e.SubjectIdentifier.pbData;
    DWORD sl = e.SubjectIdentifier.cbData;
    std::vector<WCHAR> tag;
    if (sb && sl >= 2 && (sl & 1) == 0 && sb[sl - 1] == 0 && sb[sl - 2] == 0) {
        size_t cnt = sl / 2;
        tag.resize(cnt);
        for (size_t k = 0; k < cnt; k++) tag[k] = (WCHAR)(sb[k * 2] | (sb[k * 2 + 1] << 8));
    } else if (sb && sl > 0) {
        static const char hx[] = "0123456789ABCDEF";
        std::string hs; hs.reserve(sl * 2);
        for (DWORD k = 0; k < sl; k++) { hs += hx[sb[k] >> 4]; hs += hx[sb[k] & 0xF]; }
        tag = u2w(hs);
    }
    return tag;
}

bool load_catalog_into_store(CatStore *s, Bytes bytes)
{
    CTL_INFO *ci = decode_ctl_from_cat(bytes);
    if (!ci) return false;
    if (ci->SubjectAlgorithm.pszObjId && !strcmp(ci->SubjectAlgorithm.pszObjId, OID_CAT_LIST_MEMBER2))
        s->version = 0x200;
    else
        s->version = 0x100;

    auto fail_oom = [&]() {
        s->members.clear();
        s->cat_attrs.clear();
        tt_heap_free(ci);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return false;
    };

    for (DWORD i = 0; i < ci->cCTLEntry; i++) {
        const CTL_ENTRY &e = ci->rgCTLEntry[i];
        auto m = tt::try_make_unique<CatMemberEntry>();
        if (!m || !m->init()) return fail_oom();
        if (!m->tag.assign_vec(ctl_entry_tag_w(e))) return fail_oom();
        m->pub->dwCertVersion = 0x200;
        for (DWORD a = 0; a < e.cAttribute; a++) {
            const ATTR &at = e.rgAttribute[a];
            if (!at.pszObjId || !at.cValue || !at.rgValue) continue;
            for (DWORD v = 0; v < at.cValue; v++) {
                const BLOB &b = at.rgValue[v];
                if (!b.pbData || !b.cbData) continue;
                if (!strcmp(at.pszObjId, OID_SPC_INDIRECT_DATA)) {
                    if (!m->enc_indirect.assign(b.pbData, b.cbData)) return fail_oom();
                    auto oid_data = tt::try_make_unique<OwnedIndirectData>();
                    if (!oid_data) return fail_oom();
                    if (decode_spc_indirect(b.pbData, b.cbData, *oid_data)) m->indirect = std::move(oid_data);
                } else if (!strcmp(at.pszObjId, OID_CAT_MEMBERINFO)) {
                    if (!m->enc_memberinfo.assign(b.pbData, b.cbData)) return fail_oom();
                    GUID_ g{}; DWORD cv = 0;
                    if (decode_cat_memberinfo(b.pbData, b.cbData, g, cv)) {
                        m->pub->gSubjectType = g;
                        m->pub->dwCertVersion = cv;
                    }
                } else if (!strcmp(at.pszObjId, OID_CAT_NAMEVALUE)) {
                    auto ae = tt::try_make_unique<CatAttrEntry>();
                    if (!ae || !ae->init()) return fail_oom();
                    DWORD fl = 0;
                    std::vector<WCHAR> tmp_tag;
                    std::vector<BYTE> tmp_val;
                    if (decode_cat_namevalue(b.pbData, b.cbData, tmp_tag, fl, tmp_val)) {
                        if (!ae->tag.assign_vec(tmp_tag) || !ae->val.assign_vec(tmp_val) ||
                            !tt::try_vec_grow(m->attrs, m->attrs.size() + 1u))
                            return fail_oom();
                        ae->pub->dwAttrTypeAndAction = fl;
                        ae->bind();
                        m->attrs.push_back(std::move(ae));
                    }
                }
            }
        }
        if (!tt::try_vec_grow(s->members, s->members.size() + 1u)) return fail_oom();
        m->bind();
        s->members.push_back(std::move(m));
    }

    for (DWORD i = 0; i < ci->cExtension; i++) {
        const EXT &ex = ci->rgExtension[i];
        if (!ex.pszObjId || strcmp(ex.pszObjId, OID_CAT_NAMEVALUE) != 0) continue;
        auto ae = tt::try_make_unique<CatAttrEntry>();
        if (!ae || !ae->init()) return fail_oom();
        DWORD fl = 0;
        std::vector<WCHAR> tmp_tag;
        std::vector<BYTE> tmp_val;
        if (decode_cat_namevalue(ex.Value.pbData, ex.Value.cbData, tmp_tag, fl, tmp_val)) {
            if (!ae->tag.assign_vec(tmp_tag) || !ae->val.assign_vec(tmp_val) ||
                !tt::try_vec_grow(s->cat_attrs, s->cat_attrs.size() + 1u))
                return fail_oom();
            ae->pub->dwAttrTypeAndAction = fl;
            ae->bind();
            s->cat_attrs.push_back(std::move(ae));
        }
    }

    tt_heap_free(ci);
    return true;
}

/* ---- Wintrust policy registration & cache ---- */
const char16_t REG_SW_PUBLISHING[] = u"Software\\Microsoft\\Windows\\CurrentVersion\\WinTrust\\Trust Providers\\Software Publishing";
const char16_t REG_STATE[] = u"State";

struct ActionCacheEntry {
    GUID_ guid;
    CRYPT_PROVIDER_FUNCTIONS_ pfns;
};
pthread_mutex_t action_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<ActionCacheEntry> *g_action_cache;

void invalidate_action_cache(const GUID_ &g)
{
    tt::SysvScopedLock l(action_lock);
    if (!g_action_cache) return;
    for (auto it = g_action_cache->begin(); it != g_action_cache->end(); ++it) {
        if (guid_eq(it->guid, g)) { g_action_cache->erase(it); return; }
    }
}

/* Helper callbacks returned inside CRYPT_PROVIDER_FUNCTIONS */
static WINAPI void *wt_alloc(DWORD cb) { return tt_heap_alloc(cb ? cb : 1, true); }
static WINAPI void wt_free(void *p) { if (p) tt_heap_free(p); }
/* One more element for an array of the provider data: the program owns *pd and can change it meanwhile, so the count is read
 * once, and the element goes into the block that was made for this count. The array can be one that the program made with
 * pfnAlloc or will free with pfnFree. */
template <class T> static bool wt_append(T **array_p, DWORD *count_p, T item)
{
    DWORD c = 0;
    T *old = nullptr;
    if (!tt_probe_peek_copy(&c, count_p, sizeof(c)) || !tt_probe_peek_copy(&old, array_p, sizeof(old)))
        return false;
    size_t next_c = 0, bytes = 0;
    if (c == UINT32_MAX || !tt::checked_add((size_t)c, (size_t)1, &next_c) ||
        !tt::checked_mul(next_c, sizeof(T), &bytes))
        return false;
    T *n = (T *)tt_heap_realloc(old, bytes, false);
    if (!n) return false;
    n[c] = item;
    DWORD nc = c + 1;
    if (!tt_probe_poke_copy(array_p, &n, sizeof(n))) return false;
    if (!tt_probe_poke_copy(count_p, &nc, sizeof(nc))) return false;
    return true;
}
static WINAPI BOOL wt_add_store(PROV_DATA *pd, void *store)
{
    if (!pd || !tt_mem_writable(pd, sizeof *pd) || !safe_store_is(store)) return fail(ERROR_INVALID_PARAMETER);
    void *dup = store_dup(store);
    if (!dup) return fail(ERROR_NOT_ENOUGH_MEMORY);
    if (!wt_append(&pd->pahStores, &pd->chStores, dup)) { store_close(dup); return fail(ERROR_NOT_ENOUGH_MEMORY); }
    return TRUE;
}
static WINAPI BOOL wt_add_sgnr(PROV_DATA *pd, BOOL counter, DWORD idx, PROV_SGNR *sgnr)
{
    DWORD cb = 0;
    if (!pd || !tt_mem_writable(pd, sizeof *pd) || !sgnr || !tt_probe_peek_copy(&cb, &sgnr->cbStruct, sizeof cb))
        return fail(ERROR_INVALID_PARAMETER);
    if (cb > sizeof(PROV_SGNR)) return fail(ERROR_INVALID_PARAMETER);
    PROV_SGNR copy{};
    if (cb && !tt_probe_peek_copy(&copy, sgnr, cb)) return fail(ERROR_INVALID_PARAMETER);
    if (!counter) return wt_append(&pd->pasSigners, &pd->csSigners, copy) ? TRUE : fail(ERROR_NOT_ENOUGH_MEMORY);
    DWORD cs_signers = 0;
    PROV_SGNR *pas_signers = nullptr;
    if (!tt_probe_peek_copy(&cs_signers, &pd->csSigners, sizeof cs_signers) ||
        !tt_probe_peek_copy(&pas_signers, &pd->pasSigners, sizeof pas_signers) ||
        idx >= cs_signers || !pas_signers || !tt_probe_write_array(pas_signers, (size_t)idx + 1u, sizeof(PROV_SGNR)))
        return fail(ERROR_INVALID_PARAMETER);
    PROV_SGNR *p = &pas_signers[idx];
    return wt_append(&p->pasCounterSigners, &p->csCounterSigners, copy) ? TRUE : fail(ERROR_NOT_ENOUGH_MEMORY);
}
static WINAPI BOOL wt_add_cert(PROV_DATA *pd, DWORD idx, BOOL counter, DWORD cidx, const CERT_CONTEXT *cert)
{
    DWORD cs_signers = 0;
    PROV_SGNR *pas_signers = nullptr;
    if (!pd || !tt_mem_readable(pd, sizeof *pd) || !cert || !tt_mem_readable(cert, sizeof *cert) ||
        !tt_probe_peek_copy(&cs_signers, &pd->csSigners, sizeof cs_signers) ||
        !tt_probe_peek_copy(&pas_signers, &pd->pasSigners, sizeof pas_signers) ||
        idx >= cs_signers || !pas_signers || !tt_probe_write_array(pas_signers, (size_t)idx + 1u, sizeof(PROV_SGNR)))
        return fail(ERROR_INVALID_PARAMETER);
    PROV_SGNR *s = &pas_signers[idx];
    if (counter) {
        DWORD cs_cnt = 0;
        PROV_SGNR *pas_cnt = nullptr;
        if (!tt_probe_peek_copy(&cs_cnt, &s->csCounterSigners, sizeof cs_cnt) ||
            !tt_probe_peek_copy(&pas_cnt, &s->pasCounterSigners, sizeof pas_cnt) ||
            cidx >= cs_cnt || !pas_cnt || !tt_probe_write_array(pas_cnt, (size_t)cidx + 1u, sizeof(PROV_SGNR)))
            return fail(ERROR_INVALID_PARAMETER);
        s = &pas_cnt[cidx];
    }
    typedef const CERT_CONTEXT *(WINAPI *dup_t)(const CERT_CONTEXT *);
    const CERT_CONTEXT *dup = ((dup_t)WT_BUILTIN("crypt32", "CertDuplicateCertificateContext"))(cert);
    if (!dup) return fail(ERROR_INVALID_PARAMETER);
    PROV_CERT pc{};
    pc.cbStruct = sizeof pc;
    pc.pCert = dup;
    if (!wt_append(&s->pasCertChain, &s->csCertChain, pc)) { cert_free(dup); return fail(ERROR_NOT_ENOUGH_MEMORY); }
    return TRUE;
}
static WINAPI BOOL wt_add_privdata(PROV_DATA *pd, PROV_PRIVDATA *priv)
{
    PROV_PRIVDATA copy{};
    if (!pd || !tt_mem_writable(pd, sizeof *pd) || !priv || !tt_probe_peek_copy(&copy, priv, sizeof copy))
        return fail(ERROR_INVALID_PARAMETER);
    return wt_append(&pd->pasProvPrivData, &pd->csProvPrivData, copy) ? TRUE : fail(ERROR_NOT_ENOUGH_MEMORY);
}

typedef LONG (WINAPI *reg_create_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
typedef LONG (WINAPI *reg_open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
typedef LONG (WINAPI *reg_set_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
typedef LONG (WINAPI *reg_query_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
typedef LONG (WINAPI *reg_close_t)(HANDLE);
typedef LONG (WINAPI *reg_delete_t)(HANDLE, const WCHAR *);

void *load_provider_from_reg(const std::string &guid_str, const char *stage,
                             std::vector<std::pair<std::string, HANDLE>> &loaded_mods)
{
    std::vector<WCHAR> path = u2w(std::string("Software\\Microsoft\\Cryptography\\Providers\\Trust\\") + stage + "\\" + guid_str);
    auto ropen = (reg_open_t)WT_BUILTIN("advapi32", "RegOpenKeyExW");
    auto rclose = (reg_close_t)WT_BUILTIN("advapi32", "RegCloseKey");
    HANDLE k = nullptr;
    if (ropen((HANDLE)(ULONG_PTR)0x80000002 /* HKLM */, path.data(), 0, 0x20019 /* KEY_READ */, &k) != 0) return nullptr;
    WCHAR dll[MAX_PATH_] = {}, fn[MAX_PATH_] = {};
    bool ok1 = read_reg_wstr(k, (const WCHAR *)u"$DLL", dll, MAX_PATH_);
    bool ok2 = read_reg_wstr(k, (const WCHAR *)u"$Function", fn, MAX_PATH_);
    rclose(k);
    if (!ok1 || !ok2) return nullptr;

    std::string dll8 = w2u(dll);
    HANDLE mod = nullptr;
    bool fresh = false;
    for (const auto &entry : loaded_mods) {
        if (!strcasecmp(entry.first.c_str(), dll8.c_str())) { mod = entry.second; break; }
    }
    if (!mod) {
        typedef HANDLE (WINAPI *loadlib_t)(const WCHAR *);
        mod = ((loadlib_t)WT_BUILTIN("kernel32", "LoadLibraryW"))(dll);
        if (!mod) return nullptr;
        fresh = true;
    }
    typedef void *(WINAPI *getproc_t)(HANDLE, const char *);
    std::string fn8 = w2u(fn);
    void *p = ((getproc_t)WT_BUILTIN("kernel32", "GetProcAddress"))(mod, fn8.c_str());
    if (!p) {
        if (fresh) ((BOOL (WINAPI *)(HANDLE))WT_BUILTIN("kernel32", "FreeLibrary"))(mod);
        return nullptr;
    }
    if (fresh) loaded_mods.emplace_back(std::move(dll8), mod);
    return p;
}

bool write_provider_reg(tt::RegSet &reg, const std::string &guid_str, const char *stage, const CRYPT_TRUST_REG_ENTRY_ &e)
{
    std::u16string dll_s, fn_s;
    bool doom = false, foom = false;
    if (e.cbStruct != sizeof(CRYPT_TRUST_REG_ENTRY_) ||
        !tt_peek_guest_wstr(e.pwszDLLName, dll_s, false, &doom) || dll_s.empty() ||
        !tt_peek_guest_wstr(e.pwszFunctionName, fn_s, false, &foom) || fn_s.empty()) {
        /* Windows skips empty/unpopulated stage entries while setting LastError=ERROR_INVALID_PARAMETER */
        tt_set_last_error((doom || foom) ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return true;
    }
    size_t dc = 0, db = 0, fc = 0, fb = 0;
    if (!tt::checked_add(dll_s.size(), (size_t)1u, &dc) || !tt::checked_mul(dc, sizeof(WCHAR), &db) || db > UINT32_MAX ||
        !tt::checked_add(fn_s.size(), (size_t)1u, &fc) || !tt::checked_mul(fc, sizeof(WCHAR), &fb) || fb > UINT32_MAX)
        return fail(ERROR_NOT_ENOUGH_MEMORY);
    std::vector<WCHAR> path = u2w(std::string("Software\\Microsoft\\Cryptography\\Providers\\Trust\\") + stage + "\\" + guid_str);
    LONG r = reg.open((HANDLE)(ULONG_PTR)0x80000002, path);
    if (!r) r = reg.set(u"$DLL", 1 /* REG_SZ */, dll_s.c_str(), db);
    if (!r) r = reg.set(u"$Function", 1 /* REG_SZ */, fn_s.c_str(), fb);
    return !r || fail((DWORD)r);
}

LONG delete_provider_reg(const std::string &guid_str, const char *stage)
{
    std::vector<WCHAR> path = u2w(std::string("Software\\Microsoft\\Cryptography\\Providers\\Trust\\") + stage + "\\" + guid_str);
    auto rdel = (reg_delete_t)WT_BUILTIN("advapi32", "RegDeleteKeyW");
    return rdel((HANDLE)(ULONG_PTR)0x80000002, path.data());
}

} // namespace

/* ---- Shared cr:: helpers used by crypt_msg.cpp & crypt_sip.cpp ---- */
namespace cr {

bool is_catalog_bytes(Bytes f)
{
    CTL_INFO *ci = decode_ctl_from_cat(f);
    if (!ci) return false;
    tt_heap_free(ci);
    return true;
}

bool catalog_match_member(Bytes cat_bytes, const WCHAR *member_tag,
                          const BYTE *calc_hash, DWORD calc_hash_len,
                          const Bytes *member_file)
{
    if ((!calc_hash || !calc_hash_len) && !member_file) return false;
    CTL_INFO *ci = decode_ctl_from_cat(cat_bytes);
    if (!ci) return false;

    const EVP_MD *default_md = (ci->SubjectAlgorithm.pszObjId && !strcmp(ci->SubjectAlgorithm.pszObjId, OID_CAT_LIST_MEMBER2))
                                   ? EVP_sha256() : EVP_sha1();
    std::vector<std::pair<const EVP_MD *, std::vector<unsigned char>>> hash_cache;
    auto get_file_hash = [&](const EVP_MD *md) -> const std::vector<unsigned char> & {
        for (const auto &kv : hash_cache) if (kv.first == md) return kv.second;
        hash_cache.emplace_back(md, file_hash_auth(*member_file, md));
        return hash_cache.back().second;
    };

    auto match_entry_hash = [&](const CTL_ENTRY &e, const BYTE *h, DWORD hl) -> bool {
        if (e.SubjectIdentifier.cbData == hl && e.SubjectIdentifier.pbData &&
            memcmp(e.SubjectIdentifier.pbData, h, hl) == 0)
            return true;
        if (hex_match_bytes(e.SubjectIdentifier.pbData, e.SubjectIdentifier.cbData, h, hl))
            return true;
        for (DWORD a = 0; a < e.cAttribute; a++) {
            const ATTR &at = e.rgAttribute[a];
            if (!at.pszObjId || strcmp(at.pszObjId, OID_SPC_INDIRECT_DATA) != 0) continue;
            for (DWORD v = 0; v < at.cValue; v++) {
                const BLOB &b = at.rgValue[v];
                if (!b.pbData || !b.cbData) continue;
                std::vector<unsigned char> dv, dig;
                if (!tt::try_vec_grow(dv, b.cbData)) continue;
                dv.assign(b.pbData, b.pbData + b.cbData);
                const EVP_MD *md = nullptr;
                if (indirect_digest_der(dv, &md, dig) && dig.size() == hl && memcmp(dig.data(), h, hl) == 0)
                    return true;
            }
        }
        return false;
    };

    bool found = false;
    for (DWORD i = 0; i < ci->cCTLEntry && !found; i++) {
        const CTL_ENTRY &e = ci->rgCTLEntry[i];
        if (member_tag && *member_tag) {
            std::vector<WCHAR> etag = ctl_entry_tag_w(e);
            if (etag.empty() || wicmp(etag.data(), member_tag) != 0) continue;
        }
        if (calc_hash && calc_hash_len) {
            if (match_entry_hash(e, calc_hash, calc_hash_len)) { found = true; break; }
            continue;
        }
        /* Match against member_file using the entry's own SpcIndirectData digest algorithm(s) first */
        bool saw_indirect = false;
        for (DWORD a = 0; a < e.cAttribute && !found; a++) {
            const ATTR &at = e.rgAttribute[a];
            if (!at.pszObjId || strcmp(at.pszObjId, OID_SPC_INDIRECT_DATA) != 0) continue;
            for (DWORD v = 0; v < at.cValue && !found; v++) {
                const BLOB &b = at.rgValue[v];
                if (!b.pbData || !b.cbData) continue;
                std::vector<unsigned char> dv, dig;
                if (!tt::try_vec_grow(dv, b.cbData)) continue;
                dv.assign(b.pbData, b.pbData + b.cbData);
                const EVP_MD *md = nullptr;
                if (indirect_digest_der(dv, &md, dig) && md && !dig.empty()) {
                    saw_indirect = true;
                    const auto &fh = get_file_hash(md);
                    if (fh.size() == dig.size() && memcmp(fh.data(), dig.data(), dig.size()) == 0)
                        found = true;
                }
            }
        }
        if (found) break;
        /* Fallback when entry carries only SubjectIdentifier hash (no SpcIndirectData) */
        if (!saw_indirect) {
            const EVP_MD *cands[2] = { default_md, default_md == EVP_sha256() ? EVP_sha1() : EVP_sha256() };
            for (const EVP_MD *md : cands) {
                const auto &fh = get_file_hash(md);
                if (!fh.empty() && ((e.SubjectIdentifier.cbData == fh.size() && e.SubjectIdentifier.pbData &&
                                     memcmp(e.SubjectIdentifier.pbData, fh.data(), fh.size()) == 0) ||
                                    hex_match_bytes(e.SubjectIdentifier.pbData, e.SubjectIdentifier.cbData, fh.data(), (DWORD)fh.size()))) {
                    found = true;
                    break;
                }
            }
        }
    }
    tt_heap_free(ci);
    return found;
}

bool catalog_has_hash(const std::vector<unsigned char> &cat_bytes, const BYTE *hash, DWORD hash_len)
{
    return catalog_match_member(cat_bytes, nullptr, hash, hash_len, nullptr);
}

} // namespace cr

/* ---- Softpub policy provider entry points (exported from both wintrust.dll and softpub.dll) ---- */
static constexpr DWORD TRUSTERROR_STEP_FINAL_WVTINIT_  = 30;
static constexpr DWORD TRUSTERROR_STEP_FINAL_OBJPROV_  = 32;
static constexpr DWORD TRUSTERROR_STEP_FINAL_CERTPROV_ = 34;
static constexpr DWORD TRUST_E_PROVIDER_UNKNOWN_       = 0x800B0001u;
#pragma pack(push, 8)
struct PROVDATA_SIP_ {
    DWORD cbStruct;
    GUID_ gSubject;
    void *pSip;
    void *pCATSip;
    void *psSipSubjectInfo;
    void *psSipCATSubjectInfo;
    void *psIndirectData;
};
struct SIP_DISPATCH_LOCAL_ {
    DWORD cbSize;
    HANDLE hSIP;
    void *pfGet, *pfPut, *pfCreate, *pfVerify, *pfRemove;
};
#pragma pack(pop)
static WINAPI LONG tt_SoftpubInitialize(PROV_DATA *pd)
{
    PROV_DATA pds{};
    if (!tt_peek_copy(&pds, pd, sizeof pds)) { tt_raise_guest_fault(false); return (LONG)E_INVALIDARG_; }
    DWORD step_err = 0;
    if (!pds.padwTrustStepErrors ||
        !tt_mem_readable(pds.padwTrustStepErrors, (TRUSTERROR_STEP_FINAL_WVTINIT_ + 1) * sizeof(DWORD)) ||
        !tt_peek_copy(&step_err, &pds.padwTrustStepErrors[TRUSTERROR_STEP_FINAL_WVTINIT_], sizeof(step_err)))
        return 1; /* S_FALSE */
    if (step_err != 0) return 1; /* S_FALSE */
    return 0; /* S_OK */
}
static WINAPI LONG tt_SoftpubLoadMessage(PROV_DATA *pd)
{
    PROV_DATA pds{};
    if (!tt_peek_copy(&pds, pd, sizeof pds)) { tt_raise_guest_fault(false); return (LONG)E_INVALIDARG_; }
    if (!pds.pWintrustData) { tt_raise_av(0, nullptr); return 1; }
    DWORD *step_errs = pds.padwTrustStepErrors;
    if (!tt_mem_writable(step_errs, (TRUSTERROR_STEP_FINAL_OBJPROV_ + 1) * sizeof(DWORD))) {
        tt_raise_guest_fault(true);
        return 1; /* S_FALSE */
    }
    auto set_err = [&](DWORD err) -> LONG {
        tt_poke(&step_errs[TRUSTERROR_STEP_FINAL_OBJPROV_], err);
        return 1; /* S_FALSE */
    };
    WINTRUST_DATA_ wd{};
    if (!tt_peek_copy(&wd, pds.pWintrustData, offsetof(WINTRUST_DATA_, pChoice) + sizeof(void *)))
        return set_err(ERROR_INVALID_PARAMETER);
    if (wd.dwUnionChoice == 5 /* WTD_CHOICE_CERT */) return 0; /* S_OK */
    if (wd.dwUnionChoice != 1 /* WTD_CHOICE_FILE */) return set_err(ERROR_INVALID_PARAMETER);
    const WINTRUST_FILE_INFO_ *fi_ptr = (const WINTRUST_FILE_INFO_ *)wd.pChoice;
    WINTRUST_FILE_INFO_ fi{};
    if (!fi_ptr || !tt_peek_copy(&fi, fi_ptr, offsetof(WINTRUST_FILE_INFO_, pgKnownSubject)))
        return set_err(ERROR_INVALID_PARAMETER);
    HANDLE fi_hFile = fi.hFile;
    const WCHAR *fi_path = fi.pcwszFilePath;
    GUID_ subj{};
    bool has_known = false;
    if (fi.cbStruct >= sizeof(WINTRUST_FILE_INFO_)) {
        GUID_ *pg = nullptr;
        if (tt_peek_copy(&pg, &fi_ptr->pgKnownSubject, sizeof(pg)) && pg && tt_peek_copy(&subj, pg, sizeof(subj)))
            has_known = true;
    }
    if (!has_known) {
        typedef BOOL (WINAPI *ret_subj_t)(const WCHAR *, HANDLE, GUID_ *);
        auto fn_ret = (ret_subj_t)WT_BUILTIN("crypt32", "CryptSIPRetrieveSubjectGuid");
        if (!fn_ret || !fn_ret(fi_path, fi_hFile, &subj))
            return set_err(TRUST_E_SUBJECT_FORM_UNKNOWN_);
    }
    PROV_DATA pds_msg{};
    if (!tt_peek_copy(&pds_msg, pd, sizeof pds_msg))
        return set_err(TRUST_E_SUBJECT_FORM_UNKNOWN_);
    if (pds_msg.pPDSip && tt_mem_writable(pds_msg.pPDSip, sizeof(PROVDATA_SIP_)))
        tt_poke_copy(&((PROVDATA_SIP_ *)pds_msg.pPDSip)->gSubject, &subj, sizeof subj);
    typedef BOOL (WINAPI *sip_load_t)(const GUID_ *, DWORD, void *);
    auto fn_load = (sip_load_t)WT_BUILTIN("crypt32", "CryptSIPLoad");
    SIP_DISPATCH_LOCAL_ disp{};
    disp.cbSize = sizeof(disp);
    if (!fn_load || !fn_load(&subj, 0, &disp))
        return set_err(has_known ? TRUST_E_PROVIDER_UNKNOWN_ : TRUST_E_SUBJECT_FORM_UNKNOWN_);
    if (pds_msg.pPDSip && pds_msg.psPfns && tt_mem_writable(pds_msg.pPDSip, sizeof(PROVDATA_SIP_)) &&
        tt_mem_readable(pds_msg.psPfns, offsetof(CRYPT_PROVIDER_FUNCTIONS_, pfnFree))) {
        PROVDATA_SIP_ *sip = (PROVDATA_SIP_ *)pds_msg.pPDSip;
        void *(WINAPI *pfn_alloc)(DWORD) = nullptr;
        const CRYPT_PROVIDER_FUNCTIONS_ *pf = (const CRYPT_PROVIDER_FUNCTIONS_ *)pds_msg.psPfns;
        if (tt_peek_copy(&pfn_alloc, &pf->pfnAlloc, sizeof pfn_alloc) && tt_code_callable((const void *)pfn_alloc)) {
            void *cur_sip = nullptr;
            if (tt_peek_copy(&cur_sip, &sip->pSip, sizeof cur_sip) && !cur_sip) {
                void *p;
                { tt::AppCall app; p = pfn_alloc(sizeof(disp)); }
                if (tt_poke(&sip->pSip, p) && p) tt_poke_copy(p, &disp, sizeof(disp));
            }
            void *cur_subj = nullptr;
            if (tt_peek_copy(&cur_subj, &sip->psSipSubjectInfo, sizeof cur_subj) && !cur_subj) {
                void *p;
                { tt::AppCall app; p = pfn_alloc(128); }
                if (tt_poke(&sip->psSipSubjectInfo, p) && p) tt_poke_zero(p, 128);
            }
        }
    }
    tt::KeepErrno keep_errno;
    SubjectFd sf;
    bool got = false;
    if (fi_hFile && fi_hFile != (HANDLE)(intptr_t)-1) {
        got = sf.open_handle(fi_hFile);
    } else if (fi_path) {
        std::u16string fp_u16;
        if (tt_peek_guest_wstr(fi_path, fp_u16))
            got = sf.open_w(reinterpret_cast<const WCHAR *>(fp_u16.c_str()));
    }
    if (!got || sf.size == 0) return set_err(TRUST_E_SUBJECT_FORM_UNKNOWN_);
    bool has_sig = false;
    if (is_pe_fd(sf.fd, sf.size)) {
        has_sig = pe_signature_fd(sf.fd, sf.size, nullptr, nullptr, nullptr, nullptr);
    } else if (cab_signature_fd(sf.fd, sf.size, nullptr)) {
        has_sig = true;
    } else {
        static const unsigned char cfb_magic[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
        unsigned char head[8] = {};
        if (sf.size >= 512 && tt_pread_all(sf.fd, head, sizeof head, 0) && memcmp(head, cfb_magic, 8) == 0) {
            FileView f;
            if (!f.map_fd(sf.fd)) return set_err(TRUST_E_SUBJECT_FORM_UNKNOWN_);
            has_sig = cfb_signature(f, nullptr);
        }
    }
    if (!has_sig) return set_err(TRUST_E_NOSIGNATURE_);
    return 0; /* S_OK */
}
static WINAPI LONG tt_SoftpubLoadSignature(PROV_DATA *pd)
{
    if (!tt_mem_readable(pd, sizeof *pd)) { tt_raise_guest_fault(false); return (LONG)E_INVALIDARG_; }
    return 0;
}
static WINAPI LONG tt_WintrustCertificateTrust(PROV_DATA *pd)
{
    PROV_DATA pds{};
    if (!tt_peek_copy(&pds, pd, sizeof pds)) { tt_raise_guest_fault(false); return (LONG)E_INVALIDARG_; }
    if (pds.csSigners == 0 || !pds.pasSigners) {
        DWORD err = TRUST_E_NOSIGNATURE_;
        if (!tt_mem_writable(pds.padwTrustStepErrors, (TRUSTERROR_STEP_FINAL_CERTPROV_ + 1) * sizeof(DWORD)) ||
            !tt_poke_copy(pds.padwTrustStepErrors + TRUSTERROR_STEP_FINAL_CERTPROV_, &err, sizeof err)) {
            tt_raise_guest_fault(true);
            return 1;
        }
        return 1; /* S_FALSE */
    }
    return (LONG)pds.dwFinalError;
}
static WINAPI BOOL tt_SoftpubCheckCert(PROV_DATA *pd, DWORD idx, BOOL counter, DWORD cidx)
{
    PROV_DATA pds{};
    if (!tt_peek_copy(&pds, pd, sizeof pds)) {
        tt_raise_guest_fault(false);
        return fail(ERROR_INVALID_PARAMETER);
    }
    if (pds.cbStruct < sizeof pds || pds.cbStruct > sizeof pds + 256)
        return TRUE;
    if (idx >= pds.csSigners || !pds.pasSigners)
        return fail(ERROR_INVALID_PARAMETER);
    size_t off = 0;
    uintptr_t addr = 0;
    if (!tt::checked_mul((size_t)idx, sizeof(PROV_SGNR), &off) ||
        !tt::checked_add((uintptr_t)pds.pasSigners, (uintptr_t)off, &addr))
        return fail(ERROR_INVALID_PARAMETER);
    PROV_SGNR s{};
    if (!tt_peek_copy(&s, (const void *)addr, sizeof s))
        return fail(ERROR_INVALID_PARAMETER);
    if (counter) {
        if (cidx >= s.csCounterSigners || !s.pasCounterSigners) return fail(ERROR_INVALID_PARAMETER);
        size_t coff = 0;
        uintptr_t caddr = 0;
        if (!tt::checked_mul((size_t)cidx, sizeof(PROV_SGNR), &coff) ||
            !tt::checked_add((uintptr_t)s.pasCounterSigners, (uintptr_t)coff, &caddr))
            return fail(ERROR_INVALID_PARAMETER);
        PROV_SGNR cs{};
        if (!tt_peek_copy(&cs, (const void *)caddr, sizeof cs)) return fail(ERROR_INVALID_PARAMETER);
        return cs.dwError == 0;
    }
    return s.dwError == 0;
}
static WINAPI LONG tt_SoftpubDefCertInit(PROV_DATA *pd)
{
    if (!tt_mem_readable(pd, sizeof *pd)) { tt_raise_guest_fault(false); return (LONG)E_INVALIDARG_; }
    if (pd->cbStruct < sizeof *pd || pd->cbStruct > sizeof *pd + 256) return 1; /* S_FALSE */
    return 0;
}
static WINAPI LONG tt_SoftpubCleanup(PROV_DATA *pd)
{
    PROV_DATA pds{};
    if (!tt_peek_copy(&pds, pd, sizeof pds)) { tt_raise_guest_fault(false); return (LONG)E_INVALIDARG_; }
    if (pds.cbStruct < sizeof pds || pds.cbStruct > sizeof pds + 256) return 1; /* S_FALSE */
    if (pds.pPDSip && pds.psPfns && tt_mem_writable(pds.pPDSip, sizeof(PROVDATA_SIP_)) &&
        tt_mem_readable(pds.psPfns, offsetof(CRYPT_PROVIDER_FUNCTIONS_, pfnFree) + sizeof(void *))) {
        PROVDATA_SIP_ *sip = (PROVDATA_SIP_ *)pds.pPDSip;
        void (WINAPI *pfn_free)(void *) = nullptr;
        const CRYPT_PROVIDER_FUNCTIONS_ *pf = (const CRYPT_PROVIDER_FUNCTIONS_ *)pds.psPfns;
        if (tt_peek_copy(&pfn_free, &pf->pfnFree, sizeof pfn_free) && tt_code_callable((const void *)pfn_free)) {
            void *p = nullptr, *z = nullptr;
            if (tt_peek_copy(&p, &sip->pSip, sizeof p) && p) {
                if (tt_poke(&sip->pSip, z)) { tt::AppCall app; pfn_free(p); }
            }
            p = nullptr;
            if (tt_peek_copy(&p, &sip->psSipSubjectInfo, sizeof p) && p) {
                if (tt_poke(&sip->psSipSubjectInfo, z)) { tt::AppCall app; pfn_free(p); }
            }
        }
    }
    return 0;
}
static WINAPI LONG tt_SoftpubAuthenticode(PROV_DATA *pd)
{
    if (!tt_mem_readable(pd, sizeof *pd)) { tt_raise_guest_fault(false); return (LONG)E_INVALIDARG_; }
    return (LONG)pd->dwFinalError;
}
static WINAPI LONG tt_SoftpubDumpStructure(PROV_DATA *pd)
{
    if (!tt_mem_readable(pd, sizeof *pd)) { tt_raise_guest_fault(false); return (LONG)E_INVALIDARG_; }
    return 0;
}
static WINAPI LONG tt_HTTPSCertificateTrust(PROV_DATA *pd) { return tt_WintrustCertificateTrust(pd); }
static WINAPI LONG tt_HTTPSFinalProv(PROV_DATA *pd) { return tt_SoftpubAuthenticode(pd); }
static WINAPI LONG tt_GenericChainCertificateTrust(PROV_DATA *pd) { return tt_WintrustCertificateTrust(pd); }
static WINAPI LONG tt_GenericChainFinalProv(PROV_DATA *pd) { return tt_SoftpubAuthenticode(pd); }
static WINAPI LONG tt_DriverInitializePolicy(PROV_DATA *pd) { return tt_SoftpubInitialize(pd); }
static WINAPI LONG tt_DriverFinalPolicy(PROV_DATA *pd)
{
    if (!tt_mem_readable(pd, sizeof *pd)) { tt_raise_guest_fault(false); return (LONG)E_INVALIDARG_; }
    if (pd->cbStruct < sizeof *pd || pd->cbStruct > sizeof *pd + 256) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return ERROR_INVALID_PARAMETER;
    }
    return tt_SoftpubAuthenticode(pd);
}
static WINAPI LONG tt_DriverCleanupPolicy(PROV_DATA *pd) { return tt_SoftpubCleanup(pd); }
static WINAPI LONG tt_OfficeInitializePolicy(PROV_DATA *pd)
{
    if (!tt_mem_readable(pd, sizeof(DWORD))) { tt_raise_guest_fault(false); return (LONG)E_INVALIDARG_; }
    if (pd->cbStruct < sizeof(DWORD))
        return (LONG)E_INVALIDARG_;
    return tt_SoftpubInitialize(pd);
}
static WINAPI LONG tt_OfficeCleanupPolicy(PROV_DATA *pd)
{
    if (!tt_mem_readable(pd, sizeof(DWORD))) { tt_raise_guest_fault(false); return (LONG)E_INVALIDARG_; }
    if (pd->cbStruct < sizeof(DWORD))
        return (LONG)E_INVALIDARG_;
    return tt_SoftpubCleanup(pd);
}

static WINAPI BOOL tt_SoftpubLoadDefUsageCallData(const char *pszUsageOID, CRYPT_PROVIDER_DEFUSAGE_ *psDefUsage)
{
    if (!pszUsageOID || !psDefUsage) return fail(ERROR_INVALID_PARAMETER);
    std::string oid;
    bool oom = false;
    if (!tt_peek_guest_astr(pszUsageOID, oid, false, &oom) || oid.empty())
        return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
    if (!tt_mem_writable(psDefUsage, sizeof *psDefUsage) || psDefUsage->cbStruct != sizeof *psDefUsage)
        return fail(ERROR_INVALID_PARAMETER);
    psDefUsage->pDefPolicyCallbackData = nullptr;
    psDefUsage->pDefSIPClientData = nullptr;
    return TRUE;
}

static WINAPI BOOL tt_SoftpubFreeDefUsageCallData(const char *pszUsageOID, CRYPT_PROVIDER_DEFUSAGE_ *psDefUsage)
{
    if (!pszUsageOID || !psDefUsage) return fail(ERROR_INVALID_PARAMETER);
    std::string oid;
    bool oom = false;
    if (!tt_peek_guest_astr(pszUsageOID, oid, false, &oom) || oid.empty())
        return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
    if (!tt_mem_writable(psDefUsage, sizeof *psDefUsage) || psDefUsage->cbStruct != sizeof *psDefUsage)
        return fail(ERROR_INVALID_PARAMETER);
    psDefUsage->pDefPolicyCallbackData = nullptr;
    psDefUsage->pDefSIPClientData = nullptr;
    return TRUE;
}

static WINAPI BOOL tt_OpenPersonalTrustDBDialogEx(HWND hwndParent, DWORD dwFlags, void **pvReserved)
{
    if (dwFlags & ~WT_TRUSTDBDIALOG_KNOWN_MASK_) return fail(ERROR_INVALID_PARAMETER);
    if (pvReserved) {
        if (!tt_mem_readable(pvReserved, sizeof *pvReserved)) return fail(ERROR_INVALID_PARAMETER);
        if (*pvReserved != nullptr) return fail(ERROR_INVALID_PARAMETER);
    }
    if (hwndParent) {
        typedef BOOL (WINAPI *is_window_t)(HWND);
        auto fn_is_win = (is_window_t)WT_BUILTIN("user32", "IsWindow");
        if (fn_is_win && !fn_is_win(hwndParent)) return fail(ERROR_INVALID_WINDOW_HANDLE_);
    }
    if (dwFlags & WT_TRUSTDBDIALOG_NO_UI_FLAG_) {
        void *st = system_store_open("TrustedPublisher");
        if (st) store_close(st);
        tt_set_last_error(0);
        return TRUE;
    }
    TT_TRACE("OpenPersonalTrustDBDialogEx(%p, %#x): headless runtime, dialog cancelled\n", hwndParent, (unsigned)dwFlags);
    return fail(ERROR_CANCELLED_);
}

static WINAPI BOOL tt_OpenPersonalTrustDBDialog(HWND hwnd)
{
    return tt_OpenPersonalTrustDBDialogEx(hwnd, WT_TRUSTDBDIALOG_ONLY_PUB_TAB_FLAG_, nullptr);
}

static WINAPI BOOL tt_AddPersonalTrustDBPages(void *lpv, DWORD dwPurpose, void *pfnAddPage)
{
    if (!lpv || !tt_mem_readable(lpv, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    if (pfnAddPage && !tt_code_callable(pfnAddPage)) return fail(ERROR_INVALID_PARAMETER);
    (void)dwPurpose;
    TT_TRACE("AddPersonalTrustDBPages(%p, %#x, %p): headless runtime\n", lpv, (unsigned)dwPurpose, pfnAddPage);
    return fail(ERROR_NOT_SUPPORTED_);
}

/* ---- Wintrust policy flags, action registration & WTHelper* ---- */
static WINAPI BOOL tt_WintrustSetRegPolicyFlags(DWORD flags)
{
    auto rcreate = (reg_create_t)WT_BUILTIN("advapi32", "RegCreateKeyExW");
    auto rset = (reg_set_t)WT_BUILTIN("advapi32", "RegSetValueExW");
    auto rclose = (reg_close_t)WT_BUILTIN("advapi32", "RegCloseKey");
    HANDLE k = nullptr;
    LONG r = rcreate((HANDLE)(ULONG_PTR)0x80000001 /* HKCU */, (const WCHAR *)REG_SW_PUBLISHING, 0, nullptr, 0, 0x20006 /* KEY_WRITE */, nullptr, &k, nullptr);
    if (r == 0) {
        r = rset(k, (const WCHAR *)REG_STATE, 0, 4 /* REG_DWORD */, (const BYTE *)&flags, sizeof flags);
        rclose(k);
    }
    if (r != 0) return fail((DWORD)r);
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI void tt_WintrustGetRegPolicyFlags(DWORD *pdwPolicyFlags)
{
    if (!pdwPolicyFlags || !tt_mem_writable(pdwPolicyFlags, sizeof *pdwPolicyFlags)) return;
    *pdwPolicyFlags = WTPF_DEFAULT_STATE;
    auto ropen = (reg_open_t)WT_BUILTIN("advapi32", "RegOpenKeyExW");
    auto rquery = (reg_query_t)WT_BUILTIN("advapi32", "RegQueryValueExW");
    auto rclose = (reg_close_t)WT_BUILTIN("advapi32", "RegCloseKey");
    HANDLE k = nullptr;
    LONG r = ropen((HANDLE)(ULONG_PTR)0x80000001 /* HKCU */, (const WCHAR *)REG_SW_PUBLISHING, 0, 0x20019 /* KEY_READ */, &k);
    if (r == 0) {
        DWORD val = 0, sz = sizeof val, type = 0;
        r = rquery(k, (const WCHAR *)REG_STATE, nullptr, &type, (BYTE *)&val, &sz);
        rclose(k);
        if (r == 0 && sz == sizeof val) {
            *pdwPolicyFlags = val;
            tt_set_last_error(0);
            return;
        }
    }
    if (r != 5 /* ERROR_ACCESS_DENIED: the flags are there, not missing */) tt_WintrustSetRegPolicyFlags(WTPF_DEFAULT_STATE);
}

static WINAPI BOOL tt_WintrustAddActionID(GUID_ *pgActionID, DWORD fdwFlags, CRYPT_REGISTER_ACTIONID_ *psProvInfo)
{
    if (!pgActionID || !psProvInfo || !tt_mem_readable(pgActionID, sizeof *pgActionID) ||
        !tt_mem_readable(psProvInfo, sizeof *psProvInfo) || psProvInfo->cbStruct != sizeof *psProvInfo)
        return fail(ERROR_INVALID_PARAMETER);
    (void)fdwFlags;
    GUID_ action_guid{};
    memcpy(&action_guid, pgActionID, sizeof action_guid);
    std::string g = guid_to_braced_upper(action_guid);
    tt::RegSet reg;
    bool ok = true;
    ok = ok && write_provider_reg(reg, g, "Initialization", psProvInfo->sInitProvider);
    ok = ok && write_provider_reg(reg, g, "Message", psProvInfo->sObjectProvider);
    ok = ok && write_provider_reg(reg, g, "Signature", psProvInfo->sSignatureProvider);
    ok = ok && write_provider_reg(reg, g, "Certificate", psProvInfo->sCertificateProvider);
    ok = ok && write_provider_reg(reg, g, "CertCheck", psProvInfo->sCertificatePolicyProvider);
    ok = ok && write_provider_reg(reg, g, "FinalPolicy", psProvInfo->sFinalPolicyProvider);
    ok = ok && write_provider_reg(reg, g, "DiagnosticPolicy", psProvInfo->sTestPolicyProvider);
    ok = ok && write_provider_reg(reg, g, "Cleanup", psProvInfo->sCleanupProvider);
    DWORD err = tt_get_last_error();   /* write_provider_reg's */
    if (!ok) reg.undo();   /* not half a provider */
    invalidate_action_cache(action_guid);
    tt_set_last_error(err);
    return ok;
}

static WINAPI BOOL tt_WintrustRemoveActionID(GUID_ *pgActionID)
{
    if (!pgActionID) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return TRUE;
    }
    if (!tt_mem_readable(pgActionID, sizeof *pgActionID)) return fail(ERROR_INVALID_PARAMETER);
    GUID_ action_guid{};
    memcpy(&action_guid, pgActionID, sizeof action_guid);
    std::string g = guid_to_braced_upper(action_guid);
    static const char *const stages[] = { "Initialization", "Message", "Signature", "Certificate", "CertCheck", "FinalPolicy", "DiagnosticPolicy", "Cleanup" };
    LONG err = 0;
    for (const char *s : stages) { LONG r = delete_provider_reg(g, s); if (r != ERROR_FILE_NOT_FOUND_ && !err) err = r; }
    invalidate_action_cache(action_guid);
    return !err || fail((DWORD)err);
}

static WINAPI BOOL tt_WintrustAddDefaultForUsage(const char *pszUsageOID, CRYPT_PROVIDER_REGDEFUSAGE_ *psDefUsage)
{
    if (!pszUsageOID || !psDefUsage || !tt_mem_readable(psDefUsage, sizeof *psDefUsage) ||
        psDefUsage->cbStruct != sizeof *psDefUsage || !psDefUsage->pgActionID ||
        !tt_mem_readable(psDefUsage->pgActionID, sizeof *psDefUsage->pgActionID) || !psDefUsage->pwszDllName)
        return fail(ERROR_INVALID_PARAMETER);
    std::string oid_str, load_fn_str, free_fn_str;
    std::u16string dll_u16;
    if (!tt_peek_guest_astr(pszUsageOID, oid_str) || oid_str.empty())
        return fail(ERROR_INVALID_PARAMETER);
    if (!tt_peek_guest_wstr(psDefUsage->pwszDllName, dll_u16) || dll_u16.empty())
        return fail(ERROR_INVALID_PARAMETER);
    std::vector<WCHAR> dll_w;
    if (!tt::try_vec_grow(dll_w, dll_u16.size() + 1u)) return fail(ERROR_NOT_ENOUGH_MEMORY);
    dll_w.assign(dll_u16.begin(), dll_u16.end());
    dll_w.push_back(0);
    if (psDefUsage->pwszLoadCallbackDataFunctionName &&
        !tt_peek_guest_astr(psDefUsage->pwszLoadCallbackDataFunctionName, load_fn_str))
        return fail(ERROR_INVALID_PARAMETER);
    if (psDefUsage->pwszFreeCallbackDataFunctionName &&
        !tt_peek_guest_astr(psDefUsage->pwszFreeCallbackDataFunctionName, free_fn_str))
        return fail(ERROR_INVALID_PARAMETER);
    std::vector<WCHAR> path = u2w(std::string("Software\\Microsoft\\Cryptography\\Providers\\Trust\\Usages\\") + oid_str);
    tt::RegSet reg;
    LONG r = reg.open((HANDLE)(ULONG_PTR)0x80000002, path);
    std::vector<WCHAR> gw = u2w(guid_to_braced_upper(*psDefUsage->pgActionID));
    auto set = [&](const char16_t *n, const std::vector<WCHAR> &v) { if (!r) r = reg.set(n, 1, v.data(), v.size() * sizeof(WCHAR)); };
    set(u"DefaultId", gw);
    set(u"CallbackDll", dll_w);
    if (!load_fn_str.empty()) set(u"CallbackAllocFunction", u2w(load_fn_str));
    if (!free_fn_str.empty()) set(u"CallbackFreeFunction", u2w(free_fn_str));
    if (!r) return TRUE;
    reg.undo();
    return fail((DWORD)r);
}

static WINAPI BOOL tt_WintrustGetDefaultForUsage(DWORD dwAction, const char *pszUsageOID, CRYPT_PROVIDER_DEFUSAGE_ *psUsage)
{
    if ((dwAction != DWACTION_ALLOCANDFILL_ && dwAction != DWACTION_FREE_) || !pszUsageOID || !psUsage)
        return fail(ERROR_INVALID_PARAMETER);
    std::string oid_str;
    if (!tt_peek_guest_astr(pszUsageOID, oid_str) || oid_str.empty())
        return fail(ERROR_INVALID_PARAMETER);
    if (!tt_mem_writable(psUsage, sizeof *psUsage) || psUsage->cbStruct != sizeof *psUsage)
        return fail(ERROR_INVALID_PARAMETER);

    auto ropen = (reg_open_t)WT_BUILTIN("advapi32", "RegOpenKeyExW");
    auto rclose = (reg_close_t)WT_BUILTIN("advapi32", "RegCloseKey");
    if (!ropen || !rclose) return fail(ERROR_CALL_NOT_IMPLEMENTED);

    HANDLE k = nullptr;
    LONG r = 0;
    {
        std::vector<WCHAR> path = u2w(std::string("Software\\Microsoft\\Cryptography\\Providers\\Trust\\Usages\\") + oid_str);
        r = ropen((HANDLE)(ULONG_PTR)0x80000002 /* HKLM */, path.data(), 0, 0x20019 /* KEY_READ */, &k);
    }
    if (r != 0) {
        /* Fallback built-in defaults matching Windows Softpub registration */
        GUID_ def_guid{};
        bool have_def = false;
        if (oid_str == "1.3.6.1.5.5.7.3.3") {
            def_guid = GUID_GENERIC_VERIFY_V2;
            have_def = true;
        } else if (oid_str == "1.3.6.1.5.5.7.3.1" || oid_str == "1.3.6.1.5.5.7.3.2" ||
                   oid_str == "1.3.6.1.4.1.311.10.3.3" || oid_str == "2.16.840.1.113730.4.1") {
            def_guid = GUID_HTTPSPROV_ACTION;
            have_def = true;
        }
        if (!have_def) return fail(ERROR_FILE_NOT_FOUND_);
        if (dwAction == DWACTION_ALLOCANDFILL_) {
            psUsage->gActionID = def_guid;
            return tt_SoftpubLoadDefUsageCallData(oid_str.c_str(), psUsage);
        }
        return tt_SoftpubFreeDefUsageCallData(oid_str.c_str(), psUsage);
    }

    WCHAR guid_w[128] = {}, dll_w[1024] = {}, fn_w[256] = {};
    bool has_guid = read_reg_wstr(k, (const WCHAR *)u"DefaultId", guid_w, 128);
    bool has_dll = read_reg_wstr(k, (const WCHAR *)u"CallbackDll", dll_w, 1024);
    const WCHAR *cb_val_name = (dwAction == DWACTION_ALLOCANDFILL_)
        ? (const WCHAR *)u"CallbackAllocFunction"
        : (const WCHAR *)u"CallbackFreeFunction";
    bool has_fn = read_reg_wstr(k, cb_val_name, fn_w, 256);
    rclose(k);

    GUID_ parsed_guid{};
    if (!has_guid || !parse_braced_guid(w2u(guid_w), parsed_guid)) return fail(ERROR_INVALID_DATA);
    if (dwAction == DWACTION_ALLOCANDFILL_) psUsage->gActionID = parsed_guid;

    if (has_dll && has_fn) {
        {
            std::string dll_u = w2u(dll_w);
            std::string fn_u = w2u(fn_w);
            const char *dll_base = dll_u.c_str();
            for (const char *p = dll_base; *p; p++) if (*p == '\\' || *p == '/') dll_base = p + 1;
            bool is_builtin_wt = !strcasecmp(dll_base, "wintrust.dll") || !strcasecmp(dll_base, "softpub.dll");
            /* Fast path for built-in wintrust/softpub default callbacks */
            if (is_builtin_wt && fn_u == "SoftpubLoadDefUsageCallData")
                return tt_SoftpubLoadDefUsageCallData(oid_str.c_str(), psUsage);
            if (is_builtin_wt && fn_u == "SoftpubFreeDefUsageCallData")
                return tt_SoftpubFreeDefUsageCallData(oid_str.c_str(), psUsage);
        }
        typedef HANDLE (WINAPI *loadlib_t)(const WCHAR *);
        typedef void *(WINAPI *getproc_t)(HANDLE, const char *);
        typedef BOOL (WINAPI *freelib_t)(HANDLE);
        typedef BOOL (WINAPI *defusage_cb_t)(const char *, CRYPT_PROVIDER_DEFUSAGE_ *);
        auto fn_load = (loadlib_t)WT_BUILTIN("kernel32", "LoadLibraryW");
        auto fn_proc = (getproc_t)WT_BUILTIN("kernel32", "GetProcAddress");
        auto fn_free = (freelib_t)WT_BUILTIN("kernel32", "FreeLibrary");
        if (fn_load && fn_proc) {
            struct DefUsageStrings {
                std::string oid;
                std::string fn;
            };
            tt::Box<DefUsageStrings> strs;
            if (!strs) return fail(ERROR_NOT_ENOUGH_MEMORY);
            strs->oid = std::move(oid_str);
            strs->fn = w2u(fn_w);
            std::string().swap(oid_str);
            HANDLE mod = fn_load(dll_w);
            if (!mod) return fail(ERROR_MOD_NOT_FOUND);
            tt::UnwindUndo mod_undo(mod, [](void *p) {
                if (auto f = (freelib_t)WT_BUILTIN("kernel32", "FreeLibrary")) f((HANDLE)p);
            }, false);
            auto cb = (defusage_cb_t)fn_proc(mod, strs->fn.c_str());
            if (!cb || !tt_code_callable((const void *)cb)) {
                mod_undo.end();
                if (fn_free) fn_free(mod);
                return fail(ERROR_PROC_NOT_FOUND);
            }
            /* Invoke guest callback unlocked */
            BOOL ok;
            { tt::AppCall app; ok = cb(strs->oid.c_str(), psUsage); }
            DWORD saved = tt_get_last_error();
            mod_undo.end();
            if (fn_free) fn_free(mod);
            if (!ok) tt_set_last_error(saved);
            return ok;
        }
    }

    if (dwAction == DWACTION_ALLOCANDFILL_) {
        psUsage->pDefPolicyCallbackData = nullptr;
        psUsage->pDefSIPClientData = nullptr;
    }
    return TRUE;
}

static WINAPI void tt_WintrustSetDefaultIncludePEPageHashes(BOOL fIncludePEPageHashes)
{
    g_default_include_pe_page_hashes.store(fIncludePEPageHashes != FALSE, std::memory_order_relaxed);
}

static WINAPI BOOL tt_WintrustLoadFunctionPointers(GUID_ *pgActionID, CRYPT_PROVIDER_FUNCTIONS_ *pPfns)
{
    if (!pPfns || !tt_mem_readable(pPfns, sizeof(DWORD))) return FALSE;
    if (!pgActionID || !tt_mem_readable(pgActionID, sizeof *pgActionID)) return fail(ERROR_INVALID_PARAMETER);
    constexpr DWORD min_cb = (DWORD)offsetof(CRYPT_PROVIDER_FUNCTIONS_, pfnCleanupPolicy);
    DWORD cb = pPfns->cbStruct;
    if (cb < min_cb) return FALSE;
    size_t copy_sz = std::min<size_t>(cb, sizeof *pPfns);
    if (!tt_mem_writable(pPfns, copy_sz)) return FALSE;

    GUID_ action_guid{};
    memcpy(&action_guid, pgActionID, sizeof action_guid);
    CRYPT_PROVIDER_FUNCTIONS_ cached{};
    bool hit = false;
    {
        tt::SysvScopedLock l(action_lock);
        if (g_action_cache) {
            for (const auto &e : *g_action_cache) {
                if (guid_eq(e.guid, action_guid)) {
                    cached = e.pfns;
                    hit = true;
                    break;
                }
            }
        }
    }
    if (hit) {
        memcpy(pPfns, &cached, copy_sz);
        pPfns->cbStruct = cb;
        return TRUE;
    }

    CRYPT_PROVIDER_FUNCTIONS_ f{};
    f.cbStruct = sizeof f;
    f.pfnAlloc = wt_alloc;
    f.pfnFree = wt_free;
    f.pfnAddStore2Chain = wt_add_store;
    f.pfnAddSgnr2Chain = wt_add_sgnr;
    f.pfnAddCert2Chain = wt_add_cert;
    f.pfnAddPrivData2Chain = wt_add_privdata;

    std::string g = guid_to_braced_upper(action_guid);
    std::vector<std::pair<std::string, HANDLE>> loaded_mods;
    f.pfnInitialize       = (LONG (WINAPI *)(PROV_DATA *))load_provider_from_reg(g, "Initialization", loaded_mods);
    f.pfnObjectTrust      = (LONG (WINAPI *)(PROV_DATA *))load_provider_from_reg(g, "Message", loaded_mods);
    f.pfnSignatureTrust   = (LONG (WINAPI *)(PROV_DATA *))load_provider_from_reg(g, "Signature", loaded_mods);
    f.pfnCertificateTrust = (LONG (WINAPI *)(PROV_DATA *))load_provider_from_reg(g, "Certificate", loaded_mods);
    f.pfnCertCheckPolicy  = (BOOL (WINAPI *)(PROV_DATA *, DWORD, BOOL, DWORD))load_provider_from_reg(g, "CertCheck", loaded_mods);
    f.pfnFinalPolicy      = (LONG (WINAPI *)(PROV_DATA *))load_provider_from_reg(g, "FinalPolicy", loaded_mods);
    f.pfnTestFinalPolicy  = (LONG (WINAPI *)(PROV_DATA *))load_provider_from_reg(g, "DiagnosticPolicy", loaded_mods);
    f.pfnCleanupPolicy    = (LONG (WINAPI *)(PROV_DATA *))load_provider_from_reg(g, "Cleanup", loaded_mods);

    bool any_reg = f.pfnInitialize || f.pfnObjectTrust || f.pfnSignatureTrust || f.pfnCertificateTrust ||
                   f.pfnCertCheckPolicy || f.pfnFinalPolicy || f.pfnTestFinalPolicy || f.pfnCleanupPolicy;
    if (!any_reg) {
        if (guid_eq(action_guid, GUID_GENERIC_VERIFY_V2)) {
            f.pfnInitialize = tt_SoftpubInitialize;
            f.pfnObjectTrust = tt_SoftpubLoadMessage;
            f.pfnSignatureTrust = tt_SoftpubLoadSignature;
            f.pfnCertificateTrust = tt_WintrustCertificateTrust;
            f.pfnCertCheckPolicy = tt_SoftpubCheckCert;
            f.pfnFinalPolicy = tt_SoftpubAuthenticode;
            f.pfnCleanupPolicy = tt_SoftpubCleanup;
        } else if (guid_eq(action_guid, GUID_TRUSTPROVIDER_TEST)) {
            f.pfnInitialize = tt_SoftpubInitialize;
            f.pfnObjectTrust = tt_SoftpubLoadMessage;
            f.pfnSignatureTrust = tt_SoftpubLoadSignature;
            f.pfnCertificateTrust = tt_WintrustCertificateTrust;
            f.pfnCertCheckPolicy = tt_SoftpubCheckCert;
            f.pfnFinalPolicy = tt_SoftpubAuthenticode;
            f.pfnTestFinalPolicy = tt_SoftpubDumpStructure;
            f.pfnCleanupPolicy = tt_SoftpubCleanup;
        } else if (guid_eq(action_guid, GUID_GENERIC_CERT_VERIFY)) {
            f.pfnInitialize = tt_SoftpubDefCertInit;
            f.pfnCertificateTrust = tt_WintrustCertificateTrust;
            f.pfnCertCheckPolicy = tt_SoftpubCheckCert;
            f.pfnFinalPolicy = tt_SoftpubAuthenticode;
            f.pfnCleanupPolicy = tt_SoftpubCleanup;
        } else if (guid_eq(action_guid, GUID_HTTPSPROV_ACTION)) {
            f.pfnInitialize = tt_SoftpubInitialize;
            f.pfnObjectTrust = tt_SoftpubLoadMessage;
            f.pfnSignatureTrust = tt_SoftpubLoadSignature;
            f.pfnCertificateTrust = tt_HTTPSCertificateTrust;
            f.pfnCertCheckPolicy = tt_SoftpubCheckCert;
            f.pfnFinalPolicy = tt_HTTPSFinalProv;
            f.pfnCleanupPolicy = tt_SoftpubCleanup;
        } else if (guid_eq(action_guid, GUID_GENERIC_CHAIN_VERIFY)) {
            f.pfnInitialize = tt_SoftpubInitialize;
            f.pfnObjectTrust = tt_SoftpubLoadMessage;
            f.pfnSignatureTrust = tt_SoftpubLoadSignature;
            f.pfnCertificateTrust = tt_GenericChainCertificateTrust;
            f.pfnCertCheckPolicy = tt_SoftpubCheckCert;
            f.pfnFinalPolicy = tt_GenericChainFinalProv;
            f.pfnCleanupPolicy = tt_SoftpubCleanup;
        } else if (guid_eq(action_guid, GUID_DRIVER_ACTION_VERIFY)) {
            f.pfnInitialize = tt_DriverInitializePolicy;
            f.pfnObjectTrust = tt_SoftpubLoadMessage;
            f.pfnSignatureTrust = tt_SoftpubLoadSignature;
            f.pfnCertificateTrust = tt_WintrustCertificateTrust;
            f.pfnCertCheckPolicy = tt_SoftpubCheckCert;
            f.pfnFinalPolicy = tt_DriverFinalPolicy;
            f.pfnCleanupPolicy = tt_DriverCleanupPolicy;
        } else if (guid_eq(action_guid, GUID_OFFICESIGN_ACTION_VERIFY)) {
            f.pfnInitialize = tt_OfficeInitializePolicy;
            f.pfnObjectTrust = tt_SoftpubLoadMessage;
            f.pfnSignatureTrust = tt_SoftpubLoadSignature;
            f.pfnCertificateTrust = tt_WintrustCertificateTrust;
            f.pfnCertCheckPolicy = tt_SoftpubCheckCert;
            f.pfnFinalPolicy = tt_SoftpubAuthenticode;
            f.pfnCleanupPolicy = tt_OfficeCleanupPolicy;
        } else {
            return FALSE;
        }
    }

    memcpy(pPfns, &f, copy_sz);
    pPfns->cbStruct = cb;
    {
        tt::SysvScopedLock l(action_lock);
        if (!g_action_cache) g_action_cache = new (std::nothrow) std::vector<ActionCacheEntry>();
        if (g_action_cache) {
            bool exists = false;
            for (auto &e : *g_action_cache) if (guid_eq(e.guid, action_guid)) { e.pfns = f; exists = true; break; }
            if (!exists && tt::try_vec_grow(*g_action_cache, g_action_cache->size() + 1u))
                g_action_cache->push_back(ActionCacheEntry{ action_guid, f });
        }
    }
    return TRUE;
}

static WINAPI LONG tt_WTHelperCertCheckValidSignature(PROV_DATA *pProvData)
{
    PROV_DATA pd{};
    if (!pProvData || !tt_peek_copy(&pd, pProvData, sizeof pd)) return (LONG)E_INVALIDARG_;
    if (pd.dwFinalError != 0) return (LONG)pd.dwFinalError;
    if (pd.csSigners == 0 || !pd.pasSigners) return (LONG)TRUST_E_NOSIGNATURE_;
    if (!tt_probe_read_array(pd.pasSigners, pd.csSigners, sizeof(PROV_SGNR))) return (LONG)E_INVALIDARG_;
    for (DWORD i = 0; i < pd.csSigners; i++) {
        PROV_SGNR sg{};
        if (!tt_peek_copy(&sg, &pd.pasSigners[i], sizeof sg)) return (LONG)E_INVALIDARG_;
        if (sg.dwError != 0) return (LONG)sg.dwError;
        if (sg.csCertChain > 0 && sg.pasCertChain) {
            PROV_CERT pc{};
            if (!tt_peek_copy(&pc, sg.pasCertChain, sizeof pc)) return (LONG)E_INVALIDARG_;
            if (pc.dwError != 0) return (LONG)pc.dwError;
        }
    }
    return 0; /* S_OK */
}

static WINAPI PROV_PRIVDATA *tt_WTHelperGetProvPrivateDataFromChain(PROV_DATA *pProvData, GUID_ *pgProviderID)
{
    PROV_DATA pd{};
    GUID_ gid{};
    if (!pProvData || !pgProviderID || !tt_peek_copy(&pd, pProvData, sizeof pd) ||
        !tt_peek_copy(&gid, pgProviderID, sizeof gid) || !pd.pasProvPrivData || !pd.csProvPrivData)
        return nullptr;
    if (!tt_probe_read_array(pd.pasProvPrivData, pd.csProvPrivData, sizeof(PROV_PRIVDATA)))
        return nullptr;
    for (DWORD i = 0; i < pd.csProvPrivData; i++) {
        if (guid_eq(pd.pasProvPrivData[i].gProviderID, gid))
            return &pd.pasProvPrivData[i];
    }
    return nullptr;
}

static WINAPI BOOL tt_WTHelperCertIsSelfSigned(DWORD dwEncoding, CERT_INFO *pCert)
{
    CERT_INFO ci{};
    if (!pCert || !tt_peek_copy(&ci, pCert, sizeof ci)) return fail(ERROR_INVALID_PARAMETER);
    if (ci.Issuer.cbData == 0 || ci.Subject.cbData == 0 ||
        !ci.Issuer.pbData || !ci.Subject.pbData ||
        !tt_mem_readable(ci.Issuer.pbData, ci.Issuer.cbData) ||
        !tt_mem_readable(ci.Subject.pbData, ci.Subject.cbData))
        return FALSE;
    typedef BOOL (WINAPI *cmp_t)(DWORD, const BLOB *, const BLOB *);
    auto pcmp = (cmp_t)WT_BUILTIN("crypt32", "CertCompareCertificateName");
    if (!pcmp || !pcmp(dwEncoding ? dwEncoding : 1, &ci.Issuer, &ci.Subject)) return FALSE;

    /* Check AKI against SKI / SerialNumber when present so reissued/cross-signed certs aren't misclassified */
    if (ci.cExtension && (!ci.rgExtension || !tt_probe_read_array(ci.rgExtension, ci.cExtension, sizeof(EXT))))
        return FALSE;
    bool has_aki2 = false, has_aki1 = false, has_ski = false;
    BLOB aki2_val{}, aki1_val{}, ski_val{};
    for (DWORD i = 0; i < ci.cExtension; i++) {
        EXT ex{};
        if (!tt_peek_copy(&ex, &ci.rgExtension[i], sizeof ex)) return FALSE;
        std::string oid;
        if (!ex.pszObjId || !tt_peek_guest_astr(ex.pszObjId, oid)) continue;
        if (oid == "2.5.29.35") { has_aki2 = true; aki2_val = ex.Value; }
        else if (oid == "2.5.29.1") { has_aki1 = true; aki1_val = ex.Value; }
        else if (oid == "2.5.29.14") { has_ski = true; ski_val = ex.Value; }
    }
    if (ci.SerialNumber.cbData && (!ci.SerialNumber.pbData || !tt_mem_readable(ci.SerialNumber.pbData, ci.SerialNumber.cbData)))
        return FALSE;
    DWORD err = 0;
    if (has_aki2 && aki2_val.cbData && aki2_val.pbData && tt_mem_readable(aki2_val.pbData, aki2_val.cbData)) {
        AKI2 *a = (AKI2 *)decode_alloc(x509_type(X509_AUTHORITY_KEY_ID2_ID), aki2_val.pbData, aki2_val.cbData, &err);
        if (a) {
            bool ok = true;
            if (a->AuthorityCertSerialNumber.cbData && !int_eq_blob(a->AuthorityCertSerialNumber, ci.SerialNumber))
                ok = false;
            if (ok && a->KeyId.cbData && has_ski && ski_val.cbData && ski_val.pbData && tt_mem_readable(ski_val.pbData, ski_val.cbData)) {
                BLOB *ski = (BLOB *)decode_alloc(x509_type(X509_OCTET_STRING_ID), ski_val.pbData, ski_val.cbData, &err);
                if (ski) {
                    if (ski->cbData != a->KeyId.cbData || (ski->cbData && memcmp(ski->pbData, a->KeyId.pbData, ski->cbData) != 0))
                        ok = false;
                    tt_heap_free(ski);
                }
            }
            tt_heap_free(a);
            if (!ok) return FALSE;
        }
    } else if (has_aki1 && aki1_val.cbData && aki1_val.pbData && tt_mem_readable(aki1_val.pbData, aki1_val.cbData)) {
        AKI *a = (AKI *)decode_alloc(x509_type(X509_AUTHORITY_KEY_ID_ID), aki1_val.pbData, aki1_val.cbData, &err);
        if (a) {
            bool ok = true;
            if (a->CertSerialNumber.cbData && !int_eq_blob(a->CertSerialNumber, ci.SerialNumber))
                ok = false;
            tt_heap_free(a);
            if (!ok) return FALSE;
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_TrustIsCertificateSelfSigned(const CERT_CONTEXT *c, DWORD dwEncoding, DWORD dwFlags)
{
    (void)dwEncoding; (void)dwFlags;
    CERT_CONTEXT cc{};
    if (!c || !tt_peek_copy(&cc, c, sizeof cc) || !cc.pCertInfo || !tt_mem_readable(cc.pCertInfo, sizeof(CERT_INFO))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_WTHelperCertIsSelfSigned(cc.dwCertEncodingType, cc.pCertInfo)) return FALSE;
    if (cc.pbCertEncoded && cc.cbCertEncoded) {
        if (!tt_mem_readable(cc.pbCertEncoded, cc.cbCertEncoded)) return FALSE;
        DWORD verr = 0;
        if (!verify_signed_blob(cc.pbCertEncoded, cc.cbCertEncoded, &cc.pCertInfo->SubjectPublicKeyInfo, &verr))
            return FALSE;
    }
    return TRUE;
}

static const WCHAR *wt_guest_empty_wstr(void)
{
    static WCHAR *s_empty = nullptr;
    WCHAR *cur = __atomic_load_n(&s_empty, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cur != nullptr, 1)) return cur;
    WCHAR *p = static_cast<WCHAR *>(tt_heap_alloc(sizeof(WCHAR), true));
    if (!p) return nullptr;
    WCHAR *expected = nullptr;
    if (!__atomic_compare_exchange_n(&s_empty, &expected, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        tt_heap_free(p);
        return expected;
    }
    return p;
}

static WINAPI const WCHAR *tt_WTHelperGetFileName(WINTRUST_DATA_ *d)
{
    WINTRUST_DATA_ wd{};
    if (!d || !tt_peek_copy(&wd, d, offsetof(WINTRUST_DATA_, pChoice) + sizeof(void *))) return nullptr;
    if (!wd.pChoice) return wt_guest_empty_wstr();
    if (wd.dwUnionChoice == 1 /* WTD_CHOICE_FILE */) {
        WINTRUST_FILE_INFO_ fi{};
        if (!tt_peek_copy(&fi, wd.pChoice, offsetof(WINTRUST_FILE_INFO_, hFile))) return wt_guest_empty_wstr();
        return fi.pcwszFilePath ? fi.pcwszFilePath : wt_guest_empty_wstr();
    }
    if (wd.dwUnionChoice == 2 /* WTD_CHOICE_CATALOG */) {
        WINTRUST_CATALOG_INFO_ ci{};
        if (!tt_peek_copy(&ci, wd.pChoice, offsetof(WINTRUST_CATALOG_INFO_, hMemberFile))) return wt_guest_empty_wstr();
        return ci.pcwszMemberFilePath ? ci.pcwszMemberFilePath : wt_guest_empty_wstr();
    }
    return wt_guest_empty_wstr();
}

static WINAPI HANDLE tt_WTHelperGetFileHandle(WINTRUST_DATA_ *d)
{
    WINTRUST_DATA_ wd{};
    if (!d || !tt_peek_copy(&wd, d, offsetof(WINTRUST_DATA_, pChoice) + sizeof(void *)) || !wd.pChoice)
        return (HANDLE)(intptr_t)-1;
    HANDLE h = nullptr;
    if (wd.dwUnionChoice == 1 /* WTD_CHOICE_FILE */) {
        WINTRUST_FILE_INFO_ fi{};
        if (!tt_peek_copy(&fi, wd.pChoice, offsetof(WINTRUST_FILE_INFO_, pgKnownSubject))) return (HANDLE)(intptr_t)-1;
        h = fi.hFile;
    } else if (wd.dwUnionChoice == 2 /* WTD_CHOICE_CATALOG */) {
        WINTRUST_CATALOG_INFO_ ci{};
        if (!tt_peek_copy(&ci, wd.pChoice, offsetof(WINTRUST_CATALOG_INFO_, pbCalculatedFileHash))) return (HANDLE)(intptr_t)-1;
        h = ci.hMemberFile;
    } else {
        return (HANDLE)(intptr_t)-1;
    }
    return h ? h : (HANDLE)(intptr_t)-1;
}

/* ---- Checked packer for caller-buffer CryptoAPI/WinTrust decoded structures ---- */
struct WvtPacker {
    BYTE *base = nullptr;
    size_t cap = 0;
    size_t pos = 0;
    bool overflow = false;

    void *take(size_t n, size_t align)
    {
        if (overflow) return nullptr;
        size_t a = align > alignof(void *) ? alignof(void *) : (align ? align : 1);
        size_t rem = pos & (a - 1);
        if (rem) {
            size_t pad = a - rem;
            if (!tt::checked_add(pos, pad, &pos)) { overflow = true; return nullptr; }
        }
        size_t next = 0;
        if (!tt::checked_add(pos, n, &next) || next > 0x7FFFFFFFu) { overflow = true; return nullptr; }
        void *p = (base && next <= cap) ? (base + pos) : nullptr;
        pos = next;
        return p;
    }
    template <class T> T *alloc(size_t count = 1)
    {
        if (!count) return nullptr;
        size_t total = 0;
        if (!tt::checked_mul(sizeof(T), count, &total)) { overflow = true; return nullptr; }
        T *p = (T *)take(total, alignof(T));
        if (p) memset((void *)p, 0, total);
        return p;
    }
    BYTE *bytes(const void *d, size_t n)
    {
        if (!n) return nullptr;
        BYTE *p = (BYTE *)take(n, 1);
        if (p && d) memcpy(p, d, n);
        return p;
    }
    char *str(const std::string &s)
    {
        size_t n = 0;
        if (!tt::checked_add(s.size(), (size_t)1, &n)) { overflow = true; return nullptr; }
        BYTE *p = (BYTE *)take(n, 1);
        if (p) {
            if (!s.empty()) memcpy(p, s.data(), s.size());
            p[s.size()] = 0;
        }
        return (char *)p;
    }
    WCHAR *wstr(const std::vector<WCHAR> &w)
    {
        size_t count = (!w.empty() && w.back() == 0) ? w.size() : (w.size() + 1);
        size_t bytes_n = 0;
        if (!tt::checked_mul(count, sizeof(WCHAR), &bytes_n)) { overflow = true; return nullptr; }
        WCHAR *p = (WCHAR *)take(bytes_n, sizeof(WCHAR));
        if (p) {
            if (!w.empty()) memcpy(p, w.data(), w.size() * sizeof(WCHAR));
            p[count - 1] = 0;
        }
        return p;
    }
    WCHAR *wstr(const tt::TryBuf &w)
    {
        size_t n = w.size() / sizeof(WCHAR);
        const WCHAR *wp = (const WCHAR *)w.data();
        size_t count = (n > 0 && wp[n - 1] == 0) ? n : (n + 1);
        size_t bytes_n = 0;
        if (!tt::checked_mul(count, sizeof(WCHAR), &bytes_n)) { overflow = true; return nullptr; }
        WCHAR *p = (WCHAR *)take(bytes_n, sizeof(WCHAR));
        if (p) {
            if (n) memcpy(p, wp, n * sizeof(WCHAR));
            p[count - 1] = 0;
        }
        return p;
    }
};

/* ---- WTHelperGetKnownUsages & FindCertsByIssuer ---- */
pthread_mutex_t known_usages_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<void *> *g_known_usage_allocs;

static WINAPI BOOL collect_known_usage_cb(const void *info, void *arg)
{
    if (info && arg) static_cast<std::vector<const void *> *>(arg)->push_back(info);
    return TRUE;
}

static WINAPI BOOL tt_WTHelperGetKnownUsages(DWORD action, const void ***usages)
{
    if (!usages || !tt_mem_writable(usages, sizeof *usages)) return fail(ERROR_INVALID_PARAMETER);
    if (action == 1) {
        typedef BOOL (WINAPI *enum_oid_cb_t)(const void *, void *);
        typedef BOOL (WINAPI *enum_oid_t)(DWORD, DWORD, void *, enum_oid_cb_t);
        auto fn_enum = (enum_oid_t)WT_BUILTIN("crypt32", "CryptEnumOIDInfo");
        if (!fn_enum) return fail(ERROR_CALL_NOT_IMPLEMENTED);
        std::vector<const void *> list;
        fn_enum(7 /* CRYPT_ENHKEY_USAGE_OID_GROUP_ID */, 0, &list, collect_known_usage_cb);
        size_t alloc_bytes = (list.size() + 1) * sizeof(const void *);
        const void **arr = (const void **)tt_heap_alloc(alloc_bytes, true);
        if (!arr) return fail(14 /* ERROR_OUTOFMEMORY */);
        for (size_t i = 0; i < list.size(); i++) arr[i] = list[i];
        arr[list.size()] = nullptr;
        bool ok = false;
        {
            tt::SysvScopedLock l(known_usages_lock);
            if (!g_known_usage_allocs) g_known_usage_allocs = new (std::nothrow) std::vector<void *>();
            if (g_known_usage_allocs && tt::try_vec_grow(*g_known_usage_allocs, g_known_usage_allocs->size() + 1u)) {
                g_known_usage_allocs->push_back((void *)arr);
                ok = true;
            }
        }
        if (!ok) { tt_heap_free(arr); return fail(14 /* ERROR_OUTOFMEMORY */); }
        if (!tt_poke_copy(usages, &arr, sizeof(arr))) {
            {
                tt::SysvScopedLock l(known_usages_lock);
                if (g_known_usage_allocs) {
                    for (auto it = g_known_usage_allocs->begin(); it != g_known_usage_allocs->end(); ++it) {
                        if (*it == (void *)arr) { g_known_usage_allocs->erase(it); break; }
                    }
                }
            }
            tt_heap_free(arr);
            return fail(ERROR_INVALID_PARAMETER);
        }
        return TRUE;
    }
    if (action == 2) {
        void *p = (void *)*usages;
        if (!p) return TRUE;
        bool owned = false;
        {
            tt::SysvScopedLock l(known_usages_lock);
            if (g_known_usage_allocs) {
                for (auto it = g_known_usage_allocs->begin(); it != g_known_usage_allocs->end(); ++it) {
                    if (*it == p) { g_known_usage_allocs->erase(it); owned = true; break; }
                }
            }
        }
        if (!owned) return fail(ERROR_INVALID_PARAMETER);
        tt_heap_free(p);
        *usages = nullptr;
        return TRUE;
    }
    return fail(ERROR_INVALID_PARAMETER);
}

struct MatchedCertChain {
    std::vector<BYTE> cert_der;
    bool has_kpi = false;
    std::vector<WCHAR> container_w;
    std::vector<WCHAR> prov_w;
    DWORD prov_type = 0;
    DWORD prov_flags = 0;
    DWORD key_spec = 0;
};

static WINAPI LONG tt_FindCertsByIssuer(CERT_CHAIN_ *pCertChains, DWORD *pcbCertChains, DWORD *pcCertChains,
                                        BYTE *pbEncodedIssuerName, DWORD cbEncodedIssuerName,
                                        const WCHAR *pwszPurpose, DWORD dwKeySpec)
{
    if (!pcbCertChains || !pcCertChains ||
        !tt_mem_writable(pcbCertChains, sizeof(DWORD)) || !tt_mem_writable(pcCertChains, sizeof(DWORD)))
        return (LONG)E_INVALIDARG_;
    if (cbEncodedIssuerName > 0 && (!pbEncodedIssuerName || !tt_mem_readable(pbEncodedIssuerName, 1)))
        return (LONG)E_INVALIDARG_;
    std::string purpose_oid;
    if (pwszPurpose) {
        std::u16string pw;
        if (!tt_peek_guest_wstr(pwszPurpose, pw)) return (LONG)E_INVALIDARG_;
        if (!pw.empty()) {
            std::string pu = w2u(reinterpret_cast<const WCHAR *>(pw.c_str()));
            if (!strcasecmp(pu.c_str(), "ClientAuth")) purpose_oid = "1.3.6.1.5.5.7.3.2";
            else if (!strcasecmp(pu.c_str(), "ServerAuth")) purpose_oid = "1.3.6.1.5.5.7.3.1";
            else if (!strcasecmp(pu.c_str(), "CodeSigning")) purpose_oid = "1.3.6.1.5.5.7.3.3";
            else purpose_oid = pu;
        }
    }

    typedef BOOL (WINAPI *get_prop_t)(const CERT_CONTEXT *, DWORD, void *, DWORD *);
    auto fn_get_prop = (get_prop_t)WT_BUILTIN("crypt32", "CertGetCertificateContextProperty");

    std::vector<MatchedCertChain> matches;
    void *hstore = system_store_open("MY");
    if (hstore) {
        auto certs = store_certs(hstore);
        for (const CERT_CONTEXT *c : certs) {
            if (!c || !c->pCertInfo || !c->pbCertEncoded || !c->cbCertEncoded) continue;
            if (cbEncodedIssuerName > 0) {
                const BLOB &iss = c->pCertInfo->Issuer;
                if (iss.cbData != cbEncodedIssuerName || !iss.pbData ||
                    !tt_mem_readable(pbEncodedIssuerName, cbEncodedIssuerName) ||
                    memcmp(iss.pbData, pbEncodedIssuerName, cbEncodedIssuerName) != 0)
                    continue;
            }
            if (!purpose_oid.empty()) {
                /* If cert carries an EKU extension, require the requested OID */
                bool eku_present = false, eku_ok = false;
                for (DWORD ei = 0; ei < c->pCertInfo->cExtension; ei++) {
                    const EXT &ex = c->pCertInfo->rgExtension[ei];
                    if (ex.pszObjId && strcmp(ex.pszObjId, "2.5.29.37") == 0 && ex.Value.pbData && ex.Value.cbData) {
                        eku_present = true;
                        DWORD derr = 0;
                        USAGE *u = (USAGE *)decode_alloc(x509_type(36), ex.Value.pbData, ex.Value.cbData, &derr);
                        if (u) {
                            for (DWORD ui = 0; ui < u->cUsageIdentifier; ui++) {
                                if (u->rgpszUsageIdentifier[ui] && strcmp(u->rgpszUsageIdentifier[ui], purpose_oid.c_str()) == 0) {
                                    eku_ok = true;
                                    break;
                                }
                            }
                            tt_heap_free(u);
                        }
                        break;
                    }
                }
                if (eku_present && !eku_ok) continue;
            }

            MatchedCertChain mc;
            if (c->cbCertEncoded && c->pbCertEncoded) {
                if (!tt::try_vec_grow(mc.cert_der, c->cbCertEncoded)) {
                    for (const CERT_CONTEXT *cc : certs) cert_free(cc);
                    store_close(hstore);
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return (LONG)0x8007000Eu /* E_OUTOFMEMORY */;
                }
                mc.cert_der.assign(c->pbCertEncoded, c->pbCertEncoded + c->cbCertEncoded);
            }
            if (fn_get_prop) {
                DWORD ksz = 0;
                if (fn_get_prop(c, 2 /* CERT_KEY_PROV_INFO_PROP_ID */, nullptr, &ksz) && ksz >= sizeof(KEY_PROV_INFO)) {
                    std::vector<BYTE> kbuf;
                    if (tt::try_vec_grow(kbuf, ksz)) {
                        kbuf.resize(ksz);
                        if (fn_get_prop(c, 2, kbuf.data(), &ksz)) {
                            const KEY_PROV_INFO *kpi = (const KEY_PROV_INFO *)kbuf.data();
                            mc.has_kpi = true;
                            mc.prov_type = kpi->dwProvType;
                            mc.prov_flags = kpi->dwFlags;
                            mc.key_spec = kpi->dwKeySpec;
                            if (kpi->pwszContainerName) {
                                size_t cl = 0; while (kpi->pwszContainerName[cl]) cl++;
                                if (tt::try_vec_grow(mc.container_w, cl + 1))
                                    mc.container_w.assign(kpi->pwszContainerName, kpi->pwszContainerName + cl + 1);
                            }
                            if (kpi->pwszProvName) {
                                size_t pl = 0; while (kpi->pwszProvName[pl]) pl++;
                                if (tt::try_vec_grow(mc.prov_w, pl + 1))
                                    mc.prov_w.assign(kpi->pwszProvName, kpi->pwszProvName + pl + 1);
                            }
                        }
                    }
                }
            }
            if (dwKeySpec != 0 && (!mc.has_kpi || mc.key_spec != dwKeySpec)) continue;
            if (!tt::try_vec_grow(matches, matches.size() + 1u)) {
                for (const CERT_CONTEXT *cc : certs) cert_free(cc);
                store_close(hstore);
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return (LONG)0x8007000Eu /* E_OUTOFMEMORY */;
            }
            matches.push_back(std::move(mc));
        }
        for (const CERT_CONTEXT *c : certs) cert_free(c);
        store_close(hstore);
    }

    if (matches.empty()) {
        *pcbCertChains = 0;
        *pcCertChains = 0;
        tt_set_last_error(E_NOT_FOUND);
        return (LONG)E_NOT_FOUND; /* CRYPT_E_NOT_FOUND */
    }

    auto build = [&](WvtPacker &pk) {
        CERT_CHAIN_ *arr = pk.alloc<CERT_CHAIN_>(matches.size());
        for (size_t i = 0; i < matches.size(); i++) {
            const MatchedCertChain &m = matches[i];
            BLOB *cb = pk.alloc<BLOB>(1);
            BYTE *der = pk.bytes(m.cert_der.data(), m.cert_der.size());
            WCHAR *cont = m.container_w.empty() ? nullptr : pk.wstr(m.container_w);
            WCHAR *prov = m.prov_w.empty() ? nullptr : pk.wstr(m.prov_w);
            if (cb) { cb->cbData = (DWORD)m.cert_der.size(); cb->pbData = der; }
            if (arr) {
                arr[i].cCerts = 1;
                arr[i].certs = cb;
                arr[i].keyLocatorInfo.pwszContainerName = cont;
                arr[i].keyLocatorInfo.pwszProvName = prov;
                arr[i].keyLocatorInfo.dwProvType = m.prov_type;
                arr[i].keyLocatorInfo.dwFlags = m.prov_flags;
                arr[i].keyLocatorInfo.dwKeySpec = m.key_spec;
            }
        }
    };

    WvtPacker sz;
    build(sz);
    if (sz.overflow) return (LONG)0x8007000Eu; /* E_OUTOFMEMORY */
    if (!pCertChains) {
        *pcbCertChains = (DWORD)sz.pos;
        *pcCertChains = (DWORD)matches.size();
        return 0; /* S_OK */
    }
    if (*pcbCertChains < sz.pos) {
        *pcbCertChains = (DWORD)sz.pos;
        *pcCertChains = (DWORD)matches.size();
        return (LONG)0x800700EAu; /* HRESULT_FROM_WIN32(ERROR_MORE_DATA) */
    }
    if (!tt_mem_writable(pCertChains, sz.pos)) return (LONG)E_INVALIDARG_;
    WvtPacker pk{ (BYTE *)pCertChains, sz.pos, 0, false };
    build(pk);
    *pcbCertChains = (DWORD)sz.pos;
    *pcCertChains = (DWORD)matches.size();
    return 0; /* S_OK */
}

/* ---- Server registration entry points (Softpub, mscat32, mssip32) ---- */
static void init_reg_entry(CRYPT_TRUST_REG_ENTRY_ &e, const WCHAR *dll, const WCHAR *fn)
{
    e.cbStruct = sizeof e;
    e.pwszDLLName = (WCHAR *)dll;
    e.pwszFunctionName = (WCHAR *)fn;
}

static bool register_sip_guid(const GUID_ &guid, const WCHAR *magic_num)
{
    typedef BOOL (WINAPI *sip_add_t)(SIP_ADD_NEWPROVIDER_WT_ *);
    auto fn_add = (sip_add_t)WT_BUILTIN("crypt32", "CryptSIPAddProvider");
    if (!fn_add) return false;
    GUID_ g = guid;
    SIP_ADD_NEWPROVIDER_WT_ p{};
    p.cbStruct = sizeof p;
    p.pgSubject = &g;
    p.pwszDLLFileName = (WCHAR *)u"WINTRUST.DLL";
    p.pwszMagicNumber = (WCHAR *)magic_num;
    p.pwszGetFuncName = (WCHAR *)u"CryptSIPGetSignedDataMsg";
    p.pwszPutFuncName = (WCHAR *)u"CryptSIPPutSignedDataMsg";
    p.pwszCreateFuncName = (WCHAR *)u"CryptSIPCreateIndirectData";
    p.pwszVerifyFuncName = (WCHAR *)u"CryptSIPVerifyIndirectData";
    p.pwszRemoveFuncName = (WCHAR *)u"CryptSIPRemoveSignedDataMsg";
    return fn_add(&p) != FALSE;
}

static void unregister_sip_guid(const GUID_ &guid)
{
    typedef BOOL (WINAPI *sip_rem_t)(GUID_ *);
    auto fn_rem = (sip_rem_t)WT_BUILTIN("crypt32", "CryptSIPRemoveProvider");
    if (!fn_rem) return;
    GUID_ g = guid;
    fn_rem(&g);
}

static WINAPI LONG tt_SoftpubDllRegisterServer(void)
{
    bool ok = true;
    const WCHAR *wt_dll = (const WCHAR *)u"WINTRUST.DLL";

    auto reg_act = [&](const GUID_ &g, const WCHAR *init_fn, const WCHAR *msg_fn, const WCHAR *sig_fn,
                       const WCHAR *cert_fn, const WCHAR *chk_fn, const WCHAR *final_fn,
                       const WCHAR *diag_fn, const WCHAR *clean_fn) {
        CRYPT_REGISTER_ACTIONID_ r{};
        r.cbStruct = sizeof r;
        if (init_fn)  init_reg_entry(r.sInitProvider, wt_dll, init_fn);
        if (msg_fn)   init_reg_entry(r.sObjectProvider, wt_dll, msg_fn);
        if (sig_fn)   init_reg_entry(r.sSignatureProvider, wt_dll, sig_fn);
        if (cert_fn)  init_reg_entry(r.sCertificateProvider, wt_dll, cert_fn);
        if (chk_fn)   init_reg_entry(r.sCertificatePolicyProvider, wt_dll, chk_fn);
        if (final_fn) init_reg_entry(r.sFinalPolicyProvider, wt_dll, final_fn);
        if (diag_fn)  init_reg_entry(r.sTestPolicyProvider, wt_dll, diag_fn);
        if (clean_fn) init_reg_entry(r.sCleanupProvider, wt_dll, clean_fn);
        GUID_ gid = g;
        if (!tt_WintrustAddActionID(&gid, 0, &r)) ok = false;
    };

    const WCHAR *sp_init  = (const WCHAR *)u"SoftpubInitialize";
    const WCHAR *sp_msg   = (const WCHAR *)u"SoftpubLoadMessage";
    const WCHAR *sp_sig   = (const WCHAR *)u"SoftpubLoadSignature";
    const WCHAR *wt_cert  = (const WCHAR *)u"WintrustCertificateTrust";
    const WCHAR *sp_chk   = (const WCHAR *)u"SoftpubCheckCert";
    const WCHAR *sp_fin   = (const WCHAR *)u"SoftpubAuthenticode";
    const WCHAR *sp_cln   = (const WCHAR *)u"SoftpubCleanup";

    reg_act(GUID_GENERIC_VERIFY_V2, sp_init, sp_msg, sp_sig, wt_cert, sp_chk, sp_fin, nullptr, sp_cln);
    reg_act(GUID_TRUSTPROVIDER_TEST, sp_init, sp_msg, sp_sig, wt_cert, sp_chk, sp_fin, (const WCHAR *)u"SoftpubDumpStructure", sp_cln);
    reg_act(GUID_GENERIC_CERT_VERIFY, (const WCHAR *)u"SoftpubDefCertInit", nullptr, nullptr, wt_cert, sp_chk, sp_fin, nullptr, sp_cln);
    reg_act(GUID_HTTPSPROV_ACTION, sp_init, sp_msg, sp_sig, (const WCHAR *)u"HTTPSCertificateTrust", sp_chk, (const WCHAR *)u"HTTPSFinalProv", nullptr, sp_cln);
    reg_act(GUID_GENERIC_CHAIN_VERIFY, sp_init, sp_msg, sp_sig, (const WCHAR *)u"GenericChainCertificateTrust", sp_chk, (const WCHAR *)u"GenericChainFinalProv", nullptr, sp_cln);
    reg_act(GUID_DRIVER_ACTION_VERIFY, (const WCHAR *)u"DriverInitializePolicy", sp_msg, sp_sig, wt_cert, sp_chk, (const WCHAR *)u"DriverFinalPolicy", nullptr, (const WCHAR *)u"DriverCleanupPolicy");
    reg_act(GUID_OFFICESIGN_ACTION_VERIFY, (const WCHAR *)u"OfficeInitializePolicy", sp_msg, sp_sig, wt_cert, sp_chk, sp_fin, nullptr, (const WCHAR *)u"OfficeCleanupPolicy");

    auto reg_usage = [&](const char *oid, const GUID_ &g) {
        GUID_ gid = g;
        CRYPT_PROVIDER_REGDEFUSAGE_ u{};
        u.cbStruct = sizeof u;
        u.pgActionID = &gid;
        u.pwszDllName = (WCHAR *)wt_dll;
        u.pwszLoadCallbackDataFunctionName = (char *)"SoftpubLoadDefUsageCallData";
        u.pwszFreeCallbackDataFunctionName = (char *)"SoftpubFreeDefUsageCallData";
        if (!tt_WintrustAddDefaultForUsage(oid, &u)) ok = false;
    };
    reg_usage("1.3.6.1.5.5.7.3.3", GUID_GENERIC_VERIFY_V2);
    reg_usage("1.3.6.1.5.5.7.3.1", GUID_HTTPSPROV_ACTION);
    reg_usage("1.3.6.1.5.5.7.3.2", GUID_HTTPSPROV_ACTION);

    return ok ? 0 /* S_OK */ : 1 /* S_FALSE */;
}

static WINAPI LONG tt_SoftpubDllUnregisterServer(void)
{
    static const GUID_ actions[] = {
        GUID_GENERIC_VERIFY_V2, GUID_TRUSTPROVIDER_TEST, GUID_GENERIC_CERT_VERIFY,
        GUID_HTTPSPROV_ACTION, GUID_GENERIC_CHAIN_VERIFY, GUID_DRIVER_ACTION_VERIFY,
        GUID_OFFICESIGN_ACTION_VERIFY,
    };
    for (GUID_ g : actions) tt_WintrustRemoveActionID(&g);
    return 0; /* S_OK */
}

static constexpr GUID_ GUID_SIP_FLAT    = { 0xDE351A42, 0x8E59, 0x11D0, { 0x8C,0x47,0x00,0xC0,0x4F,0xC2,0x95,0xEE } };
static constexpr GUID_ GUID_SIP_CATALOG = { 0xDE351A43, 0x8E59, 0x11D0, { 0x8C,0x47,0x00,0xC0,0x4F,0xC2,0x95,0xEE } };
static constexpr GUID_ GUID_SIP_PE      = { 0xC689AAB8, 0x8E78, 0x11D0, { 0x8C,0x47,0x00,0xC0,0x4F,0xC2,0x95,0xEE } };
static constexpr GUID_ GUID_SIP_JAVA    = { 0xC689AAB9, 0x8E78, 0x11D0, { 0x8C,0x47,0x00,0xC0,0x4F,0xC2,0x95,0xEE } };
static constexpr GUID_ GUID_SIP_CAB     = { 0xC689AABA, 0x8E78, 0x11D0, { 0x8C,0x47,0x00,0xC0,0x4F,0xC2,0x95,0xEE } };
static constexpr GUID_ GUID_SIP_CTL     = { 0x9BA61D3F, 0xE73A, 0x11D0, { 0x8C,0xD2,0x00,0xC0,0x4F,0xC2,0x95,0xEE } };

static WINAPI LONG tt_mscat32DllRegisterServer(void)
{
    typedef BOOL (WINAPI *reg_oid_t)(DWORD, const char *, const char *, const WCHAR *, const char *);
    auto fn_reg = (reg_oid_t)WT_BUILTIN("crypt32", "CryptRegisterOIDFunction");
    if (fn_reg) {
        const WCHAR *dll = (const WCHAR *)u"WINTRUST.DLL";
        fn_reg(1 /* X509_ASN_ENCODING */, "CryptDllEncodeObject", OID_CAT_NAMEVALUE, dll, "WVTAsn1CatNameValueEncode");
        fn_reg(1, "CryptDllDecodeObject", OID_CAT_NAMEVALUE, dll, "WVTAsn1CatNameValueDecode");
        fn_reg(1, "CryptDllEncodeObject", OID_CAT_MEMBERINFO, dll, "WVTAsn1CatMemberInfoEncode");
        fn_reg(1, "CryptDllDecodeObject", OID_CAT_MEMBERINFO, dll, "WVTAsn1CatMemberInfoDecode");
    }
    register_sip_guid(GUID_SIP_CATALOG, nullptr);
    return 0; /* S_OK */
}

static WINAPI LONG tt_mscat32DllUnregisterServer(void)
{
    DWORD saved = tt_get_last_error();
    typedef BOOL (WINAPI *unreg_oid_t)(DWORD, const char *, const char *);
    auto fn_unreg = (unreg_oid_t)WT_BUILTIN("crypt32", "CryptUnregisterOIDFunction");
    if (fn_unreg) {
        fn_unreg(1, "CryptDllEncodeObject", OID_CAT_NAMEVALUE);
        fn_unreg(1, "CryptDllDecodeObject", OID_CAT_NAMEVALUE);
        fn_unreg(1, "CryptDllEncodeObject", OID_CAT_MEMBERINFO);
        fn_unreg(1, "CryptDllDecodeObject", OID_CAT_MEMBERINFO);
    }
    unregister_sip_guid(GUID_SIP_CATALOG);
    tt_set_last_error(saved);
    return 0; /* S_OK */
}

static WINAPI LONG tt_mssip32DllRegisterServer(void)
{
    bool ok = true;
    ok = register_sip_guid(GUID_SIP_FLAT, nullptr) && ok;
    ok = register_sip_guid(GUID_SIP_CAB, (const WCHAR *)u"MSCF") && ok;
    ok = register_sip_guid(GUID_SIP_PE, (const WCHAR *)u"0x00004550") && ok;
    ok = register_sip_guid(GUID_SIP_JAVA, (const WCHAR *)u"0xcafebabe") && ok;
    ok = register_sip_guid(GUID_SIP_CATALOG, nullptr) && ok;
    ok = register_sip_guid(GUID_SIP_CTL, nullptr) && ok;
    return ok ? 0 /* S_OK */ : 1 /* S_FALSE */;
}

static WINAPI LONG tt_mssip32DllUnregisterServer(void)
{
    unregister_sip_guid(GUID_SIP_FLAT);
    unregister_sip_guid(GUID_SIP_CAB);
    unregister_sip_guid(GUID_SIP_PE);
    unregister_sip_guid(GUID_SIP_JAVA);
    unregister_sip_guid(GUID_SIP_CATALOG);
    unregister_sip_guid(GUID_SIP_CTL);
    return 0; /* S_OK */
}

/* ---- CryptCATAdmin* ---- */
static WINAPI BOOL tt_CryptCATAdminPauseServiceForBackup(DWORD dwFlags, BOOL fResume)
{
    if (dwFlags != 0) return fail(ERROR_INVALID_PARAMETER);
    g_cat_backup_paused.store(fResume == FALSE, std::memory_order_relaxed);
    return TRUE;
}
static BOOL register_and_poke_cat_admin(cat_admin *c, void **out)
{
    uint64_t cid = 0;
    {
        tt::SysvScopedLock l(cat_lock);
        cid = g_next_cat_admin_id++;
        c->id = cid;
        if (!g_cat_admins) g_cat_admins = new (std::nothrow) std::vector<cat_admin *>();
        if (!g_cat_admins || !tt::try_vec_grow(*g_cat_admins, g_cat_admins->size() + 1)) {
            delete c;
            return fail(ERROR_NOT_ENOUGH_MEMORY);
        }
        g_cat_admins->push_back(c);
    }
    if (!tt_poke(out, (void *)c)) {
        bool erased = false;
        {
            tt::SysvScopedLock l(cat_lock);
            if (g_cat_admins) {
                for (auto it = g_cat_admins->begin(); it != g_cat_admins->end(); ++it) {
                    if (*it == c && (*it)->id == cid) { g_cat_admins->erase(it); erased = true; break; }
                }
            }
        }
        if (erased) delete c;
        return fail(ERROR_INVALID_PARAMETER);
    }
    return TRUE;
}
static WINAPI BOOL tt_CryptCATAdminAcquireContext(void **out, const GUID_ *subsystem, DWORD flags)
{
    tt::KeepErrno keep_errno;
    if (!out || !tt_mem_writable(out, sizeof *out)) return fail(ERROR_INVALID_PARAMETER);
    if (flags) return fail(ERROR_INVALID_PARAMETER);
    GUID_ sub_snap{};
    bool has_sub = false;
    if (subsystem) {
        if (!tt_mem_readable(subsystem, sizeof sub_snap)) return fail(ERROR_INVALID_PARAMETER);
        memcpy(&sub_snap, subsystem, sizeof sub_snap);
        has_sub = true;
    }
    cat_admin *c = new (std::nothrow) cat_admin();
    if (!c) return fail(ERROR_NOT_ENOUGH_MEMORY);
    if (has_sub) c->subsystem = sub_snap;
    ensure_catroot_dirs(c->subsystem);
    return register_and_poke_cat_admin(c, out);
}

static WINAPI BOOL tt_CryptCATAdminAcquireContext2(void **out, const GUID_ *subsystem, const WCHAR *alg, const void *policy, DWORD flags)
{
    tt::KeepErrno keep_errno;
    (void)policy;
    if (!out || !tt_mem_writable(out, sizeof *out)) return fail(ERROR_INVALID_PARAMETER);
    if (flags) return fail(ERROR_INVALID_PARAMETER);
    GUID_ sub_snap{};
    bool has_sub = false;
    if (subsystem) {
        if (!tt_mem_readable(subsystem, sizeof sub_snap)) return fail(ERROR_INVALID_PARAMETER);
        memcpy(&sub_snap, subsystem, sizeof sub_snap);
        has_sub = true;
    }
    const EVP_MD *md = EVP_sha1();
    if (alg) {
        std::u16string alg_w;
        if (!tt_peek_guest_wstr(alg, alg_w)) return fail(ERROR_INVALID_PARAMETER);
        std::string a = w2u(reinterpret_cast<const WCHAR *>(alg_w.c_str()));
        /* catalogs hash with SHA1 or SHA256 only: MD5, SHA384, SHA512 are NTE_BAD_ALGID (Win11 26100) */
        if (!strcasecmp(a.c_str(), "SHA256")) md = EVP_sha256();
        else if (strcasecmp(a.c_str(), "SHA1") != 0) return fail(NTE_BAD_ALGID_);
    }
    cat_admin *c = new (std::nothrow) cat_admin();
    if (!c) return fail(ERROR_NOT_ENOUGH_MEMORY);
    c->md = md;
    if (has_sub) c->subsystem = sub_snap;
    ensure_catroot_dirs(c->subsystem);
    return register_and_poke_cat_admin(c, out);
}

static WINAPI BOOL tt_CryptCATAdminReleaseContext(void *h, DWORD flags)
{
    (void)flags;   /* reserved, not checked (Win11 26100) */
    cat_admin *c = nullptr;
    cat_info *orphans = nullptr;
    {
        tt::SysvScopedLock l(cat_lock);
        if (g_cat_admins) {
            for (auto it = g_cat_admins->begin(); it != g_cat_admins->end(); ++it) {
                if (*it == h) { c = *it; g_cat_admins->erase(it); break; }
            }
        }
        if (c && g_cat_infos) {
            for (auto it = g_cat_infos->begin(); it != g_cat_infos->end(); ) {
                if ((*it)->owner_id == c->id) {
                    cat_info *ci = *it;
                    ci->orphan_next = orphans;
                    orphans = ci;
                    it = g_cat_infos->erase(it);
                } else {
                    ++it;
                }
            }
        }
    }
    if (!c) return fail(ERROR_INVALID_PARAMETER);
    while (orphans) {
        cat_info *next = orphans->orphan_next;
        tt::kill_magic(orphans->magic);
        delete orphans;
        orphans = next;
    }
    tt::kill_magic(c->magic);
    delete c;
    return TRUE;
}

static WINAPI BOOL tt_CryptCATAdminCalcHashFromFileHandle(HANDLE file, DWORD *len, BYTE *out, DWORD flags)
{
    BOOL r = calc_hash(EVP_sha1(), file, len, out, flags);
    TT_TRACE("CryptCATAdminCalcHashFromFileHandle(%p) -> %d\n", file, r);
    return r;
}

static WINAPI BOOL tt_CryptCATAdminCalcHashFromFileHandle2(void *h, HANDLE file, DWORD *len, BYTE *out, DWORD flags)
{
    const EVP_MD *md = nullptr;
    {
        tt::SysvScopedLock l(cat_lock);
        cat_admin *c = find_cat_admin_locked(h);
        if (c) md = c->md;
    }
    if (!md) return fail(ERROR_INVALID_PARAMETER);
    BOOL r = calc_hash(md, file, len, out, flags);
    TT_TRACE("CryptCATAdminCalcHashFromFileHandle2(%p) -> %d\n", file, r);
    return r;
}

static bool cat_copy_guest_wstr_z(const WCHAR *src, std::vector<WCHAR> &dst, DWORD &err);

/* In-memory per-catroot hash index: avoids re-opening and ASN.1-parsing every .cat file on every lookup */
struct CatFileCache {
    dev_t dev = 0;
    ino_t ino = 0;
    off_t size = 0;
    struct timespec mtim{};
    struct timespec ctim{};
    std::vector<std::string> hashes;
};
struct CatDirCache {
    bool valid = false;
    dev_t dir_dev = 0;
    ino_t dir_ino = 0;
    struct timespec dir_mtim{};
    struct timespec dir_ctim{};
    std::vector<std::string> cat_names;
    std::unordered_map<std::string, CatFileCache> files;
    std::unordered_map<std::string, std::vector<std::string>> hash_to_cats;
};
pthread_mutex_t g_cat_idx_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<std::string, CatDirCache> *g_cat_dir_cache = nullptr;
uint64_t g_cat_idx_gen = 1;

static bool decode_hex_str_bytes(const BYTE *buf, size_t n, std::string &out)
{
    auto hex_nibble = [](BYTE c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    /* UTF-16LE hex string (with or without trailing NUL) */
    if (n >= 2 && (n & 1) == 0) {
        size_t chars = n / 2;
        while (chars && buf[(chars - 1) * 2] == 0 && buf[(chars - 1) * 2 + 1] == 0) chars--;
        if (chars >= 2 && (chars & 1) == 0) {
            bool ok = true;
            for (size_t i = 0; i < chars; i++) {
                if (buf[i * 2 + 1] != 0 || hex_nibble(buf[i * 2]) < 0) { ok = false; break; }
            }
            if (ok) {
                out.resize(chars / 2);
                for (size_t i = 0; i < chars / 2; i++)
                    out[i] = (char)((hex_nibble(buf[i * 4]) << 4) | hex_nibble(buf[i * 4 + 2]));
                return true;
            }
        }
    }
    /* ASCII hex string (with or without trailing NUL) */
    size_t an = n;
    while (an && buf[an - 1] == 0) an--;
    if (an >= 2 && (an & 1) == 0) {
        for (size_t i = 0; i < an; i++) if (hex_nibble(buf[i]) < 0) return false;
        out.resize(an / 2);
        for (size_t i = 0; i < an / 2; i++)
            out[i] = (char)((hex_nibble(buf[i * 2]) << 4) | hex_nibble(buf[i * 2 + 1]));
        return true;
    }
    return false;
}

static void extract_catalog_hashes(const std::vector<unsigned char> &cat_bytes, std::vector<std::string> &out)
{
    CTL_INFO *ci = decode_ctl_from_cat(cat_bytes);
    if (!ci) return;
    std::unordered_set<std::string> seen;
    auto add_h = [&](const void *p, size_t n) {
        if (!p || !n) return;
        std::string s((const char *)p, n);
        if (seen.insert(s).second) out.push_back(std::move(s));
    };
    for (DWORD i = 0; i < ci->cCTLEntry; i++) {
        const CTL_ENTRY &e = ci->rgCTLEntry[i];
        if (e.SubjectIdentifier.pbData && e.SubjectIdentifier.cbData) {
            add_h(e.SubjectIdentifier.pbData, e.SubjectIdentifier.cbData);
            std::string hex_bin;
            if (decode_hex_str_bytes(e.SubjectIdentifier.pbData, e.SubjectIdentifier.cbData, hex_bin))
                add_h(hex_bin.data(), hex_bin.size());
        }
        for (DWORD a = 0; a < e.cAttribute; a++) {
            const ATTR &at = e.rgAttribute[a];
            if (!at.pszObjId || strcmp(at.pszObjId, OID_SPC_INDIRECT_DATA) != 0) continue;
            for (DWORD v = 0; v < at.cValue; v++) {
                const BLOB &b = at.rgValue[v];
                if (!b.pbData || !b.cbData) continue;
                std::vector<unsigned char> dv, dig;
                if (!tt::try_vec_grow(dv, b.cbData)) continue;
                dv.assign(b.pbData, b.pbData + b.cbData);
                const EVP_MD *md = nullptr;
                if (indirect_digest_der(dv, &md, dig) && !dig.empty())
                    add_h(dig.data(), dig.size());
            }
        }
    }
    tt_heap_free(ci);
}

static void invalidate_cat_dir_cache(const std::string &unix_dir)
{
    tt::SysvScopedLock l(g_cat_idx_lock);
    g_cat_idx_gen++;
    if (g_cat_dir_cache) g_cat_dir_cache->erase(unix_dir);
}

static bool ts_eq(const struct timespec &a, const struct timespec &b)
{
    return a.tv_sec == b.tv_sec && a.tv_nsec == b.tv_nsec;
}

static bool copy_str_vec_guarded(const std::vector<std::string> &src, std::vector<std::string> &dst)
{
    dst.clear();
    if (!tt::try_vec_grow(dst, src.size())) return false;
    for (const std::string &s : src) {
        std::string c;
        if (!tt::try_str_reserve(c, s.size())) { dst.clear(); return false; }
        c.assign(s.data(), s.size());
        dst.push_back(std::move(c));
    }
    return true;
}

static void match_cat_dir_uncached(const std::string &unix_dir, const std::string &win_dir,
                                   const std::string &needle, std::vector<std::vector<WCHAR>> &matches)
{
    DIR *d = opendir(unix_dir.c_str());
    if (!d) return;
    std::vector<std::string> names;
    while (struct dirent *de = readdir(d)) {
        if (de->d_name[0] == '.') continue;
        std::string nm = de->d_name;
        if (nm.size() > 4 && !strcasecmp(nm.c_str() + nm.size() - 4, ".cat")) names.push_back(std::move(nm));
    }
    closedir(d);
    std::sort(names.begin(), names.end());
    for (const std::string &nm : names) {
        std::string p = unix_dir + "/" + nm;
        int fd;
        do { fd = open(p.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
        if (fd < 0) continue;
        struct stat ffst{};
        std::vector<unsigned char> buf;
        bool rok = (fstat(fd, &ffst) == 0 && S_ISREG(ffst.st_mode) && ffst.st_size > 0 &&
                    (uint64_t)ffst.st_size <= SIZE_MAX && read_all_fd(fd, buf, SIZE_MAX));
        close(fd);
        if (!rok || buf.empty()) continue;
        std::vector<std::string> hashes;
        extract_catalog_hashes(buf, hashes);
        for (const std::string &h : hashes) {
            if (h == needle) {
                std::vector<WCHAR> wf = u2w(win_dir + "\\" + nm);
                if (wf.size() <= MAX_PATH_) matches.push_back(std::move(wf));
                break;
            }
        }
    }
}

static void lookup_cat_dir_matches(const std::string &unix_dir, const std::string &win_dir,
                                   const BYTE *hash, DWORD len, std::vector<std::vector<WCHAR>> &matches)
{
    std::string needle((const char *)hash, len);
    std::vector<std::string> hit_cats;
    bool got_hits = false;
    for (int attempt = 0; attempt < 3; ++attempt) {
        struct stat dst{};
        if (stat(unix_dir.c_str(), &dst) != 0 || !S_ISDIR(dst.st_mode)) {
            invalidate_cat_dir_cache(unix_dir);
            return;
        }
        std::vector<std::string> names_to_check;
        bool dir_changed = false;
        bool oom_locked = false;
        uint64_t gen0 = 0;
        {
            tt::SysvScopedLock l(g_cat_idx_lock);
            gen0 = g_cat_idx_gen;
            if (g_cat_dir_cache) {
                auto it = g_cat_dir_cache->find(unix_dir);
                if (it != g_cat_dir_cache->end() && it->second.valid &&
                    it->second.dir_dev == dst.st_dev && it->second.dir_ino == dst.st_ino &&
                    ts_eq(it->second.dir_mtim, dst.st_mtim) && ts_eq(it->second.dir_ctim, dst.st_ctim)) {
                    if (!copy_str_vec_guarded(it->second.cat_names, names_to_check))
                        oom_locked = true;
                } else {
                    dir_changed = true;
                }
            } else {
                dir_changed = true;
            }
        }
        if (oom_locked) { match_cat_dir_uncached(unix_dir, win_dir, needle, matches); return; }
        if (dir_changed) {
            DIR *d = opendir(unix_dir.c_str());
            if (!d) return;
            while (struct dirent *de = readdir(d)) {
                if (de->d_name[0] == '.') continue;
                std::string nm = de->d_name;
                if (nm.size() > 4 && !strcasecmp(nm.c_str() + nm.size() - 4, ".cat")) names_to_check.push_back(std::move(nm));
            }
            closedir(d);
            std::sort(names_to_check.begin(), names_to_check.end());
        }
        /* Stat files off-lock and only read/ASN.1-parse files that are new or changed */
        std::unordered_map<std::string, CatFileCache> parsed_files;
        std::vector<std::string> reused_names;
        bool any_file_changed = dir_changed;
        bool invalidated = false;
        for (const std::string &nm : names_to_check) {
            std::string p = unix_dir + "/" + nm;
            struct stat fst{};
            if (lstat(p.c_str(), &fst) != 0 || !S_ISREG(fst.st_mode) || fst.st_size <= 0 || (uint64_t)fst.st_size > SIZE_MAX) {
                any_file_changed = true;
                continue;
            }
            bool hit = false;
            {
                tt::SysvScopedLock l(g_cat_idx_lock);
                if (g_cat_idx_gen != gen0) {
                    invalidated = true;
                } else if (g_cat_dir_cache) {
                    auto dit = g_cat_dir_cache->find(unix_dir);
                    if (dit != g_cat_dir_cache->end()) {
                        auto fit = dit->second.files.find(nm);
                        if (fit != dit->second.files.end() &&
                            fit->second.dev == fst.st_dev && fit->second.ino == fst.st_ino &&
                            fit->second.size == fst.st_size &&
                            ts_eq(fit->second.mtim, fst.st_mtim) && ts_eq(fit->second.ctim, fst.st_ctim)) {
                            hit = true;
                        }
                    }
                }
            }
            if (invalidated) break;
            if (hit) { reused_names.push_back(nm); continue; }
            any_file_changed = true;
            int fd;
            do { fd = open(p.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
            if (fd < 0) continue;
            struct stat ffst{};
            bool rok = false;
            std::vector<unsigned char> buf;
            if (fstat(fd, &ffst) == 0 && S_ISREG(ffst.st_mode) && ffst.st_size > 0 && (uint64_t)ffst.st_size <= SIZE_MAX)
                rok = read_all_fd(fd, buf, SIZE_MAX);
            close(fd);
            if (!rok || buf.empty()) continue;
            CatFileCache fc;
            fc.dev = ffst.st_dev; fc.ino = ffst.st_ino; fc.size = ffst.st_size;
            fc.mtim = ffst.st_mtim; fc.ctim = ffst.st_ctim;
            extract_catalog_hashes(buf, fc.hashes);
            parsed_files.emplace(nm, std::move(fc));
        }
        if (invalidated) continue;
        if (!any_file_changed) {
            bool cache_miss = false;
            {
                tt::SysvScopedLock l(g_cat_idx_lock);
                if (g_cat_idx_gen != gen0 || !g_cat_dir_cache) {
                    cache_miss = true;
                } else {
                    auto dit = g_cat_dir_cache->find(unix_dir);
                    if (dit == g_cat_dir_cache->end() || !dit->second.valid) {
                        cache_miss = true;
                    } else {
                        auto hit = dit->second.hash_to_cats.find(needle);
                        if (hit != dit->second.hash_to_cats.end() &&
                            !copy_str_vec_guarded(hit->second, hit_cats))
                            oom_locked = true;
                    }
                }
            }
            if (oom_locked) { match_cat_dir_uncached(unix_dir, win_dir, needle, matches); return; }
            if (cache_miss) continue;
            got_hits = true;
            break;
        }
        /* Build the complete replacement CatDirCache off-lock, copying reused file entries guardedly */
        std::vector<std::pair<std::string, CatFileCache>> reused_entries;
        if (!reused_names.empty()) {
            bool need_retry = false;
            {
                tt::SysvScopedLock l(g_cat_idx_lock);
                if (g_cat_idx_gen != gen0 || !g_cat_dir_cache) {
                    need_retry = true;
                } else {
                    auto dit = g_cat_dir_cache->find(unix_dir);
                    if (dit == g_cat_dir_cache->end()) {
                        need_retry = true;
                    } else if (!tt::try_vec_grow(reused_entries, reused_names.size())) {
                        oom_locked = true;
                    } else {
                        for (const std::string &nm : reused_names) {
                            auto fit = dit->second.files.find(nm);
                            if (fit == dit->second.files.end()) { need_retry = true; break; }
                            std::string kcopy;
                            CatFileCache fc;
                            if (!tt::try_str_reserve(kcopy, nm.size()) ||
                                !copy_str_vec_guarded(fit->second.hashes, fc.hashes)) {
                                oom_locked = true;
                                break;
                            }
                            kcopy.assign(nm.data(), nm.size());
                            fc.dev = fit->second.dev; fc.ino = fit->second.ino; fc.size = fit->second.size;
                            fc.mtim = fit->second.mtim; fc.ctim = fit->second.ctim;
                            reused_entries.emplace_back(std::move(kcopy), std::move(fc));
                        }
                    }
                }
            }
            if (oom_locked) { match_cat_dir_uncached(unix_dir, win_dir, needle, matches); return; }
            if (need_retry) continue;
        }
        CatDirCache new_dc;
        new_dc.valid = true;
        new_dc.dir_dev = dst.st_dev; new_dc.dir_ino = dst.st_ino;
        new_dc.dir_mtim = dst.st_mtim; new_dc.dir_ctim = dst.st_ctim;
        new_dc.cat_names = std::move(names_to_check);
        new_dc.files = std::move(parsed_files);
        for (auto &re : reused_entries) new_dc.files.emplace(std::move(re.first), std::move(re.second));
        for (const std::string &nm : new_dc.cat_names) {
            auto fit = new_dc.files.find(nm);
            if (fit == new_dc.files.end()) continue;
            for (const std::string &h : fit->second.hashes) new_dc.hash_to_cats[h].push_back(nm);
        }
        auto hit = new_dc.hash_to_cats.find(needle);
        if (hit != new_dc.hash_to_cats.end()) hit_cats = hit->second;
        std::string key_copy;
        bool key_ok = tt::try_str_reserve(key_copy, unix_dir.size());
        if (key_ok) key_copy.assign(unix_dir.data(), unix_dir.size());
        bool committed = true;
        {
            tt::SysvScopedLock l(g_cat_idx_lock);
            if (g_cat_idx_gen != gen0) {
                committed = false;
            } else {
                if (!g_cat_dir_cache) g_cat_dir_cache = new (std::nothrow) std::unordered_map<std::string, CatDirCache>();
                if (g_cat_dir_cache) {
                    auto dit = g_cat_dir_cache->find(unix_dir);
                    if (dit != g_cat_dir_cache->end()) {
                        dit->second = std::move(new_dc);
                    } else if (key_ok && tt::try_hash_insert_probe(*g_cat_dir_cache)) {
                        g_cat_dir_cache->emplace(std::move(key_copy), std::move(new_dc));
                    }
                }
            }
        }
        if (!committed) { hit_cats.clear(); continue; }
        got_hits = true;
        break;
    }
    if (!got_hits) { match_cat_dir_uncached(unix_dir, win_dir, needle, matches); return; }
    for (const std::string &nm : hit_cats) {
        std::vector<WCHAR> wf = u2w(win_dir + "\\" + nm);
        if (wf.size() <= MAX_PATH_) matches.push_back(std::move(wf));
    }
}

static WINAPI void *tt_CryptCATAdminAddCatalog(void *h, WCHAR *catalogFile, WCHAR *selectBaseName, DWORD flags)
{
    tt::KeepErrno keep_errno;
    if (!catalogFile || flags)
        return (void *)(intptr_t)fail(ERROR_INVALID_PARAMETER);
    std::vector<WCHAR> cat_snap, base_snap;
    DWORD cerr = 0;
    if (!cat_copy_guest_wstr_z(catalogFile, cat_snap, cerr))
        return (void *)(intptr_t)fail(cerr);
    if (selectBaseName && !cat_copy_guest_wstr_z(selectBaseName, base_snap, cerr))
        return (void *)(intptr_t)fail(cerr);
    GUID_ sub{};
    uint64_t admin_id = 0;
    {
        tt::SysvScopedLock l(cat_lock);
        cat_admin *c = find_cat_admin_locked(h);
        if (!c) return (void *)(intptr_t)fail(ERROR_INVALID_PARAMETER);
        sub = c->subsystem;
        admin_id = c->id;
    }
    std::string base8;
    if (selectBaseName) {
        if (!is_safe_cat_filename(base_snap.data())) return (void *)(intptr_t)fail(ERROR_INVALID_PARAMETER);
        base8 = w2u(base_snap.data());
        if (!is_safe_cat_basename_u8(base8)) return (void *)(intptr_t)fail(ERROR_INVALID_PARAMETER);
    } else {
        BYTE rnd[8] = {};
        if (RAND_bytes(rnd, sizeof rnd) != 1) {
            ERR_clear_error();
            return (void *)(intptr_t)fail(31 /* ERROR_GEN_FAILURE */);
        }
        char b[32];
        snprintf(b, sizeof b, "cat_%02x%02x%02x%02x%02x%02x%02x%02x.cat",
                 rnd[0], rnd[1], rnd[2], rnd[3], rnd[4], rnd[5], rnd[6], rnd[7]);
        base8 = b;
    }

    FileView data;
    if (!map_file_w(cat_snap.data(), data)) return (void *)(intptr_t)fail(ERROR_FILE_NOT_FOUND_);
    if (data.empty() || !is_catalog_bytes(data))
        return (void *)(intptr_t)fail(11 /* ERROR_BAD_FORMAT */);

    std::string unix_dir, win_dir;
    if (!catroot_paths(sub, unix_dir, win_dir)) return (void *)(intptr_t)fail(ERROR_PATH_NOT_FOUND);
    int dirfd = open_catroot_dirfd(unix_dir, true);
    if (dirfd < 0) return (void *)(intptr_t)fail(ERROR_ACCESS_DENIED);

    std::string target_name = find_ci_entry_in_dirfd(dirfd, base8);
    if (!is_safe_cat_basename_u8(target_name)) { close(dirfd); return (void *)(intptr_t)fail(ERROR_INVALID_PARAMETER); }
    std::string win_full = win_dir + "\\" + target_name;
    std::vector<WCHAR> win_full_w = u2w(win_full);
    if (win_full_w.size() > MAX_PATH_) { close(dirfd); return (void *)(intptr_t)fail(ERROR_FILENAME_EXCED_RANGE_); }

    if (!write_file_atomic_at(dirfd, target_name.c_str(), data.data(), data.size(), 0644)) {
        int e = errno;
        close(dirfd);
        return (void *)(intptr_t)fail(tt_errno_to_win(e));
    }
    close(dirfd);
    invalidate_cat_dir_cache(unix_dir);
    if (auto sfa = (BOOL (WINAPI *)(const WCHAR *, DWORD))WT_BUILTIN("kernel32", "SetFileAttributesW"))
        sfa(win_full_w.data(), 4 /* FILE_ATTRIBUTE_SYSTEM */);

    cat_info *ci = new (std::nothrow) cat_info();
    if (!ci) return (void *)(intptr_t)fail(ERROR_NOT_ENOUGH_MEMORY);
    ci->owner_id = admin_id;
    ci->win_path = std::move(win_full_w);
    {
        tt::SysvScopedLock l(cat_lock);
        cat_admin *c = find_cat_admin_locked(h);
        if (!c || c->id != admin_id) { delete ci; return (void *)(intptr_t)fail(ERROR_INVALID_PARAMETER); }
        if (!g_cat_infos) g_cat_infos = new (std::nothrow) std::vector<cat_info *>();
        if (!g_cat_infos || !tt::try_vec_grow(*g_cat_infos, g_cat_infos->size() + 1)) { delete ci; return (void *)(intptr_t)fail(ERROR_NOT_ENOUGH_MEMORY); }
        g_cat_infos->push_back(ci);
    }
    TT_TRACE("CryptCATAdminAddCatalog -> %s\n", win_full.c_str());
    return ci;
}

static WINAPI BOOL tt_CryptCATAdminRemoveCatalog(void *h, const WCHAR *catalogFile, DWORD flags)
{
    tt::KeepErrno keep_errno;
    if (!catalogFile) return fail(ERROR_INVALID_PARAMETER);
    std::vector<WCHAR> cat_snap;
    DWORD cerr = 0;
    if (!cat_copy_guest_wstr_z(catalogFile, cat_snap, cerr))
        return fail(cerr == ERROR_NOT_ENOUGH_MEMORY ? cerr : 0xC0000005u);
    if (!cat_snap[0] || flags) return fail(ERROR_INVALID_PARAMETER);
    GUID_ sub{};
    {
        tt::SysvScopedLock l(cat_lock);
        cat_admin *c = find_cat_admin_locked(h);
        if (!c) return fail(ERROR_INVALID_PARAMETER);
        sub = c->subsystem;
    }
    if (!is_safe_cat_filename(cat_snap.data())) {
        /* Windows succeeds without deleting when given a full absolute path (e.g. C:\...);
         * still reject relative path traversal ('..') with ERROR_INVALID_PARAMETER */
        std::string s = w2u(cat_snap.data());
        if (s.find("..") == std::string::npos && s.size() >= 3 && s[1] == ':' && (s[2] == '\\' || s[2] == '/'))
            return TRUE;
        return fail(ERROR_INVALID_PARAMETER);
    }
    std::string base8 = w2u(cat_snap.data());
    if (!is_safe_cat_basename_u8(base8)) return fail(ERROR_INVALID_PARAMETER);
    std::string unix_dir, win_dir;
    if (!catroot_paths(sub, unix_dir, win_dir)) return fail(ERROR_PATH_NOT_FOUND);
    int dirfd = open_catroot_dirfd(unix_dir, false);
    if (dirfd < 0) return fail(errno == ENOENT ? ERROR_FILE_NOT_FOUND_ : ERROR_ACCESS_DENIED);
    std::string target_name = find_ci_entry_in_dirfd(dirfd, base8);
    if (!is_safe_cat_basename_u8(target_name)) { close(dirfd); return fail(ERROR_INVALID_PARAMETER); }
    struct stat st{};
    if (fstatat(dirfd, target_name.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) {
        int e = errno;
        close(dirfd);
        return fail(e == ENOENT ? ERROR_FILE_NOT_FOUND_ : ERROR_ACCESS_DENIED);
    }
    if (!S_ISREG(st.st_mode)) { close(dirfd); return fail(ERROR_ACCESS_DENIED); }
    if (unlinkat(dirfd, target_name.c_str(), 0) != 0) {
        int e = errno;
        close(dirfd);
        return fail(e == ENOENT ? ERROR_FILE_NOT_FOUND_ : ERROR_ACCESS_DENIED);
    }
    close(dirfd);
    invalidate_cat_dir_cache(unix_dir);
    return TRUE;
}

static WINAPI BOOL tt_CryptCATAdminResolveCatalogPath(void *h, WCHAR *catalogFile, CATALOG_INFO_ *info, DWORD flags)
{
    DWORD cb = 0;
    if (!catalogFile || !info || flags ||
        !tt_mem_writable(info, sizeof *info) || !tt_peek_copy(&cb, &info->cbStruct, sizeof cb) || cb != sizeof *info)
        return fail(ERROR_INVALID_PARAMETER);
    std::vector<WCHAR> cat_snap;
    DWORD cerr = 0;
    if (!cat_copy_guest_wstr_z(catalogFile, cat_snap, cerr)) return fail(cerr);
    if (!is_safe_cat_filename(cat_snap.data())) return fail(ERROR_INVALID_PARAMETER);
    std::string base8 = w2u(cat_snap.data());
    if (!is_safe_cat_basename_u8(base8)) return fail(ERROR_INVALID_PARAMETER);
    GUID_ sub{};
    {
        tt::SysvScopedLock l(cat_lock);
        cat_admin *c = find_cat_admin_locked(h);
        if (!c) return fail(ERROR_INVALID_PARAMETER);
        sub = c->subsystem;
    }
    std::string unix_dir, win_dir;
    if (!catroot_paths(sub, unix_dir, win_dir)) return fail(ERROR_PATH_NOT_FOUND);
    std::vector<WCHAR> full = u2w(win_dir + "\\" + base8);
    if (full.size() > MAX_PATH_) return fail(ERROR_INSUFFICIENT_BUFFER_);
    if (!tt_poke_copy(info->wszCatalogFile, full.data(), full.size() * sizeof(WCHAR)))
        return fail(ERROR_INVALID_PARAMETER);
    return TRUE;
}

static WINAPI void *tt_CryptCATAdminEnumCatalogFromHash(void *h, BYTE *hash, DWORD len, DWORD flags, void **prev)
{
    tt::KeepErrno keep_errno;
    if (!hash || !len || flags || !tt_mem_readable(hash, len)) return (void *)(intptr_t)fail(ERROR_INVALID_PARAMETER);
    if (prev && !tt_mem_writable(prev, sizeof *prev)) return (void *)(intptr_t)fail(ERROR_INVALID_PARAMETER);

    void *prev_val = nullptr;
    if (prev) memcpy(&prev_val, prev, sizeof prev_val);

    GUID_ sub{};
    uint64_t admin_id = 0;
    if (prev_val) {
        cat_info *next_ci = nullptr;
        DWORD err = 0;
        {
            tt::SysvScopedLock l(cat_lock);
            cat_admin *c = find_cat_admin_locked(h);
            if (!c) {
                err = ERROR_INVALID_PARAMETER;
            } else {
                admin_id = c->id;
                cat_info *old_ci = find_cat_info_locked(prev_val);
                if (!old_ci || old_ci->owner_id != admin_id) {
                    err = ERROR_INVALID_PARAMETER;
                } else {
                    /* Remove old_ci from live list (Windows releases *prev automatically) */
                    for (auto it = g_cat_infos->begin(); it != g_cat_infos->end(); ++it) {
                        if (*it == old_ci) { g_cat_infos->erase(it); break; }
                    }
                    if (old_ci->next_idx < old_ci->matches.size()) {
                        next_ci = new (std::nothrow) cat_info();
                        const auto &next_path = old_ci->matches[old_ci->next_idx];
                        if (!next_ci || !tt::try_vec_grow(next_ci->win_path, next_path.size()) ||
                            !tt::try_vec_grow(*g_cat_infos, g_cat_infos->size() + 1u)) {
                            delete next_ci;
                            next_ci = nullptr;
                            err = ERROR_NOT_ENOUGH_MEMORY;
                        } else {
                            next_ci->owner_id = admin_id;
                            next_ci->win_path = next_path;
                            next_ci->matches = std::move(old_ci->matches);
                            next_ci->next_idx = old_ci->next_idx + 1;
                            g_cat_infos->push_back(next_ci);
                        }
                    } else {
                        err = ERROR_NOT_FOUND_;
                    }
                    tt::kill_magic(old_ci->magic);
                    delete old_ci;
                }
            }
        }
        if (next_ci) {
            memcpy(prev, &next_ci, sizeof next_ci);
            return next_ci;
        }
        if (err != ERROR_INVALID_PARAMETER) {
            void *z = nullptr;
            memcpy(prev, &z, sizeof z);
        }
        tt_set_last_error(err);
        return nullptr;
    }
    {
        tt::SysvScopedLock l(cat_lock);
        cat_admin *c = find_cat_admin_locked(h);
        if (!c) return (void *)(intptr_t)fail(ERROR_INVALID_PARAMETER);
        sub = c->subsystem;
        admin_id = c->id;
    }

    std::string unix_dir, win_dir;
    std::vector<std::vector<WCHAR>> matches;
    if (catroot_paths(sub, unix_dir, win_dir))
        lookup_cat_dir_matches(unix_dir, win_dir, hash, len, matches);

    if (matches.empty()) {
        if (prev) { void *z = nullptr; memcpy(prev, &z, sizeof z); }
        TT_TRACE("CryptCATAdminEnumCatalogFromHash(%u-byte hash): not found\n", len);
        tt_set_last_error(ERROR_NOT_FOUND_);
        return nullptr;
    }

    cat_info *ci = new (std::nothrow) cat_info();
    if (!ci) {
        if (prev) { void *z = nullptr; memcpy(prev, &z, sizeof z); }
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    ci->owner_id = admin_id;
    ci->win_path = matches[0];
    if (prev) {
        ci->matches = std::move(matches);
        ci->next_idx = 1;
    }
    DWORD insert_err = 0;
    {
        tt::SysvScopedLock l(cat_lock);
        cat_admin *c = find_cat_admin_locked(h);
        if (!c || c->id != admin_id) {
            insert_err = ERROR_INVALID_PARAMETER;
        } else {
            if (!g_cat_infos) g_cat_infos = new (std::nothrow) std::vector<cat_info *>();
            if (!g_cat_infos || !tt::try_vec_grow(*g_cat_infos, g_cat_infos->size() + 1)) insert_err = ERROR_NOT_ENOUGH_MEMORY;
            else g_cat_infos->push_back(ci);
        }
    }
    if (insert_err) {
        delete ci;
        if (insert_err == ERROR_NOT_ENOUGH_MEMORY && prev) {
            void *z = nullptr;
            memcpy(prev, &z, sizeof z);
        }
        tt_set_last_error(insert_err);
        return nullptr;
    }
    if (prev) { void *v = ci; memcpy(prev, &v, sizeof v); }
    return ci;
}

static WINAPI BOOL tt_CryptCATAdminReleaseCatalogContext(void *h, void *ctx, DWORD flags)
{
    if (flags || !ctx) return fail(ERROR_INVALID_PARAMETER);
    cat_info *ci = nullptr;
    {
        tt::SysvScopedLock l(cat_lock);
        cat_admin *c = find_cat_admin_locked(h);
        if (!c || !g_cat_infos) return fail(ERROR_INVALID_PARAMETER);
        for (auto it = g_cat_infos->begin(); it != g_cat_infos->end(); ++it) {
            if (*it == ctx && (*it)->owner_id == c->id) { ci = *it; g_cat_infos->erase(it); break; }
        }
    }
    if (!ci) return fail(ERROR_INVALID_PARAMETER);
    tt::kill_magic(ci->magic);
    delete ci;
    return TRUE;
}

static WINAPI BOOL tt_CryptCATCatalogInfoFromContext(void *ctx, CATALOG_INFO_ *info, DWORD flags)
{
    DWORD cb = 0;
    if (!ctx || !info || flags || !tt_mem_writable(info, sizeof *info) ||
        !tt_peek_copy(&cb, &info->cbStruct, sizeof cb) || cb != sizeof *info)
        return fail(ERROR_INVALID_PARAMETER);
    std::vector<WCHAR> path;
    {
        tt::SysvScopedLock l(cat_lock);
        cat_info *ci = find_cat_info_locked(ctx);
        if (!ci) return fail(ERROR_INVALID_PARAMETER);
        if (!tt::try_vec_grow(path, ci->win_path.size())) return fail(ERROR_NOT_ENOUGH_MEMORY);
        path = ci->win_path;
    }
    if (path.size() > MAX_PATH_) return fail(ERROR_INSUFFICIENT_BUFFER_);
    if (!tt_poke_copy(info->wszCatalogFile, path.data(), path.size() * sizeof(WCHAR)))
        return fail(ERROR_INVALID_PARAMETER);
    return TRUE;
}

/* ---- IsCatalogFile & CryptCAT* catalog store APIs ---- */
static WINAPI BOOL tt_IsCatalogFile(HANDLE hFile, WCHAR *pwszFileName)
{
    tt::KeepErrno keep_errno;
    FileView data;
    bool ok = false;
    if (hFile && hFile != (HANDLE)(intptr_t)-1) ok = map_handle(hFile, data);
    else if (pwszFileName) {
        std::vector<WCHAR> fsnap;
        DWORD cerr = 0;
        if (!cat_copy_guest_wstr_z(pwszFileName, fsnap, cerr)) return fail(cerr);
        ok = map_file_w(fsnap.data(), data);
    }
    else return fail(ERROR_INVALID_PARAMETER);
    if (!ok) return FALSE;
    return is_catalog_bytes(data) ? TRUE : FALSE;
}

static WINAPI HANDLE tt_CryptCATOpen(WCHAR *pwszFileName, DWORD fdwOpenFlags, ULONG_PTR hProv, DWORD dwPublicVersion, DWORD dwEncodingType)
{
    tt::KeepErrno keep_errno;
    (void)hProv;
    if (!pwszFileName) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return (HANDLE)(intptr_t)-1;
    }
    std::vector<WCHAR> path_snap;
    DWORD cerr = 0;
    if (!cat_copy_guest_wstr_z(pwszFileName, path_snap, cerr)) {
        tt_set_last_error(cerr);
        return (HANDLE)(intptr_t)-1;
    }
    if (!path_snap[0]) {
        tt_set_last_error(ERROR_PATH_NOT_FOUND);
        return (HANDLE)(intptr_t)-1;
    }
    DWORD mode = fdwOpenFlags & 0xFFFF;
    std::string w8 = w2u(path_snap.data());
    char *u = tt_win_to_unix(w8.c_str());
    if (!u) {
        tt_set_last_error(ERROR_PATH_NOT_FOUND);
        return (HANDLE)(intptr_t)-1;
    }
    std::string upath = u;
    free(u);

    FileView existing;
    bool file_exists = false;
    {
        struct stat st;
        if (stat(upath.c_str(), &st) == 0) {
            if (!S_ISREG(st.st_mode)) {
                tt_set_last_error(ERROR_ACCESS_DENIED);
                return (HANDLE)(intptr_t)-1;
            }
            file_exists = true;
            if (!(mode & 1 /* CRYPTCAT_OPEN_CREATENEW */) && st.st_size > 0) map_file_w(path_snap.data(), existing);
        }
    }
    if (mode == 4 /* CRYPTCAT_OPEN_EXISTING */ && !file_exists) {
        std::string parent = upath;
        size_t sl = parent.find_last_of('/');
        struct stat pst;
        bool parent_missing = (sl != std::string::npos && sl > 0 && stat(parent.substr(0, sl).c_str(), &pst) != 0);
        tt_set_last_error(parent_missing ? ERROR_PATH_NOT_FOUND : ERROR_FILE_NOT_FOUND_);
        return (HANDLE)(intptr_t)-1;
    }
    if (mode & 1 /* CRYPTCAT_OPEN_CREATENEW */) {
        DWORD e = tt_save_file(path_snap.data(), "", 0, 7, true);
        if (e) {
            tt_set_last_error(e);
            return (HANDLE)(intptr_t)-1;
        }
    } else if (!file_exists) {
        DWORD e = tt_save_file(path_snap.data(), "", 0, 7, false);
        if (e) {
            tt_set_last_error(e);
            return (HANDLE)(intptr_t)-1;
        }
    }

    CatStore *s = new (std::nothrow) CatStore();
    if (!s || !s->init() || !s->path_w.assign_vec(path_snap)) {
        delete s;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return (HANDLE)(intptr_t)-1;
    }
    s->unix_path = std::move(upath);
    s->hprov = hProv;
    s->open_flags = fdwOpenFlags;
    if (!(fdwOpenFlags & (CRYPTCAT_OPEN_EXCLUDE_PAGE_HASHES_ | CRYPTCAT_OPEN_INCLUDE_PAGE_HASHES_)) &&
        g_default_include_pe_page_hashes.load(std::memory_order_relaxed)) {
        s->open_flags |= CRYPTCAT_OPEN_INCLUDE_PAGE_HASHES_;
    }
    s->version = dwPublicVersion ? dwPublicVersion : 0x100;
    s->encoding = dwEncodingType ? dwEncodingType : 0x10001;
    /* Minimum PKCS#7 ContentInfo header (SEQUENCE + OID 1.2.840.113549.1.7.2) is 13 bytes;
     * Win11 26100 CryptCATOpen(CRYPTCAT_OPEN_EXISTING) accepts shorter files (e.g. 9-byte
     * "test text" in wintrust:crypt) as an empty store, while rejecting >= 13-byte non-catalogs
     * with ERROR_INVALID_DATA (sweep96 / wintrust_cryptnet). */
    constexpr size_t MIN_PKCS7_HEADER = 13;
    if (!(mode & 1 /* CRYPTCAT_OPEN_CREATENEW */) && !existing.empty()) {
        if (!load_catalog_into_store(s, existing) &&
            mode == 4 /* CRYPTCAT_OPEN_EXISTING */ && existing.size() >= MIN_PKCS7_HEADER) {
            delete s;
            tt_set_last_error(ERROR_INVALID_DATA_);
            return (HANDLE)(intptr_t)-1;
        }
    }
    s->bind();

    {
        tt::SysvScopedLock l(catstore_lock);
        s->id = g_next_cat_store_id++;
        if (!g_cat_stores) g_cat_stores = new (std::nothrow) std::vector<CatStore *>();
        if (!g_cat_stores || !tt::try_vec_grow(*g_cat_stores, g_cat_stores->size() + 1)) { delete s; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return (HANDLE)(intptr_t)-1; }
        g_cat_stores->push_back(s);
    }
    tt_set_last_error(0);
    return (HANDLE)s;
}

static WINAPI CRYPTCATSTORE_ *tt_CryptCATStoreFromHandle(HANDLE hCatalog)
{
    tt::ScopedLock l(catstore_lock);
    CatStore *s = find_cat_store_locked(hCatalog);
    if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    return s->pub.get();
}

static WINAPI HANDLE tt_CryptCATHandleFromStore(CRYPTCATSTORE_ *pCatStore)
{
    if (!pCatStore) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    tt::ScopedLock l(catstore_lock);
    if (g_cat_stores) {
        for (CatStore *s : *g_cat_stores) {
            if (s->pub.get() == pCatStore) return (HANDLE)s;
        }
    }
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return nullptr;
}

static WINAPI CRYPTCATMEMBER_ *tt_CryptCATAllocSortedMemberInfo(HANDLE hCatalog, WCHAR *pwszReferenceTag)
{
    if (!pwszReferenceTag) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    std::vector<WCHAR> tag_copy;
    DWORD cerr = 0;
    if (!cat_copy_guest_wstr_z(pwszReferenceTag, tag_copy, cerr)) {
        tt_set_last_error(cerr);
        return nullptr;
    }
    if (!tag_copy[0]) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }

    SortedMemberAlloc *alloc = nullptr;
    {
        tt::SysvScopedLock l(catstore_lock);
        CatStore *s = find_cat_store_locked(hCatalog);
        if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
        CatMemberEntry *found = nullptr;
        for (auto &m : s->members) {
            if (m->pub->pwszReferenceTag && wicmp(m->pub->pwszReferenceTag, tag_copy.data()) == 0) {
                found = m.get();
                break;
            }
        }
        if (!found) { tt_set_last_error(ERROR_NOT_FOUND_); return nullptr; }
        alloc = new (std::nothrow) SortedMemberAlloc();
        if (!alloc || !alloc->entry.init() ||
            !alloc->entry.tag.copy_from(found->tag) ||
            !alloc->entry.filename.copy_from(found->filename) ||
            !alloc->entry.enc_indirect.copy_from(found->enc_indirect) ||
            !alloc->entry.enc_memberinfo.copy_from(found->enc_memberinfo)) {
            delete alloc;
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        alloc->store_id = s->id;
        *alloc->entry.pub = *found->pub;
        if (found->indirect) {
            std::unique_ptr<OwnedIndirectData> ind(new (std::nothrow) OwnedIndirectData());
            if (!ind || !ind->init() ||
                !ind->data_oid.copy_from(found->indirect->data_oid) ||
                !ind->alg_oid.copy_from(found->indirect->alg_oid) ||
                !ind->data_val.copy_from(found->indirect->data_val) ||
                !ind->alg_params.copy_from(found->indirect->alg_params) ||
                !ind->digest.copy_from(found->indirect->digest)) {
                delete alloc;
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return nullptr;
            }
            ind->bind();
            alloc->entry.indirect = std::move(ind);
        }
        alloc->entry.bind();
    }

    {
        tt::SysvScopedLock l(sorted_member_lock);
        if (!g_sorted_members) g_sorted_members = new (std::nothrow) std::vector<SortedMemberAlloc *>();
        if (!g_sorted_members || !tt::try_vec_grow(*g_sorted_members, g_sorted_members->size() + 1)) { delete alloc; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
        g_sorted_members->push_back(alloc);
    }
    return alloc->entry.pub.get();
}

static WINAPI void tt_CryptCATFreeSortedMemberInfo(HANDLE hCatalog, CRYPTCATMEMBER_ *pCatMember)
{
    (void)hCatalog;
    if (!pCatMember) return;
    SortedMemberAlloc *alloc = nullptr;
    {
        tt::SysvScopedLock l(sorted_member_lock);
        if (g_sorted_members) {
            for (auto it = g_sorted_members->begin(); it != g_sorted_members->end(); ++it) {
                if ((*it)->entry.pub.get() == pCatMember) {
                    alloc = *it;
                    g_sorted_members->erase(it);
                    break;
                }
            }
        }
    }
    delete alloc;
}

static WINAPI BOOL tt_CryptCATVerifyMember(HANDLE hCatalog, CRYPTCATMEMBER_ *pCatMember, void *pUnused)
{
    tt::KeepErrno keep_errno;
    (void)pUnused;
    if (!pCatMember) return fail(ERROR_INVALID_PARAMETER);
    std::string alg_oid;
    std::vector<BYTE> expected_digest;
    std::vector<WCHAR> filename_w;
    bool from_store = false;
    {
        tt::SysvScopedLock l(catstore_lock);
        CatStore *s = find_cat_store_locked(hCatalog);
        if (!s) return fail(ERROR_INVALID_PARAMETER);
        CatMemberEntry *m = find_member_in_store(s, pCatMember);
        if (m) {
            from_store = true;
            if (m->indirect) {
                if (!m->indirect->alg_oid.empty()) {
                    size_t al = m->indirect->alg_oid.size() - 1u;
                    if (!tt::try_str_reserve(alg_oid, al)) return fail(ERROR_NOT_ENOUGH_MEMORY);
                    alg_oid.assign(m->indirect->alg_oid.data(), al);
                }
                if (!m->indirect->digest.empty()) {
                    if (!tt::try_vec_grow(expected_digest, m->indirect->digest.size())) return fail(ERROR_NOT_ENOUGH_MEMORY);
                    expected_digest.assign(m->indirect->digest.data(), m->indirect->digest.data() + m->indirect->digest.size());
                }
            } else if (!m->enc_indirect.empty()) {
                OwnedIndirectData tmp;
                if (decode_spc_indirect(m->enc_indirect.data(), m->enc_indirect.size(), tmp)) {
                    if (!tmp.alg_oid.empty()) {
                        size_t al = tmp.alg_oid.size() - 1u;
                        if (!tt::try_str_reserve(alg_oid, al)) return fail(ERROR_NOT_ENOUGH_MEMORY);
                        alg_oid.assign(tmp.alg_oid.data(), al);
                    }
                    if (!tmp.digest.empty()) {
                        if (!tt::try_vec_grow(expected_digest, tmp.digest.size())) return fail(ERROR_NOT_ENOUGH_MEMORY);
                        expected_digest.assign(tmp.digest.data(), tmp.digest.data() + tmp.digest.size());
                    }
                }
            }
            if (!m->filename.empty()) {
                if (!tt::try_vec_grow(filename_w, m->filename.size())) return fail(ERROR_NOT_ENOUGH_MEMORY);
                filename_w.assign(m->filename.data(), m->filename.data() + m->filename.size());
            }
        }
    }
    if (!from_store) {
        if (!tt_mem_readable(pCatMember, sizeof *pCatMember)) return fail(ERROR_INVALID_PARAMETER);
        CRYPTCATMEMBER_ cm{};
        memcpy(&cm, pCatMember, sizeof cm);
        if (cm.cbStruct != sizeof cm) return fail(ERROR_INVALID_PARAMETER);
        if (cm.sEncodedIndirectData.cbData > 0 &&
            cm.sEncodedIndirectData.pbData &&
            tt_mem_readable(cm.sEncodedIndirectData.pbData, cm.sEncodedIndirectData.cbData)) {
            tt::TryBuf enc_snap;
            if (enc_snap.append(cm.sEncodedIndirectData.pbData, cm.sEncodedIndirectData.cbData)) {
                OwnedIndirectData tmp;
                if (decode_spc_indirect((const BYTE *)enc_snap.data(), enc_snap.size(), tmp)) {
                    if (!tmp.alg_oid.empty()) alg_oid.assign(tmp.alg_oid.data(), tmp.alg_oid.size() - 1u);
                    if (!tmp.digest.empty()) expected_digest.assign(tmp.digest.data(), tmp.digest.data() + tmp.digest.size());
                }
            }
        } else if (cm.pIndirectData && tt_mem_readable(cm.pIndirectData, sizeof(SIP_INDIRECT_DATA_))) {
            SIP_INDIRECT_DATA_ ind{};
            memcpy(&ind, cm.pIndirectData, sizeof ind);
            if (ind.DigestAlgorithm.pszObjId)
                tt_peek_guest_astr(ind.DigestAlgorithm.pszObjId, alg_oid);
            if (ind.Digest.cbData > 0 && ind.Digest.cbData <= EVP_MAX_MD_SIZE &&
                ind.Digest.pbData && tt_mem_readable(ind.Digest.pbData, ind.Digest.cbData))
                expected_digest.assign(ind.Digest.pbData, ind.Digest.pbData + ind.Digest.cbData);
        }
        if (cm.pwszFileName) {
            std::u16string fn_u16;
            if (tt_peek_guest_wstr(cm.pwszFileName, fn_u16) && !fn_u16.empty() &&
                tt::try_vec_grow(filename_w, fn_u16.size() + 1u)) {
                filename_w.assign(fn_u16.begin(), fn_u16.end());
                filename_w.push_back(0);
            }
        }
    }

    const EVP_MD *md = md_of_oid(alg_oid.c_str());
    if (!md || expected_digest.empty() || (int)expected_digest.size() != EVP_MD_size(md))
        return fail(ERROR_INVALID_DATA);

    if (!filename_w.empty() && filename_w[0] != 0) {
        SubjectFd sf;
        if (!sf.open_w(filename_w.data())) return fail(ERROR_FILE_NOT_FOUND_);
        std::vector<unsigned char> actual = file_hash_auth_fd(sf.fd, sf.size, md);
        if (actual.size() != expected_digest.size() || memcmp(actual.data(), expected_digest.data(), actual.size()) != 0) {
            /* Also try raw file digest for non-PE/CAB/CFB files */
            std::vector<unsigned char> raw_dig;
            if (!raw_file_hash_fd(sf.fd, sf.size, md, raw_dig) ||
                raw_dig.size() != expected_digest.size() || memcmp(raw_dig.data(), expected_digest.data(), raw_dig.size()) != 0)
                return fail(TRUST_E_BAD_DIGEST_);
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_CryptCATClose(HANDLE hCatalog)
{
    CatStore *s = nullptr;
    {
        tt::SysvScopedLock l(catstore_lock);
        if (g_cat_stores) {
            for (auto it = g_cat_stores->begin(); it != g_cat_stores->end(); ++it) {
                if (*it == hCatalog) { s = *it; g_cat_stores->erase(it); break; }
            }
        }
    }
    if (!s) return fail(ERROR_INVALID_PARAMETER);
    tt::kill_magic(s->magic);
    delete s;
    return TRUE;
}

static WINAPI CRYPTCATMEMBER_ *tt_CryptCATEnumerateMember(HANDLE hCatalog, CRYPTCATMEMBER_ *pPrevMember)
{
    tt::ScopedLock l(catstore_lock);
    CatStore *s = find_cat_store_locked(hCatalog);
    if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (!pPrevMember) return s->members.empty() ? nullptr : s->members[0]->pub.get();
    for (size_t i = 0; i < s->members.size(); i++) {
        if (s->members[i]->pub.get() == pPrevMember)
            return (i + 1 < s->members.size()) ? s->members[i + 1]->pub.get() : nullptr;
    }
    return nullptr;
}

static WINAPI CRYPTCATMEMBER_ *tt_CryptCATGetMemberInfo(HANDLE hCatalog, WCHAR *pwszReferenceTag)
{
    if (!pwszReferenceTag) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
    }
    std::vector<WCHAR> tag_copy;
    DWORD cerr = 0;
    if (!cat_copy_guest_wstr_z(pwszReferenceTag, tag_copy, cerr)) {
        tt_set_last_error(cerr); return nullptr;
    }
    tt::SysvScopedLock l(catstore_lock);
    CatStore *s = find_cat_store_locked(hCatalog);
    if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    for (auto &m : s->members) {
        if (m->pub->pwszReferenceTag && wicmp(m->pub->pwszReferenceTag, tag_copy.data()) == 0)
            return m->pub.get();
    }
    tt_set_last_error(ERROR_NOT_FOUND_);
    return nullptr;
}

static WINAPI CRYPTCATATTRIBUTE_ *tt_CryptCATEnumerateAttr(HANDLE hCatalog, CRYPTCATMEMBER_ *pCatMember, CRYPTCATATTRIBUTE_ *pPrevAttr)
{
    if (!pCatMember) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    tt::ScopedLock l(catstore_lock);
    CatStore *s = find_cat_store_locked(hCatalog);
    if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    CatMemberEntry *m = find_member_in_store(s, pCatMember);
    if (!m) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (!pPrevAttr) return m->attrs.empty() ? nullptr : m->attrs[0]->pub.get();
    for (size_t i = 0; i < m->attrs.size(); i++) {
        if (m->attrs[i]->pub.get() == pPrevAttr)
            return (i + 1 < m->attrs.size()) ? m->attrs[i + 1]->pub.get() : nullptr;
    }
    return nullptr;
}

static WINAPI CRYPTCATATTRIBUTE_ *tt_CryptCATGetAttrInfo(HANDLE hCatalog, CRYPTCATMEMBER_ *pCatMember, WCHAR *pwszReferenceTag)
{
    if (!pCatMember || !pwszReferenceTag) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
    }
    std::vector<WCHAR> tag_copy;
    DWORD cerr = 0;
    if (!cat_copy_guest_wstr_z(pwszReferenceTag, tag_copy, cerr)) {
        tt_set_last_error(cerr); return nullptr;
    }
    tt::SysvScopedLock l(catstore_lock);
    CatStore *s = find_cat_store_locked(hCatalog);
    if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    CatMemberEntry *m = find_member_in_store(s, pCatMember);
    if (!m) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    for (auto &a : m->attrs) {
        if (a->pub->pwszReferenceTag && wicmp(a->pub->pwszReferenceTag, tag_copy.data()) == 0)
            return a->pub.get();
    }
    tt_set_last_error(ERROR_NOT_FOUND_);
    return nullptr;
}

static WINAPI CRYPTCATATTRIBUTE_ *tt_CryptCATEnumerateCatAttr(HANDLE hCatalog, CRYPTCATATTRIBUTE_ *pPrevAttr)
{
    tt::ScopedLock l(catstore_lock);
    CatStore *s = find_cat_store_locked(hCatalog);
    if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (s->members.empty()) return nullptr; /* Windows does not enumerate catalog attrs on 0-member catalogs */
    if (!pPrevAttr) return s->cat_attrs.empty() ? nullptr : s->cat_attrs[0]->pub.get();
    for (size_t i = 0; i < s->cat_attrs.size(); i++) {
        if (s->cat_attrs[i]->pub.get() == pPrevAttr)
            return (i + 1 < s->cat_attrs.size()) ? s->cat_attrs[i + 1]->pub.get() : nullptr;
    }
    return nullptr;
}

static WINAPI CRYPTCATATTRIBUTE_ *tt_CryptCATGetCatAttrInfo(HANDLE hCatalog, WCHAR *pwszReferenceTag)
{
    if (!pwszReferenceTag) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
    }
    std::vector<WCHAR> tag_copy;
    DWORD cerr = 0;
    if (!cat_copy_guest_wstr_z(pwszReferenceTag, tag_copy, cerr)) {
        tt_set_last_error(cerr); return nullptr;
    }
    tt::SysvScopedLock l(catstore_lock);
    CatStore *s = find_cat_store_locked(hCatalog);
    if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    for (auto &a : s->cat_attrs) {
        if (a->pub->pwszReferenceTag && wicmp(a->pub->pwszReferenceTag, tag_copy.data()) == 0)
            return a->pub.get();
    }
    tt_set_last_error(ERROR_NOT_FOUND_);
    return nullptr;
}

static bool cat_copy_guest_wstr_z(const WCHAR *src, std::vector<WCHAR> &dst, DWORD &err)
{
    dst.clear();
    std::u16string tmp;
    bool oom = false;
    if (!tt_peek_guest_wstr(src, tmp, false, &oom)) {
        err = oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
        return false;
    }
    size_t n1 = 0;
    if (!tt::checked_add(tmp.size(), (size_t)1, &n1) || !tt::try_vec_grow(dst, n1)) {
        err = ERROR_NOT_ENOUGH_MEMORY;
        return false;
    }
    dst.assign(tmp.begin(), tmp.end());
    dst.push_back(0);
    return true;
}
static bool cat_copy_guest_wstr_z(const WCHAR *src, GuestBuf<WCHAR> &dst, DWORD &err, bool require_nonempty = false)
{
    std::u16string tmp;
    bool oom = false;
    if (!tt_peek_guest_wstr(src, tmp, false, &oom)) {
        err = oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
        return false;
    }
    if (require_nonempty && tmp.empty()) {
        err = ERROR_INVALID_PARAMETER;
        return false;
    }
    size_t n1 = 0;
    if (!tt::checked_add(tmp.size(), (size_t)1, &n1) || !dst.resize(n1)) {
        err = ERROR_NOT_ENOUGH_MEMORY;
        return false;
    }
    if (!tmp.empty()) memcpy(dst.data(), tmp.data(), tmp.size() * sizeof(WCHAR));
    dst[tmp.size()] = 0;
    return true;
}
static bool cat_copy_guest_astr_opt(const char *src, GuestBuf<char> &dst, DWORD &err)
{
    std::string tmp;
    bool oom = false;
    if (!tt_peek_guest_astr(src, tmp, false, &oom)) {
        if (oom) { err = ERROR_NOT_ENOUGH_MEMORY; return false; }
        return true;
    }
    if (tmp.empty()) { dst.reset(); return true; }
    size_t n1 = 0;
    if (!tt::checked_add(tmp.size(), (size_t)1, &n1) || !dst.resize(n1)) { err = ERROR_NOT_ENOUGH_MEMORY; return false; }
    memcpy(dst.data(), tmp.data(), tmp.size());
    dst[tmp.size()] = 0;
    return true;
}
static bool cat_copy_guest_bytes(const BYTE *src, size_t len, GuestBuf<BYTE> &dst, DWORD &err)
{
    if (!len) { dst.reset(); return true; }
    if (!dst.resize(len)) { err = ERROR_NOT_ENOUGH_MEMORY; return false; }
    if (!tt_peek_copy(dst.data(), src, len)) { dst.reset(); err = ERROR_INVALID_PARAMETER; return false; }
    return true;
}

static WINAPI CRYPTCATMEMBER_ *tt_CryptCATPutMemberInfo(HANDLE hCatalog, WCHAR *pwszFileName, WCHAR *pwszReferenceTag,
                                                        GUID_ *pgSubjectType, DWORD dwCertVersion, DWORD cbSIPIndirectData, BYTE *pbSIPIndirectData)
{
    if (!pwszReferenceTag) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
    }
    BYTE first_byte = 0;
    if (cbSIPIndirectData > 0 && (!pbSIPIndirectData || !tt_peek_copy(&first_byte, pbSIPIndirectData, 1))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
    }

    auto m = std::unique_ptr<CatMemberEntry>(new (std::nothrow) CatMemberEntry());
    if (!m || !m->init()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    DWORD cerr = 0;
    if (!cat_copy_guest_wstr_z(pwszReferenceTag, m->tag, cerr, true)) { tt_set_last_error(cerr); return nullptr; }
    if (pwszFileName) {
        std::u16string fn_u16;
        bool fn_oom = false;
        if (tt_peek_guest_wstr(pwszFileName, fn_u16, false, &fn_oom)) {
            if (!fn_u16.empty()) {
                size_t n1 = 0;
                if (!tt::checked_add(fn_u16.size(), (size_t)1, &n1) || !m->filename.resize(n1)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr;
                }
                memcpy(m->filename.data(), fn_u16.data(), fn_u16.size() * sizeof(WCHAR));
                m->filename[fn_u16.size()] = 0;
            }
        } else if (fn_oom) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr;
        }
    }
    if (pgSubjectType) tt_peek_copy(&m->pub->gSubjectType, pgSubjectType, sizeof m->pub->gSubjectType);
    m->pub->dwCertVersion = dwCertVersion ? dwCertVersion : 0x200;
    if (!m->enc_memberinfo.assign_vec(encode_cat_memberinfo(m->pub->gSubjectType, m->pub->dwCertVersion))) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr;
    }

    if (pbSIPIndirectData && cbSIPIndirectData > 0) {
        /* Accept either DER-encoded SpcIndirectDataContent or a SIP_INDIRECT_DATA struct;
         * only probe the bytes actually read (Win11 allows oversized cbSIPIndirectData when
         * pbSIPIndirectData points to a SIP_INDIRECT_DATA struct). */
        auto oid_data = std::unique_ptr<OwnedIndirectData>(new (std::nothrow) OwnedIndirectData());
        if (!oid_data || !oid_data->init()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
        bool decoded_der = false;
        if (first_byte == 0x30 && tt_mem_readable(pbSIPIndirectData, cbSIPIndirectData)) {
            GuestBuf<BYTE> snap;
            if (!cat_copy_guest_bytes(pbSIPIndirectData, cbSIPIndirectData, snap, cerr)) {
                tt_set_last_error(cerr); return nullptr;
            }
            if (decode_spc_indirect(snap.data(), snap.size(), *oid_data)) {
                m->enc_indirect = std::move(snap);
                m->indirect = std::move(oid_data);
                decoded_der = true;
            }
        }
        if (!decoded_der && cbSIPIndirectData >= sizeof(SIP_INDIRECT_DATA_)) {
            SIP_INDIRECT_DATA_ tmp{};
            if (!tt_peek_copy(&tmp, pbSIPIndirectData, sizeof tmp)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
            }
            if (tmp.Data.pszObjId && !cat_copy_guest_astr_opt(tmp.Data.pszObjId, oid_data->data_oid, cerr)) {
                tt_set_last_error(cerr); return nullptr;
            }
            if (tmp.Data.Value.cbData &&
                tmp.Data.Value.pbData && tt_mem_readable(tmp.Data.Value.pbData, tmp.Data.Value.cbData)) {
                if (!cat_copy_guest_bytes(tmp.Data.Value.pbData, tmp.Data.Value.cbData, oid_data->data_val, cerr)) {
                    tt_set_last_error(cerr); return nullptr;
                }
            }
            if (tmp.DigestAlgorithm.pszObjId && !cat_copy_guest_astr_opt(tmp.DigestAlgorithm.pszObjId, oid_data->alg_oid, cerr)) {
                tt_set_last_error(cerr); return nullptr;
            }
            if (tmp.DigestAlgorithm.Parameters.cbData &&
                tmp.DigestAlgorithm.Parameters.pbData &&
                tt_mem_readable(tmp.DigestAlgorithm.Parameters.pbData, tmp.DigestAlgorithm.Parameters.cbData)) {
                if (!cat_copy_guest_bytes(tmp.DigestAlgorithm.Parameters.pbData, tmp.DigestAlgorithm.Parameters.cbData,
                                          oid_data->alg_params, cerr)) {
                    tt_set_last_error(cerr); return nullptr;
                }
            }
            if (tmp.Digest.cbData && tmp.Digest.cbData <= EVP_MAX_MD_SIZE &&
                tmp.Digest.pbData && tt_mem_readable(tmp.Digest.pbData, tmp.Digest.cbData)) {
                if (!cat_copy_guest_bytes(tmp.Digest.pbData, tmp.Digest.cbData, oid_data->digest, cerr)) {
                    tt_set_last_error(cerr); return nullptr;
                }
            }
            oid_data->bind();
            std::vector<BYTE> enc_tmp;
            if (!encode_spc_indirect(*oid_data, enc_tmp) || !m->enc_indirect.assign_vec(enc_tmp)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr;
            }
            m->indirect = std::move(oid_data);
        }
    }

    tt::SysvScopedLock l(catstore_lock);
    CatStore *s = find_cat_store_locked(hCatalog);
    if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (!tt::try_vec_grow(s->members, s->members.size() + 1u)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr;
    }
    m->bind();
    CRYPTCATMEMBER_ *ret = m->pub.get();
    s->members.push_back(std::move(m));
    return ret;
}

static WINAPI CRYPTCATATTRIBUTE_ *tt_CryptCATPutAttrInfo(HANDLE hCatalog, CRYPTCATMEMBER_ *pCatMember, WCHAR *pwszReferenceTag,
                                                         DWORD dwAttrTypeAndAction, DWORD cbData, BYTE *pbData)
{
    if (!pCatMember || !pwszReferenceTag) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
    }
    if (cbData > 0 && (!pbData || !tt_mem_readable(pbData, cbData))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
    }
    auto ae = std::unique_ptr<CatAttrEntry>(new (std::nothrow) CatAttrEntry());
    if (!ae || !ae->init()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    DWORD cerr = 0;
    if (!cat_copy_guest_wstr_z(pwszReferenceTag, ae->tag, cerr, true)) { tt_set_last_error(cerr); return nullptr; }
    ae->pub->dwAttrTypeAndAction = dwAttrTypeAndAction;
    if (cbData && pbData && !cat_copy_guest_bytes(pbData, cbData, ae->val, cerr)) {
        tt_set_last_error(cerr); return nullptr;
    }
    ae->bind();

    tt::SysvScopedLock l(catstore_lock);
    CatStore *s = find_cat_store_locked(hCatalog);
    if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    CatMemberEntry *m = find_member_in_store(s, pCatMember);
    if (!m) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (!tt::try_vec_grow(m->attrs, m->attrs.size() + 1u)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr;
    }
    CRYPTCATATTRIBUTE_ *ret = ae->pub.get();
    m->attrs.push_back(std::move(ae));
    return ret;
}

static WINAPI CRYPTCATATTRIBUTE_ *tt_CryptCATPutCatAttrInfo(HANDLE hCatalog, WCHAR *pwszReferenceTag,
                                                            DWORD dwAttrTypeAndAction, DWORD cbData, BYTE *pbData)
{
    if (!pwszReferenceTag) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
    }
    if (cbData > 0 && (!pbData || !tt_mem_readable(pbData, cbData))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
    }
    auto ae = std::unique_ptr<CatAttrEntry>(new (std::nothrow) CatAttrEntry());
    if (!ae || !ae->init()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    DWORD cerr = 0;
    if (!cat_copy_guest_wstr_z(pwszReferenceTag, ae->tag, cerr, true)) { tt_set_last_error(cerr); return nullptr; }
    ae->pub->dwAttrTypeAndAction = dwAttrTypeAndAction;
    if (cbData && pbData && !cat_copy_guest_bytes(pbData, cbData, ae->val, cerr)) {
        tt_set_last_error(cerr); return nullptr;
    }
    ae->bind();

    tt::SysvScopedLock l(catstore_lock);
    CatStore *s = find_cat_store_locked(hCatalog);
    if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (!tt::try_vec_grow(s->cat_attrs, s->cat_attrs.size() + 1u)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr;
    }
    CRYPTCATATTRIBUTE_ *ret = ae->pub.get();
    s->cat_attrs.push_back(std::move(ae));
    return ret;
}

static BOOL persist_cat_store(HANDLE hCatalog, uint64_t expected_id = 0)
{
    tt::KeepErrno keep_errno;
    struct AttrSnap {
        std::vector<WCHAR> tag;
        DWORD flags = 0;
        std::vector<BYTE> val;
    };
    struct MemberSnap {
        std::vector<WCHAR> tag;
        std::vector<BYTE> enc_memberinfo;
        std::vector<BYTE> enc_indirect;
        std::vector<AttrSnap> attrs;
    };
    std::string unix_path;
    DWORD version = 0x100;
    std::vector<MemberSnap> msnaps;
    std::vector<AttrSnap> csnaps;
    {
        tt::SysvScopedLock l(catstore_lock);
        CatStore *s = find_cat_store_locked(hCatalog);
        if (!s || (expected_id && s->id != expected_id)) return fail(ERROR_INVALID_PARAMETER);
        if (!tt::try_str_reserve(unix_path, s->unix_path.size())) return fail(ERROR_NOT_ENOUGH_MEMORY);
        unix_path = s->unix_path;
        version = s->version;

        if (!tt::try_vec_grow(msnaps, s->members.size()) || !tt::try_vec_grow(csnaps, s->cat_attrs.size()))
            return fail(ERROR_NOT_ENOUGH_MEMORY);
        for (const auto &mp : s->members) {
            const CatMemberEntry &m = *mp;
            MemberSnap ms;
            if (!tt::try_vec_grow(ms.tag, m.tag.size()) ||
                !tt::try_vec_grow(ms.enc_memberinfo, m.enc_memberinfo.size()) ||
                !tt::try_vec_grow(ms.enc_indirect, m.enc_indirect.size()) ||
                !tt::try_vec_grow(ms.attrs, m.attrs.size()))
                return fail(ERROR_NOT_ENOUGH_MEMORY);
            if (!m.tag.empty()) ms.tag.assign(m.tag.data(), m.tag.data() + m.tag.size());
            if (!m.enc_memberinfo.empty()) ms.enc_memberinfo.assign(m.enc_memberinfo.data(), m.enc_memberinfo.data() + m.enc_memberinfo.size());
            if (!m.enc_indirect.empty()) ms.enc_indirect.assign(m.enc_indirect.data(), m.enc_indirect.data() + m.enc_indirect.size());
            for (const auto &ap : m.attrs) {
                AttrSnap as;
                if (!tt::try_vec_grow(as.tag, ap->tag.size()) || !tt::try_vec_grow(as.val, ap->val.size()))
                    return fail(ERROR_NOT_ENOUGH_MEMORY);
                if (!ap->tag.empty()) as.tag.assign(ap->tag.data(), ap->tag.data() + ap->tag.size());
                as.flags = ap->pub->dwAttrTypeAndAction;
                if (!ap->val.empty()) as.val.assign(ap->val.data(), ap->val.data() + ap->val.size());
                ms.attrs.push_back(std::move(as));
            }
            msnaps.push_back(std::move(ms));
        }
        for (const auto &ap : s->cat_attrs) {
            AttrSnap as;
            if (!tt::try_vec_grow(as.tag, ap->tag.size()) || !tt::try_vec_grow(as.val, ap->val.size()))
                return fail(ERROR_NOT_ENOUGH_MEMORY);
            if (!ap->tag.empty()) as.tag.assign(ap->tag.data(), ap->tag.data() + ap->tag.size());
            as.flags = ap->pub->dwAttrTypeAndAction;
            if (!ap->val.empty()) as.val.assign(ap->val.data(), ap->val.data() + ap->val.size());
            csnaps.push_back(std::move(as));
        }
    }

    /* Build CTL_INFO and DER-encode via cr::encode(PKCS_CTL) off catstore_lock */
    CTL_INFO ci{};
    ci.dwVersion = 0; /* CTL_V1 */
    char *usage_oid = (char *)OID_CAT_LIST;
    ci.SubjectUsage.cUsageIdentifier = 1;
    ci.SubjectUsage.rgpszUsageIdentifier = &usage_oid;
    BYTE list_id[16] = {};
    if (RAND_bytes(list_id, sizeof list_id) != 1) {
        ERR_clear_error();
        return fail(31 /* ERROR_GEN_FAILURE */);
    }
    ci.ListIdentifier = { sizeof list_id, list_id };
    ci.ThisUpdate = ft_of(now_ft());
    ci.SubjectAlgorithm.pszObjId = (char *)(version >= 0x200 ? OID_CAT_LIST_MEMBER2 : OID_CAT_LIST_MEMBER);

    struct BuiltEntry {
        std::vector<BYTE> subj_id;
        std::vector<std::vector<BYTE>> attr_vals;
        std::vector<BLOB> blobs;
        std::vector<ATTR> attrs;
    };
    std::vector<BuiltEntry> built;
    std::vector<CTL_ENTRY> entries;
    if (!tt::try_vec_grow(built, msnaps.size()) || !tt::try_vec_grow(entries, msnaps.size()))
        return fail(ERROR_NOT_ENOUGH_MEMORY);
    built.resize(msnaps.size());
    entries.resize(msnaps.size());

    for (size_t i = 0; i < msnaps.size(); i++) {
        MemberSnap &m = msnaps[i];
        BuiltEntry &be = built[i];
        /* UTF-16LE bytes of pwszReferenceTag including NUL */
        size_t sid_bytes = 0;
        if (!tt::checked_mul(m.tag.size(), (size_t)2u, &sid_bytes) ||
            !tt::try_vec_grow(be.subj_id, sid_bytes))
            return fail(ERROR_NOT_ENOUGH_MEMORY);
        be.subj_id.resize(sid_bytes);
        for (size_t k = 0; k < m.tag.size(); k++) {
            be.subj_id[k * 2] = (BYTE)(m.tag[k] & 0xFF);
            be.subj_id[k * 2 + 1] = (BYTE)(m.tag[k] >> 8);
        }
        size_t acnt = (!m.enc_memberinfo.empty() ? 1u : 0u) +
                      (!m.enc_indirect.empty() ? 1u : 0u) + m.attrs.size();
        std::vector<const char *> oids;
        if (!tt::try_vec_grow(be.attr_vals, acnt) || !tt::try_vec_grow(oids, acnt) ||
            !tt::try_vec_grow(be.blobs, acnt) || !tt::try_vec_grow(be.attrs, acnt))
            return fail(ERROR_NOT_ENOUGH_MEMORY);
        if (!m.enc_memberinfo.empty()) {
            be.attr_vals.push_back(std::move(m.enc_memberinfo));
            oids.push_back(OID_CAT_MEMBERINFO);
        }
        if (!m.enc_indirect.empty()) {
            be.attr_vals.push_back(std::move(m.enc_indirect));
            oids.push_back(OID_SPC_INDIRECT_DATA);
        }
        for (const auto &a : m.attrs) {
            be.attr_vals.push_back(encode_cat_namevalue(a.tag.data(), a.tag.size(), a.flags, a.val.data(), a.val.size()));
            oids.push_back(OID_CAT_NAMEVALUE);
        }
        be.blobs.resize(be.attr_vals.size());
        be.attrs.resize(be.attr_vals.size());
        for (size_t k = 0; k < be.attr_vals.size(); k++) {
            be.blobs[k] = { (DWORD)be.attr_vals[k].size(), be.attr_vals[k].data() };
            be.attrs[k] = { (char *)oids[k], 1, &be.blobs[k] };
        }
        entries[i].SubjectIdentifier = { (DWORD)be.subj_id.size(), be.subj_id.data() };
        entries[i].cAttribute = (DWORD)be.attrs.size();
        entries[i].rgAttribute = be.attrs.empty() ? nullptr : be.attrs.data();
    }
    ci.cCTLEntry = (DWORD)entries.size();
    ci.rgCTLEntry = entries.empty() ? nullptr : entries.data();

    std::vector<std::vector<BYTE>> ext_vals;
    std::vector<EXT> exts;
    if (!tt::try_vec_grow(ext_vals, csnaps.size()) || !tt::try_vec_grow(exts, csnaps.size()))
        return fail(ERROR_NOT_ENOUGH_MEMORY);
    for (const auto &a : csnaps) {
        ext_vals.push_back(encode_cat_namevalue(a.tag.data(), a.tag.size(), a.flags, a.val.data(), a.val.size()));
    }
    for (size_t i = 0; i < ext_vals.size(); i++) {
        exts.push_back(EXT{ (char *)OID_CAT_NAMEVALUE, FALSE, { (DWORD)ext_vals[i].size(), ext_vals[i].data() } });
    }
    ci.cExtension = (DWORD)exts.size();
    ci.rgExtension = exts.empty() ? nullptr : exts.data();

    std::vector<BYTE> ctl_der;
    DWORD err = 0;
    if (!encode(x509_type(PKCS_CTL_ID), &ci, ctl_der, &err)) return fail(err ? err : E_BAD_ENCODE);
    std::vector<BYTE> pkcs7_der = wrap_ctl_in_pkcs7(ctl_der);

    if (DWORD e = tt_save_replace(unix_path.c_str(), pkcs7_der.data(), pkcs7_der.size()))
        return fail(e);
    return TRUE;
}

static WINAPI BOOL tt_CryptCATPersistStore(HANDLE hCatalog)
{
    return persist_cat_store(hCatalog);
}

/* ---- Catalog Definition File (.cdf) APIs ---- */
static WINAPI CRYPTCATCDF_ *tt_CryptCATCDFOpen(WCHAR *pwszFilePath, PFN_CDF_PARSE_ERROR_CALLBACK_ pfnParseError)
{
    if (!pwszFilePath) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    std::vector<WCHAR> path_copy;
    DWORD cerr = 0;
    if (!cat_copy_guest_wstr_z(pwszFilePath, path_copy, cerr)) {
        tt_set_last_error(cerr);
        return nullptr;
    }
    if (!path_copy[0]) {
        tt_set_last_error(ERROR_PATH_NOT_FOUND);
        return nullptr;
    }

    typedef HANDLE (WINAPI *create_file_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *get_size_ex_t)(HANDLE, int64_t *);
    typedef BOOL (WINAPI *close_handle_t)(HANDLE);
    auto fn_create = (create_file_t)WT_BUILTIN("kernel32", "CreateFileW");
    auto fn_size = (get_size_ex_t)WT_BUILTIN("kernel32", "GetFileSizeEx");
    auto fn_close = (close_handle_t)WT_BUILTIN("kernel32", "CloseHandle");
    if (!fn_create || !fn_size || !fn_close) {
        tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED);
        return nullptr;
    }

    HANDLE hf = INVALID_HANDLE_VALUE;
    {
        tt::KeepErrno keep_errno;
        hf = fn_create(path_copy.data(), 0x80000000u /* GENERIC_READ */, 1 /* FILE_SHARE_READ */,
                       nullptr, 3 /* OPEN_EXISTING */, 0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
        if (!hf || hf == (HANDLE)(intptr_t)-1) {
            if (tt_get_last_error() == ERROR_FILE_NOT_FOUND_) {
                std::string w8 = w2u(path_copy.data());
                if (char *u = tt_win_to_unix(w8.c_str())) {
                    std::string upath = u;
                    free(u);
                    size_t sl = upath.find_last_of('/');
                    struct stat pst;
                    if (sl != std::string::npos && sl > 0 && stat(upath.substr(0, sl).c_str(), &pst) != 0)
                        tt_set_last_error(ERROR_PATH_NOT_FOUND);
                }
            }
            return nullptr;
        }
    }

    struct PendingMemberAttr { std::string member_tag; CdfRawAttr raw; };
    struct PendingAltSip { std::string member_tag; GUID_ guid; };
    struct CdfOpenState {
        HANDLE hf = nullptr;
        close_handle_t fn_close = nullptr;
        std::vector<WCHAR> path_copy;
        tt::TryBuf raw;
        std::vector<std::pair<DWORD, std::string>> cdf_lines;
        std::string cat_name, result_dir, hash_alg;
        std::vector<CdfRawAttr> raw_cat_attrs;
        std::vector<CdfMemberEntry> members;
        std::vector<PendingMemberAttr> pending_member_attrs;
        std::vector<PendingAltSip> pending_alt_sips;
        std::unique_ptr<BYTE[]> chunk_buf;
    };
    auto *st = new (std::nothrow) CdfOpenState();
    if (!st) {
        fn_close(hf);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    st->hf = hf;
    st->fn_close = fn_close;
    st->path_copy = std::move(path_copy);
    tt::UnwindUndo st_undo(st, [](void *p) {
        auto *s = (CdfOpenState *)p;
        if (s->hf && s->fn_close) s->fn_close(s->hf);
        delete s;
    }, false);
    auto drop_st = [&]() {
        st_undo.end();
        if (st->hf) { fn_close(st->hf); st->hf = nullptr; }
        delete st;
    };

    {
        tt::KeepErrno keep_errno;
        int64_t fsz = 0;
        if (!fn_size(hf, &fsz) || fsz < 0) {
            drop_st();
            tt_set_last_error(ERROR_INVALID_DATA);
            return nullptr;
        }
        if ((uint64_t)fsz > SIZE_MAX) {
            drop_st();
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }

        size_t remaining = (size_t)fsz;
        constexpr size_t kCdfChunkSize = 65536;
        if (remaining > 0) {
            st->chunk_buf.reset(new (std::nothrow) BYTE[kCdfChunkSize]);
            if (!st->chunk_buf) {
                drop_st();
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return nullptr;
            }
        }
        while (remaining > 0) {
            DWORD chunk = (DWORD)std::min<size_t>(remaining, kCdfChunkSize);
            DWORD got = 0;
            if (!tt_file_read_host(hf, st->chunk_buf.get(), chunk, &got, nullptr)) {
                drop_st();
                tt_set_last_error(ERROR_INVALID_DATA);
                return nullptr;
            }
            if (got == 0) break;
            if (!st->raw.append(st->chunk_buf.get(), got)) {
                drop_st();
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return nullptr;
            }
            remaining -= got;
        }
        st->chunk_buf.reset();
    }
    const BYTE *raw_p = (const BYTE *)st->raw.data();
    size_t raw_sz = st->raw.size();

    /* Decode lines with exact raw-file byte offsets (UTF-16LE BOM, UTF-8 BOM, or plain UTF-8/ASCII) */
    auto &cdf_lines = st->cdf_lines;
    if (raw_sz >= 2 && raw_p[0] == 0xFF && raw_p[1] == 0xFE) {
        size_t wcnt = (raw_sz - 2) / 2;
        size_t i = 0;
        while (i < wcnt) {
            DWORD line_off = (DWORD)(2 + i * 2);
            std::vector<WCHAR> wline;
            while (i < wcnt) {
                WCHAR ch = (WCHAR)(raw_p[2 + i * 2] | (raw_p[2 + i * 2 + 1] << 8));
                i++;
                if (ch == '\n') break;
                wline.push_back(ch ? ch : (WCHAR)' ');
            }
            wline.push_back(0);
            cdf_lines.emplace_back(line_off, cdf_trim(w2u(wline.data())));
        }
    } else {
        size_t start = (raw_sz >= 3 && raw_p[0] == 0xEF && raw_p[1] == 0xBB && raw_p[2] == 0xBF) ? 3 : 0;
        size_t pos = start;
        while (pos < raw_sz) {
            DWORD line_off = (DWORD)pos;
            size_t end = pos;
            while (end < raw_sz && raw_p[end] != '\n') end++;
            std::string s;
            s.reserve(end - pos);
            for (size_t k = pos; k < end; k++) s.push_back(raw_p[k] ? (char)raw_p[k] : ' ');
            pos = (end < raw_sz) ? end + 1 : raw_sz;
            cdf_lines.emplace_back(line_off, cdf_trim(s));
        }
    }

    enum CdfSection { SEC_NONE, SEC_HEADER, SEC_FILES, SEC_OTHER };
    CdfSection sec = SEC_NONE;
    bool saw_header = false;
    auto &cat_name = st->cat_name;
    auto &result_dir = st->result_dir;
    auto &hash_alg = st->hash_alg;
    DWORD pub_ver = 0x100, enc_type = 0x10001, open_flags = 1 /* CRYPTCAT_OPEN_CREATENEW */;
    DWORD last_member_offset = 0;
    auto &raw_cat_attrs = st->raw_cat_attrs;
    auto &members = st->members;
    auto &pending_member_attrs = st->pending_member_attrs;
    auto &pending_alt_sips = st->pending_alt_sips;
    auto ascii_lower = [](const std::string &s) {
        std::string r;
        r.reserve(s.size());
        for (unsigned char c : s) r.push_back((char)tt_ascii_tolower(c));
        return r;
    };
    std::unordered_set<std::string> seen_cat_attr_keys;
    std::unordered_map<std::string, size_t> member_by_tag;

    for (const auto &entry : cdf_lines) {
        DWORD line_off = entry.first;
        const std::string &line = entry.second;

        if (line.empty() || line[0] == ';' || line[0] == '#') continue;
        if (line.front() == '[' && line.back() == ']') {
            std::string sname = cdf_trim(line.substr(1, line.size() - 2));
            if (!strcasecmp(sname.c_str(), "CatalogHeader")) { sec = SEC_HEADER; saw_header = true; }
            else if (!strcasecmp(sname.c_str(), "CatalogFiles")) sec = SEC_FILES;
            else sec = SEC_OTHER;
            continue;
        }

        if (sec == SEC_HEADER) {
            size_t eq = line.find('=');
            if (eq == std::string::npos) {
                invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_HEADER_, CRYPTCAT_E_CDF_UNSUPPORTED_, line);
                continue;
            }
            std::string key = cdf_trim(line.substr(0, eq));
            std::string val = cdf_trim(line.substr(eq + 1));
            if (key.empty()) {
                invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_HEADER_, CRYPTCAT_E_CDF_UNSUPPORTED_, line);
                continue;
            }
            if (!strcasecmp(key.c_str(), "Name")) {
                if (!cat_name.empty())
                    invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_HEADER_, CRYPTCAT_E_CDF_DUPLICATE_, line);
                else if (!val.empty())
                    cat_name = val;
            } else if (!strcasecmp(key.c_str(), "ResultDir")) {
                result_dir = val;
            } else if (!strcasecmp(key.c_str(), "PublicVersion")) {
                DWORD v = 0;
                if (cdf_parse_u32(val, v) && v != 0) {
                    if (v == 1) pub_ver = 0x100;
                    else if (v == 2) pub_ver = 0x200;
                    else pub_ver = v;
                } else {
                    invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_HEADER_, CRYPTCAT_E_CDF_UNSUPPORTED_, line);
                }
            } else if (!strcasecmp(key.c_str(), "CatalogVersion")) {
                DWORD v = 0;
                if (cdf_parse_u32(val, v) && (v == 1 || v == 2))
                    pub_ver = (v == 2) ? 0x200 : 0x100;
                else
                    invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_HEADER_, CRYPTCAT_E_CDF_UNSUPPORTED_, line);
            } else if (!strcasecmp(key.c_str(), "EncodingType")) {
                DWORD v = 0;
                if (cdf_parse_u32(val, v) && v != 0) enc_type = v;
                else invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_HEADER_, CRYPTCAT_E_CDF_UNSUPPORTED_, line);
            } else if (!strcasecmp(key.c_str(), "PageHashes")) {
                if (!strcasecmp(val.c_str(), "true") || val == "1")
                    open_flags = (open_flags & ~0x00010000u) | 0x00020000u;
                else if (!strcasecmp(val.c_str(), "false") || val == "0")
                    open_flags = (open_flags & ~0x00020000u) | 0x00010000u;
                else
                    invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_HEADER_, CRYPTCAT_E_CDF_UNSUPPORTED_, line);
            } else if (!strcasecmp(key.c_str(), "HashAlgorithms")) {
                if (strcasecmp(val.c_str(), "SHA1") && strcasecmp(val.c_str(), "SHA256") &&
                    strcasecmp(val.c_str(), "SHA384") && strcasecmp(val.c_str(), "SHA512"))
                    invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_HEADER_, CRYPTCAT_E_CDF_UNSUPPORTED_, line);
                else
                    hash_alg = val;
            } else if (!strncasecmp(key.c_str(), "CATATTR", 7) && key.size() > 7) {
                if (seen_cat_attr_keys.insert(ascii_lower(key)).second)
                    raw_cat_attrs.push_back(CdfRawAttr{ val, line });
            }
        } else if (sec == SEC_FILES) {
            size_t eq = line.find('=');
            if (eq == std::string::npos) {
                invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_MEMBER_, CRYPTCAT_E_CDF_MEMBER_FILE_PATH_, line);
                continue;
            }
            std::string tag = cdf_trim(line.substr(0, eq));
            std::string fpath = cdf_trim(line.substr(eq + 1));
            if (tag.empty() || fpath.empty()) {
                invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_MEMBER_, CRYPTCAT_E_CDF_MEMBER_FILE_PATH_, line);
                continue;
            }
            /* Check for per-member attribute (<tag>ATTR<n>=...) or alt SIP (<tag>ALTSIPID=...) */
            size_t dstart = tag.size();
            while (dstart > 0 && isdigit((unsigned char)tag[dstart - 1])) dstart--;
            if (dstart < tag.size() && dstart >= 5 && !strncasecmp(tag.c_str() + dstart - 4, "ATTR", 4)) {
                pending_member_attrs.push_back(PendingMemberAttr{ tag.substr(0, dstart - 4), CdfRawAttr{ fpath, line } });
                continue;
            }
            if (tag.size() > 8 && !strcasecmp(tag.c_str() + tag.size() - 8, "ALTSIPID")) {
                GUID_ ag{};
                if (parse_braced_guid(fpath, ag))
                    pending_alt_sips.push_back(PendingAltSip{ tag.substr(0, tag.size() - 8), ag });
                else
                    invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_MEMBER_, CRYPTCAT_E_CDF_BAD_GUID_CONV_, line);
                continue;
            }
            last_member_offset = line_off;
            CdfMemberEntry me;
            me.tag = tag;
            me.file_path = std::move(fpath);
            me.full_line = line;
            if (!me.tag_w.assign_vec(u2w(tag))) {
                drop_st();
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return nullptr;
            }
            me.offset = line_off;
            std::string tag_low = ascii_lower(me.tag);
            auto mit = member_by_tag.find(tag_low);
            if (mit != member_by_tag.end()) {
                members[mit->second] = std::move(me);
            } else {
                member_by_tag.emplace(std::move(tag_low), members.size());
                members.push_back(std::move(me));
            }
        }
    }

    for (auto &pa : pending_member_attrs) {
        auto mit = member_by_tag.find(ascii_lower(pa.member_tag));
        if (mit != member_by_tag.end())
            members[mit->second].raw_attrs.push_back(std::move(pa.raw));
    }
    for (auto &ps : pending_alt_sips) {
        auto mit = member_by_tag.find(ascii_lower(ps.member_tag));
        if (mit != member_by_tag.end()) {
            members[mit->second].has_alt_sip = true;
            members[mit->second].alt_sip = ps.guid;
        }
    }

    if (!saw_header) {
        invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_HEADER_, CRYPTCAT_E_CDF_TAGNOTFOUND_, "[CatalogHeader]");
        drop_st();
        tt_set_last_error(0);
        return nullptr;
    }
    if (cat_name.empty()) {
        drop_st();
        tt_set_last_error(32 /* ERROR_SHARING_VIOLATION */);
        return nullptr;
    }

    std::string cdf8 = w2u(st->path_copy.data());
    size_t cdf_sep = cdf8.find_last_of("\\/");
    std::string cdf_dir = (cdf_sep == std::string::npos) ? std::string() : cdf8.substr(0, cdf_sep);

    std::string full_cat;
    if (cdf_is_abs_path(cat_name)) {
        full_cat = cat_name;
    } else if (!result_dir.empty()) {
        full_cat = cdf_join_path(result_dir, cat_name);
    } else {
        full_cat = cdf_dir.empty() ? cat_name : cdf_join_path(cdf_dir, cat_name);
    }

    std::vector<WCHAR> full_cat_w = u2w(full_cat);
    HANDLE hcat = tt_CryptCATOpen(full_cat_w.data(), open_flags, 0, pub_ver, enc_type);
    if (!hcat || hcat == (HANDLE)(intptr_t)-1) {
        DWORD saved = tt_get_last_error();
        drop_st();
        tt_set_last_error(saved ? saved : 110 /* ERROR_OPEN_FAILED */);
        return nullptr;
    }

    uint64_t hcat_id = 0;
    {
        tt::SysvScopedLock l(catstore_lock);
        CatStore *s = find_cat_store_locked(hcat);
        if (s) hcat_id = s->id;
    }

    CatCdf *cdf = new (std::nothrow) CatCdf();
    if (!cdf || !cdf->init() || (!result_dir.empty() && !cdf->result_dir_w.assign_vec(u2w(result_dir)))) {
        delete cdf;
        tt_CryptCATClose(hcat);
        drop_st();
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    cdf->cdf_dir = std::move(cdf_dir);
    cdf->hash_alg = std::move(hash_alg);
    cdf->pub_ver = pub_ver;
    cdf->raw_cat_attrs = std::move(raw_cat_attrs);
    cdf->members = std::move(members);
    cdf->owned_hfile = hf;
    cdf->owned_hcat = hcat;
    cdf->owned_hcat_id = hcat_id;
    cdf->pub->cbStruct = sizeof(CRYPTCATCDF_);
    cdf->pub->hFile = hf;
    cdf->pub->dwCurFilePos = (DWORD)raw_sz;
    cdf->pub->dwLastMemberOffset = last_member_offset;
    cdf->pub->fEOF = cdf->members.empty() ? TRUE : FALSE;
    cdf->pub->pwszResultDir = cdf->result_dir_w.empty() ? nullptr : cdf->result_dir_w.data();
    cdf->pub->hCATStore = hcat;

    bool registered = false;
    {
        tt::SysvScopedLock l(catcdf_lock);
        cdf->id = g_next_cat_cdf_id++;
        if (!g_cat_cdfs) g_cat_cdfs = new (std::nothrow) std::vector<CatCdf *>();
        if (g_cat_cdfs && tt::try_vec_grow(*g_cat_cdfs, g_cat_cdfs->size() + 1)) {
            g_cat_cdfs->push_back(cdf);
            registered = true;
        }
    }
    if (!registered) {
        delete cdf;
        tt_CryptCATClose(hcat);
        drop_st();
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    st->hf = nullptr;
    st_undo.end();
    delete st;
    TT_TRACE("CryptCATCDFOpen(%s) -> %p (cat=%s, attrs=%zu, members=%zu)\n",
             cdf8.c_str(), cdf->pub.get(), full_cat.c_str(),
             cdf->raw_cat_attrs.size(), cdf->members.size());
    return cdf->pub.get();
}

static WINAPI BOOL tt_CryptCATCDFClose(CRYPTCATCDF_ *pCDF)
{
    tt::KeepErrno keep_errno;
    if (!pCDF) return fail(ERROR_INVALID_PARAMETER);
    CatCdf *cdf = nullptr;
    {
        tt::SysvScopedLock l(catcdf_lock);
        if (g_cat_cdfs) {
            for (auto it = g_cat_cdfs->begin(); it != g_cat_cdfs->end(); ++it) {
                if ((*it)->pub.get() == pCDF) { cdf = *it; g_cat_cdfs->erase(it); break; }
            }
        }
    }
    if (!cdf) return fail(ERROR_INVALID_PARAMETER);
    DWORD err = 0;   /* of the catalog's write: everything is closed all the same */

    /* Close owned handles only (never trust caller-mutable fields in CRYPTCATCDF).
     * Persist the catalog store before closing so CDF-built catalogs are written to disk on Windows. */
    if (cdf->owned_hcat && cdf->owned_hcat != (HANDLE)(intptr_t)-1) {
        DWORD saved_err = tt_get_last_error();
        bool there;   /* (the program may have closed it) */
        {
            tt::SysvScopedLock l(catstore_lock);
            CatStore *s = find_cat_store_locked(cdf->owned_hcat);
            there = s && s->id == cdf->owned_hcat_id;
        }
        if (there && !persist_cat_store(cdf->owned_hcat, cdf->owned_hcat_id)) err = tt_get_last_error();
        tt_set_last_error(saved_err);
        CatStore *s = nullptr;
        {
            tt::SysvScopedLock l(catstore_lock);
            if (g_cat_stores) {
                for (auto it = g_cat_stores->begin(); it != g_cat_stores->end(); ++it) {
                    if (*it == cdf->owned_hcat && (*it)->id == cdf->owned_hcat_id) {
                        s = *it;
                        g_cat_stores->erase(it);
                        break;
                    }
                }
            }
        }
        if (s) {
            tt::kill_magic(s->magic);
            delete s;
        }
    }
    if (cdf->owned_hfile && cdf->owned_hfile != (HANDLE)(intptr_t)-1) {
        typedef BOOL (WINAPI *close_handle_t)(HANDLE);
        auto fn_close = (close_handle_t)WT_BUILTIN("kernel32", "CloseHandle");
        if (fn_close) fn_close(cdf->owned_hfile);
    }
    tt::kill_magic(cdf->magic);
    delete cdf;
    return !err || fail(err);
}

static CRYPTCATATTRIBUTE_ *cat_put_attr_checked(HANDLE hCatalog, uint64_t expected_id, WCHAR *tag,
                                                DWORD attr_type, DWORD cb, const BYTE *pb)
{
    auto ae = tt::try_make_unique<CatAttrEntry>();
    if (!ae || !ae->init()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    size_t tl = 0;
    while (tag[tl]) tl++;
    if (!ae->tag.assign(tag, tl + 1u) || (cb && pb && !ae->val.assign(pb, cb))) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    ae->pub->dwAttrTypeAndAction = attr_type;
    ae->bind();

    tt::SysvScopedLock l(catstore_lock);
    CatStore *s = find_cat_store_locked(hCatalog);
    if (!s || s->id != expected_id) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if (!tt::try_vec_grow(s->cat_attrs, s->cat_attrs.size() + 1u)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    CRYPTCATATTRIBUTE_ *ret = ae->pub.get();
    s->cat_attrs.push_back(std::move(ae));
    return ret;
}

static bool cdf_parse_attr_line(const CdfRawAttr &raw_entry, std::vector<WCHAR> &tag_w,
                                DWORD &attr_type, std::vector<BYTE> &val_bytes, DWORD &err_code)
{
    err_code = 0;
    const std::string &s = raw_entry.value;
    size_t c1 = s.find(':');
    size_t c2 = (c1 == std::string::npos) ? std::string::npos : s.find(':', c1 + 1);
    if (c1 == std::string::npos || c2 == std::string::npos) {
        err_code = CRYPTCAT_E_CDF_ATTR_TOOFEWVALUES_;
        return false;
    }
    std::string type_str = cdf_trim(s.substr(0, c1));
    std::string tag_str = cdf_trim(s.substr(c1 + 1, c2 - c1 - 1));
    std::string val_str = s.substr(c2 + 1);
    if (type_str.empty() || tag_str.empty()) {
        err_code = CRYPTCAT_E_CDF_ATTR_TOOFEWVALUES_;
        return false;
    }
    attr_type = 0;
    bool type_ok = cdf_parse_u32(type_str, attr_type) && (attr_type & ~CRYPTCAT_ATTR_KNOWN_MASK_) == 0;
    if (type_ok) {
        DWORD auth = attr_type & (CRYPTCAT_ATTR_AUTHENTICATED_ | CRYPTCAT_ATTR_UNAUTHENTICATED_);
        DWORD nm = attr_type & (CRYPTCAT_ATTR_NAMEASCII_ | CRYPTCAT_ATTR_NAMEOBJID_);
        DWORD dt = attr_type & (CRYPTCAT_ATTR_DATAASCII_ | CRYPTCAT_ATTR_DATAOBJID_);
        if ((auth != CRYPTCAT_ATTR_AUTHENTICATED_ && auth != CRYPTCAT_ATTR_UNAUTHENTICATED_) ||
            (nm != CRYPTCAT_ATTR_NAMEASCII_ && nm != CRYPTCAT_ATTR_NAMEOBJID_) ||
            (dt != CRYPTCAT_ATTR_DATAASCII_ && dt != CRYPTCAT_ATTR_DATAOBJID_))
            type_ok = false;
    }
    if (!type_ok) {
        err_code = CRYPTCAT_E_CDF_ATTR_TYPECOMBO_;
        return false;
    }
    tag_w = u2w(tag_str);
    val_bytes.clear();
    if (attr_type & CRYPTCAT_ATTR_DATAOBJID_) {
        val_bytes.assign(val_str.begin(), val_str.end());
        val_bytes.push_back(0);
    } else {
        std::vector<WCHAR> val_w = u2w(val_str);
        val_bytes.resize(val_w.size() * sizeof(WCHAR));
        memcpy(val_bytes.data(), val_w.data(), val_bytes.size());
    }
    return true;
}

static bool try_copy_str(std::string &dst, const std::string &src) noexcept
{
    dst.clear();
    if (src.empty()) return true;
    if (!tt::try_str_reserve(dst, src.size())) return false;
    dst.assign(src.data(), src.size());
    return true;
}

struct CdfAttrEnumScratch {
    std::vector<WCHAR> mtag_copy;
    CdfRawAttr raw_entry;
    std::vector<WCHAR> tag_w;
    std::vector<BYTE> val_bytes;
};

static WINAPI CRYPTCATATTRIBUTE_ *tt_CryptCATCDFEnumCatAttributes(CRYPTCATCDF_ *pCDF, CRYPTCATATTRIBUTE_ *pPrevAttr,
                                                                  PFN_CDF_PARSE_ERROR_CALLBACK_ pfnParseError)
{
    if (!pCDF) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    auto *sc = new (std::nothrow) CdfAttrEnumScratch();
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    tt::UnwindUndo sc_undo(sc, [](void *p) { delete (CdfAttrEnumScratch *)p; }, false);
    auto finish = [&](CRYPTCATATTRIBUTE_ *ret) { sc_undo.end(); delete sc; return ret; };

    uint64_t cdf_id = 0;
    for (;;) {
        sc->raw_entry.value.clear();
        sc->raw_entry.full_line.clear();
        sc->tag_w.clear();
        sc->val_bytes.clear();
        HANDLE hcat = nullptr;
        uint64_t hcat_id = 0;
        {
            tt::SysvScopedLock l(catcdf_lock);
            CatCdf *cdf = find_cat_cdf_locked(pCDF);
            if (!cdf || (cdf_id && cdf->id != cdf_id)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return finish(nullptr);
            }
            if (!cdf_id) cdf_id = cdf->id;
            if (!pPrevAttr) {
                if (!cdf->emitted_attrs.empty()) return finish(cdf->emitted_attrs[0]);
            } else {
                bool found = false;
                for (size_t i = 0; i < cdf->emitted_attrs.size(); i++) {
                    if (cdf->emitted_attrs[i] == pPrevAttr) {
                        found = true;
                        if (i + 1 < cdf->emitted_attrs.size()) return finish(cdf->emitted_attrs[i + 1]);
                        break;
                    }
                }
                if (!found) { tt_set_last_error(ERROR_INVALID_PARAMETER); return finish(nullptr); }
            }
            if (cdf->next_raw_attr >= cdf->raw_cat_attrs.size()) return finish(nullptr);
            const CdfRawAttr &ra = cdf->raw_cat_attrs[cdf->next_raw_attr];
            if (!try_copy_str(sc->raw_entry.value, ra.value) ||
                !try_copy_str(sc->raw_entry.full_line, ra.full_line)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return finish(nullptr);
            }
            cdf->next_raw_attr++;
            hcat = cdf->owned_hcat;
            hcat_id = cdf->owned_hcat_id;
        }

        DWORD attr_type = 0, err_code = 0;
        if (!cdf_parse_attr_line(sc->raw_entry, sc->tag_w, attr_type, sc->val_bytes, err_code)) {
            invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_ATTRIBUTE_, err_code, sc->raw_entry.full_line);
            continue;
        }

        CRYPTCATATTRIBUTE_ *attr = cat_put_attr_checked(
            hcat, hcat_id, sc->tag_w.data(), attr_type, (DWORD)sc->val_bytes.size(),
            sc->val_bytes.empty() ? nullptr : sc->val_bytes.data());
        if (!attr) return finish(nullptr);

        tt::SysvScopedLock l(catcdf_lock);
        CatCdf *cdf = find_cat_cdf_locked(pCDF);
        if (!cdf || cdf->id != cdf_id) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return finish(nullptr);
        }
        if (!tt::try_vec_grow(cdf->emitted_attrs, cdf->emitted_attrs.size() + 1u)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return finish(nullptr);
        }
        cdf->emitted_attrs.push_back(attr);
        return finish(attr);
    }
}

static CRYPTCATMEMBER_ *cat_put_member_checked(HANDLE hCatalog, uint64_t expected_id,
                                               const std::vector<WCHAR> &filename_w,
                                               const std::vector<WCHAR> &ref_tag_w,
                                               const GUID_ &subj_guid, DWORD cert_ver,
                                               std::unique_ptr<OwnedIndirectData> ind,
                                               const std::vector<BYTE> &enc_ind)
{
    auto m = tt::try_make_unique<CatMemberEntry>();
    if (!m || !m->init() || !m->tag.assign_vec(ref_tag_w) || !m->filename.assign_vec(filename_w) ||
        !m->enc_indirect.assign_vec(enc_ind)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    m->pub->gSubjectType = subj_guid;
    m->pub->dwCertVersion = cert_ver ? cert_ver : 0x200;
    if (!m->enc_memberinfo.assign_vec(encode_cat_memberinfo(m->pub->gSubjectType, m->pub->dwCertVersion))) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    m->indirect = std::move(ind);
    m->bind();

    tt::SysvScopedLock l(catstore_lock);
    CatStore *s = find_cat_store_locked(hCatalog);
    if (!s || s->id != expected_id) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if (!tt::try_vec_grow(s->members, s->members.size() + 1u)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    CRYPTCATMEMBER_ *ret = m->pub.get();
    s->members.push_back(std::move(m));
    return ret;
}

static CRYPTCATATTRIBUTE_ *cat_put_member_attr_checked(HANDLE hCatalog, uint64_t expected_id,
                                                       CRYPTCATMEMBER_ *pMember,
                                                       WCHAR *tag, DWORD attr_type,
                                                       DWORD cb, const BYTE *pb)
{
    auto ae = tt::try_make_unique<CatAttrEntry>();
    if (!ae || !ae->init()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    size_t tl = 0;
    while (tag[tl]) tl++;
    if (!ae->tag.assign(tag, tl + 1u) || (cb && pb && !ae->val.assign(pb, cb))) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    ae->pub->dwAttrTypeAndAction = attr_type;
    ae->bind();

    tt::SysvScopedLock l(catstore_lock);
    CatStore *s = find_cat_store_locked(hCatalog);
    if (!s || s->id != expected_id) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    CatMemberEntry *m = find_member_in_store(s, pMember);
    if (!m) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if (!tt::try_vec_grow(m->attrs, m->attrs.size() + 1u)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    CRYPTCATATTRIBUTE_ *ret = ae->pub.get();
    m->attrs.push_back(std::move(ae));
    return ret;
}

static bool cdf_enum_member_core(CRYPTCATCDF_ *pCDF, const CRYPTCATMEMBER_ *pPrevMember,
                                 const WCHAR *pwszPrevCDFTag, PFN_CDF_PARSE_ERROR_CALLBACK_ pfnParseError,
                                 BOOL fContinueOnError, WCHAR **out_tag, CRYPTCATMEMBER_ **out_member)
{
    if (!pCDF) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    std::vector<WCHAR> prev_tag_copy;
    if (pwszPrevCDFTag) {
        DWORD cerr = 0;
        if (!cat_copy_guest_wstr_z(pwszPrevCDFTag, prev_tag_copy, cerr)) {
            tt_set_last_error(cerr);
            return false;
        }
    }

    uint64_t cdf_id = 0;
    size_t idx = 0;
    struct CdfEnumScratch {
        std::vector<WCHAR> prev_tag_copy;
        std::string tag, file_path, full_line, cdf_dir, hash_alg, resolved_path;
        std::vector<WCHAR> resolved_w;
    };
    auto *sc = new (std::nothrow) CdfEnumScratch();
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    sc->prev_tag_copy = std::move(prev_tag_copy);
    tt::UnwindUndo sc_undo(sc, [](void *p) { delete (CdfEnumScratch *)p; }, false);
    auto finish_sc = [&](bool ret) {
        sc_undo.end();
        delete sc;
        return ret;
    };
    bool idx_init = false;
    for (;;) {
        sc->tag.clear(); sc->file_path.clear(); sc->full_line.clear();
        sc->cdf_dir.clear(); sc->hash_alg.clear(); sc->resolved_path.clear(); sc->resolved_w.clear();
        bool has_alt_sip = false;
        GUID_ alt_sip{};
        DWORD pub_ver = 0x100;
        HANDLE hcat = nullptr;
        uint64_t hcat_id = 0;
        {
            tt::SysvScopedLock l(catcdf_lock);
            CatCdf *cdf = find_cat_cdf_locked(pCDF);
            if (!cdf || (cdf_id && cdf->id != cdf_id)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return finish_sc(false);
            }
            if (!cdf_id) cdf_id = cdf->id;
            if (!idx_init) {
                idx_init = true;
                if (pPrevMember) {
                    bool found = false;
                    for (size_t i = 0; i < cdf->members.size(); i++) {
                        if (cdf->members[i].emitted_member == pPrevMember) {
                            idx = i + 1;
                            found = true;
                            break;
                        }
                    }
                    if (!found) { tt_set_last_error(ERROR_INVALID_PARAMETER); return finish_sc(false); }
                } else if (!sc->prev_tag_copy.empty()) {
                    bool found = false;
                    /* First match by pointer identity so duplicate <hash>=fileN entries advance without looping */
                    for (size_t i = 0; i < cdf->members.size(); i++) {
                        if (!cdf->members[i].tag_w.empty() && cdf->members[i].tag_w.data() == pwszPrevCDFTag) {
                            idx = i + 1;
                            found = true;
                            break;
                        }
                    }
                    /* If caller passed a copied string matching the last emitted member, advance from next_member */
                    if (!found && cdf->next_member > 0 && cdf->next_member <= cdf->members.size() &&
                        !cdf->members[cdf->next_member - 1].tag_w.empty() &&
                        wicmp(cdf->members[cdf->next_member - 1].tag_w.data(), sc->prev_tag_copy.data()) == 0) {
                        idx = cdf->next_member;
                        found = true;
                    }
                    if (!found) {
                        for (size_t i = 0; i < cdf->members.size(); i++) {
                            if (!cdf->members[i].tag_w.empty() &&
                                wicmp(cdf->members[i].tag_w.data(), sc->prev_tag_copy.data()) == 0) {
                                idx = i + 1;
                                found = true;
                                break;
                            }
                        }
                    }
                    if (!found) { tt_set_last_error(ERROR_INVALID_PARAMETER); return finish_sc(false); }
                } else {
                    idx = 0;
                }
            }
            while (idx < cdf->members.size() && cdf->members[idx].resolved) {
                if (cdf->members[idx].emitted_member) {
                    cdf->next_member = idx + 1;
                    cdf->pub->fEOF = (idx + 1 >= cdf->members.size()) ? TRUE : FALSE;
                    if (out_tag) *out_tag = cdf->members[idx].tag_w.data();
                    if (out_member) *out_member = cdf->members[idx].emitted_member;
                    return finish_sc(true);
                }
                if (!fContinueOnError) {
                    tt_set_last_error(ERROR_FILE_NOT_FOUND_);
                    return finish_sc(false);
                }
                idx++;
            }
            if (idx >= cdf->members.size()) {
                cdf->pub->fEOF = TRUE;
                return finish_sc(false);
            }
            const CdfMemberEntry &me = cdf->members[idx];
            if (!try_copy_str(sc->tag, me.tag) ||
                !try_copy_str(sc->file_path, me.file_path) ||
                !try_copy_str(sc->full_line, me.full_line) ||
                !try_copy_str(sc->cdf_dir, cdf->cdf_dir) ||
                !try_copy_str(sc->hash_alg, cdf->hash_alg)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return finish_sc(false);
            }
            has_alt_sip = me.has_alt_sip;
            alt_sip = me.alt_sip;
            pub_ver = cdf->pub_ver;
            hcat = cdf->owned_hcat;
            hcat_id = cdf->owned_hcat_id;
        }

        sc->resolved_path = cdf_is_abs_path(sc->file_path) ? sc->file_path : cdf_join_path(sc->cdf_dir, sc->file_path);
        sc->resolved_w = u2w(sc->resolved_path);

        const char *alg_oid = "1.3.14.3.2.26"; /* SHA1 */
        const EVP_MD *md = EVP_sha1();
        if (!strcasecmp(sc->hash_alg.c_str(), "SHA256") || (sc->hash_alg.empty() && pub_ver >= 0x200)) {
            alg_oid = "2.16.840.1.101.3.4.2.1";
            md = EVP_sha256();
        } else if (!strcasecmp(sc->hash_alg.c_str(), "SHA384")) {
            alg_oid = "2.16.840.1.101.3.4.2.2";
            md = EVP_sha384();
        } else if (!strcasecmp(sc->hash_alg.c_str(), "SHA512")) {
            alg_oid = "2.16.840.1.101.3.4.2.3";
            md = EVP_sha512();
        }

        bool mapped_ok = false;
        std::vector<unsigned char> digest;
        const char *data_oid = "1.3.6.1.4.1.311.2.1.18"; /* SPC_RAW_FILE_DATA_OBJID */
        GUID_ subj_guid = GUID_SIP_FLAT;
        {
            /* Keep SubjectFd and KeepErrno scoped so FD/errno are restored before any guest error callback */
            tt::KeepErrno keep_errno;
            SubjectFd sf;
            if (sf.open_w(sc->resolved_w.data())) {
                mapped_ok = true;
                digest = file_hash_auth_fd(sf.fd, sf.size, md);
                if (!digest.empty()) {
                    static const unsigned char cfb_magic[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
                    unsigned char head[8] = {};
                    size_t hn = (size_t)std::min<uint64_t>(sf.size, sizeof head);
                    bool have_head = hn >= 4 && tt_pread_all(sf.fd, head, hn, 0);
                    if (is_pe_fd(sf.fd, sf.size)) { data_oid = "1.3.6.1.4.1.311.2.1.15"; subj_guid = GUID_SIP_PE; }
                    else if (have_head && sf.size >= 36 && memcmp(head, "MSCF", 4) == 0) { data_oid = "1.3.6.1.4.1.311.2.1.25"; subj_guid = GUID_SIP_CAB; }
                    else if (have_head && sf.size >= 512 && hn == 8 && memcmp(head, cfb_magic, 8) == 0) { data_oid = "1.3.6.1.4.1.311.2.1.19"; subj_guid = GUID_SIP_FLAT; }
                }
            }
        }
        if (!mapped_ok) {
            invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_MEMBER_, CRYPTCAT_E_CDF_MEMBER_FILENOTFOUND_, sc->full_line);
            {
                tt::SysvScopedLock l(catcdf_lock);
                CatCdf *cdf = find_cat_cdf_locked(pCDF);
                if (!cdf || cdf->id != cdf_id || idx >= cdf->members.size()) {
                    tt_set_last_error(ERROR_INVALID_PARAMETER);
                    return finish_sc(false);
                }
                cdf->members[idx].resolved = true;
                cdf->members[idx].failed = true;
                if (idx + 1 >= cdf->members.size()) cdf->pub->fEOF = TRUE;
            }
            if (!fContinueOnError) {
                tt_set_last_error(ERROR_FILE_NOT_FOUND_);
                return finish_sc(false);
            }
            idx++;
            continue;
        }
        if (digest.empty()) {
            invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_MEMBER_, CRYPTCAT_E_CDF_MEMBER_INDIRECTDATA_, sc->full_line);
            {
                tt::SysvScopedLock l(catcdf_lock);
                CatCdf *cdf = find_cat_cdf_locked(pCDF);
                if (!cdf || cdf->id != cdf_id || idx >= cdf->members.size()) {
                    tt_set_last_error(ERROR_INVALID_PARAMETER);
                    return finish_sc(false);
                }
                cdf->members[idx].resolved = true;
                cdf->members[idx].failed = true;
            }
            if (!fContinueOnError) {
                tt_set_last_error(ERROR_INVALID_DATA);
                return finish_sc(false);
            }
            idx++;
            continue;
        }

        if (has_alt_sip) subj_guid = alt_sip;

        auto ind = tt::try_make_unique<OwnedIndirectData>();
        if (!ind || !ind->init() ||
            !ind->data_oid.assign_cstr(data_oid) ||
            !ind->alg_oid.assign_cstr(alg_oid) ||
            !ind->digest.assign(digest.data(), digest.size())) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return finish_sc(false);
        }
        ind->bind();
        std::vector<BYTE> enc_ind;
        if (!encode_spc_indirect(*ind, enc_ind)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return finish_sc(false); }

        std::string ref_tag_s;
        if (sc->tag.size() >= 6 && !strncasecmp(sc->tag.c_str(), "<hash>", 6)) {
            static const char hx[] = "0123456789ABCDEF";
            ref_tag_s.reserve(digest.size() * 2);
            for (unsigned char b : digest) { ref_tag_s += hx[b >> 4]; ref_tag_s += hx[b & 0xF]; }
        } else {
            ref_tag_s = sc->tag;
        }
        std::vector<WCHAR> ref_tag_w = u2w(ref_tag_s);

        CRYPTCATMEMBER_ *member = cat_put_member_checked(
            hcat, hcat_id, sc->resolved_w, ref_tag_w, subj_guid, 0x200, std::move(ind), enc_ind);
        if (!member) return finish_sc(false);

        tt::SysvScopedLock l(catcdf_lock);
        CatCdf *cdf = find_cat_cdf_locked(pCDF);
        if (!cdf || cdf->id != cdf_id || idx >= cdf->members.size()) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return finish_sc(false);
        }
        if (!cdf->members[idx].resolved) {
            cdf->members[idx].emitted_member = member;
            cdf->members[idx].resolved = true;
            cdf->members[idx].failed = false;
        }
        cdf->next_member = idx + 1;
        cdf->pub->fEOF = (idx + 1 >= cdf->members.size()) ? TRUE : FALSE;
        if (out_tag) *out_tag = cdf->members[idx].tag_w.data();
        if (out_member) *out_member = cdf->members[idx].emitted_member;
        return finish_sc(true);
    }
}

static WINAPI CRYPTCATMEMBER_ *tt_CryptCATCDFEnumMembers(CRYPTCATCDF_ *pCDF, CRYPTCATMEMBER_ *pPrevMember,
                                                         PFN_CDF_PARSE_ERROR_CALLBACK_ pfnParseError)
{
    CRYPTCATMEMBER_ *m = nullptr;
    if (!cdf_enum_member_core(pCDF, pPrevMember, nullptr, pfnParseError, FALSE, nullptr, &m))
        return nullptr;
    return m;
}

static WINAPI WCHAR *tt_CryptCATCDFEnumMembersByCDFTagEx(CRYPTCATCDF_ *pCDF, WCHAR *pwszPrevCDFTag,
                                                         PFN_CDF_PARSE_ERROR_CALLBACK_ pfnParseError,
                                                         CRYPTCATMEMBER_ **ppMember, BOOL fContinueOnError,
                                                         void *pvReserved)
{
    (void)pvReserved;
    if (ppMember && !tt_mem_writable(ppMember, sizeof *ppMember)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    WCHAR *tag = nullptr;
    CRYPTCATMEMBER_ *m = nullptr;
    if (!cdf_enum_member_core(pCDF, nullptr, pwszPrevCDFTag, pfnParseError, fContinueOnError, &tag, &m)) {
        if (ppMember) tt_poke(ppMember, (CRYPTCATMEMBER_ *)nullptr);
        return nullptr;
    }
    if (ppMember && !tt_poke(ppMember, m)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    return tag;
}

static WINAPI WCHAR *tt_CryptCATCDFEnumMembersByCDFTag(CRYPTCATCDF_ *pCDF, WCHAR *pwszPrevCDFTag,
                                                       PFN_CDF_PARSE_ERROR_CALLBACK_ pfnParseError,
                                                       CRYPTCATMEMBER_ **ppMember)
{
    return tt_CryptCATCDFEnumMembersByCDFTagEx(pCDF, pwszPrevCDFTag, pfnParseError, ppMember, FALSE, nullptr);
}

static CRYPTCATATTRIBUTE_ *cdf_enum_member_attrs_core(CRYPTCATCDF_ *pCDF, const WCHAR *pwszMemberTag,
                                                      CRYPTCATMEMBER_ *pMember, CRYPTCATATTRIBUTE_ *pPrevAttr,
                                                      PFN_CDF_PARSE_ERROR_CALLBACK_ pfnParseError)
{
    if (!pCDF || !pMember) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    auto *sc = new (std::nothrow) CdfAttrEnumScratch();
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    tt::UnwindUndo sc_undo(sc, [](void *p) { delete (CdfAttrEnumScratch *)p; }, false);
    auto finish = [&](CRYPTCATATTRIBUTE_ *ret) { sc_undo.end(); delete sc; return ret; };

    if (pwszMemberTag) {
        DWORD cerr = 0;
        if (!cat_copy_guest_wstr_z(pwszMemberTag, sc->mtag_copy, cerr)) {
            tt_set_last_error(cerr);
            return finish(nullptr);
        }
        if (!sc->mtag_copy[0]) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return finish(nullptr);
        }
    }

    uint64_t cdf_id = 0;
    size_t midx = (size_t)-1;
    for (;;) {
        sc->raw_entry.value.clear();
        sc->raw_entry.full_line.clear();
        sc->tag_w.clear();
        sc->val_bytes.clear();
        HANDLE hcat = nullptr;
        uint64_t hcat_id = 0;
        {
            tt::SysvScopedLock l(catcdf_lock);
            CatCdf *cdf = find_cat_cdf_locked(pCDF);
            if (!cdf || (cdf_id && cdf->id != cdf_id)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return finish(nullptr);
            }
            if (!cdf_id) cdf_id = cdf->id;
            if (midx == (size_t)-1) {
                for (size_t i = 0; i < cdf->members.size(); i++) {
                    if (!sc->mtag_copy.empty()) {
                        if (!cdf->members[i].tag_w.empty() && wicmp(cdf->members[i].tag_w.data(), sc->mtag_copy.data()) == 0) {
                            midx = i;
                            break;
                        }
                    } else if (cdf->members[i].emitted_member == pMember) {
                        midx = i;
                        break;
                    }
                }
                if (midx == (size_t)-1) {
                    tt_set_last_error(ERROR_INVALID_PARAMETER);
                    return finish(nullptr);
                }
            }
            if (midx >= cdf->members.size()) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return finish(nullptr);
            }
            CdfMemberEntry &me = cdf->members[midx];
            if (!pPrevAttr) {
                if (!me.emitted_attrs.empty()) return finish(me.emitted_attrs[0]);
            } else {
                bool found = false;
                for (size_t i = 0; i < me.emitted_attrs.size(); i++) {
                    if (me.emitted_attrs[i] == pPrevAttr) {
                        found = true;
                        if (i + 1 < me.emitted_attrs.size()) return finish(me.emitted_attrs[i + 1]);
                        break;
                    }
                }
                if (!found) { tt_set_last_error(ERROR_INVALID_PARAMETER); return finish(nullptr); }
            }
            if (me.next_raw_attr >= me.raw_attrs.size()) return finish(nullptr);
            const CdfRawAttr &ra = me.raw_attrs[me.next_raw_attr];
            if (!try_copy_str(sc->raw_entry.value, ra.value) ||
                !try_copy_str(sc->raw_entry.full_line, ra.full_line)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return finish(nullptr);
            }
            me.next_raw_attr++;
            hcat = cdf->owned_hcat;
            hcat_id = cdf->owned_hcat_id;
        }

        DWORD attr_type = 0, err_code = 0;
        if (!cdf_parse_attr_line(sc->raw_entry, sc->tag_w, attr_type, sc->val_bytes, err_code)) {
            invoke_cdf_error(pfnParseError, CRYPTCAT_E_AREA_ATTRIBUTE_, err_code, sc->raw_entry.full_line);
            continue;
        }

        CRYPTCATATTRIBUTE_ *attr = cat_put_member_attr_checked(
            hcat, hcat_id, pMember, sc->tag_w.data(), attr_type,
            (DWORD)sc->val_bytes.size(), sc->val_bytes.empty() ? nullptr : sc->val_bytes.data());
        if (!attr) return finish(nullptr);

        tt::SysvScopedLock l(catcdf_lock);
        CatCdf *cdf = find_cat_cdf_locked(pCDF);
        if (!cdf || cdf->id != cdf_id || midx >= cdf->members.size()) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return finish(nullptr);
        }
        if (!tt::try_vec_grow(cdf->members[midx].emitted_attrs, cdf->members[midx].emitted_attrs.size() + 1u)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return finish(nullptr);
        }
        cdf->members[midx].emitted_attrs.push_back(attr);
        return finish(attr);
    }
}

static WINAPI CRYPTCATATTRIBUTE_ *tt_CryptCATCDFEnumAttributes(CRYPTCATCDF_ *pCDF, CRYPTCATMEMBER_ *pMember,
                                                               CRYPTCATATTRIBUTE_ *pPrevAttr,
                                                               PFN_CDF_PARSE_ERROR_CALLBACK_ pfnParseError)
{
    return cdf_enum_member_attrs_core(pCDF, nullptr, pMember, pPrevAttr, pfnParseError);
}

static WINAPI CRYPTCATATTRIBUTE_ *tt_CryptCATCDFEnumAttributesWithCDFTag(CRYPTCATCDF_ *pCDF, WCHAR *pwszMemberTag,
                                                                         CRYPTCATMEMBER_ *pMember,
                                                                         CRYPTCATATTRIBUTE_ *pPrevAttr,
                                                                         PFN_CDF_PARSE_ERROR_CALLBACK_ pfnParseError)
{
    if (!pwszMemberTag) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    return cdf_enum_member_attrs_core(pCDF, pwszMemberTag, pMember, pPrevAttr, pfnParseError);
}

/* ---- WVTAsn1* DER encoders and decoders (CryptEncodeObject / CryptDecodeObject callbacks) ---- */
static bool wvt_valid_enc(DWORD enc)
{
    return (enc & 0x00010001u /* X509_ASN_ENCODING | PKCS_7_ASN_ENCODING */) != 0;
}

static BOOL wvt_put_encoded(const std::vector<BYTE> &der, BYTE *pbEncoded, DWORD *pcbEncoded)
{
    if (!pcbEncoded || !tt_mem_writable(pcbEncoded, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    if (der.size() > 0x7FFFFFFFu) return fail(E_ASN1_LARGE);
    if (!pbEncoded) {
        *pcbEncoded = (DWORD)der.size();
        tt_set_last_error(0);
        return TRUE;
    }
    if (*pcbEncoded < der.size()) {
        *pcbEncoded = (DWORD)der.size();
        return fail(ERROR_MORE_DATA);
    }
    if (!der.empty()) {
        if (!tt_mem_writable(pbEncoded, der.size())) return fail(E_ACCESS_VIOLATION);
        memcpy(pbEncoded, der.data(), der.size());
    }
    *pcbEncoded = (DWORD)der.size();
    tt_set_last_error(0);
    return TRUE;
}

template <class BuildFn>
static BOOL wvt_fill_decoded(void *pvStructInfo, DWORD *pcbStructInfo, BuildFn build)
{
    WvtPacker sz;
    build(sz);
    if (sz.overflow) return fail(E_ASN1_LARGE);
    if (!pvStructInfo) {
        *pcbStructInfo = (DWORD)sz.pos;
        return TRUE;
    }
    if (*pcbStructInfo < sz.pos) {
        *pcbStructInfo = (DWORD)sz.pos;
        return fail(ERROR_MORE_DATA);
    }
    if (sz.pos > 0 && !tt_mem_writable(pvStructInfo, sz.pos)) return fail(E_ACCESS_VIOLATION);
    if (sz.pos > 0) memset(pvStructInfo, 0, sz.pos);
    WvtPacker pk{ (BYTE *)pvStructInfo, sz.pos, 0, false };
    build(pk);
    *pcbStructInfo = (DWORD)sz.pos;
    return TRUE;
}

static bool wvt_validate_decode_args(DWORD enc, const BYTE *pbEncoded, DWORD cbEncoded, DWORD *pcbStructInfo)
{
    if (!pcbStructInfo || !tt_mem_writable(pcbStructInfo, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return false;
    }
    if (!wvt_valid_enc(enc)) {
        tt_set_last_error(ERROR_FILE_NOT_FOUND_);
        return false;
    }
    if (cbEncoded == 0) {
        tt_set_last_error(pbEncoded ? E_ASN1_EOD : E_ACCESS_VIOLATION);
        return false;
    }
    if (!pbEncoded || !tt_mem_readable(pbEncoded, cbEncoded)) {
        tt_set_last_error(E_ACCESS_VIOLATION);
        return false;
    }
    return true;
}

/* Snapshot pbEncoded once unless CRYPT_DECODE_NOCOPY_FLAG is set (prevents TOCTOU double-reads and
 * overlapping pbEncoded/pvStructInfo corruption when wvt_fill_decoded zeroes pvStructInfo). */
static bool wvt_prepare_decode_input(DWORD enc, const BYTE *pbEncoded, DWORD cbEncoded, DWORD dwFlags,
                                     DWORD *pcbStructInfo, tt::TryBuf &snap, const BYTE *&src)
{
    if (!wvt_validate_decode_args(enc, pbEncoded, cbEncoded, pcbStructInfo)) return false;
    if (dwFlags & 1u /* CRYPT_DECODE_NOCOPY_FLAG */) {
        src = pbEncoded;
    } else {
        if (!snap.append(pbEncoded, cbEncoded)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return false;
        }
        src = (const BYTE *)snap.data();
    }
    return true;
}

/* Strict DER element reader for WVTAsn1*Decode: rejects BER indefinite length (0x80) with E_ASN1_CORRUPT
 * and uses checked bounds arithmetic. */
static bool wvt_der_read(const BYTE *d, size_t n, tlv &t, DWORD *err)
{
    if (n < 2) { *err = n ? E_ASN1_CORRUPT : E_ASN1_EOD; return false; }
    t.start = d;
    t.tag = d[0];
    if ((d[0] & 0x1Fu) == 0x1Fu) { *err = E_ASN1_BADTAG; return false; }
    size_t len = 0, hl = 0;
    if (d[1] < 0x80u) {
        len = d[1];
        hl = 2;
    } else if (d[1] == 0x80u) {
        *err = E_ASN1_CORRUPT;
        return false;
    } else {
        unsigned nl = d[1] & 0x7Fu;
        if (nl > 4) { *err = E_ASN1_LARGE; return false; }
        size_t hdr_end = 0;
        if (!tt::checked_add((size_t)2, (size_t)nl, &hdr_end) || hdr_end > n) {
            *err = E_ASN1_CORRUPT;
            return false;
        }
        for (unsigned i = 0; i < nl; i++) len = (len << 8) | d[2 + i];
        hl = hdr_end;
    }
    if (len > n - hl) { *err = E_ASN1_EOD; return false; }
    size_t total = 0;
    if (!tt::checked_add(hl, len, &total)) { *err = E_ASN1_LARGE; return false; }
    t.v = d + hl;
    t.len = len;
    t.total = total;
    return true;
}

struct WvtDerReader {
    const BYTE *p, *e;
    DWORD err = 0;
    WvtDerReader(const BYTE *d, size_t n) : p(d), e(d + n) {}
    bool more() const { return p < e; }
    int peek() const { return p < e ? *p : -1; }
    bool next(tlv &t)
    {
        if (err) return false;
        if (p >= e) { err = E_ASN1_EOD; return false; }
        if (!wvt_der_read(p, (size_t)(e - p), t, &err)) return false;
        p += t.total;
        return true;
    }
    bool expect(BYTE tag, tlv &t)
    {
        if (err) return false;
        if (p >= e) { err = E_ASN1_EOD; return false; }
        if (*p != tag) { err = E_ASN1_BADTAG; return false; }
        return next(t);
    }
    bool opt(BYTE tag, tlv &t) { if (peek() != tag) return false; return next(t); }
};

static bool wvt_vec_ensure(std::vector<BYTE> &dst, size_t add_bytes, DWORD &err, bool grow_doubling = false)
{
    size_t need = 0;
    if (!tt::checked_add(dst.size(), add_bytes, &need) || need > 0x7FFFFFFFu) { err = E_ASN1_LARGE; return false; }
    if (need <= dst.capacity()) return true;
    size_t target = need;
    if (grow_doubling && dst.capacity()) {
        size_t dbl = dst.capacity() <= (0x7FFFFFFFu / 2u) ? dst.capacity() * 2u : 0x7FFFFFFFu;
        if (dbl > target) target = dbl;
    }
    if (!tt::try_alloc_probe(target)) {
        if (target == need || !tt::try_alloc_probe(need)) { err = ERROR_NOT_ENOUGH_MEMORY; return false; }
        target = need;
    }
    dst.reserve(target);
    return true;
}

static bool wvt_try_append_guest(std::vector<BYTE> &dst, const BYTE *src, size_t n, DWORD &err)
{
    if (!n) return true;
    if (!src) { err = E_ACCESS_VIOLATION; return false; }
    if (!wvt_vec_ensure(dst, n, err)) return false;
    size_t old_sz = dst.size();
    dst.resize(old_sz + n);
    if (!tt_peek_copy(dst.data() + old_sz, src, n)) {
        dst.resize(old_sz);
        err = E_ACCESS_VIOLATION;
        return false;
    }
    return true;
}

static bool wvt_try_der_put_guest(std::vector<BYTE> &dst, BYTE tag, const BYTE *src, size_t n, DWORD &err)
{
    if (n && !src) { err = E_ACCESS_VIOLATION; return false; }
    size_t add = 0;
    if (!tt::checked_add(n, (size_t)12, &add) || !wvt_vec_ensure(dst, add, err)) return false;
    size_t saved = dst.size();
    dst.push_back(tag);
    der_len(dst, n);
    if (!wvt_try_append_guest(dst, src, n, err)) {
        dst.resize(saved);
        return false;
    }
    return true;
}

static bool wvt_try_der_put(std::vector<BYTE> &dst, BYTE tag, const std::vector<BYTE> &src, DWORD &err, bool grow_doubling = false)
{
    size_t add = 0;
    if (!tt::checked_add(src.size(), (size_t)12, &add) || !wvt_vec_ensure(dst, add, err, grow_doubling)) return false;
    der_put(dst, tag, src);
    return true;
}

static BOOL wvt_try_der_wrap_put(BYTE tag, const std::vector<BYTE> &body, BYTE *pbEncoded, DWORD *pcbEncoded)
{
    std::vector<BYTE> wrapped;
    DWORD err = 0;
    if (!wvt_try_der_put(wrapped, tag, body, err)) return fail(err);
    return wvt_put_encoded(wrapped, pbEncoded, pcbEncoded);
}

static bool wvt_read_guest_wstr(const WCHAR *src, std::u16string &out, DWORD &err)
{
    switch (tt_peek_cstr_u16(src, out, SIZE_MAX, false)) {
    case TT_PROBE_STR_OK:
    case TT_PROBE_STR_NULL: return true;
    case TT_PROBE_STR_OOM:  err = ERROR_NOT_ENOUGH_MEMORY; return false;
    default:                err = E_ACCESS_VIOLATION; return false;
    }
}

static bool wvt_encode_bmp_tagged(BYTE tag, const WCHAR *src, std::vector<BYTE> &out, DWORD &err)
{
    std::u16string w;
    if (!wvt_read_guest_wstr(src, w, err)) return false;
    size_t byte_len = 0, add = 0;
    if (!tt::checked_mul(w.size(), (size_t)2, &byte_len) ||
        !tt::checked_add(byte_len, (size_t)12, &add)) {
        err = E_ASN1_LARGE;
        return false;
    }
    if (!wvt_vec_ensure(out, add, err)) return false;
    std::unique_ptr<BYTE, decltype(&free)> be(byte_len ? (BYTE *)malloc(byte_len) : nullptr, free);
    if (byte_len && !be) { err = ERROR_NOT_ENOUGH_MEMORY; return false; }
    for (size_t i = 0; i < w.size(); i++) {
        be.get()[i * 2] = (BYTE)(w[i] >> 8);
        be.get()[i * 2 + 1] = (BYTE)(w[i] & 0xFF);
    }
    der_put(out, tag, be.get(), byte_len);
    return true;
}

static bool wvt_decode_bmp_body(const BYTE *v, size_t len, tt::TryBuf &out, DWORD &err)
{
    out.drop_front(out.size());
    if (len & 1u) { err = E_ASN1_CORRUPT; return false; }
    size_t n = len / 2, cnt = 0, bytes_n = 0;
    if (!tt::checked_add(n, (size_t)1, &cnt) || !tt::checked_mul(cnt, sizeof(WCHAR), &bytes_n)) {
        err = E_ASN1_LARGE;
        return false;
    }
    std::unique_ptr<WCHAR, decltype(&free)> tmp((WCHAR *)malloc(bytes_n), free);
    if (!tmp) { err = ERROR_NOT_ENOUGH_MEMORY; return false; }
    for (size_t i = 0; i < n; i++) tmp.get()[i] = (WCHAR)((v[i * 2] << 8) | v[i * 2 + 1]);
    tmp.get()[n] = 0;
    if (!out.append(tmp.get(), bytes_n)) { err = ERROR_NOT_ENOUGH_MEMORY; return false; }
    return true;
}

static bool wvt_decode_spc_string(const BYTE *v, size_t len, tt::TryBuf &out, DWORD &err)
{
    tlv s;
    if (!wvt_der_read(v, len, s, &err)) return false;
    if (s.total != len) { err = E_ASN1_CORRUPT; return false; }
    if (s.tag == 0x80) return wvt_decode_bmp_body(s.v, s.len, out, err);
    if (s.tag == 0x81) {
        out.drop_front(out.size());
        size_t cnt = 0, bytes_n = 0;
        if (!tt::checked_add(s.len, (size_t)1, &cnt) || !tt::checked_mul(cnt, sizeof(WCHAR), &bytes_n)) {
            err = E_ASN1_LARGE;
            return false;
        }
        std::unique_ptr<WCHAR, decltype(&free)> tmp((WCHAR *)malloc(bytes_n), free);
        if (!tmp) { err = ERROR_NOT_ENOUGH_MEMORY; return false; }
        for (size_t i = 0; i < s.len; i++) tmp.get()[i] = (WCHAR)s.v[i];
        tmp.get()[s.len] = 0;
        if (!out.append(tmp.get(), bytes_n)) { err = ERROR_NOT_ENOUGH_MEMORY; return false; }
        return true;
    }
    err = E_ASN1_BADTAG;
    return false;
}

static bool wvt_decode_int32(const tlv &t, DWORD &out, DWORD &err)
{
    if (t.len == 0) { err = E_ASN1_CORRUPT; return false; }
    if (t.len > 4) { err = E_ASN1_LARGE; return false; }
    uint32_t v = (t.v[0] & 0x80) ? 0xFFFFFFFFu : 0u;
    for (size_t i = 0; i < t.len; i++) v = (v << 8) | t.v[i];
    out = (DWORD)v;
    return true;
}

static bool wvt_encode_oid(const char *pszObjId, std::vector<BYTE> &out, DWORD &err)
{
    if (!pszObjId) {
        if (!wvt_vec_ensure(out, 2, err, true)) return false;
        static const BYTE empty_oid[2] = { 0x06, 0x00 };
        out.insert(out.end(), empty_oid, empty_oid + 2);
        return true;
    }
    std::string oid_s;
    bool oom = false;
    if (!tt_peek_guest_astr(pszObjId, oid_s, false, &oom)) {
        err = oom ? ERROR_NOT_ENOUGH_MEMORY : E_ACCESS_VIOLATION;
        return false;
    }
    if (oid_s.empty()) {
        if (!wvt_vec_ensure(out, 2, err, true)) return false;
        static const BYTE empty_oid[2] = { 0x06, 0x00 };
        out.insert(out.end(), empty_oid, empty_oid + 2);
        return true;
    }
    std::vector<BYTE> content;
    if (!oid_encode(oid_s.c_str(), content)) { err = CRYPT_E_ASN1_ERROR_; return false; }
    return wvt_try_der_put(out, 0x06, content, err, true);
}

static bool wvt_decode_oid(const BYTE *d, size_t n, std::string &out, DWORD &err)
{
    out.clear();
    if (n == 0) return true;
    uint64_t v = 0;
    bool first = true;
    for (size_t i = 0; i < n; i++) {
        if (v == 0 && d[i] == 0x80u) { err = E_ASN1_CORRUPT; return false; }   /* X.690 §8.19.2: minimal subidentifier */
        if (v >> 57) { err = E_ASN1_LARGE; return false; }
        v = (v << 7) | (d[i] & 0x7Fu);
        if (d[i] & 0x80u) {
            if (i + 1 == n) { err = E_ASN1_CORRUPT; return false; }
            continue;
        }
        char buf[32];
        if (first) {
            unsigned a = v < 40 ? 0 : (v < 80 ? 1 : 2);
            snprintf(buf, sizeof buf, "%u.%llu", a, (unsigned long long)(v - a * 40));
            first = false;
        } else {
            snprintf(buf, sizeof buf, ".%llu", (unsigned long long)v);
        }
        out += buf;
        v = 0;
    }
    return true;
}

struct DecodedSpcLink {
    DWORD choice = 0;
    tt::TryBuf str_w;
    BYTE class_id[16]{};
    const BYTE *ser_ptr = nullptr;
    size_t ser_len = 0;
};

static bool wvt_encode_spc_link(const SPC_LINK_ *link, std::vector<BYTE> &out, DWORD &err,
                                bool &has_err_size, DWORD &err_size)
{
    if (!link || !tt_mem_readable(link, sizeof *link)) { err = E_ACCESS_VIOLATION; return false; }
    SPC_LINK_ copy{};
    memcpy(&copy, link, sizeof copy);
    switch (copy.dwLinkChoice) {
    case SPC_URL_LINK_CHOICE_: {
        std::u16string w;
        if (!wvt_read_guest_wstr(copy.pwszUrl, w, err)) return false;
        if (w.size() > 0x7FFFFFFFu) { err = E_ASN1_LARGE; return false; }
        std::vector<BYTE> ascii;
        if (!wvt_vec_ensure(ascii, w.size(), err)) return false;
        for (size_t i = 0; i < w.size(); i++) {
            if (w[i] > 0x7Fu) {
                err = E_INVALID_IA5;
                has_err_size = true;
                err_size = 0; /* Windows WVTAsn1SpcLinkEncode sets *pcbEncoded = 0, not failing char index */
                return false;
            }
            ascii.push_back((BYTE)w[i]);
        }
        return wvt_try_der_put(out, 0x80, ascii, err);
    }
    case SPC_MONIKER_LINK_CHOICE_: {
        const BLOB sd = copy.Moniker.SerializedData;
        if (sd.cbData > 0 && (!sd.pbData || !tt_mem_readable(sd.pbData, sd.cbData))) {
            err = E_ACCESS_VIOLATION;
            return false;
        }
        std::vector<BYTE> body;
        der_put(body, 0x04, copy.Moniker.ClassId, sizeof copy.Moniker.ClassId);
        if (!wvt_try_der_put_guest(body, 0x04, sd.pbData, sd.cbData, err)) return false;
        return wvt_try_der_put(out, 0xA1, body, err);
    }
    case SPC_FILE_LINK_CHOICE_: {
        std::vector<BYTE> inner;
        if (!wvt_encode_bmp_tagged(0x80, copy.pwszFile, inner, err)) return false;
        return wvt_try_der_put(out, 0xA2, inner, err);
    }
    default:
        err = E_INVALIDARG_;
        return false;
    }
}

static bool wvt_decode_spc_link(const BYTE *d, size_t n, bool exact_len, DecodedSpcLink &out, DWORD &err)
{
    tlv t;
    if (!wvt_der_read(d, n, t, &err)) return false;
    if (exact_len && t.total != n) { err = E_ASN1_CORRUPT; return false; }
    if (t.tag == 0x80) {
        size_t cnt = 0, bytes_n = 0;
        if (!tt::checked_add(t.len, (size_t)1, &cnt) || !tt::checked_mul(cnt, sizeof(WCHAR), &bytes_n)) {
            err = E_ASN1_LARGE;
            return false;
        }
        out.choice = SPC_URL_LINK_CHOICE_;
        out.str_w.drop_front(out.str_w.size());
        std::unique_ptr<WCHAR, decltype(&free)> tmp((WCHAR *)malloc(bytes_n), free);
        if (!tmp) { err = ERROR_NOT_ENOUGH_MEMORY; return false; }
        for (size_t i = 0; i < t.len; i++) tmp.get()[i] = (WCHAR)t.v[i];
        tmp.get()[t.len] = 0;
        if (!out.str_w.append(tmp.get(), bytes_n)) { err = ERROR_NOT_ENOUGH_MEMORY; return false; }
        return true;
    }
    if (t.tag == 0xA1) {
        WvtDerReader r(t.v, t.len);
        tlv cid, sdata;
        if (!r.expect(0x04, cid)) { err = r.err; return false; }
        if (cid.len != sizeof out.class_id) { err = E_BAD_ENCODE; return false; }
        if (!r.expect(0x04, sdata)) { err = r.err; return false; }
        if (r.more()) { err = E_ASN1_CORRUPT; return false; }
        out.choice = SPC_MONIKER_LINK_CHOICE_;
        memcpy(out.class_id, cid.v, sizeof out.class_id);
        out.ser_ptr = sdata.v;
        out.ser_len = sdata.len;
        return true;
    }
    if (t.tag == 0xA2) {
        out.choice = SPC_FILE_LINK_CHOICE_;
        return wvt_decode_spc_string(t.v, t.len, out.str_w, err);
    }
    err = E_ASN1_BADTAG;
    return false;
}

static void wvt_pack_spc_link(WvtPacker &pk, SPC_LINK_ *dst, const DecodedSpcLink &src, DWORD dwFlags)
{
    if (src.choice == SPC_URL_LINK_CHOICE_) {
        WCHAR *s = pk.wstr(src.str_w);
        if (dst) { dst->dwLinkChoice = SPC_URL_LINK_CHOICE_; dst->pwszUrl = s; }
    } else if (src.choice == SPC_FILE_LINK_CHOICE_) {
        WCHAR *s = pk.wstr(src.str_w);
        if (dst) { dst->dwLinkChoice = SPC_FILE_LINK_CHOICE_; dst->pwszFile = s; }
    } else if (src.choice == SPC_MONIKER_LINK_CHOICE_) {
        BYTE *b = nullptr;
        if (src.ser_len > 0)
            b = (dwFlags & 1u /* CRYPT_DECODE_NOCOPY_FLAG */) ? (BYTE *)src.ser_ptr : pk.bytes(src.ser_ptr, src.ser_len);
        if (dst) {
            dst->dwLinkChoice = SPC_MONIKER_LINK_CHOICE_;
            memcpy(dst->Moniker.ClassId, src.class_id, sizeof src.class_id);
            dst->Moniker.SerializedData.cbData = (DWORD)src.ser_len;
            dst->Moniker.SerializedData.pbData = b;
        }
    }
}

static WINAPI BOOL tt_WVTAsn1SpcFinancialCriteriaInfoEncode(DWORD enc, const char *type, const void *pvStructInfo,
                                                            BYTE *pbEncoded, DWORD *pcbEncoded)
{
    (void)type;
    if (!pcbEncoded || !tt_mem_writable(pcbEncoded, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    if (!wvt_valid_enc(enc)) return fail(ERROR_FILE_NOT_FOUND_);
    if (!pvStructInfo || !tt_mem_readable(pvStructInfo, sizeof(SPC_FINANCIAL_CRITERIA_)))
        return fail(E_ACCESS_VIOLATION);
    SPC_FINANCIAL_CRITERIA_ fc{};
    memcpy(&fc, pvStructInfo, sizeof fc);
    BYTE b1 = fc.fFinancialInfoAvailable ? 0xFF : 0x00;
    BYTE b2 = fc.fMeetsCriteria ? 0xFF : 0x00;
    std::vector<BYTE> body;
    der_put(body, 0x01, &b1, 1);
    der_put(body, 0x01, &b2, 1);
    return wvt_put_encoded(der_wrap(0x30, body), pbEncoded, pcbEncoded);
}

static WINAPI BOOL tt_WVTAsn1SpcFinancialCriteriaInfoDecode(DWORD enc, const char *type, const BYTE *pbEncoded,
                                                            DWORD cbEncoded, DWORD dwFlags, void *pvStructInfo,
                                                            DWORD *pcbStructInfo)
{
    (void)type;
    tt::TryBuf snap;
    const BYTE *src = nullptr;
    if (!wvt_prepare_decode_input(enc, pbEncoded, cbEncoded, dwFlags, pcbStructInfo, snap, src)) return FALSE;
    tlv seq, t1, t2;
    DWORD err = 0;
    if (src[0] != 0x30) return fail(E_ASN1_BADTAG);
    if (!wvt_der_read(src, cbEncoded, seq, &err)) return fail(err);
    WvtDerReader r(seq.v, seq.len);
    if (!r.expect(0x01, t1) || !r.expect(0x01, t2)) return fail(r.err);
    if (t1.len != 1 || t2.len != 1 || r.more()) return fail(E_ASN1_CORRUPT);
    BOOL f1 = t1.v[0] != 0 ? TRUE : FALSE;
    BOOL f2 = t2.v[0] != 0 ? TRUE : FALSE;
    return wvt_fill_decoded(pvStructInfo, pcbStructInfo, [&](WvtPacker &pk) {
        SPC_FINANCIAL_CRITERIA_ *fc = pk.alloc<SPC_FINANCIAL_CRITERIA_>();
        if (fc) { fc->fFinancialInfoAvailable = f1; fc->fMeetsCriteria = f2; }
    });
}

static WINAPI BOOL tt_WVTAsn1SpcLinkEncode(DWORD enc, const char *type, const void *pvStructInfo,
                                           BYTE *pbEncoded, DWORD *pcbEncoded)
{
    (void)type;
    if (!pcbEncoded || !tt_mem_writable(pcbEncoded, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    if (!wvt_valid_enc(enc)) return fail(ERROR_FILE_NOT_FOUND_);
    std::vector<BYTE> der;
    DWORD err = 0;
    bool has_err_sz = false;
    DWORD err_sz = 0;
    if (!wvt_encode_spc_link((const SPC_LINK_ *)pvStructInfo, der, err, has_err_sz, err_sz)) {
        if (has_err_sz) *pcbEncoded = err_sz;
        return fail(err);
    }
    return wvt_put_encoded(der, pbEncoded, pcbEncoded);
}

static WINAPI BOOL tt_WVTAsn1SpcLinkDecode(DWORD enc, const char *type, const BYTE *pbEncoded, DWORD cbEncoded,
                                           DWORD dwFlags, void *pvStructInfo, DWORD *pcbStructInfo)
{
    (void)type;
    tt::TryBuf snap;
    const BYTE *src = nullptr;
    if (!wvt_prepare_decode_input(enc, pbEncoded, cbEncoded, dwFlags, pcbStructInfo, snap, src)) return FALSE;
    DecodedSpcLink dl;
    DWORD err = 0;
    if (!wvt_decode_spc_link(src, cbEncoded, false, dl, err)) return fail(err);
    return wvt_fill_decoded(pvStructInfo, pcbStructInfo, [&](WvtPacker &pk) {
        SPC_LINK_ *dst = pk.alloc<SPC_LINK_>();
        wvt_pack_spc_link(pk, dst, dl, dwFlags);
    });
}

static WINAPI BOOL tt_WVTAsn1SpcPeImageDataEncode(DWORD enc, const char *type, const void *pvStructInfo,
                                                  BYTE *pbEncoded, DWORD *pcbEncoded)
{
    (void)type;
    if (!pcbEncoded || !tt_mem_writable(pcbEncoded, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    if (!wvt_valid_enc(enc)) return fail(ERROR_FILE_NOT_FOUND_);
    if (!pvStructInfo || !tt_mem_readable(pvStructInfo, sizeof(SPC_PE_IMAGE_DATA_)))
        return fail(E_ACCESS_VIOLATION);
    SPC_PE_IMAGE_DATA_ img{};
    memcpy(&img, pvStructInfo, sizeof img);

    std::vector<BYTE> body;
    if (img.Flags.cbData > 0) {
        if (!img.Flags.pbData || !tt_mem_readable(img.Flags.pbData, img.Flags.cbData))
            return fail(E_ACCESS_VIOLATION);
        uint64_t total_bits = (uint64_t)img.Flags.cbData * 8u;
        size_t data_bytes = 0;
        BYTE unused_bits = 0;
        if (img.Flags.cUnusedBits == 0) {
            data_bytes = img.Flags.cbData;
            unused_bits = 0;
        } else if (total_bits > img.Flags.cUnusedBits) {
            uint64_t used_bits = total_bits - img.Flags.cUnusedBits;
            data_bytes = (size_t)((used_bits + 7u) / 8u);
            unused_bits = (BYTE)(data_bytes * 8u - used_bits);
        }
        size_t bs_need = 0;
        if (!tt::checked_add((size_t)1, data_bytes, &bs_need) || bs_need > 0x7FFFFFFFu) return fail(E_ASN1_LARGE);
        if (!tt::try_alloc_probe(bs_need)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        std::vector<BYTE> bs;
        bs.resize(bs_need);
        bs[0] = unused_bits;
        if (data_bytes > 0) {
            if (!tt_peek_copy(bs.data() + 1, img.Flags.pbData, data_bytes)) return fail(E_ACCESS_VIOLATION);
            bs.back() &= (BYTE)(0xFFu << unused_bits);
        }
        DWORD err = 0;
        if (!wvt_try_der_put(body, 0x03, bs, err)) return fail(err);
    }
    if (img.pFile) {
        std::vector<BYTE> link_der;
        DWORD err = 0;
        bool has_err_sz = false;
        DWORD err_sz = 0;
        if (!wvt_encode_spc_link(img.pFile, link_der, err, has_err_sz, err_sz)) {
            if (has_err_sz) *pcbEncoded = err_sz;
            return fail(err);
        }
        if (!wvt_try_der_put(body, 0xA0, link_der, err)) return fail(err);
    }
    return wvt_try_der_wrap_put(0x30, body, pbEncoded, pcbEncoded);
}

static WINAPI BOOL tt_WVTAsn1SpcPeImageDataDecode(DWORD enc, const char *type, const BYTE *pbEncoded, DWORD cbEncoded,
                                                  DWORD dwFlags, void *pvStructInfo, DWORD *pcbStructInfo)
{
    (void)type;
    tt::TryBuf snap;
    const BYTE *src = nullptr;
    if (!wvt_prepare_decode_input(enc, pbEncoded, cbEncoded, dwFlags, pcbStructInfo, snap, src)) return FALSE;
    tlv seq, t_bits, t_file;
    DWORD err = 0;
    if (src[0] != 0x30) return fail(E_ASN1_BADTAG);
    if (!wvt_der_read(src, cbEncoded, seq, &err)) return fail(err);
    WvtDerReader r(seq.v, seq.len);

    bool has_flags = false;
    BYTE unused_bits = 0;
    const BYTE *flag_ptr = nullptr;
    size_t flag_len = 0;
    if (r.opt(0x03, t_bits)) {
        if (t_bits.len < 1 || t_bits.v[0] > 7 || (t_bits.len == 1 && t_bits.v[0] != 0))
            return fail(E_ASN1_CORRUPT);
        has_flags = true;
        unused_bits = t_bits.v[0];
        flag_ptr = t_bits.v + 1;
        flag_len = t_bits.len - 1;
    } else if (r.err) {
        return fail(r.err);
    }

    bool has_file = false;
    DecodedSpcLink dl;
    if (r.opt(0xA0, t_file)) {
        if (!wvt_decode_spc_link(t_file.v, t_file.len, true, dl, err)) return fail(err);
        has_file = true;
    } else if (r.err) {
        return fail(r.err);
    }
    if (r.more()) return fail(E_ASN1_CORRUPT);

    return wvt_fill_decoded(pvStructInfo, pcbStructInfo, [&](WvtPacker &pk) {
        SPC_PE_IMAGE_DATA_ *dst = pk.alloc<SPC_PE_IMAGE_DATA_>();
        BYTE *fb = nullptr;
        if (has_flags && flag_len > 0) {
            if (dwFlags & 1u /* CRYPT_DECODE_NOCOPY_FLAG */) {
                fb = (BYTE *)flag_ptr;
            } else {
                fb = pk.bytes(flag_ptr, flag_len);
                if (fb) fb[flag_len - 1] &= (BYTE)(0xFFu << unused_bits);
            }
        }
        SPC_LINK_ *fl = nullptr;
        if (has_file) {
            fl = pk.alloc<SPC_LINK_>();
            wvt_pack_spc_link(pk, fl, dl, dwFlags);
        }
        if (dst) {
            if (has_flags) {
                dst->Flags.cbData = (DWORD)flag_len;
                dst->Flags.pbData = fb;
                dst->Flags.cUnusedBits = unused_bits;
            }
            dst->pFile = fl;
        }
    });
}

static WINAPI BOOL tt_WVTAsn1SpcIndirectDataContentEncode(DWORD enc, const char *type, const void *pvStructInfo,
                                                         BYTE *pbEncoded, DWORD *pcbEncoded)
{
    (void)type;
    if (!pcbEncoded || !tt_mem_writable(pcbEncoded, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    if (!wvt_valid_enc(enc)) return fail(ERROR_FILE_NOT_FOUND_);
    if (!pvStructInfo || !tt_mem_readable(pvStructInfo, sizeof(SIP_INDIRECT_DATA_)))
        return fail(E_ACCESS_VIOLATION);
    SIP_INDIRECT_DATA_ id{};
    memcpy(&id, pvStructInfo, sizeof id);

    DWORD err = 0;
    std::vector<BYTE> data_body;
    if (!wvt_encode_oid(id.Data.pszObjId, data_body, err)) return fail(err);
    if (id.Data.Value.cbData > 0) {
        if (!id.Data.Value.pbData || !tt_mem_readable(id.Data.Value.pbData, id.Data.Value.cbData))
            return fail(E_ACCESS_VIOLATION);
        if (!wvt_try_append_guest(data_body, id.Data.Value.pbData, id.Data.Value.cbData, err)) return fail(err);
    }

    std::vector<BYTE> alg_body;
    if (!wvt_encode_oid(id.DigestAlgorithm.pszObjId, alg_body, err)) return fail(err);
    const bool alg_oid_nonempty = alg_body.size() > 2;
    if (id.DigestAlgorithm.Parameters.cbData > 0) {
        if (!id.DigestAlgorithm.Parameters.pbData ||
            !tt_mem_readable(id.DigestAlgorithm.Parameters.pbData, id.DigestAlgorithm.Parameters.cbData))
            return fail(E_ACCESS_VIOLATION);
        if (!wvt_try_append_guest(alg_body, id.DigestAlgorithm.Parameters.pbData,
                                  id.DigestAlgorithm.Parameters.cbData, err))
            return fail(err);
    } else if (alg_oid_nonempty) {
        static const BYTE der_null[2] = { 0x05, 0x00 };
        alg_body.insert(alg_body.end(), der_null, der_null + 2);
    }

    if (id.Digest.cbData > 0 && (!id.Digest.pbData || !tt_mem_readable(id.Digest.pbData, id.Digest.cbData)))
        return fail(E_ACCESS_VIOLATION);
    std::vector<BYTE> di_body;
    if (!wvt_try_der_put(di_body, 0x30, alg_body, err)) return fail(err);
    if (!wvt_try_der_put_guest(di_body, 0x04, id.Digest.pbData, id.Digest.cbData, err)) return fail(err);

    std::vector<BYTE> outer;
    if (!wvt_try_der_put(outer, 0x30, data_body, err)) return fail(err);
    if (!wvt_try_der_put(outer, 0x30, di_body, err)) return fail(err);
    return wvt_try_der_wrap_put(0x30, outer, pbEncoded, pcbEncoded);
}

static WINAPI BOOL tt_WVTAsn1SpcIndirectDataContentDecode(DWORD enc, const char *type, const BYTE *pbEncoded,
                                                         DWORD cbEncoded, DWORD dwFlags, void *pvStructInfo,
                                                         DWORD *pcbStructInfo)
{
    (void)type;
    tt::TryBuf snap;
    const BYTE *src = nullptr;
    if (!wvt_prepare_decode_input(enc, pbEncoded, cbEncoded, dwFlags, pcbStructInfo, snap, src)) return FALSE;
    tlv seq, t_data, t_di;
    DWORD err = 0;
    if (src[0] != 0x30) return fail(E_ASN1_BADTAG);
    if (!wvt_der_read(src, cbEncoded, seq, &err)) return fail(err);
    WvtDerReader r(seq.v, seq.len);
    if (!r.expect(0x30, t_data) || !r.expect(0x30, t_di)) return fail(r.err);
    if (r.more()) return fail(E_ASN1_CORRUPT);

    WvtDerReader rd(t_data.v, t_data.len);
    tlv t_doid, t_dval;
    if (!rd.expect(0x06, t_doid)) return fail(rd.err);
    std::string data_oid;
    if (!wvt_decode_oid(t_doid.v, t_doid.len, data_oid, err)) return fail(err);
    const BYTE *dval_ptr = nullptr;
    size_t dval_len = 0;
    if (rd.more()) {
        if (!rd.next(t_dval)) return fail(rd.err);
        if (rd.more()) return fail(E_ASN1_CORRUPT);
        dval_ptr = t_dval.start;
        dval_len = t_dval.total;
    }

    WvtDerReader rdi(t_di.v, t_di.len);
    tlv t_alg, t_dig;
    if (!rdi.expect(0x30, t_alg) || !rdi.expect(0x04, t_dig)) return fail(rdi.err);
    if (rdi.more()) return fail(E_ASN1_CORRUPT);

    WvtDerReader ra(t_alg.v, t_alg.len);
    tlv t_aoid, t_aparam;
    if (!ra.expect(0x06, t_aoid)) return fail(ra.err);
    std::string alg_oid;
    if (!wvt_decode_oid(t_aoid.v, t_aoid.len, alg_oid, err)) return fail(err);
    const BYTE *aparam_ptr = nullptr;
    size_t aparam_len = 0;
    if (ra.more()) {
        if (!ra.next(t_aparam)) return fail(ra.err);
        if (ra.more()) return fail(E_ASN1_CORRUPT);
        aparam_ptr = t_aparam.start;
        aparam_len = t_aparam.total;
    }

    const bool nocopy = (dwFlags & 1u /* CRYPT_DECODE_NOCOPY_FLAG */) != 0;
    return wvt_fill_decoded(pvStructInfo, pcbStructInfo, [&](WvtPacker &pk) {
        SIP_INDIRECT_DATA_ *dst = pk.alloc<SIP_INDIRECT_DATA_>();
        char *p_doid = pk.str(data_oid);
        BYTE *p_dval = dval_len ? (nocopy ? (BYTE *)dval_ptr : pk.bytes(dval_ptr, dval_len)) : nullptr;
        char *p_aoid = pk.str(alg_oid);
        BYTE *p_aparam = aparam_len ? (nocopy ? (BYTE *)aparam_ptr : pk.bytes(aparam_ptr, aparam_len)) : nullptr;
        BYTE *p_dig = t_dig.len ? (nocopy ? (BYTE *)t_dig.v : pk.bytes(t_dig.v, t_dig.len)) : nullptr;
        if (dst) {
            dst->Data.pszObjId = p_doid;
            dst->Data.Value.cbData = (DWORD)dval_len;
            dst->Data.Value.pbData = p_dval;
            dst->DigestAlgorithm.pszObjId = p_aoid;
            dst->DigestAlgorithm.Parameters.cbData = (DWORD)aparam_len;
            dst->DigestAlgorithm.Parameters.pbData = p_aparam;
            dst->Digest.cbData = (DWORD)t_dig.len;
            dst->Digest.pbData = p_dig;
        }
    });
}

static WINAPI BOOL tt_WVTAsn1SpcSpOpusInfoEncode(DWORD enc, const char *type, const void *pvStructInfo,
                                                 BYTE *pbEncoded, DWORD *pcbEncoded)
{
    (void)type;
    if (!pcbEncoded || !tt_mem_writable(pcbEncoded, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    if (!wvt_valid_enc(enc)) return fail(ERROR_FILE_NOT_FOUND_);
    if (!pvStructInfo || !tt_mem_readable(pvStructInfo, sizeof(SPC_SP_OPUS_INFO_)))
        return fail(E_ACCESS_VIOLATION);
    SPC_SP_OPUS_INFO_ info{};
    memcpy(&info, pvStructInfo, sizeof info);

    std::vector<BYTE> body;
    DWORD err = 0;
    bool has_err_sz = false;
    DWORD err_sz = 0;
    if (info.pwszProgramName) {
        std::vector<BYTE> inner;
        if (!wvt_encode_bmp_tagged(0x80, info.pwszProgramName, inner, err)) return fail(err);
        if (!wvt_try_der_put(body, 0xA0, inner, err)) return fail(err);
    }
    if (info.pMoreInfo) {
        std::vector<BYTE> link_der;
        if (!wvt_encode_spc_link(info.pMoreInfo, link_der, err, has_err_sz, err_sz)) {
            if (has_err_sz) *pcbEncoded = err_sz;
            return fail(err);
        }
        if (!wvt_try_der_put(body, 0xA1, link_der, err)) return fail(err);
    }
    if (info.pPublisherInfo) {
        std::vector<BYTE> link_der;
        if (!wvt_encode_spc_link(info.pPublisherInfo, link_der, err, has_err_sz, err_sz)) {
            if (has_err_sz) *pcbEncoded = err_sz;
            return fail(err);
        }
        if (!wvt_try_der_put(body, 0xA2, link_der, err)) return fail(err);
    }
    return wvt_try_der_wrap_put(0x30, body, pbEncoded, pcbEncoded);
}

static WINAPI BOOL tt_WVTAsn1SpcSpOpusInfoDecode(DWORD enc, const char *type, const BYTE *pbEncoded, DWORD cbEncoded,
                                                 DWORD dwFlags, void *pvStructInfo, DWORD *pcbStructInfo)
{
    (void)type;
    tt::TryBuf snap;
    const BYTE *src = nullptr;
    if (!wvt_prepare_decode_input(enc, pbEncoded, cbEncoded, dwFlags, pcbStructInfo, snap, src)) return FALSE;
    tlv seq, t_prog, t_more, t_pub;
    DWORD err = 0;
    if (src[0] != 0x30) return fail(E_ASN1_BADTAG);
    if (!wvt_der_read(src, cbEncoded, seq, &err)) return fail(err);
    WvtDerReader r(seq.v, seq.len);

    bool has_prog = false, has_more = false, has_pub = false;
    tt::TryBuf prog_w;
    DecodedSpcLink more_dl, pub_dl;
    if (r.opt(0xA0, t_prog)) {
        if (!wvt_decode_spc_string(t_prog.v, t_prog.len, prog_w, err)) return fail(err);
        has_prog = true;
    } else if (r.err) {
        return fail(r.err);
    }
    if (r.opt(0xA1, t_more)) {
        if (!wvt_decode_spc_link(t_more.v, t_more.len, true, more_dl, err)) return fail(err);
        has_more = true;
    } else if (r.err) {
        return fail(r.err);
    }
    if (r.opt(0xA2, t_pub)) {
        if (!wvt_decode_spc_link(t_pub.v, t_pub.len, true, pub_dl, err)) return fail(err);
        has_pub = true;
    } else if (r.err) {
        return fail(r.err);
    }
    if (r.more()) return fail(E_ASN1_CORRUPT);

    return wvt_fill_decoded(pvStructInfo, pcbStructInfo, [&](WvtPacker &pk) {
        SPC_SP_OPUS_INFO_ *dst = pk.alloc<SPC_SP_OPUS_INFO_>();
        WCHAR *p_prog = has_prog ? pk.wstr(prog_w) : nullptr;
        SPC_LINK_ *p_more = nullptr, *p_pub = nullptr;
        if (has_more) {
            p_more = pk.alloc<SPC_LINK_>();
            wvt_pack_spc_link(pk, p_more, more_dl, dwFlags);
        }
        if (has_pub) {
            p_pub = pk.alloc<SPC_LINK_>();
            wvt_pack_spc_link(pk, p_pub, pub_dl, dwFlags);
        }
        if (dst) {
            dst->pwszProgramName = p_prog;
            dst->pMoreInfo = p_more;
            dst->pPublisherInfo = p_pub;
        }
    });
}

static WINAPI BOOL tt_WVTAsn1CatMemberInfoEncode(DWORD enc, const char *type, const void *pvStructInfo,
                                                 BYTE *pbEncoded, DWORD *pcbEncoded)
{
    (void)type;
    if (!pcbEncoded || !tt_mem_writable(pcbEncoded, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    if (!wvt_valid_enc(enc)) return fail(ERROR_FILE_NOT_FOUND_);
    if (!pvStructInfo || !tt_mem_readable(pvStructInfo, sizeof(CAT_MEMBERINFO_)))
        return fail(E_ACCESS_VIOLATION);
    CAT_MEMBERINFO_ info{};
    memcpy(&info, pvStructInfo, sizeof info);

    std::vector<BYTE> body;
    DWORD err = 0;
    if (!wvt_encode_bmp_tagged(0x1E, info.pwszSubjGuid, body, err)) return fail(err);
    std::vector<BYTE> ver = der_int((int32_t)info.dwCertVersion);
    if (!wvt_vec_ensure(body, ver.size(), err)) return fail(err);
    append(body, ver);
    return wvt_try_der_wrap_put(0x30, body, pbEncoded, pcbEncoded);
}

static WINAPI BOOL tt_WVTAsn1CatMemberInfoDecode(DWORD enc, const char *type, const BYTE *pbEncoded, DWORD cbEncoded,
                                                 DWORD dwFlags, void *pvStructInfo, DWORD *pcbStructInfo)
{
    (void)type;
    tt::TryBuf snap;
    const BYTE *src = nullptr;
    if (!wvt_prepare_decode_input(enc, pbEncoded, cbEncoded, dwFlags, pcbStructInfo, snap, src)) return FALSE;
    tlv seq, t_guid, t_ver;
    DWORD err = 0;
    if (src[0] != 0x30) return fail(E_ASN1_BADTAG);
    if (!wvt_der_read(src, cbEncoded, seq, &err)) return fail(err);
    WvtDerReader r(seq.v, seq.len);
    if (!r.expect(0x1E, t_guid) || !r.expect(0x02, t_ver)) return fail(r.err);
    if (r.more()) return fail(E_ASN1_CORRUPT);
    tt::TryBuf guid_w;
    if (!wvt_decode_bmp_body(t_guid.v, t_guid.len, guid_w, err)) return fail(err);
    DWORD ver = 0;
    if (!wvt_decode_int32(t_ver, ver, err)) return fail(err);

    return wvt_fill_decoded(pvStructInfo, pcbStructInfo, [&](WvtPacker &pk) {
        CAT_MEMBERINFO_ *dst = pk.alloc<CAT_MEMBERINFO_>();
        WCHAR *g = pk.wstr(guid_w);
        if (dst) { dst->pwszSubjGuid = g; dst->dwCertVersion = ver; }
    });
}

static WINAPI BOOL tt_WVTAsn1CatNameValueEncode(DWORD enc, const char *type, const void *pvStructInfo,
                                               BYTE *pbEncoded, DWORD *pcbEncoded)
{
    (void)type;
    if (!pcbEncoded || !tt_mem_writable(pcbEncoded, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    if (!wvt_valid_enc(enc)) return fail(ERROR_FILE_NOT_FOUND_);
    if (!pvStructInfo || !tt_mem_readable(pvStructInfo, sizeof(CAT_NAMEVALUE_)))
        return fail(E_ACCESS_VIOLATION);
    CAT_NAMEVALUE_ val{};
    memcpy(&val, pvStructInfo, sizeof val);
    if (val.Value.cbData > 0 && (!val.Value.pbData || !tt_mem_readable(val.Value.pbData, val.Value.cbData)))
        return fail(E_ACCESS_VIOLATION);

    std::vector<BYTE> body;
    DWORD err = 0;
    if (!wvt_encode_bmp_tagged(0x1E, val.pwszTag, body, err)) return fail(err);
    std::vector<BYTE> fl = der_int((int32_t)val.fdwFlags);
    if (!wvt_vec_ensure(body, fl.size(), err)) return fail(err);
    append(body, fl);
    if (!wvt_try_der_put_guest(body, 0x04, val.Value.pbData, val.Value.cbData, err)) return fail(err);
    return wvt_try_der_wrap_put(0x30, body, pbEncoded, pcbEncoded);
}

static WINAPI BOOL tt_WVTAsn1CatNameValueDecode(DWORD enc, const char *type, const BYTE *pbEncoded, DWORD cbEncoded,
                                               DWORD dwFlags, void *pvStructInfo, DWORD *pcbStructInfo)
{
    (void)type;
    tt::TryBuf snap;
    const BYTE *src = nullptr;
    if (!wvt_prepare_decode_input(enc, pbEncoded, cbEncoded, dwFlags, pcbStructInfo, snap, src)) return FALSE;
    tlv seq, t_tag, t_flags, t_val;
    DWORD err = 0;
    if (src[0] != 0x30) return fail(E_ASN1_BADTAG);
    if (!wvt_der_read(src, cbEncoded, seq, &err)) return fail(err);
    WvtDerReader r(seq.v, seq.len);
    if (!r.expect(0x1E, t_tag) || !r.expect(0x02, t_flags) || !r.expect(0x04, t_val)) return fail(r.err);
    if (r.more()) return fail(E_ASN1_CORRUPT);
    tt::TryBuf tag_w;
    if (!wvt_decode_bmp_body(t_tag.v, t_tag.len, tag_w, err)) return fail(err);
    DWORD flags = 0;
    if (!wvt_decode_int32(t_flags, flags, err)) return fail(err);
    const bool nocopy = (dwFlags & 1u /* CRYPT_DECODE_NOCOPY_FLAG */) != 0;

    return wvt_fill_decoded(pvStructInfo, pcbStructInfo, [&](WvtPacker &pk) {
        CAT_NAMEVALUE_ *dst = pk.alloc<CAT_NAMEVALUE_>();
        WCHAR *tw = pk.wstr(tag_w);
        BYTE *vb = t_val.len ? (nocopy ? (BYTE *)t_val.v : pk.bytes(t_val.v, t_val.len)) : nullptr;
        if (dst) {
            dst->pwszTag = tw;
            dst->fdwFlags = flags;
            dst->Value.cbData = (DWORD)t_val.len;
            dst->Value.pbData = vb;
        }
    });
}

/* ---- Additional WVTAsn1* codecs ---- */

struct WVT_GUID_467_ {
    DWORD d1;
    WORD  d2;
    WORD  d3;
    BYTE  d4[8];
};
static_assert(sizeof(WVT_GUID_467_) == 16, "GUID size");

struct WVT_BLOB_467_ {
    DWORD cbData;
    BYTE *pbData;
};

typedef LONG WVT_HRESULT_;
constexpr WVT_HRESULT_ WVT_S_OK_         = 0;
constexpr WVT_HRESULT_ WVT_E_INVALIDARG_ = (WVT_HRESULT_)0x80070057u;
constexpr WVT_HRESULT_ WVT_E_POINTER_    = (WVT_HRESULT_)0x80004003u;

struct CAT_MEMBERINFO2_ {
    DWORD dwFileVersion;
    DWORD dwFileVersionMS;
};

struct SPC_SIGINFO_ {
    DWORD          dwSipVersion;
    WVT_GUID_467_  gSIPGuid;
    DWORD          dwReserved1;
    DWORD          dwReserved2;
    DWORD          dwReserved3;
    DWORD          dwReserved4;
    DWORD          dwReserved5;
};

struct SPC_IMAGE_ {
    SPC_LINK_ *pImageLink;
    BLOB       Bitmap;
    BLOB       Metafile;
    BLOB       EnhancedMetafile;
    BLOB       GifFile;
};

struct SPC_SP_AGENCY_INFO_ {
    SPC_LINK_  *pPolicyInformation;
    WCHAR      *pwszPolicyDisplayText;
    SPC_IMAGE_ *pLogoImage;
    SPC_LINK_  *pLogoLink;
};
static_assert(sizeof(SPC_IMAGE_) == (TT_64 ? 72 : 36), "SPC_IMAGE size");
static_assert(sizeof(SPC_SP_AGENCY_INFO_) == (TT_64 ? 32 : 16), "SPC_SP_AGENCY_INFO size");

struct SPC_STATEMENT_TYPE_ {
    DWORD  cKeyPurposeId;
    char **rgpszQuotedPurposeId;
};

static WINAPI BOOL tt_WVTAsn1CatMemberInfo2Encode(DWORD enc, const char *type, const void *pvStructInfo,
                                                  BYTE *pbEncoded, DWORD *pcbEncoded)
{
    (void)type;
    if (!pcbEncoded || !tt_mem_writable(pcbEncoded, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    if (!wvt_valid_enc(enc)) return fail(ERROR_FILE_NOT_FOUND_);
    if (!pvStructInfo || !tt_mem_readable(pvStructInfo, sizeof(CAT_MEMBERINFO2_))) return fail(E_ACCESS_VIOLATION);
    CAT_MEMBERINFO2_ v{};
    memcpy(&v, pvStructInfo, sizeof v);
    std::vector<BYTE> body;
    append(body, der_int((int32_t)v.dwFileVersion));
    append(body, der_int((int32_t)v.dwFileVersionMS));
    return wvt_put_encoded(der_wrap(0x30, body), pbEncoded, pcbEncoded);
}

static WINAPI BOOL tt_WVTAsn1CatMemberInfo2Decode(DWORD enc, const char *type, const BYTE *pbEncoded, DWORD cbEncoded,
                                                  DWORD dwFlags, void *pvStructInfo, DWORD *pcbStructInfo)
{
    (void)type;
    tt::TryBuf snap;
    const BYTE *src = nullptr;
    if (!wvt_prepare_decode_input(enc, pbEncoded, cbEncoded, dwFlags, pcbStructInfo, snap, src)) return FALSE;
    tlv seq, t1, t2;
    DWORD err = 0;
    if (src[0] != 0x30) return fail(E_ASN1_BADTAG);
    if (!wvt_der_read(src, cbEncoded, seq, &err)) return fail(err);
    WvtDerReader r(seq.v, seq.len);
    if (!r.expect(0x02, t1) || !r.expect(0x02, t2)) return fail(r.err);
    if (r.more()) return fail(E_ASN1_CORRUPT);
    DWORD v1 = 0, v2 = 0;
    if (!wvt_decode_int32(t1, v1, err) || !wvt_decode_int32(t2, v2, err)) return fail(err);
    return wvt_fill_decoded(pvStructInfo, pcbStructInfo, [&](WvtPacker &pk) {
        CAT_MEMBERINFO2_ *dst = pk.alloc<CAT_MEMBERINFO2_>();
        if (dst) { dst->dwFileVersion = v1; dst->dwFileVersionMS = v2; }
    });
}

static WINAPI BOOL tt_WVTAsn1BoolEncode_(DWORD enc, const void *pvStructInfo, BYTE *pbEncoded, DWORD *pcbEncoded)
{
    if (!pcbEncoded || !tt_mem_writable(pcbEncoded, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    if (!wvt_valid_enc(enc)) return fail(ERROR_FILE_NOT_FOUND_);
    if (!pvStructInfo || !tt_mem_readable(pvStructInfo, sizeof(BOOL))) return fail(E_ACCESS_VIOLATION);
    BOOL b = FALSE;
    memcpy(&b, pvStructInfo, sizeof b);
    BYTE bv = b ? 0xFFu : 0x00u;
    std::vector<BYTE> der;
    der_put(der, 0x01, &bv, 1);
    return wvt_put_encoded(der, pbEncoded, pcbEncoded);
}

static WINAPI BOOL tt_WVTAsn1BoolDecode_(DWORD enc, const BYTE *pbEncoded, DWORD cbEncoded, DWORD dwFlags,
                                         void *pvStructInfo, DWORD *pcbStructInfo)
{
    tt::TryBuf snap;
    const BYTE *src = nullptr;
    if (!wvt_prepare_decode_input(enc, pbEncoded, cbEncoded, dwFlags, pcbStructInfo, snap, src)) return FALSE;
    tlv t;
    DWORD err = 0;
    if (!wvt_der_read(src, cbEncoded, t, &err)) return fail(err);
    if (t.tag != 0x01 || t.len != 1) return fail(E_ASN1_BADTAG);
    BOOL b = (t.v[0] != 0) ? TRUE : FALSE;
    return wvt_fill_decoded(pvStructInfo, pcbStructInfo, [&](WvtPacker &pk) {
        BOOL *dst = pk.alloc<BOOL>();
        if (dst) *dst = b;
    });
}

static WINAPI BOOL tt_WVTAsn1SpcMinimalCriteriaInfoEncode(DWORD enc, const char *type, const void *pvStructInfo,
                                                         BYTE *pbEncoded, DWORD *pcbEncoded)
{
    (void)type;
    return tt_WVTAsn1BoolEncode_(enc, pvStructInfo, pbEncoded, pcbEncoded);
}

static WINAPI BOOL tt_WVTAsn1SpcMinimalCriteriaInfoDecode(DWORD enc, const char *type, const BYTE *pbEncoded, DWORD cbEncoded,
                                                         DWORD dwFlags, void *pvStructInfo, DWORD *pcbStructInfo)
{
    (void)type;
    return tt_WVTAsn1BoolDecode_(enc, pbEncoded, cbEncoded, dwFlags, pvStructInfo, pcbStructInfo);
}

static WINAPI BOOL tt_WVTAsn1IntentToSealAttributeEncode(DWORD enc, const char *type, const void *pvStructInfo,
                                                         BYTE *pbEncoded, DWORD *pcbEncoded)
{
    (void)type;
    return tt_WVTAsn1BoolEncode_(enc, pvStructInfo, pbEncoded, pcbEncoded);
}

static WINAPI BOOL tt_WVTAsn1IntentToSealAttributeDecode(DWORD enc, const char *type, const BYTE *pbEncoded, DWORD cbEncoded,
                                                         DWORD dwFlags, void *pvStructInfo, DWORD *pcbStructInfo)
{
    (void)type;
    return tt_WVTAsn1BoolDecode_(enc, pbEncoded, cbEncoded, dwFlags, pvStructInfo, pcbStructInfo);
}

static WINAPI BOOL tt_WVTAsn1SpcSigInfoEncode(DWORD enc, const char *type, const void *pvStructInfo,
                                               BYTE *pbEncoded, DWORD *pcbEncoded)
{
    (void)type;
    if (!pcbEncoded || !tt_mem_writable(pcbEncoded, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    if (!wvt_valid_enc(enc)) return fail(ERROR_FILE_NOT_FOUND_);
    if (!pvStructInfo || !tt_mem_readable(pvStructInfo, sizeof(SPC_SIGINFO_))) return fail(E_ACCESS_VIOLATION);
    SPC_SIGINFO_ v{};
    memcpy(&v, pvStructInfo, sizeof v);
    std::vector<BYTE> body;
    append(body, der_int((int32_t)v.dwSipVersion));
    der_put(body, 0x04, (const BYTE *)&v.gSIPGuid, sizeof(WVT_GUID_467_));
    append(body, der_int((int32_t)v.dwReserved1));
    append(body, der_int((int32_t)v.dwReserved2));
    append(body, der_int((int32_t)v.dwReserved3));
    append(body, der_int((int32_t)v.dwReserved4));
    append(body, der_int((int32_t)v.dwReserved5));
    return wvt_put_encoded(der_wrap(0x30, body), pbEncoded, pcbEncoded);
}

static WINAPI BOOL tt_WVTAsn1SpcSigInfoDecode(DWORD enc, const char *type, const BYTE *pbEncoded, DWORD cbEncoded,
                                               DWORD dwFlags, void *pvStructInfo, DWORD *pcbStructInfo)
{
    (void)type;
    tt::TryBuf snap;
    const BYTE *src = nullptr;
    if (!wvt_prepare_decode_input(enc, pbEncoded, cbEncoded, dwFlags, pcbStructInfo, snap, src)) return FALSE;
    tlv seq, t_ver, t_guid, tr[5];
    DWORD err = 0;
    if (src[0] != 0x30) return fail(E_ASN1_BADTAG);
    if (!wvt_der_read(src, cbEncoded, seq, &err)) return fail(err);
    WvtDerReader r(seq.v, seq.len);
    if (!r.expect(0x02, t_ver) || !r.expect(0x04, t_guid)) return fail(r.err);
    if (t_guid.len != sizeof(WVT_GUID_467_)) return fail(E_ASN1_CORRUPT);
    SPC_SIGINFO_ v{};
    if (!wvt_decode_int32(t_ver, v.dwSipVersion, err)) return fail(err);
    memcpy(&v.gSIPGuid, t_guid.v, sizeof(WVT_GUID_467_));
    DWORD *res[5] = { &v.dwReserved1, &v.dwReserved2, &v.dwReserved3, &v.dwReserved4, &v.dwReserved5 };
    for (int i = 0; i < 5; i++) {
        if (!r.expect(0x02, tr[i]) || !wvt_decode_int32(tr[i], *res[i], err)) return fail(err ? err : r.err);
    }
    if (r.more()) return fail(E_ASN1_CORRUPT);
    return wvt_fill_decoded(pvStructInfo, pcbStructInfo, [&](WvtPacker &pk) {
        SPC_SIGINFO_ *dst = pk.alloc<SPC_SIGINFO_>();
        if (dst) *dst = v;
    });
}

static WINAPI BOOL tt_WVTAsn1SpcSpAgencyInfoEncode(DWORD enc, const char *type, const void *pvStructInfo,
                                                   BYTE *pbEncoded, DWORD *pcbEncoded)
{
    (void)type;
    if (!pcbEncoded || !tt_mem_writable(pcbEncoded, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    if (!wvt_valid_enc(enc)) return fail(ERROR_FILE_NOT_FOUND_);
    if (!pvStructInfo || !tt_mem_readable(pvStructInfo, sizeof(SPC_SP_AGENCY_INFO_))) return fail(E_ACCESS_VIOLATION);
    SPC_SP_AGENCY_INFO_ v{};
    memcpy(&v, pvStructInfo, sizeof v);
    std::vector<BYTE> body;
    DWORD err = 0;
    bool has_err_sz = false;
    DWORD err_sz = 0;
    if (v.pPolicyInformation) {
        std::vector<BYTE> link_der;
        if (!wvt_encode_spc_link(v.pPolicyInformation, link_der, err, has_err_sz, err_sz)) {
            if (has_err_sz) *pcbEncoded = err_sz;
            return fail(err);
        }
        if (!wvt_try_der_put(body, 0xA0, link_der, err)) return fail(err);
    }
    if (v.pwszPolicyDisplayText) {
        std::vector<BYTE> txt;
        if (!wvt_encode_bmp_tagged(0x80, v.pwszPolicyDisplayText, txt, err)) return fail(err);
        if (!wvt_try_der_put(body, 0xA1, txt, err)) return fail(err);
    }
    if (v.pLogoImage) {
        if (!tt_mem_readable(v.pLogoImage, sizeof(SPC_IMAGE_))) return fail(E_ACCESS_VIOLATION);
        SPC_IMAGE_ img{};
        memcpy(&img, v.pLogoImage, sizeof img);
        std::vector<BYTE> img_body;
        if (img.pImageLink) {
            std::vector<BYTE> il_der;
            if (!wvt_encode_spc_link(img.pImageLink, il_der, err, has_err_sz, err_sz)) {
                if (has_err_sz) *pcbEncoded = err_sz;
                return fail(err);
            }
            if (!wvt_try_der_put(img_body, 0xA0, il_der, err)) return fail(err);
        }
        const struct { BYTE tag; BLOB blob; } img_blobs[4] = {
            { 0x81, img.Bitmap }, { 0x82, img.Metafile },
            { 0x83, img.EnhancedMetafile }, { 0x84, img.GifFile }
        };
        for (const auto &ib : img_blobs) {
            if (ib.blob.cbData > 0) {
                if (!ib.blob.pbData || !tt_mem_readable(ib.blob.pbData, ib.blob.cbData)) return fail(E_ACCESS_VIOLATION);
                if (!wvt_try_der_put_guest(img_body, ib.tag, ib.blob.pbData, ib.blob.cbData, err)) return fail(err);
            }
        }
        if (!wvt_try_der_put(body, 0xA2, img_body, err)) return fail(err);
    }
    if (v.pLogoLink) {
        std::vector<BYTE> link_der;
        if (!wvt_encode_spc_link(v.pLogoLink, link_der, err, has_err_sz, err_sz)) {
            if (has_err_sz) *pcbEncoded = err_sz;
            return fail(err);
        }
        if (!wvt_try_der_put(body, 0xA3, link_der, err)) return fail(err);
    }
    return wvt_try_der_wrap_put(0x30, body, pbEncoded, pcbEncoded);
}

static WINAPI BOOL tt_WVTAsn1SpcSpAgencyInfoDecode(DWORD enc, const char *type, const BYTE *pbEncoded, DWORD cbEncoded,
                                                   DWORD dwFlags, void *pvStructInfo, DWORD *pcbStructInfo)
{
    (void)type;
    tt::TryBuf snap;
    const BYTE *src = nullptr;
    if (!wvt_prepare_decode_input(enc, pbEncoded, cbEncoded, dwFlags, pcbStructInfo, snap, src)) return FALSE;
    tlv seq, t_pol, t_disp, t_img, t_logo;
    DWORD err = 0;
    if (src[0] != 0x30) return fail(E_ASN1_BADTAG);
    if (!wvt_der_read(src, cbEncoded, seq, &err)) return fail(err);
    WvtDerReader r(seq.v, seq.len);

    bool has_pol = false, has_disp = false, has_img = false, has_img_link = false, has_logo = false;
    DecodedSpcLink pol_dl, img_link_dl, logo_dl;
    tt::TryBuf disp_w;
    struct ImgSlice { const BYTE *ptr = nullptr; size_t len = 0; } img_slices[4];

    if (r.opt(0xA0, t_pol)) {
        if (!wvt_decode_spc_link(t_pol.v, t_pol.len, true, pol_dl, err)) return fail(err);
        has_pol = true;
    } else if (r.err) {
        return fail(r.err);
    }
    if (r.opt(0xA1, t_disp)) {
        if (!wvt_decode_spc_string(t_disp.v, t_disp.len, disp_w, err)) return fail(err);
        has_disp = true;
    } else if (r.err) {
        return fail(r.err);
    }
    if (r.opt(0xA2, t_img)) {
        has_img = true;
        WvtDerReader ir(t_img.v, t_img.len);
        tlv ti;
        if (ir.opt(0xA0, ti)) {
            if (!wvt_decode_spc_link(ti.v, ti.len, true, img_link_dl, err)) return fail(err);
            has_img_link = true;
        } else if (ir.err) {
            return fail(ir.err);
        }
        static const BYTE img_tags[4] = { 0x81, 0x82, 0x83, 0x84 };
        for (int k = 0; k < 4; k++) {
            if (ir.opt(img_tags[k], ti)) {
                img_slices[k].ptr = ti.v;
                img_slices[k].len = ti.len;
            } else if (ir.err) {
                return fail(ir.err);
            }
        }
        if (ir.more()) return fail(E_ASN1_CORRUPT);
    } else if (r.err) {
        return fail(r.err);
    }
    if (r.opt(0xA3, t_logo)) {
        if (!wvt_decode_spc_link(t_logo.v, t_logo.len, true, logo_dl, err)) return fail(err);
        has_logo = true;
    } else if (r.err) {
        return fail(r.err);
    }
    if (r.more()) return fail(E_ASN1_CORRUPT);

    return wvt_fill_decoded(pvStructInfo, pcbStructInfo, [&](WvtPacker &pk) {
        SPC_SP_AGENCY_INFO_ *dst = pk.alloc<SPC_SP_AGENCY_INFO_>();
        SPC_LINK_ *p_pol = nullptr, *p_logo = nullptr;
        SPC_IMAGE_ *p_img = nullptr;
        if (has_pol) {
            p_pol = pk.alloc<SPC_LINK_>();
            wvt_pack_spc_link(pk, p_pol, pol_dl, dwFlags);
        }
        WCHAR *p_disp = has_disp ? pk.wstr(disp_w) : nullptr;
        if (has_img) {
            p_img = pk.alloc<SPC_IMAGE_>();
            SPC_LINK_ *p_il = nullptr;
            if (has_img_link) {
                p_il = pk.alloc<SPC_LINK_>();
                wvt_pack_spc_link(pk, p_il, img_link_dl, dwFlags);
            }
            BYTE *bs[4] = {};
            for (int k = 0; k < 4; k++) {
                if (img_slices[k].len > 0)
                    bs[k] = (dwFlags & 1u /* CRYPT_DECODE_NOCOPY_FLAG */)
                                ? (BYTE *)img_slices[k].ptr
                                : pk.bytes(img_slices[k].ptr, img_slices[k].len);
            }
            if (p_img) {
                memset(p_img, 0, sizeof *p_img);
                p_img->pImageLink = p_il;
                p_img->Bitmap = { (DWORD)img_slices[0].len, bs[0] };
                p_img->Metafile = { (DWORD)img_slices[1].len, bs[1] };
                p_img->EnhancedMetafile = { (DWORD)img_slices[2].len, bs[2] };
                p_img->GifFile = { (DWORD)img_slices[3].len, bs[3] };
            }
        }
        if (has_logo) {
            p_logo = pk.alloc<SPC_LINK_>();
            wvt_pack_spc_link(pk, p_logo, logo_dl, dwFlags);
        }
        if (dst) {
            dst->pPolicyInformation = p_pol;
            dst->pwszPolicyDisplayText = p_disp;
            dst->pLogoImage = p_img;
            dst->pLogoLink = p_logo;
        }
    });
}

static WINAPI BOOL tt_WVTAsn1SpcStatementTypeEncode(DWORD enc, const char *type, const void *pvStructInfo,
                                                   BYTE *pbEncoded, DWORD *pcbEncoded)
{
    (void)type;
    if (!pcbEncoded || !tt_mem_writable(pcbEncoded, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    if (!wvt_valid_enc(enc)) return fail(ERROR_FILE_NOT_FOUND_);
    if (!pvStructInfo || !tt_mem_readable(pvStructInfo, sizeof(SPC_STATEMENT_TYPE_))) return fail(E_ACCESS_VIOLATION);
    SPC_STATEMENT_TYPE_ v{};
    memcpy(&v, pvStructInfo, sizeof v);
    size_t ptr_bytes = 0;
    if (v.cKeyPurposeId > 0 && (!v.rgpszQuotedPurposeId ||
                                !tt::checked_mul((size_t)v.cKeyPurposeId, sizeof(char *), &ptr_bytes) ||
                                !tt_mem_readable(v.rgpszQuotedPurposeId, ptr_bytes)))
        return fail(E_ACCESS_VIOLATION);
    std::vector<BYTE> body;
    DWORD err = 0;
    for (DWORD i = 0; i < v.cKeyPurposeId; i++) {
        char *oid = nullptr;
        if (!tt_peek_copy(&oid, &v.rgpszQuotedPurposeId[i], sizeof oid)) return fail(E_ACCESS_VIOLATION);
        char c0 = 0;
        if (!oid || !tt_peek_copy(&c0, oid, 1) || !c0) return fail(ERROR_INVALID_PARAMETER);
        if (!wvt_encode_oid(oid, body, err)) return fail(err);
    }
    return wvt_try_der_wrap_put(0x30, body, pbEncoded, pcbEncoded);
}

static WINAPI BOOL tt_WVTAsn1SpcStatementTypeDecode(DWORD enc, const char *type, const BYTE *pbEncoded, DWORD cbEncoded,
                                                   DWORD dwFlags, void *pvStructInfo, DWORD *pcbStructInfo)
{
    (void)type;
    tt::TryBuf snap;
    const BYTE *src = nullptr;
    if (!wvt_prepare_decode_input(enc, pbEncoded, cbEncoded, dwFlags, pcbStructInfo, snap, src)) return FALSE;
    tlv seq;
    DWORD err = 0;
    if (src[0] != 0x30) return fail(E_ASN1_BADTAG);
    if (!wvt_der_read(src, cbEncoded, seq, &err)) return fail(err);
    std::vector<std::string> oids;
    WvtDerReader r(seq.v, seq.len);
    while (r.more()) {
        tlv item;
        if (!r.next(item)) return fail(r.err);
        if (item.tag != 0x06) return fail(E_ASN1_BADTAG);
        std::string oid_str;
        if (!wvt_decode_oid(item.v, item.len, oid_str, err)) return fail(err);
        oids.push_back(std::move(oid_str));
    }
    return wvt_fill_decoded(pvStructInfo, pcbStructInfo, [&](WvtPacker &pk) {
        SPC_STATEMENT_TYPE_ *dst = pk.alloc<SPC_STATEMENT_TYPE_>();
        char **arr = oids.empty() ? nullptr : pk.alloc<char *>(oids.size());
        for (size_t i = 0; i < oids.size(); i++) {
            char *s = (char *)pk.bytes((const BYTE *)oids[i].c_str(), oids[i].size() + 1);
            if (arr) arr[i] = s;
        }
        if (dst) { dst->cKeyPurposeId = (DWORD)oids.size(); dst->rgpszQuotedPurposeId = arr; }
    });
}

struct WVT_ALG_ID_467_ {
    char         *pszObjId;
    WVT_BLOB_467_ Parameters;
};

struct SEALING_SIGNATURE_ATTRIBUTE_ {
    ULONG           version;
    ULONG           signerIndex;
    WVT_ALG_ID_467_ signatureAlgorithm;
    WVT_BLOB_467_   encryptedDigest;
};

struct SEALING_TIMESTAMP_ATTRIBUTE_ {
    ULONG         version;
    ULONG         signerIndex;
    WVT_BLOB_467_ sealTimeStampToken;
};

#ifdef __x86_64__
static_assert(sizeof(SEALING_SIGNATURE_ATTRIBUTE_) == 48, "SEALING_SIGNATURE_ATTRIBUTE x64 size");
static_assert(sizeof(SEALING_TIMESTAMP_ATTRIBUTE_) == 24, "SEALING_TIMESTAMP_ATTRIBUTE x64 size");
#else
static_assert(sizeof(SEALING_SIGNATURE_ATTRIBUTE_) == 28, "SEALING_SIGNATURE_ATTRIBUTE i386 size");
static_assert(sizeof(SEALING_TIMESTAMP_ATTRIBUTE_) == 16, "SEALING_TIMESTAMP_ATTRIBUTE i386 size");
#endif

static WINAPI BOOL tt_WVTAsn1SealingSignatureAttributeEncode(DWORD enc, const char *type, const void *pvStructInfo,
                                                             BYTE *pbEncoded, DWORD *pcbEncoded)
{
    (void)type;
    if (!pcbEncoded || !tt_mem_writable(pcbEncoded, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    if (!wvt_valid_enc(enc)) return fail(ERROR_FILE_NOT_FOUND_);
    if (!pvStructInfo || !tt_mem_readable(pvStructInfo, sizeof(SEALING_SIGNATURE_ATTRIBUTE_)))
        return fail(E_ACCESS_VIOLATION);
    SEALING_SIGNATURE_ATTRIBUTE_ v{};
    memcpy(&v, pvStructInfo, sizeof v);
    if (v.signatureAlgorithm.Parameters.cbData > 0 &&
        (!v.signatureAlgorithm.Parameters.pbData ||
         !tt_mem_readable(v.signatureAlgorithm.Parameters.pbData, v.signatureAlgorithm.Parameters.cbData)))
        return fail(E_ACCESS_VIOLATION);
    if (v.encryptedDigest.cbData > 0 &&
        (!v.encryptedDigest.pbData || !tt_mem_readable(v.encryptedDigest.pbData, v.encryptedDigest.cbData)))
        return fail(E_ACCESS_VIOLATION);

    std::vector<BYTE> alg_body;
    DWORD err = 0;
    if (!wvt_encode_oid(v.signatureAlgorithm.pszObjId, alg_body, err)) return fail(err);
    if (v.signatureAlgorithm.Parameters.cbData > 0 &&
        !wvt_try_append_guest(alg_body, v.signatureAlgorithm.Parameters.pbData,
                              v.signatureAlgorithm.Parameters.cbData, err))
        return fail(err);

    std::vector<BYTE> body;
    append(body, der_int((int32_t)v.version));
    append(body, der_int((int32_t)v.signerIndex));
    if (!wvt_try_der_put(body, 0x30, alg_body, err)) return fail(err);
    if (!wvt_try_der_put_guest(body, 0x04, v.encryptedDigest.pbData, v.encryptedDigest.cbData, err)) return fail(err);
    return wvt_try_der_wrap_put(0x30, body, pbEncoded, pcbEncoded);
}

static WINAPI BOOL tt_WVTAsn1SealingSignatureAttributeDecode(DWORD enc, const char *type, const BYTE *pbEncoded, DWORD cbEncoded,
                                                             DWORD dwFlags, void *pvStructInfo, DWORD *pcbStructInfo)
{
    (void)type;
    tt::TryBuf snap;
    const BYTE *src = nullptr;
    if (!wvt_prepare_decode_input(enc, pbEncoded, cbEncoded, dwFlags, pcbStructInfo, snap, src)) return FALSE;
    tlv seq, t_ver, t_idx, t_alg, t_dig;
    DWORD err = 0;
    if (src[0] != 0x30) return fail(E_ASN1_BADTAG);
    if (!wvt_der_read(src, cbEncoded, seq, &err)) return fail(err);
    WvtDerReader r(seq.v, seq.len);
    if (!r.expect(0x02, t_ver) || !r.expect(0x02, t_idx) || !r.expect(0x30, t_alg) || !r.expect(0x04, t_dig))
        return fail(r.err);
    if (r.more()) return fail(E_ASN1_CORRUPT);
    DWORD ver = 0, idx = 0;
    if (!wvt_decode_int32(t_ver, ver, err) || !wvt_decode_int32(t_idx, idx, err)) return fail(err);

    WvtDerReader ar(t_alg.v, t_alg.len);
    tlv t_oid;
    if (!ar.expect(0x06, t_oid)) return fail(ar.err);
    std::string oid_str;
    if (!wvt_decode_oid(t_oid.v, t_oid.len, oid_str, err)) return fail(err);
    const BYTE *params_ptr = nullptr;
    size_t params_len = 0;
    if (ar.more()) {
        tlv t_prm;
        if (!ar.next(t_prm)) return fail(ar.err);
        if (ar.more()) return fail(E_ASN1_CORRUPT);
        params_ptr = t_prm.start;
        params_len = t_prm.total;
    }

    return wvt_fill_decoded(pvStructInfo, pcbStructInfo, [&](WvtPacker &pk) {
        SEALING_SIGNATURE_ATTRIBUTE_ *dst = pk.alloc<SEALING_SIGNATURE_ATTRIBUTE_>();
        char *oid_p = (char *)pk.bytes((const BYTE *)oid_str.c_str(), oid_str.size() + 1);
        BYTE *prm_p = params_len ? pk.bytes(params_ptr, params_len) : nullptr;
        BYTE *dig_p = t_dig.len ? pk.bytes(t_dig.v, t_dig.len) : nullptr;
        if (dst) {
            dst->version = ver;
            dst->signerIndex = idx;
            dst->signatureAlgorithm.pszObjId = oid_p;
            dst->signatureAlgorithm.Parameters.cbData = (DWORD)params_len;
            dst->signatureAlgorithm.Parameters.pbData = prm_p;
            dst->encryptedDigest.cbData = (DWORD)t_dig.len;
            dst->encryptedDigest.pbData = dig_p;
        }
    });
}

static WINAPI BOOL tt_WVTAsn1SealingTimestampAttributeEncode(DWORD enc, const char *type, const void *pvStructInfo,
                                                             BYTE *pbEncoded, DWORD *pcbEncoded)
{
    (void)type;
    if (!pcbEncoded || !tt_mem_writable(pcbEncoded, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    if (!wvt_valid_enc(enc)) return fail(ERROR_FILE_NOT_FOUND_);
    if (!pvStructInfo || !tt_mem_readable(pvStructInfo, sizeof(SEALING_TIMESTAMP_ATTRIBUTE_)))
        return fail(E_ACCESS_VIOLATION);
    SEALING_TIMESTAMP_ATTRIBUTE_ v{};
    memcpy(&v, pvStructInfo, sizeof v);
    if (v.sealTimeStampToken.cbData > 0 &&
        (!v.sealTimeStampToken.pbData || !tt_mem_readable(v.sealTimeStampToken.pbData, v.sealTimeStampToken.cbData)))
        return fail(E_ACCESS_VIOLATION);

    std::vector<BYTE> body;
    DWORD err = 0;
    append(body, der_int((int32_t)v.version));
    append(body, der_int((int32_t)v.signerIndex));
    if (!wvt_try_der_put_guest(body, 0x04, v.sealTimeStampToken.pbData, v.sealTimeStampToken.cbData, err))
        return fail(err);
    return wvt_try_der_wrap_put(0x30, body, pbEncoded, pcbEncoded);
}

static WINAPI BOOL tt_WVTAsn1SealingTimestampAttributeDecode(DWORD enc, const char *type, const BYTE *pbEncoded, DWORD cbEncoded,
                                                             DWORD dwFlags, void *pvStructInfo, DWORD *pcbStructInfo)
{
    (void)type;
    tt::TryBuf snap;
    const BYTE *src = nullptr;
    if (!wvt_prepare_decode_input(enc, pbEncoded, cbEncoded, dwFlags, pcbStructInfo, snap, src)) return FALSE;
    tlv seq, t_ver, t_idx, t_tok;
    DWORD err = 0;
    if (src[0] != 0x30) return fail(E_ASN1_BADTAG);
    if (!wvt_der_read(src, cbEncoded, seq, &err)) return fail(err);
    WvtDerReader r(seq.v, seq.len);
    if (!r.expect(0x02, t_ver) || !r.expect(0x02, t_idx) || !r.expect(0x04, t_tok)) return fail(r.err);
    if (r.more()) return fail(E_ASN1_CORRUPT);
    DWORD ver = 0, idx = 0;
    if (!wvt_decode_int32(t_ver, ver, err) || !wvt_decode_int32(t_idx, idx, err)) return fail(err);
    return wvt_fill_decoded(pvStructInfo, pcbStructInfo, [&](WvtPacker &pk) {
        SEALING_TIMESTAMP_ATTRIBUTE_ *dst = pk.alloc<SEALING_TIMESTAMP_ATTRIBUTE_>();
        BYTE *tok_p = t_tok.len ? pk.bytes(t_tok.v, t_tok.len) : nullptr;
        if (dst) {
            dst->version = ver;
            dst->signerIndex = idx;
            dst->sealTimeStampToken.cbData = (DWORD)t_tok.len;
            dst->sealTimeStampToken.pbData = tok_p;
        }
    });
}

/* ---- MsCat / Catalog / WTHelper / Trust / Authenticode & Code Integrity helpers ---- */

static WINAPI BOOL tt_MsCatConstructHashTag(DWORD cbDigest, BYTE *pbDigest, WCHAR **ppwszHashTag)
{
    if (!ppwszHashTag || !tt_mem_writable(ppwszHashTag, sizeof(WCHAR *))) return fail(ERROR_INVALID_PARAMETER);
    WCHAR *zptr = nullptr;
    if (!tt_poke_copy(ppwszHashTag, &zptr, sizeof zptr)) return fail(ERROR_INVALID_PARAMETER);
    if (!cbDigest || !pbDigest || !tt_mem_readable(pbDigest, cbDigest))
        return fail(ERROR_INVALID_PARAMETER);
    size_t chars = 0, out_bytes = 0;
    if (!tt::checked_mul((size_t)cbDigest, (size_t)2u, &chars) ||
        !tt::checked_add(chars, (size_t)1u, &chars) ||
        !tt::checked_mul(chars, sizeof(WCHAR), &out_bytes))
        return fail(ERROR_NOT_ENOUGH_MEMORY);
    WCHAR *out = (WCHAR *)tt_LocalAlloc(0x0040u /* LPTR */, out_bytes);
    if (!out) return fail(ERROR_NOT_ENOUGH_MEMORY);
    static const char hex[] = "0123456789ABCDEF";
    BYTE chunk[512];
    for (DWORD off = 0; off < cbDigest; ) {
        DWORD step = cbDigest - off;
        if (step > sizeof(chunk)) step = (DWORD)sizeof(chunk);
        if (!tt_peek_copy(chunk, pbDigest + off, step)) {
            tt_LocalFree(out);
            return fail(ERROR_INVALID_PARAMETER);
        }
        for (DWORD i = 0; i < step; i++) {
            size_t idx = ((size_t)off + i) * 2u;
            out[idx] = (WCHAR)hex[chunk[i] >> 4];
            out[idx + 1u] = (WCHAR)hex[chunk[i] & 0x0Fu];
        }
        off += step;
    }
    out[(size_t)cbDigest * 2u] = 0;
    if (!tt_poke_copy(ppwszHashTag, &out, sizeof out)) {
        tt_LocalFree(out);
        return fail(ERROR_INVALID_PARAMETER);
    }
    return TRUE;
}

static WINAPI void tt_MsCatFreeHashTag(WCHAR *pwszHashTag)
{
    if (!pwszHashTag) return;
    tt_LocalFree(pwszHashTag);
}

static WINAPI BOOL tt_CatalogCompactHashDatabase(const WCHAR *pwszDbPath, const WCHAR *pwszDbName,
                                                 const WCHAR *pwszTempPath, DWORD dwFlags)
{
    (void)dwFlags;
    std::u16string tmp;
    bool oom = false;
    if (pwszDbPath && !tt_peek_guest_wstr(pwszDbPath, tmp, false, &oom))
        return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
    if (pwszDbName && !tt_peek_guest_wstr(pwszDbName, tmp, false, &oom))
        return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
    if (pwszTempPath && !tt_peek_guest_wstr(pwszTempPath, tmp, false, &oom))
        return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
    return TRUE;
}

static WINAPI BOOL tt_WTHelperOpenKnownStores(void *pProvData)
{
    if (!pProvData || !tt_mem_readable(pProvData, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    return TRUE;
}

static WINAPI BOOL tt_WTHelperIsInRootStore(void *pProvData, const void *pCertContext)
{
    if (!pProvData || !tt_mem_readable(pProvData, sizeof(DWORD)) ||
        !pCertContext || !tt_mem_readable(pCertContext, sizeof(DWORD)))
        return fail(ERROR_INVALID_PARAMETER);
    return FALSE;
}

static WINAPI BOOL tt_WTHelperCheckCertUsage(const void *pCertContext, const char *pszRequestedOID)
{
    if (!pCertContext || !tt_mem_readable(pCertContext, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    std::string oid;
    bool oom = false;
    if (!pszRequestedOID || !tt_peek_guest_astr(pszRequestedOID, oid, false, &oom) || oid.empty())
        return fail(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
    return TRUE;
}

static WINAPI BOOL tt_WTHelperGetAgencyInfo(const void *pCertContext, DWORD *pcbAgencyInfo, void *pAgencyInfo)
{
    if (!pCertContext || !tt_mem_readable(pCertContext, sizeof(CERT_CONTEXT)) ||
        !pcbAgencyInfo || !tt_mem_writable(pcbAgencyInfo, sizeof(DWORD)))
        return fail(ERROR_INVALID_PARAMETER);
    DWORD have = *pcbAgencyInfo;
    if (pAgencyInfo && have > 0 && !tt_mem_writable(pAgencyInfo, have))
        return fail(ERROR_INVALID_PARAMETER);
    CERT_CONTEXT cc{};
    memcpy(&cc, pCertContext, sizeof(cc));
    if (!cc.pCertInfo || !tt_mem_readable(cc.pCertInfo, sizeof(CERT_INFO))) {
        *pcbAgencyInfo = 0;
        return FALSE;
    }
    CERT_INFO ci{};
    memcpy(&ci, cc.pCertInfo, sizeof(ci));
    if (ci.cExtension > 0 && ci.rgExtension) {
        size_t ext_bytes = 0;
        if (tt::checked_mul((size_t)ci.cExtension, sizeof(EXT), &ext_bytes) &&
            tt_mem_readable(ci.rgExtension, ext_bytes)) {
            for (DWORD i = 0; i < ci.cExtension; ++i) {
                EXT ext{};
                memcpy(&ext, &ci.rgExtension[i], sizeof(ext));
                std::string oid_s;
                if (ext.pszObjId && tt_peek_guest_astr(ext.pszObjId, oid_s) &&
                    oid_s == "1.3.6.1.4.1.311.2.1.10" &&
                    ext.Value.cbData > 0 && ext.Value.pbData) {
                    DWORD out_cb = pAgencyInfo ? have : 0;
                    if (!tt_WVTAsn1SpcSpAgencyInfoDecode(1 /* X509_ASN_ENCODING */, nullptr,
                                                        ext.Value.pbData, ext.Value.cbData,
                                                        0, pAgencyInfo, &out_cb)) {
                        if (tt_get_last_error() == ERROR_MORE_DATA) {
                            *pcbAgencyInfo = out_cb;
                            return fail(ERROR_INSUFFICIENT_BUFFER_);
                        }
                        return FALSE;
                    }
                    *pcbAgencyInfo = out_cb;
                    return pAgencyInfo ? TRUE : fail(ERROR_INSUFFICIENT_BUFFER_);
                }
            }
        }
    }
    *pcbAgencyInfo = 0;
    return FALSE;
}

static WINAPI const void *tt_WTHelperCertFindIssuerCertificate(const void *pChildContext, DWORD chStores,
                                                               void **pahStores, void *pftTime, DWORD dwEncoding,
                                                               DWORD *pdwConfidence, DWORD *pdwError)
{
    (void)pftTime; (void)dwEncoding;
    if (pdwConfidence && tt_mem_writable(pdwConfidence, sizeof(DWORD))) *pdwConfidence = 0;
    if (pdwError && tt_mem_writable(pdwError, sizeof(DWORD))) *pdwError = 0;
    if (!pChildContext || !tt_mem_readable(pChildContext, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    size_t sbytes = 0;
    if (chStores > 0 && (!pahStores || !tt::checked_mul((size_t)chStores, sizeof(void *), &sbytes) ||
                         !tt_mem_readable(pahStores, sbytes))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    typedef const void *(WINAPI *get_issuer_t)(void *, const void *, const void *, DWORD *);
    auto pGetIssuer = (get_issuer_t)WT_BUILTIN("crypt32", "CertGetIssuerCertificateFromStore");
    if (pGetIssuer) {
        for (DWORD i = 0; i < chStores; i++) {
            void *store = nullptr;
            memcpy(&store, &pahStores[i], sizeof store);
            if (!store) continue;
            DWORD flags = 0;
            const void *issuer = pGetIssuer(store, pChildContext, nullptr, &flags);
            if (issuer) return issuer;
        }
    }
    tt_set_last_error(0x80092004u /* CRYPT_E_NOT_FOUND */);
    return nullptr;
}

static WINAPI LONG tt_WTHelperGetFileHash(const WCHAR *pwszFilename, DWORD dwFlags, void *pvReserved,
                                         BYTE *pbFileHash, DWORD *pcbFileHash, DWORD *pHashAlgid)
{
    tt::KeepErrno keep_errno;
    (void)dwFlags; (void)pvReserved;
    if (!pwszFilename || !pcbFileHash || !tt_mem_writable(pcbFileHash, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    if (pHashAlgid && !tt_mem_writable(pHashAlgid, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    std::u16string fn_w;
    if (!tt_peek_guest_wstr(pwszFilename, fn_w) || fn_w.empty()) return ERROR_INVALID_PARAMETER;
    if (pbFileHash && *pcbFileHash > 0 && !tt_mem_writable(pbFileHash, *pcbFileHash)) return ERROR_INVALID_PARAMETER;

    typedef HANDLE (WINAPI *cfw_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    auto pCreateFileW = (cfw_t)WT_BUILTIN("kernel32", "CreateFileW");
    auto pCloseHandle = (ch_t)WT_BUILTIN("kernel32", "CloseHandle");
    if (!pCreateFileW || !pCloseHandle) return ERROR_NOT_SUPPORTED;
    HANDLE hf = pCreateFileW(reinterpret_cast<const WCHAR *>(fn_w.c_str()), 0x80000000u /* GENERIC_READ */, 7u /* FILE_SHARE_RWD */,
                             nullptr, 3u /* OPEN_EXISTING */, 0, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return (LONG)tt_get_last_error();

    void *hcat = nullptr;
    static const WCHAR alg_sha256[] = { 'S','H','A','2','5','6',0 };
    BOOL ok = tt_CryptCATAdminAcquireContext2(&hcat, nullptr, alg_sha256, nullptr, 0);
    LONG ret = ERROR_SUCCESS;
    if (ok && hcat) {
        if (!tt_CryptCATAdminCalcHashFromFileHandle2(hcat, hf, pcbFileHash, pbFileHash, 0))
            ret = (LONG)tt_get_last_error();
        else if (pHashAlgid)
            *pHashAlgid = 0x0000800Cu /* CALG_SHA_256 */;
        tt_CryptCATAdminReleaseContext(hcat, 0);
    } else {
        ret = (LONG)tt_get_last_error();
    }
    pCloseHandle(hf);
    return ret;
}

static BOOL is_chained_to_ms_impl(const void *pCertContext, void *hAdditionalStore, BOOL fCheckTestRoots)
{
    if (!pCertContext || !tt_mem_readable(pCertContext, sizeof(CERT_CONTEXT))) return fail(ERROR_INVALID_PARAMETER);
    struct CHAIN_PARA_ { DWORD cbSize; DWORD req_type; DWORD req_cnt; char **req_oids; };
    struct POLICY_PARA_ { DWORD cbSize; DWORD dwFlags; void *pvExtra; };
    struct POLICY_STATUS_ { DWORD cbSize; DWORD dwError; LONG lChainIndex; LONG lElementIndex; void *pvExtra; };
    typedef BOOL (WINAPI *get_chain_t)(void *, const void *, void *, void *, const void *, DWORD, void *, const void **);
    typedef BOOL (WINAPI *verify_pol_t)(const char *, const void *, const void *, void *);
    typedef void (WINAPI *free_chain_t)(const void *);
    auto pGetChain = (get_chain_t)WT_BUILTIN("crypt32", "CertGetCertificateChain");
    auto pVerifyPol = (verify_pol_t)WT_BUILTIN("crypt32", "CertVerifyCertificateChainPolicy");
    auto pFreeChain = (free_chain_t)WT_BUILTIN("crypt32", "CertFreeCertificateChain");
    if (!pGetChain || !pVerifyPol || !pFreeChain) return FALSE;
    CHAIN_PARA_ cp = {};
    cp.cbSize = sizeof(cp);
    const void *chain = nullptr;
    if (!pGetChain(nullptr, pCertContext, nullptr, hAdditionalStore, &cp, 0, nullptr, &chain) || !chain)
        return FALSE;
    POLICY_PARA_ pp = {};
    pp.cbSize = sizeof(pp);
    pp.dwFlags = fCheckTestRoots ? 0x10000u /* MICROSOFT_ROOT_CERT_CHAIN_POLICY_ENABLE_TEST_ROOT_FLAG */ : 0u;
    POLICY_STATUS_ ps = {};
    ps.cbSize = sizeof(ps);
    BOOL ok = pVerifyPol((const char *)(uintptr_t)7 /* CERT_CHAIN_POLICY_MICROSOFT_ROOT */, chain, &pp, &ps);
    pFreeChain(chain);
    if (ok && ps.dwError == 0) return TRUE;
    if (ps.dwError) tt_set_last_error(ps.dwError);
    return FALSE;
}

static WINAPI BOOL tt_WTHelperIsChainedToMicrosoft(const void *pCertContext, void *hSiblingStore, BOOL fCheckTestRoots)
{
    /* Win11 26100: requires non-NULL HCERTSTORE hSiblingStore as arg 2 (ERROR_INVALID_PARAMETER otherwise). */
    if (!pCertContext || !hSiblingStore) return fail(ERROR_INVALID_PARAMETER);
    return is_chained_to_ms_impl(pCertContext, hSiblingStore, fCheckTestRoots);
}

static WINAPI BOOL tt_WTHelperIsChainedToMicrosoftFromStateData(HANDLE hWVTStateData, BOOL fCheckTestRoots)
{
    if (!hWVTStateData) return fail(ERROR_INVALID_PARAMETER);
    typedef void *(WINAPI *prov_data_t)(HANDLE);
    typedef void *(WINAPI *get_sgnr_t)(void *, DWORD, BOOL, DWORD);
    typedef void *(WINAPI *get_cert_t)(void *, DWORD);
    auto pProvData = (prov_data_t)WT_BUILTIN("wintrust", "WTHelperProvDataFromStateData");
    auto pGetSgnr = (get_sgnr_t)WT_BUILTIN("wintrust", "WTHelperGetProvSignerFromChain");
    auto pGetCert = (get_cert_t)WT_BUILTIN("wintrust", "WTHelperGetProvCertFromChain");
    if (!pProvData || !pGetSgnr || !pGetCert) return FALSE;
    void *pd = pProvData(hWVTStateData);
    if (!pd) return fail(ERROR_INVALID_PARAMETER);
    void *hStore = nullptr;
    PROV_DATA pd_snap{};
    if (tt_peek_copy(&pd_snap, pd, sizeof(pd_snap)) && pd_snap.chStores > 0 && pd_snap.pahStores)
        tt_peek_copy(&hStore, pd_snap.pahStores, sizeof(hStore));
    void *sgnr = pGetSgnr(pd, 0, FALSE, 0);
    if (!sgnr) return FALSE;
    void *pcert_info = pGetCert(sgnr, 0);
    if (!pcert_info || !tt_mem_readable(pcert_info, sizeof(PROV_CERT))) return FALSE;
    PROV_CERT pc{};
    memcpy(&pc, pcert_info, sizeof(pc));
    if (!pc.pCert) return FALSE;
    return is_chained_to_ms_impl(pc.pCert, hStore, fCheckTestRoots);
}

static WINAPI BOOL tt_TrustDecode(void *pfnAlloc, DWORD dwEncoding, const char *lpszStructType,
                                  const BYTE *pbEncoded, DWORD cbEncoded, DWORD dwFlags,
                                  void **ppvStructInfo, DWORD *pcbStructInfo, DWORD dwReserved)
{
    (void)dwReserved;
    void *zptr = nullptr;
    DWORD zcb = 0;
    if (ppvStructInfo && !tt_poke_copy(ppvStructInfo, &zptr, sizeof zptr))
        return fail(ERROR_INVALID_PARAMETER);
    if (pcbStructInfo && !tt_poke_copy(pcbStructInfo, &zcb, sizeof zcb))
        return fail(ERROR_INVALID_PARAMETER);
    if (!pbEncoded || !cbEncoded || !tt_mem_readable(pbEncoded, cbEncoded)) return fail(ERROR_INVALID_PARAMETER);
    if (pfnAlloc && !tt_code_callable(pfnAlloc)) return fail(ERROR_INVALID_PARAMETER);
    typedef BOOL (WINAPI *dec_ex_t)(DWORD, const char *, const BYTE *, DWORD, DWORD, void *, void *, DWORD *);
    auto pDec = (dec_ex_t)WT_BUILTIN("crypt32", "CryptDecodeObjectEx");
    if (!pDec) return fail(ERROR_NOT_SUPPORTED);
    DWORD dec_flags = dwFlags & ~0x8000u /* strip CRYPT_DECODE_ALLOC_FLAG */;
    DWORD need = 0;
    if (!pDec(dwEncoding, lpszStructType, pbEncoded, cbEncoded, dec_flags, nullptr, nullptr, &need) || need == 0)
        return FALSE;
    if (!ppvStructInfo) {
        if (pcbStructInfo && !tt_poke_copy(pcbStructInfo, &need, sizeof need))
            return fail(ERROR_INVALID_PARAMETER);
        return TRUE;
    }
    void *buf = nullptr;
    if (pfnAlloc) {
        typedef void *(WINAPI *alloc_fn_t)(DWORD);
        tt::AppCall app;
        buf = ((alloc_fn_t)pfnAlloc)(need);
    } else {
        buf = tt_LocalAlloc(0x0040u /* LPTR */, need);
    }
    if (!buf) return fail(ERROR_NOT_ENOUGH_MEMORY);
    DWORD out_cb = need;
    if (!pDec(dwEncoding, lpszStructType, pbEncoded, cbEncoded, dec_flags, nullptr, buf, &out_cb)) {
        DWORD err = tt_get_last_error();
        if (!pfnAlloc) tt_LocalFree(buf);
        return fail(err);
    }
    if (pcbStructInfo && !tt_poke_copy(pcbStructInfo, &out_cb, sizeof out_cb)) {
        if (!pfnAlloc) tt_LocalFree(buf);
        return fail(ERROR_INVALID_PARAMETER);
    }
    if (!tt_poke_copy(ppvStructInfo, &buf, sizeof buf)) {
        if (pcbStructInfo) (void)tt_poke_copy(pcbStructInfo, &zcb, sizeof zcb);
        if (!pfnAlloc) tt_LocalFree(buf);
        return fail(ERROR_INVALID_PARAMETER);
    }
    return TRUE;
}

static WINAPI void tt_TrustFreeDecode(void *pfnFree, void *pvStructInfo)
{
    if (!pvStructInfo) return;
    if (pfnFree) {
        if (!tt_code_callable(pfnFree)) return;
        typedef void (WINAPI *free_fn_t)(void *);
        tt::AppCall app;
        ((free_fn_t)pfnFree)(pvStructInfo);
    } else {
        tt_LocalFree(pvStructInfo);
    }
}

static WINAPI BOOL tt_TrustOpenStores(void *hProv, DWORD *pdwStores, void **pahStores, DWORD dwFlags)
{
    (void)dwFlags;
    if (!pdwStores || !tt_mem_writable(pdwStores, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    DWORD cap = *pdwStores;
    if (pahStores && cap > 0) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)cap, sizeof(void *), &bytes) || !tt_mem_writable(pahStores, bytes))
            return fail(ERROR_INVALID_PARAMETER);
    }
    typedef void *(WINAPI *open_sys_t)(ULONG_PTR, const WCHAR *);
    typedef BOOL (WINAPI *close_st_t)(void *, DWORD);
    auto pOpenSys = (open_sys_t)WT_BUILTIN("crypt32", "CertOpenSystemStoreW");
    auto pCloseSt = (close_st_t)WT_BUILTIN("crypt32", "CertCloseStore");
    if (!pOpenSys || !pCloseSt) { *pdwStores = 0; return TRUE; }
    static const char16_t *const kStoreNames[] = { u"ROOT", u"TRUST", u"CA", u"MY" };
    void *opened[4] = {};
    DWORD count = 0;
    for (const char16_t *name : kStoreNames) {
        void *st = pOpenSys((ULONG_PTR)hProv, (const WCHAR *)name);
        if (st) opened[count++] = st;
    }
    *pdwStores = count;
    if (!pahStores) {
        for (DWORD i = 0; i < count; ++i) pCloseSt(opened[i], 0);
        return TRUE;
    }
    if (cap < count) {
        for (DWORD i = 0; i < count; ++i) pCloseSt(opened[i], 0);
        return fail(ERROR_INSUFFICIENT_BUFFER_);
    }
    for (DWORD i = 0; i < count; ++i) pahStores[i] = opened[i];
    return TRUE;
}

static WINAPI const void *tt_TrustFindIssuerCertificate(const void *pChildContext, DWORD dwEncoding, DWORD chStores,
                                                        void **pahStores, void *pftTime, DWORD *pdwConfidence,
                                                        DWORD *pdwError, DWORD dwFlags)
{
    (void)dwFlags;
    return tt_WTHelperCertFindIssuerCertificate(pChildContext, chStores, pahStores, pftTime, dwEncoding, pdwConfidence, pdwError);
}

static WINAPI DWORD tt_ComputeFirstPageHash(const WCHAR *alg_id, const WCHAR *filename, BYTE *hash_buf, DWORD hash_size)
{
    if (!filename || !alg_id) return 0;
    std::u16string alg_w;
    if (!tt_peek_guest_wstr(alg_id, alg_w)) return 0;

    const EVP_MD *md = nullptr;
    DWORD need = 0;
    if (alg_w == u"SHA1") {
        md = EVP_sha1();
        need = 20u;
    } else if (alg_w == u"SHA256") {
        md = EVP_sha256();
        need = 32u;
    } else {
        return 0;
    }

    /* Win11 26100 exact-size rule: NULL buf or cbHash != expected_len returns expected_len
     * immediately without probing/opening filename or modifying LastError. */
    if (!hash_buf || hash_size != need) return need;

    std::u16string fn_w;
    if (!tt_mem_writable(hash_buf, need) || !tt_peek_guest_wstr(filename, fn_w) || fn_w.empty())
        return 0;

    typedef HANDLE (WINAPI *cfw_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    auto pCreateFileW = (cfw_t)WT_BUILTIN("kernel32", "CreateFileW");
    auto pCloseHandle = (ch_t)WT_BUILTIN("kernel32", "CloseHandle");
    if (!pCreateFileW || !pCloseHandle) {
        tt_set_last_error(ERROR_NOT_SUPPORTED_);
        return 0;
    }

    tt::KeepErrno keep_errno;
    HANDLE hf = pCreateFileW(reinterpret_cast<const WCHAR *>(fn_w.c_str()), 0x80000000u /* GENERIC_READ */, 7u /* FILE_SHARE_RWD */,
                             nullptr, 3u /* OPEN_EXISTING */, 0, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return 0;

    /* Heap-allocated 4 KiB page buffer keeps guest stack frame small (< 4 KiB). */
    std::vector<BYTE> page(4096u, 0);
    DWORD got = 0;
    BOOL rok = tt_file_read_host(hf, page.data(), 4096u, &got, nullptr);
    pCloseHandle(hf);
    if (!rok) return 0;

    tt_pe_view pv{};
    if (got < 64 || !tt_pe_parse(page.data(), got, &pv, false)) {
        tt_set_last_error(ERROR_INVALID_DATA_);
        return 0;
    }

    /* Authenticode PE first-page hash: hash header bytes up to min(SizeOfHeaders, 4096),
     * omitting the 4-byte CheckSum and 8-byte Certificate Table directory entry. */
    DWORD sz_hdrs = (pv.opt_off + 64 <= got) ? tt_pe_rd32(page.data() + pv.opt_off + 60) : got;
    size_t hdr_end = std::min<size_t>(std::min<size_t>(sz_hdrs ? sz_hdrs : got, got), 4096u);
    size_t csum_off = pv.opt_off + 64u;
    size_t cert_off = pv.dirs_off + 4u * 8u;
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    if (!mctx) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    bool ok = EVP_DigestInit_ex(mctx, md, nullptr) == 1;
    size_t pos = 0, fed = 0;
    auto feed_bytes = [&](const BYTE *src, size_t len) {
        if (ok && len > 0) {
            ok = EVP_DigestUpdate(mctx, src, len) == 1;
            fed += len;
        }
    };
    auto feed_skip = [&](size_t skip_off, size_t skip_len) {
        if (ok && skip_off >= pos && skip_off < hdr_end) {
            feed_bytes(page.data() + pos, skip_off - pos);
            pos = std::min(hdr_end, skip_off + skip_len);
        }
    };
    if (csum_off + 4u <= hdr_end) feed_skip(csum_off, 4u);
    if (pv.num_dirs > 4u && cert_off + 8u <= hdr_end) feed_skip(cert_off, 8u);
    if (ok && pos < hdr_end) feed_bytes(page.data() + pos, hdr_end - pos);
    /* Authenticode PE page-0 hash zero-pads header bytes to a 4096-byte page boundary. */
    if (ok && fed < 4096u) {
        BYTE zeros[256] = {};
        size_t rem = 4096u - fed;
        while (ok && rem > 0) {
            size_t chunk = std::min(rem, sizeof(zeros));
            ok = EVP_DigestUpdate(mctx, zeros, chunk) == 1;
            rem -= chunk;
        }
    }
    unsigned int out_len = 0;
    if (ok) ok = EVP_DigestFinal_ex(mctx, hash_buf, &out_len) == 1;
    EVP_MD_CTX_free(mctx);
    if (!ok || out_len != need) {
        tt_set_last_error(ERROR_INVALID_DATA_);
        return 0;
    }
    tt_set_last_error(0);
    return need;
}

static WINAPI DWORD tt_GetAuthenticodeSha256Hash(HANDLE hFile, BYTE *pbHash, DWORD *pcbHash)
{
    if (!hFile || hFile == INVALID_HANDLE_VALUE || !pcbHash || !tt_mem_writable(pcbHash, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    if (!pbHash || *pcbHash < 32u) {
        *pcbHash = 32u;
        return ERROR_INSUFFICIENT_BUFFER;
    }
    if (!tt_mem_writable(pbHash, 32u)) return ERROR_INVALID_PARAMETER;
    void *hcat = nullptr;
    static const WCHAR alg_sha256[] = { 'S','H','A','2','5','6',0 };
    if (!tt_CryptCATAdminAcquireContext2(&hcat, nullptr, alg_sha256, nullptr, 0) || !hcat)
        return tt_get_last_error();
    DWORD ret = ERROR_SUCCESS;
    if (!tt_CryptCATAdminCalcHashFromFileHandle2(hcat, hFile, pcbHash, pbHash, 0))
        ret = tt_get_last_error();
    tt_CryptCATAdminReleaseContext(hcat, 0);
    return ret;
}

static WINAPI WVT_HRESULT_ tt_WTGetSignatureInfo(const WCHAR *pszFile, HANDLE hFile, DWORD sigInfoFlags,
                                                 void *psiginfo, void **ppCertContext, HANDLE *phStateData)
{
    (void)hFile; (void)sigInfoFlags;
    if (ppCertContext) {
        if (!tt_mem_writable(ppCertContext, sizeof(void *))) return WVT_E_POINTER_;
        *ppCertContext = nullptr;
    }
    if (phStateData) {
        if (!tt_mem_writable(phStateData, sizeof(HANDLE))) return WVT_E_POINTER_;
        *phStateData = nullptr;
    }
    if (!psiginfo || !tt_mem_writable(psiginfo, sizeof(DWORD))) return WVT_E_INVALIDARG_;
    if (pszFile) {
        std::u16string tmp;
        bool oom = false;
        if (!tt_peek_guest_wstr(pszFile, tmp, false, &oom))
            return oom ? (WVT_HRESULT_)0x8007000Eu : WVT_E_INVALIDARG_;
    }
    return (WVT_HRESULT_)0x800B0100u /* TRUST_E_NOSIGNATURE */;
}

static WINAPI WVT_HRESULT_ tt_WTGetBioSignatureInfo(const WCHAR *pszFile, HANDLE hFile, DWORD sigInfoFlags,
                                                    void *psiginfo, void **ppCertContext, HANDLE *phStateData)
{
    return tt_WTGetSignatureInfo(pszFile, hFile, sigInfoFlags, psiginfo, ppCertContext, phStateData);
}

static WINAPI WVT_HRESULT_ tt_WTGetPluginSignatureInfo(const WCHAR *pszFile, HANDLE hFile, DWORD sigInfoFlags,
                                                       void *psiginfo, void **ppCertContext, HANDLE *phStateData)
{
    return tt_WTGetSignatureInfo(pszFile, hFile, sigInfoFlags, psiginfo, ppCertContext, phStateData);
}

static WINAPI WVT_HRESULT_ tt_WTValidateBioSignaturePolicy(void *pProvData, DWORD dwFlags)
{
    (void)dwFlags;
    if (!pProvData || !tt_mem_readable(pProvData, sizeof(DWORD))) return WVT_E_INVALIDARG_;
    return (WVT_HRESULT_)0x800B0100u /* TRUST_E_NOSIGNATURE */;
}

static WINAPI LONG tt_ConfigCiFinalPolicy(void *pProvData)
{
    if (!pProvData || !tt_mem_readable(pProvData, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_ConfigCiPackageFamilyNameCheck(void *pProvData, const WCHAR *pwszPfn, DWORD dwFlags)
{
    (void)dwFlags;
    if (!pProvData || !tt_mem_readable(pProvData, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    std::u16string pfn_w;
    if (pwszPfn && !tt_peek_guest_wstr(pwszPfn, pfn_w)) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

static WINAPI WVT_HRESULT_ tt_SrpCheckSmartlockerEAandProcessToken(HANDLE hFile, HANDLE hToken, DWORD *pdwFlags)
{
    (void)hFile; (void)hToken;
    if (pdwFlags) {
        if (!tt_mem_writable(pdwFlags, sizeof(DWORD))) return WVT_E_POINTER_;
        *pdwFlags = 0;
    }
    return WVT_S_OK_;
}

static WINAPI WVT_HRESULT_ tt_WTIsFirstConfigCiResultPreferred(DWORD hr1, DWORD hr2, BOOL *pfPreferred)
{
    (void)hr2;
    if (!pfPreferred || !tt_mem_writable(pfPreferred, sizeof(BOOL))) return WVT_E_INVALIDARG_;
    *pfPreferred = (hr1 == 0) ? TRUE : FALSE;
    return WVT_S_OK_;
}

static WINAPI WVT_HRESULT_ tt_WTLogConfigCiScriptEvent(const void *pEvent, DWORD dwFlags, const WCHAR *pwszPath,
                                                       DWORD hrResult, void *pvReserved)
{
    (void)pEvent; (void)dwFlags; (void)hrResult; (void)pvReserved;
    if (pwszPath) {
        std::u16string tmp;
        bool oom = false;
        if (!tt_peek_guest_wstr(pwszPath, tmp, false, &oom))
            return oom ? (WVT_HRESULT_)0x8007000Eu : WVT_E_INVALIDARG_;
    }
    return WVT_S_OK_;
}

static WINAPI WVT_HRESULT_ tt_WTLogConfigCiSignerEvent(const void *pEvent, DWORD dwFlags, const WCHAR *pwszSigner,
                                                       DWORD hrResult)
{
    (void)pEvent; (void)dwFlags; (void)hrResult;
    if (pwszSigner) {
        std::u16string tmp;
        bool oom = false;
        if (!tt_peek_guest_wstr(pwszSigner, tmp, false, &oom))
            return oom ? (WVT_HRESULT_)0x8007000Eu : WVT_E_INVALIDARG_;
    }
    return WVT_S_OK_;
}

static WINAPI BOOL tt_CryptCATAdminCalcHashFromFileHandle3(void *h, HANDLE file, DWORD *len, BYTE *out, DWORD flags)
{
    return tt_CryptCATAdminCalcHashFromFileHandle2(h, file, len, out, flags);
}

static WINAPI WVT_HRESULT_ tt_DllRegisterServer(void) { return WVT_S_OK_; }
static WINAPI WVT_HRESULT_ tt_DllUnregisterServer(void) { return WVT_S_OK_; }

static WINAPI WVT_HRESULT_ tt_SetMessageDigestInfo(void *pProvData, const BYTE *pbDigest, DWORD cbDigest)
{
    if (!pProvData || !tt_mem_readable(pProvData, sizeof(DWORD))) return WVT_E_INVALIDARG_;
    if (cbDigest && (!pbDigest || !tt_mem_readable(pbDigest, cbDigest))) return WVT_E_INVALIDARG_;
    return WVT_S_OK_;
}

static WINAPI void tt_WTConfigCiFreePrivateData(void *pPrivateData)
{
    (void)pPrivateData;
}

static WINAPI BOOL tt_WTConvertCertCtxToChainInfo(const void *pCert, void *pChainInfo, DWORD dwFlags)
{
    if (!pCert || !tt_mem_readable(pCert, sizeof(CERT_CONTEXT)) ||
        !pChainInfo || !tt_mem_writable(pChainInfo, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    struct CHAIN_PARA_ { DWORD cbSize; DWORD req_type; DWORD req_cnt; char **req_oids; };
    typedef BOOL (WINAPI *get_chain_t)(void *, const void *, void *, void *, const void *, DWORD, void *, const void **);
    typedef void (WINAPI *free_chain_t)(const void *);
    typedef const CERT_CONTEXT *(WINAPI *dup_cert_t)(const CERT_CONTEXT *);
    auto pGetChain = (get_chain_t)WT_BUILTIN("crypt32", "CertGetCertificateChain");
    auto pFreeChain = (free_chain_t)WT_BUILTIN("crypt32", "CertFreeCertificateChain");
    auto pDupCert = (dup_cert_t)WT_BUILTIN("crypt32", "CertDuplicateCertificateContext");
    if (!pGetChain || !pFreeChain) {
        tt_set_last_error(ERROR_NOT_SUPPORTED_);
        return FALSE;
    }
    CHAIN_PARA_ cp = {};
    cp.cbSize = sizeof(cp);
    const void *chain = nullptr;
    if (!pGetChain(nullptr, pCert, nullptr, nullptr, &cp, dwFlags, nullptr, &chain) || !chain)
        return FALSE;

    DWORD first_dw = 0;
    memcpy(&first_dw, pChainInfo, sizeof(first_dw));
    if (first_dw == sizeof(PROV_CERT) && tt_mem_writable(pChainInfo, sizeof(PROV_CERT))) {
        PROV_CERT pc = {};
        pc.cbStruct = sizeof(PROV_CERT);
        pc.pCert = pDupCert ? pDupCert((const CERT_CONTEXT *)pCert) : (const CERT_CONTEXT *)pCert;
        pc.fSelfSigned = tt_WTHelperCertIsSelfSigned(1 /* X509_ASN_ENCODING */, ((const CERT_CONTEXT *)pCert)->pCertInfo);
        pc.dwConfidence = 0x01111000u; /* CERT_CONFIDENCE_SIG | TIME | TIMENEST | HYGIENE */
        memcpy(pChainInfo, &pc, sizeof(pc));
        pFreeChain(chain);
        return TRUE;
    }
    if (!tt_mem_writable(pChainInfo, sizeof(void *))) {
        pFreeChain(chain);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    memcpy(pChainInfo, &chain, sizeof(chain));
    return TRUE;
}

static WINAPI WVT_HRESULT_ tt_WTLogConfigCiScriptEvent2(const void *pEvent, DWORD dwFlags, const WCHAR *pwszPath,
                                                        DWORD hrResult, void *pvReserved, void *a6, void *a7)
{
    (void)a6; (void)a7;
    return tt_WTLogConfigCiScriptEvent(pEvent, dwFlags, pwszPath, hrResult, pvReserved);
}

static WINAPI WVT_HRESULT_ tt_WTLogSmartAppControlDefenderInfo(const void *pInfo, DWORD dwFlags, void *a3)
{
    (void)dwFlags; (void)a3;
    if (pInfo && !tt_mem_readable(pInfo, sizeof(DWORD))) return WVT_E_INVALIDARG_;
    return WVT_S_OK_;
}

static WINAPI BOOL tt_WintrustAddProviderToProcess(const void *pgActionID)
{
    if (!pgActionID || !tt_mem_readable(pgActionID, 16)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI DWORD tt_WintrustGetHash(HANDLE hFile, const WCHAR *pwszAlgId, BYTE *pbHash, DWORD *pcbHash)
{
    (void)pwszAlgId;
    return tt_GetAuthenticodeSha256Hash(hFile, pbHash, pcbHash);
}

static WINAPI BOOL tt_WintrustUserWriteabilityCheck(const WCHAR *pwszPath)
{
    if (!pwszPath) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string tmp;
    bool oom = false;
    if (!tt_peek_guest_wstr(pwszPath, tmp, false, &oom) || tmp.empty()) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return FALSE;
}

TT_EXPORTS("wintrust", wintrust_cat,
    TT_X(CryptCATAdminAcquireContext), TT_X(CryptCATAdminAcquireContext2), TT_X(CryptCATAdminReleaseContext),
    TT_X(CryptCATAdminCalcHashFromFileHandle), TT_X(CryptCATAdminCalcHashFromFileHandle2),
    TT_X(CryptCATAdminCalcHashFromFileHandle3),
    TT_X(DllRegisterServer), TT_X(DllUnregisterServer),
    TT_X(SetMessageDigestInfo), TT_X(WTConfigCiFreePrivateData),
    TT_X(WTConvertCertCtxToChainInfo), TT_X(WTLogConfigCiScriptEvent2),
    TT_X(WTLogSmartAppControlDefenderInfo), TT_X(WintrustAddProviderToProcess),
    TT_X(WintrustGetHash), TT_X(WintrustUserWriteabilityCheck),
    TT_X(CryptCATAdminAddCatalog), TT_X(CryptCATAdminRemoveCatalog), TT_X(CryptCATAdminResolveCatalogPath),
    TT_X(CryptCATAdminEnumCatalogFromHash), TT_X(CryptCATAdminReleaseCatalogContext), TT_X(CryptCATCatalogInfoFromContext),
    TT_X(CryptCATAdminPauseServiceForBackup),
    TT_X(IsCatalogFile), TT_X(CryptCATOpen), TT_X(CryptCATClose),
    TT_X(CryptCATStoreFromHandle), TT_X(CryptCATHandleFromStore),
    TT_X(CryptCATAllocSortedMemberInfo), TT_X(CryptCATFreeSortedMemberInfo), TT_X(CryptCATVerifyMember),
    TT_X(CryptCATCDFOpen), TT_X(CryptCATCDFClose), TT_X(CryptCATCDFEnumCatAttributes),
    TT_X(CryptCATCDFEnumMembers), TT_X(CryptCATCDFEnumMembersByCDFTag), TT_X(CryptCATCDFEnumMembersByCDFTagEx),
    TT_X(CryptCATCDFEnumAttributes), TT_X(CryptCATCDFEnumAttributesWithCDFTag),
    TT_X(CryptCATEnumerateMember), TT_X(CryptCATGetMemberInfo),
    TT_X(CryptCATEnumerateAttr), TT_X(CryptCATGetAttrInfo),
    TT_X(CryptCATEnumerateCatAttr), TT_X(CryptCATGetCatAttrInfo),
    TT_X(CryptCATPutMemberInfo), TT_X(CryptCATPutAttrInfo), TT_X(CryptCATPutCatAttrInfo),
    TT_X(CryptCATPersistStore),
    TT_X(CatalogCompactHashDatabase), TT_X(MsCatConstructHashTag), TT_X(MsCatFreeHashTag),
    TT_X(WintrustGetRegPolicyFlags), TT_X(WintrustSetRegPolicyFlags),
    TT_X(WintrustAddActionID), TT_X(WintrustRemoveActionID),
    TT_X(WintrustAddDefaultForUsage), TT_X(WintrustGetDefaultForUsage),
    TT_X(WintrustSetDefaultIncludePEPageHashes),
    TT_X(WintrustLoadFunctionPointers), TT_X(WintrustCertificateTrust),
    TT_X(WTHelperCertCheckValidSignature), TT_X(WTHelperGetProvPrivateDataFromChain),
    TT_X(WTHelperCertIsSelfSigned), TT_X(TrustIsCertificateSelfSigned),
    TT_X(WTHelperGetFileHandle), TT_X(WTHelperGetFileName), TT_X(WTHelperGetKnownUsages),
    TT_X(WTHelperCertFindIssuerCertificate), TT_X(WTHelperCheckCertUsage),
    TT_X(WTHelperGetAgencyInfo), TT_X(WTHelperGetFileHash),
    TT_X(WTHelperIsChainedToMicrosoft), TT_X(WTHelperIsChainedToMicrosoftFromStateData),
    TT_X(WTHelperIsInRootStore), TT_X(WTHelperOpenKnownStores),
    TT_X(TrustDecode), TT_X(TrustFindIssuerCertificate), TT_X(TrustFreeDecode), TT_X(TrustOpenStores),
    TT_X(ComputeFirstPageHash), TT_X(GetAuthenticodeSha256Hash),
    TT_X(WTGetSignatureInfo), TT_X(WTGetBioSignatureInfo), TT_X(WTGetPluginSignatureInfo),
    TT_X(WTValidateBioSignaturePolicy),
    TT_X(ConfigCiFinalPolicy), TT_X(ConfigCiPackageFamilyNameCheck),
    TT_X(SrpCheckSmartlockerEAandProcessToken),
    TT_X(WTIsFirstConfigCiResultPreferred), TT_X(WTLogConfigCiScriptEvent), TT_X(WTLogConfigCiSignerEvent),
    TT_X(FindCertsByIssuer),
    TT_X(OpenPersonalTrustDBDialog), TT_X(OpenPersonalTrustDBDialogEx), TT_X(AddPersonalTrustDBPages),
    TT_X(SoftpubInitialize), TT_X(SoftpubLoadMessage), TT_X(SoftpubLoadSignature),
    TT_X(SoftpubCheckCert), TT_X(SoftpubDefCertInit), TT_X(SoftpubCleanup),
    TT_X(SoftpubAuthenticode), TT_X(SoftpubDumpStructure),
    TT_X(SoftpubLoadDefUsageCallData), TT_X(SoftpubFreeDefUsageCallData),
    TT_X(SoftpubDllRegisterServer), TT_X(SoftpubDllUnregisterServer),
    TT_X(OfficeInitializePolicy), TT_X(OfficeCleanupPolicy),
    TT_X(HTTPSCertificateTrust), TT_X(HTTPSFinalProv),
    TT_X(GenericChainCertificateTrust), TT_X(GenericChainFinalProv),
    TT_X(DriverInitializePolicy), TT_X(DriverFinalPolicy), TT_X(DriverCleanupPolicy),
    TT_X(mscat32DllRegisterServer), TT_X(mscat32DllUnregisterServer),
    TT_X(mssip32DllRegisterServer), TT_X(mssip32DllUnregisterServer),
    TT_X(WVTAsn1CatMemberInfoEncode), TT_X(WVTAsn1CatMemberInfoDecode),
    TT_X(WVTAsn1CatMemberInfo2Encode), TT_X(WVTAsn1CatMemberInfo2Decode),
    TT_X(WVTAsn1CatNameValueEncode), TT_X(WVTAsn1CatNameValueDecode),
    TT_X(WVTAsn1IntentToSealAttributeEncode), TT_X(WVTAsn1IntentToSealAttributeDecode),
    TT_X(WVTAsn1SealingSignatureAttributeEncode), TT_X(WVTAsn1SealingSignatureAttributeDecode),
    TT_X(WVTAsn1SealingTimestampAttributeEncode), TT_X(WVTAsn1SealingTimestampAttributeDecode),
    TT_X(WVTAsn1SpcFinancialCriteriaInfoEncode), TT_X(WVTAsn1SpcFinancialCriteriaInfoDecode),
    TT_X(WVTAsn1SpcIndirectDataContentEncode), TT_X(WVTAsn1SpcIndirectDataContentDecode),
    TT_X(WVTAsn1SpcLinkEncode), TT_X(WVTAsn1SpcLinkDecode),
    TT_X(WVTAsn1SpcMinimalCriteriaInfoEncode), TT_X(WVTAsn1SpcMinimalCriteriaInfoDecode),
    TT_X(WVTAsn1SpcPeImageDataEncode), TT_X(WVTAsn1SpcPeImageDataDecode),
    TT_X(WVTAsn1SpcSigInfoEncode), TT_X(WVTAsn1SpcSigInfoDecode),
    TT_X(WVTAsn1SpcSpAgencyInfoEncode), TT_X(WVTAsn1SpcSpAgencyInfoDecode),
    TT_X(WVTAsn1SpcSpOpusInfoEncode), TT_X(WVTAsn1SpcSpOpusInfoDecode),
    TT_X(WVTAsn1SpcStatementTypeEncode), TT_X(WVTAsn1SpcStatementTypeDecode))

TT_EXPORTS("softpub", softpub,
    TT_X(SoftpubInitialize), TT_X(SoftpubLoadMessage), TT_X(SoftpubLoadSignature),
    TT_X(SoftpubCheckCert), TT_X(SoftpubDefCertInit), TT_X(SoftpubCleanup),
    TT_X(SoftpubAuthenticode), TT_X(SoftpubDumpStructure),
    TT_X(SoftpubLoadDefUsageCallData), TT_X(SoftpubFreeDefUsageCallData),
    TT_X(OfficeInitializePolicy), TT_X(OfficeCleanupPolicy),
    TT_X(HTTPSCertificateTrust), TT_X(HTTPSFinalProv),
    TT_X(GenericChainCertificateTrust), TT_X(GenericChainFinalProv),
    TT_X(DriverInitializePolicy), TT_X(DriverFinalPolicy), TT_X(DriverCleanupPolicy),
    TT_X(OpenPersonalTrustDBDialog), TT_X(AddPersonalTrustDBPages), TT_X(FindCertsByIssuer),
    { "DllRegisterServer", (void *)tt_SoftpubDllRegisterServer },
    { "DllUnregisterServer", (void *)tt_SoftpubDllUnregisterServer })
