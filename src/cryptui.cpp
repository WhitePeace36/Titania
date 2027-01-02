/*
 * cryptui.dll: Certificate & Trust UI / Wizards (CryptUIWizImport, CryptUIWizExport,
 * CryptUIWizDigitalSign, CryptUIDlgView*, CryptUIDlgSelect*, CryptUIDlgCertMgr).
 * Non-interactive wizard flags (CRYPTUI_WIZ_NO_UI) execute full real store/DER/PEM/PKCS#7/PFX/CMS
 * operations through Titania's crypt32 subsystem; interactive UI calls validate parameters,
 * invoke caller callbacks where applicable, and cancel cleanly without hanging in headless mode.
 */
#include "titania.h"
#include "util/k32_alloc.h"
#include "util/code_ptr.h"
#include "util/fd_io.h"
#include "util/file_save.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/retire_drain.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include "crypt_int.h"
#include <new>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <strings.h>
#include <unordered_map>
#include <vector>

namespace {

constexpr DWORD ERR_CANCELLED_                = 1223u;
constexpr DWORD E_INVALIDARG_U32_             = 0x80070057u;
constexpr DWORD X509_ASN_ENCODING_            = 0x00000001u;
constexpr DWORD PKCS_7_ASN_ENCODING_          = 0x00010000u;
constexpr DWORD CERT_ADD_REPLACE_EXISTING_    = 3u;
constexpr DWORD CERT_STORE_CERTIFICATE_CTX_   = 1u;
constexpr DWORD CERT_STORE_CRL_CTX_           = 2u;
constexpr DWORD CERT_STORE_CTL_CTX_           = 3u;
constexpr DWORD CERT_STORE_SAVE_AS_STORE_     = 1u;
constexpr DWORD CERT_STORE_SAVE_AS_PKCS7_     = 2u;
constexpr DWORD CERT_STORE_SAVE_TO_MEMORY_    = 2u;
constexpr DWORD CERT_SYS_STORE_CURRENT_USER_  = 0x00010000u;
constexpr DWORD CERT_SYS_STORE_LOCAL_MACHINE_ = 0x00020000u;
constexpr DWORD CRYPT_STRING_BASE64HEADER_    = 0x00000000u;
constexpr DWORD CRYPT_STRING_NOCR_            = 0x80000000u;
constexpr DWORD EXPORT_PRIVATE_KEYS_          = 0x00000004u;

constexpr DWORD CRYPTUI_WIZ_NO_UI_            = 0x00000001u;
constexpr DWORD CRYPTUI_WIZ_IMPORT_FILE_      = 1u;
constexpr DWORD CRYPTUI_WIZ_IMPORT_CERT_      = 2u;
constexpr DWORD CRYPTUI_WIZ_IMPORT_CTL_       = 3u;
constexpr DWORD CRYPTUI_WIZ_IMPORT_CRL_       = 4u;
constexpr DWORD CRYPTUI_WIZ_IMPORT_STORE_     = 5u;
constexpr DWORD CRYPTUI_WIZ_IMPORT_ALLOW_CERT_= 0x00020000u;
constexpr DWORD CRYPTUI_WIZ_IMPORT_ALLOW_CRL_ = 0x00040000u;
constexpr DWORD CRYPTUI_WIZ_IMPORT_ALLOW_CTL_ = 0x00080000u;
constexpr DWORD CRYPTUI_WIZ_IMPORT_ALLOW_MASK_= CRYPTUI_WIZ_IMPORT_ALLOW_CERT_ | CRYPTUI_WIZ_IMPORT_ALLOW_CRL_ | CRYPTUI_WIZ_IMPORT_ALLOW_CTL_;
constexpr DWORD CRYPTUI_WIZ_IMPORT_TO_LM_     = 0x00100000u;

constexpr DWORD CRYPTUI_WIZ_EXPORT_CERT_      = 1u;
constexpr DWORD CRYPTUI_WIZ_EXPORT_CTL_       = 2u;
constexpr DWORD CRYPTUI_WIZ_EXPORT_CRL_       = 3u;
constexpr DWORD CRYPTUI_WIZ_EXPORT_STORE_     = 4u;
constexpr DWORD CRYPTUI_WIZ_EXPORT_STORE_CERTS_ = 5u;

constexpr DWORD CRYPTUI_WIZ_EXPORT_FMT_DER_   = 1u;
constexpr DWORD CRYPTUI_WIZ_EXPORT_FMT_PFX_   = 2u;
constexpr DWORD CRYPTUI_WIZ_EXPORT_FMT_PKCS7_ = 3u;
constexpr DWORD CRYPTUI_WIZ_EXPORT_FMT_B64_   = 4u;
constexpr DWORD CRYPTUI_WIZ_EXPORT_FMT_SER_   = 5u;

constexpr DWORD CRYPTUI_WIZ_DS_FILE_          = 1u;
constexpr DWORD CRYPTUI_WIZ_DS_BLOB_          = 2u;
constexpr DWORD CRYPTUI_WIZ_DS_CERT_          = 1u;
constexpr DWORD CRYPTUI_WIZ_DS_STORE_         = 2u;
constexpr DWORD CRYPTUI_WIZ_DS_PVK_           = 3u;

#pragma pack(push, 8)
struct CRYPTUI_CERT_MGR_STRUCT_ {
    DWORD        dwSize;
    HWND         hwndParent;
    DWORD        dwFlags;
    const WCHAR *pwszTitle;
    const char  *pszInitUsageOID;
};

struct CRYPTUI_VIEWCERTIFICATE_STRUCTA_ {
    DWORD         dwSize;
    HWND          hwndParent;
    DWORD         dwFlags;
    const char   *szTitle;
    const cr::CERT_CONTEXT *pCertContext;
    const char  **rgszPurposes;
    DWORD         cPurposes;
    void         *pCryptProviderData;
    BOOL          fpCryptProviderDataTrustedUsage;
    DWORD         idxSigner;
    DWORD         idxCert;
    BOOL          fCounterSigner;
    DWORD         idxCounterSigner;
    DWORD         cStores;
    void        **rghStores;
    DWORD         cPropSheetPages;
    const void   *rgPropSheetPages;
    DWORD         nStartPage;
};

struct CRYPTUI_VIEWCERTIFICATE_STRUCTW_ {
    DWORD         dwSize;
    HWND          hwndParent;
    DWORD         dwFlags;
    const WCHAR  *szTitle;
    const cr::CERT_CONTEXT *pCertContext;
    const char  **rgszPurposes;
    DWORD         cPurposes;
    void         *pCryptProviderData;
    BOOL          fpCryptProviderDataTrustedUsage;
    DWORD         idxSigner;
    DWORD         idxCert;
    BOOL          fCounterSigner;
    DWORD         idxCounterSigner;
    DWORD         cStores;
    void        **rghStores;
    DWORD         cPropSheetPages;
    const void   *rgPropSheetPages;
    DWORD         nStartPage;
};

using PFNCFILTERPROC_      = BOOL (WINAPI *)(const cr::CERT_CONTEXT *, BOOL *, void *);
using PFNCCERTDISPLAYPROC_ = BOOL (WINAPI *)(const cr::CERT_CONTEXT *, HWND, void *);
using PFN_SELSTORE_CB_     = BOOL (WINAPI *)(void *, HWND, void *);

struct CRYPTUI_SELECTCERTIFICATE_STRUCTA_ {
    DWORD                dwSize;
    HWND                 hwndParent;
    DWORD                dwFlags;
    const char          *szTitle;
    DWORD                dwDontUseColumn;
    const char          *szDisplayString;
    PFNCFILTERPROC_      pFilterCallback;
    PFNCCERTDISPLAYPROC_ pDisplayCallback;
    void                *pvCallbackData;
    DWORD                cDisplayStores;
    void               **rghDisplayStores;
    DWORD                cStores;
    void               **rghStores;
    DWORD                cPropSheetPages;
    const void          *rgPropSheetPages;
    void                *hSelectedCertStore;
};

struct CRYPTUI_SELECTCERTIFICATE_STRUCTW_ {
    DWORD                dwSize;
    HWND                 hwndParent;
    DWORD                dwFlags;
    const WCHAR         *szTitle;
    DWORD                dwDontUseColumn;
    const WCHAR         *szDisplayString;
    PFNCFILTERPROC_      pFilterCallback;
    PFNCCERTDISPLAYPROC_ pDisplayCallback;
    void                *pvCallbackData;
    DWORD                cDisplayStores;
    void               **rghDisplayStores;
    DWORD                cStores;
    void               **rghStores;
    DWORD                cPropSheetPages;
    const void          *rgPropSheetPages;
    void                *hSelectedCertStore;
};

struct CRYPTUI_SELECTSTORE_INFO_A_ {
    DWORD           dwSize;
    HWND            parent;
    DWORD           dwFlags;
    char           *pszTitle;
    char           *pszText;
    void           *pEnumData;
    PFN_SELSTORE_CB_ pfnSelectedStoreCallback;
    void           *pvArg;
};

struct CRYPTUI_SELECTSTORE_INFO_W_ {
    DWORD           dwSize;
    HWND            parent;
    DWORD           dwFlags;
    WCHAR          *pwszTitle;
    WCHAR          *pwszText;
    void           *pEnumData;
    PFN_SELSTORE_CB_ pfnSelectedStoreCallback;
    void           *pvArg;
};

struct CRYPTUI_VIEWSIGNERINFO_STRUCTA_ {
    DWORD       dwSize;
    HWND        hwndParent;
    DWORD       dwFlags;
    const char *szTitle;
    void       *pSignerInfo;
    void       *hMsg;
    const char *pszOID;
    ULONG_PTR   dwReserved;
    DWORD       cStores;
    void      **rghStores;
    DWORD       cPropSheetPages;
    const void *rgPropSheetPages;
};

struct CRYPTUI_VIEWSIGNERINFO_STRUCTW_ {
    DWORD        dwSize;
    HWND         hwndParent;
    DWORD        dwFlags;
    const WCHAR *szTitle;
    void        *pSignerInfo;
    void        *hMsg;
    const char  *pszOID;
    ULONG_PTR    dwReserved;
    DWORD        cStores;
    void       **rghStores;
    DWORD        cPropSheetPages;
    const void  *rgPropSheetPages;
};

struct CRYPTUI_WIZ_IMPORT_SRC_INFO_ {
    DWORD        dwSize;
    DWORD        dwSubjectChoice;
    union {
        const WCHAR            *pwszFileName;
        const cr::CERT_CONTEXT *pCertContext;
        const cr::CTL_CONTEXT  *pCTLContext;
        const cr::CRL_CONTEXT  *pCRLContext;
        void                   *hCertStore;
    };
    DWORD        dwFlags;
    const WCHAR *pwszPassword;
};

struct CRYPTUI_WIZ_EXPORT_INFO_ {
    DWORD        dwSize;
    const WCHAR *pwszExportFileName;
    DWORD        dwSubjectChoice;
    union {
        const cr::CERT_CONTEXT *pCertContext;
        const cr::CTL_CONTEXT  *pCTLContext;
        const cr::CRL_CONTEXT  *pCRLContext;
        void                   *hCertStore;
    };
    DWORD        cStores;
    void       **rghStores;
};

struct CRYPTUI_WIZ_EXPORT_CERTCONTEXT_INFO_ {
    DWORD        dwSize;
    DWORD        dwExportFormat;
    BOOL         fExportChain;
    BOOL         fExportPrivateKeys;
    const WCHAR *pwszPassword;
    BOOL         fStrongEncryption;
};

struct CRYPTUI_WIZ_DIGITAL_SIGN_BLOB_INFO_ {
    DWORD        dwSize;
    void        *pGuidSubject;
    DWORD        cbBlob;
    BYTE        *pbBlob;
    const WCHAR *pwszDisplayName;
};

struct CRYPTUI_WIZ_DIGITAL_SIGN_STORE_INFO_ {
    DWORD           dwSize;
    DWORD           cCertStore;
    void          **rghCertStore;
    PFNCFILTERPROC_ pFilterCallback;
    void           *pvCallbackData;
};

struct CRYPTUI_WIZ_DIGITAL_SIGN_EXTENDED_INFO_ {
    DWORD        dwSize;
    DWORD        dwAttrFlags;
    const WCHAR *pwszDescription;
    const WCHAR *pwszMoreInfoLocation;
    const char  *pszHashAlg;
    const WCHAR *pwszSigningCertDisplayString;
    void        *hAdditionalCertStore;
    void        *psAuthenticated;
    void        *psUnauthenticated;
};

struct CRYPTUI_WIZ_DIGITAL_SIGN_INFO_ {
    DWORD        dwSize;
    DWORD        dwSubjectChoice;
    union {
        const WCHAR                               *pwszFileName;
        const CRYPTUI_WIZ_DIGITAL_SIGN_BLOB_INFO_ *pSignBlobInfo;
    };
    DWORD        dwSigningCertChoice;
    union {
        const cr::CERT_CONTEXT                     *pSigningCertContext;
        const CRYPTUI_WIZ_DIGITAL_SIGN_STORE_INFO_ *pSigningCertStore;
        const void                                 *pSigningCertPvkInfo;
    };
    const WCHAR                                   *pwszTimestampURL;
    DWORD                                          dwAdditionalCertChoice;
    const CRYPTUI_WIZ_DIGITAL_SIGN_EXTENDED_INFO_ *pSignExtInfo;
};

struct CRYPTUI_WIZ_DIGITAL_SIGN_CONTEXT_ {
    DWORD cbSize;
    DWORD cbBlob;
    BYTE *pbBlob;
};

struct CRYPT_SIGN_MESSAGE_PARA_MINI_ {
    DWORD                   cbSize;
    DWORD                   dwMsgEncodingType;
    const cr::CERT_CONTEXT *pSigningCert;
    cr::ALGID               HashAlgorithm;
    void                   *pvHashAuxInfo;
    DWORD                   cMsgCert;
    const cr::CERT_CONTEXT **rgpMsgCert;
    DWORD                   cMsgCrl;
    const cr::CRL_CONTEXT **rgpMsgCrl;
    DWORD                   cAuthAttr;
    cr::ATTR               *rgAuthAttr;
    DWORD                   cUnauthAttr;
    cr::ATTR               *rgUnauthAttr;
    DWORD                   dwFlags;
    DWORD                   dwInnerContentType;
};
#pragma pack(pop)

/* ---- Dynamic lookup helpers for crypt32 ---- */
#define C32_FN(name, ...) ({ static void *slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&slot_, "crypt32", "" name); })

static bool read_wstr_utf8(const WCHAR *w, std::string &out)
{
    out.clear();
    std::u16string tmp;
    if (!tt_peek_guest_wstr(w, tmp) || tmp.empty()) return false;
    out = cr::w2u((const WCHAR *)tmp.c_str());
    return !out.empty();
}

struct CleanWStr {
    WCHAR *p = nullptr;
    size_t bytes = 0;
    CleanWStr() = default;
    ~CleanWStr() { reset(); }
    CleanWStr(const CleanWStr &) = delete;
    CleanWStr &operator=(const CleanWStr &) = delete;
    void reset() {
        if (p) { explicit_bzero(p, bytes); free(p); p = nullptr; bytes = 0; }
    }
    const WCHAR *data() const { return p; }
};

static bool copy_opt_guest_pw(const WCHAR *pw, CleanWStr &out, bool *oom_out = nullptr)
{
    if (oom_out) *oom_out = false;
    out.reset();
    if (!pw) return true;
    size_t n = 0, elems = 0, bytes = 0;
    if (!tt_peek_len(pw, &n)) return false;
    if (!tt::checked_add(n, (size_t)1, &elems) || !tt::checked_mul(elems, sizeof(WCHAR), &bytes)) {
        if (oom_out) *oom_out = true;
        return false;
    }
    WCHAR *buf = (WCHAR *)malloc(bytes);
    if (!buf) {
        if (oom_out) *oom_out = true;
        return false;
    }
    for (size_t off = 0; off < n;) {
        size_t take = std::min<size_t>(n - off, 1024u);
        if (!tt_peek_copy(buf + off, pw + off, take * sizeof(WCHAR))) {
            explicit_bzero(buf, bytes);
            free(buf);
            return false;
        }
        off += take;
    }
    buf[n] = 0;
    out.p = buf;
    out.bytes = bytes;
    return true;
}

struct SignCtxEntry {
    BYTE *blob;
    uint64_t gen;
};
struct SignCtxTracker {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    uint64_t next_gen = 0;
    std::unordered_map<CRYPTUI_WIZ_DIGITAL_SIGN_CONTEXT_ *, SignCtxEntry> live;
};
static SignCtxTracker *g_sign_ctx_tracker = nullptr;
static WINAPI __attribute__((noinline, cold)) SignCtxTracker *sign_ctx_tracker_init_slow()
{
    alignas(SignCtxTracker) static unsigned char buf[sizeof(SignCtxTracker)];
    static SignCtxTracker *s = new (buf) SignCtxTracker();
    __atomic_store_n(&g_sign_ctx_tracker, s, __ATOMIC_RELEASE);
    return s;
}
static SignCtxTracker &sign_ctx_tracker()
{
    SignCtxTracker *p = __atomic_load_n(&g_sign_ctx_tracker, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? *p : *sign_ctx_tracker_init_slow();
}

static int open_host_file_ro(const WCHAR *win_path)
{
    std::string u8;
    if (!read_wstr_utf8(win_path, u8)) return -1;
    char *up = tt_win_to_unix(u8.c_str());
    if (!up) return -1;
    struct stat st{};
    int fd = tt_open_regular_ro(up, &st, false);
    free(up);
    if (fd >= 0 && st.st_size < 0) { close(fd); return -1; }
    return fd;
}

static bool read_host_file_try(const WCHAR *win_path, tt::TryBuf &out)
{
    std::string u8;
    if (!read_wstr_utf8(win_path, u8)) return false;
    char *up = tt_win_to_unix(u8.c_str());
    if (!up) return false;
    struct stat st{};
    int fd = tt_open_regular_ro(up, &st, false);
    free(up);
    if (fd < 0) return false;
    if (st.st_size < 0) { close(fd); return false; }
    BYTE stack_chunk[2048];
    BYTE *heap_chunk = (BYTE *)malloc(65536);
    BYTE *chunk = heap_chunk ? heap_chunk : stack_chunk;
    size_t chunk_sz = heap_chunk ? 65536u : sizeof(stack_chunk);
    bool ok = true;
    for (;;) {
        ssize_t r = tt_read_some_fd(fd, chunk, chunk_sz);
        if (r < 0) { ok = false; break; }
        if (r == 0) break;
        if (!out.append(chunk, (size_t)r)) { ok = false; break; }
    }
    free(heap_chunk);
    close(fd);
    return ok;
}

static bool write_host_file(const WCHAR *win_path, const BYTE *data, size_t len)
{
    std::string u8;
    if (!read_wstr_utf8(win_path, u8)) { tt_set_last_error(E_INVALIDARG_U32_); return false; }
    DWORD e = tt_save_file(u8.c_str(), data, len);
    if (e) tt_set_last_error(e);   /* (inferred) */
    return !e;
}

static bool copy_store_contents(void *src_store, void *dst_store)
{
    using enum_cert_t = const cr::CERT_CONTEXT *(WINAPI *)(void *, const cr::CERT_CONTEXT *);
    using enum_crl_t  = const cr::CRL_CONTEXT *(WINAPI *)(void *, const cr::CRL_CONTEXT *);
    using enum_ctl_t  = const cr::CTL_CONTEXT *(WINAPI *)(void *, const cr::CTL_CONTEXT *);
    using add_cert_t  = BOOL (WINAPI *)(void *, const cr::CERT_CONTEXT *, DWORD, const cr::CERT_CONTEXT **);
    using add_crl_t   = BOOL (WINAPI *)(void *, const cr::CRL_CONTEXT *, DWORD, const cr::CRL_CONTEXT **);
    using add_ctl_t   = BOOL (WINAPI *)(void *, const cr::CTL_CONTEXT *, DWORD, const cr::CTL_CONTEXT **);
    using free_cert_t = BOOL (WINAPI *)(const cr::CERT_CONTEXT *);
    using free_crl_t  = BOOL (WINAPI *)(const cr::CRL_CONTEXT *);
    using free_ctl_t  = BOOL (WINAPI *)(const cr::CTL_CONTEXT *);

    auto pEnumCert = C32_FN("CertEnumCertificatesInStore", enum_cert_t);
    auto pEnumCrl  = C32_FN("CertEnumCRLsInStore", enum_crl_t);
    auto pEnumCtl  = C32_FN("CertEnumCTLsInStore", enum_ctl_t);
    auto pAddCert  = C32_FN("CertAddCertificateContextToStore", add_cert_t);
    auto pAddCrl   = C32_FN("CertAddCRLContextToStore", add_crl_t);
    auto pAddCtl   = C32_FN("CertAddCTLContextToStore", add_ctl_t);
    auto pFreeCert = C32_FN("CertFreeCertificateContext", free_cert_t);
    auto pFreeCrl  = C32_FN("CertFreeCRLContext", free_crl_t);
    auto pFreeCtl  = C32_FN("CertFreeCTLContext", free_ctl_t);
    if (!pEnumCert || !pAddCert) return false;

    const cr::CERT_CONTEXT *cert = nullptr;
    while ((cert = pEnumCert(src_store, cert)) != nullptr) {
        if (!pAddCert(dst_store, cert, CERT_ADD_REPLACE_EXISTING_, nullptr)) {
            if (pFreeCert) pFreeCert(cert);
            return false;
        }
    }
    if (pEnumCrl && pAddCrl) {
        const cr::CRL_CONTEXT *crl = nullptr;
        while ((crl = pEnumCrl(src_store, crl)) != nullptr) {
            if (!pAddCrl(dst_store, crl, CERT_ADD_REPLACE_EXISTING_, nullptr)) {
                if (pFreeCrl) pFreeCrl(crl);
                return false;
            }
        }
    }
    if (pEnumCtl && pAddCtl) {
        const cr::CTL_CONTEXT *ctl = nullptr;
        while ((ctl = pEnumCtl(src_store, ctl)) != nullptr) {
            if (!pAddCtl(dst_store, ctl, CERT_ADD_REPLACE_EXISTING_, nullptr)) {
                if (pFreeCtl) pFreeCtl(ctl);
                return false;
            }
        }
    }
    return true;
}

} // anonymous namespace

static WINAPI BOOL tt_CryptUIDlgCertMgr(const CRYPTUI_CERT_MGR_STRUCT_ *info)
{
    if (!info || !tt_mem_readable(info, sizeof(*info))) {
        tt_set_last_error(E_INVALIDARG_U32_);
        return FALSE;
    }
    CRYPTUI_CERT_MGR_STRUCT_ s{};
    memcpy(&s, info, sizeof(s));
    if (s.dwSize != sizeof(CRYPTUI_CERT_MGR_STRUCT_)) {
        tt_set_last_error(E_INVALIDARG_U32_);
        return FALSE;
    }
    if (s.pwszTitle) {
        size_t n = 0;
        if (!tt_peek_len(s.pwszTitle, &n)) {
            tt_set_last_error(E_INVALIDARG_U32_);
            return FALSE;
        }
    }
    if (s.pszInitUsageOID) {
        size_t n = 0;
        if (!tt_peek_len(s.pszInitUsageOID, &n)) {
            tt_set_last_error(E_INVALIDARG_U32_);
            return FALSE;
        }
    }
    tt_set_last_error(ERR_CANCELLED_);
    return FALSE;
}

static WINAPI BOOL tt_CryptUIDlgViewCertificateW(const CRYPTUI_VIEWCERTIFICATE_STRUCTW_ *info, BOOL *pfPropertiesChanged)
{
    if (pfPropertiesChanged) {
        if (!tt_mem_writable(pfPropertiesChanged, sizeof(*pfPropertiesChanged))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        *pfPropertiesChanged = FALSE;
    }
    if (!info || !tt_mem_readable(info, sizeof(*info))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    CRYPTUI_VIEWCERTIFICATE_STRUCTW_ s{};
    memcpy(&s, info, sizeof(s));
    if (s.dwSize != sizeof(CRYPTUI_VIEWCERTIFICATE_STRUCTW_) || !s.pCertContext ||
        !tt_mem_readable(s.pCertContext, sizeof(cr::CERT_CONTEXT))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t st_bytes = 0;
    if (s.cStores && (!s.rghStores || !tt::checked_mul((size_t)s.cStores, sizeof(void *), &st_bytes) ||
                      !tt_mem_readable(s.rghStores, st_bytes))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERR_CANCELLED_);
    return FALSE;
}

static WINAPI BOOL tt_CryptUIDlgViewCertificateA(const CRYPTUI_VIEWCERTIFICATE_STRUCTA_ *info, BOOL *pfPropertiesChanged)
{
    if (pfPropertiesChanged) {
        if (!tt_mem_writable(pfPropertiesChanged, sizeof(*pfPropertiesChanged))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        *pfPropertiesChanged = FALSE;
    }
    if (!info || !tt_mem_readable(info, sizeof(*info))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    CRYPTUI_VIEWCERTIFICATE_STRUCTA_ sa{};
    memcpy(&sa, info, sizeof(sa));
    if (sa.dwSize != sizeof(CRYPTUI_VIEWCERTIFICATE_STRUCTA_)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    CRYPTUI_VIEWCERTIFICATE_STRUCTW_ sw{};
    sw.dwSize = sizeof(sw);
    sw.hwndParent = sa.hwndParent;
    sw.dwFlags = sa.dwFlags;
    sw.pCertContext = sa.pCertContext;
    sw.rgszPurposes = sa.rgszPurposes;
    sw.cPurposes = sa.cPurposes;
    sw.pCryptProviderData = sa.pCryptProviderData;
    sw.fpCryptProviderDataTrustedUsage = sa.fpCryptProviderDataTrustedUsage;
    sw.idxSigner = sa.idxSigner;
    sw.idxCert = sa.idxCert;
    sw.fCounterSigner = sa.fCounterSigner;
    sw.idxCounterSigner = sa.idxCounterSigner;
    sw.cStores = sa.cStores;
    sw.rghStores = sa.rghStores;
    sw.nStartPage = sa.nStartPage;
    return tt_CryptUIDlgViewCertificateW(&sw, pfPropertiesChanged);
}

static WINAPI BOOL tt_CryptUIDlgViewContext(DWORD dwContextType, void *pvContext, HWND hwnd,
                                            const WCHAR *pwszTitle, DWORD dwFlags, void *pvReserved)
{
    (void)pvReserved;
    if (!pvContext) {
        tt_set_last_error(E_INVALIDARG_U32_);
        return FALSE;
    }
    switch (dwContextType) {
    case CERT_STORE_CERTIFICATE_CTX_: {
        CRYPTUI_VIEWCERTIFICATE_STRUCTW_ vi{};
        vi.dwSize = sizeof(vi);
        vi.hwndParent = hwnd;
        vi.dwFlags = dwFlags;
        vi.szTitle = pwszTitle;
        vi.pCertContext = (const cr::CERT_CONTEXT *)pvContext;
        return tt_CryptUIDlgViewCertificateW(&vi, nullptr);
    }
    case CERT_STORE_CRL_CTX_:
        if (!tt_mem_readable(pvContext, sizeof(cr::CRL_CONTEXT))) {
            tt_set_last_error(E_INVALIDARG_U32_);
            return FALSE;
        }
        tt_set_last_error(ERR_CANCELLED_);
        return FALSE;
    case CERT_STORE_CTL_CTX_:
        if (!tt_mem_readable(pvContext, sizeof(cr::CTL_CONTEXT))) {
            tt_set_last_error(E_INVALIDARG_U32_);
            return FALSE;
        }
        tt_set_last_error(ERR_CANCELLED_);
        return FALSE;
    default:
        tt_set_last_error(E_INVALIDARG_U32_);
        return FALSE;
    }
}

static WINAPI const cr::CERT_CONTEXT *tt_CryptUIDlgSelectCertificateW(const CRYPTUI_SELECTCERTIFICATE_STRUCTW_ *pcsc)
{
    constexpr size_t min_sz = sizeof(CRYPTUI_SELECTCERTIFICATE_STRUCTW_) - sizeof(void *);
    if (!pcsc || !tt_mem_readable(pcsc, min_sz)) {
        tt_set_last_error(E_INVALIDARG_U32_);
        return nullptr;
    }
    DWORD sz = 0;
    memcpy(&sz, pcsc, sizeof(sz));
    if (sz != sizeof(CRYPTUI_SELECTCERTIFICATE_STRUCTW_) && sz != min_sz) {
        tt_set_last_error(E_INVALIDARG_U32_);
        return nullptr;
    }
    if (!tt_mem_readable(pcsc, sz)) {
        tt_set_last_error(E_INVALIDARG_U32_);
        return nullptr;
    }
    CRYPTUI_SELECTCERTIFICATE_STRUCTW_ s{};
    memcpy(&s, pcsc, sz);
    size_t ds_bytes = 0;
    if (s.cDisplayStores && (!s.rghDisplayStores ||
        !tt::checked_mul((size_t)s.cDisplayStores, sizeof(void *), &ds_bytes) ||
        !tt_mem_readable(s.rghDisplayStores, ds_bytes))) {
        tt_set_last_error(E_INVALIDARG_U32_);
        return nullptr;
    }
    /* Snapshot display store handles before invoking guest filter callback */
    if (s.pFilterCallback && s.cDisplayStores) {
        if (!tt_code_callable((const void *)s.pFilterCallback)) {
            tt_set_last_error(E_INVALIDARG_U32_);
            return nullptr;
        }
        void **stores = (void **)malloc(ds_bytes);
        if (!stores) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        tt::UnwindUndo st_undo(stores, free);
        if (!tt_peek_copy(stores, s.rghDisplayStores, ds_bytes)) {
            st_undo.end();
            free(stores);
            tt_set_last_error(E_INVALIDARG_U32_);
            return nullptr;
        }
        using enum_cert_t = const cr::CERT_CONTEXT *(WINAPI *)(void *, const cr::CERT_CONTEXT *);
        using free_cert_t = BOOL (WINAPI *)(const cr::CERT_CONTEXT *);
        auto pEnum = C32_FN("CertEnumCertificatesInStore", enum_cert_t);
        if (pEnum) {
            for (DWORD i = 0; i < s.cDisplayStores; i++) {
                void *st = stores[i];
                if (!st) continue;
                const cr::CERT_CONTEXT *c = nullptr;
                while ((c = pEnum(st, c)) != nullptr) {
                    tt::UnwindUndo c_undo((void *)c, [](void *p) {
                        if (auto f = C32_FN("CertFreeCertificateContext", free_cert_t)) f((const cr::CERT_CONTEXT *)p);
                    });
                    BOOL init_sel = FALSE;
                    { tt::AppCall app; s.pFilterCallback(c, &init_sel, s.pvCallbackData); }
                }
            }
        }
        st_undo.end();
        free(stores);
    }
    tt_set_last_error(ERR_CANCELLED_);
    return nullptr;
}

static WINAPI const cr::CERT_CONTEXT *tt_CryptUIDlgSelectCertificateA(const CRYPTUI_SELECTCERTIFICATE_STRUCTA_ *pcsc)
{
    constexpr size_t min_sz = sizeof(CRYPTUI_SELECTCERTIFICATE_STRUCTA_) - sizeof(void *);
    if (!pcsc || !tt_mem_readable(pcsc, min_sz)) {
        tt_set_last_error(E_INVALIDARG_U32_);
        return nullptr;
    }
    DWORD sz = 0;
    memcpy(&sz, pcsc, sizeof(sz));
    if (sz != sizeof(CRYPTUI_SELECTCERTIFICATE_STRUCTA_) && sz != min_sz) {
        tt_set_last_error(E_INVALIDARG_U32_);
        return nullptr;
    }
    if (!tt_mem_readable(pcsc, sz)) {
        tt_set_last_error(E_INVALIDARG_U32_);
        return nullptr;
    }
    CRYPTUI_SELECTCERTIFICATE_STRUCTA_ sa{};
    memcpy(&sa, pcsc, sz);
    CRYPTUI_SELECTCERTIFICATE_STRUCTW_ sw{};
    sw.dwSize = sizeof(sw);
    sw.hwndParent = sa.hwndParent;
    sw.dwFlags = sa.dwFlags;
    sw.dwDontUseColumn = sa.dwDontUseColumn;
    sw.pFilterCallback = sa.pFilterCallback;
    sw.pDisplayCallback = sa.pDisplayCallback;
    sw.pvCallbackData = sa.pvCallbackData;
    sw.cDisplayStores = sa.cDisplayStores;
    sw.rghDisplayStores = sa.rghDisplayStores;
    sw.cStores = sa.cStores;
    sw.rghStores = sa.rghStores;
    sw.hSelectedCertStore = sa.hSelectedCertStore;
    return tt_CryptUIDlgSelectCertificateW(&sw);
}

static WINAPI const cr::CERT_CONTEXT *tt_CryptUIDlgSelectCertificateFromStore(
    void *hCertStore, HWND hwnd, const WCHAR *pwszTitle, const WCHAR *pwszDisplayString,
    DWORD dwDontUseColumn, DWORD dwFlags, void *pvReserved)
{
    (void)pvReserved;
    if (!hCertStore) {
        tt_set_last_error(E_INVALIDARG_U32_);
        return nullptr;
    }
    CRYPTUI_SELECTCERTIFICATE_STRUCTW_ sc{};
    sc.dwSize = sizeof(sc);
    sc.hwndParent = hwnd;
    sc.dwFlags = dwFlags;
    sc.szTitle = pwszTitle;
    sc.szDisplayString = pwszDisplayString;
    sc.dwDontUseColumn = dwDontUseColumn;
    sc.cDisplayStores = 1;
    sc.rghDisplayStores = &hCertStore;
    return tt_CryptUIDlgSelectCertificateW(&sc);
}

static WINAPI void *tt_CryptUIDlgSelectStoreW(CRYPTUI_SELECTSTORE_INFO_W_ *info)
{
    if (!info || !tt_mem_readable(info, sizeof(*info))) {
        tt_set_last_error(E_INVALIDARG_U32_);
        return nullptr;
    }
    CRYPTUI_SELECTSTORE_INFO_W_ s{};
    memcpy(&s, info, sizeof(s));
    if (s.dwSize != sizeof(CRYPTUI_SELECTSTORE_INFO_W_)) {
        tt_set_last_error(E_INVALIDARG_U32_);
        return nullptr;
    }
    tt_set_last_error(ERR_CANCELLED_);
    return nullptr;
}

static WINAPI void *tt_CryptUIDlgSelectStoreA(CRYPTUI_SELECTSTORE_INFO_A_ *info)
{
    if (!info || !tt_mem_readable(info, sizeof(*info))) {
        tt_set_last_error(E_INVALIDARG_U32_);
        return nullptr;
    }
    CRYPTUI_SELECTSTORE_INFO_A_ s{};
    memcpy(&s, info, sizeof(s));
    if (s.dwSize != sizeof(CRYPTUI_SELECTSTORE_INFO_A_)) {
        tt_set_last_error(E_INVALIDARG_U32_);
        return nullptr;
    }
    tt_set_last_error(ERR_CANCELLED_);
    return nullptr;
}

static WINAPI BOOL tt_CryptUIDlgViewSignerInfoW(CRYPTUI_VIEWSIGNERINFO_STRUCTW_ *pcvsi)
{
    if (!pcvsi || !tt_mem_readable(pcvsi, sizeof(*pcvsi))) {
        tt_set_last_error(E_INVALIDARG_U32_);
        return FALSE;
    }
    CRYPTUI_VIEWSIGNERINFO_STRUCTW_ s{};
    memcpy(&s, pcvsi, sizeof(s));
    if (s.dwSize != sizeof(CRYPTUI_VIEWSIGNERINFO_STRUCTW_) || !s.pSignerInfo) {
        tt_set_last_error(E_INVALIDARG_U32_);
        return FALSE;
    }
    tt_set_last_error(ERR_CANCELLED_);
    return FALSE;
}

static WINAPI BOOL tt_CryptUIDlgViewSignerInfoA(CRYPTUI_VIEWSIGNERINFO_STRUCTA_ *pcvsi)
{
    if (!pcvsi || !tt_mem_readable(pcvsi, sizeof(*pcvsi))) {
        tt_set_last_error(E_INVALIDARG_U32_);
        return FALSE;
    }
    CRYPTUI_VIEWSIGNERINFO_STRUCTA_ s{};
    memcpy(&s, pcvsi, sizeof(s));
    if (s.dwSize != sizeof(CRYPTUI_VIEWSIGNERINFO_STRUCTA_) || !s.pSignerInfo) {
        tt_set_last_error(E_INVALIDARG_U32_);
        return FALSE;
    }
    tt_set_last_error(ERR_CANCELLED_);
    return FALSE;
}

static const WCHAR *choose_default_cert_store(const cr::CERT_CONTEXT *cc)
{
    static const WCHAR my_w[] = { 'M', 'Y', 0 };
    static const WCHAR ca_w[] = { 'C', 'A', 0 };
    static const WCHAR ab_w[] = { 'A', 'd', 'd', 'r', 'e', 's', 's', 'B', 'o', 'o', 'k', 0 };
    cr::CERT_CONTEXT ccs{};
    cr::CERT_INFO ci{};
    if (!cc || !tt_peek_copy(&ccs, cc, sizeof ccs) || !ccs.pCertInfo || !tt_peek_copy(&ci, ccs.pCertInfo, sizeof ci))
        return my_w;

    using get_prop_t = BOOL (WINAPI *)(const cr::CERT_CONTEXT *, DWORD, void *, DWORD *);
    if (auto pGetProp = C32_FN("CertGetCertificateContextProperty", get_prop_t)) {
        DWORD cb = 0;
        if (pGetProp(cc, 2 /* CERT_KEY_PROV_INFO_PROP_ID */, nullptr, &cb) ||
            pGetProp(cc, 5 /* CERT_KEY_CONTEXT_PROP_ID */, nullptr, &cb))
            return my_w;
    }

    using cmp_name_t = BOOL (WINAPI *)(DWORD, cr::BLOB *, cr::BLOB *);
    if (auto pCmp = C32_FN("CertCompareCertificateName", cmp_name_t)) {
        cr::BLOB iss = ci.Issuer, sub = ci.Subject;
        if (pCmp(X509_ASN_ENCODING_, &iss, &sub)) return ca_w;
    }

    using decode_t = BOOL (WINAPI *)(DWORD, const char *, const BYTE *, DWORD, DWORD, void *, DWORD *);
    auto pDecode = C32_FN("CryptDecodeObject", decode_t);
    size_t ebytes = 0;
    if (pDecode && ci.cExtension && ci.rgExtension &&
        tt::checked_mul((size_t)ci.cExtension, sizeof(cr::EXT), &ebytes) && tt_mem_readable(ci.rgExtension, ebytes)) {
        for (DWORD i = 0; i < ci.cExtension; i++) {
            cr::EXT ext{};
            std::string eoid;
            if (!tt_peek_copy(&ext, &ci.rgExtension[i], sizeof ext)) break;
            if (!ext.pszObjId || !tt_peek_guest_astr(ext.pszObjId, eoid) || eoid != "2.5.29.19") continue;
            if (ext.Value.pbData && ext.Value.cbData) {
                tt::TryBuf val;
                if (val.resize(ext.Value.cbData) && tt_probe_peek_copy(val.bytes(), ext.Value.pbData, ext.Value.cbData)) {
                    struct { BOOL fCA; BOOL fPathLenConstraint; DWORD dwPathLenConstraint; } bc2{};
                    DWORD cb = sizeof(bc2);
                    if (pDecode(X509_ASN_ENCODING_, (const char *)(uintptr_t)15 /* X509_BASIC_CONSTRAINTS2 */,
                                val.bytes(), (DWORD)val.size(), 0, &bc2, &cb) && bc2.fCA)
                        return ca_w;
                }
            }
            break;
        }
    }
    return ab_w;
}

static bool store_matches_allow_flags(void *src_store, DWORD allow)
{
    using enum_cert_t = const cr::CERT_CONTEXT *(WINAPI *)(void *, const cr::CERT_CONTEXT *);
    using enum_crl_t  = const cr::CRL_CONTEXT *(WINAPI *)(void *, const cr::CRL_CONTEXT *);
    using enum_ctl_t  = const cr::CTL_CONTEXT *(WINAPI *)(void *, const cr::CTL_CONTEXT *);
    using free_cert_t = BOOL (WINAPI *)(const cr::CERT_CONTEXT *);
    using free_crl_t  = BOOL (WINAPI *)(const cr::CRL_CONTEXT *);
    using free_ctl_t  = BOOL (WINAPI *)(const cr::CTL_CONTEXT *);

    if (!(allow & CRYPTUI_WIZ_IMPORT_ALLOW_CERT_)) {
        if (auto p = C32_FN("CertEnumCertificatesInStore", enum_cert_t)) {
            if (const cr::CERT_CONTEXT *c = p(src_store, nullptr)) {
                if (auto f = C32_FN("CertFreeCertificateContext", free_cert_t)) f(c);
                return false;
            }
        }
    }
    if (!(allow & CRYPTUI_WIZ_IMPORT_ALLOW_CRL_)) {
        if (auto p = C32_FN("CertEnumCRLsInStore", enum_crl_t)) {
            if (const cr::CRL_CONTEXT *c = p(src_store, nullptr)) {
                if (auto f = C32_FN("CertFreeCRLContext", free_crl_t)) f(c);
                return false;
            }
        }
    }
    if (!(allow & CRYPTUI_WIZ_IMPORT_ALLOW_CTL_)) {
        if (auto p = C32_FN("CertEnumCTLsInStore", enum_ctl_t)) {
            if (const cr::CTL_CONTEXT *c = p(src_store, nullptr)) {
                if (auto f = C32_FN("CertFreeCTLContext", free_ctl_t)) f(c);
                return false;
            }
        }
    }
    return true;
}

static WINAPI BOOL tt_CryptUIWizImport(DWORD dwFlags, HWND hwndParent, const WCHAR *pwszWizardTitle,
                                       const CRYPTUI_WIZ_IMPORT_SRC_INFO_ *pImportSrc, void *hDestCertStore)
{
    (void)hwndParent; (void)pwszWizardTitle;
    if (pImportSrc) {
        if (!tt_mem_readable(pImportSrc, sizeof(*pImportSrc)) ||
            pImportSrc->dwSize != sizeof(CRYPTUI_WIZ_IMPORT_SRC_INFO_)) {
            tt_set_last_error(E_INVALIDARG_U32_);
            return FALSE;
        }
    }
    if (!(dwFlags & CRYPTUI_WIZ_NO_UI_)) {
        tt_set_last_error(ERR_CANCELLED_);
        return FALSE;
    }
    if (!pImportSrc) {
        tt_set_last_error(E_INVALIDARG_U32_);
        return FALSE;
    }
    CRYPTUI_WIZ_IMPORT_SRC_INFO_ src{};
    memcpy(&src, pImportSrc, sizeof(src));

    DWORD allow = dwFlags & CRYPTUI_WIZ_IMPORT_ALLOW_MASK_;
    if (allow) {
        if ((src.dwSubjectChoice == CRYPTUI_WIZ_IMPORT_CERT_ && !(allow & CRYPTUI_WIZ_IMPORT_ALLOW_CERT_)) ||
            (src.dwSubjectChoice == CRYPTUI_WIZ_IMPORT_CRL_  && !(allow & CRYPTUI_WIZ_IMPORT_ALLOW_CRL_)) ||
            (src.dwSubjectChoice == CRYPTUI_WIZ_IMPORT_CTL_  && !(allow & CRYPTUI_WIZ_IMPORT_ALLOW_CTL_))) {
            tt_set_last_error(E_INVALIDARG_U32_);
            return FALSE;
        }
        if (src.dwSubjectChoice == CRYPTUI_WIZ_IMPORT_STORE_) {
            if (!src.hCertStore || !store_matches_allow_flags(src.hCertStore, allow)) {
                tt_set_last_error(E_INVALIDARG_U32_);
                return FALSE;
            }
        }
    }

    using open_store_t  = void *(WINAPI *)(const char *, DWORD, ULONG_PTR, DWORD, const void *);
    using close_store_t = BOOL (WINAPI *)(void *, DWORD);
    using add_cert_t    = BOOL (WINAPI *)(void *, const cr::CERT_CONTEXT *, DWORD, const cr::CERT_CONTEXT **);
    using add_crl_t     = BOOL (WINAPI *)(void *, const cr::CRL_CONTEXT *, DWORD, const cr::CRL_CONTEXT **);
    using add_ctl_t     = BOOL (WINAPI *)(void *, const cr::CTL_CONTEXT *, DWORD, const cr::CTL_CONTEXT **);
    using pfx_is_t      = BOOL (WINAPI *)(cr::BLOB *);
    using pfx_imp_t     = void *(WINAPI *)(cr::BLOB *, const WCHAR *, DWORD);
    using query_obj_t   = BOOL (WINAPI *)(DWORD, const void *, DWORD, DWORD, DWORD, DWORD *, DWORD *, DWORD *, void **, void **, const void **);
    using free_cert_t   = BOOL (WINAPI *)(const cr::CERT_CONTEXT *);
    using free_crl_t    = BOOL (WINAPI *)(const cr::CRL_CONTEXT *);
    using free_ctl_t    = BOOL (WINAPI *)(const cr::CTL_CONTEXT *);

    auto pOpenStore  = C32_FN("CertOpenStore", open_store_t);
    auto pCloseStore = C32_FN("CertCloseStore", close_store_t);
    auto pAddCert    = C32_FN("CertAddCertificateContextToStore", add_cert_t);
    auto pAddCrl     = C32_FN("CertAddCRLContextToStore", add_crl_t);
    auto pAddCtl     = C32_FN("CertAddCTLContextToStore", add_ctl_t);
    if (!pOpenStore || !pCloseStore || !pAddCert) {
        tt_set_last_error(ERROR_NOT_SUPPORTED);
        return FALSE;
    }

    void *dest = hDestCertStore;
    bool owned_dest = false;
    if (!dest) {
        static const WCHAR my_w[] = { 'M', 'Y', 0 };
        const WCHAR *store_name = my_w;
        if (src.dwSubjectChoice == CRYPTUI_WIZ_IMPORT_CERT_ &&
            src.pCertContext && tt_mem_readable(src.pCertContext, sizeof(cr::CERT_CONTEXT))) {
            store_name = choose_default_cert_store(src.pCertContext);
        }
        DWORD loc = (dwFlags & CRYPTUI_WIZ_IMPORT_TO_LM_) ? CERT_SYS_STORE_LOCAL_MACHINE_ : CERT_SYS_STORE_CURRENT_USER_;
        dest = pOpenStore((const char *)10, 0, 0, loc, store_name);
        if (!dest) return FALSE;
        owned_dest = true;
    }

    BOOL ok = FALSE;
    switch (src.dwSubjectChoice) {
    case CRYPTUI_WIZ_IMPORT_CERT_:
        if (!src.pCertContext || !tt_mem_readable(src.pCertContext, sizeof(cr::CERT_CONTEXT))) {
            tt_set_last_error(E_INVALIDARG_U32_);
        } else {
            ok = pAddCert(dest, src.pCertContext, CERT_ADD_REPLACE_EXISTING_, nullptr);
        }
        break;
    case CRYPTUI_WIZ_IMPORT_CRL_:
        if (!src.pCRLContext || !tt_mem_readable(src.pCRLContext, sizeof(cr::CRL_CONTEXT)) || !pAddCrl) {
            tt_set_last_error(E_INVALIDARG_U32_);
        } else {
            ok = pAddCrl(dest, src.pCRLContext, CERT_ADD_REPLACE_EXISTING_, nullptr);
        }
        break;
    case CRYPTUI_WIZ_IMPORT_CTL_:
        if (!src.pCTLContext || !tt_mem_readable(src.pCTLContext, sizeof(cr::CTL_CONTEXT)) || !pAddCtl) {
            tt_set_last_error(E_INVALIDARG_U32_);
        } else {
            ok = pAddCtl(dest, src.pCTLContext, CERT_ADD_REPLACE_EXISTING_, nullptr);
        }
        break;
    case CRYPTUI_WIZ_IMPORT_STORE_:
        if (!src.hCertStore) {
            tt_set_last_error(E_INVALIDARG_U32_);
        } else {
            ok = copy_store_contents(src.hCertStore, dest) ? TRUE : FALSE;
        }
        break;
    case CRYPTUI_WIZ_IMPORT_FILE_: {
        if (!src.pwszFileName) { tt_set_last_error(E_INVALIDARG_U32_); break; }
        tt::TryBuf data;
        if (!read_host_file_try(src.pwszFileName, data) || data.size() == 0) {
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            break;
        }
        if (data.size() > UINT32_MAX) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            break;
        }
        cr::BLOB blob{ (DWORD)data.size(), (BYTE *)data.data() };
        auto pPfxIs = C32_FN("PFXIsPFXBlob", pfx_is_t);
        auto pPfxImp = C32_FN("PFXImportCertStore", pfx_imp_t);
        if (pPfxIs && pPfxImp && pPfxIs(&blob)) {
            CleanWStr pw_copy;
            bool pw_oom = false;
            if (!copy_opt_guest_pw(src.pwszPassword, pw_copy, &pw_oom)) {
                tt_set_last_error(pw_oom ? ERROR_NOT_ENOUGH_MEMORY : E_INVALIDARG_U32_);
            } else {
                void *pfx_store = pPfxImp(&blob, src.pwszPassword ? pw_copy.data() : nullptr, src.dwFlags);
                if (pfx_store) {
                    if (allow && !store_matches_allow_flags(pfx_store, allow)) {
                        tt_set_last_error(E_INVALIDARG_U32_);
                    } else {
                        ok = copy_store_contents(pfx_store, dest) ? TRUE : FALSE;
                    }
                    pCloseStore(pfx_store, 0);
                }
            }
        } else {
            using mk_crl_t = const cr::CRL_CONTEXT *(WINAPI *)(DWORD, const BYTE *, DWORD);
            using mk_ctl_t = const cr::CTL_CONTEXT *(WINAPI *)(DWORD, const BYTE *, DWORD);
            auto pMkCtl = C32_FN("CertCreateCTLContext", mk_ctl_t);
            if (const cr::CTL_CONTEXT *ctl = pMkCtl ? pMkCtl(0x00010001u, blob.pbData, blob.cbData) : nullptr) {
                /* Check CTL before CryptQueryObject because DER CTLs are PKCS#7 SignedData (ct == 8) */
                if (allow && !(allow & CRYPTUI_WIZ_IMPORT_ALLOW_CTL_))
                    tt_set_last_error(E_INVALIDARG_U32_);
                else
                    ok = pAddCtl && pAddCtl(dest, ctl, CERT_ADD_REPLACE_EXISTING_, nullptr);
                if (auto pF = C32_FN("CertFreeCTLContext", free_ctl_t)) pF(ctl);
            } else {
                auto pQuery = C32_FN("CryptQueryObject", query_obj_t);
                bool queried = false;
                if (pQuery) {
                    DWORD ct = 0;
                    void *qstore = nullptr;
                    const void *qctx = nullptr;
                    constexpr DWORD CERT_QUERY_OBJ_BLOB_ = 2u;
                    constexpr DWORD CERT_QUERY_CONTENT_ALL_ = 0x3FFFu;
                    constexpr DWORD CERT_QUERY_FORMAT_ALL_  = 0x000Eu;
                    if (pQuery(CERT_QUERY_OBJ_BLOB_, &blob, CERT_QUERY_CONTENT_ALL_, CERT_QUERY_FORMAT_ALL_,
                               0, nullptr, &ct, nullptr, &qstore, nullptr, &qctx)) {
                        queried = true;
                        bool allowed = true;
                        if (allow) {
                            if (qstore && !store_matches_allow_flags(qstore, allow)) allowed = false;
                            if (qctx && ((ct == 1 /* CERT */ && !(allow & CRYPTUI_WIZ_IMPORT_ALLOW_CERT_)) ||
                                         (ct == 3 /* CRL */  && !(allow & CRYPTUI_WIZ_IMPORT_ALLOW_CRL_)) ||
                                         (ct == 2 /* CTL */  && !(allow & CRYPTUI_WIZ_IMPORT_ALLOW_CTL_))))
                                allowed = false;
                        }
                        if (!allowed) {
                            tt_set_last_error(E_INVALIDARG_U32_);
                        } else {
                            if (qstore) ok = copy_store_contents(qstore, dest) ? TRUE : FALSE;
                            if (qctx) {
                                if (ct == 1 /* CERT */)
                                    ok = pAddCert(dest, (const cr::CERT_CONTEXT *)qctx, CERT_ADD_REPLACE_EXISTING_, nullptr);
                                else if (ct == 3 /* CRL */)
                                    ok = pAddCrl && pAddCrl(dest, (const cr::CRL_CONTEXT *)qctx, CERT_ADD_REPLACE_EXISTING_, nullptr);
                                else if (ct == 2 /* CTL */)
                                    ok = pAddCtl && pAddCtl(dest, (const cr::CTL_CONTEXT *)qctx, CERT_ADD_REPLACE_EXISTING_, nullptr);
                            }
                        }
                        if (qstore) pCloseStore(qstore, 0);
                        if (qctx) {
                            if (ct == 1) { if (auto pF = C32_FN("CertFreeCertificateContext", free_cert_t)) pF((const cr::CERT_CONTEXT *)qctx); }
                            else if (ct == 3) { if (auto pF = C32_FN("CertFreeCRLContext", free_crl_t)) pF((const cr::CRL_CONTEXT *)qctx); }
                            else if (ct == 2) { if (auto pF = C32_FN("CertFreeCTLContext", free_ctl_t)) pF((const cr::CTL_CONTEXT *)qctx); }
                        }
                    }
                }
                if (!queried) {
                    DWORD qerr = tt_get_last_error();
                    auto pMkCrl = C32_FN("CertCreateCRLContext", mk_crl_t);
                    if (const cr::CRL_CONTEXT *crl = pMkCrl ? pMkCrl(X509_ASN_ENCODING_, blob.pbData, blob.cbData) : nullptr) {
                        if (allow && !(allow & CRYPTUI_WIZ_IMPORT_ALLOW_CRL_))
                            tt_set_last_error(E_INVALIDARG_U32_);
                        else
                            ok = pAddCrl && pAddCrl(dest, crl, CERT_ADD_REPLACE_EXISTING_, nullptr);
                        if (auto pF = C32_FN("CertFreeCRLContext", free_crl_t)) pF(crl);
                    } else {
                        tt_set_last_error(qerr);
                    }
                }
            }
        }
        if (data.size()) explicit_bzero((void *)const_cast<char *>(data.data()), data.size());
        break;
    }
    default:
        tt_set_last_error(E_INVALIDARG_U32_);
        break;
    }

    if (owned_dest) pCloseStore(dest, 0);
    return ok;
}

static WINAPI BOOL tt_CryptUIWizExport(DWORD dwFlags, HWND hwndParent, const WCHAR *pwszWizardTitle,
                                       const CRYPTUI_WIZ_EXPORT_INFO_ *pExportInfo, void *pvoid)
{
    (void)hwndParent; (void)pwszWizardTitle;
    CRYPTUI_WIZ_EXPORT_INFO_ info{};
    if (!pExportInfo || !tt_peek_copy(&info, pExportInfo, sizeof(info))) {
        tt_set_last_error(E_INVALIDARG_U32_);
        return FALSE;
    }
    if (info.dwSize != sizeof(CRYPTUI_WIZ_EXPORT_INFO_)) {
        tt_set_last_error(E_INVALIDARG_U32_);
        return FALSE;
    }
    if (!(dwFlags & CRYPTUI_WIZ_NO_UI_)) {
        tt_set_last_error(ERR_CANCELLED_);
        return FALSE;
    }
    if (!info.pwszExportFileName) {
        tt_set_last_error(E_INVALIDARG_U32_);
        return FALSE;
    }

    using open_store_t  = void *(WINAPI *)(const char *, DWORD, ULONG_PTR, DWORD, const void *);
    using close_store_t = BOOL (WINAPI *)(void *, DWORD);
    using save_store_t  = BOOL (WINAPI *)(void *, DWORD, DWORD, DWORD, void *, DWORD);
    using add_cert_t    = BOOL (WINAPI *)(void *, const cr::CERT_CONTEXT *, DWORD, const cr::CERT_CONTEXT **);
    using bin_to_str_t  = BOOL (WINAPI *)(const BYTE *, DWORD, DWORD, char *, DWORD *);
    using pfx_exp_t     = BOOL (WINAPI *)(void *, cr::BLOB *, const WCHAR *, void *, DWORD);

    auto pOpenStore  = C32_FN("CertOpenStore", open_store_t);
    auto pCloseStore = C32_FN("CertCloseStore", close_store_t);
    auto pSaveStore  = C32_FN("CertSaveStore", save_store_t);
    auto pAddCert    = C32_FN("CertAddCertificateContextToStore", add_cert_t);

    auto save_store_blob = [&](void *store, DWORD save_as) -> BOOL {
        if (!pSaveStore || !store) { tt_set_last_error(E_INVALIDARG_U32_); return FALSE; }
        cr::BLOB out{ 0, nullptr };
        if (!pSaveStore(store, X509_ASN_ENCODING_ | PKCS_7_ASN_ENCODING_, save_as,
                        CERT_STORE_SAVE_TO_MEMORY_, &out, 0) || out.cbData == 0)
            return FALSE;
        std::vector<BYTE> buf;
        if (!tt::try_vec_grow(buf, out.cbData)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        buf.resize(out.cbData);
        out.pbData = buf.data();
        if (!pSaveStore(store, X509_ASN_ENCODING_ | PKCS_7_ASN_ENCODING_, save_as,
                        CERT_STORE_SAVE_TO_MEMORY_, &out, 0))
            return FALSE;
        return write_host_file(info.pwszExportFileName, buf.data(), out.cbData) ? TRUE : FALSE;
    };

    switch (info.dwSubjectChoice) {
    case CRYPTUI_WIZ_EXPORT_CERT_: {
        cr::CERT_CONTEXT cc_snap{};
        if (!info.pCertContext || !tt_peek_copy(&cc_snap, info.pCertContext, sizeof(cc_snap))) {
            tt_set_last_error(E_INVALIDARG_U32_);
            return FALSE;
        }
        DWORD fmt = CRYPTUI_WIZ_EXPORT_FMT_DER_;
        CRYPTUI_WIZ_EXPORT_CERTCONTEXT_INFO_ cci{};
        if (pvoid) {
            if (!tt_peek_copy(&cci, pvoid, sizeof(cci))) { tt_set_last_error(E_INVALIDARG_U32_); return FALSE; }
            if (cci.dwSize != sizeof(cci)) { tt_set_last_error(E_INVALIDARG_U32_); return FALSE; }
            fmt = cci.dwExportFormat;
        }
        const cr::CERT_CONTEXT *cc = info.pCertContext;
        if (fmt == CRYPTUI_WIZ_EXPORT_FMT_DER_ || fmt == CRYPTUI_WIZ_EXPORT_FMT_B64_) {
            if (!cc_snap.pbCertEncoded || !cc_snap.cbCertEncoded) {
                tt_set_last_error(E_INVALIDARG_U32_);
                return FALSE;
            }
            tt::TryBuf der;
            if (!der.resize(cc_snap.cbCertEncoded)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            if (!tt_probe_peek_copy(der.bytes(), cc_snap.pbCertEncoded, cc_snap.cbCertEncoded)) {
                tt_set_last_error(E_INVALIDARG_U32_);
                return FALSE;
            }
            if (fmt == CRYPTUI_WIZ_EXPORT_FMT_DER_)
                return write_host_file(info.pwszExportFileName, der.bytes(), der.size()) ? TRUE : FALSE;
            auto pB2S = C32_FN("CryptBinaryToStringA", bin_to_str_t);
            if (!pB2S) {
                tt_set_last_error(E_INVALIDARG_U32_);
                return FALSE;
            }
            DWORD cch = 0;
            if (!pB2S(der.bytes(), (DWORD)der.size(), CRYPT_STRING_BASE64HEADER_ | CRYPT_STRING_NOCR_, nullptr, &cch) || !cch)
                return FALSE;
            std::vector<char> pem;
            if (!tt::try_vec_grow(pem, cch)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            pem.resize(cch);
            if (!pB2S(der.bytes(), (DWORD)der.size(), CRYPT_STRING_BASE64HEADER_ | CRYPT_STRING_NOCR_, pem.data(), &cch))
                return FALSE;
            size_t slen = strnlen(pem.data(), cch);
            return write_host_file(info.pwszExportFileName, (const BYTE *)pem.data(), slen) ? TRUE : FALSE;
        }
        if (!pOpenStore || !pCloseStore || !pAddCert) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
        void *tmp = pOpenStore((const char *)2 /* CERT_STORE_PROV_MEMORY */, 0, 0, 0, nullptr);
        if (!tmp) return FALSE;
        BOOL ok = pAddCert(tmp, cc, CERT_ADD_REPLACE_EXISTING_, nullptr);
        if (ok) {
            if (fmt == CRYPTUI_WIZ_EXPORT_FMT_PKCS7_) {
                ok = save_store_blob(tmp, CERT_STORE_SAVE_AS_PKCS7_);
            } else if (fmt == CRYPTUI_WIZ_EXPORT_FMT_SER_) {
                ok = save_store_blob(tmp, CERT_STORE_SAVE_AS_STORE_);
            } else if (fmt == CRYPTUI_WIZ_EXPORT_FMT_PFX_) {
                auto pPfxExp = C32_FN("PFXExportCertStoreEx", pfx_exp_t);
                CleanWStr pw_copy;
                bool pw_oom = false;
                if (!pPfxExp) { tt_set_last_error(ERROR_NOT_SUPPORTED); ok = FALSE; }
                else if (!copy_opt_guest_pw(cci.pwszPassword, pw_copy, &pw_oom)) { tt_set_last_error(pw_oom ? ERROR_NOT_ENOUGH_MEMORY : E_INVALIDARG_U32_); ok = FALSE; }
                else {
                    const WCHAR *pw_ptr = cci.pwszPassword ? pw_copy.data() : nullptr;
                    cr::BLOB pfx{ 0, nullptr };
                    DWORD pf = cci.fExportPrivateKeys ? EXPORT_PRIVATE_KEYS_ : 0u;
                    ok = pPfxExp(tmp, &pfx, pw_ptr, nullptr, pf) && pfx.cbData > 0;
                    if (ok) {
                        BYTE *buf = (BYTE *)malloc(pfx.cbData);
                        if (!buf) {
                            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                            ok = FALSE;
                        } else {
                            pfx.pbData = buf;
                            ok = pPfxExp(tmp, &pfx, pw_ptr, nullptr, pf) &&
                                 write_host_file(info.pwszExportFileName, buf, pfx.cbData);
                            explicit_bzero(buf, pfx.cbData);
                            free(buf);
                        }
                    }
                }
            } else {
                tt_set_last_error(E_INVALIDARG_U32_);
                ok = FALSE;
            }
        }
        pCloseStore(tmp, 0);
        return ok;
    }
    case CRYPTUI_WIZ_EXPORT_CRL_: {
        cr::CRL_CONTEXT crl_snap{};
        if (!info.pCRLContext || !tt_peek_copy(&crl_snap, info.pCRLContext, sizeof(crl_snap)) ||
            !crl_snap.pbCrlEncoded || !crl_snap.cbCrlEncoded ||
            !tt_mem_readable(crl_snap.pbCrlEncoded, crl_snap.cbCrlEncoded)) {
            tt_set_last_error(E_INVALIDARG_U32_);
            return FALSE;
        }
        tt::TryBuf der;
        if (!der.resize(crl_snap.cbCrlEncoded)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        if (!tt_probe_peek_copy(der.bytes(), crl_snap.pbCrlEncoded, crl_snap.cbCrlEncoded)) {
            tt_set_last_error(E_INVALIDARG_U32_);
            return FALSE;
        }
        return write_host_file(info.pwszExportFileName, der.bytes(), der.size()) ? TRUE : FALSE;
    }
    case CRYPTUI_WIZ_EXPORT_CTL_: {
        cr::CTL_CONTEXT ctl_snap{};
        if (!info.pCTLContext || !tt_peek_copy(&ctl_snap, info.pCTLContext, sizeof(ctl_snap)) ||
            !ctl_snap.pbCtlEncoded || !ctl_snap.cbCtlEncoded ||
            !tt_mem_readable(ctl_snap.pbCtlEncoded, ctl_snap.cbCtlEncoded)) {
            tt_set_last_error(E_INVALIDARG_U32_);
            return FALSE;
        }
        tt::TryBuf der;
        if (!der.resize(ctl_snap.cbCtlEncoded)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        if (!tt_probe_peek_copy(der.bytes(), ctl_snap.pbCtlEncoded, ctl_snap.cbCtlEncoded)) {
            tt_set_last_error(E_INVALIDARG_U32_);
            return FALSE;
        }
        return write_host_file(info.pwszExportFileName, der.bytes(), der.size()) ? TRUE : FALSE;
    }
    case CRYPTUI_WIZ_EXPORT_STORE_:
        return save_store_blob(info.hCertStore, CERT_STORE_SAVE_AS_STORE_);
    case CRYPTUI_WIZ_EXPORT_STORE_CERTS_:
        return save_store_blob(info.hCertStore, CERT_STORE_SAVE_AS_PKCS7_);
    default:
        tt_set_last_error(E_INVALIDARG_U32_);
        return FALSE;
    }
}

static WINAPI BOOL tt_CryptUIWizFreeDigitalSignContext(CRYPTUI_WIZ_DIGITAL_SIGN_CONTEXT_ *pSignContext)
{
    if (!pSignContext) {
        tt_set_last_error(E_INVALIDARG_U32_);
        return FALSE;
    }
    BYTE *orig_blob = nullptr;
    {
        auto &tr = sign_ctx_tracker();
        tt::SysvScopedLock lk(tr.mu);
        auto it = tr.live.find(pSignContext);
        if (it == tr.live.end()) {
            tt_set_last_error(E_INVALIDARG_U32_);
            return FALSE;
        }
        orig_blob = it->second.blob;
        tr.live.erase(it);
    }
    free(orig_blob);
    free(pSignContext);
    return TRUE;
}

struct SavedSignSubj {
    tt::TryBuf buf;
    int fd = -1;
    SavedSignSubj *next_retired = nullptr;
    ~SavedSignSubj() { if (fd >= 0) close(fd); }
};
static SavedSignSubj *g_retired_sign_subjs = nullptr;
static void drain_retired_sign_subjs();
TT_RETIRE_DRAIN_HOOK(g_sign_subj_drain_hook, drain_retired_sign_subjs)
static void repush_retired_sign_subjs(void *p)
{
    auto *rem = static_cast<SavedSignSubj *>(p);
    if (!rem) return;
    SavedSignSubj *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    SavedSignSubj *h = __atomic_load_n(&g_retired_sign_subjs, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_sign_subjs, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_sign_subj_drain_hook);
}
static void drain_retired_sign_subjs()
{
    if (__builtin_expect(__atomic_load_n(&g_retired_sign_subjs, __ATOMIC_ACQUIRE) == nullptr, 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_sign_subj_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, repush_retired_sign_subjs, /*at_end=*/true);
    SavedSignSubj *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_retired_sign_subjs, (SavedSignSubj *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        SavedSignSubj *n = nullptr;
        {
            tt::NoStop ns;
            n = list->next_retired;
            repush.held(n);
            list->next_retired = nullptr;
        }
        delete list;
        list = n;
    }
    repush.end();
}

static WINAPI BOOL tt_CryptUIWizDigitalSign(DWORD dwFlags, HWND hwndParent, const WCHAR *pwszWizardTitle,
                                            const CRYPTUI_WIZ_DIGITAL_SIGN_INFO_ *pDigitalSignInfo,
                                            CRYPTUI_WIZ_DIGITAL_SIGN_CONTEXT_ **ppSignContext)
{
    (void)hwndParent; (void)pwszWizardTitle;
    drain_retired_sign_subjs();
    if (ppSignContext) {
        if (!tt_mem_writable(ppSignContext, sizeof(*ppSignContext))) {
            tt_set_last_error(E_INVALIDARG_U32_);
            return FALSE;
        }
        *ppSignContext = nullptr;
    }
    if (!pDigitalSignInfo || !tt_mem_readable(pDigitalSignInfo, sizeof(*pDigitalSignInfo))) {
        tt_set_last_error(E_INVALIDARG_U32_);
        return FALSE;
    }
    CRYPTUI_WIZ_DIGITAL_SIGN_INFO_ info{};
    memcpy(&info, pDigitalSignInfo, sizeof(info));
    if (info.dwSize != sizeof(CRYPTUI_WIZ_DIGITAL_SIGN_INFO_)) {
        tt_set_last_error(E_INVALIDARG_U32_);
        return FALSE;
    }
    if (!(dwFlags & CRYPTUI_WIZ_NO_UI_)) {
        tt_set_last_error(ERR_CANCELLED_);
        return FALSE;
    }

    /* Resolve subject (blob in RAM or streaming fd for arbitrarily large files) */
    tt::TryBuf subject_data;
    int subject_fd = -1;
    if (info.dwSubjectChoice == CRYPTUI_WIZ_DS_BLOB_) {
        if (!info.pSignBlobInfo || !tt_mem_readable(info.pSignBlobInfo, sizeof(*info.pSignBlobInfo))) {
            tt_set_last_error(E_INVALIDARG_U32_);
            return FALSE;
        }
        CRYPTUI_WIZ_DIGITAL_SIGN_BLOB_INFO_ bi{};
        memcpy(&bi, info.pSignBlobInfo, sizeof(bi));
        if (bi.dwSize != sizeof(bi) || !bi.cbBlob ||
            !bi.pbBlob || !tt_mem_readable(bi.pbBlob, bi.cbBlob)) {
            tt_set_last_error(E_INVALIDARG_U32_);
            return FALSE;
        }
        BYTE stack_chunk[2048];
        BYTE *heap_chunk = (BYTE *)malloc(65536);
        BYTE *chunk = heap_chunk ? heap_chunk : stack_chunk;
        size_t chunk_sz = heap_chunk ? 65536u : sizeof(stack_chunk);
        bool copy_ok = true;
        for (DWORD off = 0; off < bi.cbBlob;) {
            size_t take = std::min<size_t>((size_t)(bi.cbBlob - off), chunk_sz);
            if (!tt_peek_copy(chunk, bi.pbBlob + off, take)) {
                tt_set_last_error(E_INVALIDARG_U32_);
                copy_ok = false;
                break;
            }
            if (!subject_data.append(chunk, take)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                copy_ok = false;
                break;
            }
            off += (DWORD)take;
        }
        free(heap_chunk);
        if (!copy_ok) return FALSE;
    } else if (info.dwSubjectChoice == CRYPTUI_WIZ_DS_FILE_) {
        subject_fd = info.pwszFileName ? open_host_file_ro(info.pwszFileName) : -1;
        if (subject_fd < 0) {
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            return FALSE;
        }
    } else {
        tt_set_last_error(E_INVALIDARG_U32_);
        return FALSE;
    }

    struct FdCloser {
        int fd;
        ~FdCloser() { if (fd >= 0) close(fd); }
    } subj_fd_guard{ subject_fd };

    /* Resolve signing cert */
    const cr::CERT_CONTEXT *signer = nullptr;
    bool owned_signer = false;
    using dup_cert_t  = const cr::CERT_CONTEXT *(WINAPI *)(const cr::CERT_CONTEXT *);
    using free_cert_t = BOOL (WINAPI *)(const cr::CERT_CONTEXT *);
    using enum_cert_t = const cr::CERT_CONTEXT *(WINAPI *)(void *, const cr::CERT_CONTEXT *);

    if (info.dwSigningCertChoice == CRYPTUI_WIZ_DS_CERT_) {
        if (!info.pSigningCertContext || !tt_mem_readable(info.pSigningCertContext, sizeof(cr::CERT_CONTEXT))) {
            tt_set_last_error(E_INVALIDARG_U32_);
            return FALSE;
        }
        signer = info.pSigningCertContext;
    } else if (info.dwSigningCertChoice == CRYPTUI_WIZ_DS_STORE_) {
        if (!info.pSigningCertStore || !tt_mem_readable(info.pSigningCertStore, sizeof(*info.pSigningCertStore))) {
            tt_set_last_error(E_INVALIDARG_U32_);
            return FALSE;
        }
        CRYPTUI_WIZ_DIGITAL_SIGN_STORE_INFO_ si{};
        memcpy(&si, info.pSigningCertStore, sizeof(si));
        size_t st_bytes = 0;
        if (si.dwSize != sizeof(si) || !si.cCertStore ||
            !si.rghCertStore || !tt::checked_mul((size_t)si.cCertStore, sizeof(void *), &st_bytes) ||
            !tt_mem_readable(si.rghCertStore, st_bytes)) {
            tt_set_last_error(E_INVALIDARG_U32_);
            return FALSE;
        }
        if (si.pFilterCallback && !tt_code_callable((const void *)si.pFilterCallback)) {
            tt_set_last_error(E_INVALIDARG_U32_);
            return FALSE;
        }
        auto pEnum = C32_FN("CertEnumCertificatesInStore", enum_cert_t);
        auto pDup  = C32_FN("CertDuplicateCertificateContext", dup_cert_t);
        auto pFree = C32_FN("CertFreeCertificateContext", free_cert_t);
        if (pEnum && pDup) {
            void **stores = (void **)malloc(st_bytes);
            if (!stores) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            tt::UnwindUndo stores_undo(stores, free);
            if (!tt_peek_copy(stores, si.rghCertStore, st_bytes)) {
                stores_undo.end();
                free(stores);
                tt_set_last_error(E_INVALIDARG_U32_);
                return FALSE;
            }
            SavedSignSubj *saved_subj = nullptr;
            if (si.pFilterCallback) {
                saved_subj = new (std::nothrow) SavedSignSubj{ std::move(subject_data), subj_fd_guard.fd, nullptr };
                if (!saved_subj) {
                    stores_undo.end();
                    free(stores);
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
                subj_fd_guard.fd = -1;
            }
            tt::UnwindUndo subj_drain_undo(saved_subj, [](void *p) {
                if (p) drain_retired_sign_subjs();
            }, /*at_end=*/false);
            tt::UnwindUndo subj_undo(saved_subj, [](void *p) {
                auto *s = (SavedSignSubj *)p;
                if (!s) return;
                if (s->fd >= 0) { close(s->fd); s->fd = -1; }
                SavedSignSubj *h = __atomic_load_n(&g_retired_sign_subjs, __ATOMIC_RELAXED);
                do { s->next_retired = h; }
                while (!__atomic_compare_exchange_n(&g_retired_sign_subjs, &h, s, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
                tt_retire_drain_mark(&g_sign_subj_drain_hook);
            }, /*at_end=*/true);
            for (DWORD i = 0; i < si.cCertStore; i++) {
                if (signer) break;
                void *st = stores[i];
                if (!st) continue;
                const cr::CERT_CONTEXT *c = nullptr;
                while ((c = pEnum(st, c)) != nullptr) {
                    tt::UnwindUndo c_undo((void *)c, [](void *p) {
                        if (auto f = C32_FN("CertFreeCertificateContext", free_cert_t)) f((const cr::CERT_CONTEXT *)p);
                    });
                    BOOL init_sel = FALSE;
                    BOOL keep = TRUE;
                    if (si.pFilterCallback) {
                        tt::AppCall app;
                        keep = si.pFilterCallback(c, &init_sel, si.pvCallbackData);
                    }
                    if (keep) {
                        signer = pDup(c);
                        owned_signer = true;
                        c_undo.end();
                        if (pFree) pFree(c);
                        break;
                    }
                }
            }
            if (saved_subj) {
                subj_undo.end();
                subj_drain_undo.end();
                subject_data = std::move(saved_subj->buf);
                subj_fd_guard.fd = saved_subj->fd;
                saved_subj->fd = -1;
                delete saved_subj;
            }
            stores_undo.end();
            free(stores);
        }
    } else {
        tt_set_last_error(E_INVALIDARG_U32_);
        return FALSE;
    }

    if (!signer) {
        tt_set_last_error(cr::E_NOT_FOUND);
        return FALSE;
    }

    std::string hash_oid_buf = "2.16.840.1.101.3.4.2.1"; /* SHA-256 */
    if (info.pSignExtInfo && tt_mem_readable(info.pSignExtInfo, sizeof(*info.pSignExtInfo))) {
        CRYPTUI_WIZ_DIGITAL_SIGN_EXTENDED_INFO_ ei{};
        memcpy(&ei, info.pSignExtInfo, sizeof(ei));
        if (ei.dwSize == sizeof(ei) && ei.pszHashAlg) {
            std::string ho;
            if (tt_peek_guest_astr(ei.pszHashAlg, ho) && !ho.empty())
                hash_oid_buf = std::move(ho);
        }
    }
    const char *hash_oid = hash_oid_buf.c_str();

    BOOL ok = FALSE;
    BYTE *sig = nullptr;
    DWORD sig_len = 0;
    if (subj_fd_guard.fd >= 0) {
        /* Stream-sign arbitrarily large files in 64 KiB chunks via detached CryptMsg encoding */
        struct SIGNER_ENC_ {
            DWORD cbSize; cr::CERT_INFO *pCertInfo; ULONG_PTR hCryptProv; DWORD dwKeySpec;
            cr::ALGID HashAlgorithm; void *pvHashAuxInfo;
            DWORD cAuthAttr; cr::ATTR *rgAuthAttr; DWORD cUnauthAttr; cr::ATTR *rgUnauthAttr;
            cr::CERT_ID SignerId; cr::ALGID HashEncryptionAlgorithm; void *pvHashEncryptionAuxInfo;
        };
        struct SIGNED_ENC_V1_ {
            DWORD cbSize, cSigners; SIGNER_ENC_ *rgSigners;
            DWORD cCertEncoded; cr::BLOB *rgCertEncoded;
            DWORD cCrlEncoded; cr::BLOB *rgCrlEncoded;
        };
        using acq_key_t  = BOOL (WINAPI *)(const cr::CERT_CONTEXT *, DWORD, void *, ULONG_PTR *, DWORD *, BOOL *);
        using open_enc_t = void *(WINAPI *)(DWORD, DWORD, DWORD, const void *, const char *, void *);
        using msg_upd_t  = BOOL (WINAPI *)(void *, const BYTE *, DWORD, BOOL);
        using msg_prm_t  = BOOL (WINAPI *)(void *, DWORD, DWORD, void *, DWORD *);
        using msg_cls_t  = BOOL (WINAPI *)(void *);
        auto pAcq  = C32_FN("CryptAcquireCertificatePrivateKey", acq_key_t);
        auto pOpen = C32_FN("CryptMsgOpenToEncode", open_enc_t);
        auto pUpd  = C32_FN("CryptMsgUpdate", msg_upd_t);
        auto pPrm  = C32_FN("CryptMsgGetParam", msg_prm_t);
        auto pCls  = C32_FN("CryptMsgClose", msg_cls_t);
        if (!pAcq || !pOpen || !pUpd || !pPrm || !pCls) {
            tt_set_last_error(ERROR_NOT_SUPPORTED);
        } else {
            ULONG_PTR prov = 0;
            DWORD spec = 0;
            BOOL free_prov = FALSE;
            if (pAcq(signer, 1u /* CRYPT_ACQUIRE_CACHE_FLAG */ | 0x10000u /* ALLOW_NCRYPT */, nullptr, &prov, &spec, &free_prov)) {
                SIGNER_ENC_ se{};
                se.cbSize = (DWORD)offsetof(SIGNER_ENC_, SignerId);
                se.pCertInfo = signer->pCertInfo;
                se.hCryptProv = prov;
                se.dwKeySpec = spec;
                se.HashAlgorithm.pszObjId = (char *)hash_oid;
                cr::BLOB cert_blob{ signer->cbCertEncoded, signer->pbCertEncoded };
                SIGNED_ENC_V1_ sinfo{};
                sinfo.cbSize = sizeof(sinfo);
                sinfo.cSigners = 1;
                sinfo.rgSigners = &se;
                sinfo.cCertEncoded = 1;
                sinfo.rgCertEncoded = &cert_blob;
                void *hMsg = pOpen(X509_ASN_ENCODING_ | PKCS_7_ASN_ENCODING_, 4u /* CMSG_DETACHED_FLAG */,
                                   2u /* CMSG_SIGNED */, &sinfo, nullptr, nullptr);
                if (hMsg) {
                    BYTE stack_chunk[2048];
                    BYTE *heap_chunk = (BYTE *)malloc(65536);
                    BYTE *chunk = heap_chunk ? heap_chunk : stack_chunk;
                    size_t chunk_sz = heap_chunk ? 65536u : sizeof(stack_chunk);
                    uint64_t off = 0;
                    bool stream_ok = true;
                    for (;;) {
                        ssize_t r = tt_pread_some(subj_fd_guard.fd, chunk, chunk_sz, off);
                        if (r < 0) { tt_set_last_error(30u /* ERROR_READ_FAULT */); stream_ok = false; break; }
                        if (r == 0) break;
                        if (!pUpd(hMsg, chunk, (DWORD)r, FALSE)) { stream_ok = false; break; }
                        off += (uint64_t)r;
                    }
                    free(heap_chunk);
                    BYTE empty = 0;
                    if (stream_ok && pUpd(hMsg, &empty, 0, TRUE) && pPrm(hMsg, 2u /* CMSG_CONTENT_PARAM */, 0, nullptr, &sig_len) && sig_len > 0) {
                        sig = (BYTE *)malloc(sig_len);
                        if (!sig) {
                            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                        } else if (!pPrm(hMsg, 2u, 0, sig, &sig_len)) {
                            free(sig);
                            sig = nullptr;
                        }
                    }
                    DWORD saved_e = tt_get_last_error();
                    pCls(hMsg);
                    tt_set_last_error(saved_e);
                }
                if (free_prov) {
                    DWORD saved_e = tt_get_last_error();
                    if (spec == 0xFFFFFFFFu) {
                        static void *nfo_slot_ = nullptr;
                        if (auto fn = (LONG (WINAPI *)(ULONG_PTR))tt_cached_builtin(&nfo_slot_, "ncrypt", "NCryptFreeObject")) fn(prov);
                    } else {
                        static void *crc_slot_ = nullptr;
                        if (auto fn = (BOOL (WINAPI *)(ULONG_PTR, DWORD))tt_cached_builtin(&crc_slot_, "advapi32", "CryptReleaseContext")) fn(prov, 0);
                    }
                    tt_set_last_error(saved_e);
                }
            }
        }
    } else {
        using sign_msg_t = BOOL (WINAPI *)(CRYPT_SIGN_MESSAGE_PARA_MINI_ *, BOOL, DWORD, const BYTE **, DWORD *, BYTE *, DWORD *);
        auto pSignMsg = C32_FN("CryptSignMessage", sign_msg_t);
        if (pSignMsg) {
            CRYPT_SIGN_MESSAGE_PARA_MINI_ para{};
            para.cbSize = sizeof(para);
            para.dwMsgEncodingType = X509_ASN_ENCODING_ | PKCS_7_ASN_ENCODING_;
            para.pSigningCert = signer;
            para.HashAlgorithm.pszObjId = (char *)hash_oid;
            para.cMsgCert = 1;
            para.rgpMsgCert = &signer;

            const BYTE *arr[1] = { subject_data.size() == 0 ? (const BYTE *)"" : (const BYTE *)subject_data.data() };
            DWORD lens[1] = { (DWORD)subject_data.size() };
            if (pSignMsg(&para, TRUE, 1, arr, lens, nullptr, &sig_len) && sig_len > 0) {
                sig = (BYTE *)malloc(sig_len);
                if (!sig) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                } else if (!pSignMsg(&para, TRUE, 1, arr, lens, sig, &sig_len)) {
                    free(sig);
                    sig = nullptr;
                }
            }
        } else {
            tt_set_last_error(ERROR_NOT_SUPPORTED);
        }
    }

    if (sig) {
        if (ppSignContext) {
            auto *ctx = (CRYPTUI_WIZ_DIGITAL_SIGN_CONTEXT_ *)calloc(1, sizeof(CRYPTUI_WIZ_DIGITAL_SIGN_CONTEXT_));
            if (!ctx) {
                free(sig);
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            } else {
                ctx->cbSize = sizeof(*ctx);
                ctx->cbBlob = sig_len;
                ctx->pbBlob = sig;
                uint64_t my_gen = 0;
                bool ins_ok = false;
                {
                    auto &tr = sign_ctx_tracker();
                    tt::SysvScopedLock lk(tr.mu);
                    if (tt::try_hash_insert_probe(tr.live)) {
                        my_gen = ++tr.next_gen;
                        tr.live[ctx] = { sig, my_gen };
                        ins_ok = true;
                    }
                }
                if (!ins_ok) {
                    free(sig);
                    free(ctx);
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                } else if (!tt_probe_poke_copy(ppSignContext, &ctx, sizeof ctx)) {
                    bool owned = false;
                    {
                        auto &tr = sign_ctx_tracker();
                        tt::SysvScopedLock lk(tr.mu);
                        auto it = tr.live.find(ctx);
                        if (it != tr.live.end() && it->second.gen == my_gen) {
                            tr.live.erase(it);
                            owned = true;
                        }
                    }
                    if (owned) { free(sig); free(ctx); }
                    tt_set_last_error(ERROR_INVALID_PARAMETER);
                } else {
                    ok = TRUE;
                }
            }
        } else {
            free(sig);
            ok = TRUE;
        }
    }

    if (owned_signer) {
        if (auto pFree = C32_FN("CertFreeCertificateContext", free_cert_t)) pFree(signer);
    }
    return ok;
}

static WINAPI LONG tt_ACUIProviderInvokeUI(void *pInvokeInfo)
{
    if (!pInvokeInfo || !tt_mem_readable(pInvokeInfo, sizeof(DWORD))) return (LONG)0x80070057u; /* E_INVALIDARG */
    return (LONG)0x800B0100u; /* TRUST_E_NOSIGNATURE / non-interactive cancel */
}

static WINAPI const void *tt_CryptUIDlgSelectCA(const void *pSelectCAInfo)
{
    if (!pSelectCAInfo || !tt_mem_readable(pSelectCAInfo, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    tt_set_last_error(1223u /* ERROR_CANCELLED */);
    return nullptr;
}

static WINAPI BOOL tt_CryptUIDlgFreeCAContext(const void *pCAContext)
{
    if (!pCAContext) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static BOOL cryptui_view_struct_cancel(const void *info)
{
    if (!info || !tt_mem_readable(info, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD sz = 0;
    memcpy(&sz, info, sizeof sz);
    if (sz < sizeof(DWORD) * 4 || !tt_mem_readable(info, sz)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(1223u /* ERROR_CANCELLED */);
    return FALSE;
}

static WINAPI BOOL tt_CryptUIDlgViewCRLA(const void *pViewCRLInfo) { return cryptui_view_struct_cancel(pViewCRLInfo); }
static WINAPI BOOL tt_CryptUIDlgViewCRLW(const void *pViewCRLInfo) { return cryptui_view_struct_cancel(pViewCRLInfo); }
static WINAPI BOOL tt_CryptUIDlgViewCTLA(const void *pViewCTLInfo) { return cryptui_view_struct_cancel(pViewCTLInfo); }
static WINAPI BOOL tt_CryptUIDlgViewCTLW(const void *pViewCTLInfo) { return cryptui_view_struct_cancel(pViewCTLInfo); }

static WINAPI BOOL tt_CryptUIDlgViewCertificatePropertiesA(const void *pInfo, BOOL *pfPropertiesChanged)
{
    if (pfPropertiesChanged) {
        if (!tt_mem_writable(pfPropertiesChanged, sizeof *pfPropertiesChanged)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        *pfPropertiesChanged = FALSE;
    }
    return cryptui_view_struct_cancel(pInfo);
}

static WINAPI BOOL tt_CryptUIDlgViewCertificatePropertiesW(const void *pInfo, BOOL *pfPropertiesChanged)
{
    return tt_CryptUIDlgViewCertificatePropertiesA(pInfo, pfPropertiesChanged);
}

static WINAPI BOOL tt_CryptUIGetCertificatePropertiesPagesA(const void *pInfo, BOOL *pfPropertiesChanged,
                                                            void **ppPages, DWORD *pcPages)
{
    if (!ppPages || !tt_mem_writable(ppPages, sizeof *ppPages) ||
        !pcPages || !tt_mem_writable(pcPages, sizeof *pcPages)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (pfPropertiesChanged) {
        if (!tt_mem_writable(pfPropertiesChanged, sizeof *pfPropertiesChanged)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        *pfPropertiesChanged = FALSE;
    }
    *ppPages = nullptr;
    *pcPages = 0;
    if (!pInfo || !tt_mem_readable(pInfo, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

static WINAPI BOOL tt_CryptUIGetCertificatePropertiesPagesW(const void *pInfo, BOOL *pfPropertiesChanged,
                                                            void **ppPages, DWORD *pcPages)
{
    return tt_CryptUIGetCertificatePropertiesPagesA(pInfo, pfPropertiesChanged, ppPages, pcPages);
}

static WINAPI BOOL tt_CryptUIFreeCertificatePropertiesPagesA(const void *pInfo, void *pPages, DWORD cPages)
{
    (void)pInfo; (void)pPages;
    if (cPages == 0) return TRUE;
    return TRUE;
}

static WINAPI BOOL tt_CryptUIFreeCertificatePropertiesPagesW(const void *pInfo, void *pPages, DWORD cPages)
{
    return tt_CryptUIFreeCertificatePropertiesPagesA(pInfo, pPages, cPages);
}

static WINAPI BOOL tt_CryptUIGetViewSignaturesPagesA(const void *pInfo, void **ppPages, DWORD *pcPages)
{
    if (!ppPages || !tt_mem_writable(ppPages, sizeof *ppPages) ||
        !pcPages || !tt_mem_writable(pcPages, sizeof *pcPages)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *ppPages = nullptr;
    *pcPages = 0;
    if (!pInfo || !tt_mem_readable(pInfo, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

static WINAPI BOOL tt_CryptUIGetViewSignaturesPagesW(const void *pInfo, void **ppPages, DWORD *pcPages)
{
    return tt_CryptUIGetViewSignaturesPagesA(pInfo, ppPages, pcPages);
}

static WINAPI BOOL tt_CryptUIFreeViewSignaturesPagesA(void *pPages, DWORD cPages)
{
    if (!pPages) return TRUE;
    if (cPages == 0) {
        if (!tt_mem_readable(pPages, 1)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        return TRUE;
    }
    if (!tt_mem_readable(pPages, sizeof(void *))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_CryptUIFreeViewSignaturesPagesW(void *pPages, DWORD cPages)
{
    return tt_CryptUIFreeViewSignaturesPagesA(pPages, cPages);
}

static WINAPI void tt_CryptUIStartCertMgr(HWND hwnd, HANDLE hinst, char *cmdline, int show)
{
    (void)hinst; (void)show;
    CRYPTUI_CERT_MGR_STRUCT_ cm{};
    cm.dwSize = sizeof(cm);
    cm.hwndParent = hwnd;
    if (cmdline) {
        size_t len = 0;
        if (!tt_peek_len(cmdline, &len)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return;
        }
        if (len > 0) cm.pszInitUsageOID = cmdline;
    }
    tt_CryptUIDlgCertMgr(&cm);
}

static WINAPI BOOL tt_CryptUIWizBuildCTL(DWORD dwFlags, HWND hwndParent, const WCHAR *pwszWizardTitle,
                                         const void *pSrc, const void *pDest, const void **ppCTLContext)
{
    (void)dwFlags; (void)hwndParent; (void)pwszWizardTitle; (void)pSrc; (void)pDest;
    if (ppCTLContext) {
        if (!tt_mem_writable(ppCTLContext, sizeof *ppCTLContext)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        *ppCTLContext = nullptr;
    }
    tt_set_last_error(1223u /* ERROR_CANCELLED */);
    return FALSE;
}

static WINAPI BOOL tt_CryptUIWizCertRequest(DWORD dwFlags, HWND hwndParent, const WCHAR *pwszWizardTitle,
                                            const void *pCertRequestInfo, const void **ppCertContext, DWORD *pCAdwStatus)
{
    (void)dwFlags; (void)hwndParent; (void)pwszWizardTitle;
    if (ppCertContext) {
        if (!tt_mem_writable(ppCertContext, sizeof *ppCertContext)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        *ppCertContext = nullptr;
    }
    if (pCAdwStatus) {
        if (!tt_mem_writable(pCAdwStatus, sizeof *pCAdwStatus)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        *pCAdwStatus = 0;
    }
    if (!pCertRequestInfo || !tt_mem_readable(pCertRequestInfo, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

struct NoDsCertReq {
    DWORD status = 2u; /* CRYPTUI_WIZ_CERT_REQUEST_STATUS_REQUEST_CREATED */
    uint64_t gen = 0;
};
struct NoDsTracker {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    uint64_t next_gen = 0;
    std::unordered_map<void *, NoDsCertReq *> live;
};
static NoDsTracker *g_nods_tracker = nullptr;
static WINAPI __attribute__((noinline, cold)) NoDsTracker *nods_tracker_init_slow()
{
    alignas(NoDsTracker) static unsigned char buf[sizeof(NoDsTracker)];
    static NoDsTracker *s = new (buf) NoDsTracker();
    __atomic_store_n(&g_nods_tracker, s, __ATOMIC_RELEASE);
    return s;
}
static NoDsTracker &nods_tracker()
{
    NoDsTracker *p = __atomic_load_n(&g_nods_tracker, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? *p : *nods_tracker_init_slow();
}

static const cr::CERT_CONTEXT *create_local_self_signed_cert(const WCHAR *friendly_cn)
{
    using str_to_name_t = BOOL (WINAPI *)(DWORD, const WCHAR *, DWORD, void *, BYTE *, DWORD *, const WCHAR **);
    using self_sign_t   = const cr::CERT_CONTEXT *(WINAPI *)(ULONG_PTR, cr::BLOB *, DWORD, void *, void *, void *, void *, void *);
    auto pStrToName = C32_FN("CertStrToNameW", str_to_name_t);
    auto pSelfSign  = C32_FN("CertCreateSelfSignCertificate", self_sign_t);
    if (!pStrToName || !pSelfSign) return nullptr;

    static const char16_t kDefaultDn[] = u"CN=Titania Local Enroll";
    std::u16string dn = u"CN=";
    if (friendly_cn) {
        std::u16string cn;
        if (tt_peek_guest_wstr(friendly_cn, cn) && !cn.empty() && tt::try_str_reserve(dn, dn.size() + cn.size()))
            dn.append(cn);
    }
    if (dn.size() == 3) dn = kDefaultDn;

    DWORD cb = 0;
    if (!pStrToName(X509_ASN_ENCODING_, (const WCHAR *)dn.c_str(), 3u /* CERT_X500_NAME_STR */, nullptr, nullptr, &cb, nullptr) || !cb) {
        dn = kDefaultDn;
        cb = 0;
        if (!pStrToName(X509_ASN_ENCODING_, (const WCHAR *)dn.c_str(), 3u, nullptr, nullptr, &cb, nullptr) || !cb)
            return nullptr;
    }
    std::vector<BYTE> encoded;
    if (!tt::try_vec_grow(encoded, cb)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    encoded.resize(cb);
    if (!pStrToName(X509_ASN_ENCODING_, (const WCHAR *)dn.c_str(), 3u, nullptr, encoded.data(), &cb, nullptr))
        return nullptr;
    cr::BLOB subj{ cb, encoded.data() };
    return pSelfSign(0, &subj, 0, nullptr, nullptr, nullptr, nullptr, nullptr);
}

static WINAPI BOOL tt_CryptUIWizCreateCertRequestNoDS(DWORD dwFlags, const void *pCertRequestInfo, void **ppRequestContext)
{
    (void)dwFlags;
    if (!ppRequestContext || !tt_mem_writable(ppRequestContext, sizeof *ppRequestContext)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    void *null_ctx = nullptr;
    if (!tt_probe_poke_copy(ppRequestContext, &null_ctx, sizeof null_ctx)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD sz = 0;
    if (!pCertRequestInfo || !tt_probe_peek_copy(&sz, pCertRequestInfo, sizeof(sz))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (sz < sizeof(DWORD)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto *ctx = new (std::nothrow) NoDsCertReq();
    if (!ctx) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    uint64_t my_gen = 0;
    bool ins_ok = false;
    {
        auto &tr = nods_tracker();
        tt::SysvScopedLock lk(tr.mu);
        if (tt::try_hash_insert_probe(tr.live)) {
            my_gen = ++tr.next_gen;
            ctx->gen = my_gen;
            tr.live[ctx] = ctx;
            ins_ok = true;
        }
    }
    if (!ins_ok) {
        delete ctx;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    void *out_ctx = ctx;
    if (!tt_probe_poke_copy(ppRequestContext, &out_ctx, sizeof out_ctx)) {
        bool owned = false;
        {
            auto &tr = nods_tracker();
            tt::SysvScopedLock lk(tr.mu);
            auto it = tr.live.find(ctx);
            if (it != tr.live.end() && it->second == ctx && it->second->gen == my_gen) {
                tr.live.erase(it);
                owned = true;
            }
        }
        if (owned) delete ctx;
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_CryptUIWizFreeCertRequestNoDS(void *pRequestContext)
{
    if (!pRequestContext) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    NoDsCertReq *ctx = nullptr;
    {
        auto &tr = nods_tracker();
        tt::SysvScopedLock lk(tr.mu);
        auto it = tr.live.find(pRequestContext);
        if (it != tr.live.end()) {
            ctx = it->second;
            tr.live.erase(it);
        }
    }
    delete ctx;
    return TRUE;
}

static WINAPI BOOL tt_CryptUIWizQueryCertRequestNoDS(void *pRequestContext, DWORD *pdwStatus)
{
    if (!pRequestContext || !pdwStatus || !tt_mem_writable(pdwStatus, sizeof *pdwStatus)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD st = 0;
    bool found = false;
    {
        auto &tr = nods_tracker();
        tt::ScopedLock lk(tr.mu);
        auto it = tr.live.find(pRequestContext);
        if (it != tr.live.end()) {
            st = it->second->status;
            found = true;
        }
    }
    if (!found) {
        *pdwStatus = 0;
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    *pdwStatus = st;
    return TRUE;
}

static WINAPI BOOL tt_CryptUIWizSubmitCertRequestNoDS(void *pRequestContext, DWORD *pdwStatus, const void **ppCertContext)
{
    if (pdwStatus) {
        if (!tt_mem_writable(pdwStatus, sizeof *pdwStatus)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        *pdwStatus = 0;
    }
    if (ppCertContext) {
        if (!tt_mem_writable(ppCertContext, sizeof *ppCertContext)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        *ppCertContext = nullptr;
    }
    if (!pRequestContext) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    bool found = false;
    {
        auto &tr = nods_tracker();
        tt::SysvScopedLock lk(tr.mu);
        found = tr.live.find(pRequestContext) != tr.live.end();
    }
    if (!found) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    const cr::CERT_CONTEXT *cert = create_local_self_signed_cert(nullptr);
    if (!cert) {
        tt_set_last_error(ERROR_NOT_SUPPORTED);
        return FALSE;
    }
    {
        auto &tr = nods_tracker();
        tt::SysvScopedLock lk(tr.mu);
        auto it = tr.live.find(pRequestContext);
        if (it != tr.live.end()) it->second->status = 1u; /* CRYPTUI_WIZ_CERT_REQUEST_STATUS_SUCCEEDED */
    }
    if (pdwStatus) *pdwStatus = 1u;
    if (ppCertContext) {
        *ppCertContext = cert;
    } else if (auto pFree = C32_FN("CertFreeCertificateContext", BOOL (WINAPI *)(const cr::CERT_CONTEXT *))) {
        pFree(cert);
    }
    return TRUE;
}

static WINAPI LONG tt_EnrollmentCOMObjectFactory_getInstance(const void *rclsid, const void *riid, void **ppv)
{
    (void)rclsid; (void)riid;
    if (!ppv || !tt_mem_writable(ppv, sizeof *ppv)) return (LONG)0x80070057u;
    *ppv = nullptr;
    return (LONG)0x80040111u; /* CLASS_E_CLASSNOTAVAILABLE */
}

static WINAPI BOOL tt_I_CryptUIProtect(void *pProtectInfo, DWORD dwFlags, void *pvReserved)
{
    (void)dwFlags; (void)pvReserved;
    if (!pProtectInfo || !tt_mem_readable(pProtectInfo, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

static WINAPI BOOL tt_I_CryptUIProtectFailure(void *pProtectInfo, DWORD dwFlags, void *pvReserved)
{
    return tt_I_CryptUIProtect(pProtectInfo, dwFlags, pvReserved);
}

static WINAPI LONG tt_LocalEnroll(DWORD dwFlags, const WCHAR *pRequestString, void *pReserved,
                                  BOOL fKeyService, DWORD dwPurpose, BOOL fConfirmation,
                                  HWND hwndParent, const WCHAR *pwszConfirmTitle, UINT idsConfirmTitle,
                                  const WCHAR *pwszCALocation, const WCHAR *pwszCAName,
                                  void *pCertBlob, void *pHashBlob, void *pStoreBlob,
                                  void *pExtBlob, void *pAttrBlob, const WCHAR *pwszFriendlyName,
                                  const WCHAR *pwszDescription, const WCHAR *pwszUsageOID,
                                  const WCHAR *pwszCertType, void *pKeyProvInfo, DWORD dwKeySpec,
                                  DWORD dwGenKeyFlags, void *pCryptProv, const WCHAR *pwszStoreName,
                                  void *pStore, void *pCertContext, void *pRequestId)
{
    (void)dwFlags; (void)pRequestString; (void)pReserved; (void)fKeyService; (void)dwPurpose;
    (void)fConfirmation; (void)hwndParent; (void)pwszConfirmTitle; (void)idsConfirmTitle;
    (void)pwszCALocation; (void)pwszCAName; (void)pStoreBlob; (void)pExtBlob; (void)pAttrBlob;
    (void)pwszDescription; (void)pwszUsageOID; (void)pwszCertType; (void)pKeyProvInfo;
    (void)dwKeySpec; (void)dwGenKeyFlags; (void)pCryptProv; (void)pwszStoreName;

    if (pCertBlob && !tt_mem_writable(pCertBlob, sizeof(cr::BLOB))) return (LONG)E_INVALIDARG_U32_;
    if (pHashBlob && !tt_mem_writable(pHashBlob, sizeof(cr::BLOB))) return (LONG)E_INVALIDARG_U32_;
    if (pCertContext && !tt_mem_writable(pCertContext, sizeof(const cr::CERT_CONTEXT *))) return (LONG)E_INVALIDARG_U32_;
    if (pRequestId && !tt_mem_writable(pRequestId, sizeof(DWORD))) return (LONG)E_INVALIDARG_U32_;
    const cr::BLOB empty_blob{ 0, nullptr };
    const cr::CERT_CONTEXT *null_cert = nullptr;
    const DWORD zero_rid = 0;
    if (pCertBlob && !tt_poke_copy(pCertBlob, &empty_blob, sizeof(empty_blob))) return (LONG)E_INVALIDARG_U32_;
    if (pHashBlob && !tt_poke_copy(pHashBlob, &empty_blob, sizeof(empty_blob))) return (LONG)E_INVALIDARG_U32_;
    if (pCertContext && !tt_poke_copy(pCertContext, &null_cert, sizeof(null_cert))) return (LONG)E_INVALIDARG_U32_;
    if (pRequestId && !tt_poke_copy(pRequestId, &zero_rid, sizeof(zero_rid))) return (LONG)E_INVALIDARG_U32_;

    const cr::CERT_CONTEXT *cert = create_local_self_signed_cert(pwszFriendlyName);
    if (!cert) return (LONG)0x80070032u; /* HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED) */

    auto pFreeCert = C32_FN("CertFreeCertificateContext", BOOL (WINAPI *)(const cr::CERT_CONTEXT *));
    auto pAddCert  = C32_FN("CertAddCertificateContextToStore", BOOL (WINAPI *)(void *, const cr::CERT_CONTEXT *, DWORD, const cr::CERT_CONTEXT **));
    auto pGetProp  = C32_FN("CertGetCertificateContextProperty", BOOL (WINAPI *)(const cr::CERT_CONTEXT *, DWORD, void *, DWORD *));

    BYTE *der = nullptr;
    if (pCertBlob) {
        der = (BYTE *)tt_LocalAlloc(0x0040u /* LPTR */, cert->cbCertEncoded);
        if (!der) {
            if (pFreeCert) pFreeCert(cert);
            return (LONG)0x8007000Eu; /* E_OUTOFMEMORY */
        }
        memcpy(der, cert->pbCertEncoded, cert->cbCertEncoded);
    }
    BYTE *hb = nullptr;
    DWORD hcb = 0;
    if (pHashBlob && pGetProp) {
        if (pGetProp(cert, 3u /* CERT_SHA1_HASH_PROP_ID */, nullptr, &hcb) && hcb > 0) {
            hb = (BYTE *)tt_LocalAlloc(0x0040u /* LPTR */, hcb);
            if (!hb) {
                if (der) tt_LocalFree(der);
                if (pFreeCert) pFreeCert(cert);
                return (LONG)0x8007000Eu; /* E_OUTOFMEMORY */
            }
            if (!pGetProp(cert, 3u, hb, &hcb)) {
                tt_LocalFree(hb);
                if (der) tt_LocalFree(der);
                if (pFreeCert) pFreeCert(cert);
                return (LONG)0x80004005u; /* E_FAIL */
            }
        }
    }

    if (pStore && pAddCert)
        pAddCert(pStore, cert, CERT_ADD_REPLACE_EXISTING_, nullptr);
    auto rollback = [&]() {
        if (der) tt_LocalFree(der);
        if (hb) tt_LocalFree(hb);
        if (pFreeCert) pFreeCert(cert);
    };
    if (pRequestId) {
        DWORD rid = 1;
        if (!tt_poke_copy(pRequestId, &rid, sizeof(rid))) { rollback(); return (LONG)E_INVALIDARG_U32_; }
    }
    if (pCertBlob && der) {
        cr::BLOB b{ cert->cbCertEncoded, der };
        if (!tt_poke_copy(pCertBlob, &b, sizeof(b))) { rollback(); return (LONG)E_INVALIDARG_U32_; }
        der = nullptr;
    }
    if (pHashBlob && hb) {
        cr::BLOB b{ hcb, hb };
        if (!tt_poke_copy(pHashBlob, &b, sizeof(b))) { rollback(); return (LONG)E_INVALIDARG_U32_; }
        hb = nullptr;
    }
    if (pCertContext) {
        if (!tt_poke_copy(pCertContext, &cert, sizeof(cert))) { rollback(); return (LONG)E_INVALIDARG_U32_; }
    } else if (pFreeCert) {
        pFreeCert(cert);
    }
    return 0; /* S_OK */
}

static WINAPI LONG tt_LocalEnrollNoDS(DWORD dwFlags, const WCHAR *pRequestString, void *pReserved,
                                      BOOL fKeyService, DWORD dwPurpose, BOOL fConfirmation,
                                      HWND hwndParent, const WCHAR *pwszConfirmTitle, UINT idsConfirmTitle,
                                      const WCHAR *pwszCALocation, const WCHAR *pwszCAName,
                                      void *pCertBlob, void *pHashBlob, void *pStoreBlob,
                                      void *pExtBlob, void *pAttrBlob, const WCHAR *pwszFriendlyName,
                                      const WCHAR *pwszDescription, const WCHAR *pwszUsageOID,
                                      const WCHAR *pwszCertType, void *pKeyProvInfo, DWORD dwKeySpec,
                                      DWORD dwGenKeyFlags, void *pCryptProv, const WCHAR *pwszStoreName,
                                      void *pStore, void *pCertContext, void *pRequestId)
{
    return tt_LocalEnroll(dwFlags, pRequestString, pReserved, fKeyService, dwPurpose, fConfirmation,
                          hwndParent, pwszConfirmTitle, idsConfirmTitle, pwszCALocation, pwszCAName,
                          pCertBlob, pHashBlob, pStoreBlob, pExtBlob, pAttrBlob, pwszFriendlyName,
                          pwszDescription, pwszUsageOID, pwszCertType, pKeyProvInfo, dwKeySpec,
                          dwGenKeyFlags, pCryptProv, pwszStoreName, pStore, pCertContext, pRequestId);
}

static WINAPI LONG tt_RetrievePKCS7FromCA(const WCHAR *pwszCALocation, const WCHAR *pwszCAName,
                                          const WCHAR *pwszCertType, void *pCertBlob)
{
    (void)pwszCALocation; (void)pwszCAName; (void)pwszCertType;
    struct CRYPTOAPI_BLOB_CUI_ { DWORD cbData; BYTE *pbData; };
    static_assert(sizeof(CRYPTOAPI_BLOB_CUI_) == (TT_64 ? 16 : 8), "CRYPTOAPI_BLOB ABI size");
    if (!pCertBlob || !tt_mem_writable(pCertBlob, sizeof(CRYPTOAPI_BLOB_CUI_)))
        return (LONG)0x80070057u;
    return (LONG)0x80004001u; /* E_NOTIMPL */
}

static WINAPI void tt_WizardFree(void *pv)
{
    if (!pv) return;
    tt_LocalFree(pv);
}

TT_EXPORTS("cryptui", cryptui,
    TT_X(ACUIProviderInvokeUI),
    TT_X(CryptUIDlgCertMgr),
    TT_X(CryptUIDlgFreeCAContext),
    TT_X(CryptUIDlgSelectCA),
    TT_X(CryptUIDlgViewCertificateW),
    TT_X(CryptUIDlgViewCertificateA),
    TT_X(CryptUIDlgViewCertificatePropertiesA),
    TT_X(CryptUIDlgViewCertificatePropertiesW),
    TT_X(CryptUIDlgViewCRLA),
    TT_X(CryptUIDlgViewCRLW),
    TT_X(CryptUIDlgViewCTLA),
    TT_X(CryptUIDlgViewCTLW),
    TT_X(CryptUIDlgViewContext),
    TT_X(CryptUIDlgSelectCertificateW),
    TT_X(CryptUIDlgSelectCertificateA),
    TT_X(CryptUIDlgSelectCertificateFromStore),
    TT_X(CryptUIDlgSelectStoreW),
    TT_X(CryptUIDlgSelectStoreA),
    TT_X(CryptUIDlgViewSignerInfoA),
    TT_X(CryptUIDlgViewSignerInfoW),
    TT_X(CryptUIFreeCertificatePropertiesPagesA),
    TT_X(CryptUIFreeCertificatePropertiesPagesW),
    TT_X(CryptUIFreeViewSignaturesPagesA),
    TT_X(CryptUIFreeViewSignaturesPagesW),
    TT_X(CryptUIGetCertificatePropertiesPagesA),
    TT_X(CryptUIGetCertificatePropertiesPagesW),
    TT_X(CryptUIGetViewSignaturesPagesA),
    TT_X(CryptUIGetViewSignaturesPagesW),
    TT_X(CryptUIStartCertMgr),
    TT_X(CryptUIWizBuildCTL),
    TT_X(CryptUIWizCertRequest),
    TT_X(CryptUIWizCreateCertRequestNoDS),
    TT_X(CryptUIWizFreeCertRequestNoDS),
    TT_X(CryptUIWizQueryCertRequestNoDS),
    TT_X(CryptUIWizSubmitCertRequestNoDS),
    TT_X(CryptUIWizImport),
    TT_X(CryptUIWizExport),
    TT_X(CryptUIWizDigitalSign),
    TT_X(CryptUIWizFreeDigitalSignContext),
    TT_X(EnrollmentCOMObjectFactory_getInstance),
    TT_X(I_CryptUIProtect),
    TT_X(I_CryptUIProtectFailure),
    TT_X(LocalEnroll),
    TT_X(LocalEnrollNoDS),
    TT_X(RetrievePKCS7FromCA),
    TT_X(WizardFree)
)
