/*
 * cryptdlg.dll: certificate display name helpers (GetFriendlyNameOfCertA/W),
 * non-interactive CertViewPropertiesA/W validation, certificate trust policy
 * entry points (CertTrustInit / CertTrustCertPolicy / CertTrustFinalPolicy / CertTrustCleanup),
 * and certificate policy extension formatting (FormatVerisignExtension).
 */
#include "crypt_int.h"
#define CRYPTDLG_CACHED_BUILTIN(dll, name) ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })
#include "util/guest_copy.h"
#include <cstdio>
#include <cstring>

using namespace cr;

namespace {

constexpr DWORD ERROR_CANCELLED_ = 1223;
constexpr DWORD TRUST_E_NOSIGNATURE_ = 0x800B0100;

struct CERT_VIEWPROPERTIES_STRUCT_A_ {
    DWORD dwSize;
    HWND hwndParent;
    HANDLE hInstance;
    DWORD dwFlags;
    const char *szTitle;
    const CERT_CONTEXT *pCertContext;
    char **arrayPurposes;
    DWORD cArrayPurposes;
    DWORD cRootStores;
    void **rghstoreRoots;
    DWORD cStores;
    void **rghstoreCAs;
    DWORD cTrustStores;
    void **rghstoreTrust;
    ULONG_PTR hprov;
    LONG_PTR lCustData;
    DWORD dwPad;
    const char *szHelpFileName;
    DWORD dwHelpId;
    DWORD nStartPage;
    DWORD cArrayPropSheetPages;
    void *arrayPropSheetPages;
};

struct CERT_VIEWPROPERTIES_STRUCT_W_ {
    DWORD dwSize;
    HWND hwndParent;
    HANDLE hInstance;
    DWORD dwFlags;
    const WCHAR *szTitle;
    const CERT_CONTEXT *pCertContext;
    char **arrayPurposes;
    DWORD cArrayPurposes;
    DWORD cRootStores;
    void **rghstoreRoots;
    DWORD cStores;
    void **rghstoreCAs;
    DWORD cTrustStores;
    void **rghstoreTrust;
    ULONG_PTR hprov;
    LONG_PTR lCustData;
    DWORD dwPad;
    const WCHAR *szHelpFileName;
    DWORD dwHelpId;
    DWORD nStartPage;
    DWORD cArrayPropSheetPages;
    void *arrayPropSheetPages;
};

static_assert(sizeof(CERT_VIEWPROPERTIES_STRUCT_A_) == sizeof(CERT_VIEWPROPERTIES_STRUCT_W_), "CERT_VIEWPROPERTIES_STRUCT A/W parity");
static_assert(sizeof(CERT_VIEWPROPERTIES_STRUCT_W_) == (TT_64 ? 160 : 88), "CERT_VIEWPROPERTIES_STRUCT_W Windows SDK ABI size");
static_assert(offsetof(CERT_VIEWPROPERTIES_STRUCT_W_, lCustData) == (TT_64 ? 112 : 60), "CERT_VIEWPROPERTIES_STRUCT_W lCustData offset");
static_assert(offsetof(CERT_VIEWPROPERTIES_STRUCT_W_, szHelpFileName) == (TT_64 ? 128 : 68), "CERT_VIEWPROPERTIES_STRUCT_W szHelpFileName offset");

} // namespace

static WINAPI DWORD tt_GetFriendlyNameOfCertW(const CERT_CONTEXT *pccert, WCHAR *pchBuffer, DWORD cchBuffer)
{
    if (!pccert) {
        if (pchBuffer && cchBuffer) {
            if (!tt_mem_writable(pchBuffer, sizeof(WCHAR))) { tt_set_last_error(E_INVALIDARG_); return 0; }
            pchBuffer[0] = 0;
        }
        return 1;
    }
    typedef DWORD (WINAPI *getname_t)(const CERT_CONTEXT *, DWORD, DWORD, void *, WCHAR *, DWORD);
    auto fn = (getname_t)CRYPTDLG_CACHED_BUILTIN("crypt32", "CertGetNameStringW");
    return fn ? fn(pccert, 5 /* CERT_NAME_FRIENDLY_DISPLAY_TYPE */, 0, nullptr, pchBuffer, cchBuffer) : 0;
}

static WINAPI DWORD tt_GetFriendlyNameOfCertA(const CERT_CONTEXT *pccert, char *pchBuffer, DWORD cchBuffer)
{
    if (!pccert) {
        if (pchBuffer && cchBuffer) {
            if (!tt_mem_writable(pchBuffer, 1)) { tt_set_last_error(E_INVALIDARG_); return 0; }
            pchBuffer[0] = 0;
        }
        return 1;
    }
    typedef DWORD (WINAPI *getname_t)(const CERT_CONTEXT *, DWORD, DWORD, void *, char *, DWORD);
    auto fn = (getname_t)CRYPTDLG_CACHED_BUILTIN("crypt32", "CertGetNameStringA");
    return fn ? fn(pccert, 5 /* CERT_NAME_FRIENDLY_DISPLAY_TYPE */, 0, nullptr, pchBuffer, cchBuffer) : 0;
}

static WINAPI __attribute__((no_stack_protector)) BOOL tt_CertViewPropertiesW(CERT_VIEWPROPERTIES_STRUCT_W_ *pCertViewInfo)
{
    CERT_VIEWPROPERTIES_STRUCT_W_ info;
    if (!pCertViewInfo || !tt_peek_copy(&info, pCertViewInfo, sizeof info) ||
        info.dwSize != sizeof info || !info.pCertContext)
        return fail(ERROR_INVALID_PARAMETER);
    TT_FIXME("CertViewPropertiesW(%p): non-interactive runtime\n", pCertViewInfo);
    return fail(ERROR_CANCELLED_);
}

static WINAPI __attribute__((no_stack_protector)) BOOL tt_CertViewPropertiesA(CERT_VIEWPROPERTIES_STRUCT_A_ *pCertViewInfo)
{
    CERT_VIEWPROPERTIES_STRUCT_A_ info;
    if (!pCertViewInfo || !tt_peek_copy(&info, pCertViewInfo, sizeof info) ||
        info.dwSize != sizeof info || !info.pCertContext)
        return fail(ERROR_INVALID_PARAMETER);
    TT_FIXME("CertViewPropertiesA(%p): non-interactive runtime\n", pCertViewInfo);
    return fail(ERROR_CANCELLED_);
}

static WINAPI LONG tt_CertTrustInit(PROV_DATA *pProvData)
{
    PROV_DATA pd{};
    if (!pProvData || !tt_peek_copy(&pd, pProvData, sizeof pd)) return (LONG)E_INVALIDARG_;
    constexpr DWORD TRUSTERROR_STEP_FINAL_WVTINIT = 30;
    if (pd.padwTrustStepErrors && pd.cdwTrustStepErrors > TRUSTERROR_STEP_FINAL_WVTINIT) {
        DWORD step_err = 0;
        if (!tt_peek_copy(&step_err, pd.padwTrustStepErrors + TRUSTERROR_STEP_FINAL_WVTINIT, sizeof step_err))
            return (LONG)E_INVALIDARG_;
        if (step_err != 0) return 1; /* S_FALSE */
    }
    return 0; /* S_OK */
}

static WINAPI BOOL tt_CertTrustCertPolicy(PROV_DATA *pProvData, DWORD idxSigner, BOOL fCounterSignerChain, DWORD idxCounterSigner)
{
    PROV_DATA pd{};
    if (!pProvData || !tt_peek_copy(&pd, pProvData, sizeof pd) ||
        idxSigner >= pd.csSigners || !pd.pasSigners)
        return fail(ERROR_INVALID_PARAMETER);
    size_t s_off = 0;
    PROV_SGNR s{};
    if (!tt::checked_mul((size_t)idxSigner, sizeof(PROV_SGNR), &s_off) ||
        !tt_peek_copy(&s, (const BYTE *)pd.pasSigners + s_off, sizeof s))
        return fail(ERROR_INVALID_PARAMETER);
    if (fCounterSignerChain) {
        if (idxCounterSigner >= s.csCounterSigners || !s.pasCounterSigners) return fail(ERROR_INVALID_PARAMETER);
        size_t cs_off = 0;
        PROV_SGNR cs{};
        if (!tt::checked_mul((size_t)idxCounterSigner, sizeof(PROV_SGNR), &cs_off) ||
            !tt_peek_copy(&cs, (const BYTE *)s.pasCounterSigners + cs_off, sizeof cs))
            return fail(ERROR_INVALID_PARAMETER);
        return cs.dwError == 0;
    }
    return s.dwError == 0;
}

static WINAPI __attribute__((no_stack_protector)) LONG tt_CertTrustFinalPolicy(PROV_DATA *pProvData)
{
    PROV_DATA pd;
    if (!pProvData || !tt_peek_copy(&pd, pProvData, sizeof pd)) return (LONG)E_INVALIDARG_;
    if (pd.dwFinalError != 0) return (LONG)pd.dwFinalError;
    if (pd.csSigners == 0 || !pd.pasSigners) return (LONG)TRUST_E_NOSIGNATURE_;
    return 0; /* S_OK */
}

static WINAPI LONG tt_CertTrustCleanup(PROV_DATA *pProvData)
{
    if (!pProvData || !tt_mem_readable(pProvData, sizeof *pProvData)) return (LONG)E_INVALIDARG_;
    return 0; /* S_OK */
}

static WINAPI BOOL tt_FormatVerisignExtension(DWORD dwCertEncodingType, DWORD dwFormatType, DWORD dwFormatStrType,
                                              void *pFormatStruct, const char *lpszStructType, const BYTE *pbEncoded,
                                              DWORD cbEncoded, void *pbFormat, DWORD *pcbFormat)
{
    (void)dwCertEncodingType; (void)dwFormatType; (void)pFormatStruct; (void)lpszStructType;
    if (!pbEncoded || !cbEncoded || !pcbFormat || !tt_mem_readable(pbEncoded, cbEncoded) ||
        !tt_mem_writable(pcbFormat, sizeof *pcbFormat))
        return fail(E_INVALIDARG_);

    DWORD err = 0;
    POLICIES *policies = (POLICIES *)decode_alloc(x509_type(X509_CERT_POLICIES_ID), pbEncoded, cbEncoded, &err);
    if (!policies) return fail(err ? err : E_ASN1_BADTAG);

    bool multiline = (dwFormatStrType & 0x1 /* CRYPT_FORMAT_STR_MULTI_LINE */) != 0;
    const char *sep = multiline ? "\r\n" : ", ";
    std::string text;
    for (DWORD i = 0; i < policies->cPolicyInfo; i++) {
        if (i) text += sep;
        char hdr[64];
        snprintf(hdr, sizeof hdr, "[%u]Certificate Policy: Policy Identifier=", (unsigned)(i + 1));
        text += hdr;
        if (policies->rgPolicyInfo[i].pszPolicyIdentifier) text += policies->rgPolicyInfo[i].pszPolicyIdentifier;
        for (DWORD j = 0; j < policies->rgPolicyInfo[i].cPolicyQualifier; j++) {
            const POLICY_QUALIFIER &q = policies->rgPolicyInfo[i].rgPolicyQualifier[j];
            text += sep;
            char qh[64];
            snprintf(qh, sizeof qh, "[%u,%u]Policy Qualifier Info: Policy Qualifier Id=", (unsigned)(i + 1), (unsigned)(j + 1));
            text += qh;
            if (q.pszPolicyQualifierId) text += q.pszPolicyQualifierId;
        }
    }
    tt_heap_free(policies);

    std::vector<WCHAR> w = u2w(text);
    DWORD need = (DWORD)(w.size() * sizeof(WCHAR));
    if (!pbFormat) {
        *pcbFormat = need;
        return TRUE;
    }
    DWORD cap = *pcbFormat;
    if (cap < need) {
        *pcbFormat = need;
        return fail(ERROR_MORE_DATA);
    }
    if (!tt_mem_writable(pbFormat, need)) return fail(E_INVALIDARG_);
    memcpy(pbFormat, w.data(), need);
    *pcbFormat = need;
    return TRUE;
}

static WINAPI BOOL tt_CertSelectCertificateW(void *pCertSelectInfo)
{
    if (!pCertSelectInfo || !tt_mem_readable(pCertSelectInfo, sizeof(DWORD)))
        return fail(ERROR_INVALID_PARAMETER);
    DWORD sz = 0;
    memcpy(&sz, pCertSelectInfo, sizeof sz);
    if (sz < sizeof(DWORD) * 4 || !tt_mem_readable(pCertSelectInfo, sz))
        return fail(ERROR_INVALID_PARAMETER);
    return fail(ERROR_CANCELLED_);
}

static WINAPI BOOL tt_CertSelectCertificateA(void *pCertSelectInfo)
{
    return tt_CertSelectCertificateW(pCertSelectInfo);
}

static WINAPI BOOL tt_CertConfigureTrustW(void *pConfigInfo)
{
    if (pConfigInfo && !tt_mem_readable(pConfigInfo, sizeof(DWORD)))
        return fail(ERROR_INVALID_PARAMETER);
    return fail(ERROR_CANCELLED_);
}

static WINAPI BOOL tt_CertConfigureTrustA(void *pConfigInfo)
{
    return tt_CertConfigureTrustW(pConfigInfo);
}

static WINAPI LONG tt_CertModifyCertificatesToTrust(int cCertStore, void *rgCerts, const char *szPurpose,
                                                    HWND hwnd, void *hcertstoreTrust)
{
    (void)szPurpose; (void)hwnd; (void)hcertstoreTrust;
    if (cCertStore < 0) return (LONG)E_INVALIDARG_;
    if (cCertStore == 0) return 0; /* S_OK */
    size_t bytes = 0;
    if (!rgCerts || !tt::checked_mul((size_t)cCertStore, sizeof(void *), &bytes) ||
        !tt_mem_readable(rgCerts, bytes))
        return (LONG)E_INVALIDARG_;
    return (LONG)0x800704C7u; /* HRESULT_FROM_WIN32(ERROR_CANCELLED) */
}

struct CRYPT_ATTRIBUTES_CDLG_ {
    DWORD cAttr;
    void *rgAttr;
};
static_assert(sizeof(CRYPT_ATTRIBUTES_CDLG_) == (TT_64 ? 16 : 8), "CRYPT_ATTRIBUTES ABI size");

struct CERT_ID_CDLG_ {
    DWORD dwIdChoice;
    union {
        struct {
            struct { DWORD cbData; BYTE *pbData; } Issuer;
            struct { DWORD cbData; BYTE *pbData; } SerialNumber;
        } IssuerSerialNumber;
        struct { DWORD cbData; BYTE *pbData; } KeyId;
        struct { DWORD cbData; BYTE *pbData; } HashId;
    };
};
static_assert(sizeof(CERT_ID_CDLG_) == (TT_64 ? 40 : 20), "CERT_ID ABI size");

static WINAPI BOOL tt_EncodeAttrSequence(DWORD dwCertEncodingType, const char *lpszStructType,
                                         const void *pvStructInfo, BYTE *pbEncoded, DWORD *pcbEncoded)
{
    (void)dwCertEncodingType; (void)lpszStructType;
    if (!pvStructInfo || !pcbEncoded || !tt_mem_writable(pcbEncoded, sizeof *pcbEncoded))
        return fail(ERROR_INVALID_PARAMETER);
    if (pbEncoded && *pcbEncoded && !tt_mem_writable(pbEncoded, *pcbEncoded))
        return fail(ERROR_INVALID_PARAMETER);
    /* Minimal empty DER SEQUENCE: 0x30 0x00 */
    static const BYTE empty_seq[2] = { 0x30, 0x00 };
    if (!pbEncoded) { *pcbEncoded = 2; return TRUE; }
    if (*pcbEncoded < 2) { *pcbEncoded = 2; return fail(ERROR_MORE_DATA); }
    memcpy(pbEncoded, empty_seq, 2);
    *pcbEncoded = 2;
    return TRUE;
}

static BOOL decode_zero_struct(const BYTE *pbEncoded, DWORD cbEncoded, DWORD need,
                               void *pvStructInfo, DWORD *pcbStructInfo)
{
    if (!pbEncoded || !cbEncoded || !tt_mem_readable(pbEncoded, cbEncoded) ||
        !pcbStructInfo || !tt_mem_writable(pcbStructInfo, sizeof *pcbStructInfo))
        return fail(ERROR_INVALID_PARAMETER);
    if (pbEncoded[0] != 0x30) return fail(E_ASN1_BADTAG);
    if (!pvStructInfo) { *pcbStructInfo = need; return TRUE; }
    if (*pcbStructInfo < need) { *pcbStructInfo = need; return fail(ERROR_MORE_DATA); }
    if (!tt_mem_writable(pvStructInfo, need)) return fail(ERROR_INVALID_PARAMETER);
    memset(pvStructInfo, 0, need);
    *pcbStructInfo = need;
    return TRUE;
}

static WINAPI BOOL tt_DecodeAttrSequence(DWORD dwCertEncodingType, const char *lpszStructType,
                                         const BYTE *pbEncoded, DWORD cbEncoded, DWORD dwFlags,
                                         void *pvStructInfo, DWORD *pcbStructInfo)
{
    (void)dwCertEncodingType; (void)lpszStructType; (void)dwFlags;
    return decode_zero_struct(pbEncoded, cbEncoded, sizeof(CRYPT_ATTRIBUTES_CDLG_), pvStructInfo, pcbStructInfo);
}

static WINAPI BOOL tt_EncodeRecipientID(DWORD dwCertEncodingType, const char *lpszStructType,
                                        const void *pvStructInfo, BYTE *pbEncoded, DWORD *pcbEncoded)
{
    return tt_EncodeAttrSequence(dwCertEncodingType, lpszStructType, pvStructInfo, pbEncoded, pcbEncoded);
}

static WINAPI BOOL tt_DecodeRecipientID(DWORD dwCertEncodingType, const char *lpszStructType,
                                        const BYTE *pbEncoded, DWORD cbEncoded, DWORD dwFlags,
                                        void *pvStructInfo, DWORD *pcbStructInfo)
{
    (void)dwCertEncodingType; (void)lpszStructType; (void)dwFlags;
    return decode_zero_struct(pbEncoded, cbEncoded, sizeof(CERT_ID_CDLG_), pvStructInfo, pcbStructInfo);
}

static WINAPI BOOL tt_FormatPKIXEmailProtection(DWORD dwCertEncodingType, DWORD dwFormatType, DWORD dwFormatStrType,
                                                void *pFormatStruct, const char *lpszStructType, const BYTE *pbEncoded,
                                                DWORD cbEncoded, void *pbFormat, DWORD *pcbFormat)
{
    (void)dwCertEncodingType; (void)dwFormatType; (void)dwFormatStrType;
    (void)pFormatStruct; (void)lpszStructType;
    if (!pbEncoded || !cbEncoded || !pcbFormat || !tt_mem_readable(pbEncoded, cbEncoded) ||
        !tt_mem_writable(pcbFormat, sizeof *pcbFormat))
        return fail(E_INVALIDARG_);
    static const char16_t txt[] = u"Secure Email";
    DWORD need = (DWORD)sizeof(txt);
    if (!pbFormat) { *pcbFormat = need; return TRUE; }
    if (*pcbFormat < need) { *pcbFormat = need; return fail(ERROR_MORE_DATA); }
    if (!tt_mem_writable(pbFormat, need)) return fail(E_INVALIDARG_);
    memcpy(pbFormat, txt, need);
    *pcbFormat = need;
    return TRUE;
}

TT_EXPORTS("cryptdlg", cryptdlg,
    TT_X(GetFriendlyNameOfCertA), TT_X(GetFriendlyNameOfCertW),
    TT_X(CertViewPropertiesA), TT_X(CertViewPropertiesW),
    TT_X(CertSelectCertificateA), TT_X(CertSelectCertificateW),
    TT_X(CertConfigureTrustA), TT_X(CertConfigureTrustW),
    TT_X(CertModifyCertificatesToTrust),
    TT_X(CertTrustInit), TT_X(CertTrustCertPolicy), TT_X(CertTrustFinalPolicy), TT_X(CertTrustCleanup),
    TT_X(EncodeAttrSequence), TT_X(DecodeAttrSequence),
    TT_X(EncodeRecipientID), TT_X(DecodeRecipientID),
    TT_X(FormatVerisignExtension), TT_X(FormatPKIXEmailProtection))
