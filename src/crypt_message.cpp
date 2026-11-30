/*
 * The simplified message functions of crypt32 (CryptSignMessage, CryptVerifyMessageSignature,
 * CryptHashMessage, CryptEncryptMessage, ...): one call each around the CryptMsg* API
 * (crypt_cmsg.cpp), with Windows' parameter checks.
 */
#include "crypt_int.h"

using namespace cr;

namespace {
constexpr DWORD E_NOT_FOUND_ = 0x80092004, E_NO_SIGNER_ = 0x8009200E, E_UNEXPECTED_MSG_TYPE_ = 0x8009200A;
template <class T> T api(const char *fn) { return (T)tt_builtin_lookup("crypt32", fn); }
typedef void *(WINAPI *open_dec_t)(DWORD, DWORD, DWORD, ULONG_PTR, void *, void *);
typedef void *(WINAPI *open_enc_t)(DWORD, DWORD, DWORD, const void *, const char *, void *);
typedef BOOL (WINAPI *update_t)(void *, const BYTE *, DWORD, BOOL);
typedef BOOL (WINAPI *param_t)(void *, DWORD, DWORD, void *, DWORD *);
typedef BOOL (WINAPI *control_t)(void *, DWORD, DWORD, const void *);
typedef BOOL (WINAPI *close_t)(void *);
typedef void *(WINAPI *open_store_t)(const char *, DWORD, ULONG_PTR, DWORD, const void *);
typedef BOOL (WINAPI *close_store_t)(void *, DWORD);
typedef const CERT_CONTEXT *(WINAPI *get_signer_t)(void *, DWORD, CERT_INFO *, void *);

void *dec_open(DWORD enc, DWORD flags, ULONG_PTR prov) { return api<open_dec_t>("CryptMsgOpenToDecode")(enc, flags, 0, prov, nullptr, nullptr); }
BOOL upd(void *h, const BYTE *d, DWORD n, BOOL final) { return api<update_t>("CryptMsgUpdate")(h, d, n, final); }
BOOL param(void *h, DWORD t, DWORD i, void *b, DWORD *l) { return api<param_t>("CryptMsgGetParam")(h, t, i, b, l); }
BOOL control(void *h, DWORD c, const void *p) { return api<control_t>("CryptMsgControl")(h, 0, c, p); }
void close_keep_error(void *h) { DWORD e = tt_get_last_error(); api<close_t>("CryptMsgClose")(h); tt_set_last_error(e); }
/* the pieces in order, the last one final; none: one empty final update */
BOOL update_pieces(void *h, DWORD count, const BYTE **items, const DWORD *sizes)
{
    if (!count) return upd(h, nullptr, 0, TRUE);
    for (DWORD i = 0; i < count; i++) if (!upd(h, items[i], sizes[i], i == count - 1)) return FALSE;
    return TRUE;
}
}

struct VERIFY_MESSAGE_PARA_ { DWORD cbSize, dwMsgAndCertEncodingType; ULONG_PTR hCryptProv; get_signer_t pfnGetSignerCertificate; void *pvGetArg; };
namespace {
bool verify_para_ok(const VERIFY_MESSAGE_PARA_ *p)
{
    return p && p->cbSize == sizeof *p && (p->dwMsgAndCertEncodingType & 0xFFFF0000) == 0x10000;
}
/* the signer at index of a decoded message: its certificate (pfnGetSignerCertificate, or from the
 * message's certificates) and the signature */
BOOL verify_signer(const VERIFY_MESSAGE_PARA_ *para, DWORD index, void *h, const CERT_CONTEXT **signer)
{
    DWORD count = 0, cl = sizeof count;
    if (!param(h, 5 /* CMSG_SIGNER_COUNT_PARAM */, 0, &count, &cl)) return fail(E_UNEXPECTED_MSG_TYPE_);
    if (index >= count) return fail(E_NO_SIGNER_);
    DWORD l = 0;
    if (!param(h, 7 /* CMSG_SIGNER_CERT_INFO_PARAM */, index, nullptr, &l)) return FALSE;
    std::vector<BYTE> ci(l);
    if (!param(h, 7, index, ci.data(), &l)) return FALSE;
    void *store = api<open_store_t>("CertOpenStore")((const char *)1 /* CERT_STORE_PROV_MSG */, para->dwMsgAndCertEncodingType, para->hCryptProv, 0, h);
    if (!store) return FALSE;
    const CERT_CONTEXT *c = para->pfnGetSignerCertificate
        ? para->pfnGetSignerCertificate(para->pvGetArg, para->dwMsgAndCertEncodingType, (CERT_INFO *)ci.data(), store)
        : api<const CERT_CONTEXT *(WINAPI *)(void *, DWORD, const void *)>("CertGetSubjectCertificateFromStore")(store, 0x10001, ci.data());   /* any encoding type (as on Windows) */
    api<close_store_t>("CertCloseStore")(store, 0);
    if (!c) return fail(E_NOT_FOUND_);
    BOOL ok = control(h, 1 /* CMSG_CTRL_VERIFY_SIGNATURE */, c->pCertInfo);
    if (ok && signer) *signer = c; else { DWORD e = tt_get_last_error(); cert_free(c); tt_set_last_error(e); }
    return ok;
}
}

/* CryptVerifyMessageSignature: verifies signer index and returns the content */
static WINAPI BOOL tt_CryptVerifyMessageSignature(VERIFY_MESSAGE_PARA_ *para, DWORD index, const BYTE *blob, DWORD n, BYTE *decoded, DWORD *dlen, const CERT_CONTEXT **signer)
{
    if (signer) *signer = nullptr;
    if (!verify_para_ok(para)) { if (dlen) *dlen = 0; return fail(E_INVALIDARG_); }
    void *h = dec_open(para->dwMsgAndCertEncodingType, 0, para->hCryptProv);
    BOOL ok = h && upd(h, blob, n, TRUE);
    if (ok) ok = verify_signer(para, index, h, signer);
    if (ok) {   /* Windows fails without pcbDecoded, after the verification */
        ok = dlen ? param(h, 2 /* CMSG_CONTENT_PARAM */, 0, decoded, dlen) : fail(ERROR_INVALID_PARAMETER);
        if (!ok && signer && *signer) { DWORD e = tt_get_last_error(); cert_free(*signer); *signer = nullptr; tt_set_last_error(e); }
    }
    if (!ok && dlen && tt_get_last_error() != ERROR_MORE_DATA) *dlen = 0;
    if (h) close_keep_error(h);
    return ok;
}
/* CryptVerifyDetachedMessageSignature: a detached signature over the concatenated pieces */
static WINAPI BOOL tt_CryptVerifyDetachedMessageSignature(VERIFY_MESSAGE_PARA_ *para, DWORD index, const BYTE *blob, DWORD n, DWORD count,
                                                          const BYTE **items, DWORD *sizes, const CERT_CONTEXT **signer)
{
    if (signer) *signer = nullptr;
    if (!verify_para_ok(para) || (count && (!items || !sizes))) return fail(E_INVALIDARG_);
    void *h = dec_open(para->dwMsgAndCertEncodingType, 4 /* CMSG_DETACHED_FLAG */, para->hCryptProv);
    BOOL ok = h && upd(h, blob, n, TRUE) && update_pieces(h, count, items, sizes) && verify_signer(para, index, h, signer);
    if (h) close_keep_error(h);
    return ok;
}
/* CryptGetMessageSignerCount: the number of signers of a signed message, -1 on failure */
static WINAPI LONG tt_CryptGetMessageSignerCount(DWORD enc, const BYTE *blob, DWORD n)
{
    void *h = dec_open(enc, 0, 0);
    if (!h) return -1;
    LONG c = -1; DWORD cl = sizeof c;
    if (!upd(h, blob, n, TRUE) || !param(h, 5 /* CMSG_SIGNER_COUNT_PARAM */, 0, &c, &cl)) c = -1;
    close_keep_error(h);
    return c;
}
static WINAPI void *tt_CryptGetMessageCertificates(DWORD enc, ULONG_PTR prov, DWORD flags, const BYTE *blob, DWORD n)
{
    BLOB b = { n, (BYTE *)blob };
    return api<open_store_t>("CertOpenStore")((const char *)5 /* CERT_STORE_PROV_PKCS7 */, enc, prov, flags, &b);
}

/* CryptSignMessage: the signing certificate's private key (CryptAcquireCertificatePrivateKey) signs
 * the pieces; without a signing certificate the message has certificates only */
struct SIGN_MESSAGE_PARA_ { DWORD cbSize, dwMsgEncodingType; const CERT_CONTEXT *pSigningCert; ALGID HashAlgorithm; void *pvHashAuxInfo; DWORD cMsgCert; const CERT_CONTEXT **rgpMsgCert;
                            DWORD cMsgCrl; const CRL_CONTEXT **rgpMsgCrl; DWORD cAuthAttr; ATTR *rgAuthAttr; DWORD cUnauthAttr; ATTR *rgUnauthAttr; DWORD dwFlags, dwInnerContentType;
                            ALGID HashEncryptionAlgorithm; void *pvHashEncryptionAuxInfo; };
namespace {
struct SIGNER_ENCODE_INFO_ { DWORD cbSize; CERT_INFO *pCertInfo; ULONG_PTR hCryptProv; DWORD dwKeySpec; ALGID HashAlgorithm; void *pvHashAuxInfo;
                             DWORD cAuthAttr; ATTR *rgAuthAttr; DWORD cUnauthAttr; ATTR *rgUnauthAttr; CERT_ID SignerId; ALGID HashEncryptionAlgorithm; void *pvHashEncryptionAuxInfo; };
struct SIGNED_ENCODE_INFO_ { DWORD cbSize, cSigners; SIGNER_ENCODE_INFO_ *rgSigners; DWORD cCertEncoded; BLOB *rgCertEncoded; DWORD cCrlEncoded; BLOB *rgCrlEncoded; };
const char *inner_oid(DWORD t)   /* dwInnerContentType: a CMSG_* type */
{
    switch (t) {
    case 2: return "1.2.840.113549.1.7.2"; case 3: return "1.2.840.113549.1.7.3"; case 4: return "1.2.840.113549.1.7.4";
    case 5: return "1.2.840.113549.1.7.5"; case 6: return "1.2.840.113549.1.7.6"; default: return nullptr;
    }
}
}
static WINAPI BOOL tt_CryptSignMessage(SIGN_MESSAGE_PARA_ *para, BOOL detached, DWORD count, const BYTE **items, DWORD *sizes, BYTE *out, DWORD *len)
{
    if (!para || !len) return fail(E_INVALIDARG_);
    if ((para->cbSize != offsetof(SIGN_MESSAGE_PARA_, dwFlags) && para->cbSize != offsetof(SIGN_MESSAGE_PARA_, HashEncryptionAlgorithm) && para->cbSize != sizeof *para) ||
        (para->dwMsgEncodingType & 0xFFFF0000) != 0x10000) { *len = 0; return fail(E_INVALIDARG_); }
    if (!detached && count > 1) return fail(E_INVALIDARG_);
    if ((count && (!items || !sizes)) || (para->cMsgCert && !para->rgpMsgCert) || (para->cMsgCrl && !para->rgpMsgCrl)) return fail(E_INVALIDARG_);
    bool has_flags = para->cbSize >= offsetof(SIGN_MESSAGE_PARA_, HashEncryptionAlgorithm);
    ULONG_PTR prov = 0; DWORD spec = 0; BOOL free_prov = FALSE;
    SIGNER_ENCODE_INFO_ se; memset(&se, 0, sizeof se);
    if (para->pSigningCert) {
        typedef BOOL (WINAPI *acq_t)(const CERT_CONTEXT *, DWORD, void *, ULONG_PTR *, DWORD *, BOOL *);
        if (!api<acq_t>("CryptAcquireCertificatePrivateKey")(para->pSigningCert, 1 /* CACHE */ | 0x10000 /* ALLOW_NCRYPT */, nullptr, &prov, &spec, &free_prov)) return FALSE;
        se.cbSize = (DWORD)offsetof(SIGNER_ENCODE_INFO_, SignerId);   /* without the CMS fields */
        se.pCertInfo = para->pSigningCert->pCertInfo; se.hCryptProv = prov; se.dwKeySpec = spec;
        se.HashAlgorithm = para->HashAlgorithm; se.pvHashAuxInfo = para->pvHashAuxInfo;
        se.cAuthAttr = para->cAuthAttr; se.rgAuthAttr = para->rgAuthAttr; se.cUnauthAttr = para->cUnauthAttr; se.rgUnauthAttr = para->rgUnauthAttr;
        if (para->cbSize == sizeof *para && para->HashEncryptionAlgorithm.pszObjId) {
            se.cbSize = sizeof se; se.HashEncryptionAlgorithm = para->HashEncryptionAlgorithm; se.pvHashEncryptionAuxInfo = para->pvHashEncryptionAuxInfo;
        }
    }
    std::vector<BLOB> certs(para->cMsgCert), crls(para->cMsgCrl);
    for (DWORD i = 0; i < para->cMsgCert; i++) certs[i] = BLOB{ para->rgpMsgCert[i]->cbCertEncoded, para->rgpMsgCert[i]->pbCertEncoded };
    for (DWORD i = 0; i < para->cMsgCrl; i++) crls[i] = BLOB{ para->rgpMsgCrl[i]->cbCrlEncoded, para->rgpMsgCrl[i]->pbCrlEncoded };
    SIGNED_ENCODE_INFO_ si; memset(&si, 0, sizeof si);
    si.cbSize = sizeof si; si.cSigners = para->pSigningCert ? 1 : 0; si.rgSigners = &se;
    si.cCertEncoded = para->cMsgCert; si.rgCertEncoded = certs.data(); si.cCrlEncoded = para->cMsgCrl; si.rgCrlEncoded = crls.data();
    DWORD mflags = detached ? 4 : 0;
    if (has_flags && (para->dwFlags & 1 /* CRYPT_MESSAGE_BARE_CONTENT_OUT_FLAG */)) mflags |= 1;
    if (has_flags && (para->dwFlags & 2 /* CRYPT_MESSAGE_ENCAPSULATED_CONTENT_OUT_FLAG */)) mflags |= 0x40;
    const char *inner = has_flags ? inner_oid(para->dwInnerContentType) : nullptr;
    void *h = api<open_enc_t>("CryptMsgOpenToEncode")(para->dwMsgEncodingType, mflags, 2 /* CMSG_SIGNED */, &si, inner, nullptr);
    BOOL ok = h && update_pieces(h, count, items, sizes) && param(h, (mflags & 1) ? 3 : 2, 0, out, len);
    if (h) close_keep_error(h);
    if (free_prov) {
        DWORD e = tt_get_last_error();
        if (spec == 0xFFFFFFFF) ((LONG (WINAPI *)(ULONG_PTR))tt_builtin_lookup("ncrypt", "NCryptFreeObject"))(prov);
        else ((BOOL (WINAPI *)(ULONG_PTR, DWORD))tt_builtin_lookup("advapi32", "CryptReleaseContext"))(prov, 0);
        tt_set_last_error(e);
    }
    return ok;
}

TT_EXPORTS("crypt32", crypt32_message,
    TT_X(CryptVerifyMessageSignature), TT_X(CryptVerifyDetachedMessageSignature), TT_X(CryptGetMessageSignerCount),
    TT_X(CryptGetMessageCertificates), TT_X(CryptSignMessage))
