/*
 * The simplified message functions of crypt32 (CryptSignMessage, CryptVerifyMessageSignature,
 * CryptHashMessage, CryptEncryptMessage, ...): one call each around the CryptMsg* API
 * (crypt_cmsg.cpp), with Windows' parameter checks.
 */
#include "crypt_int.h"
#include <openssl/crypto.h>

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

struct VERIFY_MESSAGE_PARA_ { DWORD cbSize, dwMsgAndCertEncodingType; ULONG_PTR hCryptProv; get_signer_t pfnGetSignerCertificate; void *pvGetArg; const void *pStrongSignPara; };
namespace {
bool verify_para_ok(const VERIFY_MESSAGE_PARA_ *p)
{
    /* Windows accepts V1 (up to pvGetArg) and V2 (Win8+ CRYPT_VERIFY_MESSAGE_PARA_HAS_EXTRA_FIELDS with pStrongSignPara) */
    if (!p || !tt_mem_readable(p, sizeof(DWORD))) return false;
    if (p->cbSize != offsetof(VERIFY_MESSAGE_PARA_, pStrongSignPara) && p->cbSize != sizeof *p) return false;
    if (!tt_mem_readable(p, p->cbSize)) return false;
    if (p->pfnGetSignerCertificate && !tt_mem_readable((const void *)p->pfnGetSignerCertificate, 1)) return false;
    return (p->dwMsgAndCertEncodingType & 0xFFFF0000) == 0x10000;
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
    const CERT_CONTEXT *c = nullptr;
    if (para->pfnGetSignerCertificate) {
        if (!tt_mem_readable((const void *)para->pfnGetSignerCertificate, 1)) {
            api<close_store_t>("CertCloseStore")(store, 0);
            return fail(E_INVALIDARG_);
        }
        tt::AppCall app;
        c = para->pfnGetSignerCertificate(para->pvGetArg, para->dwMsgAndCertEncodingType, (CERT_INFO *)ci.data(), store);
    } else {
        c = api<const CERT_CONTEXT *(WINAPI *)(void *, DWORD, const void *)>("CertGetSubjectCertificateFromStore")(store, 0x10001, ci.data());   /* any encoding type (as on Windows) */
    }
    api<close_store_t>("CertCloseStore")(store, 0);
    if (!c) return fail(E_NOT_FOUND_);
    /* signer index itself (bug: CMSG_CTRL_VERIFY_SIGNATURE took the first signer of that certificate) */
    struct { DWORD cbSize; ULONG_PTR hCryptProv; DWORD dwSignerIndex, dwSignerType; void *pvSigner; } ve = { sizeof ve, para->hCryptProv, index, 2 /* CMSG_VERIFY_SIGNER_CERT */, (void *)c };
    BOOL ok = control(h, 19 /* CMSG_CTRL_VERIFY_SIGNATURE_EX */, &ve);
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
    if (flags & ~0xFFFFu) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
    if (!n) { tt_set_last_error(E_ASN1_EOD); return nullptr; }
    if (!blob || !tt_mem_readable(blob, n)) { tt_set_last_error(E_ACCESS_VIOLATION); return nullptr; }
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
    /* the size query is an upper bound (as on Windows): DER ECDSA signatures vary in length, so the
     * signature is sized as the key's longest, and nothing is signed */
    void *h = msg_open_encode(para->dwMsgEncodingType, mflags, 2 /* CMSG_SIGNED */, &si, inner, !out);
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

/* ---- digested messages: CryptHashMessage, CryptVerifyMessageHash, CryptVerifyDetachedMessageHash ---- */
struct HASH_MESSAGE_PARA_ { DWORD cbSize, dwMsgEncodingType; ULONG_PTR hCryptProv; ALGID HashAlgorithm; void *pvHashAuxInfo; };
namespace { struct HASHED_ENCODE_INFO_ { DWORD cbSize; ULONG_PTR hCryptProv; ALGID HashAlgorithm; void *pvHashAuxInfo; }; }
/* Windows' oddities kept: a foreign encoding type or no pcbHashedBlob "succeeds" without doing
 * anything, and the size alone comes from CryptMsgCalculateEncodedLength (so it succeeds where
 * the encoding itself fails: several pieces without fDetachedHash) */
static WINAPI BOOL tt_CryptHashMessage(HASH_MESSAGE_PARA_ *para, BOOL detached, DWORD count, const BYTE **items, DWORD *sizes,
                                       BYTE *out, DWORD *len, BYTE *hash, DWORD *hash_len)
{
    if (!para || para->cbSize != sizeof *para) return fail(E_INVALIDARG_);
    if ((para->dwMsgEncodingType & 0xFFFF0000) != 0x10000 || !len) return TRUE;
    if (count && (!items || !sizes)) return fail(E_INVALIDARG_);
    HASHED_ENCODE_INFO_ hi = { sizeof hi, para->hCryptProv, para->HashAlgorithm, para->pvHashAuxInfo };
    DWORD flags = detached ? 4 /* CMSG_DETACHED_FLAG */ : 0;
    if (!out && !hash_len) {
        DWORD total = 0;
        for (DWORD i = 0; i < count; i++) { if (total + sizes[i] < total) return fail(534 /* ERROR_ARITHMETIC_OVERFLOW */); total += sizes[i]; }
        DWORD l = ((DWORD (WINAPI *)(DWORD, DWORD, DWORD, const void *, const char *, DWORD))tt_builtin_lookup("crypt32", "CryptMsgCalculateEncodedLength"))(
            para->dwMsgEncodingType, flags, 5 /* CMSG_HASHED */, &hi, nullptr, total);
        if (!l) return FALSE;
        *len = l;
        return TRUE;
    }
    void *h = api<open_enc_t>("CryptMsgOpenToEncode")(para->dwMsgEncodingType, flags, 5, &hi, nullptr, nullptr);
    if (!h) return FALSE;
    BOOL ok = update_pieces(h, count, items, sizes) && param(h, 2 /* CMSG_CONTENT_PARAM */, 0, out, len);
    if (ok && hash_len) ok = param(h, 22 /* CMSG_COMPUTED_HASH_PARAM */, 0, hash, hash_len);
    close_keep_error(h);
    return ok;
}
namespace {
bool hash_para_ok(const HASH_MESSAGE_PARA_ *p) { return p && p->cbSize == sizeof *p && (p->dwMsgEncodingType & 0xFFFF0000) == 0x10000; }
}
static WINAPI BOOL tt_CryptVerifyMessageHash(HASH_MESSAGE_PARA_ *para, BYTE *blob, DWORD n, BYTE *out, DWORD *len, BYTE *hash, DWORD *hash_len)
{
    if (!hash_para_ok(para)) return fail(E_INVALIDARG_);
    void *h = dec_open(para->dwMsgEncodingType, 0, para->hCryptProv);
    BOOL ok = h && upd(h, blob, n, TRUE);
    if (ok) {
        DWORD type = 0, tl = sizeof type;   /* bug: a signed (detached) message "verified" */
        if (!param(h, 1 /* CMSG_TYPE_PARAM */, 0, &type, &tl) || type != 5 /* CMSG_HASHED */) ok = fail(0x80091004 /* CRYPT_E_INVALID_MSG_TYPE */);
        /* Windows: a message without its content (detached) "verifies" */
        else if (msg_has_content(h)) ok = control(h, 5 /* CMSG_CTRL_VERIFY_HASH */, nullptr);
    }
    if (ok && len) ok = param(h, 2, 0, out, len);
    if (ok && hash_len) ok = param(h, 22 /* CMSG_COMPUTED_HASH_PARAM */, 0, hash, hash_len);
    if (h) close_keep_error(h);
    return ok;
}
static WINAPI BOOL tt_CryptVerifyDetachedMessageHash(HASH_MESSAGE_PARA_ *para, BYTE *blob, DWORD n, DWORD count, const BYTE **items, DWORD *sizes,
                                                     BYTE *hash, DWORD *hash_len)
{
    if (!hash_para_ok(para)) return fail(E_INVALIDARG_);
    if (count && (!items || !sizes)) return fail(E_INVALIDARG_);
    void *h = dec_open(para->dwMsgEncodingType, 4 /* CMSG_DETACHED_FLAG */, para->hCryptProv);
    BOOL ok = h && upd(h, blob, n, TRUE);
    /* Windows: no pieces and no computed hash asked for: nothing is checked */
    if (ok && (count || hash_len)) {
        ok = update_pieces(h, count, items, sizes) && control(h, 5 /* CMSG_CTRL_VERIFY_HASH */, nullptr);
        if (ok && hash_len) ok = param(h, 22, 0, hash, hash_len);
    }
    if (h) close_keep_error(h);
    return ok;
}

/* ---- enveloped messages: CryptEncryptMessage, CryptDecryptMessage, and with a signature inside ---- */
struct ENCRYPT_MESSAGE_PARA_ { DWORD cbSize, dwMsgEncodingType; ULONG_PTR hCryptProv; ALGID ContentEncryptionAlgorithm; void *pvEncryptionAuxInfo; DWORD dwFlags, dwInnerContentType; };
struct DECRYPT_MESSAGE_PARA_ { DWORD cbSize, dwMsgAndCertEncodingType, cCertStore; void **rghCertStore; DWORD dwFlags; };
namespace {
struct ENVELOPED_ENCODE_INFO_ { DWORD cbSize; ULONG_PTR hCryptProv; ALGID ContentEncryptionAlgorithm; void *pvEncryptionAuxInfo; DWORD cRecipients; CERT_INFO **rgpRecipients; };
BOOL encrypt_message(const ENCRYPT_MESSAGE_PARA_ *para, DWORD n, const CERT_CONTEXT **certs, const BYTE *data, DWORD dl, BYTE *out, DWORD *len, const char *inner)
{
    if (!para || !len) return fail(E_INVALIDARG_);
    if ((para->cbSize != offsetof(ENCRYPT_MESSAGE_PARA_, dwFlags) && para->cbSize != sizeof *para) || (para->dwMsgEncodingType & 0xFFFF0000) != 0x10000) {
        *len = 0; return fail(E_INVALIDARG_);
    }
    if ((n && !certs) || (dl && !data)) { *len = 0; return fail(E_INVALIDARG_); }
    std::vector<CERT_INFO *> ci(n);
    for (DWORD i = 0; i < n; i++) { if (!certs[i]) { *len = 0; return fail(E_INVALIDARG_); } ci[i] = certs[i]->pCertInfo; }
    ENVELOPED_ENCODE_INFO_ ei = { sizeof ei, para->hCryptProv, para->ContentEncryptionAlgorithm, para->pvEncryptionAuxInfo, n, ci.data() };
    DWORD flags = para->cbSize == sizeof *para && (para->dwFlags & 1 /* CRYPT_MESSAGE_BARE_CONTENT_OUT_FLAG */) ? 1 : 0;
    void *h = api<open_enc_t>("CryptMsgOpenToEncode")(para->dwMsgEncodingType, flags, 3 /* CMSG_ENVELOPED */, &ei, inner, nullptr);
    BOOL ok = h && upd(h, data, dl, TRUE) && param(h, flags ? 3 : 2, 0, out, len);
    if (h) close_keep_error(h);
    if (!ok && tt_get_last_error() != ERROR_MORE_DATA) *len = 0;
    return ok;
}
/* decrypts with the first recipient whose certificate (with a private key) is in one of the stores */
BOOL decrypt_message(const DECRYPT_MESSAGE_PARA_ *para, const BYTE *blob, DWORD n, std::vector<BYTE> &content, const CERT_CONTEXT **xchg)
{
    if (!para || (para->cbSize != offsetof(DECRYPT_MESSAGE_PARA_, dwFlags) && para->cbSize != sizeof *para) ||
        (para->dwMsgAndCertEncodingType & 0xFFFF0000) != 0x10000 || (para->cCertStore && !para->rghCertStore)) return fail(E_INVALIDARG_);
    void *h = dec_open(para->dwMsgAndCertEncodingType, 0, 0);
    if (!h) return FALSE;
    BOOL ok = upd(h, blob, n, TRUE);
    DWORD type = 0, tl = sizeof type;
    if (ok && (!param(h, 1 /* CMSG_TYPE_PARAM */, 0, &type, &tl) || type != 3)) ok = fail(0x8009200A /* CRYPT_E_UNEXPECTED_MSG_TYPE */);
    DWORD count = 0, cl = sizeof count;
    if (ok) ok = param(h, 17 /* CMSG_RECIPIENT_COUNT_PARAM */, 0, &count, &cl);
    const CERT_CONTEXT *found = nullptr; DWORD at = 0;
    typedef const CERT_CONTEXT *(WINAPI *subj_t)(void *, DWORD, const void *);
    for (DWORD r = 0; ok && !found && r < count; r++) {
        DWORD l = 0;
        if (!param(h, 19 /* CMSG_RECIPIENT_INFO_PARAM */, r, nullptr, &l)) continue;
        std::vector<BYTE> ci(l);
        if (!param(h, 19, r, ci.data(), &l)) continue;
        for (DWORD s = 0; !found && s < para->cCertStore; s++) {
            const CERT_CONTEXT *c = api<subj_t>("CertGetSubjectCertificateFromStore")(para->rghCertStore[s], 0x10001, ci.data());
            if (!c) continue;
            std::vector<BYTE> pi;
            if (cert_get_prop(c, 2 /* KEY_PROV_INFO */, pi) || cert_get_prop(c, 5 /* KEY_CONTEXT */, pi) || cert_get_prop(c, 78 /* NCRYPT_KEY_HANDLE */, pi)) { found = c; at = r; }
            else cert_free(c);
        }
    }
    if (ok && !found) ok = fail(0x8009200C /* CRYPT_E_NO_DECRYPT_CERT */);
    if (ok) {
        typedef BOOL (WINAPI *acq_t)(const CERT_CONTEXT *, DWORD, void *, ULONG_PTR *, DWORD *, BOOL *);
        ULONG_PTR prov = 0; DWORD spec = 0; BOOL fr = FALSE;
        ok = api<acq_t>("CryptAcquireCertificatePrivateKey")(found, 1 /* CACHE */ | 0x10000 /* ALLOW_NCRYPT */, nullptr, &prov, &spec, &fr);
        if (ok) {
            struct { DWORD cbSize; ULONG_PTR hCryptProv; DWORD dwKeySpec, dwRecipientIndex; } dp = { sizeof dp, prov, spec, at };
            ok = control(h, 2 /* CMSG_CTRL_DECRYPT */, &dp);
            if (fr) {
                DWORD e = tt_get_last_error();
                if (spec == 0xFFFFFFFF) ((LONG (WINAPI *)(ULONG_PTR))tt_builtin_lookup("ncrypt", "NCryptFreeObject"))(prov);
                else ((BOOL (WINAPI *)(ULONG_PTR, DWORD))tt_builtin_lookup("advapi32", "CryptReleaseContext"))(prov, 0);
                tt_set_last_error(e);
            }
        }
    }
    if (ok) {
        DWORD l = 0;
        ok = param(h, 2 /* CMSG_CONTENT_PARAM */, 0, nullptr, &l);
        content.resize(l);
        if (ok) ok = param(h, 2, 0, content.data(), &l);
        content.resize(ok ? l : 0);
    }
    close_keep_error(h);
    if (ok && xchg) *xchg = found;
    else if (found) { DWORD e = tt_get_last_error(); cert_free(found); tt_set_last_error(e); }
    return ok;
}
}
static WINAPI BOOL tt_CryptEncryptMessage(ENCRYPT_MESSAGE_PARA_ *para, DWORD n, const CERT_CONTEXT **certs, const BYTE *data, DWORD dl, BYTE *out, DWORD *len)
{
    const char *inner = para && para->cbSize == sizeof *para ? inner_oid(para->dwInnerContentType) : nullptr;
    return encrypt_message(para, n, certs, data, dl, out, len, inner);
}
static WINAPI BOOL tt_CryptDecryptMessage(DECRYPT_MESSAGE_PARA_ *para, const BYTE *blob, DWORD n, BYTE *out, DWORD *len, const CERT_CONTEXT **xchg)
{
    if (xchg) *xchg = nullptr;
    std::vector<BYTE> c;
    if (!decrypt_message(para, blob, n, c, xchg)) { if (len) *len = 0; return FALSE; }
    if (!len) { OPENSSL_cleanse(c.data(), c.size()); return TRUE; }
    BOOL ok = put_bytes(c.data(), c.size(), out, len);
    OPENSSL_cleanse(c.data(), c.size());
    if (!ok && xchg && *xchg) { cert_free(*xchg); *xchg = nullptr; tt_set_last_error(ERROR_MORE_DATA); }
    return ok;
}
/* CryptSignAndEncryptMessage: a signed message enveloped for the recipients */
static WINAPI BOOL tt_CryptSignAndEncryptMessage(SIGN_MESSAGE_PARA_ *sp, ENCRYPT_MESSAGE_PARA_ *ep, DWORD n, const CERT_CONTEXT **certs,
                                                 const BYTE *data, DWORD dl, BYTE *out, DWORD *len)
{
    if (!sp || !ep || !len) return fail(E_INVALIDARG_);
    const BYTE *items[1] = { data }; DWORD sizes[1] = { dl };
    DWORD sl = 0;
    if (!tt_CryptSignMessage(sp, FALSE, 1, items, sizes, nullptr, &sl)) { *len = 0; return FALSE; }   /* an upper bound */
    std::vector<BYTE> sig(sl);
    /* the size query: an envelope of the longest signed message; otherwise signed once, then enveloped */
    if (out && !tt_CryptSignMessage(sp, FALSE, 1, items, sizes, sig.data(), &sl)) { *len = 0; return FALSE; }
    sig.resize(sl);
    return encrypt_message(ep, n, certs, sig.data(), sl, out, len, "1.2.840.113549.1.7.2");
}
static WINAPI BOOL tt_CryptDecryptAndVerifyMessageSignature(DECRYPT_MESSAGE_PARA_ *dp, VERIFY_MESSAGE_PARA_ *vp, DWORD index, const BYTE *blob, DWORD n,
                                                            BYTE *out, DWORD *len, const CERT_CONTEXT **xchg, const CERT_CONTEXT **signer)
{
    if (xchg) *xchg = nullptr;
    if (signer) *signer = nullptr;
    if (!verify_para_ok(vp)) { if (len) *len = 0; return fail(E_INVALIDARG_); }
    std::vector<BYTE> c;
    const CERT_CONTEXT *x = nullptr;
    if (!decrypt_message(dp, blob, n, c, &x)) { if (len) *len = 0; return FALSE; }
    BOOL ok = tt_CryptVerifyMessageSignature(vp, index, c.data(), (DWORD)c.size(), out, len, signer);
    DWORD e0 = tt_get_last_error();
    OPENSSL_cleanse(c.data(), c.size());   /* the plaintext does not stay in freed memory */
    tt_set_last_error(e0);
    if (ok && xchg) *xchg = x; else { DWORD e = tt_get_last_error(); cert_free(x); tt_set_last_error(e); }
    return ok;
}

TT_EXPORTS("crypt32", crypt32_message,
    TT_X(CryptVerifyMessageSignature), TT_X(CryptVerifyDetachedMessageSignature), TT_X(CryptGetMessageSignerCount),
    TT_X(CryptGetMessageCertificates), TT_X(CryptSignMessage), TT_X(CryptHashMessage), TT_X(CryptVerifyMessageHash),
    TT_X(CryptVerifyDetachedMessageHash), TT_X(CryptEncryptMessage), TT_X(CryptDecryptMessage), TT_X(CryptSignAndEncryptMessage),
    TT_X(CryptDecryptAndVerifyMessageSignature))
