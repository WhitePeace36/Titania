/*
 * The simplified message functions of crypt32 (CryptSignMessage, CryptVerifyMessageSignature,
 * CryptHashMessage, CryptEncryptMessage, ...): one call each around the CryptMsg* API
 * (crypt_cmsg.cpp), with Windows' parameter checks.
 */
#include "crypt_int.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include <new>
#include <openssl/crypto.h>

using namespace cr;

namespace {
constexpr DWORD E_NOT_FOUND_ = 0x80092004, E_NO_SIGNER_ = 0x8009200E, E_UNEXPECTED_MSG_TYPE_ = 0x8009200A;
#define TT_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })
#define TT_CRYPT32(name, ...) TT_API("crypt32", name, __VA_ARGS__)
typedef void *(WINAPI *open_dec_t)(DWORD, DWORD, DWORD, ULONG_PTR, void *, void *);
typedef void *(WINAPI *open_enc_t)(DWORD, DWORD, DWORD, const void *, const char *, void *);
typedef BOOL (WINAPI *update_t)(void *, const BYTE *, DWORD, BOOL);
typedef BOOL (WINAPI *param_t)(void *, DWORD, DWORD, void *, DWORD *);
typedef BOOL (WINAPI *control_t)(void *, DWORD, DWORD, const void *);
typedef BOOL (WINAPI *close_t)(void *);
typedef void *(WINAPI *open_store_t)(const char *, DWORD, ULONG_PTR, DWORD, const void *);
typedef BOOL (WINAPI *close_store_t)(void *, DWORD);
typedef const CERT_CONTEXT *(WINAPI *get_signer_t)(void *, DWORD, CERT_INFO *, void *);

void *dec_open(DWORD enc, DWORD flags, ULONG_PTR prov) { return TT_CRYPT32("CryptMsgOpenToDecode", open_dec_t)(enc, flags, 0, prov, nullptr, nullptr); }
BOOL upd(void *h, const BYTE *d, DWORD n, BOOL final) { return TT_CRYPT32("CryptMsgUpdate", update_t)(h, d, n, final); }
BOOL param(void *h, DWORD t, DWORD i, void *b, DWORD *l) { return TT_CRYPT32("CryptMsgGetParam", param_t)(h, t, i, b, l); }
BOOL control(void *h, DWORD c, const void *p) { return TT_CRYPT32("CryptMsgControl", control_t)(h, 0, c, p); }
void close_keep_error(void *h) { DWORD e = tt_get_last_error(); TT_CRYPT32("CryptMsgClose", close_t)(h); tt_set_last_error(e); }
/* snapshot guest items/sizes arrays into host buffers once to avoid post-probe TOCTOU */
bool snapshot_pieces(DWORD count, const BYTE **items, const DWORD *sizes, tt::TryBuf &items_tb, tt::TryBuf &sizes_tb)
{
    if (!count) return true;
    if (!items || !sizes) return fail(E_INVALIDARG_);
    size_t ibytes = 0, sbytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(*items), &ibytes) || !tt_mem_readable(items, ibytes) ||
        !tt::checked_mul((size_t)count, sizeof(*sizes), &sbytes) || !tt_mem_readable(sizes, sbytes))
        return fail(E_ACCESS_VIOLATION);
    if (!items_tb.resize(ibytes) || !sizes_tb.resize(sbytes))
        return fail(0x8007000Eu /* E_OUTOFMEMORY */);
    if (!tt_peek_copy(items_tb.data(), items, ibytes) || !tt_peek_copy(sizes_tb.data(), sizes, sbytes))
        return fail(E_ACCESS_VIOLATION);
    return true;
}
/* the pieces in order, the last one final; none: one empty final update */
BOOL update_pieces_snap(void *h, DWORD count, const BYTE *const *items, const DWORD *sizes)
{
    if (!count) return upd(h, nullptr, 0, TRUE);
    for (DWORD i = 0; i < count; i++) {
        const BYTE *it = items[i];
        DWORD sz = sizes[i];
        if (sz && (!it || !tt_mem_readable(it, sz))) return fail(E_ACCESS_VIOLATION);
        if (!upd(h, it, sz, i == count - 1)) return FALSE;
    }
    return TRUE;
}
}

struct VERIFY_MESSAGE_PARA_ { DWORD cbSize, dwMsgAndCertEncodingType; ULONG_PTR hCryptProv; get_signer_t pfnGetSignerCertificate; void *pvGetArg; const void *pStrongSignPara; };
namespace {
bool verify_para_ok(const VERIFY_MESSAGE_PARA_ *p, VERIFY_MESSAGE_PARA_ *out)
{
    /* Windows accepts V1 (up to pvGetArg) and V2 (Win8+ CRYPT_VERIFY_MESSAGE_PARA_HAS_EXTRA_FIELDS with pStrongSignPara) */
    DWORD cb = 0;
    if (!p || !tt_peek_copy(&cb, &p->cbSize, sizeof cb)) return false;
    if (cb != offsetof(VERIFY_MESSAGE_PARA_, pStrongSignPara) && cb != sizeof *p) return false;
    VERIFY_MESSAGE_PARA_ snap{};
    if (!tt_peek_copy(&snap, p, cb)) return false;
    if (snap.pfnGetSignerCertificate && !tt_code_callable((const void *)snap.pfnGetSignerCertificate)) return false;
    if ((snap.dwMsgAndCertEncodingType & 0xFFFF0000) != 0x10000) return false;
    *out = snap;
    return true;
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
    BYTE *ci = (BYTE *)tt_heap_alloc(l ? l : 1, true);
    if (!ci) return fail(0x8007000Eu /* E_OUTOFMEMORY */);
    tt::UnwindUndo ci_undo(ci, tt_heap_free);
    if (!param(h, 7, index, ci, &l)) { ci_undo.end(); tt_heap_free(ci); return FALSE; }
    void *store = TT_CRYPT32("CertOpenStore", open_store_t)((const char *)1 /* CERT_STORE_PROV_MSG */, para->dwMsgAndCertEncodingType, para->hCryptProv, 0, h);
    if (!store) { ci_undo.end(); tt_heap_free(ci); return FALSE; }
    tt::UnwindUndo store_undo(store, [](void *s) { TT_CRYPT32("CertCloseStore", close_store_t)(s, 0); });
    const CERT_CONTEXT *c = nullptr;
    if (para->pfnGetSignerCertificate) {
        if (!tt_code_callable((const void *)para->pfnGetSignerCertificate)) {
            store_undo.end();
            TT_CRYPT32("CertCloseStore", close_store_t)(store, 0);
            ci_undo.end();
            tt_heap_free(ci);
            return fail(E_INVALIDARG_);
        }
        tt::AppCall app;
        c = para->pfnGetSignerCertificate(para->pvGetArg, para->dwMsgAndCertEncodingType, (CERT_INFO *)ci, store);
    } else {
        c = TT_CRYPT32("CertGetSubjectCertificateFromStore", const CERT_CONTEXT *(WINAPI *)(void *, DWORD, const void *))(store, 0x10001, ci);   /* any encoding type (as on Windows) */
    }
    store_undo.end();
    TT_CRYPT32("CertCloseStore", close_store_t)(store, 0);
    ci_undo.end();
    tt_heap_free(ci);
    if (!c) return fail(E_NOT_FOUND_);
    /* signer index itself (bug: CMSG_CTRL_VERIFY_SIGNATURE took the first signer of that certificate) */
    struct { DWORD cbSize; ULONG_PTR hCryptProv; DWORD dwSignerIndex, dwSignerType; void *pvSigner; } ve = { sizeof ve, para->hCryptProv, index, 2 /* CMSG_VERIFY_SIGNER_CERT */, (void *)c };
    BOOL ok = control(h, 19 /* CMSG_CTRL_VERIFY_SIGNATURE_EX */, &ve);
    if (ok && signer) {
        if (!tt_probe_poke_copy(signer, &c, sizeof c)) { cert_free(c); return fail(E_ACCESS_VIOLATION); }
    } else {
        DWORD e = tt_get_last_error(); cert_free(c); tt_set_last_error(e);
    }
    return ok;
}
}

/* CryptVerifyMessageSignature: verifies signer index and returns the content */
static WINAPI BOOL tt_CryptVerifyMessageSignature(VERIFY_MESSAGE_PARA_ *para, DWORD index, const BYTE *blob, DWORD n, BYTE *decoded, DWORD *dlen, const CERT_CONTEXT **signer)
{
    const CERT_CONTEXT *null_cert = nullptr;
    DWORD zero = 0;
    if ((signer && !tt_mem_writable(signer, sizeof *signer)) ||
        (dlen && !tt_mem_writable(dlen, sizeof *dlen)))
        return fail(E_ACCESS_VIOLATION);
    if (signer && !tt_poke_copy(signer, &null_cert, sizeof null_cert))
        return fail(E_ACCESS_VIOLATION);
    VERIFY_MESSAGE_PARA_ vp{};
    if (!verify_para_ok(para, &vp)) { if (dlen) tt_probe_poke_copy(dlen, &zero, sizeof zero); return fail(E_INVALIDARG_); }
    if (n && (!blob || !tt_mem_readable(blob, n))) { if (dlen) tt_probe_poke_copy(dlen, &zero, sizeof zero); return fail(E_ACCESS_VIOLATION); }
    void *h = dec_open(vp.dwMsgAndCertEncodingType, 0, vp.hCryptProv);
    if (!h) { if (dlen) tt_probe_poke_copy(dlen, &zero, sizeof zero); return FALSE; }
    tt::UnwindUndo h_undo(h, close_keep_error);
    BOOL ok = upd(h, blob, n, TRUE);
    const CERT_CONTEXT *local_signer = nullptr;
    if (ok) ok = verify_signer(&vp, index, h, signer ? &local_signer : nullptr);
    if (ok) {   /* Windows fails without pcbDecoded, after the verification */
        ok = dlen ? param(h, 2 /* CMSG_CONTENT_PARAM */, 0, decoded, dlen) : fail(ERROR_INVALID_PARAMETER);
        if (ok && signer && !tt_probe_poke_copy(signer, &local_signer, sizeof local_signer))
            ok = fail(E_ACCESS_VIOLATION);
        if (!ok && local_signer) { DWORD e = tt_get_last_error(); cert_free(local_signer); tt_set_last_error(e); }
    }
    if (!ok && dlen && tt_get_last_error() != ERROR_MORE_DATA) tt_probe_poke_copy(dlen, &zero, sizeof zero);
    h_undo.end();
    close_keep_error(h);
    return ok;
}
/* CryptVerifyDetachedMessageSignature: a detached signature over the concatenated pieces */
static WINAPI BOOL tt_CryptVerifyDetachedMessageSignature(VERIFY_MESSAGE_PARA_ *para, DWORD index, const BYTE *blob, DWORD n, DWORD count,
                                                          const BYTE **items, DWORD *sizes, const CERT_CONTEXT **signer)
{
    const CERT_CONTEXT *null_cert = nullptr;
    if (signer && (!tt_mem_writable(signer, sizeof *signer) || !tt_poke_copy(signer, &null_cert, sizeof null_cert)))
        return fail(E_ACCESS_VIOLATION);
    VERIFY_MESSAGE_PARA_ vp{};
    if (!verify_para_ok(para, &vp) || (count && (!items || !sizes))) return fail(E_INVALIDARG_);
    if (n && (!blob || !tt_mem_readable(blob, n))) return fail(E_ACCESS_VIOLATION);
    void *h = dec_open(vp.dwMsgAndCertEncodingType, 4 /* CMSG_DETACHED_FLAG */, vp.hCryptProv);
    if (!h) return FALSE;
    tt::UnwindUndo h_undo(h, close_keep_error);
    BOOL ok = upd(h, blob, n, TRUE);
    if (ok) {
        /* Destroy snapshot TryBufs before verify_signer invokes guest pfnGetSignerCertificate AppCall. */
        tt::TryBuf items_tb, sizes_tb;
        if (!snapshot_pieces(count, items, sizes, items_tb, sizes_tb)) ok = FALSE;
        else {
            const BYTE *const *items_p = count ? (const BYTE *const *)items_tb.data() : nullptr;
            const DWORD *sizes_p = count ? (const DWORD *)sizes_tb.data() : nullptr;
            ok = update_pieces_snap(h, count, items_p, sizes_p);
        }
    }
    if (ok) ok = verify_signer(&vp, index, h, signer);
    h_undo.end();
    close_keep_error(h);
    return ok;
}
/* CryptGetMessageSignerCount: the number of signers of a signed message, -1 on failure */
static WINAPI LONG tt_CryptGetMessageSignerCount(DWORD enc, const BYTE *blob, DWORD n)
{
    if (n && (!blob || !tt_mem_readable(blob, n))) { tt_set_last_error(E_ACCESS_VIOLATION); return -1; }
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
    return TT_CRYPT32("CertOpenStore", open_store_t)((const char *)5 /* CERT_STORE_PROV_PKCS7 */, enc, prov, flags, &b);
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
    DWORD cb = 0, zero = 0;
    if (!tt_mem_writable(len, sizeof *len) || !tt_peek_copy(&cb, &para->cbSize, sizeof cb)) return fail(E_ACCESS_VIOLATION);
    if (cb != offsetof(SIGN_MESSAGE_PARA_, dwFlags) && cb != offsetof(SIGN_MESSAGE_PARA_, HashEncryptionAlgorithm) && cb != sizeof *para) {
        tt_poke_copy(len, &zero, sizeof zero); return fail(E_INVALIDARG_);
    }
    SIGN_MESSAGE_PARA_ sp{};
    if (!tt_peek_copy(&sp, para, cb)) { tt_poke_copy(len, &zero, sizeof zero); return fail(E_ACCESS_VIOLATION); }
    if ((sp.dwMsgEncodingType & 0xFFFF0000) != 0x10000) { tt_poke_copy(len, &zero, sizeof zero); return fail(E_INVALIDARG_); }
    if (!detached && count > 1) return fail(E_INVALIDARG_);
    if ((count && (!items || !sizes)) || (sp.cMsgCert && !sp.rgpMsgCert) || (sp.cMsgCrl && !sp.rgpMsgCrl)) return fail(E_INVALIDARG_);
    CERT_CONTEXT sign_cc{};
    if (sp.pSigningCert && !tt_peek_copy(&sign_cc, sp.pSigningCert, sizeof sign_cc)) return fail(E_ACCESS_VIOLATION);
    size_t cert_bytes = 0, crl_bytes = 0;
    tt::TryBuf cert_ptrs_tb, crl_ptrs_tb, items_tb, sizes_tb;
    if (sp.cMsgCert) {
        if (!tt::checked_mul((size_t)sp.cMsgCert, sizeof(*sp.rgpMsgCert), &cert_bytes) ||
            !tt_mem_readable(sp.rgpMsgCert, cert_bytes)) return fail(E_ACCESS_VIOLATION);
        if (!cert_ptrs_tb.resize(cert_bytes)) return fail(0x8007000Eu /* E_OUTOFMEMORY */);
        if (!tt_peek_copy(cert_ptrs_tb.data(), sp.rgpMsgCert, cert_bytes)) return fail(E_ACCESS_VIOLATION);
    }
    if (sp.cMsgCrl) {
        if (!tt::checked_mul((size_t)sp.cMsgCrl, sizeof(*sp.rgpMsgCrl), &crl_bytes) ||
            !tt_mem_readable(sp.rgpMsgCrl, crl_bytes)) return fail(E_ACCESS_VIOLATION);
        if (!crl_ptrs_tb.resize(crl_bytes)) return fail(0x8007000Eu /* E_OUTOFMEMORY */);
        if (!tt_peek_copy(crl_ptrs_tb.data(), sp.rgpMsgCrl, crl_bytes)) return fail(E_ACCESS_VIOLATION);
    }
    tt::TryBuf certs_tb, crls_tb;
    const CERT_CONTEXT *const *c_ptrs = sp.cMsgCert ? (const CERT_CONTEXT *const *)cert_ptrs_tb.data() : nullptr;
    for (DWORD i = 0; i < sp.cMsgCert; i++) {
        const CERT_CONTEXT *cc = c_ptrs[i];
        if (!cc) return fail(E_INVALIDARG_);
        CERT_CONTEXT cc_snap{};
        if (!tt_peek_copy(&cc_snap, cc, sizeof cc_snap)) return fail(E_ACCESS_VIOLATION);
        BLOB b{ cc_snap.cbCertEncoded, cc_snap.pbCertEncoded };
        if (!certs_tb.append(&b, sizeof(b))) return fail(0x8007000Eu /* E_OUTOFMEMORY */);
    }
    const CRL_CONTEXT *const *r_ptrs = sp.cMsgCrl ? (const CRL_CONTEXT *const *)crl_ptrs_tb.data() : nullptr;
    for (DWORD i = 0; i < sp.cMsgCrl; i++) {
        const CRL_CONTEXT *cr = r_ptrs[i];
        if (!cr) return fail(E_INVALIDARG_);
        CRL_CONTEXT cr_snap{};
        if (!tt_peek_copy(&cr_snap, cr, sizeof cr_snap)) return fail(E_ACCESS_VIOLATION);
        BLOB b{ cr_snap.cbCrlEncoded, cr_snap.pbCrlEncoded };
        if (!crls_tb.append(&b, sizeof(b))) return fail(0x8007000Eu /* E_OUTOFMEMORY */);
    }
    if (!snapshot_pieces(count, items, sizes, items_tb, sizes_tb)) return FALSE;
    const BYTE *const *items_p = count ? (const BYTE *const *)items_tb.data() : nullptr;
    const DWORD *sizes_p = count ? (const DWORD *)sizes_tb.data() : nullptr;
    bool has_flags = cb >= offsetof(SIGN_MESSAGE_PARA_, HashEncryptionAlgorithm);
    ULONG_PTR prov = 0; DWORD spec = 0; BOOL free_prov = FALSE;
    SIGNER_ENCODE_INFO_ se; memset(&se, 0, sizeof se);
    if (sp.pSigningCert) {
        typedef BOOL (WINAPI *acq_t)(const CERT_CONTEXT *, DWORD, void *, ULONG_PTR *, DWORD *, BOOL *);
        if (!TT_CRYPT32("CryptAcquireCertificatePrivateKey", acq_t)(sp.pSigningCert, 1 /* CACHE */ | 0x10000 /* ALLOW_NCRYPT */, nullptr, &prov, &spec, &free_prov)) return FALSE;
        se.cbSize = (DWORD)offsetof(SIGNER_ENCODE_INFO_, SignerId);   /* without the CMS fields */
        se.pCertInfo = sign_cc.pCertInfo; se.hCryptProv = prov; se.dwKeySpec = spec;
        se.HashAlgorithm = sp.HashAlgorithm; se.pvHashAuxInfo = sp.pvHashAuxInfo;
        se.cAuthAttr = sp.cAuthAttr; se.rgAuthAttr = sp.rgAuthAttr; se.cUnauthAttr = sp.cUnauthAttr; se.rgUnauthAttr = sp.rgUnauthAttr;
        if (cb == sizeof sp && sp.HashEncryptionAlgorithm.pszObjId) {
            se.cbSize = sizeof se; se.HashEncryptionAlgorithm = sp.HashEncryptionAlgorithm; se.pvHashEncryptionAuxInfo = sp.pvHashEncryptionAuxInfo;
        }
    }
    SIGNED_ENCODE_INFO_ si; memset(&si, 0, sizeof si);
    si.cbSize = sizeof si; si.cSigners = sp.pSigningCert ? 1 : 0; si.rgSigners = &se;
    si.cCertEncoded = sp.cMsgCert; si.rgCertEncoded = sp.cMsgCert ? (BLOB *)certs_tb.data() : nullptr;
    si.cCrlEncoded = sp.cMsgCrl; si.rgCrlEncoded = sp.cMsgCrl ? (BLOB *)crls_tb.data() : nullptr;
    DWORD mflags = detached ? 4 : 0;
    if (has_flags && (sp.dwFlags & 1 /* CRYPT_MESSAGE_BARE_CONTENT_OUT_FLAG */)) mflags |= 1;
    if (has_flags && (sp.dwFlags & 2 /* CRYPT_MESSAGE_ENCAPSULATED_CONTENT_OUT_FLAG */)) mflags |= 0x40;
    const char *inner = has_flags ? inner_oid(sp.dwInnerContentType) : nullptr;
    /* the size query is an upper bound (as on Windows): DER ECDSA signatures vary in length, so the
     * signature is sized as the key's longest, and nothing is signed */
    void *h = msg_open_encode(sp.dwMsgEncodingType, mflags, 2 /* CMSG_SIGNED */, &si, inner, !out);
    BOOL ok = h && update_pieces_snap(h, count, items_p, sizes_p) && param(h, (mflags & 1) ? 3 : 2, 0, out, len);
    if (h) close_keep_error(h);
    if (free_prov) {
        DWORD e = tt_get_last_error();
        if (spec == 0xFFFFFFFF) TT_API("ncrypt", "NCryptFreeObject", LONG (WINAPI *)(ULONG_PTR))(prov);
        else TT_API("advapi32", "CryptReleaseContext", BOOL (WINAPI *)(ULONG_PTR, DWORD))(prov, 0);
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
    HASH_MESSAGE_PARA_ hp{};
    if (!para || !tt_peek_copy(&hp, para, sizeof hp) || hp.cbSize != sizeof hp) return fail(E_INVALIDARG_);
    if ((hp.dwMsgEncodingType & 0xFFFF0000) != 0x10000 || !len) return TRUE;
    if (!tt_mem_writable(len, sizeof *len) || (hash_len && !tt_mem_writable(hash_len, sizeof *hash_len))) return fail(E_ACCESS_VIOLATION);
    tt::TryBuf items_tb, sizes_tb;
    if (!snapshot_pieces(count, items, sizes, items_tb, sizes_tb)) return FALSE;
    const BYTE *const *items_p = count ? (const BYTE *const *)items_tb.data() : nullptr;
    const DWORD *sizes_p = count ? (const DWORD *)sizes_tb.data() : nullptr;
    HASHED_ENCODE_INFO_ hi = { sizeof hi, hp.hCryptProv, hp.HashAlgorithm, hp.pvHashAuxInfo };
    DWORD flags = detached ? 4 /* CMSG_DETACHED_FLAG */ : 0;
    if (!out && !hash_len) {
        DWORD total = 0;
        for (DWORD i = 0; i < count; i++) { if (total + sizes_p[i] < total) return fail(534 /* ERROR_ARITHMETIC_OVERFLOW */); total += sizes_p[i]; }
        DWORD l = TT_CRYPT32("CryptMsgCalculateEncodedLength", DWORD (WINAPI *)(DWORD, DWORD, DWORD, const void *, const char *, DWORD))(
            hp.dwMsgEncodingType, flags, 5 /* CMSG_HASHED */, &hi, nullptr, total);
        if (!l) return FALSE;
        if (!tt_poke_copy(len, &l, sizeof l)) return fail(E_ACCESS_VIOLATION);
        return TRUE;
    }
    void *h = TT_CRYPT32("CryptMsgOpenToEncode", open_enc_t)(hp.dwMsgEncodingType, flags, 5, &hi, nullptr, nullptr);
    if (!h) return FALSE;
    BOOL ok = update_pieces_snap(h, count, items_p, sizes_p) && param(h, 2 /* CMSG_CONTENT_PARAM */, 0, out, len);
    if (ok && hash_len) ok = param(h, 22 /* CMSG_COMPUTED_HASH_PARAM */, 0, hash, hash_len);
    close_keep_error(h);
    return ok;
}
namespace {
bool hash_para_ok(const HASH_MESSAGE_PARA_ *p, HASH_MESSAGE_PARA_ *out)
{
    HASH_MESSAGE_PARA_ hp{};
    if (!p || !tt_peek_copy(&hp, p, sizeof hp)) return false;
    if (hp.cbSize != sizeof hp || (hp.dwMsgEncodingType & 0xFFFF0000) != 0x10000) return false;
    *out = hp;
    return true;
}
}
static WINAPI BOOL tt_CryptVerifyMessageHash(HASH_MESSAGE_PARA_ *para, BYTE *blob, DWORD n, BYTE *out, DWORD *len, BYTE *hash, DWORD *hash_len)
{
    HASH_MESSAGE_PARA_ hp{};
    if (!hash_para_ok(para, &hp)) return fail(E_INVALIDARG_);
    if ((len && !tt_mem_writable(len, sizeof *len)) || (hash_len && !tt_mem_writable(hash_len, sizeof *hash_len))) return fail(E_ACCESS_VIOLATION);
    if (n && (!blob || !tt_mem_readable(blob, n))) return fail(E_ACCESS_VIOLATION);
    void *h = dec_open(hp.dwMsgEncodingType, 0, hp.hCryptProv);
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
    HASH_MESSAGE_PARA_ hp{};
    if (!hash_para_ok(para, &hp)) return fail(E_INVALIDARG_);
    if (hash_len && !tt_mem_writable(hash_len, sizeof *hash_len)) return fail(E_ACCESS_VIOLATION);
    if (count && (!items || !sizes)) return fail(E_INVALIDARG_);
    if (n && (!blob || !tt_mem_readable(blob, n))) return fail(E_ACCESS_VIOLATION);
    tt::TryBuf items_tb, sizes_tb;
    if (!snapshot_pieces(count, items, sizes, items_tb, sizes_tb)) return FALSE;
    const BYTE *const *items_p = count ? (const BYTE *const *)items_tb.data() : nullptr;
    const DWORD *sizes_p = count ? (const DWORD *)sizes_tb.data() : nullptr;
    void *h = dec_open(hp.dwMsgEncodingType, 4 /* CMSG_DETACHED_FLAG */, hp.hCryptProv);
    BOOL ok = h && upd(h, blob, n, TRUE);
    if (ok) {
        DWORD type = 0, tl = sizeof type;
        if (!param(h, 1 /* CMSG_TYPE_PARAM */, 0, &type, &tl) || type != 5 /* CMSG_HASHED */)
            ok = fail(0x80091004 /* CRYPT_E_INVALID_MSG_TYPE */);
    }
    /* Windows: no pieces and no computed hash asked for: nothing is checked */
    if (ok && (count || hash_len)) {
        ok = update_pieces_snap(h, count, items_p, sizes_p) && control(h, 5 /* CMSG_CTRL_VERIFY_HASH */, nullptr);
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
BOOL encrypt_message(const ENCRYPT_MESSAGE_PARA_ *para, DWORD n, const CERT_CONTEXT **certs, const BYTE *data, DWORD dl, BYTE *out, DWORD *len, const char *inner, bool inner_from_para = false)
{
    if (!para || !len) return fail(E_INVALIDARG_);
    DWORD cb = 0, zero = 0;
    if (!tt_mem_writable(len, sizeof *len) || !tt_peek_copy(&cb, &para->cbSize, sizeof cb)) return fail(E_ACCESS_VIOLATION);
    if (cb != offsetof(ENCRYPT_MESSAGE_PARA_, dwFlags) && cb != sizeof *para) { tt_poke_copy(len, &zero, sizeof zero); return fail(E_INVALIDARG_); }
    ENCRYPT_MESSAGE_PARA_ ep{};
    if (!tt_peek_copy(&ep, para, cb)) { tt_poke_copy(len, &zero, sizeof zero); return fail(E_ACCESS_VIOLATION); }
    if ((ep.dwMsgEncodingType & 0xFFFF0000) != 0x10000) { tt_poke_copy(len, &zero, sizeof zero); return fail(E_INVALIDARG_); }
    if ((n && !certs) || (dl && !data)) { tt_poke_copy(len, &zero, sizeof zero); return fail(E_INVALIDARG_); }
    size_t cbytes = 0;
    tt::TryBuf cert_ptrs_tb;
    if (n) {
        if (!tt::checked_mul((size_t)n, sizeof(*certs), &cbytes) || !tt_mem_readable(certs, cbytes)) {
            tt_poke_copy(len, &zero, sizeof zero); return fail(E_ACCESS_VIOLATION);
        }
        if (!cert_ptrs_tb.resize(cbytes)) { tt_poke_copy(len, &zero, sizeof zero); return fail(0x8007000Eu /* E_OUTOFMEMORY */); }
        if (!tt_peek_copy(cert_ptrs_tb.data(), certs, cbytes)) { tt_poke_copy(len, &zero, sizeof zero); return fail(E_ACCESS_VIOLATION); }
    }
    if (dl && !tt_mem_readable(data, dl)) { tt_poke_copy(len, &zero, sizeof zero); return fail(E_ACCESS_VIOLATION); }
    tt::TryBuf ci_tb;
    const CERT_CONTEXT *const *c_ptrs = n ? (const CERT_CONTEXT *const *)cert_ptrs_tb.data() : nullptr;
    for (DWORD i = 0; i < n; i++) {
        const CERT_CONTEXT *cc = c_ptrs[i];
        if (!cc) { tt_poke_copy(len, &zero, sizeof zero); return fail(E_INVALIDARG_); }
        CERT_CONTEXT cc_snap{};
        if (!tt_peek_copy(&cc_snap, cc, sizeof cc_snap)) { tt_poke_copy(len, &zero, sizeof zero); return fail(E_ACCESS_VIOLATION); }
        CERT_INFO *p = cc_snap.pCertInfo;
        if (!ci_tb.append(&p, sizeof(p))) { tt_poke_copy(len, &zero, sizeof zero); return fail(0x8007000Eu /* E_OUTOFMEMORY */); }
    }
    ENVELOPED_ENCODE_INFO_ ei = { sizeof ei, ep.hCryptProv, ep.ContentEncryptionAlgorithm, ep.pvEncryptionAuxInfo, n, n ? (CERT_INFO **)ci_tb.data() : nullptr };
    DWORD flags = cb == sizeof ep && (ep.dwFlags & 1 /* CRYPT_MESSAGE_BARE_CONTENT_OUT_FLAG */) ? 1 : 0;
    if (inner_from_para) inner = (cb == sizeof ep) ? inner_oid(ep.dwInnerContentType) : nullptr;
    void *h = TT_CRYPT32("CryptMsgOpenToEncode", open_enc_t)(ep.dwMsgEncodingType, flags, 3 /* CMSG_ENVELOPED */, &ei, inner, nullptr);
    BOOL ok = h && upd(h, data, dl, TRUE) && param(h, flags ? 3 : 2, 0, out, len);
    if (h) close_keep_error(h);
    if (!ok && tt_get_last_error() != ERROR_MORE_DATA) tt_poke_copy(len, &zero, sizeof zero);
    return ok;
}
/* decrypts with the first recipient whose certificate (with a private key) is in one of the stores */
BOOL decrypt_message(const DECRYPT_MESSAGE_PARA_ *para, const BYTE *blob, DWORD n, std::vector<BYTE> &content, const CERT_CONTEXT **xchg)
{
    DWORD cb = 0;
    if (!para || !tt_peek_copy(&cb, &para->cbSize, sizeof cb)) return fail(E_INVALIDARG_);
    if (cb != offsetof(DECRYPT_MESSAGE_PARA_, dwFlags) && cb != sizeof *para) return fail(E_INVALIDARG_);
    DECRYPT_MESSAGE_PARA_ dp{};
    if (!tt_peek_copy(&dp, para, cb)) return fail(E_ACCESS_VIOLATION);
    if ((dp.dwMsgAndCertEncodingType & 0xFFFF0000) != 0x10000 || (dp.cCertStore && !dp.rghCertStore))
        return fail(E_INVALIDARG_);
    size_t st_bytes = 0;
    if (dp.cCertStore && (!tt::checked_mul((size_t)dp.cCertStore, sizeof(*dp.rghCertStore), &st_bytes) ||
                          !tt_mem_readable(dp.rghCertStore, st_bytes)))
        return fail(E_ACCESS_VIOLATION);
    if (n && (!blob || !tt_mem_readable(blob, n))) return fail(E_ACCESS_VIOLATION);
    tt::TryBuf stores_tb;
    if (dp.cCertStore) {
        if (!stores_tb.resize(st_bytes)) return fail(0x8007000Eu /* E_OUTOFMEMORY */);
        if (!tt_peek_copy(stores_tb.data(), dp.rghCertStore, st_bytes)) return fail(E_ACCESS_VIOLATION);
    }
    void *const *stores_p = dp.cCertStore ? (void *const *)stores_tb.data() : nullptr;
    void *h = dec_open(dp.dwMsgAndCertEncodingType, 0, 0);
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
        std::vector<BYTE> ci;
        if (!tt::try_vec_grow(ci, l)) { ok = fail(0x8007000Eu /* E_OUTOFMEMORY */); break; }
        ci.resize(l);
        if (!param(h, 19, r, ci.data(), &l)) continue;
        for (DWORD s = 0; !found && s < dp.cCertStore; s++) {
            const CERT_CONTEXT *c = TT_CRYPT32("CertGetSubjectCertificateFromStore", subj_t)(stores_p[s], 0x10001, ci.data());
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
        ok = TT_CRYPT32("CryptAcquireCertificatePrivateKey", acq_t)(found, 1 /* CACHE */ | 0x10000 /* ALLOW_NCRYPT */, nullptr, &prov, &spec, &fr);
        if (ok) {
            /* Legacy CAPI AT_SIGNATURE keys cannot unwrap enveloped session keys (Win11 26100). */
            if (spec == 2 /* AT_SIGNATURE */) {
                if (fr) TT_API("advapi32", "CryptReleaseContext", BOOL (WINAPI *)(ULONG_PTR, DWORD))(prov, 0);
                ok = fail(0x80090003u /* NTE_BAD_KEY */);
            } else {
                struct { DWORD cbSize; ULONG_PTR hCryptProv; DWORD dwKeySpec, dwRecipientIndex; } dpx = { sizeof dpx, prov, spec, at };
                ok = control(h, 2 /* CMSG_CTRL_DECRYPT */, &dpx);
                if (fr) {
                    DWORD e = tt_get_last_error();
                    if (spec == 0xFFFFFFFF) TT_API("ncrypt", "NCryptFreeObject", LONG (WINAPI *)(ULONG_PTR))(prov);
                    else TT_API("advapi32", "CryptReleaseContext", BOOL (WINAPI *)(ULONG_PTR, DWORD))(prov, 0);
                    tt_set_last_error(e);
                }
            }
        }
    }
    if (ok) {
        DWORD l = 0;
        ok = param(h, 2 /* CMSG_CONTENT_PARAM */, 0, nullptr, &l);
        if (ok) {
            if (!tt::try_vec_grow(content, l)) ok = fail(0x8007000Eu /* E_OUTOFMEMORY */);
            else {
                content.resize(l);
                ok = param(h, 2, 0, content.data(), &l);
                content.resize(ok ? l : 0);
            }
        }
    }
    close_keep_error(h);
    if (ok && xchg) *xchg = found;
    else if (found) { DWORD e = tt_get_last_error(); cert_free(found); tt_set_last_error(e); }
    return ok;
}
}
static WINAPI BOOL tt_CryptEncryptMessage(ENCRYPT_MESSAGE_PARA_ *para, DWORD n, const CERT_CONTEXT **certs, const BYTE *data, DWORD dl, BYTE *out, DWORD *len)
{
    return encrypt_message(para, n, certs, data, dl, out, len, nullptr, true);
}
static WINAPI BOOL tt_CryptDecryptMessage(DECRYPT_MESSAGE_PARA_ *para, const BYTE *blob, DWORD n, BYTE *out, DWORD *len, const CERT_CONTEXT **xchg)
{
    const CERT_CONTEXT *null_cert = nullptr;
    DWORD zero = 0;
    if ((xchg && !tt_mem_writable(xchg, sizeof *xchg)) ||
        (len && !tt_mem_writable(len, sizeof *len)))
        return fail(E_ACCESS_VIOLATION);
    if (xchg && !tt_poke_copy(xchg, &null_cert, sizeof null_cert))
        return fail(E_ACCESS_VIOLATION);
    std::vector<BYTE> c;
    const CERT_CONTEXT *local_xchg = nullptr;
    if (!decrypt_message(para, blob, n, c, xchg ? &local_xchg : nullptr)) {
        if (len) tt_probe_poke_copy(len, &zero, sizeof zero);
        return FALSE;
    }
    BOOL ok = len ? put_bytes(c.data(), c.size(), out, len) : TRUE;
    if (!c.empty()) OPENSSL_cleanse(c.data(), c.size());
    if (ok && xchg && !tt_probe_poke_copy(xchg, &local_xchg, sizeof local_xchg))
        ok = fail(E_ACCESS_VIOLATION);
    if (!ok) {
        DWORD err = tt_get_last_error();
        if (local_xchg) cert_free(local_xchg);
        if (len && err != ERROR_MORE_DATA) tt_probe_poke_copy(len, &zero, sizeof zero);
        tt_set_last_error(err);
    }
    return ok;
}
/* CryptSignAndEncryptMessage: a signed message enveloped for the recipients */
static WINAPI BOOL tt_CryptSignAndEncryptMessage(SIGN_MESSAGE_PARA_ *sp, ENCRYPT_MESSAGE_PARA_ *ep, DWORD n, const CERT_CONTEXT **certs,
                                                 const BYTE *data, DWORD dl, BYTE *out, DWORD *len)
{
    if (!sp || !ep || !len) return fail(E_INVALIDARG_);
    DWORD zero = 0;
    if (!tt_mem_writable(len, sizeof *len)) return fail(E_ACCESS_VIOLATION);
    const BYTE *items[1] = { data }; DWORD sizes[1] = { dl };
    DWORD sl = 0;
    if (!tt_CryptSignMessage(sp, FALSE, 1, items, sizes, nullptr, &sl)) { tt_poke_copy(len, &zero, sizeof zero); return FALSE; }   /* an upper bound */
    const size_t sig_cap = sl ? sl : 1;
    BYTE *sig = (BYTE *)calloc(1, sig_cap);
    if (!sig) { tt_poke_copy(len, &zero, sizeof zero); return fail(0x8007000Eu /* E_OUTOFMEMORY */); }
    /* the size query: an envelope of the longest signed message; otherwise signed once, then enveloped */
    if (out && !tt_CryptSignMessage(sp, FALSE, 1, items, sizes, sig, &sl)) {
        DWORD err = tt_get_last_error();
        OPENSSL_cleanse(sig, sig_cap);
        free(sig);
        tt_poke_copy(len, &zero, sizeof zero);
        return fail(err);
    }
    BOOL ok = encrypt_message(ep, n, certs, sig, sl, out, len, "1.2.840.113549.1.7.2");
    DWORD err = ok ? 0 : tt_get_last_error();
    OPENSSL_cleanse(sig, sig_cap);
    free(sig);
    if (!ok) tt_set_last_error(err);
    return ok;
}
static WINAPI BOOL tt_CryptDecryptAndVerifyMessageSignature(DECRYPT_MESSAGE_PARA_ *dp, VERIFY_MESSAGE_PARA_ *vp, DWORD index, const BYTE *blob, DWORD n,
                                                            BYTE *out, DWORD *len, const CERT_CONTEXT **xchg, const CERT_CONTEXT **signer)
{
    const CERT_CONTEXT *null_cert = nullptr;
    DWORD zero = 0;
    if ((xchg && !tt_mem_writable(xchg, sizeof *xchg)) ||
        (signer && !tt_mem_writable(signer, sizeof *signer)) ||
        (len && !tt_mem_writable(len, sizeof *len)))
        return fail(E_ACCESS_VIOLATION);
    if (xchg && !tt_poke_copy(xchg, &null_cert, sizeof null_cert))
        return fail(E_ACCESS_VIOLATION);
    if (signer && !tt_poke_copy(signer, &null_cert, sizeof null_cert))
        return fail(E_ACCESS_VIOLATION);
    VERIFY_MESSAGE_PARA_ vp_snap{};
    if (!verify_para_ok(vp, &vp_snap)) { if (len) tt_probe_poke_copy(len, &zero, sizeof zero); return fail(E_INVALIDARG_); }
    auto *c = new (std::nothrow) std::vector<BYTE>();
    if (!c) { if (len) tt_probe_poke_copy(len, &zero, sizeof zero); return fail(0x8007000Eu /* E_OUTOFMEMORY */); }
    auto cleanse_plain = [](void *p) {
        auto *v = (std::vector<BYTE> *)p;
        if (!v->empty()) OPENSSL_cleanse(v->data(), v->size());
    };
    const CERT_CONTEXT *x = nullptr;
    if (!decrypt_message(dp, blob, n, *c, xchg ? &x : nullptr)) {
        cleanse_plain(c); delete c;
        if (len) tt_probe_poke_copy(len, &zero, sizeof zero);
        return FALSE;
    }
    tt::UnwindUndo c_del(c, [](void *p) { delete (std::vector<BYTE> *)p; });
    tt::UnwindUndo c_undo(c, cleanse_plain, true);
    tt::UnwindUndo x_undo((void *)x, [](void *p) { if (p) cert_free((const CERT_CONTEXT *)p); });
    const CERT_CONTEXT *local_signer = nullptr;
    BOOL ok = tt_CryptVerifyMessageSignature(&vp_snap, index, c->data(), (DWORD)c->size(), out, len, signer ? &local_signer : nullptr);
    DWORD e0 = tt_get_last_error();
    c_undo.end();
    c_del.end();
    cleanse_plain(c);
    delete c;
    tt_set_last_error(e0);
    x_undo.end();
    if (ok) {
        if ((xchg && !tt_mem_writable(xchg, sizeof *xchg)) ||
            (signer && !tt_mem_writable(signer, sizeof *signer))) {
            if (x) cert_free(x);
            if (local_signer) cert_free(local_signer);
            if (len) tt_probe_poke_copy(len, &zero, sizeof zero);
            return fail(E_ACCESS_VIOLATION);
        }
        if (xchg && !tt_probe_poke_copy(xchg, &x, sizeof x)) {
            if (x) cert_free(x);
            if (local_signer) cert_free(local_signer);
            if (len) tt_probe_poke_copy(len, &zero, sizeof zero);
            return fail(E_ACCESS_VIOLATION);
        }
        if (signer && !tt_probe_poke_copy(signer, &local_signer, sizeof local_signer)) {
            if (xchg) {
                tt_probe_poke_copy(xchg, &null_cert, sizeof null_cert);
                if (x) cert_free(x);
            }
            if (local_signer) cert_free(local_signer);
            if (len) tt_probe_poke_copy(len, &zero, sizeof zero);
            return fail(E_ACCESS_VIOLATION);
        }
    } else {
        DWORD e = tt_get_last_error();
        if (x) cert_free(x);
        if (local_signer) cert_free(local_signer);
        tt_set_last_error(e);
    }
    return ok;
}

TT_EXPORTS("crypt32", crypt32_message,
    TT_X(CryptVerifyMessageSignature), TT_X(CryptVerifyDetachedMessageSignature), TT_X(CryptGetMessageSignerCount),
    TT_X(CryptGetMessageCertificates), TT_X(CryptSignMessage), TT_X(CryptHashMessage), TT_X(CryptVerifyMessageHash),
    TT_X(CryptVerifyDetachedMessageHash), TT_X(CryptEncryptMessage), TT_X(CryptDecryptMessage), TT_X(CryptSignAndEncryptMessage),
    TT_X(CryptDecryptAndVerifyMessageSignature))
