/*
 * CryptMsg*: PKCS #7 / CMS messages, the low-level message API of crypt32.
 *
 * Types: data, digested (CMSG_HASHED), signed and enveloped, each encoded (CryptMsgOpenToEncode)
 * and decoded (CryptMsgOpenToDecode), whole or streamed (CMSG_STREAM_INFO).
 *
 * Encoding builds DER the way Windows lays it out (sorted SET OFs, NULL algorithm parameters,
 * an empty OID before the first update). Streamed encoding writes BER through the callback:
 * data messages definite-length when the content length is known, everything else with
 * indefinite lengths around the content, which arrives in OCTET STRING chunks.
 *
 * Decoding runs one incremental BER walker over the input for both modes: a non-streamed message
 * is fed to it whole at the final update, a streamed one as the pieces come. Content octets go to
 * the stream callback (streamed) or into the message (whole); the rest (certificates, CRLs,
 * signer and recipient infos) is kept for CryptMsgGetParam and CryptMsgControl.
 *
 * Keys: signing and decrypting use the private key of a CSP container (hCryptProv + dwKeySpec)
 * or an NCrypt key (CERT_NCRYPT_KEY_SPEC); key transport is RSA (PKCS #1 v1.5 or OAEP), content
 * encryption RC2, RC4, DES, 3DES or AES in CBC mode. Signatures are RSA PKCS #1 v1.5 or ECDSA.
 */
#include "crypt_int.h"
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/provider.h>
#include <openssl/err.h>
#include <pthread.h>
#include <algorithm>
#include <map>
#include <memory>
#include <new>

using namespace cr;

namespace {
using bytes = std::vector<BYTE>;

constexpr DWORD M_DATA = 1, M_SIGNED = 2, M_ENVELOPED = 3, M_HASHED = 5;
constexpr DWORD F_BARE = 1, F_DETACHED = 4, F_CMS_ENCAP = 0x40, F_RELEASE = 0x8000;
constexpr DWORD INDEFINITE = 0xFFFFFFFF, NCRYPT_SPEC = 0xFFFFFFFF;
constexpr DWORD E_MSG_ERROR = 0x80091001, E_UNKNOWN_ALGO = 0x80091002, E_INVALID_MSG_TYPE = 0x80091004,
                E_AUTH_ATTR_MISSING = 0x80091006, E_HASH_VALUE = 0x80091007, E_INVALID_INDEX = 0x80091008,
                E_ALREADY_DECRYPTED = 0x80091009, E_NOT_DECRYPTED = 0x8009100A, E_RECIPIENT_NOT_FOUND = 0x8009100B,
                E_CONTROL_TYPE = 0x8009100C, E_SIGNER_NOT_FOUND = 0x8009100E, E_ATTRIBUTES_MISSING = 0x8009100F,
                E_STREAM_NOT_READY = 0x80091010, E_STREAM_INSUFFICIENT = 0x80091011, E_NO_TRUSTED_SIGNER = 0x8009202B,
                STATUS_ACCESS_VIOLATION_ = 0xC0000005, NTE_BAD_HASH_STATE_ = 0x8009000C;
const char OID_DATA[] = "1.2.840.113549.1.7.1", OID_SIGNED[] = "1.2.840.113549.1.7.2", OID_ENVELOPED[] = "1.2.840.113549.1.7.3",
           OID_DIGESTED[] = "1.2.840.113549.1.7.5", OID_CONTENT_TYPE[] = "1.2.840.113549.1.9.3", OID_MESSAGE_DIGEST[] = "1.2.840.113549.1.9.4",
           OID_RSA[] = "1.2.840.113549.1.1.1", OID_RSA_OAEP[] = "1.2.840.113549.1.1.7", OID_EC_PUBLIC[] = "1.2.840.10045.2.1",
           OID_KEYID_RDN[] = "1.3.6.1.4.1.311.10.7.1";

/* ---- wincrypt.h structures of the message API ---- */
typedef BOOL (WINAPI *stream_fn)(const void *arg, BYTE *pb, DWORD cb, BOOL final);
struct STREAM_INFO_ { DWORD cbContent; stream_fn pfnStreamOutput; void *pvArg; };
struct HASHED_ENCODE_INFO_ { DWORD cbSize; ULONG_PTR hCryptProv; ALGID HashAlgorithm; void *pvHashAuxInfo; };
struct SIGNER_ENCODE_INFO_ { DWORD cbSize; CERT_INFO *pCertInfo; ULONG_PTR hCryptProv; DWORD dwKeySpec; ALGID HashAlgorithm; void *pvHashAuxInfo;
                             DWORD cAuthAttr; ATTR *rgAuthAttr; DWORD cUnauthAttr; ATTR *rgUnauthAttr;
                             CERT_ID SignerId; ALGID HashEncryptionAlgorithm; void *pvHashEncryptionAuxInfo; };   /* the last three: CMS */
constexpr size_t SIGNER_V1_SIZE = offsetof(SIGNER_ENCODE_INFO_, SignerId);
struct SIGNED_ENCODE_INFO_ { DWORD cbSize, cSigners; SIGNER_ENCODE_INFO_ *rgSigners; DWORD cCertEncoded; BLOB *rgCertEncoded; DWORD cCrlEncoded; BLOB *rgCrlEncoded;
                             DWORD cAttrCertEncoded; BLOB *rgAttrCertEncoded; };
constexpr size_t SIGNED_V1_SIZE = offsetof(SIGNED_ENCODE_INFO_, cAttrCertEncoded);
struct KEY_TRANS_ENCODE_INFO_ { DWORD cbSize; ALGID KeyEncryptionAlgorithm; void *pvKeyEncryptionAuxInfo; ULONG_PTR hCryptProv; BITBLOB RecipientPublicKey; CERT_ID RecipientId; };
struct RECIPIENT_ENCODE_INFO_ { DWORD dwRecipientChoice; void *pRecipient; };
struct ENVELOPED_ENCODE_INFO_ { DWORD cbSize; ULONG_PTR hCryptProv; ALGID ContentEncryptionAlgorithm; void *pvEncryptionAuxInfo; DWORD cRecipients;
                                CERT_INFO **rgpRecipients; RECIPIENT_ENCODE_INFO_ *rgCmsRecipients; DWORD cCertEncoded; BLOB *rgCertEncoded;
                                DWORD cCrlEncoded; BLOB *rgCrlEncoded; DWORD cAttrCertEncoded; BLOB *rgAttrCertEncoded; DWORD cUnprotectedAttr; ATTR *rgUnprotectedAttr; };
constexpr size_t ENVELOPED_V1_SIZE = offsetof(ENVELOPED_ENCODE_INFO_, rgCmsRecipients);
struct AUX_BITLEN_ { DWORD cbSize, dwBitLen; };   /* CMSG_RC2_AUX_INFO, CMSG_RC4_AUX_INFO */
struct KEY_TRANS_RECIPIENT_INFO_ { DWORD dwVersion; CERT_ID RecipientId; ALGID KeyEncryptionAlgorithm; BLOB EncryptedKey; };
struct CMS_RECIPIENT_INFO_ { DWORD dwRecipientChoice; KEY_TRANS_RECIPIENT_INFO_ *pKeyTrans; };   /* or pKeyAgree / pMailList */
struct RECIPIENT_ENCRYPTED_KEY_INFO_ { CERT_ID RecipientId; BLOB EncryptedKey; FT Date; void *pOtherAttr; };
struct KEY_AGREE_RECIPIENT_INFO_ { DWORD dwVersion, dwOriginatorChoice; union { CERT_ID OriginatorCertId; SPKI OriginatorPublicKeyInfo; };
                                   BLOB UserKeyingMaterial; ALGID KeyEncryptionAlgorithm; DWORD cRecipientEncryptedKeys;
                                   RECIPIENT_ENCRYPTED_KEY_INFO_ **rgpRecipientEncryptedKeys; };
struct MAIL_LIST_RECIPIENT_INFO_ { DWORD dwVersion; BLOB KeyId; ALGID KeyEncryptionAlgorithm; BLOB EncryptedKey; FT Date; void *pOtherAttr; };
struct DECRYPT_PARA_ { DWORD cbSize; ULONG_PTR hCryptProv; DWORD dwKeySpec, dwRecipientIndex; };
struct KEY_TRANS_DECRYPT_PARA_ { DWORD cbSize; ULONG_PTR hCryptProv; DWORD dwKeySpec; KEY_TRANS_RECIPIENT_INFO_ *pKeyTrans; DWORD dwRecipientIndex; };
struct VERIFY_EX_PARA_ { DWORD cbSize; ULONG_PTR hCryptProv; DWORD dwSignerIndex, dwSignerType; void *pvSigner; };
struct ADD_UNAUTH_PARA_ { DWORD cbSize, dwSignerIndex; BLOB blob; };
struct DEL_UNAUTH_PARA_ { DWORD cbSize, dwSignerIndex, dwUnauthAttrIndex; };
struct CHAIN_ELEMENT_ { DWORD cbSize; const CERT_CONTEXT *pCertContext; };
struct SIMPLE_CHAIN_ { DWORD cbSize, dwErrorStatus, dwInfoStatus, cElement; CHAIN_ELEMENT_ **rgpElement; };
struct CHAIN_CONTEXT_ { DWORD cbSize, dwErrorStatus, dwInfoStatus, cChain; SIMPLE_CHAIN_ **rgpChain; };

template <class T> T api(const char *dll, const char *fn) { return (T)tt_builtin_lookup(dll, fn); }

/* ---- DER building ---- */
struct algid_t { std::string oid; bytes par; };   /* par: the parameters' DER, empty when absent */
struct attr_t { std::string oid; std::vector<bytes> vals; };

bytes oid_der(const std::string &oid)   /* an empty OID encodes as 06 00 (as Windows does before the first update) */
{
    if (oid.empty()) return bytes{ 0x06, 0x00 };
    return der_oid(oid.c_str());
}
bytes algid_der(const algid_t &a)   /* AlgorithmIdentifier, NULL parameters when there are none */
{
    bytes v = oid_der(a.oid);
    if (a.par.empty()) { v.push_back(0x05); v.push_back(0x00); } else append(v, a.par);
    return der_wrap(0x30, v);
}
/* INTEGER of a little-endian two's complement blob, minimal (CRYPT_INTEGER_BLOB) */
bytes int_le_der(const BYTE *le, size_t n)
{
    bytes be(le, le + n);
    std::reverse(be.begin(), be.end());
    size_t s = 0;
    while (s + 1 < be.size() && ((be[s] == 0 && !(be[s + 1] & 0x80)) || (be[s] == 0xFF && (be[s + 1] & 0x80)))) s++;
    bytes v(be.begin() + (long)s, be.end());
    if (v.empty()) v.push_back(0);
    return der_wrap(0x02, v);
}
bytes set_of(std::vector<bytes> items, BYTE tag = 0x31)   /* DER SET OF: the encodings in ascending order */
{
    std::sort(items.begin(), items.end(), [](const bytes &a, const bytes &b) {
        int c = memcmp(a.data(), b.data(), std::min(a.size(), b.size()));
        return c ? c < 0 : a.size() < b.size();
    });
    bytes v;
    for (auto &i : items) append(v, i);
    return der_wrap(tag, v);
}
bytes attrs_der(const std::vector<attr_t> &attrs, BYTE tag)
{
    std::vector<bytes> items;
    for (auto &a : attrs) { bytes v = oid_der(a.oid); append(v, set_of(a.vals)); items.push_back(der_wrap(0x30, v)); }
    return set_of(items, tag);
}
bytes octets_der(const BYTE *d, size_t n) { bytes o; der_put(o, 0x04, d, n); return o; }
bool oid_ok(const char *oid) { bytes c; return oid && oid_encode(oid, c); }

/* reading */
bool read_algid(const tlv &t, algid_t &a, DWORD *err)
{
    if (t.tag != 0x30) { *err = E_ASN1_BADTAG; return false; }
    der_reader r(t.v, t.len); tlv o, p;
    if (!r.expect(0x06, o)) { *err = r.err; return false; }
    a.oid = oid_decode(o.v, o.len);
    a.par.clear();
    if (r.more()) { if (!r.next(p)) { *err = r.err; return false; } a.par.assign(p.start, p.start + p.total); }
    return true;
}
bool read_attrs(const tlv &t, std::vector<attr_t> &out, DWORD *err)   /* SET OF Attribute (any tag) */
{
    der_reader r(t.v, t.len); tlv a;
    while (r.more()) {
        if (!r.expect(0x30, a)) { *err = r.err; return false; }
        der_reader ra(a.v, a.len); tlv o, s, v;
        if (!ra.expect(0x06, o) || !ra.expect(0x31, s)) { *err = ra.err; return false; }
        attr_t at; at.oid = oid_decode(o.v, o.len);
        der_reader rv(s.v, s.len);
        while (rv.more()) { if (!rv.next(v)) { *err = rv.err; return false; } at.vals.emplace_back(v.start, v.start + v.total); }
        out.push_back(std::move(at));
    }
    return true;
}
/* the value of an OCTET STRING, primitive or constructed (BER) */
bool octets_value(const tlv &t, bytes &out, int depth = 0)
{
    if (t.tag == 0x04 || t.tag == 0x80) { out.insert(out.end(), t.v, t.v + t.len); return true; }
    if ((t.tag != 0x24 && t.tag != 0xA0) || depth > 16) return false;
    der_reader r(t.v, t.len); tlv c;
    while (r.more()) { if (!r.next(c) || !octets_value(c, out, depth + 1)) return false; }
    return true;
}
bool same_serial(const BYTE *a, DWORD na, const BYTE *b, DWORD nb)   /* little-endian, ignoring high zero bytes */
{
    while (na > 1 && !a[na - 1]) na--;
    while (nb > 1 && !b[nb - 1]) nb--;
    return na == nb && !memcmp(a, b, na);
}
/* a name holding just szOID_KEYID_RDN = keyId: how CMSG_SIGNER_INFO and CERT_INFO show a key identifier */
bytes keyid_name(const bytes &keyid)
{
    bytes atv = der_oid(OID_KEYID_RDN);
    der_put(atv, 0x04, keyid);
    bytes rdn = der_wrap(0x31, der_wrap(0x30, atv));
    return der_wrap(0x30, rdn);
}

/* ---- hashing and keys ---- */
/* RC2, RC4 and single DES live in OpenSSL's legacy provider: loaded on first need into a private library
 * context, so the rest of the process keeps OpenSSL's default algorithm set */
pthread_once_t legacy_once = PTHREAD_ONCE_INIT;
OSSL_LIB_CTX *legacy_ctx;
void legacy_load()
{
    OSSL_LIB_CTX *c = OSSL_LIB_CTX_new();
    if (c && OSSL_PROVIDER_load(c, "legacy") && OSSL_PROVIDER_load(c, "default")) legacy_ctx = c;
    else OSSL_LIB_CTX_free(c);
}
EVP_CIPHER *cipher_fetch(const char *name)
{
    if (EVP_CIPHER *ci = EVP_CIPHER_fetch(NULL, name, NULL)) return ci;
    ERR_clear_error();
    pthread_once(&legacy_once, legacy_load);
    return legacy_ctx ? EVP_CIPHER_fetch(legacy_ctx, name, NULL) : nullptr;
}
struct hasher {
    EVP_MD_CTX *c = nullptr; const EVP_MD *md = nullptr; bytes value; bool done = false;
    hasher() = default;
    hasher(const hasher &) = delete;
    ~hasher() { if (c) EVP_MD_CTX_free(c); }
    bool init(const EVP_MD *m)
    {
        if (c) EVP_MD_CTX_free(c);
        md = m; done = false; value.clear(); c = EVP_MD_CTX_new();
        if (c && md && EVP_DigestInit_ex(c, md, NULL) == 1) return true;
        EVP_MD_CTX_free(c); c = nullptr;   /* no context: update and final do nothing (an unknown hash in a decoded message) */
        return false;
    }
    void update(const BYTE *d, size_t n) { if (c && !done && n) EVP_DigestUpdate(c, d, n); }
    const bytes &final()
    {
        if (!done && c) { BYTE h[EVP_MAX_MD_SIZE]; unsigned l = 0; if (EVP_DigestFinal_ex(c, h, &l) == 1) value.assign(h, h + l); }
        done = true;
        return value;
    }
};
const EVP_MD *hash_md(const std::string &oid)   /* MD5 and the SHA family: OpenSSL's default provider */
{
    return oid.empty() ? nullptr : md_of_oid(oid.c_str());
}
/* the private key behind a CSP handle and key spec, or an NCrypt key handle (referenced) */
EVP_PKEY *private_key(ULONG_PTR h, DWORD spec, DWORD def_spec)
{
    if (spec == NCRYPT_SPEC || ncrypt_is_key(h)) return ncrypt_key_pkey(h);
    if (!capi_is_prov(h)) return nullptr;
    if (spec) return capi_prov_key(h, spec);
    EVP_PKEY *k = capi_prov_key(h, def_spec);
    return k ? k : capi_prov_key(h, def_spec == 2 ? 1 : 2);
}
bool pkey_sign(EVP_PKEY *k, const EVP_MD *md, const bytes &digest, bytes &sig)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(k, NULL);
    size_t l = 0;
    bool ok = c && EVP_PKEY_sign_init(c) == 1 && (EVP_PKEY_get_base_id(k) != EVP_PKEY_RSA || EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_PADDING) == 1) &&
              EVP_PKEY_CTX_set_signature_md(c, md) == 1 && EVP_PKEY_sign(c, NULL, &l, digest.data(), digest.size()) == 1;
    if (ok) { sig.resize(l); ok = EVP_PKEY_sign(c, sig.data(), &l, digest.data(), digest.size()) == 1; sig.resize(l); }
    EVP_PKEY_CTX_free(c);
    return ok;
}
bool pkey_verify(EVP_PKEY *k, const EVP_MD *md, const bytes &digest, const bytes &sig)
{
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(k, NULL);
    bool ok = c && EVP_PKEY_verify_init(c) == 1 && (EVP_PKEY_get_base_id(k) != EVP_PKEY_RSA || EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_PADDING) == 1) &&
              EVP_PKEY_CTX_set_signature_md(c, md) == 1 && EVP_PKEY_verify(c, sig.data(), sig.size(), digest.data(), digest.size()) == 1;
    EVP_PKEY_CTX_free(c);
    return ok;
}
/* ---- content encryption ---- */
struct content_cipher {
    std::string oid; const char *name = nullptr; size_t keylen = 0, ivlen = 0; int rc2_bits = 0;
};
/* the cipher of a content-encryption algorithm OID; with params (decoding) the IV and RC2 key bits */
bool cipher_of(const algid_t &a, content_cipher &c, bytes *iv, DWORD *err)
{
    c.oid = a.oid;
    if (a.oid == "1.2.840.113549.3.4") { c.name = "RC4"; c.keylen = 16; }
    else if (a.oid == "1.2.840.113549.3.2") { c.name = "RC2-CBC"; c.keylen = 16; c.ivlen = 8; c.rc2_bits = 128; }
    else if (a.oid == "1.3.14.3.2.7") { c.name = "DES-CBC"; c.keylen = 8; c.ivlen = 8; }
    else if (a.oid == "1.2.840.113549.3.7") { c.name = "DES-EDE3-CBC"; c.keylen = 24; c.ivlen = 8; }
    else if (a.oid == "2.16.840.1.101.3.4.1.2") { c.name = "AES-128-CBC"; c.keylen = 16; c.ivlen = 16; }
    else if (a.oid == "2.16.840.1.101.3.4.1.22") { c.name = "AES-192-CBC"; c.keylen = 24; c.ivlen = 16; }
    else if (a.oid == "2.16.840.1.101.3.4.1.42") { c.name = "AES-256-CBC"; c.keylen = 32; c.ivlen = 16; }
    else { *err = E_UNKNOWN_ALGO; return false; }
    if (!iv) return true;
    iv->clear();
    tlv t;
    if (c.rc2_bits) {   /* RC2CBCParameter ::= SEQUENCE { version INTEGER OPTIONAL, iv OCTET STRING } */
        if (a.par.empty() || !der_read(a.par.data(), a.par.size(), t, err) || t.tag != 0x30) { *err = E_ASN1_BADTAG; return false; }
        der_reader r(t.v, t.len); tlv v, o;
        if (r.peek() == 0x02) {
            if (!r.next(v) || v.len > 4) { *err = E_ASN1_CORRUPT; return false; }
            long ver = 0; for (size_t i = 0; i < v.len; i++) ver = ver << 8 | v.v[i];
            c.rc2_bits = ver == 160 ? 40 : ver == 120 ? 64 : ver == 58 ? 128 : ver >= 256 ? (int)ver : 32;
        }
        if (!r.expect(0x04, o) || o.len != 8) { *err = r.err ? r.err : E_ASN1_CORRUPT; return false; }
        iv->assign(o.v, o.v + o.len);
    } else if (c.ivlen) {
        if (a.par.empty() || !der_read(a.par.data(), a.par.size(), t, err) || t.tag != 0x04 || t.len != c.ivlen) { *err = E_ASN1_BADTAG; return false; }
        iv->assign(t.v, t.v + t.len);
    }
    return true;
}
EVP_CIPHER_CTX *cipher_start(const content_cipher &c, const bytes &key, const bytes &iv, bool enc, DWORD *err)
{
    EVP_CIPHER *ci = cipher_fetch(c.name);
    EVP_CIPHER_CTX *x = ci ? EVP_CIPHER_CTX_new() : nullptr;
    bool ok = x && EVP_CipherInit_ex(x, ci, NULL, NULL, NULL, enc) == 1 && EVP_CIPHER_CTX_set_key_length(x, (int)key.size()) == 1;
    if (ok && c.rc2_bits) ok = EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_SET_RC2_KEY_BITS, c.rc2_bits, NULL) > 0;
    if (ok) ok = EVP_CipherInit_ex(x, NULL, NULL, key.data(), iv.empty() ? NULL : iv.data(), enc) == 1;
    EVP_CIPHER_free(ci);
    if (!ok) { EVP_CIPHER_CTX_free(x); *err = NTE_BAD_KEY_; return nullptr; }
    return x;
}
bool cipher_run(EVP_CIPHER_CTX *x, const BYTE *d, size_t n, bytes &out)
{
    while (n) {   /* in pieces: EVP takes int lengths, and out grows by what each piece gives */
        size_t k = std::min(n, (size_t)1 << 20), at = out.size();
        out.resize(at + k + 32);
        int l = 0;
        if (EVP_CipherUpdate(x, out.data() + at, &l, d, (int)k) != 1) { out.resize(at); return false; }
        out.resize(at + (size_t)l);
        d += k; n -= k;
    }
    return true;
}
bool cipher_end(EVP_CIPHER_CTX *x, bytes &out)
{
    size_t at = out.size();
    out.resize(at + 32);
    int l = 0;
    bool ok = EVP_CipherFinal_ex(x, out.data() + at, &l) == 1;
    out.resize(at + (ok ? (size_t)l : 0));
    return ok;
}
/* RSAES-OAEP-params (RFC 4055): hashAlgorithm [0] (SHA-1), maskGenAlgorithm [1] (MGF1 with SHA-1),
 * pSourceAlgorithm [2] (pSpecified, empty label); absent or NULL parameters are all defaults */
bool oaep_params(const bytes &par, const EVP_MD **md, const EVP_MD **mgf, bytes &label, DWORD *err)
{
    *md = *mgf = EVP_sha1(); label.clear();
    if (par.empty()) return true;
    tlv t;
    if (!der_read(par.data(), par.size(), t, err)) return false;
    if (t.tag == 0x05 && !t.len) return true;
    if (t.tag != 0x30) { *err = E_ASN1_BADTAG; return false; }
    der_reader r(t.v, t.len); tlv x, a;
    int last = -1;
    while (r.more()) {
        if (!r.next(x)) { *err = r.err; return false; }
        int n = x.tag - 0xA0;
        if (n < 0 || n > 2 || n <= last) { *err = E_ASN1_BADTAG; return false; }
        last = n;
        algid_t al;
        if (!der_read(x.v, x.len, a, err) || !read_algid(a, al, err)) return false;
        if (n == 0) { if (!(*md = hash_md(al.oid))) { *err = NTE_BAD_ALGID_; return false; } continue; }
        if (n == 1) {   /* id-mgf1, its hash as the parameter */
            algid_t h; tlv ht;
            if (al.oid != "1.2.840.113549.1.1.8" || !der_read(al.par.data(), al.par.size(), ht, err) || !read_algid(ht, h, err) || !(*mgf = hash_md(h.oid))) {
                if (!*err || al.oid != "1.2.840.113549.1.1.8") *err = NTE_BAD_ALGID_;
                return false;
            }
            continue;
        }
        tlv lt;   /* id-pSpecified, the label as an OCTET STRING */
        if (al.oid != "1.2.840.113549.1.1.9" || !der_read(al.par.data(), al.par.size(), lt, err) || lt.tag != 0x04) { *err = NTE_BAD_ALGID_; return false; }
        label.assign(lt.v, lt.v + lt.len);
    }
    return true;
}
/* key transport: RSA PKCS #1 v1.5 (rsaEncryption) or OAEP with the algorithm's parameters */
bool key_transport(EVP_PKEY *k, const algid_t &alg, bool enc, const bytes &in, bytes &out, DWORD *err)
{
    bool oaep = alg.oid == OID_RSA_OAEP;
    const EVP_MD *omd = nullptr, *mgf = nullptr; bytes label;
    if (oaep && !oaep_params(alg.par, &omd, &mgf, label, err)) return false;
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(k, NULL);
    size_t l = 0;
    bool ok = c && (enc ? EVP_PKEY_encrypt_init(c) : EVP_PKEY_decrypt_init(c)) == 1 &&
              EVP_PKEY_CTX_set_rsa_padding(c, oaep ? RSA_PKCS1_OAEP_PADDING : RSA_PKCS1_PADDING) == 1;
    if (ok && oaep) {
        ok = EVP_PKEY_CTX_set_rsa_oaep_md(c, omd) == 1 && EVP_PKEY_CTX_set_rsa_mgf1_md(c, mgf) == 1;
        if (ok && !label.empty()) {   /* the context takes the label over */
            void *lb = OPENSSL_memdup(label.data(), label.size());
            ok = lb && EVP_PKEY_CTX_set0_rsa_oaep_label(c, lb, (int)label.size()) == 1;
            if (!ok) OPENSSL_free(lb);
        }
    }
    if (ok) ok = (enc ? EVP_PKEY_encrypt(c, NULL, &l, in.data(), in.size()) : EVP_PKEY_decrypt(c, NULL, &l, in.data(), in.size())) == 1;
    if (ok) {
        out.resize(l);
        ok = (enc ? EVP_PKEY_encrypt(c, out.data(), &l, in.data(), in.size()) : EVP_PKEY_decrypt(c, out.data(), &l, in.data(), in.size())) == 1;
        out.resize(ok ? l : 0);
    }
    EVP_PKEY_CTX_free(c);
    if (!ok) *err = enc ? NTE_BAD_KEY_ : NTE_BAD_DATA__;
    return ok;
}

/* ---- the parts of messages ---- */
struct signer_t {
    DWORD version = 1, id_choice = 1;   /* CERT_ID_ISSUER_SERIAL_NUMBER / CERT_ID_KEY_IDENTIFIER */
    bytes issuer, serial, keyid;        /* serial little-endian */
    algid_t hash, enc;
    std::vector<attr_t> auth, unauth;
    bytes auth_raw;                     /* decoded: the [0] authenticatedAttributes element as it came (what was signed) */
    bytes unauth_raw;                   /* decoded: the [1] element as it came, until the attributes change */
    bytes sig;
    /* encoding */
    ULONG_PTR prov = 0; DWORD spec = 0;
    hasher *h = nullptr;
};
bytes signer_der(const signer_t &s)
{
    bytes v = der_int((long)s.version);
    if (s.id_choice == 2) der_put(v, 0x80, s.keyid);
    else { bytes is = s.issuer; append(is, int_le_der(s.serial.data(), s.serial.size())); der_put(v, 0x30, is); }
    append(v, algid_der(s.hash));
    if (!s.auth_raw.empty()) append(v, s.auth_raw);   /* re-encoding a decoded signer: the signed bytes stay */
    else if (!s.auth.empty()) append(v, attrs_der(s.auth, 0xA0));
    append(v, algid_der(s.enc));
    der_put(v, 0x04, s.sig);
    if (!s.unauth_raw.empty()) append(v, s.unauth_raw);   /* as received (order and encoding) */
    else if (!s.unauth.empty()) append(v, attrs_der(s.unauth, 0xA1));
    return der_wrap(0x30, v);
}
bool read_signer(const tlv &t, signer_t &s, DWORD *err)
{
    if (t.tag != 0x30) { *err = E_ASN1_BADTAG; return false; }
    der_reader r(t.v, t.len); tlv x;
    if (!r.expect(0x02, x) || x.len > 4) { *err = r.err ? r.err : E_ASN1_LARGE; return false; }
    s.version = 0; for (size_t i = 0; i < x.len; i++) s.version = s.version << 8 | x.v[i];
    if (!r.next(x)) { *err = r.err; return false; }
    if (x.tag == 0x30) {
        der_reader ri(x.v, x.len); tlv is, sn;
        if (!ri.expect(0x30, is) || !ri.expect(0x02, sn)) { *err = ri.err; return false; }
        s.id_choice = 1; s.issuer.assign(is.start, is.start + is.total);
        s.serial.assign(sn.v, sn.v + sn.len); std::reverse(s.serial.begin(), s.serial.end());
    } else if (x.tag == 0x80) { s.id_choice = 2; s.keyid.assign(x.v, x.v + x.len); }
    else { *err = E_ASN1_BADTAG; return false; }
    if (!r.next(x) || !read_algid(x, s.hash, err)) { if (r.err) *err = r.err; return false; }
    if (r.peek() == 0xA0) {
        if (!r.next(x) || !read_attrs(x, s.auth, err)) { if (r.err) *err = r.err; return false; }
        s.auth_raw.assign(x.start, x.start + x.total);
    }
    if (!r.next(x) || !read_algid(x, s.enc, err)) { if (r.err) *err = r.err; return false; }
    if (!r.expect(0x04, x)) { *err = r.err; return false; }
    s.sig.assign(x.v, x.v + x.len);
    if (r.peek() == 0xA1) {
        if (!r.next(x) || !read_attrs(x, s.unauth, err)) { if (r.err) *err = r.err; return false; }
        s.unauth_raw.assign(x.start, x.start + x.total);
    }
    return true;
}
/* the hash of what a signer signed: its authenticated attributes as they came, the [0] tag replaced by
 * SET OF (RFC 5652 5.4; Windows hashes the received bytes, it does not re-encode them) */
bytes auth_attrs_hash(const signer_t &s, const EVP_MD *md)
{
    bytes a = s.auth_raw.empty() ? attrs_der(s.auth, 0x31) : s.auth_raw;
    a[0] = 0x31;
    BYTE h[EVP_MAX_MD_SIZE]; unsigned hl = 0;
    if (EVP_Digest(a.data(), a.size(), h, &hl, md, NULL) != 1) hl = 0;
    return bytes(h, h + hl);
}
/* RecipientInfo: key transport (SEQUENCE), key agreement [1], KEK [2] (Windows: mail list),
 * password [3], other [4]. Only key transport decrypts; the others are kept for the parameters. */
enum { RC_KEY_TRANS = 1, RC_KEY_AGREE = 2, RC_MAIL_LIST = 3, RC_PASSWORD = 4, RC_OTHER = 5 };
struct rek_t { DWORD id_choice = 1; bytes issuer, serial, keyid, date, key; };   /* RecipientEncryptedKey */
struct recipient_t {
    DWORD choice = RC_KEY_TRANS, version = 0, id_choice = 1; bytes issuer, serial, keyid; algid_t alg; bytes key;
    /* key agreement: the originator (1 certificate id / 2 public key), UKM, the encrypted keys;
     * mail list: keyid, date */
    DWORD orig_choice = 0, orig_id = 1; bytes orig_issuer, orig_serial, orig_keyid; algid_t orig_alg; bytes orig_pub;
    bytes ukm, date; std::vector<rek_t> reks;
};
bytes recipient_der(const recipient_t &r)   /* key transport (the encoder makes no others) */
{
    bytes v = der_int((long)r.version);
    if (r.id_choice == 2) der_put(v, 0x80, r.keyid);
    else { bytes is = r.issuer; append(is, int_le_der(r.serial.data(), r.serial.size())); der_put(v, 0x30, is); }
    append(v, algid_der(r.alg));
    der_put(v, 0x04, r.key);
    return der_wrap(0x30, v);
}
bool read_version(der_reader &r, DWORD &v, DWORD *err)
{
    tlv x;
    if (!r.expect(0x02, x) || x.len > 4) { *err = r.err ? r.err : E_ASN1_LARGE; return false; }
    v = 0; for (size_t i = 0; i < x.len; i++) v = v << 8 | x.v[i];
    return true;
}
bool read_issuer_serial(const tlv &x, bytes &issuer, bytes &serial, DWORD *err)   /* IssuerAndSerialNumber; serial little-endian */
{
    der_reader ri(x.v, x.len); tlv is, sn;
    if (!ri.expect(0x30, is) || !ri.expect(0x02, sn)) { *err = ri.err; return false; }
    issuer.assign(is.start, is.start + is.total);
    serial.assign(sn.v, sn.v + sn.len); std::reverse(serial.begin(), serial.end());
    return true;
}
bool read_kari(const tlv &t, recipient_t &rc, DWORD *err)
{
    der_reader r(t.v, t.len); tlv x, o;
    if (!read_version(r, rc.version, err)) return false;
    if (!r.expect(0xA0, x)) { *err = r.err; return false; }   /* originator [0] EXPLICIT */
    der_reader ro(x.v, x.len);
    if (!ro.next(o)) { *err = ro.err; return false; }
    if (o.tag == 0x30) { rc.orig_choice = 1; rc.orig_id = 1; if (!read_issuer_serial(o, rc.orig_issuer, rc.orig_serial, err)) return false; }
    else if (o.tag == 0x80) { rc.orig_choice = 1; rc.orig_id = 2; rc.orig_keyid.assign(o.v, o.v + o.len); }
    else if (o.tag == 0xA1) {   /* OriginatorPublicKey: algorithm, BIT STRING */
        der_reader rk(o.v, o.len); tlv a, b;
        if (!rk.next(a) || !read_algid(a, rc.orig_alg, err) || !rk.expect(0x03, b) || !b.len) { if (rk.err) *err = rk.err; else if (!*err) *err = E_ASN1_CORRUPT; return false; }
        rc.orig_choice = 2; rc.orig_pub.assign(b.v + 1, b.v + b.len);
    } else { *err = E_ASN1_BADTAG; return false; }
    if (r.peek() == 0xA1) {   /* ukm [1] EXPLICIT OCTET STRING */
        tlv u, uo;
        if (!r.next(u)) { *err = r.err; return false; }
        der_reader ru(u.v, u.len);
        if (!ru.expect(0x04, uo)) { *err = ru.err; return false; }
        rc.ukm.assign(uo.v, uo.v + uo.len);
    }
    if (!r.next(x) || !read_algid(x, rc.alg, err)) { if (r.err) *err = r.err; return false; }
    if (!r.expect(0x30, x)) { *err = r.err; return false; }
    der_reader rs(x.v, x.len); tlv e;
    while (rs.more()) {
        if (!rs.expect(0x30, e)) { *err = rs.err; return false; }
        der_reader re(e.v, e.len); tlv id, k; rek_t rk;
        if (!re.next(id)) { *err = re.err; return false; }
        if (id.tag == 0x30) { if (!read_issuer_serial(id, rk.issuer, rk.serial, err)) return false; }
        else if (id.tag == 0xA0) {   /* rKeyId: subjectKeyIdentifier, date OPTIONAL, other OPTIONAL */
            der_reader rr(id.v, id.len); tlv ki, d;
            if (!rr.expect(0x04, ki)) { *err = rr.err; return false; }
            rk.id_choice = 2; rk.keyid.assign(ki.v, ki.v + ki.len);
            if (rr.peek() == 0x18) { if (!rr.next(d)) { *err = rr.err; return false; } rk.date.assign(d.start, d.start + d.total); }
        } else { *err = E_ASN1_BADTAG; return false; }
        if (!re.expect(0x04, k)) { *err = re.err; return false; }
        rk.key.assign(k.v, k.v + k.len);
        rc.reks.push_back(std::move(rk));
    }
    return true;
}
bool read_kekri(const tlv &t, recipient_t &rc, DWORD *err)
{
    der_reader r(t.v, t.len); tlv x, ki, d;
    if (!read_version(r, rc.version, err)) return false;
    if (!r.expect(0x30, x)) { *err = r.err; return false; }   /* KEKIdentifier: keyIdentifier, date OPTIONAL, other OPTIONAL */
    der_reader rk(x.v, x.len);
    if (!rk.expect(0x04, ki)) { *err = rk.err; return false; }
    rc.keyid.assign(ki.v, ki.v + ki.len);
    if (rk.peek() == 0x18) { if (!rk.next(d)) { *err = rk.err; return false; } rc.date.assign(d.start, d.start + d.total); }
    if (!r.next(x) || !read_algid(x, rc.alg, err)) { if (r.err) *err = r.err; return false; }
    if (!r.expect(0x04, x)) { *err = r.err; return false; }
    rc.key.assign(x.v, x.v + x.len);
    return true;
}
bool read_recipient(const tlv &t, recipient_t &rc, DWORD *err)
{
    switch (t.tag) {
    case 0xA1: rc.choice = RC_KEY_AGREE; return read_kari(t, rc, err);
    case 0xA2: rc.choice = RC_MAIL_LIST; return read_kekri(t, rc, err);
    case 0xA3: rc.choice = RC_PASSWORD; return true;   /* kept as a count only (Windows has no structure for it) */
    case 0xA4: rc.choice = RC_OTHER; return true;
    case 0x30: break;
    default: *err = E_ASN1_BADTAG; return false;
    }
    der_reader r(t.v, t.len); tlv x;
    if (!read_version(r, rc.version, err)) return false;
    if (!r.next(x)) { *err = r.err; return false; }
    if (x.tag == 0x30) { rc.id_choice = 1; if (!read_issuer_serial(x, rc.issuer, rc.serial, err)) return false; }
    else if (x.tag == 0x80) { rc.id_choice = 2; rc.keyid.assign(x.v, x.v + x.len); }
    else { *err = E_ASN1_BADTAG; return false; }
    if (!r.next(x) || !read_algid(x, rc.alg, err)) { if (r.err) *err = r.err; return false; }
    if (!r.expect(0x04, x)) { *err = r.err; return false; }
    rc.key.assign(x.v, x.v + x.len);
    return true;
}

/* ---- the decoder: an incremental BER walker ---- */
enum role : BYTE {
    R_TOP, R_CI, R_CI_X, R_OCTETS, R_PRIM,          /* ContentInfo, its [0], constructed / primitive content octets */
    R_SD, R_ENCAP, R_ENCAP_X,                        /* SignedData */
    R_ED, R_ECI, R_ECONT, R_EPRIM,                   /* EnvelopedData, EncryptedContentInfo, encrypted octets */
    R_DD, R_DCI, R_DCI_X,                            /* DigestedData */
};
struct frame { role r; bool indef; size_t left; unsigned index; };

enum state_t { S_INIT, S_UPDATED, S_DATA_FINAL, S_FINAL };

struct msg_t {
    DWORD magic = 0x4D534732; LONG refs = 1;
    bool encode = false, streamed = false, length_only = false; DWORD flags = 0, type = 0, open_type = 0; state_t st = S_INIT;
    STREAM_INFO_ si{};
    ULONG_PTR release_prov = 0;   /* CMSG_CRYPT_RELEASE_CONTEXT_FLAG: released at close */
    std::vector<ULONG_PTR> release_provs;

    /* common */
    std::string inner;             /* inner content type */
    bytes content;                 /* the (decoded / to be encoded) content */
    bool header_out = false;       /* streamed encoding: header written */
    /* hashed */
    algid_t hash_alg; hasher hash; bytes digest; DWORD version = 0;
    /* signed */
    std::vector<signer_t> signers; std::vector<bytes> certs, crls, attr_certs;
    std::vector<algid_t> digest_algs;
    std::map<std::string, hasher *> digests;   /* decoding: content digests by hash OID */
    bytes encap;                   /* decoding: encapContentInfo as it came (re-encoding) */
    bool modified = false;
    bool content_tlv = false;      /* decoding: the content is a whole inner element (non-data, not CMS-encapsulated) */
    /* enveloped */
    algid_t ce_alg; std::vector<recipient_t> recipients; std::vector<attr_t> unprotected;
    content_cipher cc; bytes ce_key, ce_iv; EVP_CIPHER_CTX *cx = nullptr;
    bytes encrypted;               /* decoding: ciphertext until decrypted */
    bytes pending_key;             /* decoding: decrypted before the content-encryption algorithm came (streamed) */
    bool decrypted = false, have_ce = false, have_recipients = false; DWORD recipient_index = 0;
    bytes inner_hdr; bool inner_hdr_done = true;   /* streamed signing of non-data content: the header is not hashed */

    /* decoding */
    bytes raw;                     /* the whole message (CMSG_ENCODED_MESSAGE), non-streamed */
    bytes in; size_t pos = 0;      /* streamed: the walker's input not yet consumed */
    size_t abs = 0, encap_start = 0; bool had_ci = false;   /* offsets into raw (non-streamed) */
    std::vector<frame> stack; bool started = false, done = false, content_seen = false, content_ended = false;
    bool has_content = false;      /* the message carries content (not detached) */

    ~msg_t()
    {
        for (auto &s : signers) delete s.h;
        for (auto &d : digests) delete d.second;
        if (cx) EVP_CIPHER_CTX_free(cx);
        OPENSSL_cleanse(ce_key.data(), ce_key.size());
        OPENSSL_cleanse(pending_key.data(), pending_key.size());
    }
};
msg_t *as_msg(void *h) { msg_t *m = (msg_t *)h; return m && tt_mem_readable(m, sizeof m->magic) && m->magic == 0x4D534732 ? m : nullptr; }

/* the stream callback; STATUS_ACCESS_VIOLATION without one (Windows faults on it) */
bool emit(msg_t *m, const BYTE *d, size_t n, bool final)
{
    if (!m->si.pfnStreamOutput) { tt_set_last_error(STATUS_ACCESS_VIOLATION_); return false; }
    return m->si.pfnStreamOutput(m->si.pvArg, (BYTE *)d, (DWORD)n, final ? TRUE : FALSE);
}
bool emit(msg_t *m, const bytes &b, bool final = false) { return emit(m, b.data(), b.size(), final); }

/* the content of a decoded message as it arrives */
bool content_in(msg_t *m, const BYTE *d, size_t n)
{
    m->content_seen = true;
    switch (m->type) {
    case M_SIGNED: for (auto &h : m->digests) h.second->update(d, n); break;
    case M_HASHED: m->hash.update(d, n); break;
    case M_ENVELOPED:
        if (m->cx) {
            bytes out;
            if (!cipher_run(m->cx, d, n, out)) return fail(NTE_BAD_DATA__);
            if (m->streamed) return out.empty() || emit(m, out);
            append(m->content, out);
            return true;
        }
        m->encrypted.insert(m->encrypted.end(), d, d + n);
        return true;
    }
    if (m->streamed) return !n || emit(m, d, n, false);
    m->content.insert(m->content.end(), d, d + n);
    return true;
}
/* the end of the content */
bool content_end(msg_t *m)
{
    if (m->content_ended) return true;
    m->content_ended = true;
    if (m->type == M_ENVELOPED) {
        if (!m->cx) return true;   /* decrypted later */
        bytes out;
        if (!cipher_end(m->cx, out)) return fail(NTE_BAD_DATA__);
        EVP_CIPHER_CTX_free(m->cx); m->cx = nullptr;
        if (m->streamed) return emit(m, out, true);
        append(m->content, out);
        return true;
    }
    if (m->streamed) return emit(m, nullptr, 0, true);
    return true;
}

/* BER header at p: 1 read, 0 more data needed, -1 bad */
int ber_header(const BYTE *p, size_t n, BYTE *tag, size_t *hl, size_t *len, bool *indef, DWORD *err)
{
    if (n < 2) return 0;
    *tag = p[0];
    if ((p[0] & 0x1F) == 0x1F) { *err = E_ASN1_BADTAG; return -1; }
    *indef = false;
    if (p[1] < 0x80) { *len = p[1]; *hl = 2; return 1; }
    if (p[1] == 0x80) { if (!(p[0] & 0x20)) { *err = E_ASN1_CORRUPT; return -1; } *indef = true; *len = 0; *hl = 2; return 1; }
    unsigned nl = p[1] & 0x7F;
    if (nl > 4) { *err = E_ASN1_LARGE; return -1; }
    if (n < 2 + nl) return 0;
    size_t l = 0;
    for (unsigned i = 0; i < nl; i++) l = l << 8 | p[2 + i];
    *len = l; *hl = 2 + nl;
    return 1;
}

bool set_type_from_oid(msg_t *m, const std::string &oid)
{
    if (oid == OID_DATA) m->type = M_DATA;
    else if (oid == OID_SIGNED) m->type = M_SIGNED;
    else if (oid == OID_ENVELOPED) m->type = M_ENVELOPED;
    else if (oid == OID_DIGESTED) m->type = M_HASHED;
    else return fail(E_INVALID_MSG_TYPE);
    return true;
}
bool start_digests(msg_t *m)
{
    for (auto &a : m->digest_algs) {
        if (m->digests.count(a.oid)) continue;
        const EVP_MD *md = hash_md(a.oid);
        if (!md) continue;   /* a signer with it cannot be verified */
        hasher *h = new hasher;
        if (!h->init(md)) { delete h; continue; }
        m->digests[a.oid] = h;
    }
    return true;
}
/* a complete element of the message (anything but content): keep what it says */
bool element(msg_t *m, role parent, unsigned index, const tlv &t)
{
    DWORD err = 0;
    switch (parent) {
    case R_CI:
        if (index != 0 || t.tag != 0x06) return fail(E_ASN1_BADTAG);
        return set_type_from_oid(m, oid_decode(t.v, t.len));
    case R_SD:
        if (index == 0) {
            if (t.tag != 0x02 || t.len > 4) return fail(E_ASN1_BADTAG);
            m->version = 0; for (size_t i = 0; i < t.len; i++) m->version = m->version << 8 | t.v[i];
            return true;
        }
        if (index == 1) {
            if (t.tag != 0x31) return fail(E_ASN1_BADTAG);
            der_reader r(t.v, t.len); tlv a;
            while (r.more()) { algid_t al; if (!r.next(a) || !read_algid(a, al, &err)) return fail(r.err ? r.err : err); m->digest_algs.push_back(al); }
            return start_digests(m);
        }
        if (t.tag == 0xA0 || t.tag == 0xA1) {   /* certificates / CRLs (any of the choices, kept as they are) */
            der_reader r(t.v, t.len); tlv c;
            while (r.more()) { if (!r.next(c)) return fail(r.err); (t.tag == 0xA0 ? m->certs : m->crls).emplace_back(c.start, c.start + c.total); }
            return true;
        }
        if (t.tag == 0x31) {
            der_reader r(t.v, t.len); tlv s;
            while (r.more()) { signer_t si; if (!r.next(s) || !read_signer(s, si, &err)) return fail(r.err ? r.err : err); m->signers.push_back(std::move(si)); }
            return true;
        }
        return fail(E_ASN1_BADTAG);
    case R_ENCAP:
        if (index != 0 || t.tag != 0x06) return fail(E_ASN1_BADTAG);
        m->inner = oid_decode(t.v, t.len);
        return true;
    case R_ENCAP_X: {   /* non-data inner content: its value is what is signed */
        m->has_content = true;
        const BYTE *v = t.v; size_t n = t.len;
        for (auto &h : m->digests) h.second->update(v, n);
        m->content_seen = true;
        m->content_tlv = true;
        if (m->streamed) return emit(m, t.start, t.total, false);
        m->content.assign(t.start, t.start + t.total);
        return true;
    }
    case R_ED:
        if (index == 0) {
            if (t.tag != 0x02 || t.len > 4) return fail(E_ASN1_BADTAG);
            m->version = 0; for (size_t i = 0; i < t.len; i++) m->version = m->version << 8 | t.v[i];
            return true;
        }
        if (t.tag == 0xA0) {   /* OriginatorInfo ::= SEQUENCE { [0] certs OPTIONAL, [1] crls OPTIONAL } (IMPLICIT) */
            der_reader r(t.v, t.len); tlv x, c;
            while (r.more()) {
                if (!r.next(x)) return fail(r.err);
                if (x.tag != 0xA0 && x.tag != 0xA1) return fail(E_ASN1_BADTAG);
                der_reader rc(x.v, x.len);
                while (rc.more()) { if (!rc.next(c)) return fail(rc.err); (x.tag == 0xA0 ? m->certs : m->crls).emplace_back(c.start, c.start + c.total); }
            }
            return true;
        }
        if (t.tag == 0x31) {
            der_reader r(t.v, t.len); tlv x;
            while (r.more()) { recipient_t rc; if (!r.next(x) || !read_recipient(x, rc, &err)) return fail(r.err ? r.err : err); m->recipients.push_back(std::move(rc)); }
            m->have_recipients = true;
            return true;
        }
        if (t.tag == 0xA1) return read_attrs(t, m->unprotected, &err) || fail(err);
        return fail(E_ASN1_BADTAG);
    case R_ECI:
        if (index == 0) { if (t.tag != 0x06) return fail(E_ASN1_BADTAG); m->inner = oid_decode(t.v, t.len); return true; }
        if (index == 1) {
            if (!read_algid(t, m->ce_alg, &err)) return fail(err);
            m->have_ce = true;
            if (!m->pending_key.empty()) {   /* CMSG_CTRL_DECRYPT came first: the cipher starts now */
                bytes iv;
                if (!cipher_of(m->ce_alg, m->cc, &iv, &err)) return fail(err);
                m->cx = cipher_start(m->cc, m->pending_key, iv, false, &err);
                OPENSSL_cleanse(m->pending_key.data(), m->pending_key.size()); m->pending_key.clear();
                if (!m->cx) return fail(err);
            }
            return true;
        }
        return fail(E_ASN1_BADTAG);
    case R_DD:
        if (index == 0) {
            if (t.tag != 0x02 || t.len > 4) return fail(E_ASN1_BADTAG);
            m->version = 0; for (size_t i = 0; i < t.len; i++) m->version = m->version << 8 | t.v[i];
            return true;
        }
        if (index == 1) {
            if (!read_algid(t, m->hash_alg, &err)) return fail(err);
            const EVP_MD *md = hash_md(m->hash_alg.oid);
            if (md) m->hash.init(md);
            return true;
        }
        if (index == 3) { if (t.tag != 0x04) return fail(E_ASN1_BADTAG); m->digest.assign(t.v, t.v + t.len); return true; }
        return fail(E_ASN1_BADTAG);
    case R_DCI:
        if (index != 0 || t.tag != 0x06) return fail(E_ASN1_BADTAG);
        m->inner = oid_decode(t.v, t.len);
        return true;
    default:
        return fail(E_ASN1_BADTAG);
    }
}
/* what a child of a frame is: 'd' descend, 'c' capture whole, 'p' primitive content, 'x' bad */
char child_kind(msg_t *m, role parent, unsigned index, BYTE tag, role *r)
{
    auto content_kind = [&](role prim) -> char {
        if (tag == 0x04) { *r = prim; return 'p'; }
        if (tag == 0x24) { *r = R_OCTETS; return 'd'; }
        return 'x';
    };
    switch (parent) {
    case R_TOP:
        if (index) return 'x';
        if (!m->type) { if (tag != 0x30) return 'x'; *r = R_CI; return 'd'; }
        [[fallthrough]];   /* a typed message is its bare content */
    case R_CI_X:
        if (parent == R_CI_X && index) return 'x';
        switch (m->type) {
        case M_DATA: m->has_content = true; return content_kind(R_PRIM);
        case M_SIGNED: if (tag != 0x30) return 'x'; *r = R_SD; return 'd';
        case M_ENVELOPED: if (tag != 0x30) return 'x'; *r = R_ED; return 'd';
        case M_HASHED: if (tag != 0x30) return 'x'; *r = R_DD; return 'd';
        }
        return 'x';
    case R_CI:
        if (index == 0) return 'c';
        if (index == 1 && tag == 0xA0) { *r = R_CI_X; return 'd'; }
        return 'x';
    case R_OCTETS: return content_kind(m->type == M_ENVELOPED ? R_EPRIM : R_PRIM);
    case R_SD:
        if (index == 2) { if (tag != 0x30) return 'x'; *r = R_ENCAP; return 'd'; }
        return 'c';
    case R_ENCAP:
        if (index == 0) return 'c';
        if (index == 1 && tag == 0xA0) { *r = R_ENCAP_X; return 'd'; }
        return 'x';
    case R_ENCAP_X:
        if (index) return 'x';
        if (tag == 0x04 || tag == 0x24) { m->has_content = true; return content_kind(R_PRIM); }   /* data, or CMS-encapsulated octets */
        return 'c';
    case R_ED:
        if (tag == 0x30 && index > 0) { *r = R_ECI; return 'd'; }
        return 'c';
    case R_ECI:
        if (index < 2) return 'c';
        if (index == 2 && tag == 0x80) { m->has_content = true; *r = R_EPRIM; return 'p'; }
        if (index == 2 && tag == 0xA0) { m->has_content = true; *r = R_ECONT; return 'd'; }
        return 'x';
    case R_ECONT:
        if (tag == 0x04) { *r = R_EPRIM; return 'p'; }
        if (tag == 0x24) { *r = R_ECONT; return 'd'; }
        return 'x';
    case R_DD:
        if (index == 2) { if (tag != 0x30) return 'x'; *r = R_DCI; return 'd'; }
        return 'c';
    case R_DCI:
        if (index == 0) return 'c';
        if (index == 1 && tag == 0xA0) { *r = R_DCI_X; return 'd'; }
        return 'x';
    case R_DCI_X:
        if (index) return 'x';
        m->has_content = true;
        return content_kind(R_PRIM);
    default: return 'x';
    }
}
void consume(msg_t *m, size_t k)
{
    m->pos += k; m->abs += k;
    for (auto &f : m->stack) if (!f.indef) f.left -= std::min(f.left, k);
}
/* the end of an element (definite length reached or end-of-contents) */
bool frame_end(msg_t *m, const frame &f)
{
    /* the elements a SEQUENCE cannot do without (f.index: how many children came) */
    unsigned need = 0;
    switch (f.r) {
    case R_CI: case R_SD: need = f.r == R_CI ? 2 : 3; break;   /* contentType + content; version, digestAlgorithms, encapContentInfo */
    case R_CI_X: case R_ENCAP_X: case R_DCI_X: case R_ENCAP: case R_DCI: need = 1; break;
    case R_ECI: need = 2; break;
    case R_DD: need = 4; break;
    case R_ED: if (!m->have_recipients || !m->have_ce) return fail(E_ASN1_EOD); break;
    default: break;
    }
    if (f.index < need) return fail(E_ASN1_EOD);
    switch (f.r) {
    case R_ENCAP:
        if (!m->streamed && m->abs <= m->raw.size()) m->encap.assign(m->raw.begin() + (long)m->encap_start, m->raw.begin() + (long)m->abs);
        return content_end(m);
    case R_DCI: return content_end(m);
    case R_ECI: return content_end(m);
    case R_CI_X:
        if (m->type == M_DATA) return content_end(m);
        return true;
    case R_TOP: return true;
    default: return true;
    }
}
/* runs the walker over the input; final: no more input will come */
bool walk(msg_t *m, bool final)
{
    DWORD err = 0;
    if (!m->started) { m->stack.push_back(frame{ R_TOP, true, 0, 0 }); m->started = true; }
    for (;;) {
        if (m->done) break;
        frame &f = m->stack.back();
        const bytes &in = m->streamed ? m->in : m->raw;   /* non-streamed: the whole message, walked in place */
        const BYTE *p = in.data() + m->pos; size_t avail = in.size() - m->pos;
        if (f.r == R_PRIM || f.r == R_EPRIM) {   /* content octets of a primitive OCTET STRING */
            size_t k = std::min(f.left, avail);
            if (k) {
                if (f.r == R_PRIM ? !content_in(m, p, k) : !content_in(m, p, k)) return false;
                consume(m, k);
            }
            if (f.left) break;   /* more to come */
            m->stack.pop_back();
            continue;
        }
        if (f.r == R_TOP) {
            if (f.index == 1) {   /* the message is complete; trailing bytes are ignored */
                m->done = true;
                if (m->type == M_DATA && !content_end(m)) return false;
                break;
            }
        } else if (f.indef) {
            if (avail < 2) break;
            if (!p[0] && !p[1]) {
                consume(m, 2);
                frame done = f; m->stack.pop_back();
                if (!frame_end(m, done)) return false;
                continue;
            }
        } else if (!f.left) {
            frame done = f; m->stack.pop_back();
            if (!frame_end(m, done)) return false;
            continue;
        }
        BYTE tag; size_t hl, len; bool indef;
        int h = ber_header(p, avail, &tag, &hl, &len, &indef, &err);
        if (h < 0) return fail(err);
        if (!h) break;
        /* lengths up to 2^32 - 1: compared without adding (32-bit size_t) */
        if (!f.indef && f.r != R_TOP && !indef && (hl > f.left || len > f.left - hl)) return fail(E_ASN1_CORRUPT);
        role r = R_TOP;
        char kind = child_kind(m, f.r, f.index, tag, &r);
        if (kind == 'x') {
            if (f.r == R_CI && f.index == 0) return fail(E_ASN1_BADTAG);
            return fail(E_ASN1_BADTAG);
        }
        if (kind == 'c') {
            tlv t;
            if (indef) {
                if (!der_read(p, avail, t, &err)) { if (err == E_ASN1_EOD) break; return fail(err); }
            } else {
                if (len > avail - hl) break;
                t.start = p; t.tag = tag; t.v = p + hl; t.len = len; t.total = hl + len;
            }
            unsigned idx = f.index;
            role pr = f.r;
            f.index++;
            consume(m, t.total);
            if (!element(m, pr, idx, t)) return false;
            continue;
        }
        f.index++;
        consume(m, hl);
        if (kind == 'p') {   /* primitive content: streamed below */
            if (r == R_EPRIM && !len) { continue; }
            if (!len) { if (!content_in(m, nullptr, 0)) return false; continue; }
            m->stack.push_back(frame{ r, false, len, 0 });
            continue;
        }
        if (r == R_ENCAP) m->encap_start = m->abs - hl;
        if (r == R_CI) m->had_ci = true;
        if (m->stack.size() > 32) return fail(E_ASN1_CORRUPT);   /* chunks in chunks in chunks...: no unbounded nesting */
        m->stack.push_back(frame{ r, indef, len, 0 });
    }
    /* drop what was consumed (streamed messages need not stay in memory) */
    if (m->streamed && m->pos) { m->in.erase(m->in.begin(), m->in.begin() + (long)m->pos); m->pos = 0; }
    if (final && !m->done) {
        /* everything but the top frame closed means the message ended exactly */
        bool complete = m->stack.size() == 1 && m->stack[0].index == 1;
        if (!complete && m->stack.size() == 2 && m->stack[1].r != R_TOP && !m->stack[1].indef && !m->stack[1].left) complete = true;
        if (!complete) return fail(m->streamed ? E_STREAM_INSUFFICIENT : E_ASN1_EOD);
        m->done = true;
    }
    return true;
}

/* ---- encoding ---- */
bytes data_bare(msg_t *m) { return octets_der(m->content.data(), m->content.size()); }
bytes content_info(const char *oid, const bytes &bare)
{
    bytes v = der_oid(oid);
    der_put(v, 0xA0, bare);
    return der_wrap(0x30, v);
}
bytes hashed_bare(msg_t *m)
{
    bytes v = der_int(0);
    append(v, algid_der(m->hash_alg));
    bytes ci = oid_der(m->st != S_INIT ? OID_DATA : "");   /* Windows: the OID only after an update */
    if (!(m->flags & F_DETACHED) && !m->content.empty()) der_put(ci, 0xA0, octets_der(m->content.data(), m->content.size()));
    der_put(v, 0x30, ci);
    der_put(v, 0x04, m->st == S_FINAL ? m->hash.final() : bytes());
    return der_wrap(0x30, v);
}
bool inner_is_data(msg_t *m) { return m->inner.empty() || m->inner == OID_DATA; }
DWORD signed_version(msg_t *m)
{
    for (auto &s : m->signers) if (s.id_choice == 2) return 3;
    if (!inner_is_data(m) && (m->flags & F_CMS_ENCAP)) return 3;
    return 1;
}
bytes signed_bare(msg_t *m, bool decoded)
{
    bytes v = der_int((long)(decoded ? m->version : signed_version(m)));
    std::vector<bytes> algs;
    if (decoded) for (auto &a : m->digest_algs) algs.push_back(algid_der(a));
    for (auto &s : m->signers) {
        bytes a = algid_der(s.hash);
        if (!decoded || std::find(algs.begin(), algs.end(), a) == algs.end()) algs.push_back(a);
    }
    append(v, set_of(algs));
    if (decoded) append(v, m->encap);
    else {
        bytes e;
        if (inner_is_data(m)) {
            append(e, oid_der(m->st != S_INIT ? OID_DATA : ""));
            if (!(m->flags & F_DETACHED) && !m->content.empty()) der_put(e, 0xA0, octets_der(m->content.data(), m->content.size()));
        } else {
            append(e, oid_der(m->inner));
            if (!(m->flags & F_DETACHED) && !m->content.empty())
                der_put(e, 0xA0, (m->flags & F_CMS_ENCAP) ? octets_der(m->content.data(), m->content.size()) : m->content);
        }
        append(v, der_wrap(0x30, e));
    }
    if (!m->certs.empty()) append(v, set_of(m->certs, 0xA0));
    if (!m->crls.empty()) append(v, set_of(m->crls, 0xA1));
    std::vector<bytes> sis;
    for (auto &s : m->signers) sis.push_back(signer_der(s));
    append(v, set_of(sis));
    return der_wrap(0x30, v);
}
DWORD enveloped_version(msg_t *m)
{
    if (!m->certs.empty() || !m->crls.empty() || !m->unprotected.empty()) return 2;
    for (auto &r : m->recipients) if (r.version) return 2;
    return 0;
}
bytes originator_der(msg_t *m)
{
    if (m->certs.empty() && m->crls.empty()) return {};
    bytes v;
    if (!m->certs.empty()) append(v, set_of(m->certs, 0xA0));
    if (!m->crls.empty()) append(v, set_of(m->crls, 0xA1));
    return der_wrap(0xA0, v);
}
bytes enveloped_head(msg_t *m)   /* version, originatorInfo, recipientInfos */
{
    bytes v = der_int((long)enveloped_version(m));
    append(v, originator_der(m));
    std::vector<bytes> rs;
    for (auto &r : m->recipients) rs.push_back(recipient_der(r));
    append(v, set_of(rs));
    return v;
}
bytes enveloped_bare(msg_t *m)
{
    bytes v = enveloped_head(m);
    bytes eci = der_oid(m->inner.empty() ? OID_DATA : m->inner.c_str());
    append(eci, algid_der(m->ce_alg));
    if (!(m->flags & F_DETACHED)) der_put(eci, 0x80, m->encrypted);
    der_put(v, 0x30, eci);
    if (!m->unprotected.empty()) append(v, attrs_der(m->unprotected, 0xA1));
    return der_wrap(0x30, v);
}
const char *type_oid(DWORD t) { return t == M_DATA ? OID_DATA : t == M_SIGNED ? OID_SIGNED : t == M_ENVELOPED ? OID_ENVELOPED : OID_DIGESTED; }

/* a signer's signature at the final update: contentType and messageDigest join authenticated attributes */
/* counter: a countersignature (over another signer's EncryptedHash): always with a messageDigest
 * attribute (RFC 5652 11.4), never a contentType */
bool sign_signer(msg_t *m, signer_t &s, bool counter = false)
{
    const EVP_MD *md = hash_md(s.hash.oid);
    const bytes &dig = s.h->final();
    bytes tbs_digest = dig;
    if (!s.auth.empty() || counter) {
        attr_t md_attr; md_attr.oid = OID_MESSAGE_DIGEST; md_attr.vals.push_back(octets_der(dig.data(), dig.size()));
        if (!counter) { attr_t ct; ct.oid = OID_CONTENT_TYPE; ct.vals.push_back(der_oid(inner_is_data(m) ? OID_DATA : m->inner.c_str())); s.auth.push_back(ct); }
        s.auth.push_back(md_attr);
        bytes a = attrs_der(s.auth, 0x31);
        BYTE h[EVP_MAX_MD_SIZE]; unsigned hl = 0;
        EVP_Digest(a.data(), a.size(), h, &hl, md, NULL);
        tbs_digest.assign(h, h + hl);
    }
    EVP_PKEY *k = private_key(s.prov, s.spec, 2 /* AT_SIGNATURE */);
    if (!k) return fail(NTE_NO_KEY_);
    if (m->length_only) {   /* sizing only: the longest signature the key can make (DER ECDSA varies), unsigned */
        int n = EVP_PKEY_get_size(k);
        EVP_PKEY_free(k);
        if (n <= 0) return fail(NTE_BAD_KEY_);
        s.sig.assign((size_t)n, 0);
        return true;
    }
    bool ok = pkey_sign(k, md, tbs_digest, s.sig);
    EVP_PKEY_free(k);
    return ok || fail(NTE_BAD_KEY_);
}
/* the content of a signed message being encoded: hashed, kept or written out */
void signed_hash(msg_t *m, const BYTE *d, size_t n)
{
    if (!m->inner_hdr_done) {   /* non-data content: its value only (the header is not part of the digest) */
        while (n && !m->inner_hdr_done) {
            m->inner_hdr.push_back(*d++); n--;
            BYTE tag; size_t hl, len; bool indef; DWORD e;
            int r = ber_header(m->inner_hdr.data(), m->inner_hdr.size(), &tag, &hl, &len, &indef, &e);
            if (r) m->inner_hdr_done = true;
        }
    }
    for (auto &s : m->signers) s.h->update(d, n);
}
bytes len_hdr(BYTE tag, size_t n) { bytes o{ tag }; der_len(o, n); return o; }
const bytes EOC2 = { 0, 0 };
/* streamed signed / enveloped encoding: everything up to the content */
bool stream_header(msg_t *m)
{
    m->header_out = true;
    bool bare = m->flags & F_BARE, det = m->flags & F_DETACHED;
    bool definite = m->si.cbContent != INDEFINITE;
    bytes h;
    if (!bare) { h = { 0x30, 0x80 }; append(h, der_oid(type_oid(m->type))); h.push_back(0xA0); h.push_back(0x80); }
    if (m->type == M_SIGNED) {
        h.push_back(0x30); h.push_back(0x80);
        append(h, der_int((long)signed_version(m)));
        std::vector<bytes> algs;
        for (auto &s : m->signers) algs.push_back(algid_der(s.hash));
        append(h, set_of(algs));
        bytes oid = oid_der(inner_is_data(m) ? OID_DATA : m->inner);
        if (det) { append(h, der_wrap(0x30, oid)); }
        else {
            h.push_back(0x30); h.push_back(0x80); append(h, oid);
            h.push_back(0xA0); h.push_back(0x80);
            bool octs = inner_is_data(m) || (m->flags & F_CMS_ENCAP);
            if (octs) { if (definite) append(h, len_hdr(0x04, m->si.cbContent)); else { h.push_back(0x24); h.push_back(0x80); } }
        }
    } else {   /* enveloped */
        h.push_back(0x30); h.push_back(0x80);
        append(h, enveloped_head(m));
        h.push_back(0x30); h.push_back(0x80);
        append(h, der_oid(m->inner.empty() ? OID_DATA : m->inner.c_str()));
        append(h, algid_der(m->ce_alg));
        if (!det) { h.push_back(0xA0); h.push_back(0x80); }
    }
    return emit(m, h);
}
/* streamed: one piece of content (signed: as is or in an OCTET STRING chunk; enveloped: encrypted) */
bool stream_piece(msg_t *m, const BYTE *d, size_t n)
{
    if (m->flags & F_DETACHED) return true;
    if (m->type == M_SIGNED) {
        bool octs = inner_is_data(m) || (m->flags & F_CMS_ENCAP);
        if (!n) return true;
        if (octs && m->si.cbContent == INDEFINITE) { if (!emit(m, len_hdr(0x04, n))) return false; }
        return emit(m, d, n, false);
    }
    bytes out;
    if (!cipher_run(m->cx, d, n, out)) return fail(NTE_BAD_DATA__);
    if (out.empty()) return true;
    bytes h = len_hdr(0x04, out.size());
    return emit(m, h) && emit(m, out);
}
bool stream_trailer(msg_t *m)
{
    bool bare = m->flags & F_BARE, det = m->flags & F_DETACHED;
    bytes t;
    if (m->type == M_SIGNED) {
        if (!det) {
            bool octs = inner_is_data(m) || (m->flags & F_CMS_ENCAP);
            if (octs && m->si.cbContent == INDEFINITE) append(t, EOC2);   /* 24 80 */
            append(t, EOC2); append(t, EOC2);                              /* A0 80, 30 80 */
        }
        if (!m->certs.empty()) append(t, set_of(m->certs, 0xA0));
        if (!m->crls.empty()) append(t, set_of(m->crls, 0xA1));
        std::vector<bytes> sis;
        for (auto &s : m->signers) sis.push_back(signer_der(s));
        append(t, set_of(sis));
        append(t, EOC2);   /* SignedData */
    } else {
        bytes out;
        if (!cipher_end(m->cx, out)) return fail(NTE_BAD_DATA__);
        if (!det) {
            if (!out.empty()) { append(t, len_hdr(0x04, out.size())); append(t, out); }
            append(t, EOC2);   /* [0] */
        }
        append(t, EOC2);   /* EncryptedContentInfo */
        if (!m->unprotected.empty()) append(t, attrs_der(m->unprotected, 0xA1));
        append(t, EOC2);   /* EnvelopedData */
    }
    if (!bare) { append(t, EOC2); append(t, EOC2); }
    return emit(m, t, true);
}
/* streamed data messages: as Windows writes them (definite when cbContent is known) */
bool data_stream_update(msg_t *m, const BYTE *d, DWORD n, BOOL final)
{
    bool indef = m->si.cbContent == INDEFINITE;
    if (m->st != S_UPDATED) {
        bytes h;
        if (indef) h = { 0x30, 0x80, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0, 0x80, 0x24, 0x80 };
        else {
            size_t c = m->si.cbContent;
            bytes os = len_hdr(0x04, c);
            bytes x = len_hdr(0xA0, os.size() + c); append(x, os);
            bytes v = der_oid(OID_DATA); append(v, x);
            h = len_hdr(0x30, v.size() + c); append(h, v);
        }
        if (!emit(m, h)) return false;
    }
    if (indef && !emit(m, len_hdr(0x04, n))) return false;   /* every piece is its own OCTET STRING */
    if (!final) { m->st = S_UPDATED; return emit(m, d, n, false); }
    m->st = S_FINAL;
    if (indef) { static const BYTE trailer[6] = { 0 }; return emit(m, d, n, false) && emit(m, trailer, 6, true); }
    return emit(m, d, n, true);
}
/* a signer of CMSG_SIGNER_ENCODE_INFO, checked as Windows checks it (the order of the errors included) */
bool make_signer(const SIGNER_ENCODE_INFO_ &e, signer_t &s, DWORD *err)
{
    bool cms = e.cbSize == sizeof e;
    if (e.cbSize != SIGNER_V1_SIZE && !cms) { *err = E_INVALIDARG_; return false; }
    DWORD idc = cms ? e.SignerId.dwIdChoice : 0;
    if (idc == 0) {
        if (!e.pCertInfo || !e.pCertInfo->SerialNumber.cbData || !e.pCertInfo->Issuer.cbData) { *err = E_INVALIDARG_; return false; }
        s.issuer.assign(e.pCertInfo->Issuer.pbData, e.pCertInfo->Issuer.pbData + e.pCertInfo->Issuer.cbData);
        s.serial.assign(e.pCertInfo->SerialNumber.pbData, e.pCertInfo->SerialNumber.pbData + e.pCertInfo->SerialNumber.cbData);
    } else if (idc == 1) {
        const BLOB &is = e.SignerId.IssuerSerialNumber.Issuer, &sn = e.SignerId.IssuerSerialNumber.SerialNumber;
        if (!is.cbData || !sn.cbData) { *err = E_INVALIDARG_; return false; }
        s.issuer.assign(is.pbData, is.pbData + is.cbData); s.serial.assign(sn.pbData, sn.pbData + sn.cbData);
    } else if (idc == 2) {
        if (!e.SignerId.KeyId.cbData) { *err = E_INVALIDARG_; return false; }
        s.id_choice = 2; s.version = 3; s.keyid.assign(e.SignerId.KeyId.pbData, e.SignerId.KeyId.pbData + e.SignerId.KeyId.cbData);
    } else { *err = E_INVALIDARG_; return false; }
    if (!e.hCryptProv) { *err = E_INVALIDARG_; return false; }
    const char *ho = e.HashAlgorithm.pszObjId;
    const EVP_MD *md = ho && algid_from_oid(ho) ? hash_md(ho) : nullptr;
    if (!md) { *err = E_UNKNOWN_ALGO; return false; }
    if (!capi_is_prov(e.hCryptProv) && !ncrypt_is_key(e.hCryptProv)) { *err = ERROR_INVALID_PARAMETER; return false; }
    if ((e.cAuthAttr && !e.rgAuthAttr) || (e.cUnauthAttr && !e.rgUnauthAttr)) { *err = E_INVALIDARG_; return false; }
    s.hash.oid = ho; s.hash.par.assign(e.HashAlgorithm.Parameters.pbData, e.HashAlgorithm.Parameters.pbData + e.HashAlgorithm.Parameters.cbData);
    const ALGID *ea = cms && e.HashEncryptionAlgorithm.pszObjId ? &e.HashEncryptionAlgorithm : e.pCertInfo ? &e.pCertInfo->SubjectPublicKeyInfo.Algorithm : nullptr;
    if (ea && ea->pszObjId) { s.enc.oid = ea->pszObjId; s.enc.par.assign(ea->Parameters.pbData, ea->Parameters.pbData + ea->Parameters.cbData); }
    auto copy_attrs = [](DWORD n, const ATTR *a, std::vector<attr_t> &to) {
        for (DWORD k = 0; k < n; k++) {
            if (!a[k].pszObjId || (a[k].cValue && !a[k].rgValue)) return false;
            attr_t at; at.oid = a[k].pszObjId;
            if (!oid_ok(a[k].pszObjId)) return false;
            for (DWORD j = 0; j < a[k].cValue; j++) {
                const BLOB &v = a[k].rgValue[j];
                tlv t; DWORD err;
                if (!v.pbData || !der_read(v.pbData, v.cbData, t, &err) || t.total != v.cbData) return false;   /* each value must be one DER element */
                at.vals.emplace_back(v.pbData, v.pbData + v.cbData);
            }
            to.push_back(std::move(at));
        }
        return true;
    };
    if (!copy_attrs(e.cAuthAttr, e.rgAuthAttr, s.auth) || !copy_attrs(e.cUnauthAttr, e.rgUnauthAttr, s.unauth)) { *err = E_INVALIDARG_; return false; }
    s.prov = e.hCryptProv; s.spec = e.dwKeySpec;
    s.h = new hasher;
    if (!s.h->init(md)) { delete s.h; s.h = nullptr; *err = NTE_BAD_ALGID_; return false; }
    return true;
}
} // namespace

namespace cr {
/* a decoded copy of the message (CryptQueryObject, WinVerifyTrust): signed only when want_signed */
void *msg_decode(const BYTE *d, size_t n, bool want_signed, DWORD *err);
}

/* ================================================================== CryptMsgOpenToEncode */
static void *open_encode(DWORD enc, DWORD flags, DWORD type, const void *info, const char *inner, void *stream, bool length_only);
static WINAPI void *tt_CryptMsgOpenToEncode(DWORD enc, DWORD flags, DWORD type, const void *info, const char *inner, void *stream)
{
    return open_encode(enc, flags, type, info, inner, stream, false);
}
/* length_only: for sizes (CryptMsgCalculateEncodedLength, CryptSignMessage's size query): signers
 * put a placeholder of the key's longest signature, nothing is signed */
static void *open_encode(DWORD enc, DWORD flags, DWORD type, const void *info, const char *inner, void *stream, bool length_only)
{
    if ((enc & 0xFFFF0000) != 0x10000) { tt_set_last_error(E_INVALIDARG_); return nullptr; }   /* PKCS_7_ASN_ENCODING */
    if (type != M_DATA && type != M_SIGNED && type != M_ENVELOPED && type != M_HASHED) { tt_set_last_error(E_INVALID_MSG_TYPE); return nullptr; }
    std::unique_ptr<msg_t> m(new msg_t);
    m->encode = true; m->flags = flags; m->type = type; m->length_only = length_only;
    if (stream) { m->streamed = true; m->si = *(const STREAM_INFO_ *)stream; }
    if (inner && type != M_DATA) {
        if (!oid_ok(inner)) { tt_set_last_error(0x80091003 /* CRYPT_E_OID_FORMAT */); return nullptr; }
        m->inner = inner;
    }
    switch (type) {
    case M_DATA:
        if (info) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
        break;
    case M_HASHED: {
        const HASHED_ENCODE_INFO_ *hi = (const HASHED_ENCODE_INFO_ *)info;
        if (!hi || hi->cbSize != sizeof *hi) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
        const char *oid = hi->HashAlgorithm.pszObjId;
        const EVP_MD *md = oid ? hash_md(oid) : nullptr;
        if (!md || !algid_from_oid(oid)) { tt_set_last_error(E_UNKNOWN_ALGO); return nullptr; }
        m->hash_alg.oid = oid;
        m->hash_alg.par.assign(hi->HashAlgorithm.Parameters.pbData, hi->HashAlgorithm.Parameters.pbData + hi->HashAlgorithm.Parameters.cbData);
        if (!m->hash.init(md)) { tt_set_last_error(NTE_BAD_ALGID_); return nullptr; }
        if (flags & F_RELEASE) m->release_prov = hi->hCryptProv;
        break;
    }
    case M_SIGNED: {
        const SIGNED_ENCODE_INFO_ *si = (const SIGNED_ENCODE_INFO_ *)info;
        if (!si || (si->cbSize != SIGNED_V1_SIZE && si->cbSize != sizeof *si)) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
        if ((si->cSigners && !si->rgSigners) || (si->cCertEncoded && !si->rgCertEncoded) || (si->cCrlEncoded && !si->rgCrlEncoded) ||
            (si->cbSize == sizeof *si && si->cAttrCertEncoded && !si->rgAttrCertEncoded)) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
        for (DWORD i = 0; i < si->cSigners; i++) {
            signer_t s; DWORD err = 0;
            if (!make_signer(si->rgSigners[i], s, &err)) { tt_set_last_error(err); return nullptr; }
            m->signers.push_back(std::move(s));
        }
        for (DWORD i = 0; i < si->cCertEncoded; i++) {
            const BLOB &b = si->rgCertEncoded[i];
            tlv t; DWORD err;
            if (!b.pbData || !der_read(b.pbData, b.cbData, t, &err) || t.tag != 0x30) { tt_set_last_error(E_ASN1_BADTAG); return nullptr; }
            m->certs.emplace_back(t.start, t.start + t.total);   /* the element, without trailing bytes */
        }
        for (DWORD i = 0; i < si->cCrlEncoded; i++) {
            const BLOB &b = si->rgCrlEncoded[i];
            tlv t; DWORD err;
            if (!b.pbData || !der_read(b.pbData, b.cbData, t, &err) || t.tag != 0x30) { tt_set_last_error(E_ASN1_BADTAG); return nullptr; }
            m->crls.emplace_back(t.start, t.start + t.total);
        }
        if (si->cbSize == sizeof *si)   /* attribute certificates: [1] IMPLICIT in the certificates SET */
            for (DWORD i = 0; i < si->cAttrCertEncoded; i++) {
                const BLOB &b = si->rgAttrCertEncoded[i];
                if (!b.pbData || b.cbData < 2) { tt_set_last_error(E_ASN1_BADTAG); return nullptr; }
                bytes c(b.pbData, b.pbData + b.cbData); c[0] = 0xA1;
                m->certs.push_back(c);
            }
        if (flags & F_RELEASE) for (auto &s : m->signers) m->release_provs.push_back(s.prov);
        if (!inner_is_data(m.get())) m->inner_hdr_done = (flags & F_CMS_ENCAP) != 0;
        break;
    }
    case M_ENVELOPED: {
        const ENVELOPED_ENCODE_INFO_ *ei = (const ENVELOPED_ENCODE_INFO_ *)info;
        if (!ei || (ei->cbSize != ENVELOPED_V1_SIZE && ei->cbSize != sizeof *ei)) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
        bool cms = ei->cbSize == sizeof *ei;
        DWORD err = 0;
        algid_t ca; ca.oid = ei->ContentEncryptionAlgorithm.pszObjId ? ei->ContentEncryptionAlgorithm.pszObjId : "";
        if (!cipher_of(ca, m->cc, nullptr, &err)) { tt_set_last_error(err); return nullptr; }
        bool cms_rec = cms && ei->rgCmsRecipients;
        if (ei->cRecipients && !ei->rgpRecipients && !cms_rec) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
        if (cms && ((ei->cCertEncoded && !ei->rgCertEncoded) || (ei->cCrlEncoded && !ei->rgCrlEncoded) || (ei->cUnprotectedAttr && !ei->rgUnprotectedAttr))) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
        /* the content-encryption key, its size from the aux info (RC2 / RC4 bit length) */
        if (ei->pvEncryptionAuxInfo && (m->cc.rc2_bits || ca.oid == "1.2.840.113549.3.4")) {
            const AUX_BITLEN_ *aux = (const AUX_BITLEN_ *)ei->pvEncryptionAuxInfo;
            DWORD bits = aux->cbSize >= sizeof *aux ? aux->dwBitLen & 0xFFFF : 0;
            if (bits) {
                if (bits < 40 || bits > 128 || bits % 8) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                m->cc.keylen = bits / 8;
                if (m->cc.rc2_bits) m->cc.rc2_bits = (int)bits;
            }
        }
        m->ce_key.resize(m->cc.keylen); m->ce_iv.resize(m->cc.ivlen);
        RAND_bytes(m->ce_key.data(), (int)m->ce_key.size());
        if (!m->ce_iv.empty()) RAND_bytes(m->ce_iv.data(), (int)m->ce_iv.size());
        if (ca.oid == "1.3.14.3.2.7" || ca.oid == "1.2.840.113549.3.7")   /* DES keys have odd parity */
            for (auto &b : m->ce_key) { int c = __builtin_popcount(b & 0xFE); b = (BYTE)((b & 0xFE) | (c % 2 ? 0 : 1)); }
        m->ce_alg.oid = ca.oid;
        if (m->cc.rc2_bits) {
            int bits = m->cc.rc2_bits;
            long ver = bits == 40 ? 160 : bits == 64 ? 120 : bits == 128 ? 58 : bits;
            bytes p = der_int(ver); der_put(p, 0x04, m->ce_iv);
            m->ce_alg.par = der_wrap(0x30, p);
        } else if (m->cc.ivlen) m->ce_alg.par = octets_der(m->ce_iv.data(), m->ce_iv.size());
        else if (ei->ContentEncryptionAlgorithm.Parameters.cbData)
            m->ce_alg.par.assign(ei->ContentEncryptionAlgorithm.Parameters.pbData, ei->ContentEncryptionAlgorithm.Parameters.pbData + ei->ContentEncryptionAlgorithm.Parameters.cbData);
        m->cx = cipher_start(m->cc, m->ce_key, m->ce_iv, true, &err);
        if (!m->cx) { tt_set_last_error(err); return nullptr; }
        for (DWORD i = 0; i < ei->cRecipients; i++) {
            recipient_t r; algid_t ka; BITBLOB pub;
            if (cms_rec) {
                const RECIPIENT_ENCODE_INFO_ &re = ei->rgCmsRecipients[i];
                if (re.dwRecipientChoice != 1 /* CMSG_KEY_TRANS_RECIPIENT */) { tt_set_last_error(E_INVALIDARG_); return nullptr; }   /* key agreement / mail list: not supported */
                const KEY_TRANS_ENCODE_INFO_ *kt = (const KEY_TRANS_ENCODE_INFO_ *)re.pRecipient;
                if (!kt || kt->cbSize < sizeof *kt || !kt->KeyEncryptionAlgorithm.pszObjId) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                ka.oid = kt->KeyEncryptionAlgorithm.pszObjId;
                ka.par.assign(kt->KeyEncryptionAlgorithm.Parameters.pbData, kt->KeyEncryptionAlgorithm.Parameters.pbData + kt->KeyEncryptionAlgorithm.Parameters.cbData);
                pub = kt->RecipientPublicKey;
                if (kt->RecipientId.dwIdChoice == 1) {
                    const BLOB &is = kt->RecipientId.IssuerSerialNumber.Issuer, &sn = kt->RecipientId.IssuerSerialNumber.SerialNumber;
                    if (!is.cbData || !is.pbData || !sn.cbData || !sn.pbData) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                    r.issuer.assign(is.pbData, is.pbData + is.cbData); r.serial.assign(sn.pbData, sn.pbData + sn.cbData);
                } else if (kt->RecipientId.dwIdChoice == 2) {
                    if (!kt->RecipientId.KeyId.cbData || !kt->RecipientId.KeyId.pbData) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                    r.id_choice = 2; r.version = 2; r.keyid.assign(kt->RecipientId.KeyId.pbData, kt->RecipientId.KeyId.pbData + kt->RecipientId.KeyId.cbData);
                } else { tt_set_last_error(E_INVALIDARG_); return nullptr; }
            } else {
                const CERT_INFO *ci = ei->rgpRecipients[i];
                if (!ci) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                ka.oid = ci->SubjectPublicKeyInfo.Algorithm.pszObjId ? ci->SubjectPublicKeyInfo.Algorithm.pszObjId : "";
                ka.par.assign(ci->SubjectPublicKeyInfo.Algorithm.Parameters.pbData, ci->SubjectPublicKeyInfo.Algorithm.Parameters.pbData + ci->SubjectPublicKeyInfo.Algorithm.Parameters.cbData);
                pub = ci->SubjectPublicKeyInfo.PublicKey;
                r.issuer.assign(ci->Issuer.pbData, ci->Issuer.pbData + ci->Issuer.cbData);
                r.serial.assign(ci->SerialNumber.pbData, ci->SerialNumber.pbData + ci->SerialNumber.cbData);
            }
            /* the recipient's RSA key; the key is encrypted with rsaEncryption unless OAEP is asked for */
            SPKI spki{}; spki.Algorithm.pszObjId = (char *)OID_RSA; spki.PublicKey = pub;
            BYTE nul[2] = { 0x05, 0x00 }; spki.Algorithm.Parameters.cbData = 2; spki.Algorithm.Parameters.pbData = nul;
            EVP_PKEY *k = pkey_from_spki(&spki);
            if (!k || EVP_PKEY_get_base_id(k) != EVP_PKEY_RSA) { if (k) EVP_PKEY_free(k); tt_set_last_error(NTE_BAD_ALGID_); return nullptr; }   /* key agreement keys need CMSG_KEY_AGREE */
            r.alg = ka.oid == OID_RSA_OAEP ? ka : algid_t{ OID_RSA, {} };
            if (ka.oid == OID_RSA_OAEP && r.alg.par.empty()) r.alg.par = { 0x30, 0x00 };   /* RFC 4055: the defaults are an empty SEQUENCE, not NULL */
            bool ok = key_transport(k, r.alg, true, m->ce_key, r.key, &err);
            EVP_PKEY_free(k);
            if (!ok) { tt_set_last_error(err); return nullptr; }
            m->recipients.push_back(std::move(r));
        }
        if (cms) {
            /* each certificate / CRL / attribute value one DER element, as for signed messages */
            auto one = [](const BLOB &b) { tlv t; DWORD e; return b.pbData && der_read(b.pbData, b.cbData, t, &e) && t.total == b.cbData; };
            for (DWORD i = 0; i < ei->cCertEncoded; i++) {
                if (!one(ei->rgCertEncoded[i])) { tt_set_last_error(E_ASN1_BADTAG); return nullptr; }
                m->certs.emplace_back(ei->rgCertEncoded[i].pbData, ei->rgCertEncoded[i].pbData + ei->rgCertEncoded[i].cbData);
            }
            for (DWORD i = 0; i < ei->cCrlEncoded; i++) {
                if (!one(ei->rgCrlEncoded[i])) { tt_set_last_error(E_ASN1_BADTAG); return nullptr; }
                m->crls.emplace_back(ei->rgCrlEncoded[i].pbData, ei->rgCrlEncoded[i].pbData + ei->rgCrlEncoded[i].cbData);
            }
            for (DWORD i = 0; i < ei->cUnprotectedAttr; i++) {
                const ATTR &a = ei->rgUnprotectedAttr[i];
                if (!a.pszObjId || !oid_ok(a.pszObjId) || (a.cValue && !a.rgValue)) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                attr_t at; at.oid = a.pszObjId;
                for (DWORD j = 0; j < a.cValue; j++) {
                    if (!one(a.rgValue[j])) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
                    at.vals.emplace_back(a.rgValue[j].pbData, a.rgValue[j].pbData + a.rgValue[j].cbData);
                }
                m->unprotected.push_back(std::move(at));
            }
        }
        if (flags & F_RELEASE) m->release_prov = ei->hCryptProv;
        break;
    }
    }
    return m.release();
}

/* ================================================================== CryptMsgUpdate */
namespace {
bool encode_update(msg_t *m, const BYTE *d, DWORD n, BOOL final)
{
    if (m->st == S_FINAL) return fail(E_MSG_ERROR);
    if (n && !d) return fail(E_INVALIDARG_);
    bool det = m->flags & F_DETACHED;
    switch (m->type) {
    case M_DATA:
        if (m->streamed) return data_stream_update(m, d, n, final);
        if (!final) return fail(det ? E_INVALIDARG_ : E_MSG_ERROR);
        m->st = S_FINAL;
        m->content.assign(d, d + n);
        return TRUE;
    case M_HASHED:
        if (m->hash.done) { if (final) m->st = S_FINAL; return fail(E_MSG_ERROR); }   /* CMSG_COMPUTED_HASH_PARAM finished the hash */
        if (!m->streamed && !det && !final) return fail(E_MSG_ERROR);
        m->hash.update(d, n);
        if (!m->streamed && !det) m->content.insert(m->content.end(), d, d + n);
        m->st = final ? S_FINAL : S_UPDATED;   /* streamed digested messages write nothing (as on Windows) */
        return TRUE;
    case M_SIGNED: {
        if (!m->streamed && !det && !final) return fail(E_MSG_ERROR);
        if (m->streamed && !m->header_out && !stream_header(m)) { m->st = S_FINAL; return FALSE; }
        signed_hash(m, d, n);
        if (m->streamed) { if (!stream_piece(m, d, n)) { m->st = S_FINAL; return FALSE; } }
        else if (!det) m->content.insert(m->content.end(), d, d + n);
        if (!final) { m->st = S_UPDATED; return TRUE; }
        m->st = S_FINAL;   /* a failed final update ends the message too */
        for (auto &s : m->signers) if (!sign_signer(m, s)) return FALSE;
        if (m->streamed) return stream_trailer(m);
        return TRUE;
    }
    case M_ENVELOPED:
        if (m->streamed) {
            if (!m->header_out && !stream_header(m)) { m->st = S_FINAL; return FALSE; }
            if (!stream_piece(m, d, n)) { m->st = S_FINAL; return FALSE; }
            if (!final) { m->st = S_UPDATED; return TRUE; }
            m->st = S_FINAL;
            return stream_trailer(m);
        }
        if (!final) return fail(det ? E_INVALIDARG_ : E_MSG_ERROR);
        m->st = S_FINAL;
        if (!cipher_run(m->cx, d, n, m->encrypted) || !cipher_end(m->cx, m->encrypted)) return fail(NTE_BAD_DATA__);
        EVP_CIPHER_CTX_free(m->cx); m->cx = nullptr;
        return TRUE;
    }
    return fail(E_INVALIDARG_);
}
/* after the message: the hashes of a decoded signed / digested message over the content */
void decode_finish(msg_t *m)
{
    if (m->type == M_SIGNED || m->type == M_HASHED) content_end(m);
}
bool decode_update(msg_t *m, const BYTE *d, DWORD n, BOOL final)
{
    if (n && !d) return fail(E_INVALIDARG_);
    bool det = m->flags & F_DETACHED;
    if (m->st == S_FINAL) return fail(E_MSG_ERROR);
    if (m->st == S_DATA_FINAL) {   /* detached content, in as many updates as the caller likes */
        bool finished = m->type == M_HASHED ? m->hash.done : false;
        for (auto &h : m->digests) finished |= h.second->done;
        if (finished) return fail(E_MSG_ERROR);   /* verified before the content came: the hashes are final */
        if (m->type == M_SIGNED) for (auto &h : m->digests) h.second->update(d, n);
        else if (m->type == M_HASHED) m->hash.update(d, n);
        else if (m->type == M_ENVELOPED) { if (!content_in(m, d, n)) return FALSE; }
        if (final) { m->st = S_FINAL; if (m->type == M_ENVELOPED) return content_end(m); }
        return TRUE;
    }
    if (m->streamed) {
        if (!m->si.pfnStreamOutput) return fail(STATUS_ACCESS_VIOLATION_);
        m->in.insert(m->in.end(), d, d + n);
        m->st = S_UPDATED;
        if (!walk(m, final)) { m->st = S_FINAL; return FALSE; }
        if (final) m->st = det ? S_DATA_FINAL : S_FINAL;
        return TRUE;
    }
    if (!final) return fail(E_MSG_ERROR);
    m->raw.assign(d, d + n);
    if (!walk(m, true)) {
        /* a failed final update leaves the message as it was opened (a later one may succeed) */
        DWORD e = tt_get_last_error();
        LONG refs = m->refs; DWORD flags = m->flags, type = m->open_type; bool streamed = m->streamed; STREAM_INFO_ si = m->si;
        ULONG_PTR rp = m->release_prov; std::vector<ULONG_PTR> rps; rps.swap(m->release_provs);
        m->~msg_t();
        new (m) msg_t;
        m->refs = refs; m->flags = flags; m->type = m->open_type = type; m->streamed = streamed; m->si = si; m->release_prov = rp; m->release_provs.swap(rps);
        tt_set_last_error(e);
        return FALSE;
    }
    m->st = det ? S_DATA_FINAL : S_FINAL;
    if (!det) decode_finish(m);
    return TRUE;
}
}
static WINAPI BOOL tt_CryptMsgUpdate(void *h, const BYTE *d, DWORD n, BOOL final)
{
    msg_t *m = as_msg(h);
    if (!m) return fail(E_INVALIDARG_);
    return m->encode ? encode_update(m, d, n, final) : decode_update(m, d, n, final);
}

/* ================================================================== CryptMsgOpenToDecode */
static WINAPI void *tt_CryptMsgOpenToDecode(DWORD enc, DWORD flags, DWORD type, ULONG_PTR prov, void *recipient, void *stream)
{
    (void)recipient;
    if ((enc & 0xFFFF0000) != 0x10000) { tt_set_last_error(E_INVALIDARG_); return nullptr; }
    msg_t *m = new msg_t;
    m->flags = flags; m->type = m->open_type = type;
    if (stream) { m->streamed = true; m->si = *(const STREAM_INFO_ *)stream; }
    if (flags & F_RELEASE) m->release_prov = prov;
    return m;
}
static WINAPI void *tt_CryptMsgDuplicate(void *h)
{
    msg_t *m = as_msg(h);
    if (m) __atomic_add_fetch(&m->refs, 1, __ATOMIC_ACQ_REL);
    return h;
}
static WINAPI BOOL tt_CryptMsgClose(void *h)
{
    msg_t *m = as_msg(h);
    if (!m) return TRUE;
    if (__atomic_sub_fetch(&m->refs, 1, __ATOMIC_ACQ_REL) > 0) return TRUE;
    typedef BOOL (WINAPI *rel_t)(ULONG_PTR, DWORD);
    auto release = [](ULONG_PTR p) {
        if (!p) return;
        if (ncrypt_is_key(p)) api<LONG (WINAPI *)(ULONG_PTR)>("ncrypt", "NCryptFreeObject")(p);
        else if (capi_is_prov(p)) api<rel_t>("advapi32", "CryptReleaseContext")(p, 0);
    };
    /* each handle once (bug guard: signers sharing a provider would release it twice) */
    std::vector<ULONG_PTR> rel(m->release_provs);
    if (m->release_prov) rel.push_back(m->release_prov);
    std::sort(rel.begin(), rel.end());
    rel.erase(std::unique(rel.begin(), rel.end()), rel.end());
    for (ULONG_PTR p : rel) release(p);
    m->magic = 0;
    delete m;
    return TRUE;
}

/* ================================================================== CryptMsgGetParam */
namespace {
constexpr DWORD P_TYPE = 1, P_CONTENT = 2, P_BARE = 3, P_INNER = 4, P_SIGNER_COUNT = 5, P_SIGNER_INFO = 6, P_SIGNER_CERT_INFO = 7,
                P_SIGNER_HASH_ALG = 8, P_SIGNER_AUTH = 9, P_SIGNER_UNAUTH = 10, P_CERT_COUNT = 11, P_CERT = 12, P_CRL_COUNT = 13, P_CRL = 14,
                P_ENVELOPE_ALG = 15, P_RECIPIENT_COUNT = 17, P_RECIPIENT_INDEX = 18, P_RECIPIENT_INFO = 19, P_HASH_ALG = 20, P_HASH_DATA = 21,
                P_COMPUTED_HASH = 22, P_ENCRYPTED_DIGEST = 27, P_ENCODED_SIGNER = 28, P_ENCODED_MESSAGE = 29, P_VERSION = 30,
                P_ATTR_CERT_COUNT = 31, P_ATTR_CERT = 32, P_CMS_RECIPIENT_COUNT = 33, P_CMS_RECIPIENT_INDEX = 34, P_CMS_RECIPIENT_EKI = 35,
                P_CMS_RECIPIENT_INFO = 36, P_UNPROTECTED_ATTR = 37, P_SIGNER_CERT_ID = 38, P_CMS_SIGNER_INFO = 39;
BOOL dword_out(DWORD v, void *buf, DWORD *len) { return put_bytes(&v, 4, buf, len); }
typedef BOOL (WINAPI *decode_t)(DWORD, const char *, const BYTE *, DWORD, DWORD, void *, void *, DWORD *);
/* a structure by decoding its DER into the caller's buffer (the (pv, pcb) protocol of CryptDecodeObjectEx) */
BOOL decode_out(const char *type, const bytes &der, void *buf, DWORD *len)
{
    if (!len) return fail(ERROR_INVALID_PARAMETER);
    return api<decode_t>("crypt32", "CryptDecodeObjectEx")(0x10001, type, der.data(), (DWORD)der.size(), 0, nullptr, buf, len);
}
/* CMSG_SIGNER_INFO: a key identifier shows as an issuer name of szOID_KEYID_RDN and serial number 0 */
bytes signer_v1_der(const signer_t &s)
{
    if (s.id_choice == 1) return signer_der(s);
    signer_t c = s; c.id_choice = 1; c.issuer = keyid_name(s.keyid); c.serial = { 0 };
    return signer_der(c);
}
BOOL cert_id_out(DWORD choice, const bytes &issuer, const bytes &serial, const bytes &keyid, void *buf, DWORD *len)
{
    return fill_out(buf, len, [&](packer &p) {
        CERT_ID *id = p.alloc<CERT_ID>();
        if (id) id->dwIdChoice = choice;
        if (choice == 1) { p.blob(id ? &id->IssuerSerialNumber.Issuer : nullptr, issuer.data(), issuer.size()); p.blob(id ? &id->IssuerSerialNumber.SerialNumber : nullptr, serial.data(), serial.size()); }
        else p.blob(id ? &id->KeyId : nullptr, keyid.data(), keyid.size());
        return p.pos;
    });
}
/* CERT_INFO with the issuer and serial number (signer / recipient); key identifiers as above */
BOOL cert_info_out(DWORD choice, const bytes &issuer, const bytes &serial, const bytes &keyid, void *buf, DWORD *len)
{
    bytes is = choice == 1 ? issuer : keyid_name(keyid), sn = choice == 1 ? serial : bytes{ 0 };
    return fill_out(buf, len, [&](packer &p) {
        CERT_INFO *ci = p.alloc<CERT_INFO>();
        p.blob(ci ? &ci->SerialNumber : nullptr, sn.data(), sn.size());
        p.blob(ci ? &ci->Issuer : nullptr, is.data(), is.size());
        return p.pos;
    });
}
BOOL algid_out(const algid_t &a, bool omit_null, void *buf, DWORD *len)
{
    bool nul = omit_null && a.par.size() == 2 && a.par[0] == 0x05 && !a.par[1];
    return fill_out(buf, len, [&](packer &p) {
        ALGID *al = p.alloc<ALGID>();
        char *o = p.str(a.oid);
        if (al) al->pszObjId = o;
        if (!nul) p.blob(al ? &al->Parameters : nullptr, a.par.data(), a.par.size());
        return p.pos;
    });
}
/* CRYPT_ATTRIBUTES; raw: the attributes as received ([0] / [1] element), in their order */
BOOL attrs_out(const std::vector<attr_t> &a, void *buf, DWORD *len, const bytes &raw = bytes())
{
    if (a.empty()) return fail(E_ATTRIBUTES_MISSING);
    if (raw.empty()) return decode_out(x509_type(48 /* PKCS_ATTRIBUTES */), attrs_der(a, 0x31), buf, len);
    bytes b = raw; b[0] = 0x31;
    DWORD probe = 0;
    if (!decode_out(x509_type(48), b, nullptr, &probe)) return decode_out(x509_type(48), attrs_der(a, 0x31), buf, len);   /* BER the decoder refuses */
    return decode_out(x509_type(48), b, buf, len);
}
/* a GeneralizedTime (DER as it came) as a FILETIME; zero when absent or bad */
FT gtime_ft(const bytes &der)
{
    FT ft{};
    if (der.empty()) return ft;
    DWORD l = sizeof ft;
    if (!api<decode_t>("crypt32", "CryptDecodeObjectEx")(0x10001, x509_type(30 /* X509_CHOICE_OF_TIME */), der.data(), (DWORD)der.size(), 0, nullptr, &ft, &l)) ft = FT{};
    return ft;
}
void cert_id_pack(packer &p, CERT_ID *id, DWORD choice, const bytes &issuer, const bytes &serial, const bytes &keyid)
{
    if (id) id->dwIdChoice = choice;
    if (choice == 1) { p.blob(id ? &id->IssuerSerialNumber.Issuer : nullptr, issuer.data(), issuer.size()); p.blob(id ? &id->IssuerSerialNumber.SerialNumber : nullptr, serial.data(), serial.size()); }
    else p.blob(id ? &id->KeyId : nullptr, keyid.data(), keyid.size());
}
void algid_pack(packer &p, ALGID *a, const algid_t &al)
{
    char *o = p.str(al.oid);
    if (a) a->pszObjId = o;
    p.blob(a ? &a->Parameters : nullptr, al.par.data(), al.par.size());
}
/* CMSG_CMS_RECIPIENT_INFO: key transport, key agreement or mail list (KEK) */
BOOL recipient_out(const recipient_t &r, void *buf, DWORD *len)
{
    if (r.choice > RC_MAIL_LIST) return fail(E_UNKNOWN_ALGO);   /* password / other recipients: no Windows structure */
    return fill_out(buf, len, [&](packer &p) {
        CMS_RECIPIENT_INFO_ *ri = p.alloc<CMS_RECIPIENT_INFO_>();
        if (ri) ri->dwRecipientChoice = r.choice;
        if (r.choice == RC_KEY_TRANS) {
            KEY_TRANS_RECIPIENT_INFO_ *kt = p.alloc<KEY_TRANS_RECIPIENT_INFO_>();
            if (ri) ri->pKeyTrans = kt;
            if (kt) kt->dwVersion = r.version;
            cert_id_pack(p, kt ? &kt->RecipientId : nullptr, r.id_choice, r.issuer, r.serial, r.keyid);
            algid_pack(p, kt ? &kt->KeyEncryptionAlgorithm : nullptr, r.alg);
            p.blob(kt ? &kt->EncryptedKey : nullptr, r.key.data(), r.key.size());
        } else if (r.choice == RC_MAIL_LIST) {
            MAIL_LIST_RECIPIENT_INFO_ *ml = p.alloc<MAIL_LIST_RECIPIENT_INFO_>();
            if (ri) ri->pKeyTrans = (KEY_TRANS_RECIPIENT_INFO_ *)ml;
            if (ml) { ml->dwVersion = r.version; ml->Date = gtime_ft(r.date); }
            p.blob(ml ? &ml->KeyId : nullptr, r.keyid.data(), r.keyid.size());
            algid_pack(p, ml ? &ml->KeyEncryptionAlgorithm : nullptr, r.alg);
            p.blob(ml ? &ml->EncryptedKey : nullptr, r.key.data(), r.key.size());
        } else {
            KEY_AGREE_RECIPIENT_INFO_ *ka = p.alloc<KEY_AGREE_RECIPIENT_INFO_>();
            if (ri) ri->pKeyTrans = (KEY_TRANS_RECIPIENT_INFO_ *)ka;
            if (ka) { ka->dwVersion = r.version; ka->dwOriginatorChoice = r.orig_choice; ka->cRecipientEncryptedKeys = (DWORD)r.reks.size(); }
            if (r.orig_choice == 1) cert_id_pack(p, ka ? &ka->OriginatorCertId : nullptr, r.orig_id, r.orig_issuer, r.orig_serial, r.orig_keyid);
            else {
                algid_pack(p, ka ? &ka->OriginatorPublicKeyInfo.Algorithm : nullptr, r.orig_alg);
                BYTE *pk = p.bytes(r.orig_pub.data(), r.orig_pub.size());
                if (ka) { ka->OriginatorPublicKeyInfo.PublicKey.cbData = (DWORD)r.orig_pub.size(); ka->OriginatorPublicKeyInfo.PublicKey.pbData = pk; }
            }
            p.blob(ka ? &ka->UserKeyingMaterial : nullptr, r.ukm.data(), r.ukm.size());
            algid_pack(p, ka ? &ka->KeyEncryptionAlgorithm : nullptr, r.alg);
            RECIPIENT_ENCRYPTED_KEY_INFO_ **arr = p.alloc<RECIPIENT_ENCRYPTED_KEY_INFO_ *>(r.reks.size());
            if (ka) ka->rgpRecipientEncryptedKeys = arr;
            for (size_t i = 0; i < r.reks.size(); i++) {
                const rek_t &k = r.reks[i];
                RECIPIENT_ENCRYPTED_KEY_INFO_ *e = p.alloc<RECIPIENT_ENCRYPTED_KEY_INFO_>();
                if (arr) arr[i] = e;
                if (e) e->Date = gtime_ft(k.date);
                cert_id_pack(p, e ? &e->RecipientId : nullptr, k.id_choice, k.issuer, k.serial, k.keyid);
                p.blob(e ? &e->EncryptedKey : nullptr, k.key.data(), k.key.size());
            }
        }
        return p.pos;
    });
}
/* the PKCS #7 recipient parameters and CMSG_CTRL_DECRYPT count key transport recipients only:
 * the message index of the i-th of them, -1 when there is none */
int key_trans_at(const msg_t *m, DWORD i)
{
    for (size_t k = 0; k < m->recipients.size(); k++) if (m->recipients[k].choice == RC_KEY_TRANS && !i--) return (int)k;
    return -1;
}
DWORD key_trans_count(const msg_t *m, size_t below = SIZE_MAX)
{
    DWORD c = 0;
    for (size_t k = 0; k < m->recipients.size() && k < below; k++) if (m->recipients[k].choice == RC_KEY_TRANS) c++;
    return c;
}
const bytes *signer_digest(msg_t *m, DWORD i)
{
    if (i >= m->signers.size()) return nullptr;
    const std::string &oid = m->signers[i].hash.oid;
    auto it = m->digests.find(oid);
    if (it != m->digests.end()) return &it->second->final();
    /* a hash the digestAlgorithms set did not name: over the content, when the message holds it */
    const EVP_MD *md = hash_md(oid);
    if (!md || m->streamed || (m->flags & F_DETACHED)) return nullptr;
    hasher *h = new hasher;
    if (!h->init(md)) { delete h; return nullptr; }
    if (!m->content_tlv) h->update(m->content.data(), m->content.size());
    else { tlv t; DWORD e; if (der_read(m->content.data(), m->content.size(), t, &e)) h->update(t.v, t.len); }
    m->digests[oid] = h;
    return &h->final();
}

BOOL encode_get_param(msg_t *m, DWORD type, DWORD index, void *buf, DWORD *len)
{
    switch (m->type) {
    case M_DATA:
        if (type != P_CONTENT && type != P_BARE) break;
        if (m->streamed) return fail(E_INVALIDARG_);
        { bytes b = data_bare(m); if (type == P_BARE) return put_bytes(b.data(), b.size(), buf, len); bytes c = content_info(OID_DATA, b); return put_bytes(c.data(), c.size(), buf, len); }
    case M_HASHED:
        if (type == P_CONTENT || type == P_BARE) {
            if (m->streamed) return fail(E_INVALIDARG_);
            bytes b = hashed_bare(m);
            if (type == P_BARE) return put_bytes(b.data(), b.size(), buf, len);
            bytes c = content_info(OID_DIGESTED, b); return put_bytes(c.data(), c.size(), buf, len);
        }
        if (type == P_COMPUTED_HASH) { const bytes &h = m->hash.final(); return put_bytes(h.data(), h.size(), buf, len); }
        if (type == P_VERSION) { if (m->st != S_FINAL) return fail(E_MSG_ERROR); return dword_out(0, buf, len); }
        break;
    case M_SIGNED:
        if (type == P_CONTENT || type == P_BARE) {
            if (m->streamed) return fail(E_INVALIDARG_);
            bytes b = signed_bare(m, false);
            if (type == P_BARE) return put_bytes(b.data(), b.size(), buf, len);
            bytes c = content_info(OID_SIGNED, b); return put_bytes(c.data(), c.size(), buf, len);
        }
        if (type == P_COMPUTED_HASH) {
            if (index >= m->signers.size()) return fail(E_INVALID_INDEX);
            hasher &h = *m->signers[index].h;
            if (h.done) return put_bytes(h.value.data(), h.value.size(), buf, len);
            /* the hash so far, without finishing it */
            EVP_MD_CTX *c = EVP_MD_CTX_new(); EVP_MD_CTX_copy_ex(c, h.c);
            BYTE v[EVP_MAX_MD_SIZE]; unsigned l = 0; EVP_DigestFinal_ex(c, v, &l); EVP_MD_CTX_free(c);
            return put_bytes(v, l, buf, len);
        }
        if (type == P_ENCODED_SIGNER) {
            if (index >= m->signers.size()) return fail(E_INVALID_INDEX);
            bytes s = signer_der(m->signers[index]);
            return put_bytes(s.data(), s.size(), buf, len);
        }
        if (type == P_VERSION) return dword_out(signed_version(m), buf, len);
        break;
    case M_ENVELOPED:
        if (type == P_CONTENT || type == P_BARE) {
            if (m->streamed) return fail(E_INVALIDARG_);
            bytes b = enveloped_bare(m);
            if (type == P_BARE) return put_bytes(b.data(), b.size(), buf, len);
            bytes c = content_info(OID_ENVELOPED, b); return put_bytes(c.data(), c.size(), buf, len);
        }
        break;
    }
    return fail(E_INVALID_MSG_TYPE);
}

BOOL decode_get_param(msg_t *m, DWORD type, DWORD index, void *buf, DWORD *len)
{
    if (type == P_TYPE) return dword_out(m->type, buf, len);
    if (!m->started || (!m->done && !m->streamed)) return fail(E_INVALID_MSG_TYPE);   /* nothing decoded yet */
    if (!m->done) {   /* streamed and not complete: what has been decoded so far */
        bool ready = m->type == M_ENVELOPED ? m->have_recipients && type != P_UNPROTECTED_ATTR && (type != P_ENVELOPE_ALG || m->have_ce) : false;
        if (!ready && type != P_INNER) return fail(E_STREAM_NOT_READY);
    }
    if (type == P_ENCODED_MESSAGE) {
        if (m->type == M_SIGNED && m->modified) {
            if (m->streamed) return fail(E_INVALID_MSG_TYPE);   /* the content was not kept */
            bytes b = signed_bare(m, true);
            bytes c = m->had_ci ? content_info(OID_SIGNED, b) : b;
            return put_bytes(c.data(), c.size(), buf, len);
        }
        if (m->raw.empty()) return fail(E_INVALID_MSG_TYPE);
        return put_bytes(m->raw.data(), m->raw.size(), buf, len);
    }
    switch (m->type) {
    case M_DATA:
        if (type == P_CONTENT) return put_bytes(m->content.data(), m->content.size(), buf, len);
        break;
    case M_HASHED:
        switch (type) {
        case P_VERSION: return dword_out(m->version, buf, len);
        case P_HASH_ALG: return algid_out(m->hash_alg, true, buf, len);
        case P_INNER: return put_bytes(m->inner.c_str(), m->inner.empty() ? 0 : m->inner.size() + 1, buf, len);
        case P_CONTENT: if (m->flags & F_DETACHED) break; return put_bytes(m->content.data(), m->content.size(), buf, len);
        case P_HASH_DATA: return put_bytes(m->digest.data(), m->digest.size(), buf, len);
        case P_COMPUTED_HASH: if (!m->hash.c) return fail(NTE_BAD_ALGID_); { const bytes &h = m->hash.final(); return put_bytes(h.data(), h.size(), buf, len); }
        }
        break;
    case M_SIGNED:
        switch (type) {
        case P_CONTENT:
            if (m->streamed && m->content.empty()) return fail(E_INVALID_MSG_TYPE);
            return put_bytes(m->content.data(), m->content.size(), buf, len);
        case P_INNER: return put_bytes(m->inner.c_str(), m->inner.size() + 1, buf, len);
        case P_SIGNER_COUNT: return dword_out((DWORD)m->signers.size(), buf, len);
        case P_CERT_COUNT: { DWORD c = 0; for (auto &x : m->certs) if (x[0] == 0x30) c++; return dword_out(c, buf, len); }
        case P_CRL_COUNT: return dword_out((DWORD)m->crls.size(), buf, len);
        case P_ATTR_CERT_COUNT: { DWORD c = 0; for (auto &x : m->certs) if (x[0] != 0x30) c++; return dword_out(c, buf, len); }
        case P_VERSION: return dword_out(m->version, buf, len);
        case P_CERT: case P_ATTR_CERT: {
            DWORD k = 0;
            for (auto &x : m->certs) if ((x[0] == 0x30) == (type == P_CERT) && k++ == index) {
                if (type == P_CERT) return put_bytes(x.data(), x.size(), buf, len);
                bytes c = x; c[0] = 0x30; return put_bytes(c.data(), c.size(), buf, len);
            }
            return fail(E_INVALID_INDEX);
        }
        case P_CRL: if (index >= m->crls.size()) return fail(E_INVALID_INDEX); return put_bytes(m->crls[index].data(), m->crls[index].size(), buf, len);
        }
        if (type == P_SIGNER_INFO || type == P_SIGNER_CERT_INFO || type == P_SIGNER_HASH_ALG || type == P_SIGNER_AUTH || type == P_SIGNER_UNAUTH ||
            type == P_COMPUTED_HASH || type == P_ENCRYPTED_DIGEST || type == P_ENCODED_SIGNER || type == P_SIGNER_CERT_ID || type == P_CMS_SIGNER_INFO) {
            if (index >= m->signers.size()) return fail(E_INVALID_INDEX);
            const signer_t &s = m->signers[index];
            switch (type) {
            case P_SIGNER_INFO: return decode_out(x509_type(500), signer_v1_der(s), buf, len);
            case P_CMS_SIGNER_INFO: return decode_out(x509_type(501), signer_der(s), buf, len);
            case P_ENCODED_SIGNER: { bytes d = signer_der(s); return put_bytes(d.data(), d.size(), buf, len); }
            case P_SIGNER_CERT_INFO: return cert_info_out(s.id_choice, s.issuer, s.serial, s.keyid, buf, len);
            case P_SIGNER_CERT_ID: return cert_id_out(s.id_choice, s.issuer, s.serial, s.keyid, buf, len);
            case P_SIGNER_HASH_ALG: return algid_out(s.hash, false, buf, len);
            case P_SIGNER_AUTH: return attrs_out(s.auth, buf, len, s.auth_raw);
            case P_SIGNER_UNAUTH: return attrs_out(s.unauth, buf, len, s.unauth_raw);
            case P_ENCRYPTED_DIGEST: return put_bytes(s.sig.data(), s.sig.size(), buf, len);
            case P_COMPUTED_HASH: {
                const bytes *d = signer_digest(m, index);
                if (!d) return fail(NTE_BAD_ALGID_);
                return put_bytes(d->data(), d->size(), buf, len);
            }
            }
        }
        break;
    case M_ENVELOPED:
        switch (type) {
        case P_CONTENT:
            if (m->decrypted) return put_bytes(m->content.data(), m->content.size(), buf, len);
            if (m->streamed) return fail(E_NOT_DECRYPTED);
            return put_bytes(m->encrypted.data(), m->encrypted.size(), buf, len);   /* Windows: the ciphertext until CMSG_CTRL_DECRYPT */
        case P_INNER: return put_bytes(m->inner.c_str(), m->inner.size() + 1, buf, len);
        case P_VERSION: return dword_out(m->version, buf, len);
        case P_ENVELOPE_ALG: if (!m->have_ce) return fail(E_INVALID_MSG_TYPE); return algid_out(m->ce_alg, false, buf, len);
        case P_RECIPIENT_COUNT: return dword_out(key_trans_count(m), buf, len);   /* key transport only (the CMS count has all) */
        case P_CMS_RECIPIENT_COUNT: return dword_out((DWORD)m->recipients.size(), buf, len);
        case P_CMS_RECIPIENT_INDEX: if (!m->decrypted) return fail(E_NOT_DECRYPTED); return dword_out(m->recipient_index, buf, len);
        case P_RECIPIENT_INDEX: if (!m->decrypted) return fail(E_NOT_DECRYPTED); return dword_out(key_trans_count(m, m->recipient_index), buf, len);
        case P_CMS_RECIPIENT_EKI: if (!m->decrypted) return fail(E_NOT_DECRYPTED); return dword_out(0, buf, len);
        case P_RECIPIENT_INFO: {   /* the index-th key transport recipient */
            int k = key_trans_at(m, index);
            if (k < 0) return fail(E_INVALID_INDEX);
            const recipient_t &r = m->recipients[k];
            return cert_info_out(r.id_choice, r.issuer, r.serial, r.keyid, buf, len);
        }
        case P_CMS_RECIPIENT_INFO:
            if (index >= m->recipients.size()) return fail(E_INVALID_INDEX);
            return recipient_out(m->recipients[index], buf, len);
        case P_UNPROTECTED_ATTR: return attrs_out(m->unprotected, buf, len);
        case P_CERT_COUNT: return dword_out((DWORD)m->certs.size(), buf, len);
        case P_CRL_COUNT: return dword_out((DWORD)m->crls.size(), buf, len);
        case P_CERT: if (index >= m->certs.size()) return fail(E_INVALID_INDEX); return put_bytes(m->certs[index].data(), m->certs[index].size(), buf, len);
        case P_CRL: if (index >= m->crls.size()) return fail(E_INVALID_INDEX); return put_bytes(m->crls[index].data(), m->crls[index].size(), buf, len);
        }
        break;
    }
    return fail(E_INVALID_MSG_TYPE);
}
}
static WINAPI BOOL tt_CryptMsgGetParam(void *h, DWORD type, DWORD index, void *buf, DWORD *len)
{
    msg_t *m = as_msg(h);
    if (!m) return fail(E_INVALIDARG_);
    if (!len) return fail(ERROR_INVALID_PARAMETER);
    return m->encode ? encode_get_param(m, type, index, buf, len) : decode_get_param(m, type, index, buf, len);
}

/* ================================================================== CryptMsgControl */
namespace {
/* verifies signer i with a public key: messageDigest against the content's digest, the signature
 * over the authenticated attributes (or over the content's digest without them) */
DWORD verify_signer_key(msg_t *m, DWORD i, EVP_PKEY *key)
{
    const signer_t &s = m->signers[i];
    const bytes *dig = signer_digest(m, i);
    const EVP_MD *md = hash_md(s.hash.oid);
    if (!dig || !md) return NTE_BAD_ALGID_;
    bytes tbs = *dig;
    if (!s.auth.empty()) {
        const attr_t *md_attr = nullptr;
        for (auto &a : s.auth) if (a.oid == OID_MESSAGE_DIGEST) md_attr = &a;
        if (!md_attr || md_attr->vals.size() != 1) return E_AUTH_ATTR_MISSING;
        tlv t; DWORD err;
        const bytes &v = md_attr->vals[0];
        if (!der_read(v.data(), v.size(), t, &err) || t.tag != 0x04 || t.len != dig->size() || memcmp(t.v, dig->data(), t.len)) return E_HASH_VALUE;
        tbs = auth_attrs_hash(s, md);
    }
    return pkey_verify(key, md, tbs, s.sig) ? 0 : NTE_BAD_SIGNATURE_;
}
/* the key of a CERT_PUBLIC_KEY_INFO; RSA keys (or no algorithm) must hold an encoded RSAPublicKey */
EVP_PKEY *spki_key(const SPKI *spki, DWORD *err)
{
    const char *o = spki->Algorithm.pszObjId;
    if (o && !*o) { *err = E_NOT_FOUND; return nullptr; }   /* no algorithm to look up (Windows: CRYPT_E_NOT_FOUND) */
    if (!o || !strncmp(o, "1.2.840.113549.1.1.", 19)) {
        tlv t;
        if (!spki->PublicKey.cbData || !spki->PublicKey.pbData) { *err = E_ASN1_EOD; return nullptr; }
        if (!der_read(spki->PublicKey.pbData, spki->PublicKey.cbData, t, err)) return nullptr;
        if (t.tag != 0x30) { *err = E_ASN1_BADTAG; return nullptr; }
        der_reader r(t.v, t.len); tlv n, e;
        if (!r.expect(0x02, n) || !r.expect(0x02, e)) { *err = r.err; return nullptr; }
        SPKI rsa = *spki; rsa.Algorithm.pszObjId = (char *)OID_RSA;
        BYTE nul[2] = { 0x05, 0x00 }; rsa.Algorithm.Parameters.cbData = 2; rsa.Algorithm.Parameters.pbData = nul;
        EVP_PKEY *k = pkey_from_spki(&rsa);
        if (!k) *err = NTE_BAD_KEY_;
        return k;
    }
    EVP_PKEY *k = pkey_from_spki(spki);
    if (!k) *err = NTE_BAD_ALGID_;
    return k;
}
DWORD verify_signer_spki(msg_t *m, DWORD i, const SPKI *spki)
{
    DWORD err = 0;
    EVP_PKEY *k = spki_key(spki, &err);
    if (!k) return err;
    DWORD e = verify_signer_key(m, i, k);
    EVP_PKEY_free(k);
    return e;
}
int signer_index_of(msg_t *m, const CERT_INFO *ci)
{
    for (size_t i = 0; i < m->signers.size(); i++) {
        const signer_t &s = m->signers[i];
        if (s.id_choice == 1) {
            if (s.issuer.size() == ci->Issuer.cbData && !memcmp(s.issuer.data(), ci->Issuer.pbData, ci->Issuer.cbData) &&
                same_serial(s.serial.data(), (DWORD)s.serial.size(), ci->SerialNumber.pbData, ci->SerialNumber.cbData)) return (int)i;
        } else {   /* key identifier: the certificate's subject key identifier */
            for (DWORD e = 0; e < ci->cExtension; e++) {
                if (strcmp(ci->rgExtension[e].pszObjId, "2.5.29.14")) continue;
                tlv t; DWORD err;
                if (der_read(ci->rgExtension[e].Value.pbData, ci->rgExtension[e].Value.cbData, t, &err) && t.tag == 0x04 &&
                    t.len == s.keyid.size() && !memcmp(t.v, s.keyid.data(), t.len)) return (int)i;
            }
        }
    }
    return -1;
}
/* the content key from a recipient's encrypted key; then the content (or what comes of it) is decrypted */
bool decrypt_with(msg_t *m, ULONG_PTR prov, DWORD spec, const algid_t &kalg, const bytes &ekey, DWORD index)
{
    DWORD err = 0;
    EVP_PKEY *k = private_key(prov, spec, 1 /* AT_KEYEXCHANGE */);
    if (!k) return fail(capi_is_prov(prov) || ncrypt_is_key(prov) ? NTE_NO_KEY_ : NTE_BAD_KEYSET_);
    bytes key;
    bool ok = key_transport(k, kalg, false, ekey, key, &err);
    EVP_PKEY_free(k);
    if (!ok) return fail(err);
    if (!m->have_ce) {   /* streamed: the algorithm is still to come */
        m->pending_key = key; OPENSSL_cleanse(key.data(), key.size());
        m->decrypted = true; m->recipient_index = index;
        return TRUE;
    }
    content_cipher cc; bytes iv;
    if (!cipher_of(m->ce_alg, cc, &iv, &err) || (cc.rc2_bits == 0 && cc.ivlen && key.size() != cc.keylen)) {
        OPENSSL_cleanse(key.data(), key.size());   /* the content key does not stay in freed memory */
        return fail(err ? err : NTE_BAD_KEY_);
    }
    EVP_CIPHER_CTX *x = cipher_start(cc, key, iv, false, &err);
    OPENSSL_cleanse(key.data(), key.size());
    if (!x) return fail(err);
    m->cx = x; m->cc = cc;
    m->decrypted = true; m->recipient_index = index;
    m->content.clear();
    bool was_ended = m->content_ended, ended = was_ended || (!m->streamed && m->done && !(m->flags & F_DETACHED));
    bool okc = m->encrypted.empty() || content_in(m, m->encrypted.data(), m->encrypted.size());
    if (okc && ended) { m->content_ended = false; okc = content_end(m); }
    if (!okc) {   /* a wrong key (bad padding): the message stays as it was, the right key can still come */
        DWORD e = tt_get_last_error();
        if (m->cx) { EVP_CIPHER_CTX_free(m->cx); m->cx = nullptr; }
        OPENSSL_cleanse(m->content.data(), m->content.size()); m->content.clear();
        m->decrypted = false; m->content_ended = was_ended;
        tt_set_last_error(e);
        return FALSE;
    }
    m->encrypted.clear();
    return TRUE;
}
/* CMSG_CTRL_ADD_SIGNER: a new signer over the decoded content */
bool add_signer(msg_t *m, const SIGNER_ENCODE_INFO_ *e)
{
    if (!e) return fail(E_INVALIDARG_);
    if (m->streamed || (m->flags & F_DETACHED) || !m->has_content) return fail(E_INVALIDARG_);   /* the content is not at hand */
    signer_t s; DWORD err = 0;
    if (!make_signer(*e, s, &err)) return fail(err);
    if (s.id_choice == 2 && m->version < 3) m->version = 3;
    if (!m->content_tlv) s.h->update(m->content.data(), m->content.size());
    else {   /* the inner content's value */
        tlv t;
        if (!der_read(m->content.data(), m->content.size(), t, &err)) { delete s.h; return fail(err); }
        s.h->update(t.v, t.len);
    }
    bool ok = sign_signer(m, s);
    DWORD e2 = tt_get_last_error();
    bool known = m->digests.count(s.hash.oid) != 0;
    if (ok && !known) {   /* its digest for CMSG_COMPUTED_HASH_PARAM and verification */
        m->digest_algs.push_back(s.hash);
        hasher *h = new hasher; h->init(hash_md(s.hash.oid)); h->value = s.h->value; h->done = true;
        m->digests[s.hash.oid] = h;
    }
    delete s.h; s.h = nullptr;
    if (!ok) return fail(e2);
    m->signers.push_back(std::move(s));
    m->modified = true;
    return true;
}
}
static WINAPI BOOL tt_CryptMsgControl(void *h, DWORD flags, DWORD ctrl, const void *para)
{
    msg_t *m = as_msg(h);
    if (!m) return fail(E_INVALIDARG_);
    if (m->encode) return fail(E_INVALIDARG_);   /* encoded messages take no controls */
    switch (ctrl) {
    case 1: {   /* CMSG_CTRL_VERIFY_SIGNATURE: the signer's CERT_INFO */
        if (m->type != M_SIGNED) return fail(E_INVALID_MSG_TYPE);
        if (!m->done) return fail(E_INVALID_MSG_TYPE);
        const CERT_INFO *ci = (const CERT_INFO *)para;
        if (!ci) return fail(E_INVALIDARG_);
        if (m->signers.empty()) return fail(NTE_BAD_SIGNATURE_);
        int i = signer_index_of(m, ci);
        if (i < 0) return fail(E_SIGNER_NOT_FOUND);
        DWORD e = verify_signer_spki(m, (DWORD)i, &ci->SubjectPublicKeyInfo);
        return e ? fail(e) : TRUE;
    }
    case 19: {  /* CMSG_CTRL_VERIFY_SIGNATURE_EX */
        if (m->type != M_SIGNED) return fail(E_INVALID_MSG_TYPE);
        const VERIFY_EX_PARA_ *v = (const VERIFY_EX_PARA_ *)para;
        if (!v || v->cbSize != sizeof *v) return fail(ERROR_INVALID_PARAMETER);
        if (!m->done) return fail(E_INVALID_MSG_TYPE);
        if (v->dwSignerIndex >= m->signers.size()) return fail(E_SIGNER_NOT_FOUND);
        DWORD e;
        switch (v->dwSignerType) {
        case 1: if (!v->pvSigner) return fail(E_INVALIDARG_); e = verify_signer_spki(m, v->dwSignerIndex, (const SPKI *)v->pvSigner); break;   /* PUBKEY */
        case 2: if (!v->pvSigner) return fail(E_INVALIDARG_); e = verify_signer_spki(m, v->dwSignerIndex, &((const CERT_CONTEXT *)v->pvSigner)->pCertInfo->SubjectPublicKeyInfo); break;
        case 3: {   /* CHAIN: its end certificate */
            const CHAIN_CONTEXT_ *ch = (const CHAIN_CONTEXT_ *)v->pvSigner;
            if (!ch || !ch->cChain || !ch->rgpChain[0]->cElement) return fail(E_INVALIDARG_);
            e = verify_signer_spki(m, v->dwSignerIndex, &ch->rgpChain[0]->rgpElement[0]->pCertContext->pCertInfo->SubjectPublicKeyInfo);
            break;
        }
        default: return fail(E_INVALIDARG_);   /* CMSG_VERIFY_SIGNER_NULL: unsigned signers are not supported */
        }
        return e ? fail(e) : TRUE;
    }
    case 5:     /* CMSG_CTRL_VERIFY_HASH */
        if (m->type != M_HASHED) return fail(E_INVALID_MSG_TYPE);
        if (!m->done) return fail(STATUS_ACCESS_VIOLATION_);   /* Windows faults on an empty message */
        if (!m->hash.c) return fail(NTE_BAD_ALGID_);
        if (m->hash.final() != m->digest) return fail(E_HASH_VALUE);
        return TRUE;
    case 2: {   /* CMSG_CTRL_DECRYPT */
        const DECRYPT_PARA_ *d = (const DECRYPT_PARA_ *)para;
        if (!d || d->cbSize != sizeof *d) return fail(E_INVALIDARG_);
        if (m->type != M_ENVELOPED || !m->started) return fail(E_INVALID_MSG_TYPE);
        if (!m->done && !m->have_recipients) return fail(E_STREAM_NOT_READY);
        int k = key_trans_at(m, d->dwRecipientIndex);   /* the index of CMSG_RECIPIENT_INFO_PARAM: key transport only */
        if (k < 0) return fail(E_INVALID_INDEX);
        if (m->decrypted) return fail(E_ALREADY_DECRYPTED);
        if (!d->hCryptProv) return fail(ERROR_INVALID_PARAMETER);
        const recipient_t &r = m->recipients[k];
        if (!decrypt_with(m, d->hCryptProv, d->dwKeySpec, r.alg, r.key, (DWORD)k)) return FALSE;
        if (flags & F_RELEASE) m->release_provs.push_back(d->hCryptProv);
        return TRUE;
    }
    case 16: {  /* CMSG_CTRL_KEY_TRANS_DECRYPT */
        const KEY_TRANS_DECRYPT_PARA_ *d = (const KEY_TRANS_DECRYPT_PARA_ *)para;
        if (!d || d->cbSize != sizeof *d || !d->pKeyTrans) return fail(E_INVALIDARG_);
        if (m->type != M_ENVELOPED || !m->started) return fail(E_INVALID_MSG_TYPE);
        if (!m->done && !m->have_recipients) return fail(E_STREAM_NOT_READY);
        if (d->dwRecipientIndex >= m->recipients.size()) return fail(E_INVALID_INDEX);
        if (m->decrypted) return fail(E_ALREADY_DECRYPTED);
        if (!d->hCryptProv) return fail(ERROR_INVALID_PARAMETER);
        algid_t ka; ka.oid = d->pKeyTrans->KeyEncryptionAlgorithm.pszObjId ? d->pKeyTrans->KeyEncryptionAlgorithm.pszObjId : "";
        const BLOB &kp = d->pKeyTrans->KeyEncryptionAlgorithm.Parameters;   /* the OAEP parameters */
        if (kp.cbData && kp.pbData) ka.par.assign(kp.pbData, kp.pbData + kp.cbData);
        bytes ek(d->pKeyTrans->EncryptedKey.pbData, d->pKeyTrans->EncryptedKey.pbData + d->pKeyTrans->EncryptedKey.cbData);
        if (!decrypt_with(m, d->hCryptProv, d->dwKeySpec, ka, ek, d->dwRecipientIndex)) return FALSE;
        if (flags & F_RELEASE) m->release_provs.push_back(d->hCryptProv);
        return TRUE;
    }
    case 10: case 12: {   /* CMSG_CTRL_ADD_CERT / ADD_CRL: an encoded certificate / CRL */
        if (m->type != M_SIGNED || !m->done) return fail(E_INVALID_MSG_TYPE);
        const BLOB *b = (const BLOB *)para;
        tlv t; DWORD err;
        if (!b || !b->pbData || !der_read(b->pbData, b->cbData, t, &err) || t.tag != 0x30) return fail(E_ASN1_BADTAG);
        (ctrl == 10 ? m->certs : m->crls).emplace_back(t.start, t.start + t.total);   /* the element (bug: trailing bytes went into the message) */
        m->modified = true;
        return TRUE;
    }
    case 11: case 13: {   /* CMSG_CTRL_DEL_CERT / DEL_CRL: its index */
        if (m->type != M_SIGNED || !m->done) return fail(E_INVALID_MSG_TYPE);
        if (!para) return fail(E_INVALIDARG_);
        DWORD i = *(const DWORD *)para;
        auto &v = ctrl == 11 ? m->certs : m->crls;
        if (ctrl == 11) {   /* counted among the certificates proper */
            DWORD k = 0;
            for (size_t j = 0; j < v.size(); j++) if (v[j][0] == 0x30 && k++ == i) { v.erase(v.begin() + (long)j); m->modified = true; return TRUE; }
            return fail(E_INVALID_INDEX);
        }
        if (i >= v.size()) return fail(E_INVALID_INDEX);
        v.erase(v.begin() + i); m->modified = true;
        return TRUE;
    }
    case 7: {   /* CMSG_CTRL_DEL_SIGNER: its index */
        if (m->type != M_SIGNED || !m->done) return fail(E_INVALID_MSG_TYPE);
        if (!para) return fail(E_INVALIDARG_);
        DWORD i = *(const DWORD *)para;
        if (i >= m->signers.size()) return fail(E_INVALID_INDEX);
        m->signers.erase(m->signers.begin() + i); m->modified = true;
        return TRUE;
    }
    case 8: {   /* CMSG_CTRL_ADD_SIGNER_UNAUTH_ATTR: an encoded Attribute */
        if (m->type != M_SIGNED || !m->done) return fail(E_INVALID_MSG_TYPE);
        const ADD_UNAUTH_PARA_ *a = (const ADD_UNAUTH_PARA_ *)para;
        if (!a || a->cbSize != sizeof *a) return fail(E_INVALIDARG_);
        if (a->dwSignerIndex >= m->signers.size()) return fail(E_INVALID_INDEX);
        tlv t; DWORD err;
        if (!a->blob.pbData || !der_read(a->blob.pbData, a->blob.cbData, t, &err)) return fail(err ? err : E_ASN1_EOD);
        bytes wrap = der_wrap(0x31, bytes(t.start, t.start + t.total));
        tlv w; der_read(wrap.data(), wrap.size(), w, &err);
        std::vector<attr_t> at;
        if (!read_attrs(w, at, &err)) return fail(err);
        m->signers[a->dwSignerIndex].unauth.push_back(at[0]);
        m->signers[a->dwSignerIndex].unauth_raw.clear();
        m->modified = true;
        return TRUE;
    }
    case 9: {   /* CMSG_CTRL_DEL_SIGNER_UNAUTH_ATTR */
        if (m->type != M_SIGNED || !m->done) return fail(E_INVALID_MSG_TYPE);
        const DEL_UNAUTH_PARA_ *a = (const DEL_UNAUTH_PARA_ *)para;
        if (!a || a->cbSize != sizeof *a) return fail(E_INVALIDARG_);
        if (a->dwSignerIndex >= m->signers.size()) return fail(E_INVALID_INDEX);
        auto &u = m->signers[a->dwSignerIndex].unauth;
        if (a->dwUnauthAttrIndex >= u.size()) return fail(E_INVALID_INDEX);
        u.erase(u.begin() + a->dwUnauthAttrIndex); m->modified = true;
        m->signers[a->dwSignerIndex].unauth_raw.clear();
        return TRUE;
    }
    case 20: {  /* CMSG_CTRL_ADD_CMS_SIGNER_INFO: a CMSG_CMS_SIGNER_INFO as is */
        if (m->type != M_SIGNED || !m->done) return fail(E_INVALID_MSG_TYPE);
        if (!para) return fail(E_INVALIDARG_);
        bytes der; DWORD err;
        if (!encode(x509_type(501), para, der, &err)) return fail(err);
        tlv t; signer_t s;
        if (!der_read(der.data(), der.size(), t, &err) || !read_signer(t, s, &err)) return fail(err);
        algid_t ha = s.hash;
        bool known = false;
        for (auto &a : m->digest_algs) if (a.oid == ha.oid) known = true;
        if (!known) m->digest_algs.push_back(ha);
        m->signers.push_back(std::move(s)); m->modified = true;
        return TRUE;
    }
    case 6:     /* CMSG_CTRL_ADD_SIGNER */
        if (m->type != M_SIGNED || !m->done) return fail(E_INVALID_MSG_TYPE);
        return add_signer(m, (const SIGNER_ENCODE_INFO_ *)para);
    case 14: case 15: case 17: case 18: case 21:   /* attribute certificates, key agreement / mail list, strong signatures */
        if (m->type == 0 || !m->started) return fail(E_INVALID_MSG_TYPE);
        return fail(E_CONTROL_TYPE);
    }
    return fail(E_CONTROL_TYPE);
}

/* ================================================================== signers, lengths, CTLs */
namespace {
void *msg_store(void *h)   /* CERT_STORE_PROV_MSG over the message's certificates */
{
    typedef void *(WINAPI *open_t)(const char *, DWORD, ULONG_PTR, DWORD, const void *);
    return api<open_t>("crypt32", "CertOpenStore")((const char *)1, 0x10001, 0, 0, h);
}
const CERT_CONTEXT *subject_in(void *store, const CERT_INFO *ci)
{
    return api<const CERT_CONTEXT *(WINAPI *)(void *, DWORD, const void *)>("crypt32", "CertGetSubjectCertificateFromStore")(store, 0x10001, ci);
}
bool signer_cert_info(void *h, DWORD index, bytes &ci)
{
    DWORD l = 0;
    if (!tt_CryptMsgGetParam(h, P_SIGNER_CERT_INFO, index, nullptr, &l)) return false;
    ci.resize(l);
    return tt_CryptMsgGetParam(h, P_SIGNER_CERT_INFO, index, ci.data(), &l);
}
}
/* CryptMsgGetAndVerifySigner: the first signer (or the one at *index) whose certificate is in the
 * given stores, or among the message's certificates without CMSG_TRUSTED_SIGNER_FLAG, and whose
 * signature verifies (not checked with CMSG_SIGNER_ONLY_FLAG) */
static WINAPI BOOL tt_CryptMsgGetAndVerifySigner(void *h, DWORD nstores, void **stores, DWORD flags, const CERT_CONTEXT **signer, DWORD *index)
{
    if (signer) *signer = nullptr;
    msg_t *m = as_msg(h);
    if (!m || (nstores && !stores) || ((flags & 4) && !index)) return fail(E_INVALIDARG_);
    if (index && !(flags & 4)) *index = 0;
    if (m->encode || m->type != M_SIGNED || !m->done) return fail((flags & 4) ? E_INVALID_MSG_TYPE : E_NO_TRUSTED_SIGNER);
    DWORD first = 0, last = (DWORD)m->signers.size();
    if (flags & 4 /* CMSG_USE_SIGNER_INDEX_FLAG */) {
        if (*index >= last) return fail(E_INVALID_INDEX);
        first = *index; last = first + 1;
    }
    void *coll = store_collection();
    for (DWORD i = 0; i < nstores; i++) store_coll_add(coll, stores[i]);
    void *own = nullptr;
    if (!(flags & 1 /* CMSG_TRUSTED_SIGNER_FLAG */)) { own = msg_store(h); if (own) store_coll_add(coll, own); }
    DWORD err = E_NO_TRUSTED_SIGNER;
    const CERT_CONTEXT *found = nullptr; DWORD at = 0;
    for (DWORD i = first; i < last && !found; i++) {
        bytes ci;
        if (!signer_cert_info(h, i, ci)) continue;
        const CERT_CONTEXT *c = subject_in(coll, (const CERT_INFO *)ci.data());
        if (!c) continue;
        DWORD e = (flags & 2 /* CMSG_SIGNER_ONLY_FLAG */) ? 0 : verify_signer_spki(m, i, &c->pCertInfo->SubjectPublicKeyInfo);
        if (e) { err = e; cert_free(c); continue; }
        found = c; at = i;
    }
    if (own) store_close(own);
    store_close(coll);
    if (!found) return fail(err);
    if (index) *index = at;
    if (signer) *signer = found; else cert_free(found);
    return TRUE;
}
/* CryptMsgCalculateEncodedLength: the size of the message for cbData bytes of content, from an
 * encoding of that many zero bytes. Nothing is signed: signatures are placeholders of the key's
 * longest signature (an upper bound for ECDSA, whose DER signatures vary by a few bytes). */
static WINAPI DWORD tt_CryptMsgCalculateEncodedLength(DWORD enc, DWORD flags, DWORD type, const void *info, const char *inner, DWORD n)
{
    void *h = open_encode(enc, flags & ~(F_BARE | 2 /* LENGTH_ONLY */), type, info, inner, nullptr, true);
    if (!h) return 0;
    msg_t *m = as_msg(h);
    std::vector<BYTE> zero(n);
    DWORD len = 0;
    bool ok = encode_update(m, zero.data(), n, TRUE) && encode_get_param(m, (flags & F_BARE) ? P_BARE : P_CONTENT, 0, nullptr, &len);
    DWORD err = ok ? 0 : tt_get_last_error();
    tt_CryptMsgClose(h);
    if (!ok) { tt_set_last_error(err); return 0; }
    return len;
}
/* countersignatures: a SignerInfo whose messageDigest is the digest of another signer's
 * EncryptedHash (Authenticode timestamps) */
static WINAPI BOOL tt_CryptMsgVerifyCountersignatureEncodedEx(ULONG_PTR prov, DWORD enc, const BYTE *si, DWORD sil, const BYTE *csi, DWORD csil,
                                                             DWORD signer_type, void *signer, DWORD flags, void *reserved)
{
    (void)prov; (void)flags; (void)reserved;
    if (!(enc & 0x10000) || !si || !csi || !signer) return fail(E_INVALIDARG_);
    tlv t; DWORD err = 0;
    signer_t s, cs;
    if (!der_read(si, sil, t, &err) || !read_signer(t, s, &err)) return fail(err);
    if (!der_read(csi, csil, t, &err) || !read_signer(t, cs, &err)) return fail(err);
    const SPKI *spki = nullptr;
    switch (signer_type) {
    case 1: spki = (const SPKI *)signer; break;                                                     /* CMSG_VERIFY_SIGNER_PUBKEY */
    case 2: spki = &((const CERT_CONTEXT *)signer)->pCertInfo->SubjectPublicKeyInfo; break;          /* CERT */
    case 3: { const CHAIN_CONTEXT_ *ch = (const CHAIN_CONTEXT_ *)signer;                            /* CHAIN */
              if (!ch->cChain || !ch->rgpChain[0]->cElement) return fail(E_INVALIDARG_);
              spki = &ch->rgpChain[0]->rgpElement[0]->pCertContext->pCertInfo->SubjectPublicKeyInfo; break; }
    default: return fail(E_INVALIDARG_);
    }
    const EVP_MD *md = hash_md(cs.hash.oid);
    if (!md) return fail(NTE_BAD_ALGID_);
    BYTE h[EVP_MAX_MD_SIZE]; unsigned hl = 0;
    EVP_Digest(s.sig.data(), s.sig.size(), h, &hl, md, NULL);
    bytes tbs(h, h + hl);
    if (!cs.auth.empty()) {
        const attr_t *a = nullptr;
        for (auto &x : cs.auth) if (x.oid == OID_MESSAGE_DIGEST) a = &x;
        if (!a || a->vals.size() != 1) return fail(E_AUTH_ATTR_MISSING);
        tlv v;
        if (!der_read(a->vals[0].data(), a->vals[0].size(), v, &err) || v.tag != 0x04 || v.len != hl || memcmp(v.v, h, hl)) return fail(E_HASH_VALUE);
        tbs = auth_attrs_hash(cs, md);
    }
    EVP_PKEY *k = pkey_from_spki(spki);
    if (!k) return fail(NTE_BAD_ALGID_);
    bool ok = pkey_verify(k, md, tbs, cs.sig);
    EVP_PKEY_free(k);
    return ok || fail(NTE_BAD_SIGNATURE_);
}
static WINAPI BOOL tt_CryptMsgVerifyCountersignatureEncoded(ULONG_PTR prov, DWORD enc, const BYTE *si, DWORD sil, const BYTE *csi, DWORD csil, CERT_INFO *ci)
{
    if (!ci) return fail(E_INVALIDARG_);
    /* the countersigner named by the certificate info */
    tlv t; DWORD err = 0; signer_t cs;
    if (!csi || !der_read(csi, csil, t, &err) || !read_signer(t, cs, &err)) return fail(err ? err : E_INVALIDARG_);
    if (cs.id_choice == 1 && (cs.issuer.size() != ci->Issuer.cbData || memcmp(cs.issuer.data(), ci->Issuer.pbData, ci->Issuer.cbData) ||
                              !same_serial(cs.serial.data(), (DWORD)cs.serial.size(), ci->SerialNumber.pbData, ci->SerialNumber.cbData)))
        return fail(E_SIGNER_NOT_FOUND);
    return tt_CryptMsgVerifyCountersignatureEncodedEx(prov, enc, si, sil, csi, csil, 1, &ci->SubjectPublicKeyInfo, 0, nullptr);
}
/* CryptMsgCountersignEncoded / CryptMsgCountersign: SignerInfos over a signer's EncryptedHash */
namespace {
bool countersigners(const signer_t &target, DWORD n, const SIGNER_ENCODE_INFO_ *infos, std::vector<bytes> &out, DWORD *err)
{
    if (!n || !infos) { *err = E_INVALIDARG_; return false; }
    msg_t dummy;
    for (DWORD i = 0; i < n; i++) {
        signer_t s;
        if (!make_signer(infos[i], s, err)) return false;
        s.h->update(target.sig.data(), target.sig.size());
        bool ok = sign_signer(&dummy, s, true);
        if (!ok) *err = tt_get_last_error();
        delete s.h;
        if (!ok) return false;
        out.push_back(signer_der(s));
    }
    return true;
}
}
static WINAPI BOOL tt_CryptMsgCountersignEncoded(DWORD enc, const BYTE *si, DWORD sil, DWORD n, const SIGNER_ENCODE_INFO_ *infos, BYTE *out, DWORD *len)
{
    if (!(enc & 0x10000) || !si || !len) return fail(E_INVALIDARG_);
    tlv t; DWORD err = 0; signer_t target;
    if (!der_read(si, sil, t, &err) || !read_signer(t, target, &err)) return fail(err);
    std::vector<bytes> cs;
    if (!countersigners(target, n, infos, cs, &err)) return fail(err);
    bytes o = cs.size() == 1 ? cs[0] : set_of(cs);   /* one countersigner: its SignerInfo */
    return put_bytes(o.data(), o.size(), out, len);
}
static WINAPI BOOL tt_CryptMsgCountersign(void *h, DWORD index, DWORD n, const SIGNER_ENCODE_INFO_ *infos)
{
    msg_t *m = as_msg(h);
    if (!m) return fail(E_INVALIDARG_);
    if (m->encode || m->type != M_SIGNED || !m->done) return fail(E_INVALID_MSG_TYPE);
    if (index >= m->signers.size()) return fail(E_INVALID_INDEX);
    std::vector<bytes> cs; DWORD err = 0;
    if (!countersigners(m->signers[index], n, infos, cs, &err)) return fail(err);
    attr_t a; a.oid = "1.2.840.113549.1.9.6";   /* szOID_RSA_counterSign */
    a.vals = cs;
    m->signers[index].unauth.push_back(std::move(a));
    m->signers[index].unauth_raw.clear();
    m->modified = true;
    return TRUE;
}
/* CTLs: a signed message with szOID_CTL content */
static WINAPI BOOL tt_CryptMsgSignCTL(DWORD enc, const BYTE *ctl, DWORD n, const void *sign_info, DWORD flags, BYTE *out, DWORD *len)
{
    /* CMSG_CMS_ENCAPSULATED_CTL_FLAG (0x8000): the CTL inside an OCTET STRING (CMS, version 3) */
    if (flags & ~0x8000u) return fail(E_INVALIDARG_);
    void *h = tt_CryptMsgOpenToEncode(enc, (flags & 0x8000) ? F_CMS_ENCAP : 0, M_SIGNED, sign_info, "1.3.6.1.4.1.311.10.1", nullptr);
    if (!h) return FALSE;
    BOOL r = tt_CryptMsgUpdate(h, ctl, n, TRUE) && tt_CryptMsgGetParam(h, P_CONTENT, 0, out, len);
    DWORD e = tt_get_last_error();
    tt_CryptMsgClose(h);
    tt_set_last_error(e);
    return r;
}
static WINAPI BOOL tt_CryptMsgEncodeAndSignCTL(DWORD enc, const void *ctl_info, const void *sign_info, DWORD flags, BYTE *out, DWORD *len)
{
    /* CMSG_ENCODE_SORTED_CTL_FLAG / CMSG_ENCODE_HASHED_SUBJECT_IDENTIFIER_FLAG need the sorted CTL
     * encoding, which does not exist: refused; CMSG_CMS_ENCAPSULATED_CTL_FLAG as above */
    if (flags & ~0x8000u) return fail(E_INVALIDARG_);
    bytes der; DWORD err = 0;
    if (!encode(x509_type(37 /* PKCS_CTL */), ctl_info, der, &err)) return fail(err);
    return tt_CryptMsgSignCTL(enc, der.data(), (DWORD)der.size(), sign_info, flags, out, len);
}

namespace cr {
void *msg_decode(const BYTE *d, size_t n, bool want_signed, DWORD *err)
{
    void *h = tt_CryptMsgOpenToDecode(0x10001, 0, 0, 0, nullptr, nullptr);
    if (!tt_CryptMsgUpdate(h, d, (DWORD)n, TRUE)) { *err = tt_get_last_error(); tt_CryptMsgClose(h); return nullptr; }
    if (want_signed && as_msg(h)->type != M_SIGNED) { *err = E_INVALID_MSG_TYPE; tt_CryptMsgClose(h); return nullptr; }
    return h;
}
BOOL msg_get_param(void *h, DWORD type, DWORD index, void *buf, DWORD *len) { return tt_CryptMsgGetParam(h, type, index, buf, len); }
void msg_close(void *h) { tt_CryptMsgClose(h); }
bool msg_has_content(void *h) { msg_t *m = as_msg(h); return m && m->has_content; }
void *msg_open_encode(DWORD enc, DWORD flags, DWORD type, const void *info, const char *inner, bool length_only)
{
    return open_encode(enc, flags, type, info, inner, nullptr, length_only);
}
}

TT_EXPORTS("crypt32", crypt32_cmsg,
    TT_X(CryptMsgOpenToEncode), TT_X(CryptMsgOpenToDecode), TT_X(CryptMsgUpdate), TT_X(CryptMsgGetParam), TT_X(CryptMsgControl),
    TT_X(CryptMsgClose), TT_X(CryptMsgDuplicate), TT_X(CryptMsgGetAndVerifySigner), TT_X(CryptMsgCalculateEncodedLength),
    TT_X(CryptMsgVerifyCountersignatureEncoded), TT_X(CryptMsgVerifyCountersignatureEncodedEx), TT_X(CryptMsgCountersign), TT_X(CryptMsgCountersignEncoded), TT_X(CryptMsgSignCTL), TT_X(CryptMsgEncodeAndSignCTL))
