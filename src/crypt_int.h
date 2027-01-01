/*
 * Internal interface between the cryptography modules:
 *   crypto.cpp      advapi32 CryptoAPI (CSPs, hashes, session and RSA keys), bcrypt
 *   crypt_asn1.cpp  DER, CryptEncodeObject(Ex)/CryptDecodeObject(Ex), OID info, X.500 name strings
 *   crypt32.cpp     certificate/CRL/CTL contexts, stores, chains, revocation, keys of certificates,
 *                   PFX, DPAPI, CryptProtectMemory
 *   crypt_cmsg*.cpp PKCS#7 / CMS messages (CryptMsg*; _encode, _param: see crypt_cmsg_internal.h)
 *   crypt_message.cpp  the simplified message functions (CryptSignMessage, CryptEncryptMessage, ...)
 *   crypt_msg.cpp   CryptQueryObject, Authenticode, wintrust, base64, DPAPI
 *   ncrypt.cpp      the CNG key storage provider (NCrypt*) and persisted keys
 * The CryptoAPI structures below mirror wincrypt.h (natural alignment, both architectures).
 */
#pragma once
#include "titania.h"
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <span>
#include <string>
#include <vector>
#include "util/ascii.h"
#include "util/fd_io.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"

namespace cr {

/* OpenSSL's legacy provider (RC2, RC4, DES, DESX, MD4) in a private library context, loaded on first
 * need; the fetchers try the default context first (crypto.cpp) */
OSSL_LIB_CTX *legacy_libctx();
EVP_CIPHER *cipher_fetch(const char *name);
EVP_MD *md_fetch(const char *name);

/* ---- wincrypt.h structures ---- */
struct BLOB { DWORD cbData; BYTE *pbData; };
struct BITBLOB { DWORD cbData; BYTE *pbData; DWORD cUnusedBits; };
struct ALGID { char *pszObjId; BLOB Parameters; };
struct SPKI { ALGID Algorithm; BITBLOB PublicKey; };
struct EXT { char *pszObjId; BOOL fCritical; BLOB Value; };
struct EXTS { DWORD cExtension; EXT *rgExtension; };
struct FT { DWORD lo, hi; };
struct CERT_INFO { DWORD dwVersion; BLOB SerialNumber; ALGID SignatureAlgorithm; BLOB Issuer; FT NotBefore, NotAfter; BLOB Subject;
                   SPKI SubjectPublicKeyInfo; BITBLOB IssuerUniqueId, SubjectUniqueId; DWORD cExtension; EXT *rgExtension; };
struct CRL_ENTRY { BLOB SerialNumber; FT RevocationDate; DWORD cExtension; EXT *rgExtension; };
struct CRL_INFO { DWORD dwVersion; ALGID SignatureAlgorithm; BLOB Issuer; FT ThisUpdate, NextUpdate; DWORD cCRLEntry; CRL_ENTRY *rgCRLEntry;
                  DWORD cExtension; EXT *rgExtension; };
struct ATTR { char *pszObjId; DWORD cValue; BLOB *rgValue; };
struct ATTRS { DWORD cAttr; ATTR *rgAttr; };
struct USAGE { DWORD cUsageIdentifier; char **rgpszUsageIdentifier; };   /* CTL_USAGE, CERT_ENHKEY_USAGE */
struct CTL_ENTRY { BLOB SubjectIdentifier; DWORD cAttribute; ATTR *rgAttribute; };
struct CTL_INFO { DWORD dwVersion; USAGE SubjectUsage; BLOB ListIdentifier, SequenceNumber; FT ThisUpdate, NextUpdate; ALGID SubjectAlgorithm;
                  DWORD cCTLEntry; CTL_ENTRY *rgCTLEntry; DWORD cExtension; EXT *rgExtension; };
struct RDN_ATTR { char *pszObjId; DWORD dwValueType; BLOB Value; };
struct RDN { DWORD cRDNAttr; RDN_ATTR *rgRDNAttr; };
struct NAME_INFO { DWORD cRDN; RDN *rgRDN; };
struct NAME_VALUE { DWORD dwValueType; BLOB Value; };
struct SIGNED_CONTENT { BLOB ToBeSigned; ALGID SignatureAlgorithm; BITBLOB Signature; };
struct REQUEST_INFO { DWORD dwVersion; BLOB Subject; SPKI SubjectPublicKeyInfo; DWORD cAttribute; ATTR *rgAttribute; };
struct OTHER_NAME { char *pszObjId; BLOB Value; };
struct ALT_ENTRY { DWORD dwAltNameChoice; union { OTHER_NAME *pOtherName; WCHAR *pwsz; BLOB blob; char *pszRegisteredID; }; };
struct ALT_INFO { DWORD cAltEntry; ALT_ENTRY *rgAltEntry; };
struct BASIC2 { BOOL fCA, fPathLenConstraint; DWORD dwPathLenConstraint; };
struct BASIC1 { BITBLOB SubjectType; BOOL fPathLenConstraint; DWORD dwPathLenConstraint; DWORD cSubtreesConstraint; BLOB *rgSubtreesConstraint; };
struct AKI { BLOB KeyId, CertIssuer, CertSerialNumber; };
struct AKI2 { BLOB KeyId; ALT_INFO AuthorityCertIssuer; BLOB AuthorityCertSerialNumber; };
struct ACCESS_DESC { char *pszAccessMethod; ALT_ENTRY AccessLocation; };
struct AIA { DWORD cAccDescr; ACCESS_DESC *rgAccDescr; };
struct DIST_POINT_NAME { DWORD dwDistPointNameChoice; ALT_INFO FullName; };
struct CRL_DP { DIST_POINT_NAME DistPointName; BITBLOB ReasonFlags; ALT_INFO CRLIssuer; };
struct DIST_POINTS { DWORD cDistPoint; CRL_DP *rgDistPoint; };
struct ISSUING_DP { DIST_POINT_NAME DistPointName; BOOL fOnlyContainsUserCerts, fOnlyContainsCACerts; BITBLOB OnlySomeReasonFlags; BOOL fIndirectCRL; };
struct POLICY_QUALIFIER { char *pszPolicyQualifierId; BLOB Qualifier; };
struct POLICY_INFO { char *pszPolicyIdentifier; DWORD cPolicyQualifier; POLICY_QUALIFIER *rgPolicyQualifier; };
struct POLICIES { DWORD cPolicyInfo; POLICY_INFO *rgPolicyInfo; };
struct POLICY_MAPPING { char *pszIssuerDomainPolicy, *pszSubjectDomainPolicy; };
struct POLICY_MAPPINGS { DWORD cPolicyMapping; POLICY_MAPPING *rgPolicyMapping; };
struct POLICY_CONSTRAINTS { BOOL fRequireExplicitPolicy; DWORD dwRequireExplicitPolicySkipCerts; BOOL fInhibitPolicyMapping; DWORD dwInhibitPolicyMappingSkipCerts; };
struct GENERAL_SUBTREE { ALT_ENTRY Base; DWORD dwMinimum; BOOL fMaximum; DWORD dwMaximum; };
struct NAME_CONSTR { DWORD cPermittedSubtree; GENERAL_SUBTREE *rgPermittedSubtree; DWORD cExcludedSubtree; GENERAL_SUBTREE *rgExcludedSubtree; };
struct CONTENT_INFO { char *pszObjId; BLOB Content; };
struct SEQ_OF_ANY { DWORD cValue; BLOB *rgValue; };
struct ECC_SIG { BLOB r, s; };
struct NOTICE_REF { char *pszOrganization; DWORD cNoticeNumbers; int *rgNoticeNumbers; };
struct USER_NOTICE { NOTICE_REF *pNoticeReference; WCHAR *pszDisplayText; };
struct SMIME_CAP { char *pszObjId; BLOB Parameters; };
struct SMIME_CAPS { DWORD cCapability; SMIME_CAP *rgCapability; };
struct SIGNER_INFO { DWORD dwVersion; BLOB Issuer, SerialNumber; ALGID HashAlgorithm, HashEncryptionAlgorithm; BLOB EncryptedHash; ATTRS AuthAttrs, UnauthAttrs; };
struct CERT_ID { DWORD dwIdChoice; union { struct { BLOB Issuer, SerialNumber; } IssuerSerialNumber; BLOB KeyId; BLOB HashId; }; };
struct CMS_SIGNER_INFO { DWORD dwVersion; CERT_ID SignerId; ALGID HashAlgorithm, HashEncryptionAlgorithm; BLOB EncryptedHash; ATTRS AuthAttrs, UnauthAttrs; };
struct PRIVKEY_INFO { DWORD Version; ALGID Algorithm; BLOB PrivateKey; ATTRS *pAttributes; };
struct ECC_PRIVKEY { DWORD dwVersion; BLOB PrivateKey; char *szCurveOid; BITBLOB PublicKey; };
struct OCSP_CERT_ID { ALGID HashAlgorithm; BLOB IssuerNameHash, IssuerKeyHash, SerialNumber; };
struct OCSP_SIG_INFO { ALGID SignatureAlgorithm; BITBLOB Signature; DWORD cCertEncoded; BLOB *rgCertEncoded; };
struct OCSP_SIGNED_REQ { BLOB ToBeSigned; OCSP_SIG_INFO *pOptionalSignatureInfo; };
struct OCSP_REQ_ENTRY { OCSP_CERT_ID CertId; DWORD cExtension; EXT *rgExtension; };
struct OCSP_REQ_INFO { DWORD dwVersion; ALT_ENTRY *pRequestorName; DWORD cRequestEntry; OCSP_REQ_ENTRY *rgRequestEntry; DWORD cExtension; EXT *rgExtension; };
struct OCSP_RESP_INFO { DWORD dwStatus; char *pszObjId; BLOB Value; };
struct OCSP_BASIC_SIGNED_RESP { BLOB ToBeSigned; OCSP_SIG_INFO SignatureInfo; };
struct OCSP_BASIC_REVOKED { FT RevocationDate; DWORD dwCrlReasonCode; };
struct OCSP_BASIC_RESP_ENTRY { OCSP_CERT_ID CertId; DWORD dwCertStatus; OCSP_BASIC_REVOKED *pRevokedInfo; FT ThisUpdate, NextUpdate; DWORD cExtension; EXT *rgExtension; };
struct OCSP_BASIC_RESP { DWORD dwVersion, dwResponderIdChoice; BLOB ResponderId; FT ProducedAt; DWORD cResponseEntry; OCSP_BASIC_RESP_ENTRY *rgResponseEntry; DWORD cExtension; EXT *rgExtension; };

struct CERT_CONTEXT { DWORD dwCertEncodingType; BYTE *pbCertEncoded; DWORD cbCertEncoded; CERT_INFO *pCertInfo; void *hCertStore; };
struct CRL_CONTEXT { DWORD dwCertEncodingType; BYTE *pbCrlEncoded; DWORD cbCrlEncoded; CRL_INFO *pCrlInfo; void *hCertStore; };
struct CTL_CONTEXT { DWORD dwMsgAndCertEncodingType; BYTE *pbCtlEncoded; DWORD cbCtlEncoded; CTL_INFO *pCtlInfo; void *hCertStore; void *hCryptMsg;
                     BYTE *pbCtlContent; DWORD cbCtlContent; };
struct ENCODE_PARA { DWORD cbSize; void *(WINAPI *pfnAlloc)(size_t); void (WINAPI *pfnFree)(void *); };
struct KEY_PROV_PARAM { DWORD dwParam; BYTE *pbData; DWORD cbData; DWORD dwFlags; };
struct KEY_PROV_INFO { WCHAR *pwszContainerName, *pwszProvName; DWORD dwProvType, dwFlags, cProvParam; KEY_PROV_PARAM *rgProvParam; DWORD dwKeySpec; };
struct KEY_CONTEXT { DWORD cbSize; ULONG_PTR hCryptProv; DWORD dwKeySpec; };

/* ---- error codes ---- */
constexpr DWORD E_ASN1_EOD = 0x80093102, E_ASN1_CORRUPT = 0x80093103, E_ASN1_LARGE = 0x80093104, E_ASN1_BADTAG = 0x8009310B,
    E_ASN1_CHOICE = 0x8009310C, E_ASN1_BADARGS = 0x80093109, E_INVALID_NUMERIC = 0x80092020, E_INVALID_PRINTABLE = 0x80092021,
    E_INVALID_IA5 = 0x80092022, E_INVALID_X500 = 0x80092023, E_NOT_CHAR_STRING = 0x80092024, E_NOT_FOUND = 0x80092004,
    E_EXISTS = 0x80092005, E_NO_MATCH = 0x80092009, E_BAD_ENCODE = 0x80092002, E_FILE_ERROR = 0x80092003,
    E_ACCESS_VIOLATION = 0xC0000005, E_INVALIDARG_ = 0x80070057, E_PENDING_CLOSE = 0x8009200F, E_SELF_SIGNED = 0x80092007,
    E_UNEXPECTED_ENCODING = 0x80091005, E_NO_KEY_PROPERTY = 0x8009200B, E_NO_REVOCATION_CHECK = 0x80092012,
    E_REVOCATION_OFFLINE = 0x80092013, E_REVOKED = 0x80092010, E_NO_REVOCATION_DLL = 0x80092011, NTE_BAD_SIGNATURE_ = 0x80090006,
    NTE_BAD_KEYSET_ = 0x80090016, NTE_NO_KEY_ = 0x8009000D, NTE_BAD_ALGID_ = 0x80090008, NTE_BAD_TYPE_ = 0x8009000A,
    NTE_BAD_KEY_ = 0x80090003, NTE_BAD_DATA__ = 0x80090005, NTE_BAD_FLAGS_ = 0x80090009, NTE_EXISTS_ = 0x8009000F,
    NTE_BAD_KEYSET_PARAM_ = 0x8009001F, NTE_BAD_PROV_TYPE_ = 0x80090014, NTE_KEYSET_NOT_DEF_ = 0x80090019, NTE_PERM_ = 0x80090010,
    NTE_INVALID_PARAMETER_ = 0x80090027, NTE_BUFFER_TOO_SMALL_ = 0x80090028, NTE_NOT_SUPPORTED_ = 0x80090029, NTE_INVALID_HANDLE_ = 0x80090026,
    NTE_BAD_KEY_STATE__ = 0x8009000B, NTE_NOT_FOUND_ = 0x80090011, E_NOTIMPL_ = 0x80004001, NTE_BAD_UID_ = 0x80090001, NTE_FAIL_ = 0x80090020, AT_SIGNATURE_DEFAULT = 2;

/* ---- helpers ---- */
std::string w2u(const WCHAR *w);
std::vector<WCHAR> u2w(const std::string &s);   /* NUL-terminated */
inline int wicmp(const WCHAR *a, const WCHAR *b) { for (;; a++, b++) { WCHAR x = (WCHAR)tt_ascii_tolower(*a), y = (WCHAR)tt_ascii_tolower(*b); if (x != y || !x) return (int)x - (int)y; } }
inline BOOL fail(DWORD e) { tt_set_last_error(e); return FALSE; }
inline uint64_t ft64(const FT &f) { return (uint64_t)f.hi << 32 | f.lo; }
inline FT ft_of(uint64_t v) { return FT{ (DWORD)v, (DWORD)(v >> 32) }; }
uint64_t now_ft();
void *heap_alloc(size_t n);   /* CryptMemAlloc memory (LocalAlloc) */

/* building CryptoAPI structures in the caller's buffer: a size pass (base NULL), then a fill pass */
struct packer {
    BYTE *base; size_t cap, pos = 0; bool overflow = false;
    void *take(size_t n, size_t align)
    {
        if (overflow) return nullptr;
        size_t aligned = pos;
        if (align > 1) {
            size_t rem = align - 1;
            if (!tt::checked_add(pos, rem, &aligned)) { overflow = true; return nullptr; }
            aligned &= ~rem;
        }
        size_t end = 0;
        if (!tt::checked_add(aligned, n, &end)) { overflow = true; return nullptr; }
        pos = end;
        return base && aligned <= cap && n <= cap - aligned ? base + aligned : nullptr;
    }
    template <class T> T *alloc(size_t count = 1)
    {
        size_t bytes = 0;
        if (!tt::checked_mul(sizeof(T), count, &bytes)) { overflow = true; return nullptr; }
        T *p = (T *)take(bytes, alignof(T) > sizeof(void *) ? sizeof(void *) : alignof(T));
        if (p && bytes) memset((void *)p, 0, bytes);
        return count ? p : nullptr;
    }
    BYTE *bytes(const void *d, size_t n) { if (!n) return nullptr; BYTE *p = (BYTE *)take(n, 1); if (p) memcpy(p, d, n); return p; }
    char *str(const std::string &s)
    {
        size_t n = 0;
        if (!tt::checked_add(s.size(), (size_t)1, &n)) { overflow = true; return nullptr; }
        return (char *)bytes(s.c_str(), n);
    }
    WCHAR *wstr(const std::vector<WCHAR> &w)
    {
        size_t n = 0;
        if (!tt::checked_mul(w.size(), (size_t)2, &n)) { overflow = true; return nullptr; }
        WCHAR *p = (WCHAR *)take(n, 2);
        if (p && n) memcpy(p, w.data(), n);
        return p;
    }
    void blob(BLOB *b, const void *d, size_t n)
    {
        if (n > 0xFFFFFFFFu) { overflow = true; if (b) { b->cbData = 0; b->pbData = nullptr; } return; }
        BYTE *p = bytes(d, n);
        if (b) { b->cbData = (DWORD)n; b->pbData = p; }
    }
};
/* the (pv, pcb) protocol: size, ERROR_MORE_DATA, fill */
template <class F> BOOL fill_out(void *buf, DWORD *len, F build)
{
    if (!len) return fail(ERROR_INVALID_PARAMETER);
    if (!tt_mem_writable(len, sizeof *len)) return fail(E_ACCESS_VIOLATION);
    packer sz{ nullptr, 0 };
    size_t need = build(sz);
    if (sz.overflow || need > 0xFFFFFFFFu) return fail(ERROR_NOT_ENOUGH_MEMORY);
    DWORD need_dw = (DWORD)need;
    if (!buf) return tt_probe_poke_copy(len, &need_dw, sizeof need_dw) ? TRUE : fail(E_ACCESS_VIOLATION);
    DWORD cap = 0;
    if (!tt_probe_peek_copy(&cap, len, sizeof cap)) return fail(E_ACCESS_VIOLATION);
    if (cap < need) {
        if (!tt_probe_poke_copy(len, &need_dw, sizeof need_dw)) return fail(E_ACCESS_VIOLATION);
        return fail(ERROR_MORE_DATA);
    }
    if (!need) return tt_probe_poke_copy(len, &need_dw, sizeof need_dw) ? TRUE : fail(E_ACCESS_VIOLATION);
    if (!tt_mem_writable(buf, need)) return fail(E_ACCESS_VIOLATION);
    /* Build into two adjacent host-staged buffers so embedded pointers relocate cleanly to guest buf. */
    size_t stride = 0, total = 0;
    if (!tt::checked_add(need, sizeof(uintptr_t) - 1u, &stride)) return fail(ERROR_NOT_ENOUGH_MEMORY);
    stride &= ~(sizeof(uintptr_t) - 1u);
    if (!tt::checked_mul(stride, (size_t)2u, &total) || !tt::can_alloc_hw(total)) return fail(ERROR_NOT_ENOUGH_MEMORY);
    BYTE *stage = (BYTE *)calloc(1, total);
    if (!stage) return fail(ERROR_NOT_ENOUGH_MEMORY);
    BYTE *b1 = stage, *b2 = stage + stride;
    packer pk1{ b1, need }, pk2{ b2, need };
    build(pk1);
    build(pk2);
    if (pk1.overflow || pk2.overflow) { free(stage); return fail(ERROR_NOT_ENOUGH_MEMORY); }
    const uintptr_t a1 = (uintptr_t)b1, delta = (uintptr_t)b2 - a1, dst_base = (uintptr_t)buf;
    for (size_t off = 0; off + sizeof(uintptr_t) <= need; ) {
        uintptr_t v1 = 0, v2 = 0;
        memcpy(&v1, b1 + off, sizeof v1);
        memcpy(&v2, b2 + off, sizeof v2);
        if (v1 != v2 && v1 >= a1 && v1 < a1 + need && (uintptr_t)(v2 - v1) == delta) {
            uintptr_t rv = dst_base + (v1 - a1);
            memcpy(b1 + off, &rv, sizeof rv);
            off += sizeof(uintptr_t);
        } else {
            off += 1u;
        }
    }
    BOOL ok = tt_probe_poke_copy(buf, b1, need) && tt_probe_poke_copy(len, &need_dw, sizeof need_dw);
    free(stage);
    return ok ? TRUE : fail(E_ACCESS_VIOLATION);
}
BOOL put_bytes(const void *d, size_t n, void *out, DWORD *len);

/* ---- DER ---- */
struct tlv { BYTE tag = 0; const BYTE *v = nullptr; size_t len = 0; const BYTE *start = nullptr; size_t total = 0; };
struct der_reader {
    const BYTE *p, *e; DWORD err = 0;
    der_reader(const BYTE *d, size_t n) : p(d), e(d + n) {}
    bool more() const { return p < e; }
    int peek() const { return p < e ? *p : -1; }
    bool next(tlv &t);                 /* any element */
    bool expect(BYTE tag, tlv &t);     /* an element with this tag (CRYPT_E_ASN1_BADTAG otherwise) */
    bool opt(BYTE tag, tlv &t) { if (peek() != tag) return false; return next(t); }
};
bool der_read(const BYTE *d, size_t n, tlv &t, DWORD *err);   /* one element at d */
void der_len(std::vector<BYTE> &o, size_t n);
bool der_put(std::vector<BYTE> &o, BYTE tag, const BYTE *v, size_t n);
inline bool der_put(std::vector<BYTE> &o, BYTE tag, const std::vector<BYTE> &v) { return der_put(o, tag, v.data(), v.size()); }
inline std::vector<BYTE> der_wrap(BYTE tag, const std::vector<BYTE> &v) { std::vector<BYTE> o; if (!der_put(o, tag, v)) o.clear(); return o; }
inline bool append(std::vector<BYTE> &o, const std::vector<BYTE> &v)
{
    size_t need = 0;
    if (!tt::checked_add(o.size(), v.size(), &need) || !tt::try_vec_grow(o, need)) return false;
    if (!v.empty()) o.insert(o.end(), v.begin(), v.end());
    return true;
}
bool oid_encode(const char *oid, std::vector<BYTE> &out);    /* the OID's content octets */
std::string oid_decode(const BYTE *d, size_t n, bool *oom = nullptr);
std::vector<BYTE> der_oid(const char *oid);
std::vector<BYTE> der_uint_be(const BYTE *be, size_t n);      /* INTEGER from big-endian unsigned bytes */
std::vector<BYTE> der_int(int64_t v);

/* the encoders and decoders behind CryptEncodeObjectEx/CryptDecodeObjectEx, for internal use */
bool encode(const char *type, const void *info, std::vector<BYTE> &out, DWORD *err);
bool encode_spki_no_null(const SPKI &k, std::vector<BYTE> &out, DWORD *err);   /* as CryptHashPublicKeyInfo hashes it */
/* decodes into a fresh LocalAlloc block (CRYPT_DECODE_ALLOC_FLAG); nullptr and *err on failure */
void *decode_alloc(const char *type, const BYTE *d, size_t n, DWORD *err, DWORD *size = nullptr);
const char *x509_type(int id);   /* (LPCSTR)id */
void *installed_coder(const char *set, DWORD enc, const char *type);   /* CryptInstallOIDFunctionAddress */

/* OID info */
const char *oid_from_algid(DWORD algid);
DWORD algid_from_oid(const char *oid);
const char *rdn_short_name(const char *oid);   /* "CN", "O", ... or nullptr */
std::vector<WCHAR> name_to_str(const BLOB &name, DWORD type, size_t cap = SIZE_MAX, DWORD *err = nullptr);   /* CertNameToStrW */

/* ---- certificate contexts for other modules ---- */
const CERT_CONTEXT *cert_create(const BYTE *der, size_t n);   /* a new context outside any store */
X509 *cert_x509(const CERT_CONTEXT *c);                        /* borrowed */
void *store_new_memory();                                      /* an empty memory store */
bool store_add_der(void *store, const BYTE *der, size_t n);
void *system_store_open(const char *name);
std::vector<const CERT_CONTEXT *> store_certs(void *store);    /* references the caller frees */
void cert_free(const CERT_CONTEXT *c);
void store_close(void *s);
bool cert_get_prop(const CERT_CONTEXT *c, DWORD id, std::vector<BYTE> &out);
bool kpi_flatten(const KEY_PROV_INFO *k, std::vector<BYTE> &o);            /* CRYPT_KEY_PROV_INFO -> stored (offset) form */
BOOL kpi_out(const std::vector<BYTE> &v, void *out, DWORD *len);        /* stored form -> CRYPT_KEY_PROV_INFO in (out, len) */
bool ssl_name_matches(const CERT_CONTEXT *c, const std::string &host);   /* the SSL policy's host check (SAN, else CN) */
X509_CRL *crl_x509(const CRL_CONTEXT *c);
std::vector<const CRL_CONTEXT *> store_crls(void *store);
void crl_free(const CRL_CONTEXT *c);
bool cert_same(const CERT_CONTEXT *a, const CERT_CONTEXT *b);
bool store_has_cert(void *store, const CERT_CONTEXT *c);       /* by SHA-1 */
const CERT_CONTEXT *store_find_cert(void *store, const CERT_CONTEXT *c);   /* by SHA-1; a reference the caller frees */
bool root_in_user_store(const CERT_CONTEXT *c);                 /* in a registry Root store (not the host bundle or AuthRoot) */
void trust_changed();                                           /* a persisted store or the installed roots changed */
unsigned trust_generation();                                    /* bumped by trust_changed (verdict caches) */
bool store_is(void *h);
bool cert_is(const CERT_CONTEXT *c);
inline bool safe_store_is(void *h) { return store_is(h); }
void *store_dup(void *h);
void *store_collection();
void store_coll_add(void *coll, void *s);
void *system_store_open_loc(const char *name, bool machine);
/* the registry key of a system store below its location's root; loc: CERT_SYSTEM_STORE_* >> 16 */
std::string system_store_key(DWORD loc, const std::string &name);
/* 0 when name stands for exactly one store of that location, else the error to delete it with */
DWORD system_store_name_error(DWORD loc, const std::string &name);
/* why a store lacks something that is there (a key that could not be read), 0 when it is whole; decides: nothing may be
 * called trusted without it (else it is not read again at every call) */
DWORD store_load_error(void *store, bool decides = true);

/* ---- keys ---- */
/* the RSA/EC private key behind a CSP container or a CNG key (EVP_PKEY_up_ref'd), nullptr when none */
EVP_PKEY *capi_container_key(const std::string &container, DWORD keyspec, bool machine, DWORD *err);
EVP_PKEY *capi_key_pkey(ULONG_PTR hkey, bool *exportable = nullptr);   /* exportable: CRYPT_EXPORTABLE */
ULONG_PTR capi_open_container(const WCHAR *container, const WCHAR *provider, DWORD provtype, DWORD flags, DWORD *err);
bool capi_import_pkey(ULONG_PTR hprov, EVP_PKEY *k, DWORD keyspec, bool exportable, DWORD *err);   /* store a key pair in the container */
EVP_PKEY *capi_prov_key(ULONG_PTR hprov, DWORD keyspec, bool *exportable = nullptr);       /* the container's key pair of this spec */
bool capi_is_prov(ULONG_PTR h);
bool ncrypt_is_key(ULONG_PTR h);
EVP_PKEY *ncrypt_key_pkey(ULONG_PTR h);
ULONG_PTR ncrypt_open_key(const WCHAR *provider, const WCHAR *name, DWORD keyspec, DWORD flags, DWORD *err);
bool ncrypt_store_pkey(const WCHAR *provider, const WCHAR *name, EVP_PKEY *k, bool machine, bool exportable, DWORD *err);
std::vector<BYTE> rsa_pubkeyblob(EVP_PKEY *k, DWORD algid);   /* PUBLICKEYBLOB */
EVP_PKEY *rsa_from_pubkeyblob(const BYTE *d, size_t n);
EVP_PKEY *pkey_from_spki(const SPKI *spki);                      /* public key of a CERT_PUBLIC_KEY_INFO */
bool spki_of_pkey(EVP_PKEY *k, std::vector<BYTE> &der);          /* SubjectPublicKeyInfo DER */
bool verify_signed_blob(const BYTE *d, size_t n, const SPKI *issuer_key, DWORD *err);   /* a signed certificate/CRL/request */
bool pkey_store_file(const std::string &path, EVP_PKEY *k, DWORD flags);   /* DPAPI-protected PKCS#8 */
EVP_PKEY *pkey_load_file(const std::string &path, DWORD *flags);
std::string key_dir(const char *kind, bool machine);            /* $PREFIX/crypto/<kind>[/machine] */
std::string hex_name(const std::string &s);
/* aad: authenticated, not encrypted (a file header the sealed key belongs to) */
bool dpapi_seal(const BYTE *in, size_t n, std::vector<BYTE> &out, const BYTE *aad = nullptr, size_t naad = 0);
bool dpapi_open(const BYTE *in, size_t n, std::vector<BYTE> &out, const BYTE *aad = nullptr, size_t naad = 0);

/* ---- messages (crypt_cmsg.cpp) ---- */
void *msg_decode(const BYTE *d, size_t n, bool want_signed, DWORD *err);   /* a decoded HCRYPTMSG, nullptr and *err on failure */
BOOL msg_get_param(void *h, DWORD type, DWORD index, void *buf, DWORD *len);
void msg_close(void *h);
bool msg_has_content(void *h);
/* CryptMsgOpenToEncode; length_only: for a size, signatures are placeholders of the longest one */
void *msg_open_encode(DWORD enc, DWORD flags, DWORD type, const void *info, const char *inner, bool length_only);   /* a decoded message carried its content (not detached) */

/* ---- hashes ---- */
const EVP_MD *md_of_oid(const char *oid);                       /* hash or signature algorithm OID -> digest */
const EVP_MD *md_of_algid(DWORD algid);

/* ---- Authenticode / Wintrust / SIP shared structures & helpers ---- */
struct GUID_ { DWORD a; WORD b, c; BYTE d[8]; };
static_assert(sizeof(GUID_) == 16, "GUID_ size");
inline bool guid_eq(const GUID_ &x, const GUID_ &y) { return memcmp(&x, &y, sizeof x) == 0; }
std::string guid_to_braced_upper(const GUID_ &g);

#pragma pack(push, 8)
struct PROV_CERT {
    DWORD cbStruct; const CERT_CONTEXT *pCert; BOOL fCommercial, fTrustedRoot, fSelfSigned, fTestCert;
    DWORD dwRevokedReason, dwConfidence, dwError; void *pTrustListContext; BOOL fTrustListSignerCert;
    void *pCtlContext; DWORD dwCtlError; BOOL fIsCyclic; void *pChainElement;
};
struct PROV_SGNR {
    DWORD cbStruct; FT sftVerifyAsOf; DWORD csCertChain; PROV_CERT *pasCertChain;
    DWORD dwSignerType; void *psSigner; DWORD dwError;
    DWORD csCounterSigners; PROV_SGNR *pasCounterSigners; const void *pChainContext;
};
struct PROV_PRIVDATA {
    DWORD cbStruct; GUID_ gProviderID; DWORD cbProvData; void *pvProvData;
};
struct PROV_DATA {
    DWORD cbStruct; void *pWintrustData; BOOL fOpenedFile; HWND hWndParent; GUID_ *pgActionID;
    ULONG_PTR hProv; DWORD dwError, dwRegSecuritySettings, dwRegPolicySettings; void *psPfns;
    DWORD cdwTrustStepErrors; DWORD *padwTrustStepErrors; DWORD chStores; void **pahStores;
    DWORD dwEncoding; void *hMsg; DWORD csSigners; PROV_SGNR *pasSigners;
    DWORD csProvPrivData; PROV_PRIVDATA *pasProvPrivData; DWORD dwSubjectChoice; void *pPDSip;
    char *pszUsageOID; BOOL fRecallWithState; FT sftSystemTime; char *pszCTLSignerUsageOID;
    DWORD dwProvFlags, dwFinalError; void *pRequestUsage; DWORD dwTrustPubSettings, dwUIStateFlags;
};
struct WINTRUST_FILE_INFO_ {
    DWORD cbStruct; const WCHAR *pcwszFilePath; HANDLE hFile; const GUID_ *pgKnownSubject;
};
struct WINTRUST_CATALOG_INFO_ {
    DWORD cbStruct; DWORD dwCatalogVersion; const WCHAR *pcwszCatalogFilePath; const WCHAR *pcwszMemberTag;
    const WCHAR *pcwszMemberFilePath; HANDLE hMemberFile; BYTE *pbCalculatedFileHash; DWORD cbCalculatedFileHash;
    const CTL_CONTEXT *pcCatalogContext; HANDLE hCatAdmin;
};
struct WINTRUST_DATA_ {
    DWORD cbStruct; void *pPolicyCallbackData, *pSIPClientData; DWORD dwUIChoice, fdwRevocationChecks, dwUnionChoice; void *pChoice;
    DWORD dwStateAction; HANDLE hWVTStateData; WCHAR *pwszURLReference; DWORD dwProvFlags, dwUIContext; void *pSignatureSettings;
};
#pragma pack(pop)

/* Named x509_type() structure IDs (matching wincrypt.h & crypt_asn1.cpp) */
constexpr int X509_AUTHORITY_KEY_ID_ID      = 9;
constexpr int X509_ALTERNATE_NAME_ID        = 12;
constexpr int X509_CERT_POLICIES_ID         = 16;
constexpr int X509_OCTET_STRING_ID          = 25;
constexpr int X509_AUTHORITY_KEY_ID2_ID     = 31;
constexpr int X509_AUTHORITY_INFO_ACCESS_ID = 32;
constexpr int PKCS_CTL_ID                   = 37;

/* Shared safe POSIX I/O, registry, and integer comparison helpers (crypt_msg.cpp) */
bool read_all_fd(int fd, std::vector<unsigned char> &out, size_t max_bytes);
bool write_file_atomic(const std::string &dst, const void *buf, size_t n, unsigned default_mode = 0644);
bool ensure_dir_unix_nofollow(const std::string &path, unsigned mode = 0755);
bool int_eq_blob(const BLOB &a, const BLOB &b);
bool name_eq_canon(const BLOB &a, const BLOB &b);
bool read_reg_wstr(HANDLE key, const WCHAR *val_name, WCHAR *buf, size_t cap_chars);

/* crypt_msg.cpp helpers shared with wintrust_cat.cpp and crypt_sip.cpp */
using Bytes = std::span<const unsigned char>;
/* A subject file mapped read-only, as Windows' SIPs map it: no heap copy, so a multi-GB file costs address
 * space instead of memory, and one the address space cannot hold (i386) is an error, not a bad_alloc abort.
 * With a `max` below the file's size only that head is mapped (file type sniffing). borrow(): a caller's blob. */
struct FileView : Bytes {
    uint64_t file_size = 0;   /* the whole file's size */
    FileView() = default;
    FileView(const FileView &) = delete;
    FileView &operator=(const FileView &) = delete;
    ~FileView();
    bool map_fd(int fd, size_t max = SIZE_MAX);
    void borrow(Bytes b) { static_cast<Bytes &>(*this) = b; file_size = b.size(); }
private:
    bool mapped_ = false;
};
bool map_file_w(const WCHAR *path, FileView &out, size_t max = SIZE_MAX);
bool map_handle(HANDLE h, FileView &out, size_t max = SIZE_MAX);   /* a file handle's file (any position) */
/* Streaming fd-backed regular-file source (no full-file copy, zero SIGBUS, ~64 KiB RAM for any PE size). */
struct SubjectFd {
    int fd = -1;
    uint64_t size = 0;
    SubjectFd() = default;
    SubjectFd(const SubjectFd &) = delete;
    SubjectFd &operator=(const SubjectFd &) = delete;
    ~SubjectFd();
    bool open_w(const WCHAR *path);
    bool open_unix(const char *path);
    bool open_handle(HANDLE h);
    void reset();
private:
    bool owns_fd_ = false;
    tt::Ref hold_;
};
bool is_pe_file(Bytes f);
bool is_pe_fd(int fd, uint64_t fsize);
bool pe_sec_dir_offset(Bytes f, size_t *pe_out, size_t *cks_out, size_t *dir_out);
bool pe_sec_dir_offset_fd(int fd, uint64_t fsize, uint64_t *pe_out, uint64_t *cks_out, uint64_t *dir_out);
bool is_cfb_file(Bytes f);
bool is_cab_file(Bytes f);
bool pe_signature(Bytes f, size_t *dir, uint32_t *off, uint32_t *len, std::vector<unsigned char> *sig);
bool pe_signature_fd(int fd, uint64_t fsize, uint64_t *dir, uint32_t *off, uint32_t *len, tt::TryBuf *sig);
bool pe_image_hash_any(Bytes f, const EVP_MD *md, std::vector<unsigned char> &out, bool require_sig = false);
bool pe_image_hash_fd(int fd, uint64_t fsize, const EVP_MD *md, std::vector<unsigned char> &out, bool require_sig = false);
bool raw_file_hash_fd(int fd, uint64_t fsize, const EVP_MD *md, std::vector<unsigned char> &out);
bool cfb_signature(Bytes f, std::vector<unsigned char> *sig);
bool cfb_image_hash(Bytes f, const EVP_MD *md, std::vector<unsigned char> &out);
bool cab_signature(Bytes f, uint32_t *pos, std::vector<unsigned char> *sig);
bool cab_image_hash(Bytes f, const EVP_MD *md, std::vector<unsigned char> &out);
bool file_signature(Bytes f, std::vector<unsigned char> *sig);
bool file_image_hash(Bytes f, const EVP_MD *md, std::vector<unsigned char> &out);
std::vector<unsigned char> file_hash_auth(Bytes f, const EVP_MD *md);
std::vector<unsigned char> file_hash_auth_fd(int fd, uint64_t fsize, const EVP_MD *md);
bool indirect_digest_der(const std::vector<unsigned char> &der, const EVP_MD **md, std::vector<unsigned char> &dig);
bool is_catalog_bytes(Bytes f);
bool catalog_has_hash(const std::vector<unsigned char> &cat_bytes, const BYTE *hash, DWORD hash_len);
bool catalog_match_member(Bytes cat_bytes, const WCHAR *member_tag,
                          const BYTE *calc_hash, DWORD calc_hash_len,
                          const Bytes *member_file);

} // namespace cr
