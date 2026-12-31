/* crypt_cmsg_internal.h: declarations shared by the crypt_cmsg*.cpp files (CryptMsg*, see crypt_cmsg.cpp) */
#pragma once

#include "crypt_int.h"
#include "util/unwind_lock.h"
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
namespace tt_cmsg {
using bytes = std::vector<BYTE>;

constexpr DWORD M_DATA = 1, M_SIGNED = 2, M_ENVELOPED = 3, M_HASHED = 5;
constexpr DWORD F_BARE = 1, F_DETACHED = 4, F_CMS_ENCAP = 0x40, F_RELEASE = 0x8000;
constexpr DWORD INDEFINITE = 0xFFFFFFFF, NCRYPT_SPEC = 0xFFFFFFFF;
constexpr DWORD E_MSG_ERROR = 0x80091001, E_UNKNOWN_ALGO = 0x80091002, E_INVALID_MSG_TYPE = 0x80091004,
                E_AUTH_ATTR_MISSING = 0x80091006, E_HASH_VALUE = 0x80091007, E_INVALID_INDEX = 0x80091008,
                E_ALREADY_DECRYPTED = 0x80091009, E_NOT_DECRYPTED = 0x8009100A, E_RECIPIENT_NOT_FOUND = 0x8009100B,
                E_CONTROL_TYPE = 0x8009100C, E_SIGNER_NOT_FOUND = 0x8009100E, E_ATTRIBUTES_MISSING = 0x8009100F,
                E_STREAM_NOT_READY = 0x80091010, E_STREAM_INSUFFICIENT = 0x80091011, E_NO_TRUSTED_SIGNER = 0x8009202B,
                STATUS_ACCESS_VIOLATION_ = 0xC0000005, NTE_BAD_HASH_STATE_ = 0x8009000C, E_UNEXPECTED_ENCODING = 0x80091005,
                ERROR_INVALID_DATA_ = 13;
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

struct api_lit_ {
    const char *p;
    template <size_t N> consteval api_lit_(const char (&s)[N]) : p(s) {}
};
struct api_slot_ { void *fn; const char *dll; const char *name; uint8_t state; };
inline WINAPI __attribute__((noinline, cold)) void *api_slot_slow_(api_slot_ *s, const char *dll, const char *name)
{
    void *tmp = nullptr;
    void *f = tt_builtin_lookup_slot(&tmp, dll, name);
    if (f && __atomic_load_n(&s->state, __ATOMIC_RELAXED) == 0) {
        uint8_t exp = 0;
        if (__atomic_compare_exchange_n(&s->state, &exp, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            s->dll = dll; s->name = name; s->fn = f;
            __atomic_store_n(&s->state, 2, __ATOMIC_RELEASE);
        }
    }
    return f;
}
template <class T, class Tag = decltype([] {})>
__attribute__((always_inline)) static inline T api(api_lit_ dll, api_lit_ fn)
{
    static api_slot_ slot_ = {};
    if (__builtin_expect(__atomic_load_n(&slot_.state, __ATOMIC_ACQUIRE) == 2 &&
                         slot_.dll == dll.p && slot_.name == fn.p, 1))
        return (T)slot_.fn;
    return (T)api_slot_slow_(&slot_, dll.p, fn.p);
}

struct algid_t { std::string oid; bytes par; };   /* par: the parameters' DER, empty when absent */
struct attr_t { std::string oid; std::vector<bytes> vals; };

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
struct content_cipher {
    std::string oid; const char *name = nullptr; size_t keylen = 0, ivlen = 0; int rc2_bits = 0;
};
struct signer_t {
    DWORD version = 1, id_choice = 1;   /* CERT_ID_ISSUER_SERIAL_NUMBER / CERT_ID_KEY_IDENTIFIER */
    bytes issuer, serial, keyid;        /* serial little-endian */
    algid_t hash, enc;
    std::vector<attr_t> auth, unauth;
    bytes auth_raw;                     /* decoded: the [0] authenticatedAttributes element as it came (what was signed) */
    bytes unauth_raw;                   /* decoded: the [1] element as it came */
    bool unauth_dirty = false;          /* true after unauth attr add/del/countersign */
    bytes sig;
    /* encoding */
    ULONG_PTR prov = 0; DWORD spec = 0;
    hasher *h = nullptr;
};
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

enum role : BYTE {
    R_TOP, R_CI, R_CI_X, R_OCTETS, R_PRIM,          /* ContentInfo, its [0], constructed / primitive content octets */
    R_SD, R_ENCAP, R_ENCAP_X,                        /* SignedData */
    R_ED, R_ECI, R_ECONT, R_EPRIM,                   /* EnvelopedData, EncryptedContentInfo, encrypted octets */
    R_DD, R_DCI, R_DCI_X,                            /* DigestedData */
};
/* scan: how far an indefinite-length child being captured whole was found complete (its children), so the next
 * update resumes there instead of re-parsing it from its start (quadratic for a large message fed in pieces) */
struct frame { role r; bool indef; size_t left; unsigned index; size_t scan = 0; };

enum state_t { S_INIT, S_UPDATED, S_DATA_FINAL, S_FINAL };

struct msg_t {
    DWORD magic = 0x4D534732; LONG refs = 1, handles = 1;
    bool encode = false, streamed = false, length_only = false; DWORD flags = 0, type = 0, open_type = 0; state_t st = S_INIT;
    STREAM_INFO_ si{};
    ULONG_PTR release_prov = 0;   /* CMSG_CRYPT_RELEASE_CONTEXT_FLAG: released at close */
    std::vector<ULONG_PTR> release_provs;

    /* common */
    std::string inner;             /* inner content type */
    bytes content;                 /* the (decoded / to be encoded) content */
    bool header_out = false;       /* streamed encoding: header written */
    bool definite_out = false;     /* streamed encoding: DER lengths from cbContent, no end-of-contents */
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
    bool bad_oid = false;          /* ContentInfo of an unknown type: failed once its content is seen (Windows order) */
    bool updating = false;         /* in CryptMsgUpdate: pfnStreamOutput may not feed the message again */
    bool raised = false;           /* pfnStreamOutput raised in this update */
    /* one CryptMsg* call at a time; fiber-keyed recursive: pfnStreamOutput may call back with the message */
    tt::CallMutex lock;

    ~msg_t()
    {
        for (auto &s : signers) delete s.h;
        for (auto &d : digests) delete d.second;
        if (cx) EVP_CIPHER_CTX_free(cx);
        OPENSSL_cleanse(ce_key.data(), ce_key.size());
        OPENSSL_cleanse(pending_key.data(), pending_key.size());
    }
};

/* defined in one crypt_cmsg*.cpp file and used by the others */
bytes algid_der(const algid_t &a);   /* AlgorithmIdentifier, NULL parameters when there are none */
bool msg_register(msg_t *m);
msg_t *msg_get(void *h);
void msg_put(msg_t *m);
void *msg_dup(void *h);
void msg_close_handle(void *h);
/* a reference; dropped too when the program's stream callback jumps out of the call (longjmp) */
struct msg_ref {
    struct held { msg_t *p; ~held() { msg_put(p); } } h;
    tt_unwind_entry on_unwind;
    __attribute__((always_inline)) explicit msg_ref(msg_t *m = nullptr) : h{ m }, on_unwind(m, [](void *p) { if (!tt_unwind_ending) msg_put((msg_t *)p); }) {}
    msg_ref(const msg_ref &) = delete;
    msg_ref &operator=(const msg_ref &) = delete;
    msg_t *operator->() const { return h.p; }
    explicit operator bool() const { return h.p != nullptr; }
    msg_t *get() const { return h.p; }
};
bytes attrs_der(const std::vector<attr_t> &attrs, BYTE tag);
bytes auth_attrs_hash(const signer_t &s, const EVP_MD *md);
int ber_header(const BYTE *p, size_t n, BYTE *tag, size_t *hl, size_t *len, bool *indef, DWORD *err);
bool cipher_end(EVP_CIPHER_CTX *x, bytes &out);
bool cipher_of(const algid_t &a, content_cipher &c, bytes *iv, DWORD *err);
bool cipher_run(EVP_CIPHER_CTX *x, const BYTE *d, size_t n, bytes &out);
EVP_CIPHER_CTX *cipher_start(const content_cipher &c, const bytes &key, const bytes &iv, bool enc, DWORD *err);
bool content_end(msg_t *m);
bool content_in(msg_t *m, const BYTE *d, size_t n);
bytes content_info(const char *oid, const bytes &bare);
bytes data_bare(msg_t *m);
bool emit(msg_t *m, const BYTE *d, size_t n, bool final);
bool emit(msg_t *m, const bytes &b, bool final = false);
bool encode_update(msg_t *m, const BYTE *d, DWORD n, BOOL final);
bytes enveloped_bare(msg_t *m);
bytes hashed_bare(msg_t *m);
const EVP_MD *hash_md(const std::string &oid);   /* MD5 and the SHA family: OpenSSL's default provider */
bytes keyid_name(const bytes &keyid);
bool key_transport(EVP_PKEY *k, const algid_t &alg, bool enc, const bytes &in, bytes &out, DWORD *err);
bool make_signer(const SIGNER_ENCODE_INFO_ &e, signer_t &s, DWORD *err);
bytes octets_der(const BYTE *d, size_t n);
bytes oid_der(const std::string &oid);   /* an empty OID encodes as 06 00 (as Windows does before the first update) */
bool oid_ok(const char *oid);
void *open_encode(DWORD enc, DWORD flags, DWORD type, const void *info, const char *inner, void *stream, bool length_only);
bool pkey_sign(EVP_PKEY *k, const EVP_MD *md, const bytes &digest, bytes &sig);
bool pkey_verify(EVP_PKEY *k, const EVP_MD *md, const bytes &digest, const bytes &sig);
EVP_PKEY *private_key(ULONG_PTR h, DWORD spec, DWORD def_spec);
bool read_attrs(const tlv &t, std::vector<attr_t> &out, DWORD *err);   /* SET OF Attribute (any tag) */
bool read_signer(const tlv &t, signer_t &s, DWORD *err);
bytes recipient_der(const recipient_t &r);   /* key transport (the encoder makes no others) */
bool same_serial(const BYTE *a, DWORD na, const BYTE *b, DWORD nb);   /* little-endian, ignoring high zero bytes */
bytes set_of(std::vector<bytes> items, BYTE tag = 0x31);   /* DER SET OF: the encodings in ascending order */
bytes signed_bare(msg_t *m, bool decoded);
DWORD signed_version(msg_t *m);
bytes signer_der(const signer_t &s);
bool sign_signer(msg_t *m, signer_t &s, bool counter = false);
WINAPI BOOL tt_CryptMsgClose(void *h);
WINAPI void *tt_CryptMsgDuplicate(void *h);
WINAPI void *tt_CryptMsgOpenToDecode(DWORD enc, DWORD flags, DWORD type, ULONG_PTR prov, void *recipient, void *stream);
WINAPI void *tt_CryptMsgOpenToEncode(DWORD enc, DWORD flags, DWORD type, const void *info, const char *inner, void *stream);
WINAPI BOOL tt_CryptMsgUpdate(void *h, const BYTE *d, DWORD n, BOOL final);
bool walk(msg_t *m, bool final);
} // namespace tt_cmsg
using namespace tt_cmsg;
