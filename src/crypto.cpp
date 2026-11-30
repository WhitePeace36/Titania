/*
 * Cryptography on the host's OpenSSL libcrypto:
 *   advapi32 CryptoAPI  CryptAcquireContext, hashes (MD5, SHA-1, SHA-2), HMAC, random, session keys
 *                       (CryptDeriveKey/GenKey/ImportKey: RC4, DES, 3DES, AES; CryptEncrypt/Decrypt)
 *   bcrypt (CNG)        hash and HMAC providers, AES (CBC, ECB, GCM), PBKDF2; ECDH/ECDSA (P-256/384/521)
 *                       and RSA key pairs, blobs, secret agreement + KDFs, signatures, RSA encryption
 *   crypt32             certificate stores (ROOT/AuthRoot = the host's CA bundle), contexts with a
 *                       filled CERT_INFO, properties, names, find, chain building and SSL policy
 *                       through OpenSSL's verifier, base64/hex strings, DPAPI
 *   ncrypt, wintrust    honest failures (no key storage providers, no Authenticode)
 * DPAPI blobs are AES-256-GCM with a per-prefix key in $PREFIX/dpapi.key.
 */
#include "titania.h"
#include "com.h"
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#include <openssl/bn.h>
#include <openssl/pkcs7.h>
#include <openssl/ec.h>
#include <openssl/rsa.h>
#include <openssl/kdf.h>
#include <openssl/param_build.h>
#include <openssl/provider.h>
#include <wctype.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <time.h>
#include <string>
#include <vector>
#include <algorithm>
#include <deque>
#include <memory>

namespace {

int asn1_len(const ASN1_STRING *a)
{
#if OPENSSL_VERSION_NUMBER >= 0x40100000L
    return (int)ASN1_STRING_get_length(a);
#else
    return ASN1_STRING_length(a);
#endif
}
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
int check_host(X509 *x, const std::string &host) { return X509_check_host(x, host.c_str(), host.size(), 0, NULL); }
#pragma GCC diagnostic pop

typedef LONG NTSTATUS_;
constexpr NTSTATUS_ ST_OK = 0, ST_INVALID_HANDLE = (NTSTATUS_)0xC0000008, ST_INVALID_PARAMETER = (NTSTATUS_)0xC000000D,
    ST_NO_MEMORY = (NTSTATUS_)0xC0000017, ST_BUFFER_TOO_SMALL = (NTSTATUS_)0xC0000023, ST_NOT_SUPPORTED = (NTSTATUS_)0xC00000BB,
    ST_NOT_FOUND = (NTSTATUS_)0xC0000225, ST_INVALID_BUFFER_SIZE = (NTSTATUS_)0xC0000206, ST_AUTH_TAG_MISMATCH = (NTSTATUS_)0xC000A002;
constexpr HRESULT NTE_BAD_HASH = (HRESULT)0x80090002, NTE_BAD_KEY = (HRESULT)0x80090003, NTE_BAD_ALGID = (HRESULT)0x80090008,
    NTE_BAD_FLAGS = (HRESULT)0x80090009, NTE_BAD_TYPE = (HRESULT)0x8009000A, NTE_NOT_SUPPORTED = (HRESULT)0x80090029,
    NTE_BAD_UID = (HRESULT)0x80090001, CRYPT_E_NOT_FOUND = (HRESULT)0x80092004, CRYPT_E_EXISTS = (HRESULT)0x80092005,
    CRYPT_E_NO_MATCH = (HRESULT)0x80092009, CRYPT_E_ASN1_BADTAG = (HRESULT)0x8009310B, TRUST_E_NOSIGNATURE = (HRESULT)0x800B0100,
    CRYPT_E_BAD_ENCODE = (HRESULT)0x80092002;

std::string wstr8(const WCHAR *w) { if (!w) return ""; char *u = tt_w2u(w, -1); std::string s(u); free(u); return s; }
bool wieq(const WCHAR *w, const char *a) { if (!w) return false; for (; *w && *a; w++, a++) if (towlower(*w) != (WCHAR)tolower((unsigned char)*a)) return false; return !*w && !*a; }

const EVP_MD *md_by_name(const std::string &n)
{
    if (n == "MD5") return EVP_md5();
    if (n == "SHA1") return EVP_sha1();
    if (n == "SHA256") return EVP_sha256();
    if (n == "SHA384") return EVP_sha384();
    if (n == "SHA512") return EVP_sha512();
    return NULL;
}
const EVP_MD *md_by_algid(DWORD a, std::string *name)
{
    switch (a) {
    case 0x8003: if (name) *name = "MD5"; return EVP_md5();
    case 0x8004: if (name) *name = "SHA1"; return EVP_sha1();
    case 0x800c: if (name) *name = "SHA256"; return EVP_sha256();
    case 0x800d: if (name) *name = "SHA384"; return EVP_sha384();
    case 0x800e: if (name) *name = "SHA512"; return EVP_sha512();
    default: return NULL;
    }
}

/* a hash or HMAC in progress */
struct hasher {
    EVP_MD_CTX *md = nullptr; EVP_MAC_CTX *mac = nullptr; const EVP_MD *type = nullptr;
    bool done = false; unsigned char value[EVP_MAX_MD_SIZE]; unsigned vlen = 0;
    ~hasher() { if (md) EVP_MD_CTX_free(md); if (mac) EVP_MAC_CTX_free(mac); }
    bool init(const EVP_MD *t, const void *key, size_t klen, bool hmac)
    {
        type = t;
        if (!hmac) { md = EVP_MD_CTX_new(); return md && EVP_DigestInit_ex(md, t, NULL); }
        EVP_MAC *m = EVP_MAC_fetch(NULL, "HMAC", NULL);
        if (!m) return false;
        mac = EVP_MAC_CTX_new(m); EVP_MAC_free(m);
        OSSL_PARAM p[2] = { OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, (char *)EVP_MD_get0_name(t), 0), OSSL_PARAM_construct_end() };
        static const unsigned char empty = 0;
        return mac && EVP_MAC_init(mac, klen ? (const unsigned char *)key : &empty, klen, p);
    }
    bool update(const void *d, size_t n) { if (done) return false; return md ? EVP_DigestUpdate(md, d, n) : EVP_MAC_update(mac, (const unsigned char *)d, n); }
    bool finish()
    {
        if (done) return true;
        if (md) { if (!EVP_DigestFinal_ex(md, value, &vlen)) return false; }
        else { size_t l = 0; if (!EVP_MAC_final(mac, value, &l, sizeof value)) return false; vlen = (unsigned)l; }
        done = true;
        return true;
    }
    unsigned size() const { return (unsigned)EVP_MD_get_size(type); }
    hasher *clone() const
    {
        hasher *h = new hasher(); h->type = type; h->done = done; memcpy(h->value, value, sizeof value); h->vlen = vlen;
        if (md) { h->md = EVP_MD_CTX_new(); EVP_MD_CTX_copy_ex(h->md, md); }
        if (mac) h->mac = EVP_MAC_CTX_dup(mac);
        return h;
    }
};

} // namespace

/* ================================================================== CNG (bcrypt) */

namespace {
enum { AK_NONE, AK_ECDH, AK_ECDSA, AK_RSA };
struct cng_alg { DWORD magic = 0x414c4748; std::string name; const EVP_MD *md = nullptr; bool hmac = false, aes = false, rng = false, pbkdf2 = false; std::string mode = "ChainingModeCBC";
                 int asym = AK_NONE, curve = 0; bool generic = false;   /* ECDH/ECDSA/RSA; curve = 256/384/521 bits (generic ECDH/ECDSA: BCRYPT_ECC_CURVE_NAME) */ };
struct cng_hash { DWORD magic = 0x48415348; hasher h; };
struct cng_key { DWORD magic = 0x4b455920; cng_alg *alg; std::vector<unsigned char> key; std::string mode; };
cng_alg *as_alg(void *h) { cng_alg *a = (cng_alg *)h; return a && a->magic == 0x414c4748 ? a : nullptr; }
cng_hash *as_hash(void *h) { cng_hash *a = (cng_hash *)h; return a && a->magic == 0x48415348 ? a : nullptr; }
cng_key *as_key(void *h) { cng_key *a = (cng_key *)h; return a && a->magic == 0x4b455920 ? a : nullptr; }
NTSTATUS_ put_dword(DWORD v, BYTE *out, ULONG cb, ULONG *res) { if (res) *res = 4; if (!out) return ST_OK; if (cb < 4) return ST_BUFFER_TOO_SMALL; memcpy(out, &v, 4); return ST_OK; }
NTSTATUS_ put_wstr(const char *s, BYTE *out, ULONG cb, ULONG *res)
{
    ULONG n = (ULONG)(strlen(s) + 1) * 2;
    if (res) *res = n;
    if (!out) return ST_OK;
    if (cb < n) return ST_BUFFER_TOO_SMALL;
    for (ULONG i = 0; i < n / 2; i++) ((WCHAR *)out)[i] = (WCHAR)s[i];
    return ST_OK;
}
const EVP_CIPHER *aes_cipher(const std::string &mode, size_t keylen)
{
    bool cbc = mode == "ChainingModeCBC", ecb = mode == "ChainingModeECB", gcm = mode == "ChainingModeGCM";
    switch (keylen) {
    case 16: return cbc ? EVP_aes_128_cbc() : ecb ? EVP_aes_128_ecb() : gcm ? EVP_aes_128_gcm() : NULL;
    case 24: return cbc ? EVP_aes_192_cbc() : ecb ? EVP_aes_192_ecb() : gcm ? EVP_aes_192_gcm() : NULL;
    case 32: return cbc ? EVP_aes_256_cbc() : ecb ? EVP_aes_256_ecb() : gcm ? EVP_aes_256_gcm() : NULL;
    default: return NULL;
    }
}
/* BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO (x64) */
struct auth_info { ULONG cbSize, dwInfoVersion; BYTE *pbNonce; ULONG cbNonce; BYTE *pbAuthData; ULONG cbAuthData; BYTE *pbTag; ULONG cbTag;
                   BYTE *pbMacContext; ULONG cbMacContext, cbAAD; ULONGLONG cbData; ULONG dwFlags; };
TT_ASSERT64(sizeof(auth_info) == 88, "BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO");
NTSTATUS_ aes_crypt(cng_key *k, bool enc, BYTE *in, ULONG cbin, void *pad, BYTE *iv, ULONG cbiv, BYTE *out, ULONG cbout, ULONG *res, ULONG flags)
{
    const EVP_CIPHER *c = aes_cipher(k->mode, k->key.size());
    if (!c) return ST_NOT_SUPPORTED;
    bool gcm = k->mode == "ChainingModeGCM", padding = (flags & 1) && !gcm;   /* BCRYPT_BLOCK_PADDING */
    ULONG need = enc && padding ? (cbin / 16 + 1) * 16 : cbin;
    if (!enc && padding && (cbin % 16)) return ST_INVALID_BUFFER_SIZE;
    if (!padding && !gcm && (cbin % 16)) return ST_INVALID_BUFFER_SIZE;
    if (!out) { if (res) *res = need; return ST_OK; }
    if (cbout < (enc ? need : (padding ? cbin - 1 : cbin)) && !(padding && !enc)) return ST_BUFFER_TOO_SMALL;
    auth_info *ai = (auth_info *)pad;
    if (gcm && (!ai || !ai->pbNonce || !ai->pbTag)) return ST_INVALID_PARAMETER;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int ok = EVP_CipherInit_ex(ctx, c, NULL, NULL, NULL, enc);
    if (gcm) ok = ok && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)ai->cbNonce, NULL);
    ok = ok && EVP_CipherInit_ex(ctx, NULL, NULL, k->key.data(), gcm ? ai->pbNonce : (iv && cbiv >= 16 ? iv : NULL), enc);
    EVP_CIPHER_CTX_set_padding(ctx, padding);
    int l1 = 0, l2 = 0;
    if (gcm && ai->pbAuthData && ai->cbAuthData) { int t; ok = ok && EVP_CipherUpdate(ctx, NULL, &t, ai->pbAuthData, (int)ai->cbAuthData); }
    if (gcm && !enc) ok = ok && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, (int)ai->cbTag, ai->pbTag);
    std::vector<unsigned char> tmp(cbin + 32);
    ok = ok && EVP_CipherUpdate(ctx, tmp.data(), &l1, in, (int)cbin);
    int fin = ok ? EVP_CipherFinal_ex(ctx, tmp.data() + l1, &l2) : 0;
    if (ok && gcm && enc) EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, (int)ai->cbTag, ai->pbTag);
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) return ST_INVALID_PARAMETER;
    if (!fin) return gcm ? ST_AUTH_TAG_MISMATCH : ST_INVALID_PARAMETER;
    ULONG total = (ULONG)(l1 + l2);
    if (total > cbout) return ST_BUFFER_TOO_SMALL;
    memcpy(out, tmp.data(), total);
    if (res) *res = total;
    /* CBC chains through the IV buffer, as Windows does */
    if (iv && cbiv >= 16 && k->mode == "ChainingModeCBC" && total >= 16) memcpy(iv, enc ? out + total - 16 : in + cbin - 16, 16);
    return ST_OK;
}

/* ---- asymmetric keys: ECDH, ECDSA (P-256/384/521) and RSA */
constexpr NTSTATUS_ ST_INVALID_SIGNATURE = (NTSTATUS_)0xC000A000;
constexpr ULONG ECDH_PUB_GENERIC = 0x504B4345, ECDH_PRIV_GENERIC = 0x564B4345, ECDSA_PUB_GENERIC = 0x50444345, ECDSA_PRIV_GENERIC = 0x56444345;
constexpr ULONG RSA_PUB_MAGIC = 0x31415352, RSA_PRIV_MAGIC = 0x32415352, RSA_FULL_MAGIC = 0x33415352;

struct cng_akey {
    DWORD magic = 0x414b4559;
    std::string alg;                           /* the provider's name (AlgorithmName) */
    int kind = AK_NONE, bits = 0;              /* bits: curve size or RSA modulus size */
    bool generic = false, finalized = false, priv = false;
    EVP_PKEY *pk = nullptr;
    ~cng_akey() { if (pk) EVP_PKEY_free(pk); }
};
struct cng_secret { DWORD magic = 0x53435254; std::vector<unsigned char> z; ~cng_secret() { OPENSSL_cleanse(z.data(), z.size()); } };
cng_akey *as_akey(void *h) { cng_akey *a = (cng_akey *)h; return a && a->magic == 0x414b4559 ? a : nullptr; }
cng_secret *as_secret(void *h) { cng_secret *a = (cng_secret *)h; return a && a->magic == 0x53435254 ? a : nullptr; }

bool asym_alg_init(cng_alg *a, const std::string &n)
{
    static const struct { const char *name; int kind, curve; } t[] = {
        { "ECDH_P256", AK_ECDH, 256 }, { "ECDH_P384", AK_ECDH, 384 }, { "ECDH_P521", AK_ECDH, 521 }, { "ECDH", AK_ECDH, 0 },
        { "ECDSA_P256", AK_ECDSA, 256 }, { "ECDSA_P384", AK_ECDSA, 384 }, { "ECDSA_P521", AK_ECDSA, 521 }, { "ECDSA", AK_ECDSA, 0 },
        { "RSA", AK_RSA, 0 }, { "RSA_SIGN", AK_RSA, 0 } };
    for (auto &e : t)
        if (n == e.name) { a->asym = e.kind; a->curve = e.curve; a->generic = e.kind != AK_RSA && !e.curve; return true; }
    return false;
}
const char *ec_group(int bits) { return bits == 256 ? "prime256v1" : bits == 384 ? "secp384r1" : bits == 521 ? "secp521r1" : nullptr; }
int ec_nid(int bits) { return bits == 256 ? NID_X9_62_prime256v1 : bits == 384 ? NID_secp384r1 : NID_secp521r1; }
const char *ec_curve_name(int bits) { return bits == 256 ? "nistP256" : bits == 384 ? "nistP384" : "nistP521"; }
int curve_from_name(const WCHAR *w)
{
    static const struct { const char *n; int bits; } t[] = { { "nistP256", 256 }, { "secP256r1", 256 }, { "nistP384", 384 }, { "secP384r1", 384 },
                                                           { "nistP521", 521 }, { "secP521r1", 521 } };
    for (auto &e : t) if (wieq(w, e.n)) return e.bits;
    return 0;
}
unsigned ec_bytes(int bits) { return (unsigned)(bits + 7) / 8; }
/* the BCRYPT_ECCKEY_BLOB magic for a key kind, curve and part */
ULONG ecc_magic(int kind, int bits, bool priv, bool generic)
{
    if (generic) return kind == AK_ECDH ? (priv ? ECDH_PRIV_GENERIC : ECDH_PUB_GENERIC) : (priv ? ECDSA_PRIV_GENERIC : ECDSA_PUB_GENERIC);
    ULONG n = bits == 256 ? 1 : bits == 384 ? 3 : 5;
    if (priv) n++;
    return (kind == AK_ECDH ? 0x004B4345u : 0x00534345u) | ((ULONG)('0' + n) << 24);   /* "ECK1".."ECK6", "ECS1".."ECS6" */
}

struct bn_guard { BIGNUM *b = nullptr; ~bn_guard() { BN_clear_free(b); } };
/* an EC key from big-endian coordinates (and the private scalar); the public point of a private
 * key comes from the scalar, and must match the given one unless validation is off */
EVP_PKEY *ec_from(int bits, const BYTE *x, const BYTE *y, const BYTE *d, bool validate)
{
    unsigned cb = ec_bytes(bits);
    std::vector<unsigned char> pub(1 + 2 * cb); pub[0] = 4;
    memcpy(&pub[1], x, cb); memcpy(&pub[1 + cb], y, cb);
    bn_guard bd;
    if (d) {
        bd.b = BN_bin2bn(d, (int)cb, NULL);
        EC_GROUP *g = EC_GROUP_new_by_curve_name(ec_nid(bits));
        EC_POINT *p = g ? EC_POINT_new(g) : NULL;
        std::vector<unsigned char> calc(pub.size());
        bool ok = p && !BN_is_zero(bd.b) && BN_cmp(bd.b, EC_GROUP_get0_order(g)) < 0 && EC_POINT_mul(g, p, bd.b, NULL, NULL, NULL) &&
                  EC_POINT_point2oct(g, p, POINT_CONVERSION_UNCOMPRESSED, calc.data(), calc.size(), NULL) == calc.size();
        EC_POINT_free(p); EC_GROUP_free(g);
        if (!ok) return nullptr;
        if (validate && memcmp(calc.data(), pub.data(), pub.size())) return nullptr;
        pub = calc;
    }
    OSSL_PARAM_BLD *b = OSSL_PARAM_BLD_new();
    if (!b) return nullptr;
    OSSL_PARAM_BLD_push_utf8_string(b, OSSL_PKEY_PARAM_GROUP_NAME, ec_group(bits), 0);
    OSSL_PARAM_BLD_push_octet_string(b, OSSL_PKEY_PARAM_PUB_KEY, pub.data(), pub.size());
    if (d) OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_PRIV_KEY, bd.b);
    OSSL_PARAM *prm = OSSL_PARAM_BLD_to_param(b);
    OSSL_PARAM_BLD_free(b);
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    EVP_PKEY *pk = NULL;
    if (c && prm && EVP_PKEY_fromdata_init(c) > 0) EVP_PKEY_fromdata(c, &pk, d ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, prm);
    EVP_PKEY_CTX_free(c); OSSL_PARAM_free(prm);
    if (pk && !d) {   /* the point must be on the curve */
        EVP_PKEY_CTX *v = EVP_PKEY_CTX_new_from_pkey(NULL, pk, NULL);
        bool ok = v && EVP_PKEY_public_check(v) == 1;
        EVP_PKEY_CTX_free(v);
        if (!ok) { EVP_PKEY_free(pk); pk = nullptr; }
    }
    return pk;
}
bool bn_out(EVP_PKEY *pk, const char *name, BYTE *out, unsigned cb)
{
    BIGNUM *b = NULL;
    if (!EVP_PKEY_get_bn_param(pk, name, &b)) return false;
    bool ok = BN_bn2binpad(b, out, (int)cb) == (int)cb;
    BN_clear_free(b);
    return ok;
}
unsigned bn_size(EVP_PKEY *pk, const char *name)
{
    BIGNUM *b = NULL;
    if (!EVP_PKEY_get_bn_param(pk, name, &b)) return 0;
    unsigned n = (unsigned)BN_num_bytes(b);
    BN_clear_free(b);
    return n;
}
/* RSA: n, e and optionally the primes (the private exponent and CRT values follow from them) */
EVP_PKEY *rsa_from(const BYTE *e, ULONG ce, const BYTE *n, ULONG cn, const BYTE *p, ULONG cp, const BYTE *q, ULONG cq)
{
    bn_guard N, E, P, Q, D, DP, DQ, QI;
    N.b = BN_bin2bn(n, (int)cn, NULL); E.b = BN_bin2bn(e, (int)ce, NULL);
    if (!N.b || !E.b || BN_is_zero(N.b) || BN_is_zero(E.b)) return nullptr;
    BN_CTX *ctx = BN_CTX_new();
    if (p) {
        P.b = BN_bin2bn(p, (int)cp, NULL); Q.b = BN_bin2bn(q, (int)cq, NULL);
        BIGNUM *p1 = BN_new(), *q1 = BN_new(), *phi = BN_new(), *t = BN_new();
        D.b = BN_new(); DP.b = BN_new(); DQ.b = BN_new(); QI.b = BN_new();
        bool ok = BN_mul(t, P.b, Q.b, ctx) && !BN_cmp(t, N.b) &&
                  BN_sub(p1, P.b, BN_value_one()) && BN_sub(q1, Q.b, BN_value_one()) && BN_mul(phi, p1, q1, ctx) &&
                  BN_mod_inverse(D.b, E.b, phi, ctx) && BN_mod(DP.b, D.b, p1, ctx) && BN_mod(DQ.b, D.b, q1, ctx) &&
                  BN_mod_inverse(QI.b, Q.b, P.b, ctx);
        BN_free(p1); BN_free(q1); BN_clear_free(phi); BN_free(t);
        if (!ok) { BN_CTX_free(ctx); return nullptr; }
    }
    BN_CTX_free(ctx);
    OSSL_PARAM_BLD *b = OSSL_PARAM_BLD_new();
    if (!b) return nullptr;
    OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_RSA_N, N.b);
    OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_RSA_E, E.b);
    if (p) {
        OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_RSA_D, D.b);
        OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_RSA_FACTOR1, P.b); OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_RSA_FACTOR2, Q.b);
        OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_RSA_EXPONENT1, DP.b); OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_RSA_EXPONENT2, DQ.b);
        OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_RSA_COEFFICIENT1, QI.b);
    }
    OSSL_PARAM *prm = OSSL_PARAM_BLD_to_param(b);
    OSSL_PARAM_BLD_free(b);
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
    EVP_PKEY *pk = NULL;
    if (c && prm && EVP_PKEY_fromdata_init(c) > 0) EVP_PKEY_fromdata(c, &pk, p ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, prm);
    EVP_PKEY_CTX_free(c); OSSL_PARAM_free(prm);
    return pk;
}

/* BCryptBufferDesc / BCryptBuffer */
struct bc_buffer { ULONG cbBuffer, BufferType; void *pvBuffer; };
struct bc_buffer_desc { ULONG ulVersion, cBuffers; bc_buffer *pBuffers; };
struct kdf_params {
    std::string hash; bool hmac_key_set = false; ULONG proto = 0x0301;
    std::vector<unsigned char> prepend, append, hmac_key, label, seed, other;
};
/* KDF_* buffer types */
enum { KDF_HASH_ALGORITHM = 0, KDF_SECRET_PREPEND, KDF_SECRET_APPEND, KDF_HMAC_KEY, KDF_TLS_PRF_LABEL, KDF_TLS_PRF_SEED, KDF_SECRET_HANDLE,
       KDF_TLS_PRF_PROTOCOL, KDF_ALGORITHMID, KDF_PARTYUINFO, KDF_PARTYVINFO, KDF_SUPPPUBINFO, KDF_SUPPPRIVINFO };
NTSTATUS_ kdf_parse(const bc_buffer_desc *d, kdf_params *k)
{
    if (!d) return ST_OK;
    if (d->cBuffers && !d->pBuffers) return ST_INVALID_PARAMETER;
    std::vector<unsigned char> ids[5];   /* SP 800-56A OtherInfo: AlgorithmID, PartyUInfo, PartyVInfo, SuppPubInfo, SuppPrivInfo */
    for (ULONG i = 0; i < d->cBuffers; i++) {
        const bc_buffer &b = d->pBuffers[i];
        const unsigned char *p = (const unsigned char *)b.pvBuffer;
        if (b.cbBuffer && !p) return ST_INVALID_PARAMETER;
        auto add = [&](std::vector<unsigned char> &v) { v.insert(v.end(), p, p + b.cbBuffer); };
        switch (b.BufferType) {
        case KDF_HASH_ALGORITHM: k->hash = wstr8((const WCHAR *)p); for (auto &c : k->hash) c = (char)toupper((unsigned char)c); break;
        case KDF_SECRET_PREPEND: add(k->prepend); break;
        case KDF_SECRET_APPEND: add(k->append); break;
        case KDF_HMAC_KEY: add(k->hmac_key); k->hmac_key_set = true; break;
        case KDF_TLS_PRF_LABEL: add(k->label); break;
        case KDF_TLS_PRF_SEED: add(k->seed); break;
        case KDF_TLS_PRF_PROTOCOL: if (b.cbBuffer != 4) return ST_INVALID_PARAMETER; memcpy(&k->proto, p, 4); break;
        case KDF_ALGORITHMID: case KDF_PARTYUINFO: case KDF_PARTYVINFO: case KDF_SUPPPUBINFO: case KDF_SUPPPRIVINFO:
            add(ids[b.BufferType - KDF_ALGORITHMID]); break;
        default: break;   /* other KDFs' parameters */
        }
    }
    for (auto &v : ids) k->other.insert(k->other.end(), v.begin(), v.end());
    return ST_OK;
}
bool kdf_run(const char *name, const OSSL_PARAM *prm, unsigned char *out, size_t n)
{
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, name, NULL);
    EVP_KDF_CTX *c = kdf ? EVP_KDF_CTX_new(kdf) : NULL;
    bool ok = c && EVP_KDF_derive(c, out, n, prm) > 0;
    EVP_KDF_CTX_free(c); EVP_KDF_free(kdf);
    return ok;
}
NTSTATUS_ akey_property(cng_akey *k, const WCHAR *prop, BYTE *out, ULONG cb, ULONG *res)
{
    if (wieq(prop, "AlgorithmName")) return put_wstr(k->alg.c_str(), out, cb, res);
    if (wieq(prop, "KeyLength") || wieq(prop, "KeyStrength")) {
        if (!k->bits) return ST_INVALID_HANDLE;
        DWORD v = (DWORD)k->bits;
        if (wieq(prop, "KeyStrength")) v = k->kind == AK_RSA ? (k->bits >= 15360 ? 256 : k->bits >= 7680 ? 192 : k->bits >= 3072 ? 128 : k->bits >= 2048 ? 112 : 80) : (DWORD)(k->bits == 521 ? 256 : k->bits / 2);
        return put_dword(v, out, cb, res);
    }
    if (k->kind != AK_RSA && wieq(prop, "ECCCurveName")) { if (!k->bits) return ST_NOT_SUPPORTED; return put_wstr(ec_curve_name(k->bits), out, cb, res); }
    if (wieq(prop, "SignatureLength") && k->kind != AK_ECDH && k->bits) return put_dword(k->kind == AK_RSA ? ec_bytes(k->bits) : 2 * ec_bytes(k->bits), out, cb, res);
    if (wieq(prop, "BlockLength") && k->kind == AK_RSA && k->bits) return put_dword(ec_bytes(k->bits), out, cb, res);
    return ST_NOT_SUPPORTED;
}
} // namespace

static NTSTATUS_ open_alg(void **out, const WCHAR *id, const WCHAR *impl, ULONG flags)
{
    (void)impl;
    if (!out || !id) return ST_INVALID_PARAMETER;
    std::string n = wstr8(id);
    for (auto &c : n) c = (char)toupper((unsigned char)c);
    cng_alg *a = new cng_alg(); a->name = n; a->hmac = flags & 0x8;   /* BCRYPT_ALG_HANDLE_HMAC_FLAG */
    if ((a->md = md_by_name(n))) {}
    else if (n == "AES") a->aes = true;
    else if (n == "RNG" || n == "FIPS186DSARNG" || n == "DUALECRNG") a->rng = true;
    else if (n == "PBKDF2") a->pbkdf2 = true;
    else if (!asym_alg_init(a, n)) { delete a; return ST_NOT_FOUND; }
    *out = a;
    return ST_OK;
}
static WINAPI NTSTATUS_ tt_BCryptOpenAlgorithmProvider(void **out, const WCHAR *id, const WCHAR *impl, ULONG flags)
{
    NTSTATUS_ st = open_alg(out, id, impl, flags);
    if (tt_debug) TT_TRACE("BCryptOpenAlgorithmProvider(%s, flags %#x) -> %#x\n", wstr8(id).c_str(), flags, (unsigned)st);
    return st;
}
static WINAPI NTSTATUS_ tt_BCryptCloseAlgorithmProvider(void *h, ULONG flags) { (void)flags; cng_alg *a = as_alg(h); if (!a) return ST_INVALID_HANDLE; a->magic = 0; delete a; return ST_OK; }
static WINAPI NTSTATUS_ tt_BCryptGetProperty(void *h, const WCHAR *prop, BYTE *out, ULONG cb, ULONG *res, ULONG flags)
{
    (void)flags;
    if (!prop) return ST_INVALID_PARAMETER;
    cng_alg *a = as_alg(h); cng_hash *hh = as_hash(h); cng_key *k = as_key(h);
    if (hh) { if (wieq(prop, "HashDigestLength")) return put_dword(hh->h.size(), out, cb, res); return ST_NOT_SUPPORTED; }
    if (cng_akey *ak = as_akey(h)) return akey_property(ak, prop, out, cb, res);
    if (k && wieq(prop, "KeyLength")) return put_dword((DWORD)k->key.size() * 8, out, cb, res);
    if (k) a = k->alg;
    if (!a) return ST_INVALID_HANDLE;
    if (wieq(prop, "AlgorithmName")) return put_wstr(a->name.c_str(), out, cb, res);
    if (wieq(prop, "ObjectLength") || wieq(prop, "KeyObjectLength")) return put_dword(512, out, cb, res);   /* the caller's buffer is not needed */
    if (a->md) {
        if (wieq(prop, "HashDigestLength")) return put_dword((DWORD)EVP_MD_get_size(a->md), out, cb, res);
        if (wieq(prop, "BlockLength") || wieq(prop, "HashBlockLength")) return put_dword((DWORD)EVP_MD_get_block_size(a->md), out, cb, res);
    }
    if (a->aes) {
        if (wieq(prop, "BlockLength")) return put_dword(16, out, cb, res);
        if (wieq(prop, "ChainingMode")) return put_wstr(k ? k->mode.c_str() : a->mode.c_str(), out, cb, res);
        if (wieq(prop, "KeyLengths")) { if (res) *res = 12; if (!out) return ST_OK; if (cb < 12) return ST_BUFFER_TOO_SMALL; DWORD v[3] = { 128, 256, 64 }; memcpy(out, v, 12); return ST_OK; }
        if (wieq(prop, "AuthTagLength")) { if (res) *res = 12; if (!out) return ST_OK; if (cb < 12) return ST_BUFFER_TOO_SMALL; DWORD v[3] = { 12, 16, 1 }; memcpy(out, v, 12); return ST_OK; }
    }
    if (a->asym) {
        if (wieq(prop, "KeyLengths")) {   /* BCRYPT_KEY_LENGTHS_STRUCT */
            DWORD v[3] = { 512, 16384, 64 };
            if (a->asym != AK_RSA) { v[0] = v[1] = a->curve ? (DWORD)a->curve : 256; v[2] = 0; if (!a->curve) { v[1] = 521; v[2] = 1; } }
            if (res) *res = 12; if (!out) return ST_OK; if (cb < 12) return ST_BUFFER_TOO_SMALL; memcpy(out, v, 12); return ST_OK;
        }
        if (a->asym != AK_RSA && wieq(prop, "ECCCurveName")) { if (!a->curve) return ST_NOT_SUPPORTED; return put_wstr(ec_curve_name(a->curve), out, cb, res); }
    }
    return ST_NOT_SUPPORTED;
}
static NTSTATUS_ set_property(void *h, const WCHAR *prop, BYTE *in, ULONG cb, ULONG flags)
{
    (void)cb; (void)flags;
    cng_alg *a = as_alg(h); cng_key *k = as_key(h); cng_akey *ak = as_akey(h);
    if (!a && !k && !ak) return ST_INVALID_HANDLE;
    if (wieq(prop, "ECCCurveName")) {   /* generic ECDH/ECDSA: on the provider, or on a key before BCryptFinalizeKeyPair */
        if (!in) return ST_INVALID_PARAMETER;
        bool generic = ak ? ak->generic && ak->kind != AK_RSA : a && a->generic;
        if (!generic || (ak && ak->finalized)) return ST_NOT_SUPPORTED;
        int c = curve_from_name((const WCHAR *)in);
        if (!c) return ST_NOT_SUPPORTED;
        if (ak) ak->bits = c; else a->curve = c;
        return ST_OK;
    }
    if (ak) return ST_NOT_SUPPORTED;
    if (wieq(prop, "ChainingMode") && in) {
        std::string m = wstr8((const WCHAR *)in);
        if (m != "ChainingModeCBC" && m != "ChainingModeECB" && m != "ChainingModeGCM") return ST_NOT_SUPPORTED;
        if (k) k->mode = m; else a->mode = m;
        return ST_OK;
    }
    return ST_NOT_SUPPORTED;
}
static WINAPI NTSTATUS_ tt_BCryptSetProperty(void *h, const WCHAR *prop, BYTE *in, ULONG cb, ULONG flags)
{
    NTSTATUS_ st = set_property(h, prop, in, cb, flags);
    if (tt_debug) {
        bool str = in && cb >= 2 && !(cb & 1) && !((const WCHAR *)in)[cb / 2 - 1];
        TT_TRACE("BCryptSetProperty(%s, %s, %u bytes) -> %#x\n", wstr8(prop).c_str(), str ? wstr8((const WCHAR *)in).c_str() : "<binary>", cb, (unsigned)st);
    }
    return st;
}
static WINAPI NTSTATUS_ tt_BCryptCreateHash(void *alg, void **out, BYTE *obj, ULONG cbobj, BYTE *secret, ULONG cbsecret, ULONG flags)
{
    (void)obj; (void)cbobj; (void)flags;
    cng_alg *a = as_alg(alg);
    if (!a || !a->md) return ST_INVALID_HANDLE;
    if (!out) return ST_INVALID_PARAMETER;
    cng_hash *h = new cng_hash();
    if (!h->h.init(a->md, secret, cbsecret, a->hmac)) { delete h; return ST_NOT_SUPPORTED; }
    *out = h;
    return ST_OK;
}
static WINAPI NTSTATUS_ tt_BCryptHashData(void *h, BYTE *in, ULONG n, ULONG flags) { (void)flags; cng_hash *x = as_hash(h); if (!x) return ST_INVALID_HANDLE; return x->h.update(in, n) ? ST_OK : ST_INVALID_PARAMETER; }
static WINAPI NTSTATUS_ tt_BCryptFinishHash(void *h, BYTE *out, ULONG cb, ULONG flags)
{
    (void)flags;
    cng_hash *x = as_hash(h);
    if (!x) return ST_INVALID_HANDLE;
    if (cb != x->h.size()) return ST_INVALID_PARAMETER;
    if (!x->h.finish()) return ST_INVALID_PARAMETER;
    memcpy(out, x->h.value, x->h.vlen);
    return ST_OK;
}
static WINAPI NTSTATUS_ tt_BCryptDestroyHash(void *h) { cng_hash *x = as_hash(h); if (!x) return ST_INVALID_HANDLE; x->magic = 0; delete x; return ST_OK; }
static WINAPI NTSTATUS_ tt_BCryptDuplicateHash(void *h, void **out, BYTE *obj, ULONG cbobj, ULONG flags)
{
    (void)obj; (void)cbobj; (void)flags;
    cng_hash *x = as_hash(h);
    if (!x || !out) return ST_INVALID_HANDLE;
    cng_hash *n = new cng_hash();
    hasher *c = x->h.clone();
    std::swap(n->h.md, c->md); std::swap(n->h.mac, c->mac); n->h.type = c->type; n->h.done = c->done; memcpy(n->h.value, c->value, sizeof c->value); n->h.vlen = c->vlen;
    delete c;
    *out = n;
    return ST_OK;
}
static WINAPI NTSTATUS_ tt_BCryptHash(void *alg, BYTE *secret, ULONG cbsecret, BYTE *in, ULONG cbin, BYTE *out, ULONG cbout)
{
    void *h; NTSTATUS_ s = tt_BCryptCreateHash(alg, &h, NULL, 0, secret, cbsecret, 0);
    if (s) return s;
    if (!(s = tt_BCryptHashData(h, in, cbin, 0))) s = tt_BCryptFinishHash(h, out, cbout, 0);
    tt_BCryptDestroyHash(h);
    return s;
}
static WINAPI NTSTATUS_ tt_BCryptGenerateSymmetricKey(void *alg, void **out, BYTE *obj, ULONG cbobj, BYTE *secret, ULONG cbsecret, ULONG flags)
{
    (void)obj; (void)cbobj; (void)flags;
    cng_alg *a = as_alg(alg);
    if (!a || !a->aes) return ST_INVALID_HANDLE;
    if (!out || (cbsecret != 16 && cbsecret != 24 && cbsecret != 32)) return ST_INVALID_PARAMETER;
    cng_key *k = new cng_key(); k->alg = a; k->key.assign(secret, secret + cbsecret); k->mode = a->mode;
    *out = k;
    if (tt_debug) TT_TRACE("BCryptGenerateSymmetricKey(%s %s, %u-bit)\n", a->name.c_str(), k->mode.c_str(), cbsecret * 8);
    return ST_OK;
}
static WINAPI NTSTATUS_ tt_BCryptDestroyKey(void *k)
{
    if (cng_akey *a = as_akey(k)) { a->magic = 0; delete a; return ST_OK; }
    cng_key *x = as_key(k); if (!x) return ST_INVALID_HANDLE; OPENSSL_cleanse(x->key.data(), x->key.size()); x->magic = 0; delete x; return ST_OK;
}
static NTSTATUS_ rsa_crypt(cng_akey *k, bool enc, BYTE *in, ULONG cbin, void *pad, BYTE *out, ULONG cbout, ULONG *res, ULONG flags);
/* TITANIA_DEBUG=3: the plaintext's shape for protocol debugging without leaking credentials:
 * letters become a/A, digits 9, other printable characters '*' ('@', '.', '-', '_' and space
 * stay), anything else is shown as <hex> */
static void trace_shape(const char *what, const BYTE *p, ULONG n)
{
    std::string o;
    for (ULONG i = 0; i < n && o.size() < 2000; i++) {
        unsigned char c = p[i];
        if (c >= 'a' && c <= 'z') o += 'a';
        else if (c >= 'A' && c <= 'Z') o += 'A';
        else if (c >= '0' && c <= '9') o += '9';
        else if (c == '@' || c == '.' || c == '-' || c == '_' || c == ' ') o += (char)c;
        else if (c > ' ' && c < 127) o += '*';
        else { char b[8]; snprintf(b, sizeof b, "<%02x>", c); o += b; }
    }
    tt_log("%s plaintext shape (%u bytes): %s\n", what, n, o.c_str());
}
static void trace_sym(const char *what, cng_key *k, ULONG cbin, void *pad, ULONG cbiv, ULONG cbout, ULONG flags, NTSTATUS_ st, ULONG *res)
{
    auth_info *ai = k->mode == "ChainingModeGCM" ? (auth_info *)pad : nullptr;
    TT_TRACE("%s(%s %s %u-bit, in %u, out buffer %u, iv %u, nonce %u, aad %u, tag %u, info flags %#x, flags %#x) -> %#x (%u bytes)\n", what,
             k->alg ? k->alg->name.c_str() : "?", k->mode.c_str(), (unsigned)k->key.size() * 8, cbin, cbout, cbiv,
             ai ? ai->cbNonce : 0, ai ? ai->cbAuthData : 0, ai ? ai->cbTag : 0, ai ? ai->dwFlags : 0, flags, (unsigned)st, res ? *res : 0);
}
static WINAPI NTSTATUS_ tt_BCryptEncrypt(void *k, BYTE *in, ULONG cbin, void *pad, BYTE *iv, ULONG cbiv, BYTE *out, ULONG cbout, ULONG *res, ULONG flags)
{
    if (cng_akey *a = as_akey(k)) return rsa_crypt(a, true, in, cbin, pad, out, cbout, res, flags);
    cng_key *x = as_key(k); if (!x) return ST_INVALID_HANDLE;
    if (tt_debug > 2 && in && out) trace_shape("BCryptEncrypt", in, cbin);
    NTSTATUS_ st = aes_crypt(x, true, in, cbin, pad, iv, cbiv, out, cbout, res, flags);
    if (tt_debug) trace_sym("BCryptEncrypt", x, cbin, pad, cbiv, cbout, flags, st, res);
    return st;
}
static WINAPI NTSTATUS_ tt_BCryptDecrypt(void *k, BYTE *in, ULONG cbin, void *pad, BYTE *iv, ULONG cbiv, BYTE *out, ULONG cbout, ULONG *res, ULONG flags)
{
    if (cng_akey *a = as_akey(k)) return rsa_crypt(a, false, in, cbin, pad, out, cbout, res, flags);
    cng_key *x = as_key(k); if (!x) return ST_INVALID_HANDLE;
    NTSTATUS_ st = aes_crypt(x, false, in, cbin, pad, iv, cbiv, out, cbout, res, flags);
    if (tt_debug) trace_sym("BCryptDecrypt", x, cbin, pad, cbiv, cbout, flags, st, res);
    if (tt_debug > 2 && !st && out && res) trace_shape("BCryptDecrypt", out, *res);
    return st;
}
static WINAPI NTSTATUS_ tt_BCryptDeriveKeyPBKDF2(void *prf, BYTE *pw, ULONG cbpw, BYTE *salt, ULONG cbsalt, ULONGLONG iter, BYTE *out, ULONG cbout, ULONG flags)
{
    (void)flags;
    cng_alg *a = as_alg(prf);
    if (!a || !a->md || !a->hmac) return ST_INVALID_HANDLE;
    if (!out || !iter || iter > 0x7fffffff) return ST_INVALID_PARAMETER;
    return PKCS5_PBKDF2_HMAC((const char *)pw, (int)cbpw, salt, (int)cbsalt, (int)iter, a->md, (int)cbout, out) ? ST_OK : ST_INVALID_PARAMETER;
}
static WINAPI NTSTATUS_ tt_BCryptGetFipsAlgorithmMode(BOOLEAN *on) { if (!on) return ST_INVALID_PARAMETER; *on = FALSE; return ST_OK; }

/* ---- asymmetric keys */
static bool blob_is(const WCHAR *t, const char *n) { return t && wieq(t, n); }
static WINAPI NTSTATUS_ tt_BCryptGenerateKeyPair(void *alg, void **out, ULONG bits, ULONG flags)
{
    (void)flags;
    cng_alg *a = as_alg(alg);
    NTSTATUS_ st = ST_OK;
    if (!a || !a->asym) st = ST_INVALID_HANDLE;
    else if (!out) st = ST_INVALID_PARAMETER;
    else if (a->asym == AK_RSA && (bits < 512 || bits > 16384 || bits % 64)) st = ST_INVALID_PARAMETER;
    else if (a->asym != AK_RSA && a->curve && bits && bits != (ULONG)a->curve) st = ST_INVALID_PARAMETER;
    else if (a->asym != AK_RSA && !a->curve && bits && bits != 256 && bits != 384 && bits != 521) st = ST_INVALID_PARAMETER;
    if (!st) {
        cng_akey *k = new cng_akey();
        k->alg = a->name; k->kind = a->asym; k->generic = a->generic;
        k->bits = a->asym == AK_RSA ? (int)bits : a->curve ? a->curve : (int)bits;
        *out = k;
    }
    if (tt_debug) TT_TRACE("BCryptGenerateKeyPair(%s, %u) -> %#x\n", a ? a->name.c_str() : "?", bits, (unsigned)st);
    return st;
}
static WINAPI NTSTATUS_ tt_BCryptFinalizeKeyPair(void *key, ULONG flags)
{
    cng_akey *k = as_akey(key);
    NTSTATUS_ st = ST_OK;
    if (!k || k->finalized) st = ST_INVALID_HANDLE;
    else if (flags) st = ST_INVALID_PARAMETER;
    else if (!k->bits) st = ST_INVALID_PARAMETER;   /* generic ECDH/ECDSA without a curve */
    else {
        k->pk = k->kind == AK_RSA ? EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)k->bits) : EVP_PKEY_Q_keygen(NULL, NULL, "EC", ec_group(k->bits));
        if (!k->pk) st = ST_NO_MEMORY;
        else k->finalized = k->priv = true;
    }
    if (tt_debug) TT_TRACE("BCryptFinalizeKeyPair(%s %d) -> %#x\n", k ? k->alg.c_str() : "?", k ? k->bits : 0, (unsigned)st);
    return st;
}
static NTSTATUS_ import_pair(cng_alg *a, const WCHAR *type, cng_akey **out, const BYTE *in, ULONG cbin, ULONG flags)
{
    bool validate = !(flags & 8);   /* BCRYPT_NO_KEY_VALIDATION */
    std::unique_ptr<cng_akey> k(new cng_akey());
    k->alg = a->name; k->kind = a->asym; k->generic = a->generic; k->finalized = true;
    if (a->asym == AK_RSA) {
        struct { ULONG magic, bits, cbexp, cbmod, cbp1, cbp2; } h;
        if (cbin < sizeof h) return ST_INVALID_PARAMETER;
        memcpy(&h, in, sizeof h);
        bool ok_magic;
        if (blob_is(type, "RSAPUBLICBLOB") || blob_is(type, "PUBLICBLOB")) ok_magic = h.magic == RSA_PUB_MAGIC;
        else if (blob_is(type, "RSAPRIVATEBLOB")) ok_magic = h.magic == RSA_PRIV_MAGIC;
        else if (blob_is(type, "RSAFULLPRIVATEBLOB")) ok_magic = h.magic == RSA_FULL_MAGIC;
        else if (blob_is(type, "PRIVATEBLOB")) ok_magic = h.magic == RSA_PRIV_MAGIC || h.magic == RSA_FULL_MAGIC;
        else return ST_NOT_SUPPORTED;
        if (!ok_magic) return ST_INVALID_PARAMETER;
        bool primes = h.magic != RSA_PUB_MAGIC;
        uint64_t need = sizeof h + (uint64_t)h.cbexp + h.cbmod;
        if (primes) need += (uint64_t)h.cbp1 + h.cbp2;
        if (h.magic == RSA_FULL_MAGIC) need += 2 * (uint64_t)h.cbp1 + h.cbp2 + h.cbmod;
        if (!h.cbexp || !h.cbmod || h.cbexp > 8 || need > cbin || (primes && (!h.cbp1 || !h.cbp2))) return ST_INVALID_PARAMETER;
        const BYTE *e = in + sizeof h, *n = e + h.cbexp, *p = n + h.cbmod, *q = p + h.cbp1;
        k->pk = rsa_from(e, h.cbexp, n, h.cbmod, primes ? p : nullptr, h.cbp1, primes ? q : nullptr, h.cbp2);
        if (!k->pk) return ST_INVALID_PARAMETER;
        k->priv = primes;
        k->bits = EVP_PKEY_get_bits(k->pk);
    } else {
        bool priv;
        if (blob_is(type, "ECCPUBLICBLOB") || blob_is(type, "PUBLICBLOB")) priv = false;
        else if (blob_is(type, "ECCPRIVATEBLOB") || blob_is(type, "PRIVATEBLOB")) priv = true;
        else return ST_NOT_SUPPORTED;
        struct { ULONG magic, cbkey; } h;
        if (cbin < sizeof h) return ST_INVALID_PARAMETER;
        memcpy(&h, in, sizeof h);
        int bits = h.cbkey == 32 ? 256 : h.cbkey == 48 ? 384 : h.cbkey == 66 ? 521 : 0;
        if (!bits || (a->curve && bits != a->curve)) return ST_INVALID_PARAMETER;
        bool named = h.magic == ecc_magic(a->asym, bits, priv, false), generic = h.magic == ecc_magic(a->asym, bits, priv, true);
        if (!named && !(generic && a->generic)) return ST_INVALID_PARAMETER;
        if (cbin < sizeof h + (priv ? 3u : 2u) * h.cbkey) return ST_INVALID_PARAMETER;
        const BYTE *x = in + sizeof h;
        k->pk = ec_from(bits, x, x + h.cbkey, priv ? x + 2 * h.cbkey : nullptr, validate);
        if (!k->pk) return ST_INVALID_PARAMETER;
        k->bits = bits; k->priv = priv;
    }
    *out = k.release();
    return ST_OK;
}
static WINAPI NTSTATUS_ tt_BCryptImportKeyPair(void *alg, void *import_key, const WCHAR *type, void **out, BYTE *in, ULONG cbin, ULONG flags)
{
    cng_alg *a = as_alg(alg);
    NTSTATUS_ st;
    cng_akey *k = nullptr;
    if (!a || !a->asym) st = ST_INVALID_HANDLE;
    else if (import_key) st = ST_NOT_SUPPORTED;   /* encrypted key blobs */
    else if (!out || !in || !type) st = ST_INVALID_PARAMETER;
    else if (!(st = import_pair(a, type, &k, in, cbin, flags))) *out = k;
    if (tt_debug) TT_TRACE("BCryptImportKeyPair(%s, %s, %u bytes) -> %#x\n", a ? a->name.c_str() : "?", wstr8(type).c_str(), cbin, (unsigned)st);
    return st;
}
static NTSTATUS_ export_blob(std::vector<unsigned char> &v, ULONG cb, BYTE *out, ULONG *res)
{
    if (!res) return ST_INVALID_PARAMETER;
    *res = (ULONG)v.size();
    if (!out) return ST_OK;
    if (cb < v.size()) return ST_BUFFER_TOO_SMALL;
    memcpy(out, v.data(), v.size());
    OPENSSL_cleanse(v.data(), v.size());
    return ST_OK;
}
static NTSTATUS_ export_akey(cng_akey *k, const WCHAR *type, std::vector<unsigned char> &v)
{
    auto put32 = [&](ULONG x) { v.insert(v.end(), (unsigned char *)&x, (unsigned char *)&x + 4); };
    auto putbn = [&](const char *name, unsigned cb) { size_t o = v.size(); v.resize(o + cb); return bn_out(k->pk, name, v.data() + o, cb); };
    if (k->kind == AK_RSA) {
        bool pub = blob_is(type, "RSAPUBLICBLOB") || (blob_is(type, "PUBLICBLOB"));
        bool priv = blob_is(type, "RSAPRIVATEBLOB") || blob_is(type, "PRIVATEBLOB"), full = blob_is(type, "RSAFULLPRIVATEBLOB");
        if (!pub && !priv && !full) return ST_NOT_SUPPORTED;
        if (!pub && !k->priv) return ST_INVALID_PARAMETER;
        unsigned cbe = bn_size(k->pk, OSSL_PKEY_PARAM_RSA_E), cbn = ec_bytes(k->bits), cbp = pub ? 0 : ec_bytes(k->bits / 2);
        put32(pub ? RSA_PUB_MAGIC : priv ? RSA_PRIV_MAGIC : RSA_FULL_MAGIC); put32((ULONG)k->bits); put32(cbe); put32(cbn); put32(cbp); put32(cbp);
        bool ok = putbn(OSSL_PKEY_PARAM_RSA_E, cbe) && putbn(OSSL_PKEY_PARAM_RSA_N, cbn);
        if (!pub) ok = ok && putbn(OSSL_PKEY_PARAM_RSA_FACTOR1, cbp) && putbn(OSSL_PKEY_PARAM_RSA_FACTOR2, cbp);
        if (full) ok = ok && putbn(OSSL_PKEY_PARAM_RSA_EXPONENT1, cbp) && putbn(OSSL_PKEY_PARAM_RSA_EXPONENT2, cbp) &&
                       putbn(OSSL_PKEY_PARAM_RSA_COEFFICIENT1, cbp) && putbn(OSSL_PKEY_PARAM_RSA_D, cbn);
        return ok ? ST_OK : ST_INVALID_PARAMETER;
    }
    bool pub = blob_is(type, "ECCPUBLICBLOB") || blob_is(type, "PUBLICBLOB"), priv = blob_is(type, "ECCPRIVATEBLOB") || blob_is(type, "PRIVATEBLOB");
    if (!pub && !priv) return ST_NOT_SUPPORTED;
    if (priv && !k->priv) return ST_INVALID_PARAMETER;
    unsigned cb = ec_bytes(k->bits);
    put32(ecc_magic(k->kind, k->bits, priv, k->generic)); put32(cb);
    bool ok = putbn(OSSL_PKEY_PARAM_EC_PUB_X, cb) && putbn(OSSL_PKEY_PARAM_EC_PUB_Y, cb);
    if (priv) ok = ok && putbn(OSSL_PKEY_PARAM_PRIV_KEY, cb);
    return ok ? ST_OK : ST_INVALID_PARAMETER;
}
static WINAPI NTSTATUS_ tt_BCryptExportKey(void *key, void *export_key, const WCHAR *type, BYTE *out, ULONG cb, ULONG *res, ULONG flags)
{
    (void)flags;
    std::vector<unsigned char> v;
    NTSTATUS_ st;
    cng_akey *ak = as_akey(key); cng_key *sk = as_key(key);
    if (!ak && !sk) st = ST_INVALID_HANDLE;
    else if (export_key) st = ST_NOT_SUPPORTED;   /* key wrapping */
    else if (!type || !res) st = ST_INVALID_PARAMETER;
    else if (ak) st = !ak->finalized ? ST_INVALID_HANDLE : export_akey(ak, type, v);
    else if (blob_is(type, "KeyDataBlob")) {   /* BCRYPT_KEY_DATA_BLOB_HEADER: 'KDBM', version 1, key length */
        ULONG hdr[3] = { 0x4d42444b, 1, (ULONG)sk->key.size() };
        v.assign((unsigned char *)hdr, (unsigned char *)hdr + 12); v.insert(v.end(), sk->key.begin(), sk->key.end());
        st = ST_OK;
    } else st = ST_NOT_SUPPORTED;
    if (!st) st = export_blob(v, cb, out, res);
    OPENSSL_cleanse(v.data(), v.size());
    if (tt_debug) TT_TRACE("BCryptExportKey(%s, %s, %u) -> %#x (%u bytes)\n", ak ? ak->alg.c_str() : sk ? sk->alg->name.c_str() : "?", wstr8(type).c_str(), cb, (unsigned)st, res ? *res : 0);
    return st;
}
static WINAPI NTSTATUS_ tt_BCryptImportKey(void *alg, void *import_key, const WCHAR *type, void **out, BYTE *obj, ULONG cbobj, BYTE *in, ULONG cbin, ULONG flags)
{
    (void)obj; (void)cbobj; (void)flags;
    cng_alg *a = as_alg(alg);
    if (!a || !a->aes) return ST_INVALID_HANDLE;
    if (import_key) return ST_NOT_SUPPORTED;
    if (!out || !in || !type) return ST_INVALID_PARAMETER;
    if (!blob_is(type, "KeyDataBlob")) return ST_NOT_SUPPORTED;
    ULONG hdr[3];
    if (cbin < 12) return ST_INVALID_PARAMETER;
    memcpy(hdr, in, 12);
    if (hdr[0] != 0x4d42444b) return ST_INVALID_PARAMETER;
    if (hdr[1] != 1) return ST_NOT_SUPPORTED;
    if (hdr[2] > cbin - 12) return ST_INVALID_PARAMETER;
    return tt_BCryptGenerateSymmetricKey(alg, out, NULL, 0, in + 12, hdr[2], 0);
}
static WINAPI NTSTATUS_ tt_BCryptSecretAgreement(void *priv, void *pub, void **out, ULONG flags)
{
    cng_akey *a = as_akey(priv), *b = as_akey(pub);
    NTSTATUS_ st = ST_OK;
    if (!a || !b || !a->finalized || !b->finalized) st = ST_INVALID_HANDLE;
    else if (!out || flags) st = ST_INVALID_PARAMETER;
    else if (a->kind != AK_ECDH || b->kind != AK_ECDH || !a->priv || a->bits != b->bits) st = ST_INVALID_PARAMETER;
    else {
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, a->pk, NULL);
        size_t n = 0;
        std::unique_ptr<cng_secret> s(new cng_secret());
        bool ok = c && EVP_PKEY_derive_init(c) > 0 && EVP_PKEY_derive_set_peer(c, b->pk) > 0 && EVP_PKEY_derive(c, NULL, &n) > 0;
        if (ok) { s->z.resize(n); ok = EVP_PKEY_derive(c, s->z.data(), &n) > 0; s->z.resize(n); }
        EVP_PKEY_CTX_free(c);
        if (!ok) st = ST_INVALID_PARAMETER;
        else *out = s.release();
    }
    if (tt_debug) TT_TRACE("BCryptSecretAgreement(%s, %s) -> %#x\n", a ? a->alg.c_str() : "?", b ? b->alg.c_str() : "?", (unsigned)st);
    return st;
}
static WINAPI NTSTATUS_ tt_BCryptDestroySecret(void *h) { cng_secret *s = as_secret(h); if (!s) return ST_INVALID_HANDLE; s->magic = 0; delete s; return ST_OK; }
/* BCryptDeriveKey: Z is the big-endian x coordinate for the hash KDFs; TRUNCATE (BCRYPT_KDF_RAW_SECRET)
 * returns it little-endian, as Windows does */
static NTSTATUS_ derive(cng_secret *s, const WCHAR *kdf, const bc_buffer_desc *params, BYTE *out, ULONG cb, ULONG *res, ULONG flags)
{
    if (!res) return ST_INVALID_PARAMETER;
    kdf_params k;
    if (NTSTATUS_ st = kdf_parse(params, &k)) return st;
    std::vector<unsigned char> r;
    if (wieq(kdf, "TRUNCATE")) {
        r.assign(s->z.rbegin(), s->z.rend());
        if (!out) { *res = (ULONG)r.size(); return ST_OK; }
        ULONG n = std::min(cb, (ULONG)r.size());
        memcpy(out, r.data(), n); *res = n;
        OPENSSL_cleanse(r.data(), r.size());
        return ST_OK;
    }
    if (wieq(kdf, "HASH") || wieq(kdf, "HMAC")) {
        bool hmac = wieq(kdf, "HMAC");
        const EVP_MD *md = md_by_name(k.hash.empty() ? "SHA1" : k.hash);
        if (!md) return ST_NOT_SUPPORTED;
        ULONG dl = (ULONG)EVP_MD_get_size(md);
        if (!out) { *res = dl; return ST_OK; }
        hasher h;
        /* KDF_USE_SECRET_AS_HMAC_KEY_FLAG: the secret is the HMAC key as well */
        const std::vector<unsigned char> &key = (flags & 1) ? s->z : k.hmac_key;
        if (hmac && (flags & 1) && k.hmac_key_set) return ST_INVALID_PARAMETER;
        if (!h.init(md, key.data(), key.size(), hmac) || !h.update(k.prepend.data(), k.prepend.size()) || !h.update(s->z.data(), s->z.size()) ||
            !h.update(k.append.data(), k.append.size()) || !h.finish()) return ST_INVALID_PARAMETER;
        ULONG n = std::min(cb, dl);
        memcpy(out, h.value, n); *res = n;
        OPENSSL_cleanse(h.value, sizeof h.value);
        return ST_OK;
    }
    if (wieq(kdf, "TLS_PRF")) {
        if (k.seed.size() != 64 || k.label.empty()) return ST_INVALID_PARAMETER;
        const char *dig;
        switch (k.proto) {
        case 0x0301: case 0x0302: case 0xFEFF: dig = "MD5-SHA1"; break;   /* TLS 1.0, 1.1, DTLS 1.0 */
        case 0x0303: case 0xFEFD: { const EVP_MD *md = md_by_name(k.hash.empty() ? "SHA256" : k.hash); if (!md || md == EVP_md5() || md == EVP_sha1()) return ST_NOT_SUPPORTED; dig = EVP_MD_get0_name(md); break; }
        default: return ST_NOT_SUPPORTED;
        }
        if (!out) return ST_INVALID_PARAMETER;   /* the caller chooses the length */
        std::vector<unsigned char> seed(k.label); seed.insert(seed.end(), k.seed.begin(), k.seed.end());
        OSSL_PARAM p[4] = { OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)dig, 0),
                            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SECRET, s->z.data(), s->z.size()),
                            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SEED, seed.data(), seed.size()), OSSL_PARAM_construct_end() };
        if (!kdf_run("TLS1-PRF", p, out, cb)) return ST_INVALID_PARAMETER;
        *res = cb;
        return ST_OK;
    }
    if (wieq(kdf, "SP800_56A_CONCAT")) {
        const EVP_MD *md = md_by_name(k.hash.empty() ? "SHA1" : k.hash);
        if (!md) return ST_NOT_SUPPORTED;
        if (!out) return ST_INVALID_PARAMETER;   /* the caller chooses the length */
        OSSL_PARAM p[4] = { OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)EVP_MD_get0_name(md), 0),
                            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, s->z.data(), s->z.size()),
                            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, k.other.data(), k.other.size()), OSSL_PARAM_construct_end() };
        if (!kdf_run("SSKDF", p, out, cb)) return ST_INVALID_PARAMETER;
        *res = cb;
        return ST_OK;
    }
    return ST_NOT_SUPPORTED;
}
static WINAPI NTSTATUS_ tt_BCryptDeriveKey(void *secret, const WCHAR *kdf, void *params, BYTE *out, ULONG cb, ULONG *res, ULONG flags)
{
    cng_secret *s = as_secret(secret);
    NTSTATUS_ st = !s ? ST_INVALID_HANDLE : !kdf ? ST_INVALID_PARAMETER : derive(s, kdf, (const bc_buffer_desc *)params, out, cb, res, flags);
    if (tt_debug) {   /* the parameter list: buffer types and sizes, the hash name; no key material */
        std::string pl;
        const bc_buffer_desc *d = (const bc_buffer_desc *)params;
        for (ULONG i = 0; d && d->pBuffers && i < d->cBuffers && i < 16; i++) {
            char b[96];
            const bc_buffer &x = d->pBuffers[i];
            if (x.BufferType == KDF_HASH_ALGORITHM && x.pvBuffer) snprintf(b, sizeof b, " [hash %s]", wstr8((const WCHAR *)x.pvBuffer).c_str());
            else snprintf(b, sizeof b, " [type %u, %u bytes]", x.BufferType, x.cbBuffer);
            pl += b;
        }
        TT_TRACE("BCryptDeriveKey(%s,%s flags %#x, %u) -> %#x (%u bytes)\n", wstr8(kdf).c_str(), pl.c_str(), flags, cb, (unsigned)st, res ? *res : 0);
    }
    return st;
}
/* RSA padding information */
struct pkcs1_info { const WCHAR *alg; };
struct pss_info { const WCHAR *alg; ULONG salt; };
struct oaep_info { const WCHAR *alg; BYTE *label; ULONG cblabel; };
enum { PAD_NONE = 1, PAD_PKCS1 = 2, PAD_OAEP = 4, PAD_PSS = 8 };
/* an EVP_PKEY_CTX set up for an RSA signature (or ECDSA, which takes the hash as it is) */
static NTSTATUS_ sig_ctx(cng_akey *k, void *pad, ULONG cbhash, ULONG flags, EVP_PKEY_CTX *c)
{
    if (k->kind != AK_RSA) return ST_OK;
    if (flags & PAD_PSS) {
        pss_info *pi = (pss_info *)pad;
        if (!pi || !pi->alg) return ST_INVALID_PARAMETER;
        const EVP_MD *md = md_by_name(wstr8(pi->alg));
        if (!md) return ST_NOT_SUPPORTED;
        if (cbhash != (ULONG)EVP_MD_get_size(md)) return ST_INVALID_PARAMETER;
        return EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_PSS_PADDING) > 0 && EVP_PKEY_CTX_set_signature_md(c, md) > 0 &&
               EVP_PKEY_CTX_set_rsa_mgf1_md(c, md) > 0 && EVP_PKEY_CTX_set_rsa_pss_saltlen(c, (int)pi->salt) > 0 ? ST_OK : ST_INVALID_PARAMETER;
    }
    if (flags & PAD_PKCS1) {
        pkcs1_info *pi = (pkcs1_info *)pad;
        if (EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_PADDING) <= 0) return ST_INVALID_PARAMETER;
        if (pi && pi->alg) {   /* without an algorithm the hash is padded as it is, with no DigestInfo */
            const EVP_MD *md = md_by_name(wstr8(pi->alg));
            if (!md) return ST_NOT_SUPPORTED;
            if (cbhash != (ULONG)EVP_MD_get_size(md)) return ST_INVALID_PARAMETER;
            if (EVP_PKEY_CTX_set_signature_md(c, md) <= 0) return ST_INVALID_PARAMETER;
        }
        return ST_OK;
    }
    return ST_INVALID_PARAMETER;
}
static WINAPI NTSTATUS_ tt_BCryptSignHash(void *key, void *pad, BYTE *in, ULONG cbin, BYTE *out, ULONG cb, ULONG *res, ULONG flags)
{
    cng_akey *k = as_akey(key);
    NTSTATUS_ st = ST_OK;
    if (!k || !k->finalized) st = ST_INVALID_HANDLE;
    else if (!res) st = ST_INVALID_PARAMETER;
    else if (k->kind == AK_ECDH) st = ST_NOT_SUPPORTED;
    else {
        ULONG need = k->kind == AK_RSA ? ec_bytes(k->bits) : 2 * ec_bytes(k->bits);
        *res = need;
        if (!out) return ST_OK;
        if (!in || !k->priv) return ST_INVALID_PARAMETER;
        if (cb < need) return ST_BUFFER_TOO_SMALL;
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, k->pk, NULL);
        if (!c || EVP_PKEY_sign_init(c) <= 0) st = ST_INVALID_PARAMETER;
        else st = sig_ctx(k, pad, cbin, flags, c);
        std::vector<unsigned char> sig;
        size_t sl = 0;
        if (!st && (EVP_PKEY_sign(c, NULL, &sl, in, cbin) <= 0 || (sig.resize(sl), EVP_PKEY_sign(c, sig.data(), &sl, in, cbin) <= 0))) st = ST_INVALID_PARAMETER;
        EVP_PKEY_CTX_free(c);
        if (!st && k->kind == AK_RSA) { memset(out, 0, need); memcpy(out + need - sl, sig.data(), sl); }
        else if (!st) {   /* DER to r || s */
            const unsigned char *p = sig.data();
            ECDSA_SIG *es = d2i_ECDSA_SIG(NULL, &p, (long)sl);
            unsigned h = need / 2;
            if (!es || BN_bn2binpad(ECDSA_SIG_get0_r(es), out, (int)h) != (int)h || BN_bn2binpad(ECDSA_SIG_get0_s(es), out + h, (int)h) != (int)h) st = ST_INVALID_PARAMETER;
            ECDSA_SIG_free(es);
        }
    }
    if (tt_debug) TT_TRACE("BCryptSignHash(%s, %u bytes, flags %#x) -> %#x\n", k ? k->alg.c_str() : "?", cbin, flags, (unsigned)st);
    return st;
}
static WINAPI NTSTATUS_ tt_BCryptVerifySignature(void *key, void *pad, BYTE *hash, ULONG cbhash, BYTE *sig, ULONG cbsig, ULONG flags)
{
    cng_akey *k = as_akey(key);
    NTSTATUS_ st = ST_OK;
    if (!k || !k->finalized) st = ST_INVALID_HANDLE;
    else if (!hash || !sig) st = ST_INVALID_PARAMETER;
    else if (k->kind == AK_ECDH) st = ST_NOT_SUPPORTED;
    else {
        std::vector<unsigned char> der;
        if (k->kind == AK_ECDSA) {
            unsigned h = ec_bytes(k->bits);
            if (cbsig != 2 * h) st = ST_INVALID_SIGNATURE;
            else {
                ECDSA_SIG *es = ECDSA_SIG_new();
                BIGNUM *r = BN_bin2bn(sig, (int)h, NULL), *s = BN_bin2bn(sig + h, (int)h, NULL);
                if (!es || !r || !s || !ECDSA_SIG_set0(es, r, s)) { BN_free(r); BN_free(s); st = ST_NO_MEMORY; }
                else { int l = i2d_ECDSA_SIG(es, NULL); der.resize(l > 0 ? l : 0); unsigned char *p = der.data(); i2d_ECDSA_SIG(es, &p); }
                ECDSA_SIG_free(es);
            }
        } else der.assign(sig, sig + cbsig);
        EVP_PKEY_CTX *c = st ? NULL : EVP_PKEY_CTX_new_from_pkey(NULL, k->pk, NULL);
        if (!st && (!c || EVP_PKEY_verify_init(c) <= 0)) st = ST_INVALID_PARAMETER;
        if (!st) st = sig_ctx(k, pad, cbhash, flags, c);
        if (!st && EVP_PKEY_verify(c, der.data(), der.size(), hash, cbhash) != 1) st = ST_INVALID_SIGNATURE;
        EVP_PKEY_CTX_free(c);
    }
    if (tt_debug) TT_TRACE("BCryptVerifySignature(%s, %u-byte hash, %u-byte signature) -> %#x\n", k ? k->alg.c_str() : "?", cbhash, cbsig, (unsigned)st);
    return st;
}
static NTSTATUS_ rsa_crypt(cng_akey *k, bool enc, BYTE *in, ULONG cbin, void *pad, BYTE *out, ULONG cbout, ULONG *res, ULONG flags)
{
    if (!k->finalized) return ST_INVALID_HANDLE;
    if (k->kind != AK_RSA) return ST_NOT_SUPPORTED;
    if (!res) return ST_INVALID_PARAMETER;
    ULONG mod = ec_bytes(k->bits);
    if (!enc && !k->priv) return ST_INVALID_PARAMETER;
    int padding = flags & PAD_OAEP ? RSA_PKCS1_OAEP_PADDING : flags & PAD_PKCS1 ? RSA_PKCS1_PADDING : flags & PAD_NONE ? RSA_NO_PADDING : 0;
    if (!padding) return ST_INVALID_PARAMETER;
    if (padding == RSA_NO_PADDING && cbin != mod && enc) return ST_INVALID_PARAMETER;
    if (enc && !out) { *res = mod; return ST_OK; }
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, k->pk, NULL);
    NTSTATUS_ st = c && (enc ? EVP_PKEY_encrypt_init(c) : EVP_PKEY_decrypt_init(c)) > 0 && EVP_PKEY_CTX_set_rsa_padding(c, padding) > 0 ? ST_OK : ST_INVALID_PARAMETER;
    if (!st && padding == RSA_PKCS1_PADDING && !enc) EVP_PKEY_CTX_ctrl_str(c, "rsa_pkcs1_implicit_rejection", "0");   /* report failures, as Windows */
    if (!st && padding == RSA_PKCS1_OAEP_PADDING) {
        oaep_info *oi = (oaep_info *)pad;
        const EVP_MD *md = oi && oi->alg ? md_by_name(wstr8(oi->alg)) : NULL;
        if (!md) st = ST_INVALID_PARAMETER;
        else if (EVP_PKEY_CTX_set_rsa_oaep_md(c, md) <= 0 || EVP_PKEY_CTX_set_rsa_mgf1_md(c, md) <= 0) st = ST_INVALID_PARAMETER;
        else if (oi->label && oi->cblabel) {
            void *l = OPENSSL_memdup(oi->label, oi->cblabel);
            if (EVP_PKEY_CTX_set0_rsa_oaep_label(c, l, (int)oi->cblabel) <= 0) { OPENSSL_free(l); st = ST_INVALID_PARAMETER; }
        }
    }
    std::vector<unsigned char> tmp(mod);
    size_t n = tmp.size();
    if (!st && (enc ? EVP_PKEY_encrypt(c, tmp.data(), &n, in, cbin) : EVP_PKEY_decrypt(c, tmp.data(), &n, in, cbin)) <= 0) st = ST_INVALID_PARAMETER;
    EVP_PKEY_CTX_free(c);
    if (!st) {
        *res = (ULONG)n;
        if (out && cbout < n) st = ST_BUFFER_TOO_SMALL;
        else if (out) memcpy(out, tmp.data(), n);
    }
    OPENSSL_cleanse(tmp.data(), tmp.size());
    return st;
}

/* ================================================================== CryptoAPI (advapi32) */

namespace {
struct capi_prov { DWORD magic = 0x50524f56; LONG refs = 1; bool base = false; };   /* base: MS_DEF_PROV (40-bit RC2/RC4 by default) */
/* a session key: HMAC keys (PLAINTEXTKEYBLOB) and the symmetric ciphers RC4, DES, 3DES, AES */
struct capi_key {
    DWORD magic = 0x4b455943;
    std::vector<unsigned char> key, salt;      /* RC4 runs on key || salt */
    DWORD algid = 0, mode = 1 /* CRYPT_MODE_CBC */, flags = 0;
    unsigned char iv[16] = {}, iv_cur[16] = {};   /* the configured IV and the chaining state between non-final calls */
    unsigned char S[256]; unsigned si = 0, sj = 0; bool rc4_ready = false;
};
struct capi_hash { DWORD magic = 0x48534843; DWORD algid; capi_key *key; hasher h; bool started = false; DWORD hmac_algid = 0; };
capi_prov *as_prov(ULONG_PTR h) { capi_prov *p = (capi_prov *)h; return p && p->magic == 0x50524f56 ? p : nullptr; }
capi_hash *as_chash(ULONG_PTR h) { capi_hash *p = (capi_hash *)h; return p && p->magic == 0x48534843 ? p : nullptr; }
capi_key *as_ckey(ULONG_PTR h) { capi_key *p = (capi_key *)h; return p && p->magic == 0x4b455943 ? p : nullptr; }
BOOL fail(DWORD e) { tt_set_last_error(e); return FALSE; }
bool capi_start(capi_hash *h)
{
    if (h->started) return true;
    if (h->algid == 0x8009) {   /* CALG_HMAC: key from CryptImportKey, digest from HP_HMAC_INFO */
        const EVP_MD *md = md_by_algid(h->hmac_algid ? h->hmac_algid : 0x8004, NULL);
        if (!md || !h->key) return false;
        h->started = h->h.init(md, h->key->key.data(), h->key->key.size(), true);
    } else h->started = h->h.init(md_by_algid(h->algid, NULL), NULL, 0, false);
    return h->started;
}
}

static WINAPI BOOL tt_CryptAcquireContextW(ULONG_PTR *out, const WCHAR *cont, const WCHAR *prov, DWORD type, DWORD flags)
{
    (void)cont; (void)type;
    if (!out) return fail(ERROR_INVALID_PARAMETER);
    if (flags & 0x10 /* CRYPT_DELETEKEYSET */) { *out = 0; return TRUE; }
    capi_prov *p = new capi_prov();
    p->base = prov && wieq(prov, "Microsoft Base Cryptographic Provider v1.0");
    *out = (ULONG_PTR)p;
    return TRUE;
}
static WINAPI BOOL tt_CryptAcquireContextA(ULONG_PTR *out, const char *cont, const char *prov, DWORD type, DWORD flags)
{
    (void)cont;
    if (!tt_CryptAcquireContextW(out, NULL, NULL, type, flags)) return FALSE;
    if (*out && prov && !strcasecmp(prov, "Microsoft Base Cryptographic Provider v1.0")) as_prov(*out)->base = true;
    return TRUE;
}
static WINAPI BOOL tt_CryptReleaseContext(ULONG_PTR h, DWORD flags)
{
    (void)flags;
    capi_prov *p = as_prov(h);
    if (!p) return fail(ERROR_INVALID_HANDLE);
    if (!__atomic_sub_fetch(&p->refs, 1, __ATOMIC_ACQ_REL)) { p->magic = 0; delete p; }
    return TRUE;
}
static WINAPI BOOL tt_CryptContextAddRef(ULONG_PTR h, DWORD *res, DWORD flags) { (void)res; (void)flags; capi_prov *p = as_prov(h); if (!p) return fail(ERROR_INVALID_HANDLE); __atomic_add_fetch(&p->refs, 1, __ATOMIC_ACQ_REL); return TRUE; }
static WINAPI BOOL tt_CryptGenRandom(ULONG_PTR h, DWORD n, BYTE *buf)
{
    (void)h;
    for (DWORD o = 0; o < n;) { ssize_t r = getrandom(buf + o, n - o, 0); if (r <= 0) return fail(NTE_BAD_UID); o += (DWORD)r; }
    return TRUE;
}
/* CryptEnumProviders: the providers every Windows has (CryptAcquireContext accepts them all) */
static const struct { const char *name; DWORD type; } providers[] = {
    { "Microsoft Base Cryptographic Provider v1.0", 1 }, { "Microsoft Enhanced Cryptographic Provider v1.0", 1 },
    { "Microsoft Enhanced RSA and AES Cryptographic Provider", 24 }, { "Microsoft Strong Cryptographic Provider", 1 },
};
template <class C> static BOOL enum_providers(DWORD i, DWORD *type, C *name, DWORD *len)
{
    if (i >= sizeof providers / sizeof providers[0]) { tt_set_last_error(259 /* ERROR_NO_MORE_ITEMS */); return FALSE; }
    if (!len) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    size_t l = strlen(providers[i].name), need = (l + 1) * sizeof(C);
    if (type) *type = providers[i].type;
    if (!name) { *len = (DWORD)need; return TRUE; }
    if (*len < need) { *len = (DWORD)need; tt_set_last_error(ERROR_MORE_DATA); return FALSE; }
    for (size_t k = 0; k <= l; k++) name[k] = (C)providers[i].name[k];
    *len = (DWORD)need;
    return TRUE;
}
static WINAPI BOOL tt_CryptEnumProvidersW(DWORD i, DWORD *r, DWORD f, DWORD *type, WCHAR *name, DWORD *len) { (void)r; (void)f; return enum_providers(i, type, name, len); }
static WINAPI BOOL tt_CryptEnumProvidersA(DWORD i, DWORD *r, DWORD f, DWORD *type, char *name, DWORD *len) { (void)r; (void)f; return enum_providers(i, type, name, len); }
static WINAPI BOOL tt_CryptGetProvParam(ULONG_PTR h, DWORD param, BYTE *out, DWORD *len, DWORD flags)
{
    (void)flags;
    if (!as_prov(h) || !len) return fail(ERROR_INVALID_PARAMETER);
    const char *s = NULL; DWORD v = 0; bool dw = false;
    switch (param) {
    case 4: s = "Microsoft Enhanced RSA and AES Cryptographic Provider"; break;   /* PP_NAME */
    case 6: case 7: s = "titania"; break;                                       /* PP_CONTAINER / PP_UNIQUE_CONTAINER */
    case 3: v = 1; dw = true; break;                                            /* PP_IMPTYPE: software */
    case 5: v = 0x200; dw = true; break;                                        /* PP_VERSION 2.0 */
    case 16: v = 24; dw = true; break;                                          /* PP_PROVTYPE: PROV_RSA_AES */
    default: return fail(NTE_BAD_TYPE);
    }
    DWORD need = dw ? 4 : (DWORD)strlen(s) + 1;
    if (!out) { *len = need; return TRUE; }
    if (*len < need) { *len = need; return fail(ERROR_MORE_DATA); }
    if (dw) memcpy(out, &v, 4); else memcpy(out, s, need);
    *len = need;
    return TRUE;
}
static WINAPI BOOL tt_CryptCreateHash(ULONG_PTR prov, DWORD algid, ULONG_PTR key, DWORD flags, ULONG_PTR *out)
{
    (void)flags;
    if (!as_prov(prov) || !out) return fail(ERROR_INVALID_PARAMETER);
    if (algid != 0x8009 && !md_by_algid(algid, NULL)) return fail(NTE_BAD_ALGID);
    if (algid == 0x8009 && !as_ckey(key)) return fail(NTE_BAD_KEY);
    capi_hash *h = new capi_hash(); h->algid = algid; h->key = as_ckey(key);
    if (algid != 0x8009 && !capi_start(h)) { delete h; return fail(NTE_BAD_ALGID); }
    *out = (ULONG_PTR)h;
    return TRUE;
}
static WINAPI BOOL tt_CryptSetHashParam(ULONG_PTR hh, DWORD param, const BYTE *data, DWORD flags)
{
    (void)flags;
    capi_hash *h = as_chash(hh);
    if (!h) return fail(NTE_BAD_HASH);
    if (param == 5 /* HP_HMAC_INFO: { ALG_ID HashAlgid, ... } */ && data) { h->hmac_algid = *(const DWORD *)data; return TRUE; }
    if (param == 2 /* HP_HASHVAL */ && data) { if (!capi_start(h)) return fail(NTE_BAD_HASH); memcpy(h->h.value, data, h->h.size()); h->h.vlen = h->h.size(); h->h.done = true; return TRUE; }
    return fail(NTE_BAD_TYPE);
}
static WINAPI BOOL tt_CryptHashData(ULONG_PTR hh, const BYTE *data, DWORD n, DWORD flags)
{
    (void)flags;
    capi_hash *h = as_chash(hh);
    if (!h || !capi_start(h)) return fail(NTE_BAD_HASH);
    return h->h.update(data, n) ? TRUE : fail(NTE_BAD_HASH);
}
static WINAPI BOOL tt_CryptGetHashParam(ULONG_PTR hh, DWORD param, BYTE *out, DWORD *len, DWORD flags)
{
    (void)flags;
    capi_hash *h = as_chash(hh);
    if (!h || !len) return fail(NTE_BAD_HASH);
    if (!capi_start(h)) return fail(NTE_BAD_HASH);
    DWORD v;
    switch (param) {
    case 1: v = h->algid; break;          /* HP_ALGID */
    case 4: v = h->h.size(); break;       /* HP_HASHSIZE */
    case 2: {                             /* HP_HASHVAL: finalizes */
        DWORD sz = h->h.size();
        if (!out) { *len = sz; return TRUE; }
        if (*len < sz) { *len = sz; return fail(ERROR_MORE_DATA); }
        if (!h->h.finish()) return fail(NTE_BAD_HASH);
        memcpy(out, h->h.value, sz); *len = sz;
        return TRUE;
    }
    default: return fail(NTE_BAD_TYPE);
    }
    if (!out) { *len = 4; return TRUE; }
    if (*len < 4) { *len = 4; return fail(ERROR_MORE_DATA); }
    memcpy(out, &v, 4); *len = 4;
    return TRUE;
}
static WINAPI BOOL tt_CryptDestroyHash(ULONG_PTR hh) { capi_hash *h = as_chash(hh); if (!h) return fail(NTE_BAD_HASH); h->magic = 0; delete h; return TRUE; }
static WINAPI BOOL tt_CryptDuplicateHash(ULONG_PTR hh, DWORD *res, DWORD flags, ULONG_PTR *out)
{
    (void)res; (void)flags;
    capi_hash *h = as_chash(hh);
    if (!h || !out) return fail(NTE_BAD_HASH);
    capi_hash *n = new capi_hash(); n->algid = h->algid; n->key = h->key; n->hmac_algid = h->hmac_algid; n->started = h->started;
    hasher *c = h->h.clone();
    std::swap(n->h.md, c->md); std::swap(n->h.mac, c->mac); n->h.type = c->type; n->h.done = c->done; memcpy(n->h.value, c->value, sizeof c->value); n->h.vlen = c->vlen;
    delete c;
    *out = (ULONG_PTR)n;
    return TRUE;
}
/* ---- CryptoAPI session keys: RC4, DES, 3DES (2- and 3-key), AES; CBC (default) or ECB, PKCS#5 padding */
constexpr DWORD CALG_RC4_ = 0x6801, CALG_DES_ = 0x6601, CALG_3DES_ = 0x6603, CALG_3DES_112_ = 0x6609, CALG_AES_128_ = 0x660e,
    CALG_AES_192_ = 0x660f, CALG_AES_256_ = 0x6610, CALG_AES_ = 0x6611;
constexpr DWORD NTE_BAD_DATA_ = 0x80090005, NTE_BAD_LEN_ = 0x80090004, NTE_BAD_KEY_STATE_ = 0x8009000B;
constexpr DWORD CRYPT_EXPORTABLE_ = 1, CRYPT_CREATE_SALT_ = 4, CRYPT_NO_SALT_ = 0x10;
static pthread_once_t legacy_once = PTHREAD_ONCE_INIT;
static void legacy_load()   /* single DES lives in OpenSSL's legacy provider */
{
    OSSL_PROVIDER_load(NULL, "legacy");
    OSSL_PROVIDER_load(NULL, "default");
}
static bool sym_alg(DWORD a) { return a == CALG_RC4_ || a == CALG_DES_ || a == CALG_3DES_ || a == CALG_3DES_112_ || a == CALG_AES_128_ || a == CALG_AES_192_ || a == CALG_AES_256_; }
static unsigned sym_block(DWORD a) { return a == CALG_RC4_ ? 0 : a == CALG_DES_ || a == CALG_3DES_ || a == CALG_3DES_112_ ? 8 : 16; }
/* key length in bytes from the flags' upper word (bits; 0 = the provider's default), 0 when invalid */
static unsigned sym_keylen(DWORD a, DWORD flags, bool base)
{
    unsigned bits = flags >> 16;
    switch (a) {
    case CALG_RC4_: if (!bits) return base ? 5 : 16; return bits >= 40 && bits <= (base ? 56u : 128u) && !(bits % 8) ? bits / 8 : 0;
    case CALG_DES_: return !bits || bits == 56 || bits == 64 ? 8 : 0;
    case CALG_3DES_112_: return !bits || bits == 112 || bits == 128 ? 16 : 0;
    case CALG_3DES_: return !bits || bits == 168 || bits == 192 ? 24 : 0;
    case CALG_AES_128_: return !bits || bits == 128 ? 16 : 0;
    case CALG_AES_192_: return !bits || bits == 192 ? 24 : 0;
    case CALG_AES_256_: return !bits || bits == 256 ? 32 : 0;
    default: return 0;
    }
}
static void des_parity(capi_key *k)
{
    if (k->algid != CALG_DES_ && k->algid != CALG_3DES_ && k->algid != CALG_3DES_112_) return;
    for (auto &b : k->key) { unsigned char v = b & 0xFE; b = v | !(__builtin_popcount(v) & 1); }   /* odd parity */
}
/* RC4 salt as rsaenh does it (Wine's tests against Windows): 16 - key bytes of salt with
 * CRYPT_CREATE_SALT (random, or the hash bytes after the key when derived) or for a 40-bit key
 * without CRYPT_NO_SALT (zeros); none otherwise, so 128-bit keys never have salt */
static capi_key *sym_new(DWORD algid, const unsigned char *key, unsigned len, DWORD flags, const unsigned char *salt_src = nullptr)
{
    capi_key *k = new capi_key();
    k->algid = algid; k->flags = flags; k->key.assign(key, key + len);
    des_parity(k);
    if (algid == CALG_RC4_ && len < 16 && ((flags & CRYPT_CREATE_SALT_) || (len == 5 && !(flags & CRYPT_NO_SALT_)))) {
        k->salt.assign(16 - len, 0);
        if (flags & CRYPT_CREATE_SALT_) { if (salt_src) memcpy(k->salt.data(), salt_src, k->salt.size()); else RAND_bytes(k->salt.data(), (int)k->salt.size()); }
    }
    return k;
}
static void rc4_reset(capi_key *k)
{
    std::vector<unsigned char> kk(k->key); kk.insert(kk.end(), k->salt.begin(), k->salt.end());
    for (unsigned i = 0; i < 256; i++) k->S[i] = (unsigned char)i;
    for (unsigned i = 0, j = 0; i < 256; i++) { j = (j + k->S[i] + kk[i % kk.size()]) & 255; std::swap(k->S[i], k->S[j]); }
    k->si = k->sj = 0; k->rc4_ready = true;
    OPENSSL_cleanse(kk.data(), kk.size());
}
static void rc4_run(capi_key *k, BYTE *d, DWORD n)
{
    if (!k->rc4_ready) rc4_reset(k);
    for (DWORD x = 0; x < n; x++) {
        k->si = (k->si + 1) & 255; k->sj = (k->sj + k->S[k->si]) & 255;
        std::swap(k->S[k->si], k->S[k->sj]);
        d[x] ^= k->S[(k->S[k->si] + k->S[k->sj]) & 255];
    }
}
static EVP_CIPHER *sym_cipher(const capi_key *k)
{
    const char *n = nullptr;
    bool ecb = k->mode == 2;
    switch (k->algid) {
    case CALG_DES_: n = ecb ? "DES-ECB" : "DES-CBC"; break;
    case CALG_3DES_112_: n = ecb ? "DES-EDE-ECB" : "DES-EDE-CBC"; break;
    case CALG_3DES_: n = ecb ? "DES-EDE3-ECB" : "DES-EDE3-CBC"; break;
    case CALG_AES_128_: n = ecb ? "AES-128-ECB" : "AES-128-CBC"; break;
    case CALG_AES_192_: n = ecb ? "AES-192-ECB" : "AES-192-CBC"; break;
    case CALG_AES_256_: n = ecb ? "AES-256-ECB" : "AES-256-CBC"; break;
    default: return nullptr;
    }
    pthread_once(&legacy_once, legacy_load);
    return EVP_CIPHER_fetch(NULL, n, NULL);
}
/* whole blocks through the cipher with the key's chaining state */
static bool sym_blocks(capi_key *k, bool enc, BYTE *d, DWORD n)
{
    if (!n) return true;
    unsigned bl = sym_block(k->algid);
    EVP_CIPHER *c = sym_cipher(k);
    if (!c) return false;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    unsigned char last[16];
    if (!enc) memcpy(last, d + n - bl, bl);
    int l = 0, l2 = 0;
    bool ok = ctx && EVP_CipherInit_ex(ctx, c, NULL, k->key.data(), k->mode == 2 ? NULL : k->iv_cur, enc) && EVP_CIPHER_CTX_set_padding(ctx, 0) &&
              EVP_CipherUpdate(ctx, d, &l, d, (int)n) && EVP_CipherFinal_ex(ctx, d + l, &l2) && (DWORD)(l + l2) == n;
    EVP_CIPHER_CTX_free(ctx); EVP_CIPHER_free(c);
    if (ok && k->mode != 2) memcpy(k->iv_cur, enc ? d + n - bl : last, bl);
    return ok;
}
static void sym_reset(capi_key *k) { memcpy(k->iv_cur, k->iv, sizeof k->iv); k->rc4_ready = false; }

static WINAPI BOOL tt_CryptImportKey(ULONG_PTR prov, const BYTE *data, DWORD len, ULONG_PTR pub, DWORD flags, ULONG_PTR *out)
{
    (void)pub;
    if (!as_prov(prov) || !data || len < 12 || !out) return fail(ERROR_INVALID_PARAMETER);
    if (data[0] != 8 /* PLAINTEXTKEYBLOB */) return fail(NTE_BAD_TYPE);
    DWORD algid, kl; memcpy(&algid, data + 4, 4); memcpy(&kl, data + 8, 4);
    if (12 + (uint64_t)kl > len) return fail(NTE_BAD_KEY);
    if (algid == CALG_AES_) algid = kl == 16 ? CALG_AES_128_ : kl == 24 ? CALG_AES_192_ : kl == 32 ? CALG_AES_256_ : 0;
    if (sym_alg(algid)) {   /* a cipher key: its length must suit the algorithm */
        unsigned want = sym_keylen(algid, 0, false);
        if (algid == CALG_RC4_ ? kl < 5 || kl > 16 : kl != want) return fail(NTE_BAD_DATA_);
        *out = (ULONG_PTR)sym_new(algid, data + 12, kl, flags | CRYPT_NO_SALT_);
        return TRUE;
    }
    capi_key *k = new capi_key(); k->algid = algid; k->flags = flags; k->key.assign(data + 12, data + 12 + kl);   /* HMAC keys (CRYPT_IPSEC_HMAC_KEY), any length */
    *out = (ULONG_PTR)k;
    return TRUE;
}
static WINAPI BOOL tt_CryptDestroyKey(ULONG_PTR k) { capi_key *x = as_ckey(k); if (!x) return fail(NTE_BAD_KEY); OPENSSL_cleanse(x->key.data(), x->key.size()); OPENSSL_cleanse(x->S, sizeof x->S); x->magic = 0; delete x; return TRUE; }
static WINAPI BOOL tt_CryptGenKey(ULONG_PTR p, DWORD a, DWORD f, ULONG_PTR *k)
{
    capi_prov *pv = as_prov(p);
    if (!pv) return fail(ERROR_INVALID_HANDLE);
    if (!k) return fail(ERROR_INVALID_PARAMETER);
    *k = 0;
    if (a == 1 || a == 2) return fail(NTE_NOT_SUPPORTED);   /* AT_KEYEXCHANGE / AT_SIGNATURE: no key containers */
    if (!sym_alg(a)) return fail(NTE_BAD_ALGID);
    unsigned n = sym_keylen(a, f, pv->base);
    if (!n) return fail(NTE_BAD_FLAGS);
    unsigned char key[32];
    RAND_bytes(key, (int)n);
    *k = (ULONG_PTR)sym_new(a, key, n, f);
    OPENSSL_cleanse(key, sizeof key);
    return TRUE;
}
/* CryptDeriveKey: the key is the start of the hash value; when the hash is shorter than the key,
 * the documented extension: H(0x36-pad ^ hash) || H(0x5C-pad ^ hash) */
static WINAPI BOOL tt_CryptDeriveKey(ULONG_PTR p, DWORD a, ULONG_PTR hh, DWORD f, ULONG_PTR *k)
{
    capi_prov *pv = as_prov(p);
    capi_hash *h = as_chash(hh);
    BOOL r;
    if (!pv) r = fail(ERROR_INVALID_HANDLE);
    else if (!h) r = fail(NTE_BAD_HASH);
    else if (!k) r = fail(ERROR_INVALID_PARAMETER);
    else if (!sym_alg(a)) r = fail(NTE_BAD_ALGID);
    else if (!sym_keylen(a, f, pv->base)) r = fail(NTE_BAD_FLAGS);
    else if (!capi_start(h) || !h->h.finish()) r = fail(NTE_BAD_HASH);
    else {
        unsigned n = sym_keylen(a, f, pv->base), hl = h->h.vlen;
        unsigned char buf[2 * EVP_MAX_MD_SIZE];
        memcpy(buf, h->h.value, hl);
        /* AES-128 from a 16- or 20-byte hash takes the extension too (Windows, per Wine's tests) */
        bool pad = hl < n || (a == CALG_AES_128_ && (hl == 16 || hl == 20));
        if (pad) {
            unsigned char p1[64], p2[64];
            for (unsigned i = 0; i < 64; i++) { unsigned char v = i < hl ? h->h.value[i] : 0; p1[i] = v ^ 0x36; p2[i] = v ^ 0x5C; }
            unsigned l1 = 0, l2 = 0;
            EVP_Digest(p1, 64, buf, &l1, h->h.type, NULL);
            EVP_Digest(p2, 64, buf + l1, &l2, h->h.type, NULL);
        }
        *k = (ULONG_PTR)sym_new(a, buf, n, f, !pad && hl >= 16 ? buf + n : nullptr);   /* CRYPT_CREATE_SALT: the rest of the hash */
        OPENSSL_cleanse(buf, sizeof buf);
        r = TRUE;
    }
    if (tt_debug) TT_TRACE("CryptDeriveKey(alg %#x, flags %#x) -> %d\n", a, f, r);
    return r;
}
static WINAPI BOOL tt_CryptEncrypt(ULONG_PTR kk, ULONG_PTR hh, BOOL fin, DWORD f, BYTE *d, DWORD *l, DWORD bl)
{
    (void)f;
    capi_key *k = as_ckey(kk);
    if (!k || !sym_alg(k->algid)) return fail(NTE_BAD_KEY);
    if (!l) return fail(ERROR_INVALID_PARAMETER);
    capi_hash *h = hh ? as_chash(hh) : nullptr;
    if (hh && !h) return fail(NTE_BAD_HASH);
    unsigned b = sym_block(k->algid);
    DWORD n = *l, need = b && fin ? (n / b + 1) * b : n;
    if (b && !fin && n % b) return fail(NTE_BAD_DATA_);
    if (!d) { *l = need; return TRUE; }
    if (need > bl) { *l = need; return fail(ERROR_MORE_DATA); }
    if (h && (!capi_start(h) || !h->h.update(d, n))) return fail(NTE_BAD_HASH);
    if (!b) rc4_run(k, d, n);
    else {
        if (fin) memset(d + n, (int)(need - n), need - n);   /* PKCS#5 */
        if (!sym_blocks(k, true, d, need)) return fail(NTE_BAD_ALGID);
    }
    *l = need;
    if (fin) sym_reset(k);
    return TRUE;
}
static WINAPI BOOL tt_CryptDecrypt(ULONG_PTR kk, ULONG_PTR hh, BOOL fin, DWORD f, BYTE *d, DWORD *l)
{
    (void)f;
    capi_key *k = as_ckey(kk);
    if (!k || !sym_alg(k->algid)) return fail(NTE_BAD_KEY);
    if (!l || (!d && *l)) return fail(ERROR_INVALID_PARAMETER);
    capi_hash *h = hh ? as_chash(hh) : nullptr;
    if (hh && !h) return fail(NTE_BAD_HASH);
    unsigned b = sym_block(k->algid);
    DWORD n = *l;
    if (b && n % b) return fail(NTE_BAD_DATA_);
    if (!b) rc4_run(k, d, n);
    else {
        if (!sym_blocks(k, false, d, n)) return fail(NTE_BAD_ALGID);
        if (fin) {   /* strip and check the PKCS#5 padding */
            unsigned pad = n ? d[n - 1] : 0;
            bool ok = pad >= 1 && pad <= b && pad <= n;
            for (unsigned i = 0; ok && i < pad; i++) ok = d[n - 1 - i] == pad;
            if (!ok) { sym_reset(k); return fail(NTE_BAD_DATA_); }
            n -= pad;
        }
    }
    if (h && (!capi_start(h) || !h->h.update(d, n))) return fail(NTE_BAD_HASH);
    *l = n;
    if (fin) sym_reset(k);
    return TRUE;
}
/* PLAINTEXTKEYBLOB of an exportable session key */
static WINAPI BOOL tt_CryptExportKey(ULONG_PTR kk, ULONG_PTR e, DWORD t, DWORD f, BYTE *d, DWORD *l)
{
    (void)f;
    capi_key *k = as_ckey(kk);
    if (!k) return fail(NTE_BAD_KEY);
    if (!l) return fail(ERROR_INVALID_PARAMETER);
    if (e) return fail(NTE_BAD_KEY);   /* SIMPLEBLOB needs an exchange key: none exist */
    if (t != 8 /* PLAINTEXTKEYBLOB */) return fail(NTE_BAD_TYPE);
    if (!(k->flags & CRYPT_EXPORTABLE_)) return fail(NTE_BAD_KEY_STATE_);
    DWORD need = 12 + (DWORD)k->key.size();
    if (!d) { *l = need; return TRUE; }
    if (*l < need) { *l = need; return fail(ERROR_MORE_DATA); }
    d[0] = 8; d[1] = 2 /* CUR_BLOB_VERSION */; d[2] = d[3] = 0;
    DWORD kl = (DWORD)k->key.size();
    memcpy(d + 4, &k->algid, 4); memcpy(d + 8, &kl, 4); memcpy(d + 12, k->key.data(), kl);
    *l = need;
    return TRUE;
}
static BOOL put_param(const void *v, DWORD n, BYTE *d, DWORD *l)
{
    if (!d) { *l = n; return TRUE; }
    if (*l < n) { *l = n; return fail(ERROR_MORE_DATA); }
    memcpy(d, v, n); *l = n;
    return TRUE;
}
static WINAPI BOOL tt_CryptGetKeyParam(ULONG_PTR kk, DWORD param, BYTE *d, DWORD *l, DWORD f)
{
    (void)f;
    capi_key *k = as_ckey(kk);
    if (!k) return fail(NTE_BAD_KEY);
    if (!l) return fail(ERROR_INVALID_PARAMETER);
    DWORD v;
    switch (param) {
    case 7: v = k->algid; break;                                                      /* KP_ALGID */
    case 8: v = sym_block(k->algid) * 8; break;                                       /* KP_BLOCKLEN */
    case 9: v = (DWORD)k->key.size() * 8; if (k->algid == CALG_DES_ || k->algid == CALG_3DES_ || k->algid == CALG_3DES_112_) v = v / 8 * 7; break;   /* KP_KEYLEN: without parity bits */
    case 4: v = sym_block(k->algid) ? k->mode : 0; break;                              /* KP_MODE: 0 for RC4 */
    case 3: v = 1; break;                                                             /* KP_PADDING: PKCS5_PADDING */
    case 6: v = 0x3F | ((k->flags & CRYPT_EXPORTABLE_) ? 4 : 0); break;              /* KP_PERMISSIONS */
    case 1: { unsigned b = sym_block(k->algid); if (!b) return fail(NTE_BAD_TYPE); return put_param(k->iv, b, d, l); }   /* KP_IV */
    case 2: return put_param(k->salt.data(), (DWORD)k->salt.size(), d, l);            /* KP_SALT */
    default: return fail(NTE_BAD_TYPE);
    }
    return put_param(&v, 4, d, l);
}
static WINAPI BOOL tt_CryptSetKeyParam(ULONG_PTR kk, DWORD param, const BYTE *d, DWORD f)
{
    (void)f;
    capi_key *k = as_ckey(kk);
    if (!k) return fail(NTE_BAD_KEY);
    if (!d) return fail(ERROR_INVALID_PARAMETER);
    unsigned b = sym_block(k->algid);
    switch (param) {
    case 1: if (!b) return fail(NTE_BAD_TYPE); memcpy(k->iv, d, b); sym_reset(k); return TRUE;   /* KP_IV */
    case 4: {                                                                                       /* KP_MODE */
        DWORD m; memcpy(&m, d, 4);
        if (!b) return fail(NTE_BAD_TYPE);
        if (m != 1 && m != 2) return fail(NTE_BAD_DATA_);   /* CBC, ECB (OFB/CFB not supported) */
        k->mode = m; sym_reset(k); return TRUE;
    }
    case 3: { DWORD m; memcpy(&m, d, 4); return m == 1 ? TRUE : fail(NTE_BAD_DATA_); }   /* KP_PADDING: PKCS5 only */
    case 2: if (k->salt.empty()) return fail(NTE_BAD_TYPE); memcpy(k->salt.data(), d, k->salt.size()); sym_reset(k); return TRUE;   /* KP_SALT */
    default: return fail(NTE_BAD_TYPE);
    }
}
static WINAPI BOOL tt_CryptGetUserKey(ULONG_PTR p, DWORD s, ULONG_PTR *k) { (void)p; (void)s; if (k) *k = 0; return fail(0x8009000D /* NTE_NO_KEY */); }
static WINAPI BOOL tt_CryptSignHashW(ULONG_PTR h, DWORD s, const WCHAR *d, DWORD f, BYTE *sig, DWORD *l) { (void)h; (void)s; (void)d; (void)f; (void)sig; (void)l; return fail(NTE_NOT_SUPPORTED); }
static WINAPI BOOL tt_CryptVerifySignatureW(ULONG_PTR h, const BYTE *sig, DWORD l, ULONG_PTR k, const WCHAR *d, DWORD f) { (void)h; (void)sig; (void)l; (void)k; (void)d; (void)f; return fail(NTE_NOT_SUPPORTED); }

/* ================================================================== crypt32: certificates */

namespace {
struct BLOB_ { DWORD cbData; BYTE *pbData; };
struct ALGID_ { char *pszObjId; BLOB_ Parameters; };
struct BITBLOB_ { DWORD cbData; BYTE *pbData; DWORD cUnusedBits; };
struct SPKI_ { ALGID_ Algorithm; BITBLOB_ PublicKey; };
struct EXT_ { char *pszObjId; BOOL fCritical; BLOB_ Value; };
struct FT_ { DWORD lo, hi; };
struct CERT_INFO_ { DWORD dwVersion; BLOB_ SerialNumber; ALGID_ SignatureAlgorithm; BLOB_ Issuer; FT_ NotBefore, NotAfter; BLOB_ Subject;
                    SPKI_ SubjectPublicKeyInfo; BITBLOB_ IssuerUniqueId, SubjectUniqueId; DWORD cExtension; EXT_ *rgExtension; };
struct CERT_CONTEXT_ { DWORD dwCertEncodingType; BYTE *pbCertEncoded; DWORD cbCertEncoded; CERT_INFO_ *pCertInfo; void *hCertStore; };
TT_ASSERT64(sizeof(CERT_INFO_) == 208 && sizeof(CERT_CONTEXT_) == 40, "crypt32 x64 layouts");

struct cert_store;
struct cert {
    CERT_CONTEXT_ ctx;                 /* first: PCCERT_CONTEXT points here */
    LONG refs = 1;
    std::vector<unsigned char> sha1_cache, md5_cache;   /* computed once (CertFindCertificateInStore runs often) */
    pthread_mutex_t hash_lock = PTHREAD_MUTEX_INITIALIZER;
    X509 *x = nullptr;
    std::vector<unsigned char> der;
    CERT_INFO_ info{};
    std::deque<std::vector<unsigned char>> blobs;    /* storage behind CERT_INFO pointers (deque: elements never move) */
    std::deque<std::string> oids;
    std::vector<EXT_> exts;
    std::vector<std::pair<DWORD, std::vector<unsigned char>>> props;
};
struct cert_store { DWORD magic = 0x53545245; LONG refs = 1; std::string name; std::vector<cert *> certs; pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER; bool system = false; };
cert *as_cert(const void *c) { return (cert *)c; }
cert_store *as_store(void *s) { cert_store *x = (cert_store *)s; return x && x->magic == 0x53545245 ? x : nullptr; }

BYTE *keep(cert *c, const unsigned char *p, size_t n) { c->blobs.emplace_back(p, p + n); return c->blobs.back().empty() ? nullptr : c->blobs.back().data(); }
char *keep_oid(cert *c, const ASN1_OBJECT *o)
{
    char buf[128]; OBJ_obj2txt(buf, sizeof buf, o, 1);
    c->oids.emplace_back(buf);
    return (char *)c->oids.back().c_str();
}
FT_ asn1_to_ft(const ASN1_TIME *t)
{
    struct tm tm = {}; FT_ f = { 0, 0 };
    if (!t || !ASN1_TIME_to_tm(t, &tm)) return f;
    int64_t secs = timegm(&tm);
    uint64_t v = (uint64_t)(secs + 11644473600LL) * 10000000ull;
    f.lo = (DWORD)v; f.hi = (DWORD)(v >> 32);
    return f;
}
void name_blob(cert *c, const X509_NAME *n, BLOB_ *out)
{
    unsigned char *der = NULL; int l = i2d_X509_NAME((X509_NAME *)n, &der);
    if (l > 0) { out->pbData = keep(c, der, (size_t)l); out->cbData = (DWORD)l; }
    OPENSSL_free(der);
}
/* build a context from DER; fills CERT_INFO from the parsed certificate */
cert *cert_from_der(const BYTE *der, DWORD len)
{
    const unsigned char *p = der;
    X509 *x = d2i_X509(NULL, &p, (long)len);
    if (!x) return nullptr;
    cert *c = new cert();

    c->x = x; c->der.assign(der, der + len);
    c->ctx.dwCertEncodingType = 1 /* X509_ASN_ENCODING */; c->ctx.pbCertEncoded = c->der.data(); c->ctx.cbCertEncoded = len;
    c->ctx.pCertInfo = &c->info;
    CERT_INFO_ &i = c->info;
    i.dwVersion = (DWORD)X509_get_version(x);
    /* CryptoAPI keeps serial numbers little-endian */
    const ASN1_INTEGER *sn = X509_get0_serialNumber(x);
    BIGNUM *bn = ASN1_INTEGER_to_BN(sn, NULL);
    std::vector<unsigned char> s(BN_num_bytes(bn) ? BN_num_bytes(bn) : 1);
    BN_bn2bin(bn, s.data()); BN_free(bn);
    if (s[0] & 0x80) s.insert(s.begin(), 0);   /* keep it positive in two's complement */
    std::vector<unsigned char> le(s.rbegin(), s.rend());
    i.SerialNumber.pbData = keep(c, le.data(), le.size()); i.SerialNumber.cbData = (DWORD)le.size();
    const X509_ALGOR *sig = X509_get0_tbs_sigalg(x);
    const ASN1_OBJECT *sigobj; X509_ALGOR_get0(&sigobj, NULL, NULL, sig);
    i.SignatureAlgorithm.pszObjId = keep_oid(c, sigobj);
    name_blob(c, X509_get_issuer_name(x), &i.Issuer);
    name_blob(c, X509_get_subject_name(x), &i.Subject);
    i.NotBefore = asn1_to_ft(X509_get0_notBefore(x)); i.NotAfter = asn1_to_ft(X509_get0_notAfter(x));
    const X509_PUBKEY *pk = X509_get_X509_PUBKEY(x);
    const unsigned char *kp; int kl; X509_ALGOR *ka; ASN1_OBJECT *kobj;
    if (pk && X509_PUBKEY_get0_param(&kobj, &kp, &kl, &ka, pk)) {
        i.SubjectPublicKeyInfo.Algorithm.pszObjId = keep_oid(c, kobj);
        int ptype; const void *pval; X509_ALGOR_get0(NULL, &ptype, &pval, ka);
        if (ptype != V_ASN1_UNDEF) {
            ASN1_TYPE *t = ASN1_TYPE_new(); ASN1_TYPE_set1(t, ptype, pval);
            unsigned char *d = NULL; int dl = i2d_ASN1_TYPE(t, &d);
            if (dl > 0) { i.SubjectPublicKeyInfo.Algorithm.Parameters.pbData = keep(c, d, (size_t)dl); i.SubjectPublicKeyInfo.Algorithm.Parameters.cbData = (DWORD)dl; }
            OPENSSL_free(d); ASN1_TYPE_free(t);
        }
        i.SubjectPublicKeyInfo.PublicKey.pbData = keep(c, kp, (size_t)kl); i.SubjectPublicKeyInfo.PublicKey.cbData = (DWORD)kl;
    }
    int n = X509_get_ext_count(x);
    c->exts.resize(n > 0 ? n : 0);
    for (int k = 0; k < n; k++) {
        const X509_EXTENSION *e = X509_get_ext(x, k);
        EXT_ &out = c->exts[k];
        out.pszObjId = keep_oid(c, X509_EXTENSION_get_object(e));
        out.fCritical = X509_EXTENSION_get_critical(e);
        const ASN1_OCTET_STRING *v = X509_EXTENSION_get_data(e);
        out.Value.pbData = keep(c, ASN1_STRING_get0_data(v), (size_t)asn1_len(v)); out.Value.cbData = (DWORD)asn1_len(v);
    }
    i.cExtension = (DWORD)c->exts.size(); i.rgExtension = c->exts.empty() ? nullptr : c->exts.data();
    return c;
}
void cert_release(cert *c)
{
    if (c && !__atomic_sub_fetch(&c->refs, 1, __ATOMIC_ACQ_REL)) { X509_free(c->x); delete c; }
}
cert *cert_addref(cert *c) { if (c) __atomic_add_fetch(&c->refs, 1, __ATOMIC_ACQ_REL); return c; }

std::vector<cert *> load_ca_bundle(void)
{
    std::vector<cert *> v;
    const char *paths[] = { getenv("SSL_CERT_FILE"), "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem" };
    for (const char *path : paths) {
        if (!path) continue;
        FILE *f = fopen(path, "r");
        if (!f) continue;
        X509 *x;
        while ((x = PEM_read_X509(f, NULL, NULL, NULL))) {
            unsigned char *der = NULL; int l = i2d_X509(x, &der);
            if (l > 0) { cert *c = cert_from_der(der, (DWORD)l); if (c) v.push_back(c); }
            OPENSSL_free(der); X509_free(x);
        }
        fclose(f);
        break;
    }
    return v;
}
pthread_mutex_t sys_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<cert_store *> *system_stores;
/* system stores are shared for the process: ROOT/AuthRoot hold the host's CAs */
cert_store *system_store(const std::string &name)
{
    std::string n = name; for (auto &ch : n) ch = (char)toupper((unsigned char)ch);
    if (n == "AUTHROOT") n = "ROOT";
    tt::ScopedLock l(sys_lock);
    if (!system_stores) system_stores = new std::vector<cert_store *>();
    for (cert_store *s : *system_stores) if (s->name == n) { __atomic_add_fetch(&s->refs, 1, __ATOMIC_ACQ_REL); return s; }
    cert_store *s = new cert_store(); s->name = n; s->system = true; s->refs = 2;   /* one reference stays with the list */
    if (n == "ROOT") for (cert *c : load_ca_bundle()) { c->ctx.hCertStore = s; s->certs.push_back(c); }
    system_stores->push_back(s);
    return s;
}
void sha_of_uncached(const cert *c, const EVP_MD *md, std::vector<unsigned char> &out);
void sha_of(const cert *c, const EVP_MD *md, std::vector<unsigned char> &out)
{
    cert *m = const_cast<cert *>(c);
    std::vector<unsigned char> *cache = md == EVP_sha1() ? &m->sha1_cache : md == EVP_md5() ? &m->md5_cache : nullptr;
    if (!cache) { sha_of_uncached(c, md, out); return; }
    tt::ScopedLock l(m->hash_lock);
    if (cache->empty()) sha_of_uncached(c, md, *cache);
    out = *cache;
}
void sha_of_uncached(const cert *c, const EVP_MD *md, std::vector<unsigned char> &out)
{
    unsigned char h[EVP_MAX_MD_SIZE]; unsigned l = 0;
    EVP_Digest(c->der.data(), c->der.size(), h, &l, md, NULL);
    out.assign(h, h + l);
}
std::string rdn_string(const X509_NAME *n)
{
    BIO *b = BIO_new(BIO_s_mem());
    X509_NAME_print_ex(b, n, 0, XN_FLAG_SEP_COMMA_PLUS | XN_FLAG_DN_REV | ASN1_STRFLGS_UTF8_CONVERT);
    char *d; long l = BIO_get_mem_data(b, &d);
    std::string s(d, (size_t)l); BIO_free(b);
    return s;
}
std::string name_attr(const X509_NAME *n, int nid)
{
    int i = X509_NAME_get_index_by_NID((X509_NAME *)n, nid, -1);
    if (i < 0) return "";
    const ASN1_STRING *d = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(n, i));
    unsigned char *u = NULL; int l = ASN1_STRING_to_UTF8(&u, d);
    std::string s = l > 0 ? std::string((char *)u, (size_t)l) : ""; OPENSSL_free(u);
    return s;
}
} // namespace

static WINAPI void *tt_CertOpenStore(const char *provider, DWORD enc, ULONG_PTR prov, DWORD flags, const void *para)
{
    (void)enc; (void)prov; (void)flags;
    uintptr_t id = (uintptr_t)provider;
    std::string pname = id >= 0x10000 ? std::string(provider) : "";
    if (id == 10 /* SYSTEM_W */ || id == 13 /* SYSTEM_REGISTRY_W */ || id == 14 /* PHYSICAL_W */) return system_store(wstr8((const WCHAR *)para));
    if (id == 9 || pname == "System") return system_store(para ? (const char *)para : "");
    if (id == 2 /* MEMORY */ || id == 11 /* COLLECTION */ || pname == "Memory" || pname == "Collection") return new cert_store();
    tt_set_last_error((DWORD)0x80092003 /* CRYPT_E_UNKNOWN_STORE_PROV... ERROR_FILE_NOT_FOUND */);
    return NULL;
}
static WINAPI void *tt_CertOpenSystemStoreW(ULONG_PTR prov, const WCHAR *name) { (void)prov; return name ? system_store(wstr8(name)) : NULL; }
static WINAPI void *tt_CertOpenSystemStoreA(ULONG_PTR prov, const char *name) { (void)prov; return name ? system_store(name) : NULL; }
/* CertControlStore: the stores here are snapshots that never change behind the caller's back, so
 * RESYNC/COMMIT succeed at once and a change-notification event is accepted and never signalled. */
static WINAPI BOOL tt_CertControlStore(void *s, DWORD flags, DWORD ctrl, const void *para)
{
    (void)flags; (void)para;
    if (!as_store(s)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    switch (ctrl) {
    case 1: /* CERT_STORE_CTRL_RESYNC */ case 2: /* NOTIFY_CHANGE */ case 3: /* COMMIT */
    case 4: /* AUTO_RESYNC */ case 5: /* CANCEL_NOTIFY */
        return TRUE;
    default: tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;   /* Windows: E_INVALIDARG */
    }
}
static WINAPI void *tt_CertDuplicateStore(void *s) { cert_store *x = as_store(s); if (x) __atomic_add_fetch(&x->refs, 1, __ATOMIC_ACQ_REL); return s; }
static WINAPI BOOL tt_CertCloseStore(void *s, DWORD flags)
{
    (void)flags;
    cert_store *x = as_store(s);
    if (!x) return s == NULL;
    if (!__atomic_sub_fetch(&x->refs, 1, __ATOMIC_ACQ_REL)) {
        for (cert *c : x->certs) { c->ctx.hCertStore = NULL; cert_release(c); }
        x->magic = 0; delete x;
    }
    return TRUE;
}
static WINAPI const CERT_CONTEXT_ *tt_CertEnumCertificatesInStore(void *s, const CERT_CONTEXT_ *prev)
{
    cert_store *x = as_store(s);
    if (!x) { tt_set_last_error((DWORD)E_INVALIDARG); return NULL; }
    tt::ScopedLock l(x->lock);
    size_t i = 0;
    if (prev) { for (; i < x->certs.size(); i++) if (&x->certs[i]->ctx == prev) { i++; break; } }
    if (prev) cert_release(as_cert(prev));
    if (i >= x->certs.size()) { tt_set_last_error((DWORD)CRYPT_E_NOT_FOUND); return NULL; }
    return &cert_addref(x->certs[i])->ctx;
}
static WINAPI const CERT_CONTEXT_ *tt_CertDuplicateCertificateContext(const CERT_CONTEXT_ *c) { return c ? &cert_addref(as_cert(c))->ctx : NULL; }
static WINAPI BOOL tt_CertFreeCertificateContext(const CERT_CONTEXT_ *c) { if (c) cert_release(as_cert(c)); return TRUE; }
static WINAPI const CERT_CONTEXT_ *tt_CertCreateCertificateContext(DWORD enc, const BYTE *der, DWORD len)
{
    (void)enc;
    cert *c = der ? cert_from_der(der, len) : nullptr;
    if (!c) { tt_set_last_error((DWORD)CRYPT_E_ASN1_BADTAG); return NULL; }
    return &c->ctx;
}
static BOOL store_add(cert_store *x, cert *c, DWORD disp, const CERT_CONTEXT_ **out)
{
    tt::ScopedLock l(x->lock);
    for (size_t i = 0; i < x->certs.size(); i++) if (x->certs[i]->der == c->der) {
        if (disp == 1 /* NEW */) { cert_release(c); tt_set_last_error((DWORD)CRYPT_E_EXISTS); return FALSE; }
        if (disp == 2 /* USE_EXISTING */ || disp == 5 /* REPLACE_EXISTING_INHERIT */ || disp == 6) { cert_release(c); if (out) *out = &cert_addref(x->certs[i])->ctx; return TRUE; }
        if (disp == 3 /* REPLACE_EXISTING */) { x->certs[i]->ctx.hCertStore = NULL; cert_release(x->certs[i]); x->certs.erase(x->certs.begin() + (long)i); break; }
    }
    c->ctx.hCertStore = x;
    x->certs.push_back(c);
    if (out) *out = &cert_addref(c)->ctx;
    return TRUE;
}
static WINAPI BOOL tt_CertAddEncodedCertificateToStore(void *s, DWORD enc, const BYTE *der, DWORD len, DWORD disp, const CERT_CONTEXT_ **out)
{
    (void)enc;
    cert_store *x = as_store(s); if (out) *out = NULL;
    if (!x) { tt_set_last_error((DWORD)E_INVALIDARG); return FALSE; }
    cert *c = der ? cert_from_der(der, len) : nullptr;
    if (!c) { tt_set_last_error((DWORD)CRYPT_E_ASN1_BADTAG); return FALSE; }
    return store_add(x, c, disp, out);
}
static WINAPI BOOL tt_CertAddCertificateContextToStore(void *s, const CERT_CONTEXT_ *ctx, DWORD disp, const CERT_CONTEXT_ **out)
{
    cert_store *x = as_store(s); if (out) *out = NULL;
    if (!x || !ctx) { tt_set_last_error((DWORD)E_INVALIDARG); return FALSE; }
    cert *c = cert_from_der(ctx->pbCertEncoded, ctx->cbCertEncoded);
    if (!c) return FALSE;
    return store_add(x, c, disp, out);
}
static WINAPI BOOL tt_CertDeleteCertificateFromStore(const CERT_CONTEXT_ *ctx)
{
    if (!ctx) return FALSE;
    cert *c = as_cert(ctx); cert_store *x = as_store(c->ctx.hCertStore);
    if (x) {
        tt::ScopedLock l(x->lock);
        for (size_t i = 0; i < x->certs.size(); i++) if (x->certs[i] == c) { x->certs.erase(x->certs.begin() + (long)i); c->ctx.hCertStore = NULL; cert_release(c); break; }
    }
    cert_release(c);   /* the caller's reference */
    return TRUE;
}
static WINAPI BOOL tt_CertAddStoreToCollection(void *coll, void *sib, DWORD flags, DWORD prio)
{
    (void)flags; (void)prio;
    cert_store *c = as_store(coll), *s = as_store(sib);
    if (!c || !s) return FALSE;
    if (c == s) return TRUE;
    std::vector<cert *> add;   /* one lock at a time: no lock-order inversion between stores */
    { tt::ScopedLock l(s->lock); for (cert *x : s->certs) add.push_back(cert_addref(x)); }
    tt::ScopedLock l2(c->lock);
    /* one entry per certificate: ROOT and AuthRoot are the same store here, and a context that
     * appeared twice would make CertEnum/CertFind(prev) cycle between its two positions forever */
    for (cert *x : add) {
        if (std::find(c->certs.begin(), c->certs.end(), x) != c->certs.end()) { cert_release(x); continue; }
        c->certs.push_back(x);
    }
    return TRUE;
}
static WINAPI BOOL tt_CertGetCertificateContextProperty(const CERT_CONTEXT_ *ctx, DWORD id, void *data, DWORD *len)
{
    if (!ctx || !len) { tt_set_last_error((DWORD)E_INVALIDARG); return FALSE; }
    cert *c = as_cert(ctx);
    std::vector<unsigned char> v;
    bool found = false;
    for (auto &p : c->props) if (p.first == id) { v = p.second; found = true; }
    if (!found) switch (id) {
        case 3: sha_of(c, EVP_sha1(), v); found = true; break;       /* CERT_SHA1_HASH_PROP_ID (= CERT_HASH_PROP_ID) */
        case 4: sha_of(c, EVP_md5(), v); found = true; break;        /* CERT_MD5_HASH_PROP_ID */
        case 107: sha_of(c, EVP_sha256(), v); found = true; break;   /* CERT_SHA256_HASH_PROP_ID */
        case 20: {                                                   /* CERT_KEY_IDENTIFIER_PROP_ID: SKI or SHA-1 of the key */
            const ASN1_OCTET_STRING *ski = X509_get0_subject_key_id(c->x);
            if (ski) v.assign(ASN1_STRING_get0_data(ski), ASN1_STRING_get0_data(ski) + asn1_len(ski));
            else { unsigned char h[20]; unsigned l = 0; BITBLOB_ &k = c->info.SubjectPublicKeyInfo.PublicKey; EVP_Digest(k.pbData, k.cbData, h, &l, EVP_sha1(), NULL); v.assign(h, h + l); }
            found = true; break;
        }
        default: break;
    }
    if (!found) { tt_set_last_error((DWORD)CRYPT_E_NOT_FOUND); return FALSE; }
    if (!data) { *len = (DWORD)v.size(); return TRUE; }
    if (*len < v.size()) { *len = (DWORD)v.size(); tt_set_last_error(ERROR_MORE_DATA); return FALSE; }
    memcpy(data, v.data(), v.size()); *len = (DWORD)v.size();
    return TRUE;
}
static WINAPI BOOL tt_CertSetCertificateContextProperty(const CERT_CONTEXT_ *ctx, DWORD id, DWORD flags, const void *data)
{
    (void)flags;
    if (!ctx) return FALSE;
    cert *c = as_cert(ctx);
    for (auto it = c->props.begin(); it != c->props.end(); ++it) if (it->first == id) { c->props.erase(it); break; }
    if (!data) return TRUE;
    const BLOB_ *b = (const BLOB_ *)data;   /* most properties are CRYPT_DATA_BLOBs */
    c->props.emplace_back(id, std::vector<unsigned char>(b->pbData, b->pbData + b->cbData));
    return TRUE;
}
static WINAPI DWORD tt_CertGetNameStringW(const CERT_CONTEXT_ *ctx, DWORD type, DWORD flags, void *para, WCHAR *out, DWORD cch)
{
    std::string s;
    if (ctx) {
        cert *c = as_cert(ctx);
        const X509_NAME *n = (flags & 1) ? X509_get_issuer_name(c->x) : X509_get_subject_name(c->x);
        switch (type) {
        case 1: s = name_attr(n, NID_pkcs9_emailAddress); break;                                   /* EMAIL */
        case 2: s = rdn_string(n); break;                                                         /* RDN */
        case 3: if (para) { ASN1_OBJECT *o = OBJ_txt2obj((const char *)para, 1); if (o) { s = name_attr(n, OBJ_obj2nid(o)); ASN1_OBJECT_free(o); } } break;   /* ATTR */
        case 4: case 5: case 6: case 8: {                                                         /* SIMPLE/FRIENDLY_DISPLAY, DNS, URL */
            if (type == 6 && !(flags & 1)) {
                GENERAL_NAMES *san = (GENERAL_NAMES *)X509_get_ext_d2i(c->x, NID_subject_alt_name, NULL, NULL);
                for (int i = 0; san && i < sk_GENERAL_NAME_num(san) && s.empty(); i++) {
                    GENERAL_NAME *g = sk_GENERAL_NAME_value(san, i);
                    if (g->type == GEN_DNS) s.assign((const char *)ASN1_STRING_get0_data(g->d.dNSName), (size_t)asn1_len(g->d.dNSName));
                }
                GENERAL_NAMES_free(san);
            }
            if (s.empty()) s = name_attr(n, NID_commonName);
            if (s.empty() && type != 6) s = name_attr(n, NID_organizationalUnitName);
            if (s.empty() && type != 6) s = name_attr(n, NID_organizationName);
            break;
        }
        default: break;
        }
    }
    WCHAR *w = tt_u2w(s.c_str(), -1); DWORD n = (DWORD)tt_wcslen(w);
    if (!out || !cch) { free(w); return n + 1; }
    if (n >= cch) n = cch - 1;
    memcpy(out, w, n * 2); out[n] = 0; free(w);
    return n + 1;
}
static WINAPI DWORD tt_CertGetNameStringA(const CERT_CONTEXT_ *ctx, DWORD type, DWORD flags, void *para, char *out, DWORD cch)
{
    WCHAR w[1024]; DWORD n = tt_CertGetNameStringW(ctx, type, flags, para, w, 1024);
    char *u = tt_w2u(w, -1); DWORD l = (DWORD)strlen(u);
    if (!out || !cch) { free(u); return l + 1; }
    if (l >= cch) l = cch - 1;
    memcpy(out, u, l); out[l] = 0; free(u);
    (void)n;
    return l + 1;
}
static WINAPI DWORD tt_CertNameToStrW(DWORD enc, const BLOB_ *name, DWORD type, WCHAR *out, DWORD cch)
{
    (void)enc; (void)type;
    std::string s;
    if (name && name->pbData) { const unsigned char *p = name->pbData; X509_NAME *n = d2i_X509_NAME(NULL, &p, (long)name->cbData); if (n) { s = rdn_string(n); X509_NAME_free(n); } }
    WCHAR *w = tt_u2w(s.c_str(), -1); DWORD l = (DWORD)tt_wcslen(w);
    if (!out || !cch) { free(w); return l + 1; }
    if (l >= cch) l = cch - 1;
    memcpy(out, w, l * 2); out[l] = 0; free(w);
    return l + 1;
}
static WINAPI const CERT_CONTEXT_ *tt_CertFindCertificateInStore(void *s, DWORD enc, DWORD fflags, DWORD type, const void *para, const CERT_CONTEXT_ *prev)
{
    (void)enc; (void)fflags;
    cert_store *st = as_store(s);
    if (!st) { tt_set_last_error((DWORD)E_INVALIDARG); return NULL; }
    std::vector<cert *> snap;   /* one pass over a snapshot: no lock per step, no search for prev per step */
    {
        tt::ScopedLock l(st->lock);
        size_t i = 0;
        if (prev) { for (; i < st->certs.size(); i++) if (&st->certs[i]->ctx == prev) { i++; break; } }
        for (; i < st->certs.size(); i++) snap.push_back(cert_addref(st->certs[i]));
    }
    if (prev) cert_release(as_cert(prev));
    const CERT_CONTEXT_ *found = NULL;
    for (cert *x : snap) {
        const CERT_CONTEXT_ *c = &x->ctx; bool m = false;
        if (found) { cert_release(x); continue; }
        switch (type) {
        case 0: m = true; break;                                                                  /* CERT_FIND_ANY */
        case 0x10000: case 0x40000: case 0x80000 + 0: {                                          /* SHA1_HASH / MD5_HASH */
            const BLOB_ *b = (const BLOB_ *)para; std::vector<unsigned char> h;
            sha_of(x, type == 0x40000 ? EVP_md5() : EVP_sha1(), h);
            m = b && b->cbData == h.size() && !memcmp(b->pbData, h.data(), h.size());
            break;
        }
        case 0x80007: case 0x80004: {                                                             /* SUBJECT_STR_W / ISSUER_STR_W */
            std::string needle = wstr8((const WCHAR *)para), hay = rdn_string(type == 0x80004 ? X509_get_issuer_name(x->x) : X509_get_subject_name(x->x));
            for (auto &ch : needle) ch = (char)tolower((unsigned char)ch);
            for (auto &ch : hay) ch = (char)tolower((unsigned char)ch);
            m = hay.find(needle) != std::string::npos;
            break;
        }
        case 0x20007: case 0x20004: {                                                             /* SUBJECT_NAME / ISSUER_NAME */
            const BLOB_ *b = (const BLOB_ *)para; const BLOB_ &n = type == 0x20004 ? x->info.Issuer : x->info.Subject;
            m = b && b->cbData == n.cbData && !memcmp(b->pbData, n.pbData, n.cbData);
            break;
        }
        case 0xB0000: { const CERT_INFO_ *ci = (const CERT_INFO_ *)para;                         /* SUBJECT_CERT: issuer + serial */
            m = ci && ci->Issuer.cbData == x->info.Issuer.cbData && !memcmp(ci->Issuer.pbData, x->info.Issuer.pbData, ci->Issuer.cbData) &&
                ci->SerialNumber.cbData == x->info.SerialNumber.cbData && !memcmp(ci->SerialNumber.pbData, x->info.SerialNumber.pbData, ci->SerialNumber.cbData);
            break; }
        case 0xD0000: { const CERT_CONTEXT_ *o = (const CERT_CONTEXT_ *)para; m = o && o->cbCertEncoded == c->cbCertEncoded && !memcmp(o->pbCertEncoded, c->pbCertEncoded, c->cbCertEncoded); break; }
        default: break;
        }
        if (m) found = c; else cert_release(x);   /* the found one keeps its reference for the caller */
    }
    if (!found) tt_set_last_error((DWORD)CRYPT_E_NOT_FOUND);
    return found;
}
static WINAPI LONG tt_CertVerifyTimeValidity(const FT_ *t, const CERT_INFO_ *i)
{
    uint64_t now;
    if (t) now = ((uint64_t)t->hi << 32) | t->lo;
    else { struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts); now = (uint64_t)(ts.tv_sec + 11644473600LL) * 10000000ull; }
    uint64_t nb = ((uint64_t)i->NotBefore.hi << 32) | i->NotBefore.lo, na = ((uint64_t)i->NotAfter.hi << 32) | i->NotAfter.lo;
    return now < nb ? -1 : now > na ? 1 : 0;
}
static WINAPI BOOL tt_CertCompareCertificate(DWORD enc, const CERT_INFO_ *a, const CERT_INFO_ *b)
{
    (void)enc;
    return a && b && a->Issuer.cbData == b->Issuer.cbData && !memcmp(a->Issuer.pbData, b->Issuer.pbData, a->Issuer.cbData) &&
           a->SerialNumber.cbData == b->SerialNumber.cbData && !memcmp(a->SerialNumber.pbData, b->SerialNumber.pbData, a->SerialNumber.cbData);
}
static WINAPI BOOL tt_CertCompareCertificateName(DWORD enc, const BLOB_ *a, const BLOB_ *b) { (void)enc; return a && b && a->cbData == b->cbData && !memcmp(a->pbData, b->pbData, a->cbData); }
static WINAPI EXT_ *tt_CertFindExtension(const char *oid, DWORD n, EXT_ *exts)
{
    for (DWORD i = 0; i < n && oid; i++) if (exts[i].pszObjId && !strcmp(exts[i].pszObjId, oid)) return &exts[i];
    return NULL;
}
static WINAPI BOOL tt_CertGetIntendedKeyUsage(DWORD enc, const CERT_INFO_ *i, BYTE *u, DWORD n) { (void)enc; (void)i; if (u && n) memset(u, 0, n); return FALSE; }
static WINAPI BOOL tt_CertGetEnhancedKeyUsage(const CERT_CONTEXT_ *c, DWORD f, void *u, DWORD *n) { (void)c; (void)f; (void)u; if (n) *n = 0; tt_set_last_error((DWORD)CRYPT_E_NOT_FOUND); return FALSE; }

/* ---- certificate chains through OpenSSL's verifier ---- */
namespace {
struct TRUST_STATUS_ { DWORD dwErrorStatus, dwInfoStatus; };
struct CHAIN_ELEMENT_ { DWORD cbSize; const CERT_CONTEXT_ *pCertContext; TRUST_STATUS_ TrustStatus; void *pRevocationInfo, *pIssuanceUsage, *pApplicationUsage; WCHAR *pwszExtendedErrorInfo; };
struct SIMPLE_CHAIN_ { DWORD cbSize; TRUST_STATUS_ TrustStatus; DWORD cElement; CHAIN_ELEMENT_ **rgpElement; void *pTrustListInfo; BOOL fHasRevocationFreshnessTime; DWORD dwRevocationFreshnessTime; };
struct CHAIN_CONTEXT_ { DWORD cbSize; TRUST_STATUS_ TrustStatus; DWORD cChain; SIMPLE_CHAIN_ **rgpChain; DWORD cLowerQualityChainContext; void *rgpLowerQualityChainContext;
                        BOOL fHasRevocationFreshnessTime; DWORD dwRevocationFreshnessTime; DWORD dwCreateFlags; GUID ChainId; };
struct chain_holder { CHAIN_CONTEXT_ ctx; SIMPLE_CHAIN_ simple; SIMPLE_CHAIN_ *simple_p; std::vector<CHAIN_ELEMENT_> elems; std::vector<CHAIN_ELEMENT_ *> elem_p; LONG refs = 1; };
enum : DWORD { CERT_TRUST_IS_NOT_TIME_VALID = 0x1, CERT_TRUST_IS_NOT_SIGNATURE_VALID = 0x8, CERT_TRUST_IS_UNTRUSTED_ROOT = 0x20,
               CERT_TRUST_IS_PARTIAL_CHAIN = 0x10000, CERT_TRUST_HAS_EXACT_MATCH_ISSUER = 0x1, CERT_TRUST_IS_SELF_SIGNED = 0x8 };
}
static WINAPI BOOL tt_CertGetCertificateChain(void *engine, const CERT_CONTEXT_ *leaf, const FT_ *time, void *additional, void *para, DWORD flags, void *res, const CHAIN_CONTEXT_ **out)
{
    (void)engine; (void)para; (void)res;
    if (!leaf || !out) { tt_set_last_error((DWORD)E_INVALIDARG); return FALSE; }
    X509_STORE *trust = X509_STORE_new();
    cert_store *root = system_store("ROOT");
    { tt::ScopedLock l(root->lock); for (cert *c : root->certs) X509_STORE_add_cert(trust, c->x); }
    STACK_OF(X509) *untrusted = sk_X509_new_null();
    cert_store *extra = as_store(additional);
    if (extra) { tt::ScopedLock l(extra->lock); for (cert *c : extra->certs) sk_X509_push(untrusted, c->x); }
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    X509_STORE_CTX_init(ctx, trust, as_cert(leaf)->x, untrusted);
    if (time) { uint64_t v = ((uint64_t)time->hi << 32) | time->lo; X509_STORE_CTX_set_time(ctx, 0, (time_t)(v / 10000000ull - 11644473600ull)); }
    int ok = X509_verify_cert(ctx);
    int err = X509_STORE_CTX_get_error(ctx);
    STACK_OF(X509) *built = X509_STORE_CTX_get1_chain(ctx);
    chain_holder *h = new chain_holder();
    DWORD status = 0;
    if (!ok) switch (err) {
        case X509_V_ERR_CERT_NOT_YET_VALID: case X509_V_ERR_CERT_HAS_EXPIRED: status |= CERT_TRUST_IS_NOT_TIME_VALID; break;
        case X509_V_ERR_CERT_SIGNATURE_FAILURE: status |= CERT_TRUST_IS_NOT_SIGNATURE_VALID; break;
        case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY: case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT: status |= CERT_TRUST_IS_PARTIAL_CHAIN | CERT_TRUST_IS_UNTRUSTED_ROOT; break;
        default: status |= CERT_TRUST_IS_UNTRUSTED_ROOT; break;
    }
    int n = built ? sk_X509_num(built) : 0;
    if (!n) n = 1;
    h->elems.resize(n); h->elem_p.resize(n);
    for (int i = 0; i < n; i++) {
        CHAIN_ELEMENT_ &e = h->elems[i];
        memset(&e, 0, sizeof e); e.cbSize = sizeof e;
        if (i == 0) e.pCertContext = tt_CertDuplicateCertificateContext(leaf);
        else {
            unsigned char *der = NULL; int l = i2d_X509(sk_X509_value(built, i), &der);
            e.pCertContext = l > 0 ? tt_CertCreateCertificateContext(1, der, (DWORD)l) : NULL;
            OPENSSL_free(der);
        }
        X509 *xi = built && i < sk_X509_num(built) ? sk_X509_value(built, i) : NULL;
        if (i + 1 < n) e.TrustStatus.dwInfoStatus = (DWORD)CERT_TRUST_HAS_EXACT_MATCH_ISSUER;
        else e.TrustStatus.dwInfoStatus = xi && X509_check_issued(xi, xi) == X509_V_OK ? (DWORD)CERT_TRUST_IS_SELF_SIGNED : 0;
        if (i == n - 1) e.TrustStatus.dwErrorStatus = status & (CERT_TRUST_IS_UNTRUSTED_ROOT | CERT_TRUST_IS_PARTIAL_CHAIN);
        if (i == 0) e.TrustStatus.dwErrorStatus |= status & (CERT_TRUST_IS_NOT_TIME_VALID | CERT_TRUST_IS_NOT_SIGNATURE_VALID);
        h->elem_p[i] = &e;
    }
    h->simple = { sizeof(SIMPLE_CHAIN_), { status, 0 }, (DWORD)n, h->elem_p.data(), NULL, FALSE, 0 };
    h->simple_p = &h->simple;
    memset(&h->ctx, 0, sizeof h->ctx);
    h->ctx.cbSize = sizeof h->ctx; h->ctx.TrustStatus.dwErrorStatus = status; h->ctx.cChain = 1; h->ctx.rgpChain = &h->simple_p; h->ctx.dwCreateFlags = flags;
    if (built) OSSL_STACK_OF_X509_free(built);
    X509_STORE_CTX_free(ctx); sk_X509_free(untrusted); X509_STORE_free(trust); tt_CertCloseStore(root, 0);
    *out = &h->ctx;
    return TRUE;
}
static WINAPI void tt_CertFreeCertificateChain(const CHAIN_CONTEXT_ *c)
{
    if (!c) return;
    chain_holder *h = (chain_holder *)c;
    if (__atomic_sub_fetch(&h->refs, 1, __ATOMIC_ACQ_REL)) return;
    for (auto &e : h->elems) tt_CertFreeCertificateContext(e.pCertContext);
    delete h;
}
static WINAPI const CHAIN_CONTEXT_ *tt_CertDuplicateCertificateChain(const CHAIN_CONTEXT_ *c) { if (c) __atomic_add_fetch(&((chain_holder *)c)->refs, 1, __ATOMIC_ACQ_REL); return c; }
/* CERT_CHAIN_POLICY_PARA { cbSize, dwFlags, pvExtraPolicyPara }, CERT_CHAIN_POLICY_STATUS { cbSize, dwError, lChainIndex, lElementIndex, pvExtra } */
struct POLICY_PARA_ { DWORD cbSize, dwFlags; void *pvExtraPolicyPara; };
struct POLICY_STATUS_ { DWORD cbSize, dwError; LONG lChainIndex, lElementIndex; void *pvExtraPolicyStatus; };
struct SSL_EXTRA_ { DWORD cbSize, dwAuthType, fdwChecks; WCHAR *pwszServerName; };
static WINAPI BOOL tt_CertVerifyCertificateChainPolicy(const char *policy, const CHAIN_CONTEXT_ *chain, const POLICY_PARA_ *para, POLICY_STATUS_ *st)
{
    if (!chain || !st) return FALSE;
    uintptr_t id = (uintptr_t)policy;
    DWORD e = chain->TrustStatus.dwErrorStatus;
    st->dwError = 0; st->lChainIndex = st->lElementIndex = -1;
    if (e & CERT_TRUST_IS_UNTRUSTED_ROOT) st->dwError = (DWORD)0x800B0109;          /* CERT_E_UNTRUSTEDROOT */
    else if (e & CERT_TRUST_IS_PARTIAL_CHAIN) st->dwError = (DWORD)0x800B010A;      /* CERT_E_CHAINING */
    else if (e & CERT_TRUST_IS_NOT_TIME_VALID) st->dwError = (DWORD)0x800B0101;     /* CERT_E_EXPIRED */
    else if (e) st->dwError = (DWORD)0x80096004;                                    /* TRUST_E_CERT_SIGNATURE */
    if (!st->dwError && id == 4 /* CERT_CHAIN_POLICY_SSL */ && para && para->pvExtraPolicyPara) {
        const SSL_EXTRA_ *x = (const SSL_EXTRA_ *)para->pvExtraPolicyPara;
        if (x->pwszServerName && chain->cChain && chain->rgpChain[0]->cElement) {
            std::string host = wstr8(x->pwszServerName);
            X509 *leaf = as_cert(chain->rgpChain[0]->rgpElement[0]->pCertContext)->x;
            if (check_host(leaf, host) != 1) st->dwError = (DWORD)0x800B010F;   /* CERT_E_CN_NO_MATCH */
        }
    }
    if (st->dwError) { st->lChainIndex = 0; st->lElementIndex = 0; }
    return TRUE;
}

/* ---- base64 / hex strings ---- */
namespace {
const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
std::string to_base64(const BYTE *d, DWORD n, bool crlf, bool cr)
{
    std::string o; int col = 0;
    for (DWORD i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)d[i] << 16 | (i + 1 < n ? (uint32_t)d[i + 1] << 8 : 0) | (i + 2 < n ? d[i + 2] : 0);
        o += b64[v >> 18]; o += b64[(v >> 12) & 63]; o += i + 1 < n ? b64[(v >> 6) & 63] : '='; o += i + 2 < n ? b64[v & 63] : '=';
        if (crlf && (col += 4) == 64) { if (cr) o += '\r'; o += '\n'; col = 0; }
    }
    if (crlf && col) { if (cr) o += '\r'; o += '\n'; }
    return o;
}
bool from_base64(const std::string &s, std::vector<unsigned char> &out)
{
    uint32_t acc = 0; int bits = 0;
    for (char c : s) {
        if (c == '=' ) break;
        const char *p = strchr(b64, c);
        if (!p || !c) { if (c == '\r' || c == '\n' || c == ' ' || c == '\t') continue; return false; }
        acc = (acc << 6) | (uint32_t)(p - b64); bits += 6;
        if (bits >= 8) { bits -= 8; out.push_back((unsigned char)(acc >> bits)); }
    }
    return true;
}
std::string strip_pem(const std::string &s)
{
    size_t b = s.find("-----BEGIN");
    if (b == std::string::npos) return s;
    size_t e1 = s.find('\n', b); size_t e = s.find("-----END", e1);
    return e1 == std::string::npos ? s : s.substr(e1 + 1, e == std::string::npos ? std::string::npos : e - e1 - 1);
}
BOOL encode_string(const BYTE *d, DWORD n, DWORD flags, std::string &o)
{
    DWORD type = flags & 0xffff; bool nocrlf = flags & 0x40000000, nocr = flags & 0x80000000;
    switch (type) {
    case 0: o = "-----BEGIN CERTIFICATE-----\r\n" + to_base64(d, n, true, true) + "-----END CERTIFICATE-----\r\n"; break;
    case 1: o = to_base64(d, n, !nocrlf, !nocr); break;
    case 3: o = "-----BEGIN NEW CERTIFICATE REQUEST-----\r\n" + to_base64(d, n, true, true) + "-----END NEW CERTIFICATE REQUEST-----\r\n"; break;
    case 9: o = "-----BEGIN X509 CRL-----\r\n" + to_base64(d, n, true, true) + "-----END X509 CRL-----\r\n"; break;
    case 0xc: { char b[3]; for (DWORD i = 0; i < n; i++) { snprintf(b, sizeof b, "%02x", d[i]); o += b; } if (!nocrlf) o += nocr ? "\n" : "\r\n"; break; }
    case 4: {
        char b[4];
        for (DWORD i = 0; i < n; i++) { snprintf(b, sizeof b, "%02x", d[i]); o += b; if (i + 1 < n) o += (i % 16 == 15) ? "\r\n" : (i % 8 == 7 ? "  " : " "); }
        o += "\r\n"; break;
    }
    case 2: o.assign((const char *)d, n); break;
    default: tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (nocrlf) { std::string t; for (char c : o) if (c != '\r' && c != '\n') t += c; o = t; }
    return TRUE;
}
BOOL decode_string(const std::string &in, DWORD flags, std::vector<unsigned char> &out, DWORD *used)
{
    DWORD type = flags & 0xffff;
    auto hex = [&](void) {
        int hi = -1;
        for (char c : in) {
            int v = isdigit((unsigned char)c) ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1;
            if (v < 0) { if (isspace((unsigned char)c)) continue; return false; }
            if (hi < 0) hi = v; else { out.push_back((unsigned char)(hi << 4 | v)); hi = -1; }
        }
        return hi < 0;
    };
    switch (type) {
    case 1: if (used) *used = 1; return from_base64(in, out);
    case 0: case 3: case 9: if (used) *used = type; return from_base64(strip_pem(in), out);
    case 6: if (used) *used = in.find("-----BEGIN") != std::string::npos ? 0 : 1; return from_base64(strip_pem(in), out);   /* BASE64_ANY */
    case 4: case 0xc: case 8: if (used) *used = 0xc; return hex();
    case 2: if (used) *used = 2; out.assign(in.begin(), in.end()); return TRUE;
    case 7: {                                                                                  /* ANY */
        if (from_base64(strip_pem(in), out) && !out.empty()) { if (used) *used = 1; return TRUE; }
        out.assign(in.begin(), in.end()); if (used) *used = 2; return TRUE;
    }
    default: return FALSE;
    }
}
}
static WINAPI BOOL tt_CryptBinaryToStringA(const BYTE *d, DWORD n, DWORD flags, char *out, DWORD *cch)
{
    if (!d || !cch) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string o; if (!encode_string(d, n, flags, o)) return FALSE;
    if (!out) { *cch = (DWORD)o.size() + 1; return TRUE; }
    if (*cch < o.size() + 1) { *cch = (DWORD)o.size() + 1; tt_set_last_error(ERROR_MORE_DATA); return FALSE; }
    memcpy(out, o.c_str(), o.size() + 1); *cch = (DWORD)o.size();
    return TRUE;
}
static WINAPI BOOL tt_CryptBinaryToStringW(const BYTE *d, DWORD n, DWORD flags, WCHAR *out, DWORD *cch)
{
    if (!d || !cch) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string o; if (!encode_string(d, n, flags, o)) return FALSE;
    if (!out) { *cch = (DWORD)o.size() + 1; return TRUE; }
    if (*cch < o.size() + 1) { *cch = (DWORD)o.size() + 1; tt_set_last_error(ERROR_MORE_DATA); return FALSE; }
    for (size_t i = 0; i <= o.size(); i++) out[i] = (WCHAR)(unsigned char)o.c_str()[i];
    *cch = (DWORD)o.size();
    return TRUE;
}
static BOOL string_to_binary(const std::string &s, DWORD flags, BYTE *out, DWORD *cb, DWORD *skip, DWORD *used)
{
    if (!cb) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::vector<unsigned char> v;
    if (!decode_string(s, flags, v, used)) { tt_set_last_error(ERROR_INVALID_DATA); return FALSE; }
    if (skip) *skip = 0;
    if (!out) { *cb = (DWORD)v.size(); return TRUE; }
    if (*cb < v.size()) { *cb = (DWORD)v.size(); tt_set_last_error(ERROR_MORE_DATA); return FALSE; }
    memcpy(out, v.data(), v.size()); *cb = (DWORD)v.size();
    return TRUE;
}
static WINAPI BOOL tt_CryptStringToBinaryA(const char *s, DWORD n, DWORD flags, BYTE *out, DWORD *cb, DWORD *skip, DWORD *used)
{
    if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return string_to_binary(n ? std::string(s, n) : std::string(s), flags, out, cb, skip, used);
}
static WINAPI BOOL tt_CryptStringToBinaryW(const WCHAR *s, DWORD n, DWORD flags, BYTE *out, DWORD *cb, DWORD *skip, DWORD *used)
{
    if (!s) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string a; size_t len = n ? n : tt_wcslen(s);
    for (size_t i = 0; i < len; i++) a += s[i] < 128 ? (char)s[i] : '?';
    return string_to_binary(a, flags, out, cb, skip, used);
}
/* ASN.1 encoding/decoding and object queries need a full CryptoAPI ASN.1 layer */
static WINAPI BOOL tt_CryptDecodeObjectEx(DWORD e, const char *t, const BYTE *d, DWORD n, DWORD f, void *p, void *o, DWORD *l)
{ (void)e; (void)t; (void)d; (void)n; (void)f; (void)p; (void)o; (void)l; tt_set_last_error((DWORD)CRYPT_E_ASN1_BADTAG); return FALSE; }
static WINAPI BOOL tt_CryptDecodeObject(DWORD e, const char *t, const BYTE *d, DWORD n, DWORD f, void *o, DWORD *l)
{ (void)e; (void)t; (void)d; (void)n; (void)f; (void)o; (void)l; tt_set_last_error((DWORD)CRYPT_E_ASN1_BADTAG); return FALSE; }
static WINAPI BOOL tt_CryptEncodeObjectEx(DWORD e, const char *t, const void *s, DWORD f, void *p, void *o, DWORD *l)
{ (void)e; (void)t; (void)s; (void)f; (void)p; (void)o; (void)l; tt_set_last_error((DWORD)CRYPT_E_BAD_ENCODE); return FALSE; }

/* ---- DPAPI: AES-256-GCM with a per-prefix key ---- */
namespace {
struct DATA_BLOB_ { DWORD cbData; BYTE *pbData; };
bool dpapi_key(unsigned char key[32])
{
    static unsigned char k[32]; static bool have;
    static pthread_mutex_t l = PTHREAD_MUTEX_INITIALIZER;
    tt::ScopedLock g(l);
    if (!have) {
        std::string path = std::string(tt_prefix) + "/dpapi.key";
        int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd >= 0) { have = read(fd, k, 32) == 32; close(fd); }
        if (!have) {
            if (getrandom(k, 32, 0) != 32) return false;
            fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
            if (fd < 0) return false;
            have = write(fd, k, 32) == 32; close(fd);
        }
    }
    memcpy(key, k, 32);
    return have;
}
}
bool tt_dpapi_key(unsigned char key[32]) { return dpapi_key(key); }   /* the credential manager's file store (credman.cpp) */
/* blob: "TTDP" | u32 desc bytes | desc (UTF-16) | nonce[12] | tag[16] | ciphertext; header and entropy are authenticated */
static WINAPI BOOL tt_CryptProtectData(DATA_BLOB_ *in, const WCHAR *desc, DATA_BLOB_ *entropy, void *res, void *prompt, DWORD flags, DATA_BLOB_ *out)
{
    (void)res; (void)prompt; (void)flags;
    unsigned char key[32];
    if (!in || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!dpapi_key(key)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    DWORD dl = desc ? (DWORD)(tt_wcslen(desc) + 1) * 2 : 0, hdr = 8 + dl, total = hdr + 12 + 16 + in->cbData;
    BYTE *b = (BYTE *)tt_local_alloc(total, false);
    memcpy(b, "TTDP", 4); memcpy(b + 4, &dl, 4); if (dl) memcpy(b + 8, desc, dl);
    BYTE *nonce = b + hdr, *tag = nonce + 12, *ct = tag + 16;
    if (getrandom(nonce, 12, 0) != 12) { tt_heap_free(b); return FALSE; }
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int l;
    int ok = EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, nonce) && EVP_EncryptUpdate(c, NULL, &l, b, (int)hdr);
    if (ok && entropy && entropy->cbData) ok = EVP_EncryptUpdate(c, NULL, &l, entropy->pbData, (int)entropy->cbData);
    ok = ok && EVP_EncryptUpdate(c, ct, &l, in->pbData, (int)in->cbData) && EVP_EncryptFinal_ex(c, ct + l, &l) && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, tag);
    EVP_CIPHER_CTX_free(c); OPENSSL_cleanse(key, 32);
    if (!ok) { tt_heap_free(b); tt_set_last_error((DWORD)NTE_BAD_KEY); return FALSE; }
    out->cbData = total; out->pbData = b;
    return TRUE;
}
static WINAPI BOOL tt_CryptUnprotectData(DATA_BLOB_ *in, WCHAR **desc, DATA_BLOB_ *entropy, void *res, void *prompt, DWORD flags, DATA_BLOB_ *out)
{
    (void)res; (void)prompt; (void)flags;
    unsigned char key[32];
    if (!in || !out || !in->pbData || in->cbData < 36 || memcmp(in->pbData, "TTDP", 4)) { tt_set_last_error(ERROR_INVALID_DATA); return FALSE; }
    DWORD dl; memcpy(&dl, in->pbData + 4, 4);
    DWORD hdr = 8 + dl;
    if (dl > in->cbData || hdr + 28 > in->cbData) { tt_set_last_error(ERROR_INVALID_DATA); return FALSE; }
    if (!dpapi_key(key)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    BYTE *nonce = in->pbData + hdr, *tag = nonce + 12, *ct = tag + 16; DWORD clen = in->cbData - hdr - 28;
    BYTE *p = (BYTE *)tt_local_alloc(clen ? clen : 1, false);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new(); int l = 0, l2 = 0;
    int ok = EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, nonce) && EVP_DecryptUpdate(c, NULL, &l, in->pbData, (int)hdr);
    if (ok && entropy && entropy->cbData) ok = EVP_DecryptUpdate(c, NULL, &l, entropy->pbData, (int)entropy->cbData);
    ok = ok && EVP_DecryptUpdate(c, p, &l, ct, (int)clen) && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, tag) && EVP_DecryptFinal_ex(c, p + l, &l2);
    EVP_CIPHER_CTX_free(c); OPENSSL_cleanse(key, 32);
    if (!ok) { tt_heap_free(p); tt_set_last_error(ERROR_INVALID_DATA); return FALSE; }
    out->cbData = clen; out->pbData = p;
    if (desc) { *desc = (WCHAR *)tt_local_alloc(dl ? dl : 2, true); if (dl) memcpy(*desc, in->pbData + 8, dl); }
    return TRUE;
}
static WINAPI BOOL tt_CryptProtectMemory(void *p, DWORD n, DWORD flags) { (void)p; (void)flags; return n % 16 == 0 ? TRUE : FALSE; }
static WINAPI BOOL tt_CryptUnprotectMemory(void *p, DWORD n, DWORD flags) { (void)p; (void)flags; return n % 16 == 0 ? TRUE : FALSE; }

/* ---- ncrypt and wintrust: no key storage providers, no Authenticode verification ---- */
static WINAPI LONG tt_NCryptOpenStorageProvider(void **p, const WCHAR *n, DWORD f) { (void)n; (void)f; if (p) *p = NULL; return NTE_NOT_SUPPORTED; }
static WINAPI LONG tt_NCryptFreeObject(void *o) { (void)o; return 0; }
static WINAPI LONG tt_NCryptOpenKey(void *p, void **k, const WCHAR *n, DWORD s, DWORD f) { (void)p; (void)n; (void)s; (void)f; if (k) *k = NULL; return (LONG)0x80090016 /* NTE_BAD_KEYSET */; }
static WINAPI LONG tt_NCryptIsKeyHandle(void *k) { (void)k; return FALSE; }


/* ================================================================== Authenticode and PKCS#7 messages */
/* WinVerifyTrust checks a PE file's embedded signature: the image hash (the file without its
 * checksum, its security directory entry and the signature) against the digest in the signed
 * SpcIndirectDataContent, the signer's messageDigest attribute against that content, and the
 * signature over the authenticated attributes. The chain to a trusted root is checked against
 * the host's CA store but not enforced: the roots Windows uses for code signing are mostly not
 * in Linux CA bundles. CryptQueryObject and CryptMsgGetParam expose the signature the way
 * programs read the publisher (signer info, certificates). */
namespace {
struct crypt_msg { DWORD magic = 0x4D534743; PKCS7 *p7 = nullptr; std::vector<unsigned char> der; };
crypt_msg *as_msg(void *h) { crypt_msg *m = (crypt_msg *)h; return m && m->magic == 0x4D534743 ? m : nullptr; }
crypt_msg *msg_from_der(const unsigned char *d, size_t n)
{
    const unsigned char *p = d;
    PKCS7 *p7 = d2i_PKCS7(NULL, &p, (long)n);
    if (!p7) return nullptr;
    if (!PKCS7_type_is_signed(p7)) { PKCS7_free(p7); return nullptr; }
    crypt_msg *m = new crypt_msg;
    m->p7 = p7; m->der.assign(d, d + n);
    return m;
}
uint32_t rd32(const std::vector<unsigned char> &f, size_t o) { return o + 4 <= f.size() ? (uint32_t)f[o] | f[o + 1] << 8 | f[o + 2] << 16 | (uint32_t)f[o + 3] << 24 : 0; }
uint16_t rd16(const std::vector<unsigned char> &f, size_t o) { return o + 2 <= f.size() ? (uint16_t)(f[o] | f[o + 1] << 8) : 0; }
/* the PE's security directory: offset of its entry, the certificate table, the PKCS#7 inside */
bool pe_signature(const std::vector<unsigned char> &f, size_t *dir, uint32_t *off, uint32_t *len, std::vector<unsigned char> *sig)
{
    if (f.size() < 0x40 || f[0] != 'M' || f[1] != 'Z') return false;
    uint32_t pe = rd32(f, 0x3c);
    if ((size_t)pe + 24 + 96 > f.size() || memcmp(&f[pe], "PE\0\0", 4)) return false;
    uint16_t magic = rd16(f, pe + 24);
    size_t dd = pe + 24 + (magic == 0x20b ? 112 : 96);
    *dir = dd + 4 * 8;   /* IMAGE_DIRECTORY_ENTRY_SECURITY */
    *off = rd32(f, *dir); *len = rd32(f, *dir + 4);
    if (!*off || *len < 8 || (size_t)*off + *len > f.size()) return false;
    uint32_t wl = rd32(f, *off);
    if (rd16(f, *off + 6) != 2 /* WIN_CERT_TYPE_PKCS_SIGNED_DATA */ || wl < 8 || wl > *len) return false;
    if (sig) sig->assign(f.begin() + *off + 8, f.begin() + *off + wl);
    return true;
}
bool pe_image_hash(const std::vector<unsigned char> &f, const EVP_MD *md, std::vector<unsigned char> &out)
{
    size_t dir; uint32_t off, len;
    if (!pe_signature(f, &dir, &off, &len, nullptr)) return false;
    size_t cks = rd32(f, 0x3c) + 24 + 64;   /* OptionalHeader.CheckSum */
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    EVP_DigestInit_ex(c, md, NULL);
    EVP_DigestUpdate(c, f.data(), cks);
    EVP_DigestUpdate(c, f.data() + cks + 4, dir - (cks + 4));
    EVP_DigestUpdate(c, f.data() + dir + 8, off - (dir + 8));
    if ((size_t)off + len < f.size()) EVP_DigestUpdate(c, f.data() + off + len, f.size() - off - len);
    unsigned char h[EVP_MAX_MD_SIZE]; unsigned hl = 0;
    EVP_DigestFinal_ex(c, h, &hl);
    EVP_MD_CTX_free(c);
    out.assign(h, h + hl);
    return true;
}
/* the signed content: DER of SpcIndirectDataContent (Authenticode) or the data octets */
bool signed_content(PKCS7 *p7, std::vector<unsigned char> &der, bool *whole = nullptr)
{
    PKCS7 *c = p7->d.sign->contents;
    if (!c) return false;
    if (whole) *whole = true;   /* digest over all the bytes (CMS: an OCTET STRING), or over the SEQUENCE's value (Authenticode) */
    if (c->d.other && c->d.other->type == V_ASN1_OCTET_STRING && !PKCS7_type_is_data(c)) {
        ASN1_STRING *o = c->d.other->value.octet_string;
        der.assign(ASN1_STRING_get0_data(o), ASN1_STRING_get0_data(o) + asn1_len(o));
        return true;
    }
    if (PKCS7_type_is_data(c) && c->d.data) { der.assign(ASN1_STRING_get0_data(c->d.data), ASN1_STRING_get0_data(c->d.data) + asn1_len(c->d.data)); return true; }
    if (c->d.other && c->d.other->type == V_ASN1_SEQUENCE) {
        ASN1_STRING *s = c->d.other->value.sequence;
        der.assign(ASN1_STRING_get0_data(s), ASN1_STRING_get0_data(s) + asn1_len(s));
        if (whole) *whole = false;
        return true;
    }
    return false;
}
/* SpcIndirectDataContent ::= SEQUENCE { data SpcAttributeTypeAndOptionalValue, messageDigest DigestInfo } */
bool indirect_digest(const std::vector<unsigned char> &der, const EVP_MD **md, std::vector<unsigned char> &dig)
{
    const unsigned char *p = der.data(), *end = p + der.size();
    long l; int tag, cls;
    if (ASN1_get_object(&p, &l, &tag, &cls, end - p) & 0x80 || tag != V_ASN1_SEQUENCE) return false;
    const unsigned char *q = p;   /* first element: skip */
    if (ASN1_get_object(&q, &l, &tag, &cls, end - q) & 0x80) return false;
    q += l;
    if (ASN1_get_object(&q, &l, &tag, &cls, end - q) & 0x80 || tag != V_ASN1_SEQUENCE) return false;   /* DigestInfo */
    const unsigned char *di_end = q + l;
    X509_ALGOR *alg = d2i_X509_ALGOR(NULL, &q, di_end - q);
    if (!alg) return false;
    const ASN1_OBJECT *obj; X509_ALGOR_get0(&obj, NULL, NULL, alg);
    *md = EVP_get_digestbyobj(obj);
    X509_ALGOR_free(alg);
    ASN1_OCTET_STRING *os = d2i_ASN1_OCTET_STRING(NULL, &q, di_end - q);
    if (!os || !*md) { ASN1_OCTET_STRING_free(os); return false; }
    dig.assign(ASN1_STRING_get0_data(os), ASN1_STRING_get0_data(os) + asn1_len(os));
    ASN1_OCTET_STRING_free(os);
    return true;
}
/* the signer's checks: messageDigest over the content's value bytes, signature over the attributes */
long verify_signer(PKCS7 *p7, const std::vector<unsigned char> &content, bool whole, X509 **signer_out)
{
    STACK_OF(PKCS7_SIGNER_INFO) *sis = PKCS7_get_signer_info(p7);
    if (!sis || sk_PKCS7_SIGNER_INFO_num(sis) < 1) return 0x800B0100;   /* TRUST_E_NOSIGNATURE */
    PKCS7_SIGNER_INFO *si = sk_PKCS7_SIGNER_INFO_value(sis, 0);
    X509 *signer = X509_find_by_issuer_and_serial(p7->d.sign->cert, si->issuer_and_serial->issuer, si->issuer_and_serial->serial);
    if (!signer) return 0x800B0100;
    if (signer_out) *signer_out = signer;
    const EVP_MD *md = EVP_get_digestbyobj(si->digest_alg->algorithm);
    if (!md) return 0x80096010;
    /* the content's value: without the outer tag and length */
    const unsigned char *p = content.data(); long l = (long)content.size(); int tag, cls;
    if (!whole && ASN1_get_object(&p, &l, &tag, &cls, (long)content.size()) & 0x80) return 0x80096010;
    unsigned char h[EVP_MAX_MD_SIZE]; unsigned hl = 0;
    EVP_Digest(p, (size_t)l, h, &hl, md, NULL);
    const ASN1_OCTET_STRING *want = PKCS7_digest_from_attributes(si->auth_attr);
    if (!want || (unsigned)asn1_len(want) != hl || memcmp(ASN1_STRING_get0_data(want), h, hl)) return 0x80096010;   /* TRUST_E_BAD_DIGEST */
    unsigned char *abuf = NULL;
    int alen = ASN1_item_i2d((ASN1_VALUE *)si->auth_attr, &abuf, ASN1_ITEM_rptr(PKCS7_ATTR_VERIFY));
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int ok = alen > 0 && EVP_DigestVerifyInit(c, NULL, md, NULL, X509_get0_pubkey(signer)) == 1 &&
             EVP_DigestVerify(c, ASN1_STRING_get0_data(si->enc_digest), (size_t)asn1_len(si->enc_digest), abuf, (size_t)alen) == 1;
    EVP_MD_CTX_free(c);
    OPENSSL_free(abuf);
    return ok ? 0 : 0x80096010;
}
bool read_file_w(const WCHAR *path, std::vector<unsigned char> &out)
{
    std::string w = wstr8(path);
    char *u = tt_win_to_unix(w.c_str());
    if (!u) return false;
    int fd = open(u, O_RDONLY | O_CLOEXEC);
    free(u);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) || st.st_size > (off_t)1 << 31) { close(fd); return false; }
    out.resize((size_t)st.st_size);
    size_t got = 0;
    while (got < out.size()) { ssize_t r = read(fd, out.data() + got, out.size() - got); if (r <= 0) break; got += (size_t)r; }
    close(fd);
    out.resize(got);
    return true;
}
/* WinVerifyTrust on one file: 0 or a TRUST_E_* code */
long verify_pe(const std::vector<unsigned char> &f, const std::string &name)
{
    size_t dir; uint32_t off, len; std::vector<unsigned char> sig;
    if (!pe_signature(f, &dir, &off, &len, &sig)) return 0x800B0100;   /* TRUST_E_NOSIGNATURE */
    crypt_msg *m = msg_from_der(sig.data(), sig.size());
    if (!m) return 0x80096010;
    std::vector<unsigned char> content, want, have;
    const EVP_MD *md = nullptr;
    long r = 0;
    bool whole = true;
    if (!signed_content(m->p7, content, &whole) || !indirect_digest(content, &md, want)) r = 0x80096010;
    else if (!pe_image_hash(f, md, have) || have != want) r = 0x80096010;   /* the file was changed after signing */
    X509 *signer = nullptr;
    if (!r) r = verify_signer(m->p7, content, whole, &signer);
    if (!r && signer && tt_debug) {   /* the chain: reported, not enforced (see above) */
        X509_STORE *trust = X509_STORE_new();
        cert_store *root = system_store("ROOT");
        { tt::ScopedLock l(root->lock); for (cert *c : root->certs) X509_STORE_add_cert(trust, c->x); }
        X509_STORE_CTX *ctx = X509_STORE_CTX_new();
        X509_STORE_CTX_init(ctx, trust, signer, m->p7->d.sign->cert);
        X509_STORE_CTX_set_purpose(ctx, X509_PURPOSE_ANY);
        X509_VERIFY_PARAM_set_flags(X509_STORE_CTX_get0_param(ctx), X509_V_FLAG_NO_CHECK_TIME);
        int ok = X509_verify_cert(ctx);
        char sub[256]; X509_NAME_oneline(X509_get_subject_name(signer), sub, sizeof sub);
        TT_TRACE("WinVerifyTrust(%s): signed by %s, chain %s\n", name.c_str(), sub, ok == 1 ? "trusted" : X509_verify_cert_error_string(X509_STORE_CTX_get_error(ctx)));
        X509_STORE_CTX_free(ctx); X509_STORE_free(trust);
    }
    if (r) TT_TRACE("WinVerifyTrust(%s): %#lx\n", name.c_str(), r);
    PKCS7_free(m->p7); delete m;
    return r;
}
} // namespace

/* Authenticode check of a file Titania itself runs (the VC++ redistributable, src/vcredist.cpp): the
 * WinVerifyTrust checks above, then the signer's chain built from the signature's certificates must
 * end at one of the given roots (DER) and only there, and the signer must allow code signing. The
 * host CA store plays no part. Validity periods are not checked: the signatures are timestamped and
 * outlive their leaf certificates, as on Windows. Returns 0 or a TRUST_E_ and CERT_E_ code; the
 * signer's subject ("/C=US/.../O=Microsoft Corporation/CN=...") goes to subject. */
long tt_authenticode_check_file(const char *unix_path, const unsigned char *const *roots, const size_t *root_lens, int nroots,
                                char *subject, size_t subject_size)
{
    if (subject && subject_size) subject[0] = 0;
    std::vector<unsigned char> f;
    {
        int fd = open(unix_path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) return 0x80092003;   /* CRYPT_E_FILE_ERROR */
        struct stat st;
        if (fstat(fd, &st) || st.st_size > (off_t)1 << 31) { close(fd); return 0x80092003; }
        f.resize((size_t)st.st_size);
        size_t got = 0;
        while (got < f.size()) { ssize_t r = read(fd, f.data() + got, f.size() - got); if (r <= 0) break; got += (size_t)r; }
        close(fd);
        if (got != f.size()) return 0x80092003;
    }
    long r = verify_pe(f, unix_path);
    if (r) return r;
    size_t dir; uint32_t off, len; std::vector<unsigned char> sig;
    pe_signature(f, &dir, &off, &len, &sig);
    crypt_msg *m = msg_from_der(sig.data(), sig.size());
    if (!m) return 0x80096010;
    STACK_OF(PKCS7_SIGNER_INFO) *sis = PKCS7_get_signer_info(m->p7);
    PKCS7_SIGNER_INFO *si = sk_PKCS7_SIGNER_INFO_value(sis, 0);
    X509 *signer = X509_find_by_issuer_and_serial(m->p7->d.sign->cert, si->issuer_and_serial->issuer, si->issuer_and_serial->serial);
    X509_STORE *trust = X509_STORE_new();
    for (int i = 0; i < nroots; i++) {
        const unsigned char *p = roots[i];
        if (X509 *x = d2i_X509(NULL, &p, (long)root_lens[i])) { X509_STORE_add_cert(trust, x); X509_free(x); }
    }
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    X509_STORE_CTX_init(ctx, trust, signer, m->p7->d.sign->cert);
    X509_STORE_CTX_set_purpose(ctx, X509_PURPOSE_ANY);
    X509_VERIFY_PARAM_set_flags(X509_STORE_CTX_get0_param(ctx), X509_V_FLAG_NO_CHECK_TIME);
    int ok = X509_verify_cert(ctx);
    if (ok != 1) {
        int e = X509_STORE_CTX_get_error(ctx);
        r = e == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY || e == X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN ||
            e == X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT || e == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT ? 0x800B0109 /* CERT_E_UNTRUSTEDROOT */
                                                                                                  : 0x800B010A; /* CERT_E_CHAINING */
        TT_TRACE("authenticode %s: chain: %s\n", unix_path, X509_verify_cert_error_string(e));
    } else {
        /* code signing: no extended key usage at all, or one that lists it */
        uint32_t xku = X509_get_extended_key_usage(signer);
        if (!(xku & XKU_CODE_SIGN)) r = 0x800B0110;   /* CERT_E_WRONG_USAGE */
    }
    if (subject && subject_size) X509_NAME_oneline(X509_get_subject_name(signer), subject, (int)subject_size);
    X509_STORE_CTX_free(ctx); X509_STORE_free(trust);
    PKCS7_free(m->p7); delete m;
    return r;
}

namespace {

/* building CryptoAPI structures in the caller's buffer: a size pass (base NULL), then a fill pass */
struct packer {
    BYTE *base; size_t cap, pos = 0;
    void *take(size_t n, size_t align)
    {
        pos = (pos + align - 1) & ~(align - 1);
        void *p = base && pos + n <= cap ? base + pos : nullptr;
        pos += n;
        return p;
    }
    BYTE *bytes(const unsigned char *d, size_t n) { BYTE *p = (BYTE *)take(n ? n : 1, 1); if (p && n) memcpy(p, d, n); return n ? p : nullptr; }
    char *str(const std::string &s) { return (char *)bytes((const unsigned char *)s.c_str(), s.size() + 1); }
};
struct ATTR_ { char *pszObjId; DWORD cValue; BLOB_ *rgValue; };
struct ATTRS_ { DWORD cAttr; ATTR_ *rgAttr; };
struct SIGNER_INFO_ { DWORD dwVersion; BLOB_ Issuer, SerialNumber; ALGID_ HashAlgorithm, HashEncryptionAlgorithm; BLOB_ EncryptedHash; ATTRS_ AuthAttrs, UnauthAttrs; };
std::string oid_text(const ASN1_OBJECT *o) { char b[128]; OBJ_obj2txt(b, sizeof b, o, 1); return b; }
void pack_blob(packer &pk, BLOB_ *b, const unsigned char *d, size_t n) { BYTE *p = pk.bytes(d, n); if (b) { b->cbData = (DWORD)n; b->pbData = p; } }
std::vector<unsigned char> le_serial(const ASN1_INTEGER *sn)
{
    BIGNUM *bn = ASN1_INTEGER_to_BN(sn, NULL);
    std::vector<unsigned char> s(BN_num_bytes(bn) ? BN_num_bytes(bn) : 1);
    BN_bn2bin(bn, s.data()); BN_free(bn);
    if (s[0] & 0x80) s.insert(s.begin(), 0);
    return std::vector<unsigned char>(s.rbegin(), s.rend());
}
void pack_algid(packer &pk, ALGID_ *a, const X509_ALGOR *alg)
{
    const ASN1_OBJECT *o; int pt; const void *pv; X509_ALGOR_get0(&o, &pt, &pv, alg);
    char *s = pk.str(oid_text(o));
    std::vector<unsigned char> par;
    if (pt != V_ASN1_UNDEF) {
        ASN1_TYPE *t = ASN1_TYPE_new(); ASN1_TYPE_set1(t, pt, pv);
        unsigned char *d = NULL; int n = i2d_ASN1_TYPE(t, &d);
        if (n > 0) par.assign(d, d + n);
        OPENSSL_free(d); ASN1_TYPE_free(t);
    }
    BYTE *pp = par.empty() ? nullptr : pk.bytes(par.data(), par.size());
    if (a) { a->pszObjId = s; a->Parameters.cbData = (DWORD)par.size(); a->Parameters.pbData = pp; }
}
void pack_attrs(packer &pk, ATTRS_ *out, STACK_OF(X509_ATTRIBUTE) *attrs)
{
    int n = attrs ? sk_X509_ATTRIBUTE_num(attrs) : 0;
    ATTR_ *arr = (ATTR_ *)pk.take(sizeof(ATTR_) * (n ? n : 1), sizeof(void *));
    if (out) { out->cAttr = (DWORD)n; out->rgAttr = n ? arr : nullptr; }
    for (int i = 0; i < n; i++) {
        X509_ATTRIBUTE *a = sk_X509_ATTRIBUTE_value(attrs, i);
        int nv = X509_ATTRIBUTE_count(a);
        char *oid = pk.str(oid_text(X509_ATTRIBUTE_get0_object(a)));
        BLOB_ *vals = (BLOB_ *)pk.take(sizeof(BLOB_) * (nv ? nv : 1), sizeof(void *));
        if (arr) { arr[i].pszObjId = oid; arr[i].cValue = (DWORD)nv; arr[i].rgValue = vals; }
        for (int k = 0; k < nv; k++) {
            unsigned char *d = NULL; int dl = i2d_ASN1_TYPE(X509_ATTRIBUTE_get0_type(a, k), &d);
            pack_blob(pk, vals ? &vals[k] : nullptr, d, dl > 0 ? (size_t)dl : 0);
            OPENSSL_free(d);
        }
    }
}
size_t pack_signer_info(packer &pk, PKCS7_SIGNER_INFO *si)
{
    SIGNER_INFO_ *s = (SIGNER_INFO_ *)pk.take(sizeof(SIGNER_INFO_), sizeof(void *));
    if (s) memset(s, 0, sizeof *s);
    if (s) s->dwVersion = (DWORD)ASN1_INTEGER_get(si->version);
    unsigned char *d = NULL; int dl = i2d_X509_NAME(si->issuer_and_serial->issuer, &d);
    pack_blob(pk, s ? &s->Issuer : nullptr, d, dl > 0 ? (size_t)dl : 0); OPENSSL_free(d);
    std::vector<unsigned char> sn = le_serial(si->issuer_and_serial->serial);
    pack_blob(pk, s ? &s->SerialNumber : nullptr, sn.data(), sn.size());
    pack_algid(pk, s ? &s->HashAlgorithm : nullptr, si->digest_alg);
    pack_algid(pk, s ? &s->HashEncryptionAlgorithm : nullptr, si->digest_enc_alg);
    pack_blob(pk, s ? &s->EncryptedHash : nullptr, ASN1_STRING_get0_data(si->enc_digest), (size_t)asn1_len(si->enc_digest));
    pack_attrs(pk, s ? &s->AuthAttrs : nullptr, si->auth_attr);
    pack_attrs(pk, s ? &s->UnauthAttrs : nullptr, si->unauth_attr);
    return pk.pos;
}
size_t pack_signer_cert_info(packer &pk, PKCS7_SIGNER_INFO *si)
{
    CERT_INFO_ *ci = (CERT_INFO_ *)pk.take(sizeof(CERT_INFO_), sizeof(void *));
    if (ci) memset(ci, 0, sizeof *ci);
    unsigned char *d = NULL; int dl = i2d_X509_NAME(si->issuer_and_serial->issuer, &d);
    pack_blob(pk, ci ? &ci->Issuer : nullptr, d, dl > 0 ? (size_t)dl : 0); OPENSSL_free(d);
    std::vector<unsigned char> sn = le_serial(si->issuer_and_serial->serial);
    pack_blob(pk, ci ? &ci->SerialNumber : nullptr, sn.data(), sn.size());
    return pk.pos;
}
/* fill or size: the usual (pvData, pcbData) protocol */
template <class F> BOOL fill(void *buf, DWORD *len, F build)
{
    if (!len) { tt_set_last_error((DWORD)E_INVALIDARG); return FALSE; }
    packer sz{ nullptr, 0 };
    size_t need = build(sz);
    if (!buf) { *len = (DWORD)need; return TRUE; }
    if (*len < need) { *len = (DWORD)need; tt_set_last_error(ERROR_MORE_DATA); return FALSE; }
    memset(buf, 0, need);
    packer pk{ (BYTE *)buf, *len };
    build(pk);
    *len = (DWORD)need;
    return TRUE;
}
cert_store *store_of_msg(crypt_msg *m)
{
    cert_store *s = new cert_store();
    STACK_OF(X509) *certs = m->p7->d.sign->cert;
    for (int i = 0; certs && i < sk_X509_num(certs); i++) {
        unsigned char *d = NULL; int dl = i2d_X509(sk_X509_value(certs, i), &d);
        if (dl > 0) if (cert *c = cert_from_der(d, (DWORD)dl)) { c->ctx.hCertStore = s; s->certs.push_back(c); }
        OPENSSL_free(d);
    }
    return s;
}
} // namespace

static WINAPI BOOL tt_CryptMsgGetParam(void *h, DWORD type, DWORD index, void *buf, DWORD *len)
{
    crypt_msg *m = as_msg(h);
    if (!m) { tt_set_last_error((DWORD)E_INVALIDARG); return FALSE; }
    STACK_OF(PKCS7_SIGNER_INFO) *sis = PKCS7_get_signer_info(m->p7);
    int nsig = sis ? sk_PKCS7_SIGNER_INFO_num(sis) : 0;
    STACK_OF(X509) *certs = m->p7->d.sign->cert;
    int ncert = certs ? sk_X509_num(certs) : 0;
    auto dword = [&](DWORD v) { return fill(buf, len, [&](packer &p) { DWORD *d = (DWORD *)p.take(4, 4); if (d) *d = v; return p.pos; }); };
    auto bytes = [&](const unsigned char *d, size_t n) { return fill(buf, len, [&](packer &p) { p.bytes(d, n); return p.pos; }); };
    switch (type) {
    case 1: return dword(2);                       /* CMSG_TYPE_PARAM: CMSG_SIGNED */
    case 5: return dword((DWORD)nsig);             /* CMSG_SIGNER_COUNT_PARAM */
    case 11: return dword((DWORD)ncert);           /* CMSG_CERT_COUNT_PARAM */
    case 2: { std::vector<unsigned char> c; if (!signed_content(m->p7, c)) break;   /* CMSG_CONTENT_PARAM: the eContent value */
              const unsigned char *p = c.data(); long l; int t, cl;
              if (!PKCS7_type_is_data(m->p7->d.sign->contents) && !(ASN1_get_object(&p, &l, &t, &cl, (long)c.size()) & 0x80)) return bytes(c.data(), c.size());
              return bytes(c.data(), c.size()); }
    case 4: { std::string o = oid_text(m->p7->d.sign->contents->type);   /* CMSG_INNER_CONTENT_TYPE_PARAM */
              return bytes((const unsigned char *)o.c_str(), o.size() + 1); }
    case 6: case 7:                                /* CMSG_SIGNER_INFO_PARAM, CMSG_SIGNER_CERT_INFO_PARAM */
        if ((int)index >= nsig) { tt_set_last_error((DWORD)0x80091008 /* CRYPT_E_INVALID_INDEX */); return FALSE; }
        return fill(buf, len, [&](packer &p) { PKCS7_SIGNER_INFO *si = sk_PKCS7_SIGNER_INFO_value(sis, (int)index); return type == 6 ? pack_signer_info(p, si) : pack_signer_cert_info(p, si); });
    case 12: {                                     /* CMSG_CERT_PARAM */
        if ((int)index >= ncert) { tt_set_last_error((DWORD)0x80091008); return FALSE; }
        unsigned char *d = NULL; int dl = i2d_X509(sk_X509_value(certs, (int)index), &d);
        BOOL r = bytes(d, dl > 0 ? (size_t)dl : 0); OPENSSL_free(d); return r;
    }
    }
    tt_set_last_error((DWORD)0x80091004 /* CRYPT_E_INVALID_MSG_TYPE */);
    return FALSE;
}
static WINAPI BOOL tt_CryptMsgClose(void *h)
{
    crypt_msg *m = as_msg(h);
    if (!m) return TRUE;
    if (m->p7) PKCS7_free(m->p7);
    m->magic = 0; delete m;
    return TRUE;
}
/* decoding a message given in pieces: CryptMsgOpenToDecode, CryptMsgUpdate (final) */
static WINAPI void *tt_CryptMsgOpenToDecode(DWORD enc, DWORD flags, DWORD type, ULONG_PTR prov, void *recip, void *stream)
{ (void)enc; (void)flags; (void)type; (void)prov; (void)recip; if (stream) { tt_set_last_error((DWORD)E_INVALIDARG); return NULL; } return new crypt_msg; }
static WINAPI BOOL tt_CryptMsgUpdate(void *h, const BYTE *d, DWORD n, BOOL final)
{
    crypt_msg *m = as_msg(h);
    if (!m || m->p7) { tt_set_last_error((DWORD)E_INVALIDARG); return FALSE; }
    m->der.insert(m->der.end(), d, d + n);
    if (!final) return TRUE;
    const unsigned char *p = m->der.data();
    m->p7 = d2i_PKCS7(NULL, &p, (long)m->der.size());
    if (!m->p7 || !PKCS7_type_is_signed(m->p7)) { if (m->p7) PKCS7_free(m->p7); m->p7 = nullptr; tt_set_last_error((DWORD)0x8009310B /* CRYPT_E_ASN1_BADTAG */); return FALSE; }
    return TRUE;
}

/* CryptQueryObject: a file or blob holding a signed PE, a PKCS#7 message or a certificate */
static WINAPI BOOL tt_CryptQueryObject(DWORD t, const void *o, DWORD ect, DWORD eft, DWORD f, DWORD *et, DWORD *ct, DWORD *ft, void **s, void **m, const void **c)
{
    (void)eft; (void)f;
    if (s) *s = NULL;
    if (m) *m = NULL;
    if (c) *c = NULL;
    std::vector<unsigned char> data;
    if (t == 1 /* CERT_QUERY_OBJECT_FILE */) { if (!read_file_w((const WCHAR *)o, data)) { tt_set_last_error(2); return FALSE; } }
    else if (t == 2 /* CERT_QUERY_OBJECT_BLOB */ && o) { const BLOB_ *b = (const BLOB_ *)o; data.assign(b->pbData, b->pbData + b->cbData); }
    else { tt_set_last_error((DWORD)E_INVALIDARG); return FALSE; }
    auto out_msg = [&](crypt_msg *msg, DWORD type) {
        if (et) *et = 0x10001;   /* X509_ASN_ENCODING | PKCS_7_ASN_ENCODING */
        if (ct) *ct = type;
        if (ft) *ft = 1;         /* CERT_QUERY_FORMAT_BINARY */
        if (s) *s = store_of_msg(msg);
        if (m) *m = msg; else tt_CryptMsgClose(msg);
        return TRUE;
    };
    size_t dir; uint32_t off, len; std::vector<unsigned char> sig;
    if ((ect & (1u << 10)) && pe_signature(data, &dir, &off, &len, &sig)) {   /* CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED */
        if (crypt_msg *msg = msg_from_der(sig.data(), sig.size())) return out_msg(msg, 10);
    }
    if (ect & (1u << 8)) if (crypt_msg *msg = msg_from_der(data.data(), data.size())) return out_msg(msg, 8);   /* PKCS7_SIGNED */
    if (ect & (1u << 1)) {   /* CERT_QUERY_CONTENT_FLAG_CERT: DER or PEM */
        std::vector<unsigned char> der = data;
        if (data.size() > 10 && !memcmp(data.data(), "-----BEGIN", 10)) {
            BIO *b = BIO_new_mem_buf(data.data(), (int)data.size());
            X509 *x = PEM_read_bio_X509(b, NULL, NULL, NULL);
            BIO_free(b);
            der.clear();
            if (x) { unsigned char *d = NULL; int dl = i2d_X509(x, &d); if (dl > 0) der.assign(d, d + dl); OPENSSL_free(d); X509_free(x); }
        }
        if (cert *x = der.empty() ? nullptr : cert_from_der(der.data(), (DWORD)der.size())) {
            if (et) *et = 1;
            if (ct) *ct = 1;    /* CERT_QUERY_CONTENT_CERT */
            if (ft) *ft = 1;
            cert_store *st = new cert_store();
            x->ctx.hCertStore = st; st->certs.push_back(cert_addref(x));
            if (s) *s = st;
            if (c) *c = &x->ctx; else cert_release(x);
            return TRUE;
        }
    }
    tt_set_last_error((DWORD)CRYPT_E_NO_MATCH);
    return FALSE;
}

/* WinVerifyTrust with WINTRUST_ACTION_GENERIC_VERIFY_V2-style data for a file */
struct WINTRUST_FILE_INFO_ { DWORD cbStruct; const WCHAR *pcwszFilePath; HANDLE hFile; const GUID *pgKnownSubject; };
struct WINTRUST_DATA_ { DWORD cbStruct; void *pPolicyCallbackData, *pSIPClientData; DWORD dwUIChoice, fdwRevocationChecks, dwUnionChoice; void *pChoice;
                        DWORD dwStateAction; HANDLE hWVTStateData; WCHAR *pwszURLReference; DWORD dwProvFlags, dwUIContext; void *pSignatureSettings; };
static WINAPI LONG tt_WinVerifyTrust(HWND h, const GUID *action, void *data)
{
    (void)h; (void)action;
    WINTRUST_DATA_ *d = (WINTRUST_DATA_ *)data;
    if (!d) return (LONG)0x80070057;
    if (d->dwStateAction == 2 /* WTD_STATEACTION_CLOSE */) { d->hWVTStateData = NULL; return 0; }
    if (d->dwUnionChoice != 1 /* WTD_CHOICE_FILE */ || !d->pChoice) return (LONG)TRUST_E_NOSIGNATURE;   /* catalogs, blobs: not here */
    WINTRUST_FILE_INFO_ *fi = (WINTRUST_FILE_INFO_ *)d->pChoice;
    std::vector<unsigned char> f;
    if (!fi->pcwszFilePath || !read_file_w(fi->pcwszFilePath, f)) return (LONG)0x800B0003;   /* TRUST_E_SUBJECT_FORM_UNKNOWN */
    long r = verify_pe(f, wstr8(fi->pcwszFilePath));
    if (d->dwStateAction == 1 /* WTD_STATEACTION_VERIFY */) d->hWVTStateData = (HANDLE)(intptr_t)0x57565453;
    return r;
}
static WINAPI LONG tt_WinVerifyTrustEx(HWND h, const GUID *action, void *data) { return tt_WinVerifyTrust(h, action, data); }

/* chain engines: chains always build against the ROOT store */
static WINAPI BOOL tt_CertCreateCertificateChainEngine(void *config, void **engine) { (void)config; if (!engine) { tt_set_last_error((DWORD)E_INVALIDARG); return FALSE; } *engine = (void *)(intptr_t)0x43454E47; return TRUE; }
static WINAPI void tt_CertFreeCertificateChainEngine(void *engine) { (void)engine; }
static WINAPI void *tt_PFXImportCertStore(BLOB_ *pfx, const WCHAR *pw, DWORD flags)
{ (void)pfx; (void)pw; (void)flags; TT_FIXME("PFXImportCertStore: not implemented\n"); tt_set_last_error((DWORD)0x80092002 /* CRYPT_E_BAD_ENCODE */); return NULL; }

TT_EXPORTS("bcrypt", bcrypt_cng,
    TT_X(BCryptOpenAlgorithmProvider), TT_X(BCryptCloseAlgorithmProvider), TT_X(BCryptGetProperty), TT_X(BCryptSetProperty),
    TT_X(BCryptCreateHash), TT_X(BCryptHashData), TT_X(BCryptFinishHash), TT_X(BCryptDestroyHash), TT_X(BCryptDuplicateHash),
    TT_X(BCryptHash), TT_X(BCryptGenerateSymmetricKey), TT_X(BCryptDestroyKey), TT_X(BCryptEncrypt), TT_X(BCryptDecrypt),
    TT_X(BCryptDeriveKeyPBKDF2), TT_X(BCryptGetFipsAlgorithmMode), TT_X(BCryptGenerateKeyPair), TT_X(BCryptFinalizeKeyPair),
    TT_X(BCryptImportKeyPair), TT_X(BCryptExportKey), TT_X(BCryptImportKey), TT_X(BCryptSecretAgreement), TT_X(BCryptDestroySecret),
    TT_X(BCryptDeriveKey), TT_X(BCryptSignHash), TT_X(BCryptVerifySignature))
TT_EXPORTS("advapi32", capi,
    TT_X(CryptAcquireContextW), TT_X(CryptAcquireContextA), TT_X(CryptReleaseContext), TT_X(CryptContextAddRef),
    TT_X(CryptGenRandom), TT_X(CryptGetProvParam), TT_X(CryptEnumProvidersW), TT_X(CryptEnumProvidersA), TT_X(CryptCreateHash), TT_X(CryptSetHashParam), TT_X(CryptHashData),
    TT_X(CryptGetHashParam), TT_X(CryptDestroyHash), TT_X(CryptDuplicateHash), TT_X(CryptImportKey), TT_X(CryptDestroyKey),
    TT_X(CryptGenKey), TT_X(CryptDeriveKey), TT_X(CryptEncrypt), TT_X(CryptDecrypt), TT_X(CryptExportKey), TT_X(CryptGetKeyParam), TT_X(CryptSetKeyParam), TT_X(CryptGetUserKey),
    TT_X(CryptSignHashW), TT_X(CryptVerifySignatureW))
TT_EXPORTS("crypt32", crypt32,
    TT_X(CertOpenStore), TT_X(CertOpenSystemStoreW), TT_X(CertOpenSystemStoreA), TT_X(CertDuplicateStore), TT_X(CertCloseStore), TT_X(CertControlStore),
    TT_X(CertEnumCertificatesInStore), TT_X(CertDuplicateCertificateContext), TT_X(CertFreeCertificateContext),
    TT_X(CertCreateCertificateContext), TT_X(CertAddEncodedCertificateToStore), TT_X(CertAddCertificateContextToStore),
    TT_X(CertDeleteCertificateFromStore), TT_X(CertAddStoreToCollection), TT_X(CertGetCertificateContextProperty),
    TT_X(CertSetCertificateContextProperty), TT_X(CertGetNameStringW), TT_X(CertGetNameStringA), TT_X(CertNameToStrW),
    TT_X(CertFindCertificateInStore), TT_X(CertVerifyTimeValidity), TT_X(CertCompareCertificate), TT_X(CertCompareCertificateName),
    TT_X(CertFindExtension), TT_X(CertGetIntendedKeyUsage), TT_X(CertGetEnhancedKeyUsage), TT_X(CertGetCertificateChain),
    TT_X(CertFreeCertificateChain), TT_X(CertDuplicateCertificateChain), TT_X(CertVerifyCertificateChainPolicy),
    TT_X(CryptBinaryToStringA), TT_X(CryptBinaryToStringW), TT_X(CryptStringToBinaryA), TT_X(CryptStringToBinaryW),
    TT_X(CryptQueryObject), TT_X(CryptMsgGetParam), TT_X(CryptMsgClose), TT_X(CryptMsgOpenToDecode), TT_X(CryptMsgUpdate), TT_X(CertCreateCertificateChainEngine), TT_X(CertFreeCertificateChainEngine), TT_X(PFXImportCertStore), TT_X(CryptDecodeObjectEx), TT_X(CryptDecodeObject), TT_X(CryptEncodeObjectEx),
    TT_X(CryptProtectData), TT_X(CryptUnprotectData), TT_X(CryptProtectMemory), TT_X(CryptUnprotectMemory))
TT_EXPORTS("ncrypt", ncrypt, TT_X(NCryptOpenStorageProvider), TT_X(NCryptFreeObject), TT_X(NCryptOpenKey), TT_X(NCryptIsKeyHandle))
TT_EXPORTS("wintrust", wintrust, TT_X(WinVerifyTrust), TT_X(WinVerifyTrustEx))

/* SHA-256 for other subsystems (AppContainer SIDs) */
bool tt_sha256(const void *data, size_t n, uint8_t out[32])
{
    unsigned int len = 32;
    return EVP_Digest(data, n, out, &len, EVP_sha256(), NULL) == 1 && len == 32;
}
