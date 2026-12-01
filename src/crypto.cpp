/*
 * Cryptography on the host's OpenSSL libcrypto:
 *   advapi32 CryptoAPI  CryptAcquireContext with key containers, hashes (MD5, SHA-1, SHA-2), HMAC, random,
 *                       session keys (CryptDeriveKey/GenKey/ImportKey: RC4, DES, 3DES, AES; CryptEncrypt/Decrypt),
 *                       RSA key pairs (crypto_capi_rsa.inc: PUBLICKEYBLOB/PRIVATEKEYBLOB/SIMPLEBLOB, signatures)
 *   bcrypt (CNG)        hash and HMAC providers, AES (CBC, ECB, GCM), PBKDF2; ECDH/ECDSA (P-256/384/521)
 *                       and RSA key pairs, blobs, secret agreement + KDFs, signatures, RSA encryption
 *   ncrypt              the software key storage provider on the bcrypt keys (crypto_ncrypt.inc)
 * crypt32 lives in crypt32.cpp, crypt_asn1.cpp, crypt_cert.cpp, crypt_chain.cpp, crypt_keys.cpp and
 * crypt_msg.cpp (see crypt_int.h).
 */
#include "titania.h"
#include "com.h"
#include "crypt_int.h"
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
#include <openssl/err.h>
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

/* RC2, RC4, single DES, DESX and MD4 live in OpenSSL's legacy provider: loaded on first need into a private
 * library context, so the rest of the process keeps OpenSSL's default algorithm set */
namespace cr {
static pthread_once_t legacy_once = PTHREAD_ONCE_INIT;
static OSSL_LIB_CTX *legacy_ctx;
static void legacy_load()
{
    OSSL_LIB_CTX *c = OSSL_LIB_CTX_new();
    if (c && OSSL_PROVIDER_load(c, "legacy") && OSSL_PROVIDER_load(c, "default")) legacy_ctx = c;
    else OSSL_LIB_CTX_free(c);
}
OSSL_LIB_CTX *legacy_libctx() { pthread_once(&legacy_once, legacy_load); return legacy_ctx; }
EVP_CIPHER *cipher_fetch(const char *name)
{
    if (EVP_CIPHER *ci = EVP_CIPHER_fetch(NULL, name, NULL)) return ci;
    ERR_clear_error();
    OSSL_LIB_CTX *c = legacy_libctx();
    EVP_CIPHER *ci = c ? EVP_CIPHER_fetch(c, name, NULL) : nullptr;
    if (!ci) ERR_clear_error();
    return ci;
}
EVP_MD *md_fetch(const char *name)
{
    if (EVP_MD *m = EVP_MD_fetch(NULL, name, NULL)) return m;
    ERR_clear_error();
    OSSL_LIB_CTX *c = legacy_libctx();
    EVP_MD *m = c ? EVP_MD_fetch(c, name, NULL) : nullptr;
    if (!m) ERR_clear_error();
    return m;
}
}

namespace {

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
struct cng_alg { DWORD magic = 0x414c4748; std::string name; const EVP_MD *md = nullptr; bool hmac = false, aes = false, rng = false, pbkdf2 = false, pseudo = false; std::string mode = "ChainingModeCBC";
                 int asym = AK_NONE, curve = 0; bool generic = false;   /* ECDH/ECDSA/RSA; curve = 256/384/521 bits (generic ECDH/ECDSA: BCRYPT_ECC_CURVE_NAME) */ };
/* hash objects stay allocated after BCryptDestroyHash (a pool reuses them), so a destroyed or
 * doubly destroyed handle reads a cleared magic instead of freed memory */
struct cng_hash { DWORD magic = 0x48415348; hasher h; std::string name; const EVP_MD *md = nullptr; bool hmac = false, reusable = false; std::vector<unsigned char> secret; };
struct cng_key { DWORD magic = 0x4b455920; cng_alg *alg; std::vector<unsigned char> key; std::string mode; };
/* handles below 64 KiB are never objects: the pseudo-handles (BCRYPT_*_ALG_HANDLE, small values
 * ending in 1) or garbage (bug: BCRYPT_SHA256_ALG_HANDLE and friends crashed every function) */
bool small_handle(void *h) { return (uintptr_t)h < 0x10000; }
cng_alg *pseudo_alg(uintptr_t v);
cng_alg *as_alg(void *h)
{
    if (small_handle(h)) return ((uintptr_t)h & 0xF) == 1 ? pseudo_alg((uintptr_t)h) : nullptr;
    cng_alg *a = (cng_alg *)h; return a->magic == 0x414c4748 ? a : nullptr;
}
cng_hash *as_hash(void *h) { cng_hash *a = (cng_hash *)h; return !small_handle(h) && a->magic == 0x48415348 ? a : nullptr; }
pthread_mutex_t hash_pool_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<cng_hash *> *hash_pool;
cng_hash *hash_new()
{
    {
        tt::ScopedLock l(hash_pool_lock);
        if (hash_pool && !hash_pool->empty()) { cng_hash *h = hash_pool->back(); hash_pool->pop_back(); h->magic = 0x48415348; return h; }
    }
    return new cng_hash();
}
void hash_free(cng_hash *h)
{
    h->magic = 0;
    if (h->h.md) { EVP_MD_CTX_free(h->h.md); h->h.md = nullptr; }
    if (h->h.mac) { EVP_MAC_CTX_free(h->h.mac); h->h.mac = nullptr; }
    h->h.done = false; h->h.vlen = 0; OPENSSL_cleanse(h->h.value, sizeof h->h.value);
    OPENSSL_cleanse(h->secret.data(), h->secret.size()); h->secret.clear(); h->name.clear(); h->reusable = false;
    tt::ScopedLock l(hash_pool_lock);
    if (!hash_pool) hash_pool = new std::vector<cng_hash *>();
    hash_pool->push_back(h);
}
cng_key *as_key(void *h) { cng_key *a = (cng_key *)h; return !small_handle(h) && a->magic == 0x4b455920 ? a : nullptr; }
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
cng_akey *as_akey(void *h) { cng_akey *a = (cng_akey *)h; return !small_handle(h) && a->magic == 0x414b4559 ? a : nullptr; }
cng_secret *as_secret(void *h) { cng_secret *a = (cng_secret *)h; return !small_handle(h) && a->magic == 0x53435254 ? a : nullptr; }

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
/* the pseudo-handles (bcrypt.h, Windows 10): algorithm providers that need no opening */
namespace {
struct pseudo_def { uintptr_t v; const char *name; bool hmac; const char *mode; };
const pseudo_def pseudo_defs[] = {
    { 0x01, "MD2", false, nullptr }, { 0x11, "MD4", false, nullptr }, { 0x21, "MD5", false, nullptr }, { 0x31, "SHA1", false, nullptr },
    { 0x41, "SHA256", false, nullptr }, { 0x51, "SHA384", false, nullptr }, { 0x61, "SHA512", false, nullptr }, { 0x71, "RC4", false, nullptr },
    { 0x81, "RNG", false, nullptr }, { 0x91, "MD5", true, nullptr }, { 0xa1, "SHA1", true, nullptr }, { 0xb1, "SHA256", true, nullptr },
    { 0xc1, "SHA384", true, nullptr }, { 0xd1, "SHA512", true, nullptr }, { 0xe1, "RSA", false, nullptr }, { 0xf1, "ECDSA", false, nullptr },
    { 0x121, "MD2", true, nullptr }, { 0x131, "MD4", true, nullptr },
    { 0x1a1, "AES", false, "ChainingModeCBC" }, { 0x1b1, "AES", false, "ChainingModeECB" }, { 0x1c1, "AES", false, "ChainingModeCFB" },
    { 0x1d1, "AES", false, "ChainingModeCCM" }, { 0x1e1, "AES", false, "ChainingModeGCM" },
    { 0x281, "DH", false, nullptr }, { 0x291, "ECDH", false, nullptr }, { 0x2a1, "ECDH_P256", false, nullptr }, { 0x2b1, "ECDH_P384", false, nullptr },
    { 0x2c1, "ECDH_P521", false, nullptr }, { 0x2d1, "DSA", false, nullptr }, { 0x2e1, "ECDSA_P256", false, nullptr }, { 0x2f1, "ECDSA_P384", false, nullptr },
    { 0x301, "ECDSA_P521", false, nullptr }, { 0x311, "RSA_SIGN", false, nullptr }, { 0x331, "PBKDF2", false, nullptr },
};
cng_alg *pseudo_algs[sizeof pseudo_defs / sizeof pseudo_defs[0]];
pthread_once_t pseudo_once = PTHREAD_ONCE_INIT;
void pseudo_init()
{
    for (size_t i = 0; i < sizeof pseudo_defs / sizeof pseudo_defs[0]; i++) {
        std::vector<WCHAR> w; for (const char *c = pseudo_defs[i].name; *c; c++) w.push_back((WCHAR)*c); w.push_back(0);
        void *h = nullptr;
        if (open_alg(&h, w.data(), nullptr, pseudo_defs[i].hmac ? 0x8 : 0)) continue;   /* not implemented: no handle */
        cng_alg *a = (cng_alg *)h;
        a->pseudo = true;
        if (pseudo_defs[i].mode) a->mode = pseudo_defs[i].mode;
        pseudo_algs[i] = a;
    }
}
cng_alg *pseudo_alg(uintptr_t v)
{
    pthread_once(&pseudo_once, pseudo_init);
    for (size_t i = 0; i < sizeof pseudo_defs / sizeof pseudo_defs[0]; i++) if (pseudo_defs[i].v == v) return pseudo_algs[i];
    return nullptr;
}
}
static WINAPI NTSTATUS_ tt_BCryptOpenAlgorithmProvider(void **out, const WCHAR *id, const WCHAR *impl, ULONG flags)
{
    NTSTATUS_ st = open_alg(out, id, impl, flags);
    if (tt_debug) TT_TRACE("BCryptOpenAlgorithmProvider(%s, flags %#x) -> %#x\n", wstr8(id).c_str(), flags, (unsigned)st);
    return st;
}
static WINAPI NTSTATUS_ tt_BCryptCloseAlgorithmProvider(void *h, ULONG flags) { (void)flags; cng_alg *a = as_alg(h); if (!a || a->pseudo) return ST_INVALID_HANDLE; a->magic = 0; delete a; return ST_OK; }
/* BCryptGenRandom: the system RNG; an algorithm handle must be an RNG provider (or the pseudo-handle)
 * unless BCRYPT_USE_SYSTEM_PREFERRED_RNG */
static WINAPI NTSTATUS_ tt_BCryptGenRandom(void *alg, BYTE *buf, ULONG n, ULONG flags)
{
    if (!(flags & 0x2 /* BCRYPT_USE_SYSTEM_PREFERRED_RNG */)) {
        cng_alg *a = as_alg(alg);
        if (!a || !a->rng) return ST_INVALID_HANDLE;
    }
    if (!n) return ST_OK;
    if (!buf) return ST_INVALID_PARAMETER;
    for (ULONG got = 0; got < n;) {   /* getrandom returns at most 32 MiB at a time */
        ssize_t r = getrandom(buf + got, (size_t)(n - got), 0);
        if (r < 0) { if (errno == EINTR) continue; return (NTSTATUS_)0xC0000001; }
        got += (ULONG)r;
    }
    return ST_OK;
}
static WINAPI NTSTATUS_ tt_BCryptGetProperty(void *h, const WCHAR *prop, BYTE *out, ULONG cb, ULONG *res, ULONG flags)
{
    (void)flags;
    if (!prop) return ST_INVALID_PARAMETER;
    cng_alg *a = as_alg(h); cng_hash *hh = as_hash(h); cng_key *k = as_key(h);
    if (hh) {
        if (wieq(prop, "HashDigestLength")) return put_dword(hh->h.size(), out, cb, res);
        if (wieq(prop, "AlgorithmName")) return put_wstr(hh->name.c_str(), out, cb, res);
        return ST_NOT_SUPPORTED;
    }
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
    if ((!a && !k && !ak) || (a && a->pseudo)) return ST_INVALID_HANDLE;   /* pseudo-handles are shared and fixed */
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
    (void)obj; (void)cbobj;
    cng_alg *a = as_alg(alg);
    if (!a || !a->md) return ST_INVALID_HANDLE;
    if (!out) return ST_INVALID_PARAMETER;
    if (flags & ~0x20u /* BCRYPT_HASH_REUSABLE_FLAG */) return ST_INVALID_PARAMETER;
    if (cbsecret && !secret) return ST_INVALID_PARAMETER;
    cng_hash *h = hash_new();
    if (!h->h.init(a->md, secret, cbsecret, a->hmac)) { hash_free(h); return ST_NOT_SUPPORTED; }
    h->name = a->name; h->md = a->md; h->hmac = a->hmac; h->reusable = flags & 0x20;
    if (h->reusable && cbsecret) h->secret.assign(secret, secret + cbsecret);
    *out = h;
    return ST_OK;
}
static WINAPI NTSTATUS_ tt_BCryptHashData(void *h, BYTE *in, ULONG n, ULONG flags) { (void)flags; cng_hash *x = as_hash(h); if (!x) return ST_INVALID_HANDLE; return x->h.update(in, n) ? ST_OK : ST_INVALID_PARAMETER; }
static WINAPI NTSTATUS_ tt_BCryptFinishHash(void *h, BYTE *out, ULONG cb, ULONG flags)
{
    (void)flags;
    cng_hash *x = as_hash(h);
    if (!x) return ST_INVALID_HANDLE;
    if (!out || cb != x->h.size()) return ST_INVALID_PARAMETER;
    if (!x->h.finish()) return ST_INVALID_PARAMETER;
    memcpy(out, x->h.value, x->h.vlen);
    if (x->reusable) {   /* BCRYPT_HASH_REUSABLE_FLAG: ready for the next message, with the same key */
        if (x->h.md) { EVP_MD_CTX_free(x->h.md); x->h.md = nullptr; }
        if (x->h.mac) { EVP_MAC_CTX_free(x->h.mac); x->h.mac = nullptr; }
        x->h.done = false;
        if (!x->h.init(x->md, x->secret.data(), x->secret.size(), x->hmac)) return ST_NO_MEMORY;
    }
    return ST_OK;
}
static WINAPI NTSTATUS_ tt_BCryptDestroyHash(void *h) { cng_hash *x = as_hash(h); if (!x) return ST_INVALID_PARAMETER; hash_free(x); return ST_OK; }   /* Windows: STATUS_INVALID_PARAMETER */
static WINAPI NTSTATUS_ tt_BCryptDuplicateHash(void *h, void **out, BYTE *obj, ULONG cbobj, ULONG flags)
{
    (void)obj; (void)cbobj; (void)flags;
    cng_hash *x = as_hash(h);
    if (!x || !out) return ST_INVALID_HANDLE;
    cng_hash *n = hash_new();
    n->name = x->name; n->md = x->md; n->hmac = x->hmac; n->reusable = x->reusable; n->secret = x->secret;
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
/* a CSP handle; base: MS_DEF_PROV (40-bit RC2/RC4 by default); a key container unless CRYPT_VERIFYCONTEXT */
struct capi_prov {
    DWORD magic = 0x50524f56; LONG refs = 1; bool base = false;
    bool verify = true, machine = false; DWORD type = 24; std::string container, name;
    EVP_PKEY *keys[3] = {}; bool exportable[3] = {};   /* AT_KEYEXCHANGE (1), AT_SIGNATURE (2) */
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
};
/* a session key: HMAC keys (PLAINTEXTKEYBLOB) and the symmetric ciphers RC4, DES, 3DES, AES */
struct capi_key {
    DWORD magic = 0x4b455943;
    std::vector<unsigned char> key, salt;      /* RC4 runs on key || salt */
    DWORD algid = 0, mode = 1 /* CRYPT_MODE_CBC */, flags = 0;
    unsigned char iv[16] = {}, iv_cur[16] = {};   /* the configured IV and the chaining state between non-final calls */
    unsigned char S[256]; unsigned si = 0, sj = 0; bool rc4_ready = false;
    EVP_PKEY *pk = nullptr;                     /* RSA keys (CALG_RSA_KEYX / CALG_RSA_SIGN) */
    capi_prov *prov = nullptr;
};
struct capi_hash { DWORD magic = 0x48534843; DWORD algid; capi_key *key; hasher h; bool started = false; DWORD hmac_algid = 0; capi_prov *prov = nullptr; };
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
static WINAPI BOOL sym_CryptGetProvParam(ULONG_PTR h, DWORD param, BYTE *out, DWORD *len, DWORD flags)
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
    capi_hash *h = new capi_hash(); h->algid = algid; h->key = as_ckey(key); h->prov = as_prov(prov); if (h->prov) __atomic_add_fetch(&h->prov->refs, 1, __ATOMIC_ACQ_REL);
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
static void prov_release(capi_prov *p);
static WINAPI BOOL tt_CryptDestroyHash(ULONG_PTR hh) { capi_hash *h = as_chash(hh); if (!h) return fail(NTE_BAD_HASH); capi_prov *p = h->prov; h->magic = 0; delete h; prov_release(p); return TRUE; }
static WINAPI BOOL tt_CryptDuplicateHash(ULONG_PTR hh, DWORD *res, DWORD flags, ULONG_PTR *out)
{
    (void)res; (void)flags;
    capi_hash *h = as_chash(hh);
    if (!h || !out) return fail(NTE_BAD_HASH);
    capi_hash *n = new capi_hash(); n->algid = h->algid; n->key = h->key; n->prov = h->prov; if (n->prov) __atomic_add_fetch(&n->prov->refs, 1, __ATOMIC_ACQ_REL); n->hmac_algid = h->hmac_algid; n->started = h->started;
    hasher *c = h->h.clone();
    std::swap(n->h.md, c->md); std::swap(n->h.mac, c->mac); n->h.type = c->type; n->h.done = c->done; memcpy(n->h.value, c->value, sizeof c->value); n->h.vlen = c->vlen;
    delete c;
    *out = (ULONG_PTR)n;
    return TRUE;
}
/* ---- CryptoAPI session keys: RC4, DES, 3DES (2- and 3-key), AES; CBC (default) or ECB, PKCS#5 padding */
constexpr DWORD CALG_RC4_ = 0x6801, CALG_DES_ = 0x6601, CALG_3DES_ = 0x6603, CALG_3DES_112_ = 0x6609, CALG_AES_128_ = 0x660e,
    CALG_AES_192_ = 0x660f, CALG_AES_256_ = 0x6610, CALG_AES_ = 0x6611;
constexpr DWORD NTE_BAD_DATA_ = 0x80090005, NTE_BAD_LEN_ = 0x80090004, NTE_BAD_KEY_STATE_ = 0x8009000B, NTE_FAIL_ = 0x80090020;
constexpr DWORD CRYPT_EXPORTABLE_ = 1, CRYPT_CREATE_SALT_ = 4, CRYPT_NO_SALT_ = 0x10;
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
    return cr::cipher_fetch(n);   /* single DES: the legacy provider's private library context (bug: loaded it into the global default context) */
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

static WINAPI BOOL sym_CryptImportKey(ULONG_PTR prov, const BYTE *data, DWORD len, ULONG_PTR pub, DWORD flags, ULONG_PTR *out)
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
static WINAPI BOOL sym_CryptDestroyKey(ULONG_PTR k) { capi_key *x = as_ckey(k); if (!x) return fail(NTE_BAD_KEY); OPENSSL_cleanse(x->key.data(), x->key.size()); OPENSSL_cleanse(x->S, sizeof x->S); if (x->pk) EVP_PKEY_free(x->pk); x->magic = 0; delete x; return TRUE; }
static WINAPI BOOL sym_CryptGenKey(ULONG_PTR p, DWORD a, DWORD f, ULONG_PTR *k)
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
static WINAPI BOOL sym_CryptEncrypt(ULONG_PTR kk, ULONG_PTR hh, BOOL fin, DWORD f, BYTE *d, DWORD *l, DWORD bl)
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
static WINAPI BOOL sym_CryptDecrypt(ULONG_PTR kk, ULONG_PTR hh, BOOL fin, DWORD f, BYTE *d, DWORD *l)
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
static WINAPI BOOL sym_CryptExportKey(ULONG_PTR kk, ULONG_PTR e, DWORD t, DWORD f, BYTE *d, DWORD *l)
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
static WINAPI BOOL sym_CryptGetKeyParam(ULONG_PTR kk, DWORD param, BYTE *d, DWORD *l, DWORD f)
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
#include "crypto_capi_rsa.inc"

#include "crypto_ncrypt.inc"

TT_EXPORTS("bcrypt", bcrypt_cng,
    TT_X(BCryptOpenAlgorithmProvider), TT_X(BCryptCloseAlgorithmProvider), TT_X(BCryptGetProperty), TT_X(BCryptSetProperty),
    TT_X(BCryptCreateHash), TT_X(BCryptHashData), TT_X(BCryptFinishHash), TT_X(BCryptDestroyHash), TT_X(BCryptDuplicateHash),
    TT_X(BCryptHash), TT_X(BCryptGenerateSymmetricKey), TT_X(BCryptDestroyKey), TT_X(BCryptEncrypt), TT_X(BCryptDecrypt),
    TT_X(BCryptDeriveKeyPBKDF2), TT_X(BCryptGetFipsAlgorithmMode), TT_X(BCryptGenerateKeyPair), TT_X(BCryptFinalizeKeyPair),
    TT_X(BCryptImportKeyPair), TT_X(BCryptExportKey), TT_X(BCryptImportKey), TT_X(BCryptSecretAgreement), TT_X(BCryptDestroySecret),
    TT_X(BCryptDeriveKey), TT_X(BCryptSignHash), TT_X(BCryptVerifySignature), TT_X(BCryptGenRandom))
TT_EXPORTS("ncrypt", ncrypt,
    TT_X(NCryptOpenStorageProvider), TT_X(NCryptFreeObject), TT_X(NCryptIsKeyHandle), TT_X(NCryptFreeBuffer), TT_X(NCryptIsAlgSupported),
    TT_X(NCryptCreatePersistedKey), TT_X(NCryptFinalizeKey), TT_X(NCryptOpenKey), TT_X(NCryptDeleteKey), TT_X(NCryptGetProperty), TT_X(NCryptSetProperty),
    TT_X(NCryptImportKey), TT_X(NCryptExportKey), TT_X(NCryptSignHash), TT_X(NCryptVerifySignature), TT_X(NCryptEncrypt), TT_X(NCryptDecrypt),
    TT_X(NCryptCreateClaim), TT_X(NCryptEnumAlgorithms), TT_X(NCryptEnumKeys), TT_X(NCryptTranslateHandle))
TT_EXPORTS("advapi32", capi,
    TT_X(CryptAcquireContextW), TT_X(CryptAcquireContextA), TT_X(CryptReleaseContext), TT_X(CryptContextAddRef),
    TT_X(CryptGenRandom), TT_X(CryptGetProvParam), TT_X(CryptEnumProvidersW), TT_X(CryptEnumProvidersA), TT_X(CryptCreateHash), TT_X(CryptSetHashParam), TT_X(CryptHashData),
    TT_X(CryptGetHashParam), TT_X(CryptDestroyHash), TT_X(CryptDuplicateHash), TT_X(CryptImportKey), TT_X(CryptDestroyKey),
    TT_X(CryptGenKey), TT_X(CryptDeriveKey), TT_X(CryptEncrypt), TT_X(CryptDecrypt), TT_X(CryptExportKey), TT_X(CryptGetKeyParam), TT_X(CryptSetKeyParam), TT_X(CryptGetUserKey),
    TT_X(CryptSignHashW), TT_X(CryptVerifySignatureW), TT_X(CryptSignHashA), TT_X(CryptVerifySignatureA), TT_X(CryptSetProvParam), TT_X(CryptDuplicateKey))

/* SHA-256 for other subsystems (AppContainer SIDs) */
bool tt_sha256(const void *data, size_t n, uint8_t out[32])
{
    unsigned int len = 32;
    return EVP_Digest(data, n, out, &len, EVP_sha256(), NULL) == 1 && len == 32;
}
