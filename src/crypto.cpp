/*
 * Cryptography on the host's OpenSSL libcrypto:
 *   advapi32 CryptoAPI  CryptAcquireContext with key containers, hashes (MD5, SHA-1, SHA-2), HMAC, random,
 *                       session keys (CryptDeriveKey/GenKey/ImportKey: RC4, DES, 3DES, AES; CryptEncrypt/Decrypt),
 *                       RSA key pairs (crypto_capi_rsa.inc: PUBLICKEYBLOB/PRIVATEKEYBLOB/SIMPLEBLOB, signatures)
 *   bcrypt (CNG)        crypto_cng*.inc: hashes/HMAC/CMAC/GMAC, AES/DES/3DES/DESX/RC2/RC4/XTS/ChaCha20-Poly1305,
 *                       RSA/DH/DSA/ECDH/ECDSA keys and blobs, secret agreement, KDFs, properties
 *   ncrypt              the software key storage provider on the bcrypt keys (crypto_ncrypt.inc)
 * crypt32 lives in crypt32.cpp, crypt_asn1.cpp, crypt_cert.cpp, crypt_chain.cpp, crypt_keys.cpp and
 * crypt_msg.cpp (see crypt_int.h).
 */
#include "titania.h"
#include "util/code_ptr.h"
#include "util/fd_io.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/rwlock.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_lock.h"
#include "util/retire_drain.h"
#include "util/wipe.h"
#include "com.h"
#include "crypt_int.h"
#include "nls.h"
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/core_names.h>
#include <openssl/rand.h>
#include <openssl/hmac.h>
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

extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
#include <wctype.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include "util/random.h"
#include <sys/stat.h>
#include <time.h>
#include <string>
#include <vector>
#include <algorithm>
#include <deque>
#include <memory>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <new>
#include <errno.h>

/* OpenSSL (Titania's own static build, or the host's) without the host's openssl.cnf, before anything uses it: one
 * written for another OpenSSL version, or the distribution's providers and policies, would change or break CryptoAPI,
 * CNG and Schannel (the legacy provider is loaded explicitly, below). No atexit cleanup: a Windows process ends with its
 * threads still running, and they may be inside OpenSSL. */
__attribute__((constructor)) static void openssl_without_host_config(void)
{
    OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG | OPENSSL_INIT_NO_ATEXIT, nullptr);
}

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

std::string wstr8(const WCHAR *w)
{
    if (!w) return "";
    char *u = tt_w2u(w, -1);
    if (!u) return "";
    std::string s;
    size_t n = strlen(u);
    if (tt::try_str_reserve(s, n)) s.assign(u, n);
    free(u);
    return s;
}
bool wieq(const WCHAR *w, const char *a) { if (!w) return false; for (; *w && *a; w++, a++) if (tt_downcase16_hot(*w) != tt_downcase16_hot((WCHAR)(unsigned char)*a)) return false; return !*w && !*a; }

const EVP_MD *md_by_algid(DWORD a, std::string *name)
{
    switch (a) {
    case 0x8002: {
        if (name) *name = "MD4";
        static std::atomic<EVP_MD *> md4 { nullptr };
        EVP_MD *m = md4.load(std::memory_order_acquire);
        if (!m && (m = cr::md_fetch("MD4"))) {
            EVP_MD *exp = nullptr;
            if (!md4.compare_exchange_strong(exp, m)) { EVP_MD_free(m); m = exp; }
        }
        return m;
    }
    case 0x8003: if (name) *name = "MD5"; return EVP_md5();
    case 0x8004: if (name) *name = "SHA1"; return EVP_sha1();
    case 0x800c: if (name) *name = "SHA256"; return EVP_sha256();
    case 0x800d: if (name) *name = "SHA384"; return EVP_sha384();
    case 0x800e: if (name) *name = "SHA512"; return EVP_sha512();
    default: return NULL;
    }
}

/* RFC 1319 MD2 (OpenSSL 3 omits MD2 from the default provider; rsaenh derives keys with CALG_MD2) */
struct md2_state {
    unsigned char x[48] = {}, c[16] = {}, buf[16] = {};
    unsigned len = 0;
    static void compress(unsigned char x[48], unsigned char c[16], const unsigned char blk[16], bool upd_c)
    {
        static constexpr unsigned char S[256] = {
            41,46,67,201,162,216,124,1,61,54,84,161,236,240,6,19,98,167,5,243,192,199,115,140,152,147,43,217,188,76,130,202,
            30,155,87,60,253,212,224,22,103,66,111,24,138,23,229,18,190,78,196,214,218,158,222,73,160,251,245,142,187,47,238,122,
            169,104,121,145,21,178,7,63,148,194,16,137,11,34,95,33,128,127,93,154,90,144,50,39,53,62,204,231,191,247,151,3,
            255,25,48,179,72,165,181,209,215,94,146,42,172,86,170,198,79,184,56,210,150,164,125,182,118,252,107,226,156,116,4,241,
            69,157,112,89,100,113,135,32,134,91,207,101,230,45,168,2,27,96,37,173,174,176,185,246,28,70,97,105,52,64,126,15,
            85,71,163,35,221,81,175,58,195,92,249,206,186,197,234,38,44,83,13,110,133,40,132,9,211,223,205,244,65,129,77,82,
            106,220,55,200,108,193,171,250,36,225,123,8,12,189,177,74,120,136,149,139,227,99,232,109,233,203,213,254,59,0,29,57,
            242,239,183,14,102,88,208,228,166,119,114,248,235,117,75,10,49,68,80,180,143,237,31,26,219,153,141,51,159,17,131,20
        };
        unsigned char L = c[15];
        for (unsigned j = 0; j < 16; j++) {
            x[16 + j] = blk[j];
            x[32 + j] = x[16 + j] ^ x[j];
            if (upd_c) { c[j] ^= S[blk[j] ^ L]; L = c[j]; }
        }
        unsigned char t = 0;
        for (unsigned j = 0; j < 18; j++) {
            for (unsigned k = 0; k < 48; k++) { x[k] ^= S[t]; t = x[k]; }
            t = (unsigned char)(t + j);
        }
    }
    void reset() { memset(x, 0, sizeof x); memset(c, 0, sizeof c); len = 0; }
    void update(const void *data, size_t n)
    {
        const unsigned char *p = (const unsigned char *)data;
        while (n) {
            unsigned take = (unsigned)std::min<size_t>(n, 16u - len);
            memcpy(buf + len, p, take);
            len += take; p += take; n -= take;
            if (len == 16) { compress(x, c, buf, true); len = 0; }
        }
    }
    void finish(unsigned char out[16])
    {
        unsigned char pad = (unsigned char)(16u - len);
        memset(buf + len, pad, pad);
        compress(x, c, buf, true);
        compress(x, c, c, false);
        memcpy(out, x, 16);
    }
    static void oneshot(const void *data, size_t n, unsigned char out[16])
    {
        md2_state st; st.update(data, n); st.finish(out);
    }
};

static std::atomic<EVP_MAC *> g_capi_hmac_mac { nullptr };
static EVP_MAC *capi_hmac_mac()
{
    EVP_MAC *m = g_capi_hmac_mac.load(std::memory_order_acquire);
    if (m) return m;
    m = EVP_MAC_fetch(NULL, "HMAC", NULL);
    if (!m) return nullptr;
    EVP_MAC *exp = nullptr;
    if (!g_capi_hmac_mac.compare_exchange_strong(exp, m)) { EVP_MAC_free(m); m = exp; }
    return m;
}
/* a hash or HMAC in progress */
struct hasher {
    EVP_MD_CTX *md = nullptr; EVP_MAC_CTX *mac = nullptr; const EVP_MD *type = nullptr;
    bool is_md2 = false; md2_state md2;
    bool done = false; unsigned char value[EVP_MAX_MD_SIZE]; unsigned vlen = 0;
    ~hasher() { if (md) EVP_MD_CTX_free(md); if (mac) EVP_MAC_CTX_free(mac); }
    bool init_md2() { is_md2 = true; md2.reset(); return true; }
    bool init(const EVP_MD *t, const void *key, size_t klen, bool hmac)
    {
        type = t;
        if (!hmac) { md = EVP_MD_CTX_new(); return md && EVP_DigestInit_ex(md, t, NULL); }
        EVP_MAC *m = capi_hmac_mac();
        if (!m) return false;
        mac = EVP_MAC_CTX_new(m);
        OSSL_PARAM p[2] = { OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, (char *)EVP_MD_get0_name(t), 0), OSSL_PARAM_construct_end() };
        static const unsigned char empty = 0;
        return mac && EVP_MAC_init(mac, klen ? (const unsigned char *)key : &empty, klen, p);
    }
    bool update(const void *d, size_t n)
    {
        if (done) return false;
        if (is_md2) { md2.update(d, n); return true; }
        if (!md && !mac) return false;
        return md ? EVP_DigestUpdate(md, d, n) : EVP_MAC_update(mac, (const unsigned char *)d, n);
    }
    bool finish()
    {
        if (done) return true;
        if (is_md2) { md2.finish(value); vlen = 16; done = true; return true; }
        if (!md && !mac) return false;
        if (md) { if (!EVP_DigestFinal_ex(md, value, &vlen)) return false; }
        else { size_t l = 0; if (!EVP_MAC_final(mac, value, &l, sizeof value)) return false; vlen = (unsigned)l; }
        done = true;
        return true;
    }
    unsigned size() const { return is_md2 ? 16u : (unsigned)EVP_MD_get_size(type); }
    hasher *clone() const
    {
        hasher *h = new (std::nothrow) hasher();
        if (!h) return nullptr;
        h->type = type; h->is_md2 = is_md2; h->md2 = md2; h->done = done; memcpy(h->value, value, sizeof value); h->vlen = vlen;
        if (md) {
            h->md = EVP_MD_CTX_new();
            if (!h->md || EVP_MD_CTX_copy_ex(h->md, md) != 1) { delete h; return nullptr; }
        }
        if (mac) {
            h->mac = EVP_MAC_CTX_dup(mac);
            if (!h->mac) { delete h; return nullptr; }
        }
        return h;
    }
};

using CryptoRdLock = tt::ScopedRdLock;
using CryptoWrLock = tt::ScopedWrLock;

} // namespace

/* ================================================================== CNG (bcrypt) */

#include "crypto_cng.inc"
#include "crypto_cng_sym.inc"
#include "crypto_cng_asym.inc"
#include "crypto_cng_props.inc"

/* ================================================================== CryptoAPI (advapi32) */

namespace {
constexpr DWORD CAPI_PROV_MAGIC = 0x50524f56, CAPI_KEY_MAGIC = 0x4b455943, CAPI_HASH_MAGIC = 0x48534843;
struct capi_obj {
    DWORD magic;
    std::atomic<LONG> refs { 1 };   /* handle ownership + in-flight calls + hash->prov refs */
};
/* a CSP handle; base: MS_DEF_PROV (40-bit RC2/RC4 by default); a key container unless CRYPT_VERIFYCONTEXT */
uint64_t capi_prov_seq = 0;
struct capi_hash;
struct capi_prov : capi_obj {
    LONG handles = 1;               /* external handle refcount (Acquire/AddRef/Release), guarded by capi_live_lock */
    bool base = false, enhanced = false, is_dss = false;
    bool verify = true, vc = false /* CRYPT_VERIFYCONTEXT */, machine = false; DWORD type = 24; std::string container, name;
    EVP_PKEY *keys[3] = {}; bool exportable[3] = {};   /* AT_KEYEXCHANGE (1), AT_SIGNATURE (2) */
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    bool dead = false;
    std::unordered_set<capi_hash *> live_hashes;       /* guarded by lock; each entry holds a refs++ on the hash */
    uint64_t id = __atomic_add_fetch(&capi_prov_seq, 1, __ATOMIC_RELAXED);
    capi_prov() { magic = CAPI_PROV_MAGIC; }
    ~capi_prov() {
        for (EVP_PKEY *k : keys) if (k) EVP_PKEY_free(k);
        pthread_mutex_destroy(&lock);
    }
};
/* a session key: HMAC keys (PLAINTEXTKEYBLOB) and the symmetric ciphers RC4, DES, 3DES, AES */
struct capi_key : capi_obj {
    std::vector<unsigned char> key, salt;      /* RC4/RC2 run on key || salt */
    DWORD algid = 0, mode = 1 /* CRYPT_MODE_CBC */, flags = 0, eff_bits = 0, orig_bitlen = 0;
    bool base = false, enhanced = false, is_dss = false;
    unsigned char iv[16] = {}, iv_cur[16] = {};   /* the configured IV and the chaining state between non-final calls */
    unsigned char S[256]; unsigned si = 0, sj = 0; bool rc4_ready = false;
    EVP_PKEY *pk = nullptr;                     /* RSA/DSA/DH keys */
    std::vector<unsigned char> raw_rsa_priv_blob; /* fallback for non-OpenSSL RSA keys (e.g. pubexp == 1) */
    std::vector<unsigned char> dh_p, dh_g;      /* CRYPT_PREGEN DH parameters (little-endian) */
    BYTE dss_seed[24] = {}; bool has_dss_seed = false;
    DWORD dss_bits = 0;
    bool dh_agreed = false;                     /* DH agreed secret waiting for KP_ALGID */
    std::vector<unsigned char> client_random, server_random, master_secret;
    DWORD schannel_enc_alg = 0, schannel_enc_bits = 0, schannel_mac_alg = 0, schannel_mac_bits = 0;
    mutable tt::CallMutex lock;   /* obj_lock */
    EVP_CIPHER_CTX *sym_ctx[2] = {};
    int sym_slot[2] = { -1, -1 };
    uint64_t prov_id = 0;
    capi_key() { magic = CAPI_KEY_MAGIC; }
    void invalidate_sym_ctx() { sym_slot[0] = sym_slot[1] = -1; }
    ~capi_key() {
        if (!key.empty()) OPENSSL_cleanse(key.data(), key.size());
        if (!salt.empty()) OPENSSL_cleanse(salt.data(), salt.size());
        if (!raw_rsa_priv_blob.empty()) OPENSSL_cleanse(raw_rsa_priv_blob.data(), raw_rsa_priv_blob.size());
        if (!dh_p.empty()) OPENSSL_cleanse(dh_p.data(), dh_p.size());
        if (!dh_g.empty()) OPENSSL_cleanse(dh_g.data(), dh_g.size());
        if (!master_secret.empty()) OPENSSL_cleanse(master_secret.data(), master_secret.size());
        OPENSSL_cleanse(S, sizeof S);
        if (sym_ctx[0]) EVP_CIPHER_CTX_free(sym_ctx[0]);
        if (sym_ctx[1]) EVP_CIPHER_CTX_free(sym_ctx[1]);
        if (pk) EVP_PKEY_free(pk);
    }
    capi_key *clone() const {
        capi_key *n = new (std::nothrow) capi_key();
        if (!n) return nullptr;
        tt::CallLock l(&lock);
        n->key = key; n->salt = salt;
        n->algid = algid; n->mode = mode; n->flags = flags; n->eff_bits = eff_bits; n->orig_bitlen = orig_bitlen;
        n->base = base; n->enhanced = enhanced; n->is_dss = is_dss;
        memcpy(n->iv, iv, sizeof iv); memcpy(n->iv_cur, iv_cur, sizeof iv_cur);
        memcpy(n->S, S, sizeof S); n->si = si; n->sj = sj; n->rc4_ready = rc4_ready;
        if (pk) { EVP_PKEY_up_ref(pk); n->pk = pk; }
        n->raw_rsa_priv_blob = raw_rsa_priv_blob;
        n->dh_p = dh_p; n->dh_g = dh_g;
        memcpy(n->dss_seed, dss_seed, sizeof dss_seed); n->has_dss_seed = has_dss_seed;
        n->dss_bits = dss_bits; n->dh_agreed = dh_agreed;
        n->client_random = client_random; n->server_random = server_random; n->master_secret = master_secret;
        n->schannel_enc_alg = schannel_enc_alg; n->schannel_enc_bits = schannel_enc_bits;
        n->schannel_mac_alg = schannel_mac_alg; n->schannel_mac_bits = schannel_mac_bits;
        n->prov_id = prov_id;
        return n;
    }
};
struct capi_pk_pin {
    EVP_PKEY *pk = nullptr;
    explicit capi_pk_pin(const capi_key *k) {
        if (!k) return;
        tt::CallLock l(&k->lock);
        if (k->pk) { EVP_PKEY_up_ref(k->pk); pk = k->pk; }
    }
    ~capi_pk_pin() { if (pk) EVP_PKEY_free(pk); }
    capi_pk_pin(const capi_pk_pin &) = delete;
    capi_pk_pin &operator=(const capi_pk_pin &) = delete;
    operator EVP_PKEY *() const { return pk; }
};
struct capi_hash : capi_obj {
    DWORD algid = 0;
    std::vector<unsigned char> hmac_key, hmac_inner, hmac_outer;
    bool has_hmac_key = false, has_hmac_info = false;
    capi_key *mac_key = nullptr;               /* CALG_MAC: owned clone of block cipher key */
    unsigned char mac_buf[16] = {};
    unsigned mac_len = 0;
    std::vector<unsigned char> tls_secret, tls_label, tls_seed, tls_key_block;
    DWORD schannel_enc_alg = 0, schannel_enc_bits = 0, schannel_mac_alg = 0, schannel_mac_bits = 0;
    hasher h;
    bool started = false;
    DWORD hmac_algid = 0;
    tt::CallMutex lock;   /* obj_lock: all but algid, prov, prov_id */
    capi_prov *prov = nullptr;      /* holds an internal refs++ on prov (never handles++) */
    uint64_t prov_id = 0;
    capi_hash() { magic = CAPI_HASH_MAGIC; }
    ~capi_hash();
};
static inline __attribute__((always_inline)) bool capi_probe_writable_ptr(void *p, size_t sz)
{
    if (!p) return false;
    uintptr_t a = (uintptr_t)p, last = a + sz - 1;
    if (last < a) return false;
    if (!tt_touch_write_byte((void *)a)) return false;
    if ((a ^ last) >> 12) return tt_touch_write_byte((void *)last);
    return true;
}
static WINAPI __attribute__((noinline)) bool capi_mem_writable_ms(void *p, size_t n) { return tt_mem_writable(p, n); }
static WINAPI __attribute__((noinline)) bool capi_mem_readable_ms(const void *p, size_t n) { return tt_mem_readable(p, n); }
static WINAPI __attribute__((noinline, cold)) void capi_put_destroy_ms(capi_obj *o)
{
    DWORD m = o->magic;
    tt::kill_magic(o->magic);
    if (m == CAPI_PROV_MAGIC) delete (capi_prov *)o;
    else if (m == CAPI_KEY_MAGIC) delete (capi_key *)o;
    else if (m == CAPI_HASH_MAGIC) delete (capi_hash *)o;
}
static inline __attribute__((always_inline)) void capi_put(capi_obj *o)
{
    if (!o || o->refs.fetch_sub(1, std::memory_order_acq_rel) != 1) return;
    capi_put_destroy_ms(o);
}
/* for obj_lock */
void obj_put(capi_key *k) { capi_put(k); }
void obj_put(capi_hash *h) { capi_put(h); }
capi_hash::~capi_hash()
{
    if (!hmac_key.empty()) OPENSSL_cleanse(hmac_key.data(), hmac_key.size());
    if (!hmac_inner.empty()) OPENSSL_cleanse(hmac_inner.data(), hmac_inner.size());
    if (!hmac_outer.empty()) OPENSSL_cleanse(hmac_outer.data(), hmac_outer.size());
    if (!tls_secret.empty()) OPENSSL_cleanse(tls_secret.data(), tls_secret.size());
    if (!tls_key_block.empty()) OPENSSL_cleanse(tls_key_block.data(), tls_key_block.size());
    delete mac_key;
    OPENSSL_cleanse(mac_buf, sizeof mac_buf);
    capi_put(prov);
}
/* the live CryptoAPI objects: 64 cache-line-aligned rwlock shards keyed by pointer hash so
 * concurrent readers never serialize; external handle counts (handles) are separated from lifetime refs. */
struct alignas(64) CapiShard {
    pthread_rwlock_t lock = PTHREAD_RWLOCK_INITIALIZER;
    std::unordered_set<const void *> *set = nullptr;
    alignas(std::unordered_set<const void *>) unsigned char set_buf[sizeof(std::unordered_set<const void *>)];
};
CapiShard capi_shards[64];
static inline CapiShard &capi_shard(const void *p)
{
    uintptr_t h = (uintptr_t)p >> 4;
    h ^= h >> 6;
    return capi_shards[h & 63];
}
template <class T> T *capi_reg(T *o)
{
    if (!o) return nullptr;
    CapiShard &sh = capi_shard(o);
    tt::SysvScopedWrLock l(sh.lock);
    if (!sh.set) sh.set = new (sh.set_buf) std::unordered_set<const void *>();
    if (!tt::try_hash_insert_probe(*sh.set)) return nullptr;
    sh.set->insert(o);
    return o;
}
template <class T> struct capi_ref {
    T *p;
    explicit capi_ref(T *o = nullptr) : p(o) {}
    capi_ref(const capi_ref &) = delete;
    capi_ref &operator=(const capi_ref &) = delete;
    capi_ref(capi_ref &&o) noexcept : p(o.p) { o.p = nullptr; }
    capi_ref &operator=(capi_ref &&o) noexcept { if (this != &o) { capi_put(p); p = o.p; o.p = nullptr; } return *this; }
    ~capi_ref() { capi_put(p); }
    T *operator->() const { return p; }
    explicit operator bool() const { return p != nullptr; }
    T *get() const { return p; }
};
static WINAPI __attribute__((noinline)) capi_obj *capi_get_raw_ms(ULONG_PTR h, DWORD magic)
{
    if (!h) return nullptr;
    CapiShard &sh = capi_shard((const void *)h);
    CryptoRdLock l(sh.lock);
    if (!sh.set || !sh.set->count((const void *)h)) return nullptr;
    capi_obj *o = (capi_obj *)h;
    if (o->magic != magic) return nullptr;
    o->refs.fetch_add(1, std::memory_order_relaxed);
    return o;
}
template <class T> static inline capi_ref<T> capi_get(ULONG_PTR h, DWORD magic)
{
    return capi_ref<T>(h ? (T *)capi_get_raw_ms(h, magic) : nullptr);
}
static inline capi_ref<capi_prov> as_prov(ULONG_PTR h) { return capi_get<capi_prov>(h, CAPI_PROV_MAGIC); }
static inline capi_ref<capi_hash> as_chash(ULONG_PTR h) { return capi_get<capi_hash>(h, CAPI_HASH_MAGIC); }
static inline capi_ref<capi_key> as_ckey(ULONG_PTR h) { return capi_get<capi_key>(h, CAPI_KEY_MAGIC); }
static inline BOOL fail(DWORD e) { tt_set_last_error(e); return FALSE; }
template <class T> static BOOL capi_publish_out(T *o, ULONG_PTR *out)
{
    if (!o) return fail(ERROR_NOT_ENOUGH_MEMORY);
    /* Hold an extra ref across register+poke so o cannot be freed/reused (ABA) before rollback. */
    o->refs.fetch_add(1, std::memory_order_relaxed);
    capi_ref<T> pin(o);
    if (!capi_reg(o)) {
        capi_put(o);
        return fail(ERROR_NOT_ENOUGH_MEMORY);
    }
    ULONG_PTR hv = (ULONG_PTR)o;
    if (!tt_probe_poke_copy(out, &hv, sizeof hv)) {
        bool owned = false;
        {
            CapiShard &sh = capi_shard(o);
            tt::SysvScopedWrLock l(sh.lock);
            owned = sh.set && sh.set->erase(o) != 0;
        }
        if (owned) capi_put(o);
        return fail(ERROR_INVALID_PARAMETER);
    }
    return TRUE;
}
static WINAPI __attribute__((noinline)) BOOL capi_release_prov(ULONG_PTR hp, DWORD bad_err)
{
    if (!hp) return fail(bad_err);
    capi_prov *p = nullptr;
    bool dead = false;
    {
        CapiShard &sh = capi_shard((const void *)hp);
        tt::SysvScopedWrLock l(sh.lock);
        if (!sh.set || !sh.set->count((const void *)hp)) return fail(bad_err);
        p = (capi_prov *)hp;
        if (p->magic != CAPI_PROV_MAGIC) return fail(bad_err);
        if (--p->handles <= 0) {
            sh.set->erase(p);
            dead = true;
        }
    }
    if (dead) {
        std::unordered_set<capi_hash *> orphaned;
        {
            tt::SysvScopedLock pl(p->lock);
            p->dead = true;
            orphaned.swap(p->live_hashes);
        }
        for (capi_hash *oh : orphaned) {
            bool erased = false;
            {
                CapiShard &sh = capi_shard(oh);
                tt::SysvScopedWrLock l(sh.lock);
                if (sh.set && sh.set->erase(oh) > 0) erased = true;
            }
            if (erased) capi_put(oh);
            capi_put(oh);
        }
    }
    capi_put(p);
    return TRUE;
}
static WINAPI __attribute__((noinline)) BOOL capi_destroy_key(ULONG_PTR hk, const uint64_t *req_prov_id)
{
    if (!hk) return fail(req_prov_id ? NTE_BAD_KEY : ERROR_INVALID_PARAMETER);
    capi_key *k = nullptr;
    {
        CapiShard &sh = capi_shard((const void *)hk);
        tt::SysvScopedWrLock l(sh.lock);
        if (!sh.set || !sh.set->count((const void *)hk)) return fail(req_prov_id ? NTE_BAD_KEY : ERROR_INVALID_PARAMETER);
        k = (capi_key *)hk;
        if (k->magic != CAPI_KEY_MAGIC) return fail(req_prov_id ? NTE_BAD_KEY : ERROR_INVALID_PARAMETER);
        if (req_prov_id && k->prov_id != *req_prov_id) return fail(NTE_BAD_KEY);
        sh.set->erase(k);
    }
    capi_put(k);
    return TRUE;
}
static BOOL capi_publish_hash_out(capi_hash *h, ULONG_PTR *out)
{
    if (!h) return fail(ERROR_NOT_ENOUGH_MEMORY);
    h->refs.fetch_add(1, std::memory_order_relaxed);
    capi_ref<capi_hash> pin(h);
    if (!capi_reg(h)) {
        capi_put(h);
        return fail(ERROR_NOT_ENOUGH_MEMORY);
    }
    bool tracked = false, oom = false;
    if (capi_prov *p = h->prov) {
        tt::SysvScopedLock pl(p->lock);
        if (!p->dead) {
            if (!tt::try_hash_insert_probe(p->live_hashes)) {
                oom = true;
            } else {
                h->refs.fetch_add(1, std::memory_order_relaxed);
                p->live_hashes.insert(h);
                tracked = true;
            }
        }
    }
    if (oom) {
        bool owned = false;
        {
            CapiShard &sh = capi_shard(h);
            tt::SysvScopedWrLock l(sh.lock);
            owned = sh.set && sh.set->erase(h) != 0;
        }
        if (owned) capi_put(h);
        return fail(ERROR_NOT_ENOUGH_MEMORY);
    }
    ULONG_PTR hv = (ULONG_PTR)h;
    if (!tt_probe_poke_copy(out, &hv, sizeof hv)) {
        bool owned = false;
        {
            CapiShard &sh = capi_shard(h);
            tt::SysvScopedWrLock l(sh.lock);
            owned = sh.set && sh.set->erase(h) != 0;
        }
        bool untracked = false;
        if (tracked) {
            if (capi_prov *p = h->prov) {
                tt::SysvScopedLock pl(p->lock);
                untracked = p->live_hashes.erase(h) > 0;
            }
        }
        if (untracked) capi_put(h);
        if (owned) capi_put(h);
        return fail(ERROR_INVALID_PARAMETER);
    }
    return TRUE;
}
static WINAPI __attribute__((noinline)) BOOL capi_destroy_hash(ULONG_PTR hh, const uint64_t *req_prov_id)
{
    if (!hh) return fail(req_prov_id ? NTE_BAD_HASH : ERROR_INVALID_PARAMETER);
    capi_hash *h = nullptr;
    {
        CapiShard &sh = capi_shard((const void *)hh);
        tt::SysvScopedWrLock l(sh.lock);
        if (!sh.set || !sh.set->count((const void *)hh)) return fail(req_prov_id ? NTE_BAD_HASH : ERROR_INVALID_PARAMETER);
        h = (capi_hash *)hh;
        if (h->magic != CAPI_HASH_MAGIC) return fail(req_prov_id ? NTE_BAD_HASH : ERROR_INVALID_PARAMETER);
        if (req_prov_id && h->prov_id != *req_prov_id) return fail(NTE_BAD_HASH);
        sh.set->erase(h);
    }
    bool was_tracked = false;
    if (capi_prov *p = h->prov) {
        tt::SysvScopedLock pl(p->lock);
        was_tracked = p->live_hashes.erase(h) > 0;
    }
    if (was_tracked) capi_put(h);
    capi_put(h);
    return TRUE;
}
bool capi_start(capi_hash *h)
{
    if (h->started) return true;
    if (h->algid == 0x8009) {   /* CALG_HMAC: key copied at CryptCreateHash, digest from HP_HMAC_INFO */
        if (!h->has_hmac_info || !h->has_hmac_key) return false;
        bool is_md2 = (h->hmac_algid == 0x8001);
        const EVP_MD *md = is_md2 ? NULL : md_by_algid(h->hmac_algid, NULL);
        if (!is_md2 && !md) return false;
        if (is_md2 || !h->hmac_inner.empty() || !h->hmac_outer.empty() || h->hmac_algid == 0x8002) {
            /* Custom HMAC inner/outer strings or legacy MD2/MD4 digest */
            h->started = is_md2 ? h->h.init_md2() : h->h.init(md, NULL, 0, false);
            if (!h->started) return false;
            std::vector<unsigned char> key_pad = h->hmac_key;
            size_t bs = is_md2 ? 16u : (size_t)EVP_MD_get_block_size(md);
            if (!bs) bs = 64u;
            if (key_pad.size() > bs) {
                if (is_md2) {
                    hasher kh;
                    if (!kh.init_md2() || !kh.update(key_pad.data(), key_pad.size()) || !kh.finish()) {
                        OPENSSL_cleanse(key_pad.data(), key_pad.size());
                        h->started = false;
                        return false;
                    }
                    key_pad.assign(kh.value, kh.value + kh.vlen);
                } else {
                    unsigned char kh[EVP_MAX_MD_SIZE]; unsigned kl = 0;
                    if (EVP_Digest(key_pad.data(), key_pad.size(), kh, &kl, md, NULL) != 1) {
                        OPENSSL_cleanse(kh, sizeof kh);
                        OPENSSL_cleanse(key_pad.data(), key_pad.size());
                        h->started = false;
                        return false;
                    }
                    key_pad.assign(kh, kh + kl);
                    OPENSSL_cleanse(kh, sizeof kh);
                }
            }
            size_t ilen = h->hmac_inner.empty() ? bs : h->hmac_inner.size();
            std::vector<unsigned char> ipad(ilen, 0x36);
            if (!h->hmac_inner.empty()) memcpy(ipad.data(), h->hmac_inner.data(), ilen);
            for (size_t i = 0; i < std::min(ilen, key_pad.size()); i++) ipad[i] ^= key_pad[i];
            h->h.update(ipad.data(), ipad.size());
            OPENSSL_cleanse(ipad.data(), ipad.size());
            OPENSSL_cleanse(key_pad.data(), key_pad.size());
            return true;
        }
        h->started = h->h.init(md, h->hmac_key.data(), h->hmac_key.size(), true);
    } else if (h->algid == 0x8008) {   /* CALG_SSL3_SHAMD5: raw 36-byte MD5||SHA1 digest set via HP_HASHVAL */
        h->started = true;
        h->h.vlen = 36;
    } else if (h->algid == 0x8005) {   /* CALG_MAC: CBC-MAC using cloned block cipher key */
        h->started = (h->mac_key != nullptr);
    } else if (h->algid == 0x8001) {   /* CALG_MD2 */
        h->started = h->h.init_md2();
    } else h->started = h->h.init(md_by_algid(h->algid, NULL), NULL, 0, false);
    return h->started;
}
}

static WINAPI __attribute__((noinline)) BOOL crypt_context_add_ref_ms(ULONG_PTR h)
{
    CapiShard &sh = capi_shard((const void *)h);
    CryptoWrLock l(sh.lock);
    if (!sh.set || !sh.set->count((const void *)h)) return fail(ERROR_INVALID_PARAMETER);
    capi_prov *p = (capi_prov *)h;
    if (p->magic != CAPI_PROV_MAGIC) return fail(ERROR_INVALID_PARAMETER);
    p->handles++;
    p->refs.fetch_add(1, std::memory_order_relaxed);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_CryptContextAddRef(ULONG_PTR h, DWORD *res, DWORD flags)
{
    if (res) return fail(ERROR_INVALID_PARAMETER);
    if (flags) return fail(NTE_BAD_FLAGS);
    if (!h) return fail(ERROR_INVALID_PARAMETER);
    return crypt_context_add_ref_ms(h);
}
static WINAPI __attribute__((noinline)) BOOL crypt_gen_random_ms(ULONG_PTR h, DWORD n, BYTE *buf)
{
    auto p = as_prov(h);
    if (!p) return fail(ERROR_INVALID_PARAMETER);
    if (n && !tt_mem_writable(buf, n)) return fail(ERROR_INVALID_PARAMETER);
    if (!tt_getrandom_full(buf, n)) return fail(0x80090020u /* NTE_FAIL */);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_CryptGenRandom(ULONG_PTR h, DWORD n, BYTE *buf)
{
    if (!h || !buf) return fail(ERROR_INVALID_PARAMETER);
    return crypt_gen_random_ms(h, n, buf);
}
/* CryptEnumProviders: the standard Microsoft CSPs (CryptAcquireContext accepts them all) */
static const struct { const char *name; DWORD type; } providers[] = {
    { "Microsoft Base Cryptographic Provider v1.0", 1 },
    { "Microsoft Enhanced Cryptographic Provider v1.0", 1 },
    { "Microsoft Strong Cryptographic Provider", 1 },
    { "Microsoft RSA Signature Cryptographic Provider", 2 },
    { "Microsoft Base DSS Cryptographic Provider", 3 },
    { "Microsoft RSA SChannel Cryptographic Provider", 12 },
    { "Microsoft Base DSS and Diffie-Hellman Cryptographic Provider", 13 },
    { "Microsoft Enhanced DSS and Diffie-Hellman Cryptographic Provider", 13 },
    { "Microsoft DH SChannel Cryptographic Provider", 18 },
    { "Microsoft Enhanced RSA and AES Cryptographic Provider", 24 },
    { "Microsoft Enhanced RSA and AES Cryptographic Provider (Prototype)", 24 },
};
/* CryptEnumProviderTypes: the standard Windows CryptoAPI provider types and default CSPs */
static const struct { DWORD type; const char *name; const char *def_prov; } prov_types[] = {
    { 1,  "RSA Full (Signature and Key Exchange)", "Microsoft Strong Cryptographic Provider" },
    { 2,  "RSA Signature",                         "Microsoft RSA Signature Cryptographic Provider" },
    { 3,  "DSS Signature",                         "Microsoft Base DSS Cryptographic Provider" },
    { 12, "RSA SChannel",                          "Microsoft RSA SChannel Cryptographic Provider" },
    { 13, "DSS Signature with Diffie-Hellman Key Exchange", "Microsoft Enhanced DSS and Diffie-Hellman Cryptographic Provider" },
    { 18, "Diffie-Hellman SChannel",               "Microsoft DH SChannel Cryptographic Provider" },
    { 24, "RSA Full and AES",                      "Microsoft Enhanced RSA and AES Cryptographic Provider" },
};
static const struct { const char *name; DWORD type; } known_set_providers[] = {
    { "Microsoft Base Cryptographic Provider v1.0", 1 },
    { "Microsoft Enhanced Cryptographic Provider v1.0", 1 },
    { "Microsoft Strong Cryptographic Provider", 1 },
    { "Microsoft RSA Signature Cryptographic Provider", 2 },
    { "Microsoft Base DSS Cryptographic Provider", 3 },
    { "Microsoft RSA SChannel Cryptographic Provider", 12 },
    { "Microsoft Base DSS and Diffie-Hellman Cryptographic Provider", 13 },
    { "Microsoft Enhanced DSS and Diffie-Hellman Cryptographic Provider", 13 },
    { "Microsoft DH SChannel Cryptographic Provider", 18 },
    { "Microsoft Enhanced RSA and AES Cryptographic Provider", 24 },
    { "Microsoft Enhanced RSA and AES Cryptographic Provider (Prototype)", 24 },
};
template <class C> static WINAPI __attribute__((noinline)) BOOL enum_providers(DWORD i, DWORD *reserved, DWORD flags, DWORD *type, C *name, DWORD *len)
{
    if (reserved || !type || !len) return fail(ERROR_INVALID_PARAMETER);
    if (flags) return fail(NTE_BAD_FLAGS);
    if (!tt_mem_writable(type, sizeof(DWORD)) || !tt_mem_writable(len, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    if (i >= sizeof providers / sizeof providers[0]) return fail(259 /* ERROR_NO_MORE_ITEMS */);
    size_t l = strlen(providers[i].name), need = (l + 1) * sizeof(C);
    DWORD t = providers[i].type;
    DWORD n32 = (DWORD)need;
    if (!name) {
        if (!tt_probe_poke_copy(type, &t, sizeof(DWORD)) || !tt_probe_poke_copy(len, &n32, sizeof(DWORD)))
            return fail(ERROR_INVALID_PARAMETER);
        return TRUE;
    }
    DWORD cap = 0;
    if (!tt_probe_peek_copy(&cap, len, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    if (cap < n32) {
        if (!tt_probe_poke_copy(type, &t, sizeof(DWORD)) || !tt_probe_poke_copy(len, &n32, sizeof(DWORD)))
            return fail(ERROR_INVALID_PARAMETER);
        return fail(ERROR_MORE_DATA);
    }
    if (!tt_mem_writable(name, need)) return fail(ERROR_INVALID_PARAMETER);
    if (!tt_probe_poke_copy(type, &t, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    if constexpr (sizeof(C) == 1) {
        if (!tt_probe_poke_copy(name, providers[i].name, need)) return fail(ERROR_INVALID_PARAMETER);
    } else {
        std::basic_string<C> w;
        if (!tt::try_str_reset_resize(w, l)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        for (size_t k = 0; k < l; k++) w[k] = (C)(unsigned char)providers[i].name[k];
        if (!tt_probe_poke_copy(name, w.c_str(), need)) return fail(ERROR_INVALID_PARAMETER);
    }
    if (!tt_probe_poke_copy(len, &n32, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    return TRUE;
}
template <class C> static WINAPI __attribute__((noinline)) BOOL enum_provider_types(DWORD i, DWORD *reserved, DWORD flags, DWORD *type, C *name, DWORD *len)
{
    if (reserved || !type || !len) return fail(ERROR_INVALID_PARAMETER);
    if (flags) return fail(NTE_BAD_FLAGS);
    if (!tt_mem_writable(type, sizeof(DWORD)) || !tt_mem_writable(len, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    if (i >= sizeof prov_types / sizeof prov_types[0]) return fail(259 /* ERROR_NO_MORE_ITEMS */);
    size_t l = strlen(prov_types[i].name), need = (l + 1) * sizeof(C);
    DWORD t = prov_types[i].type;
    DWORD n32 = (DWORD)need;
    if (!name) {
        if (!tt_probe_poke_copy(type, &t, sizeof(DWORD)) || !tt_probe_poke_copy(len, &n32, sizeof(DWORD)))
            return fail(ERROR_INVALID_PARAMETER);
        return TRUE;
    }
    DWORD cap = 0;
    if (!tt_probe_peek_copy(&cap, len, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    if (cap < n32) {
        if (!tt_probe_poke_copy(type, &t, sizeof(DWORD)) || !tt_probe_poke_copy(len, &n32, sizeof(DWORD)))
            return fail(ERROR_INVALID_PARAMETER);
        return fail(ERROR_MORE_DATA);
    }
    if (!tt_mem_writable(name, need)) return fail(ERROR_INVALID_PARAMETER);
    if (!tt_probe_poke_copy(type, &t, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    if constexpr (sizeof(C) == 1) {
        if (!tt_probe_poke_copy(name, prov_types[i].name, need)) return fail(ERROR_INVALID_PARAMETER);
    } else {
        std::basic_string<C> w;
        if (!tt::try_str_reset_resize(w, l)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        for (size_t k = 0; k < l; k++) w[k] = (C)(unsigned char)prov_types[i].name[k];
        if (!tt_probe_poke_copy(name, w.c_str(), need)) return fail(ERROR_INVALID_PARAMETER);
    }
    if (!tt_probe_poke_copy(len, &n32, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    return TRUE;
}
typedef LONG (WINAPI *capi_reg_create_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
typedef LONG (WINAPI *capi_reg_open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
typedef LONG (WINAPI *capi_reg_query_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
typedef LONG (WINAPI *capi_reg_set_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
typedef LONG (WINAPI *capi_reg_delval_t)(HANDLE, const WCHAR *);
typedef LONG (WINAPI *capi_reg_close_t)(HANDLE);
typedef int (WINAPI *capi_mb2wc_t)(UINT, DWORD, const char *, int, WCHAR *, int);
typedef int (WINAPI *capi_wc2mb_t)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);

#define CRYPTO_CACHED_BUILTIN(dll, name) ({ static void *tt_cached_slot_ = nullptr; tt_cached_builtin(&tt_cached_slot_, "" dll, "" name); })

static std::vector<WCHAR> acp_to_w(const char *s, size_t alen)
{
    std::vector<WCHAR> w;
    auto mb2wc = (capi_mb2wc_t)CRYPTO_CACHED_BUILTIN("kernel32", "MultiByteToWideChar");
    if (mb2wc && alen <= (size_t)INT_MAX) {
        int n = mb2wc(0 /* CP_ACP */, 0, s, (int)alen, nullptr, 0);
        if (n > 0 && tt::try_vec_grow(w, (size_t)n + 1)) {
            w.assign((size_t)n + 1, 0);
            int got = mb2wc(0 /* CP_ACP */, 0, s, (int)alen, w.data(), n);
            if (got > 0) { w.resize((size_t)got + 1); w[got] = 0; return w; }
            w.clear();
        }
    }
    std::string tmp;
    if (!tt::try_str_reserve(tmp, alen)) {
        if (tt::try_vec_grow(w, 1)) w.assign(1, 0);
        return w;
    }
    tmp.assign(s, alen);
    return cr::u2w(tmp);
}
static std::string w_to_acp(const std::vector<WCHAR> &w)
{
    size_t wlen = 0;
    while (wlen < w.size() && w[wlen] != 0) wlen++;
    if (wlen == 0) return "";
    auto wc2mb = (capi_wc2mb_t)CRYPTO_CACHED_BUILTIN("kernel32", "WideCharToMultiByte");
    if (wc2mb) {
        int n = wc2mb(0 /* CP_ACP */, 0, w.data(), (int)wlen, nullptr, 0, nullptr, nullptr);
        if (n > 0) {
            std::string out((size_t)n, '\0');
            int got = wc2mb(0 /* CP_ACP */, 0, w.data(), (int)wlen, &out[0], n, nullptr, nullptr);
            if (got > 0) { out.resize((size_t)got); return out; }
        }
    }
    return wstr8(w.data());
}
static std::vector<WCHAR> prov_type_reg_subkey(DWORD type, bool user)
{
    char buf[128];
    if (user)
        snprintf(buf, sizeof buf, "SOFTWARE\\Microsoft\\Cryptography\\Provider Type %03u", (unsigned)type);
    else
        snprintf(buf, sizeof buf, "SOFTWARE\\Microsoft\\Cryptography\\Defaults\\Provider Types\\Type %03u", (unsigned)type);
    return cr::u2w(buf);
}
static bool read_reg_default_provider(HANDLE root, DWORD type, bool user, std::vector<WCHAR> &out)
{
    auto ropen = (capi_reg_open_t)CRYPTO_CACHED_BUILTIN("advapi32", "RegOpenKeyExW");
    auto rquery = (capi_reg_query_t)CRYPTO_CACHED_BUILTIN("advapi32", "RegQueryValueExW");
    auto rclose = (capi_reg_close_t)CRYPTO_CACHED_BUILTIN("advapi32", "RegCloseKey");
    if (!ropen || !rquery || !rclose) return false;
    std::vector<WCHAR> subkey = prov_type_reg_subkey(type, user);
    HANDLE hk = nullptr;
    if (ropen(root, subkey.data(), 0, 0x20019 /* KEY_READ */, &hk) != 0) return false;
    DWORD rtype = 0, cb = 0;
    bool ok = false;
    if (rquery(hk, (const WCHAR *)u"Name", nullptr, &rtype, nullptr, &cb) == 0 &&
        (rtype == 1 /* REG_SZ */ || rtype == 2 /* REG_EXPAND_SZ */) && cb >= sizeof(WCHAR)) {
        size_t wcnt = cb / sizeof(WCHAR);
        std::vector<WCHAR> wbuf;
        if (tt::try_vec_grow(wbuf, wcnt + 1u)) {
            wbuf.assign(wcnt + 1u, 0);
            if (rquery(hk, (const WCHAR *)u"Name", nullptr, &rtype, (BYTE *)wbuf.data(), &cb) == 0 &&
                (rtype == 1 || rtype == 2) && cb >= sizeof(WCHAR)) {
                size_t got = std::min<size_t>(cb / sizeof(WCHAR), wcnt);
                wbuf[got] = 0;
                size_t slen = 0;
                while (slen < got && wbuf[slen] != 0) slen++;
                if (slen > 0) {
                    wbuf.resize(slen + 1);
                    wbuf[slen] = 0;
                    out = std::move(wbuf);
                    ok = true;
                }
            }
        }
    }
    rclose(hk);
    return ok;
}
static int validate_provider_for_type(const std::string &pname, const WCHAR *wname, DWORD type)
{
    for (const auto &kp : known_set_providers) {
        if (!strcasecmp(kp.name, pname.c_str()))
            return kp.type == type ? 0 : 1 /* mismatch */;
    }
    /* Reject subkey traversal characters before opening HKLM\...\Defaults\Provider\<wname> */
    if (!wname || !*wname) return 2;
    for (const WCHAR *p = wname; *p; p++) {
        if (*p == '\\' || *p == '/') return 2;
    }
    /* Fall back to HKLM\SOFTWARE\Microsoft\Cryptography\Defaults\Provider\<name> (Type REG_DWORD) */
    auto ropen = (capi_reg_open_t)CRYPTO_CACHED_BUILTIN("advapi32", "RegOpenKeyExW");
    auto rquery = (capi_reg_query_t)CRYPTO_CACHED_BUILTIN("advapi32", "RegQueryValueExW");
    auto rclose = (capi_reg_close_t)CRYPTO_CACHED_BUILTIN("advapi32", "RegCloseKey");
    if (ropen && rquery && rclose) {
        static const char16_t prefix[] = u"SOFTWARE\\Microsoft\\Cryptography\\Defaults\\Provider\\";
        std::vector<WCHAR> key_path(prefix, prefix + (sizeof prefix / sizeof prefix[0]) - 1);
        for (const WCHAR *p = wname; *p; p++) key_path.push_back(*p);
        key_path.push_back(0);
        HANDLE hk = nullptr;
        if (ropen((HANDLE)(ULONG_PTR)0x80000002 /* HKLM */, key_path.data(), 0, 0x20019 /* KEY_READ */, &hk) == 0) {
            DWORD rtype = 0, ptype = 0, cb = sizeof ptype;
            LONG r = rquery(hk, (const WCHAR *)u"Type", nullptr, &rtype, (BYTE *)&ptype, &cb);
            rclose(hk);
            if (r == 0 && rtype == 4 /* REG_DWORD */ && cb == sizeof ptype)
                return ptype == type ? 0 : 1 /* mismatch */;
            return 2 /* missing/invalid Type value */;
        }
    }
    return 2 /* not found */;
}
/* CryptGetDefaultProvider: registry override (HKCU/HKLM) with Windows 10 defaults fallback */
template <class C> static WINAPI __attribute__((noinline)) BOOL default_provider(DWORD type, DWORD *reserved, DWORD flags, C *name, DWORD *len)
{
    if (reserved || !len) return fail(ERROR_INVALID_PARAMETER);
    if (!tt_mem_writable(len, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    if (flags & ~3u || (flags & 3) == 0 || (flags & 3) == 3) return fail(NTE_BAD_FLAGS);
    if (!type || type > 999) return fail(0x80090014 /* NTE_BAD_PROV_TYPE */);
    std::vector<WCHAR> chosen_w;
    if ((flags & 3) == 1 /* CRYPT_MACHINE_DEFAULT */) {
        read_reg_default_provider((HANDLE)(ULONG_PTR)0x80000002 /* HKLM */, type, false, chosen_w);
    } else {
        if (!read_reg_default_provider((HANDLE)(ULONG_PTR)0x80000001 /* HKCU */, type, true, chosen_w))
            read_reg_default_provider((HANDLE)(ULONG_PTR)0x80000002 /* HKLM */, type, false, chosen_w);
    }
    if (chosen_w.empty()) {
        for (const auto &pt : prov_types) {
            if (pt.type == type) { chosen_w = cr::u2w(pt.def_prov); break; }
        }
    }
    if (chosen_w.empty()) return fail(0x80090017 /* NTE_PROV_TYPE_NOT_DEF */);
    if constexpr (std::is_same_v<C, WCHAR>) {
        size_t need = chosen_w.size() * sizeof(WCHAR);
        DWORD n32 = (DWORD)need;
        if (!name) { memcpy(len, &n32, sizeof(DWORD)); return TRUE; }
        DWORD cap = 0;
        memcpy(&cap, len, sizeof(DWORD));
        if (cap < n32) { memcpy(len, &n32, sizeof(DWORD)); return fail(ERROR_MORE_DATA); }
        if (!tt_mem_writable(name, need)) return fail(ERROR_INVALID_PARAMETER);
        memcpy(name, chosen_w.data(), need);
        memcpy(len, &n32, sizeof(DWORD));
        return TRUE;
    } else {
        std::string chosen_a = w_to_acp(chosen_w);
        size_t need = chosen_a.size() + 1;
        DWORD n32 = (DWORD)need;
        if (!name) { memcpy(len, &n32, sizeof(DWORD)); return TRUE; }
        DWORD cap = 0;
        memcpy(&cap, len, sizeof(DWORD));
        if (cap < n32) { memcpy(len, &n32, sizeof(DWORD)); return fail(ERROR_MORE_DATA); }
        if (!tt_mem_writable(name, need)) return fail(ERROR_INVALID_PARAMETER);
        memcpy(name, chosen_a.c_str(), need);
        memcpy(len, &n32, sizeof(DWORD));
        return TRUE;
    }
}
static WINAPI __attribute__((noinline)) BOOL crypt_set_provider_ex_w_ms(const WCHAR *prov_name, DWORD type, DWORD flags)
{
    constexpr DWORD CRYPT_MACHINE_DEFAULT_ = 1, CRYPT_USER_DEFAULT_ = 2, CRYPT_DELETE_DEFAULT_ = 4;
    DWORD scope = flags & (CRYPT_MACHINE_DEFAULT_ | CRYPT_USER_DEFAULT_);
    bool user = (scope == CRYPT_USER_DEFAULT_);
    HANDLE root = user ? (HANDLE)(ULONG_PTR)0x80000001 : (HANDLE)(ULONG_PTR)0x80000002;
    std::vector<WCHAR> subkey = prov_type_reg_subkey(type, user);

    if (flags & CRYPT_DELETE_DEFAULT_) {
        auto ropen = (capi_reg_open_t)CRYPTO_CACHED_BUILTIN("advapi32", "RegOpenKeyExW");
        auto rdel = (capi_reg_delval_t)CRYPTO_CACHED_BUILTIN("advapi32", "RegDeleteValueW");
        auto rclose = (capi_reg_close_t)CRYPTO_CACHED_BUILTIN("advapi32", "RegCloseKey");
        if (!ropen || !rdel || !rclose) return fail(ERROR_CALL_NOT_IMPLEMENTED);
        HANDLE hk = nullptr;
        LONG r = ropen(root, subkey.data(), 0, 0x0002 /* KEY_SET_VALUE */, &hk);
        if (r != 0) return fail((DWORD)r);
        r = rdel(hk, (const WCHAR *)u"Name");
        rclose(hk);
        return r == 0 ? TRUE : fail((DWORD)r);
    }

    if (!prov_name) return fail(ERROR_INVALID_PARAMETER);
    /* Win11 26100 (S120-NSC-45): CRYPT_USER_DEFAULT without CRYPT_DELETE_DEFAULT fails ERROR_CALL_NOT_IMPLEMENTED */
    if (user) return fail(ERROR_CALL_NOT_IMPLEMENTED);
    std::u16string wcopy;
    if (!tt_peek_guest_wstr(prov_name, wcopy) || wcopy.empty()) return fail(ERROR_INVALID_PARAMETER);
    size_t wlen = wcopy.size();
    std::string pname = wstr8((const WCHAR *)wcopy.c_str());
    int vr = validate_provider_for_type(pname, (const WCHAR *)wcopy.c_str(), type);
    if (vr == 1) return fail(0x8009001B /* NTE_PROV_TYPE_NO_MATCH */);
    if (vr != 0) return fail(0x80090013 /* NTE_BAD_PROVIDER */);

    auto rcreate = (capi_reg_create_t)CRYPTO_CACHED_BUILTIN("advapi32", "RegCreateKeyExW");
    auto rset = (capi_reg_set_t)CRYPTO_CACHED_BUILTIN("advapi32", "RegSetValueExW");
    auto rclose = (capi_reg_close_t)CRYPTO_CACHED_BUILTIN("advapi32", "RegCloseKey");
    if (!rcreate || !rset || !rclose) return fail(ERROR_CALL_NOT_IMPLEMENTED);
    HANDLE hk = nullptr;
    LONG r = rcreate(root, subkey.data(), 0, nullptr, 0, 0x0002 /* KEY_SET_VALUE */, nullptr, &hk, nullptr);
    if (r != 0) return fail((DWORD)r);
    r = rset(hk, (const WCHAR *)u"Name", 0, 1 /* REG_SZ */, (const BYTE *)wcopy.c_str(), (DWORD)(wlen + 1) * sizeof(WCHAR));
    rclose(hk);
    return r == 0 ? TRUE : fail((DWORD)r);
}
static WINAPI TT_NOSP BOOL tt_CryptSetProviderExW(const WCHAR *prov_name, DWORD type, DWORD *reserved, DWORD flags)
{
    constexpr DWORD CRYPT_MACHINE_DEFAULT_ = 1, CRYPT_USER_DEFAULT_ = 2, CRYPT_DELETE_DEFAULT_ = 4;
    if (reserved) return fail(ERROR_INVALID_PARAMETER);
    if (flags & ~(CRYPT_MACHINE_DEFAULT_ | CRYPT_USER_DEFAULT_ | CRYPT_DELETE_DEFAULT_)) return fail(NTE_BAD_FLAGS);
    DWORD scope = flags & (CRYPT_MACHINE_DEFAULT_ | CRYPT_USER_DEFAULT_);
    if (scope != CRYPT_MACHINE_DEFAULT_ && scope != CRYPT_USER_DEFAULT_) return fail(NTE_BAD_FLAGS);
    if (!type || type > 999) return fail(0x80090014 /* NTE_BAD_PROV_TYPE */);
    return crypt_set_provider_ex_w_ms(prov_name, type, flags);
}
static WINAPI __attribute__((noinline)) BOOL crypt_set_provider_ex_a_ms(const char *prov_name, DWORD type, DWORD *reserved, DWORD flags)
{
    std::string acopy;
    if (!tt_peek_guest_astr(prov_name, acopy)) return fail(ERROR_INVALID_PARAMETER);
    std::vector<WCHAR> w = acp_to_w(acopy.c_str(), acopy.size());
    return tt_CryptSetProviderExW(w.data(), type, reserved, flags);
}
static WINAPI TT_NOSP BOOL tt_CryptSetProviderExA(const char *prov_name, DWORD type, DWORD *reserved, DWORD flags)
{
    if (!prov_name || (flags & 4u /* CRYPT_DELETE_DEFAULT */))
        return tt_CryptSetProviderExW(nullptr, type, reserved, flags);
    return crypt_set_provider_ex_a_ms(prov_name, type, reserved, flags);
}
static WINAPI TT_NOSP BOOL tt_CryptSetProviderW(const WCHAR *prov_name, DWORD type)
{
    return tt_CryptSetProviderExW(prov_name, type, nullptr, 2 /* CRYPT_USER_DEFAULT */);
}
static WINAPI TT_NOSP BOOL tt_CryptSetProviderA(const char *prov_name, DWORD type)
{
    return tt_CryptSetProviderExA(prov_name, type, nullptr, 2 /* CRYPT_USER_DEFAULT */);
}
static WINAPI TT_NOSP BOOL tt_CryptGetDefaultProviderW(DWORD type, DWORD *r, DWORD f, WCHAR *name, DWORD *len) { return default_provider(type, r, f, name, len); }
static WINAPI TT_NOSP BOOL tt_CryptGetDefaultProviderA(DWORD type, DWORD *r, DWORD f, char *name, DWORD *len) { return default_provider(type, r, f, name, len); }
static WINAPI TT_NOSP BOOL tt_CryptEnumProvidersW(DWORD i, DWORD *r, DWORD f, DWORD *type, WCHAR *name, DWORD *len) { return enum_providers(i, r, f, type, name, len); }
static WINAPI TT_NOSP BOOL tt_CryptEnumProvidersA(DWORD i, DWORD *r, DWORD f, DWORD *type, char *name, DWORD *len) { return enum_providers(i, r, f, type, name, len); }
static WINAPI TT_NOSP BOOL tt_CryptEnumProviderTypesW(DWORD i, DWORD *r, DWORD f, DWORD *type, WCHAR *name, DWORD *len) { return enum_provider_types(i, r, f, type, name, len); }
static WINAPI TT_NOSP BOOL tt_CryptEnumProviderTypesA(DWORD i, DWORD *r, DWORD f, DWORD *type, char *name, DWORD *len) { return enum_provider_types(i, r, f, type, name, len); }
static WINAPI __attribute__((noinline)) BOOL sym_CryptGetProvParam(ULONG_PTR h, DWORD param, BYTE *out, DWORD *len, DWORD flags)
{
    (void)flags;
    auto p = as_prov(h);
    if (!p || !len || !tt_mem_writable(len, sizeof *len)) return fail(ERROR_INVALID_PARAMETER);
    const char *s = NULL; DWORD v = 0; bool dw = false;
    switch (param) {
    case 4: s = "Microsoft Enhanced RSA and AES Cryptographic Provider"; break;   /* PP_NAME */
    case 6: case 36: {                                                          /* PP_CONTAINER / PP_UNIQUE_CONTAINER: the handle's */
        if (p->verify) return fail(0x80090016 /* NTE_BAD_KEYSET */);
        s = p->container.c_str();
        break;
    }
    case 3: v = 2; dw = true; break;                                            /* PP_IMPTYPE: CRYPT_IMPL_SOFTWARE */
    case 5: v = 0x200; dw = true; break;                                        /* PP_VERSION 2.0 */
    case 16: v = 24; dw = true; break;                                          /* PP_PROVTYPE: PROV_RSA_AES */
    default: return fail(NTE_BAD_TYPE);
    }
    DWORD need = dw ? 4 : (DWORD)strlen(s) + 1;
    if (!out) { *len = need; return TRUE; }
    if (*len < need) { *len = need; return fail(ERROR_MORE_DATA); }
    if (!tt_mem_writable(out, need)) return fail(ERROR_INVALID_PARAMETER);
    if (dw) memcpy(out, &v, 4); else memcpy(out, s, need);
    *len = need;
    return TRUE;
}
static unsigned sym_block(DWORD a);
static unsigned sym_keylen(DWORD a, DWORD f, bool base);
static bool sym_blocks(capi_key *k, bool enc, BYTE *d, DWORD n);
static void sym_reset(capi_key *k);
static unsigned capi_hash_size(const capi_hash *h)
{
    if (h->algid == 0x8008) return 36u;
    if (h->algid == 0x8005) return h->mac_key ? sym_block(h->mac_key->algid) : 0u;
    if (h->algid == 0x8009) {
        if (!h->has_hmac_info) return 0u;
        if (h->hmac_algid == 0x8001) return 16u;
        const EVP_MD *md = md_by_algid(h->hmac_algid, NULL);
        return md ? (unsigned)EVP_MD_get_size(md) : 0u;
    }
    return h->h.size();
}
static bool capi_hash_update(capi_hash *h, const void *data, size_t n)
{
    if (h->algid == 0x8008) return false;
    if (h->algid != 0x8005) return h->h.update(data, n);
    if (!h->mac_key || h->h.done) return false;
    unsigned bl = sym_block(h->mac_key->algid);
    if (!bl || bl > sizeof h->mac_buf) return false;
    const unsigned char *p = (const unsigned char *)data;
    while (n) {
        const unsigned at = h->mac_len, take = (unsigned)std::min<size_t>(n, bl - at);
        memcpy(h->mac_buf + at, p, take);   /* (a handler of the program's fault here may have fed this very hash) */
        h->mac_len = at + take; p += take; n -= take;
        if (h->mac_len == bl) {
            if (!sym_blocks(h->mac_key, true, h->mac_buf, bl)) return false;
            h->mac_len = 0;
        }
    }
    return true;
}
static bool capi_hash_finish(capi_hash *h)
{
    if (h->algid == 0x8008) return h->h.done;
    if (h->algid == 0x8009 && (!h->hmac_inner.empty() || !h->hmac_outer.empty() || h->hmac_algid == 0x8002 || h->hmac_algid == 0x8001)) {
        if (h->h.done) return true;
        if (!h->h.finish()) return false;
        bool is_md2 = (h->hmac_algid == 0x8001);
        const EVP_MD *md = is_md2 ? NULL : md_by_algid(h->hmac_algid, NULL);
        if (!is_md2 && !md) { h->h.done = false; return false; }
        std::vector<unsigned char> key_pad = h->hmac_key;
        size_t bs = is_md2 ? 16u : (size_t)EVP_MD_get_block_size(md);
        if (!bs) bs = 64u;
        if (key_pad.size() > bs) {
            if (is_md2) {
                hasher kh;
                if (!kh.init_md2() || !kh.update(key_pad.data(), key_pad.size()) || !kh.finish()) {
                    OPENSSL_cleanse(key_pad.data(), key_pad.size());
                    h->h.done = false;
                    return false;
                }
                key_pad.assign(kh.value, kh.value + kh.vlen);
            } else {
                unsigned char kh[EVP_MAX_MD_SIZE]; unsigned kl = 0;
                if (EVP_Digest(key_pad.data(), key_pad.size(), kh, &kl, md, NULL) != 1) {
                    OPENSSL_cleanse(kh, sizeof kh);
                    OPENSSL_cleanse(key_pad.data(), key_pad.size());
                    h->h.done = false;
                    return false;
                }
                key_pad.assign(kh, kh + kl);
                OPENSSL_cleanse(kh, sizeof kh);
            }
        }
        size_t olen = h->hmac_outer.empty() ? bs : h->hmac_outer.size();
        std::vector<unsigned char> opad(olen, 0x5c);
        if (!h->hmac_outer.empty()) memcpy(opad.data(), h->hmac_outer.data(), olen);
        for (size_t i = 0; i < std::min(olen, key_pad.size()); i++) opad[i] ^= key_pad[i];
        bool ok = false;
        unsigned out_len = 0;
        if (is_md2) {
            hasher oh;
            ok = oh.init_md2() && oh.update(opad.data(), opad.size()) && oh.update(h->h.value, h->h.vlen) && oh.finish();
            if (ok) { memcpy(h->h.value, oh.value, oh.vlen); out_len = oh.vlen; }
        } else {
            EVP_MD_CTX *ctx = h->h.md ? h->h.md : EVP_MD_CTX_new();
            ok = ctx && EVP_DigestInit_ex(ctx, md, NULL) && EVP_DigestUpdate(ctx, opad.data(), opad.size()) &&
                 EVP_DigestUpdate(ctx, h->h.value, h->h.vlen) && EVP_DigestFinal_ex(ctx, h->h.value, &out_len);
            if (ctx != h->h.md) EVP_MD_CTX_free(ctx);
        }
        OPENSSL_cleanse(opad.data(), opad.size());
        OPENSSL_cleanse(key_pad.data(), key_pad.size());
        if (ok) h->h.vlen = out_len;
        else h->h.done = false;
        return ok;
    }
    if (h->algid != 0x8005) return h->h.finish();
    if (h->h.done) return true;
    if (!h->mac_key) return false;
    unsigned bl = sym_block(h->mac_key->algid);
    if (!bl || bl > sizeof h->mac_buf) return false;
    unsigned pad = bl - h->mac_len;
    memset(h->mac_buf + h->mac_len, (int)pad, pad);
    if (!sym_blocks(h->mac_key, true, h->mac_buf, bl)) return false;
    memcpy(h->h.value, h->mac_buf, bl);
    h->h.vlen = bl;
    h->h.done = true;
    return true;
}
static size_t schannel_enc_key_bytes(DWORD alg, DWORD bits)
{
    if (alg == 0x6601 /* CALG_DES */) return 8u;
    if (alg == 0x6609 /* CALG_3DES_112 */) return 16u;
    if (alg == 0x6603 /* CALG_3DES */) return 24u;
    return bits / 8u;
}
static bool tls1_p_hash(const char *md_name, const unsigned char *sec, size_t sec_len,
                        const unsigned char *seed, size_t seed_len, unsigned char *out, size_t out_len)
{
    static const unsigned char empty_byte = 0;
    const unsigned char *sec_p = sec ? sec : &empty_byte;
    const unsigned char *seed_p = seed ? seed : &empty_byte;
    EVP_MAC *mac = capi_hmac_mac();
    if (!mac) return false;
    OSSL_PARAM prm[2] = { OSSL_PARAM_construct_utf8_string("digest", (char *)md_name, 0), OSSL_PARAM_construct_end() };
    unsigned char A[EVP_MAX_MD_SIZE]; size_t alen = 0;
    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(mac);
    bool ok = ctx && EVP_MAC_init(ctx, sec_p, sec_len, prm) == 1 &&
              EVP_MAC_update(ctx, seed_p, seed_len) == 1 &&
              EVP_MAC_final(ctx, A, &alen, sizeof A) == 1;
    size_t pos = 0;
    while (ok && pos < out_len) {
        unsigned char blk[EVP_MAX_MD_SIZE]; size_t blen = 0;
        ok = EVP_MAC_init(ctx, sec_p, sec_len, prm) == 1 &&
             EVP_MAC_update(ctx, A, alen) == 1 &&
             EVP_MAC_update(ctx, seed_p, seed_len) == 1 &&
             EVP_MAC_final(ctx, blk, &blen, sizeof blk) == 1;
        if (!ok || !blen) { ok = false; break; }
        size_t take = std::min(blen, out_len - pos);
        memcpy(out + pos, blk, take);
        pos += take;
        if (pos < out_len) {
            ok = EVP_MAC_init(ctx, sec_p, sec_len, prm) == 1 &&
                 EVP_MAC_update(ctx, A, alen) == 1 &&
                 EVP_MAC_final(ctx, A, &alen, sizeof A) == 1;
        }
        OPENSSL_cleanse(blk, sizeof blk);
    }
    OPENSSL_cleanse(A, sizeof A);
    EVP_MAC_CTX_free(ctx);
    return ok;
}
static inline bool try_alloc_probe_local(size_t n) noexcept
{
    void *p = malloc(n ? n : 1);
    __asm__ volatile("" : "+r"(p) :: "memory");
    if (!p) return false;
    free(p);
    return true;
}
static bool tls1_prf(const unsigned char *sec, size_t sec_len,
                     const unsigned char *label, size_t label_len,
                     const unsigned char *seed, size_t seed_len,
                     unsigned char *out, size_t out_len)
{
    if (!out_len) return true;
    size_t half = (sec_len + 1) / 2;
    size_t ls_len = 0, p_tot = 0, total = 0;
    if (!tt::checked_add(label_len, seed_len, &ls_len) ||
        !tt::checked_mul(out_len, (size_t)2, &p_tot) ||
        !tt::checked_add(ls_len, p_tot, &total))
        return false;
    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf) return false;
    unsigned char *p1 = buf;
    unsigned char *p2 = buf + out_len;
    unsigned char *ls = buf + p_tot;
    if (label_len) memcpy(ls, label, label_len);
    if (seed_len) memcpy(ls + label_len, seed, seed_len);
    bool ok = tls1_p_hash("MD5", sec, half, ls_len ? ls : nullptr, ls_len, p1, out_len) &&
              tls1_p_hash("SHA1", sec + (sec_len - half), half, ls_len ? ls : nullptr, ls_len, p2, out_len);
    if (ok) for (size_t i = 0; i < out_len; i++) out[i] = p1[i] ^ p2[i];
    OPENSSL_cleanse(buf, total);
    free(buf);
    return ok;
}
static WINAPI __attribute__((noinline)) BOOL crypt_create_hash_ms(ULONG_PTR prov, DWORD algid, ULONG_PTR key, DWORD flags, ULONG_PTR *out)
{
    auto pv = as_prov(prov);
    if (!pv) return fail(ERROR_INVALID_PARAMETER);
    if (!capi_probe_writable_ptr(out, sizeof(ULONG_PTR))) return fail(ERROR_INVALID_PARAMETER);
    /* *phHash is written only on success (Win11) */
    if (flags) return fail(NTE_BAD_FLAGS);
    if ((algid & 0xE000) == 0x6000 /* ALG_CLASS_DATA_ENCRYPT */) return fail(50 /* ERROR_NOT_SUPPORTED */);   /* a cipher is no hash (Win11) */
    if (pv->type == 1 && (algid == 0x800c || algid == 0x800d || algid == 0x800e)) return fail(NTE_BAD_ALGID);
    bool is_schannel_master = (algid == 0x4C02 /* CALG_SCHANNEL_MASTER_HASH */);
    bool is_tls1prf = (algid == 0x800A /* CALG_TLS1PRF */);
    if (!is_schannel_master && !is_tls1prf && algid != 0x8009 && algid != 0x8008 && algid != 0x8005 && algid != 0x8001 && !md_by_algid(algid, NULL))
        return fail(NTE_BAD_ALGID);
    bool keyed = (algid == 0x8009 || algid == 0x8005 || is_schannel_master || is_tls1prf);
    if (!keyed && key) return fail(NTE_BAD_KEY);
    auto k = keyed ? as_ckey(key) : capi_ref<capi_key>();
    if (keyed && !k) return fail(key ? (HRESULT)ERROR_INVALID_PARAMETER : NTE_BAD_KEY);
    capi_hash *h = nullptr;
    {
        obj_lock kl(k.get());
        if (algid == 0x8005 && (k->pk || !sym_block(k->algid) || k->key.empty() ||
                                (k->algid != 0x6602 && k->key.size() != sym_keylen(k->algid, 0, false)))) return fail(NTE_BAD_KEY);
        if (is_schannel_master) {
            /* shortcut: CALG_SSL3_MASTER reuses TLS 1.0 PRF; split into SSL 3.0 MD5/SHA1 KDF if a caller needs SSLv3 */
            if (k->algid != 0x4C06 /* CALG_TLS1_MASTER */ && k->algid != 0x4C01 /* CALG_SSL3_MASTER */) return fail(NTE_BAD_KEY);
            if (k->client_random.empty() || k->server_random.empty() || k->key.empty()) return fail(ERROR_INVALID_PARAMETER);
        }
        if (is_tls1prf && k->key.empty() && k->master_secret.empty()) return fail(NTE_BAD_KEY);
        h = new (std::nothrow) capi_hash();
        if (!h) return fail(ERROR_NOT_ENOUGH_MEMORY);
        h->algid = algid;
        if (algid == 0x8009 && k) { h->hmac_key = k->key; h->has_hmac_key = true; }
        if (algid == 0x8005 && k) {
            h->mac_key = k->clone();
            if (!h->mac_key) { delete h; return fail(ERROR_NOT_ENOUGH_MEMORY); }
            sym_reset(h->mac_key);
        }
        if (is_schannel_master && k) {
            if (k->master_secret.empty()) {
                std::vector<unsigned char> seed = k->client_random;
                seed.insert(seed.end(), k->server_random.begin(), k->server_random.end());
                k->master_secret.resize(48);
                if (!tls1_prf(k->key.data(), k->key.size(), (const unsigned char *)"master secret", 13,
                              seed.data(), seed.size(), k->master_secret.data(), 48)) {
                    k->master_secret.clear();
                    delete h;
                    return fail(NTE_BAD_HASH);
                }
            }
            DWORD enc_alg = k->schannel_enc_alg, enc_bits = k->schannel_enc_bits, mac_alg = k->schannel_mac_alg, mac_bits = k->schannel_mac_bits;
            std::vector<unsigned char> kseed = k->server_random;
            kseed.insert(kseed.end(), k->client_random.begin(), k->client_random.end());
            size_t mac_len = mac_bits / 8u;
            size_t enc_len = schannel_enc_key_bytes(enc_alg, enc_bits);
            size_t iv_len = enc_alg ? sym_block(enc_alg) : 0u;
            size_t kb_need = std::min<size_t>(512u, std::max<size_t>(256u, 2u * (mac_len + enc_len + iv_len)));
            h->tls_key_block.resize(kb_need);
            bool ok = tls1_prf(k->master_secret.data(), k->master_secret.size(), (const unsigned char *)"key expansion", 13,
                               kseed.data(), kseed.size(), h->tls_key_block.data(), h->tls_key_block.size());
            if (!ok) {
                delete h;
                return fail(NTE_BAD_HASH);
            }
            h->schannel_enc_alg = enc_alg;
            h->schannel_enc_bits = enc_bits;
            h->schannel_mac_alg = mac_alg;
            h->schannel_mac_bits = mac_bits;
            h->started = true;
        } else if (is_tls1prf && k) {
            h->tls_secret = !k->master_secret.empty() ? k->master_secret : k->key;
            h->started = true;
        } else if (algid != 0x8009 && !capi_start(h)) {
            delete h;
            return fail(NTE_BAD_ALGID);
        }
    }
    h->prov = pv.get();
    h->prov_id = pv->id;
    h->prov->refs.fetch_add(1, std::memory_order_relaxed);
    return capi_publish_hash_out(h, out);
}
static WINAPI TT_NOSP BOOL tt_CryptCreateHash(ULONG_PTR prov, DWORD algid, ULONG_PTR key, DWORD flags, ULONG_PTR *out)
{
    if (!prov || !out) return fail(ERROR_INVALID_PARAMETER);
    return crypt_create_hash_ms(prov, algid, key, flags, out);
}
static WINAPI __attribute__((noinline)) BOOL crypt_set_hash_param_ms(ULONG_PTR hh, DWORD param, const BYTE *data, DWORD flags)
{
    auto h = as_chash(hh);
    if (!h) return fail(ERROR_INVALID_PARAMETER);
    if (flags) return fail(NTE_BAD_FLAGS);
    if (param == 6 /* HP_TLS1PRF_LABEL */ || param == 7 /* HP_TLS1PRF_SEED */) {
        if (h->algid != 0x800A) return fail(NTE_BAD_TYPE);
        struct CRYPT_DATA_BLOB_ { DWORD cbData; const BYTE *pbData; };
        CRYPT_DATA_BLOB_ b{};
        if (!data || !tt_peek_copy(&b, data, sizeof b)) return fail(ERROR_INVALID_PARAMETER);
        if (b.cbData && (!b.pbData || !tt_mem_readable(b.pbData, b.cbData)))
            return fail(ERROR_INVALID_PARAMETER);
        std::vector<unsigned char> staged;
        if (b.cbData) {
            if (!try_alloc_probe_local(b.cbData)) return fail(ERROR_NOT_ENOUGH_MEMORY);
            staged.resize(b.cbData);
            if (!tt_peek_copy(staged.data(), b.pbData, b.cbData)) return fail(ERROR_INVALID_PARAMETER);
        }
        obj_lock hl(h.get());
        auto &dst = (param == 6) ? h->tls_label : h->tls_seed;
        dst = std::move(staged);
        return TRUE;
    }
    if (param == 5 /* HP_HMAC_INFO: { ALG_ID HashAlgid, BYTE *pbInnerString, DWORD cbInnerString, BYTE *pbOuterString, DWORD cbOuterString } */) {
        if (h->algid != 0x8009) return fail(NTE_BAD_TYPE);
        struct HMAC_INFO_ { DWORD HashAlgid; const BYTE *pbInnerString; DWORD cbInnerString; const BYTE *pbOuterString; DWORD cbOuterString; };
        HMAC_INFO_ hi{};
        if (!data || !tt_peek_copy(&hi, data, sizeof hi)) return fail(ERROR_INVALID_PARAMETER);
        if (hi.HashAlgid != 0x8001 && !md_by_algid(hi.HashAlgid, NULL)) return fail(NTE_BAD_ALGID);
        std::vector<unsigned char> inner, outer;
        if (hi.cbInnerString) {
            if (!hi.pbInnerString || !tt_mem_readable(hi.pbInnerString, hi.cbInnerString)) return fail(ERROR_INVALID_PARAMETER);
            if (!try_alloc_probe_local(hi.cbInnerString)) return fail(ERROR_NOT_ENOUGH_MEMORY);
            inner.resize(hi.cbInnerString);
            if (!tt_peek_copy(inner.data(), hi.pbInnerString, hi.cbInnerString)) return fail(ERROR_INVALID_PARAMETER);
        }
        if (hi.cbOuterString) {
            if (!hi.pbOuterString || !tt_mem_readable(hi.pbOuterString, hi.cbOuterString)) return fail(ERROR_INVALID_PARAMETER);
            if (!try_alloc_probe_local(hi.cbOuterString)) return fail(ERROR_NOT_ENOUGH_MEMORY);
            outer.resize(hi.cbOuterString);
            if (!tt_peek_copy(outer.data(), hi.pbOuterString, hi.cbOuterString)) return fail(ERROR_INVALID_PARAMETER);
        }
        obj_lock hl(h.get());
        if (h->started) return fail(0x8009000C /* NTE_BAD_HASH_STATE */);
        h->hmac_algid = hi.HashAlgid;
        h->has_hmac_info = true;
        h->hmac_inner = std::move(inner);
        h->hmac_outer = std::move(outer);
        return TRUE;
    }
    if (param == 2 /* HP_HASHVAL */) {
        DWORD sz = 0;
        {
            obj_lock hl(h.get());
            if (!capi_start(h.get())) return fail(NTE_BAD_HASH);
            sz = capi_hash_size(h.get());
        }
        unsigned char hv[EVP_MAX_MD_SIZE];
        if (!data || sz > sizeof hv || (sz && !tt_peek_copy(hv, data, sz))) return fail(ERROR_INVALID_PARAMETER);
        obj_lock hl(h.get());
        memcpy(h->h.value, hv, sz); h->h.vlen = sz; h->h.done = true;
        return TRUE;
    }
    return fail(NTE_BAD_TYPE);
}
static WINAPI TT_NOSP BOOL tt_CryptSetHashParam(ULONG_PTR hh, DWORD param, const BYTE *data, DWORD flags)
{
    if (!hh) return fail(ERROR_INVALID_PARAMETER);
    return crypt_set_hash_param_ms(hh, param, data, flags);
}
static WINAPI __attribute__((noinline)) BOOL crypt_hash_data_ms(ULONG_PTR hh, const BYTE *data, DWORD n, DWORD flags)
{
    auto h = as_chash(hh);
    if (!h) return fail(ERROR_INVALID_PARAMETER);
    if (flags & ~1u /* CRYPT_USERDATA */) return fail(NTE_BAD_FLAGS);
    if (h->algid == 0x8008 || h->algid == 0x4C02 || h->algid == 0x800A) return fail(NTE_BAD_ALGID);
    obj_lock hl(h.get());
    if (h->algid == 0x8009 && !h->has_hmac_info) return fail(NTE_BAD_ALGID);
    if (!capi_start(h.get())) return fail(NTE_BAD_HASH);
    if (h->h.done) return fail(0x8009000C /* NTE_BAD_HASH_STATE */);
    if (n && (!data || !tt_mem_readable(data, n))) return fail(ERROR_INVALID_PARAMETER);
    return capi_hash_update(h.get(), data, n) ? TRUE : fail(NTE_BAD_HASH);
}
static WINAPI TT_NOSP BOOL tt_CryptHashData(ULONG_PTR hh, const BYTE *data, DWORD n, DWORD flags)
{
    if (!hh) return fail(ERROR_INVALID_PARAMETER);
    return crypt_hash_data_ms(hh, data, n, flags);
}
static WINAPI __attribute__((noinline)) BOOL crypt_hash_session_key_ms(ULONG_PTR hh, ULONG_PTR hk, DWORD flags)
{
    auto h = as_chash(hh);
    if (!h) return fail(ERROR_INVALID_PARAMETER);
    auto k = as_ckey(hk);
    if (!k) return fail(ERROR_INVALID_PARAMETER);
    obj_lock kl(k.get());
    if (k->pk || k->key.empty() || (k->algid & 0xE000u) != 0x6000u /* ALG_CLASS_DATA_ENCRYPT */)
        return fail(NTE_BAD_KEY);
    if (flags & ~1u /* CRYPT_LITTLE_ENDIAN */) return fail(NTE_BAD_FLAGS);
    if (h->algid == 0x8008) return fail(NTE_BAD_ALGID);
    obj_lock hl(h.get());
    if (!capi_start(h.get())) return fail(NTE_BAD_HASH);
    if (h->h.done) return fail(0x8009000C /* NTE_BAD_HASH_STATE */);
    if (flags & 1u /* CRYPT_LITTLE_ENDIAN */)
        return capi_hash_update(h.get(), k->key.data(), k->key.size()) ? TRUE : fail(NTE_BAD_HASH);
    /* Default: big-endian (reversed byte order relative to raw little-endian session key bytes) */
    std::vector<unsigned char> rev_key(k->key.rbegin(), k->key.rend());
    bool ok = capi_hash_update(h.get(), rev_key.data(), rev_key.size());
    OPENSSL_cleanse(rev_key.data(), rev_key.size());
    return ok ? TRUE : fail(NTE_BAD_HASH);
}
static WINAPI TT_NOSP BOOL tt_CryptHashSessionKey(ULONG_PTR hh, ULONG_PTR hk, DWORD flags)
{
    if (!hh || !hk) return fail(ERROR_INVALID_PARAMETER);
    return crypt_hash_session_key_ms(hh, hk, flags);
}
static WINAPI __attribute__((noinline)) BOOL crypt_get_hash_param_ms(ULONG_PTR hh, DWORD param, BYTE *out, DWORD *len, DWORD flags)
{
    auto h = as_chash(hh);
    if (!h) return fail(ERROR_INVALID_PARAMETER);
    if (!capi_probe_writable_ptr(len, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    if (flags) return fail(NTE_BAD_FLAGS);
    obj_lock hl(h.get());
    if (param == 2 && h->algid == 0x8009 && !h->has_hmac_info) return fail(NTE_BAD_ALGID);
    if (param == 2 && !capi_start(h.get())) return fail(NTE_BAD_HASH);
    DWORD v;
    switch (param) {
    case 1: v = h->algid; break;                    /* HP_ALGID */
    case 4: v = capi_hash_size(h.get()); break;     /* HP_HASHSIZE */
    case 2: {                                       /* HP_HASHVAL: finalizes */
        if (h->algid == 0x800A /* CALG_TLS1PRF */) {
            if (!out) return TRUE;
            const DWORD cb = *(volatile DWORD *)len;
            if (cb && !tt_mem_writable(out, cb)) return fail(ERROR_INVALID_PARAMETER);
            if (!tls1_prf(h->tls_secret.data(), h->tls_secret.size(),
                          h->tls_label.data(), h->tls_label.size(),
                          h->tls_seed.data(), h->tls_seed.size(), out, cb))
                return fail(NTE_BAD_HASH);
            return TRUE;
        }
        DWORD sz = capi_hash_size(h.get());
        if (!out) { *len = sz; return TRUE; }
        if (*len < sz) { *len = sz; return fail(ERROR_MORE_DATA); }
        if (sz && !tt_mem_writable(out, sz)) return fail(ERROR_INVALID_PARAMETER);
        if (!capi_hash_finish(h.get())) return fail(NTE_BAD_HASH);
        memcpy(out, h->h.value, sz); *len = sz;
        return TRUE;
    }
    default: return fail(NTE_BAD_TYPE);
    }
    if (!out) { *len = 4; return TRUE; }
    if (*len < 4) { *len = 4; return fail(ERROR_MORE_DATA); }
    if (!tt_mem_writable(out, 4)) return fail(ERROR_INVALID_PARAMETER);
    memcpy(out, &v, 4); *len = 4;
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_CryptGetHashParam(ULONG_PTR hh, DWORD param, BYTE *out, DWORD *len, DWORD flags)
{
    if (!hh || !len) return fail(ERROR_INVALID_PARAMETER);
    return crypt_get_hash_param_ms(hh, param, out, len, flags);
}
static WINAPI TT_NOSP BOOL tt_CryptDestroyHash(ULONG_PTR hh)
{
    if (!hh) return fail(ERROR_INVALID_PARAMETER);
    return capi_destroy_hash(hh, nullptr);
}
static WINAPI __attribute__((noinline)) BOOL crypt_duplicate_hash_ms(ULONG_PTR hh, ULONG_PTR *out)
{
    auto h = as_chash(hh);
    if (!h) return fail(ERROR_INVALID_PARAMETER);
    capi_hash *n = new (std::nothrow) capi_hash();
    if (!n) return fail(ERROR_NOT_ENOUGH_MEMORY);
    {
        obj_lock hl(h.get());
        n->algid = h->algid; n->hmac_key = h->hmac_key; n->hmac_inner = h->hmac_inner; n->hmac_outer = h->hmac_outer; n->has_hmac_key = h->has_hmac_key; n->has_hmac_info = h->has_hmac_info; n->prov = h->prov; n->prov_id = h->prov_id; if (n->prov) n->prov->refs.fetch_add(1, std::memory_order_relaxed); n->hmac_algid = h->hmac_algid; n->started = h->started;
        n->tls_secret = h->tls_secret; n->tls_label = h->tls_label; n->tls_seed = h->tls_seed; n->tls_key_block = h->tls_key_block;
        n->schannel_enc_alg = h->schannel_enc_alg; n->schannel_enc_bits = h->schannel_enc_bits;
        n->schannel_mac_alg = h->schannel_mac_alg; n->schannel_mac_bits = h->schannel_mac_bits;
        if (h->mac_key) {
            n->mac_key = h->mac_key->clone();
            if (!n->mac_key) { delete n; return fail(ERROR_NOT_ENOUGH_MEMORY); }
            memcpy(n->mac_buf, h->mac_buf, sizeof n->mac_buf);
            n->mac_len = h->mac_len;
        }
        hasher *c = h->h.clone();
        if (!c) { delete n; return fail(ERROR_NOT_ENOUGH_MEMORY); }
        std::swap(n->h.md, c->md); std::swap(n->h.mac, c->mac); n->h.type = c->type; n->h.is_md2 = c->is_md2; n->h.md2 = c->md2; n->h.done = c->done; memcpy(n->h.value, c->value, sizeof c->value); n->h.vlen = c->vlen;
        delete c;
    }
    return capi_publish_hash_out(n, out);
}
static WINAPI TT_NOSP BOOL tt_CryptDuplicateHash(ULONG_PTR hh, DWORD *res, DWORD flags, ULONG_PTR *out)
{
    ULONG_PTR z = 0;
    bool out_ok = out && tt_probe_poke_copy(out, &z, sizeof z);
    if (!hh || res || flags || !out_ok) return fail(ERROR_INVALID_PARAMETER);
    return crypt_duplicate_hash_ms(hh, out);
}
/* ---- CryptoAPI session keys: RC4, DES, 3DES (2- and 3-key), AES; CBC (default) or ECB, PKCS#5 padding */
constexpr DWORD CALG_RC4_ = 0x6801, CALG_RC2_ = 0x6602, CALG_DES_ = 0x6601, CALG_3DES_ = 0x6603, CALG_3DES_112_ = 0x6609, CALG_AES_128_ = 0x660e,
    CALG_AES_192_ = 0x660f, CALG_AES_256_ = 0x6610, CALG_AES_ = 0x6611;
constexpr DWORD NTE_BAD_DATA_ = 0x80090005, NTE_BAD_LEN_ = 0x80090004, NTE_BAD_KEY_STATE_ = 0x8009000B, NTE_FAIL_ = 0x80090020;
constexpr DWORD CRYPT_EXPORTABLE_ = 1, CRYPT_CREATE_SALT_ = 4, CRYPT_NO_SALT_ = 0x10;
static bool sym_alg(DWORD a) { return a == CALG_RC4_ || a == CALG_RC2_ || a == CALG_DES_ || a == CALG_3DES_ || a == CALG_3DES_112_ || a == CALG_AES_128_ || a == CALG_AES_192_ || a == CALG_AES_256_; }
static unsigned sym_block(DWORD a)
{
    if (a == CALG_RC2_ || a == CALG_DES_ || a == CALG_3DES_ || a == CALG_3DES_112_) return 8;
    if (a == CALG_AES_128_ || a == CALG_AES_192_ || a == CALG_AES_256_) return 16;
    return 0;
}
/* key length in bytes from the flags' upper word (bits; 0 = the provider's default), 0 when invalid */
static unsigned sym_keylen(DWORD a, DWORD flags, bool base)
{
    unsigned bits = flags >> 16;
    switch (a) {
    case CALG_RC4_:
    case CALG_RC2_: if (!bits) return base ? 5 : 16; return bits >= 40 && bits <= (base ? 56u : 128u) && !(bits % 8) ? bits / 8 : 0;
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
static capi_key *sym_new(DWORD algid, const unsigned char *key, unsigned len, DWORD flags, const unsigned char *salt_src = nullptr, capi_prov *p = nullptr, size_t salt_src_len = 0)
{
    capi_key *k = new (std::nothrow) capi_key();
    if (!k) return nullptr;
    if (algid == CALG_RC2_ && len > 64u) len = 64u;   /* rsaenh caps RC2 key length at 512 bits (64 bytes) */
    k->algid = algid; k->flags = flags; k->key.assign(key, key + len);
    k->prov_id = p ? p->id : 0;
    k->base = p && p->base;
    k->enhanced = p && p->enhanced;
    k->is_dss = p && (p->type == 3 /* PROV_DSS */ || p->type == 13 /* PROV_DSS_DH */ || p->type == 18 /* PROV_DH_SCHANNEL */);
    if (algid == CALG_RC2_) {
        unsigned req_bits = flags >> 16;
        /* Win11 MS_DEF_PROV (Base Provider) always defaults RC2 effective keylen to 40 bits (even for 56-bit derived keys). */
        k->eff_bits = (p && p->base) ? 40u : (req_bits ? req_bits : len * 8u);
    }
    des_parity(k);
    if (algid == CALG_RC4_ || algid == CALG_RC2_) {
        if (flags & CRYPT_CREATE_SALT_) {
            /* Windows rsaenh: MS_ENHANCED_PROV uses 0-byte salt on CRYPT_CREATE_SALT;
             * MS_DEF_PROV and MS_STRONG_PROV create an 11-byte salt for <128-bit keys. */
            if (!(p && p->enhanced) && len < 16) {
                k->salt.assign(11, 0);
                if (salt_src && salt_src_len) {
                    size_t take = std::min<size_t>(k->salt.size(), salt_src_len);
                    memcpy(k->salt.data(), salt_src, take);
                } else {
                    RAND_bytes(k->salt.data(), (int)k->salt.size());
                }
            }
        } else if (len == 5 && !(flags & CRYPT_NO_SALT_)) {
            k->salt.assign(11, 0);
        }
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
static int capi_sym_slot(const capi_key *k, bool *rc2_cfb8)
{
    *rc2_cfb8 = false;
    if (k->mode == 3) return -1;   /* CRYPT_MODE_OFB: rejected at SetKeyParam */
    int m = (k->mode == 2) ? 0 : (k->mode == 4) ? 2 : 1;   /* 0=ECB, 1=CBC, 2=CFB8 */
    switch (k->algid) {
    case CALG_RC2_:
        if (m == 2) { *rc2_cfb8 = true; return CS_RC2_ECB; }
        return CS_RC2_ECB + m;
    case CALG_DES_: return CS_DES_ECB + m;
    case CALG_3DES_112_:
    case CALG_3DES_: return CS_3DES_ECB + m;
    case CALG_AES_128_: return (m == 0 ? CS_AES_ECB : m == 1 ? CS_AES_CBC : CS_AES_CFB8) + 0;
    case CALG_AES_192_: return (m == 0 ? CS_AES_ECB : m == 1 ? CS_AES_CBC : CS_AES_CFB8) + 1;
    case CALG_AES_256_: return (m == 0 ? CS_AES_ECB : m == 1 ? CS_AES_CBC : CS_AES_CFB8) + 2;
    default: return -1;
    }
}
static void capi_drop_sym_ctx(capi_key *k, int dir)
{
    if (k->sym_ctx[dir]) { EVP_CIPHER_CTX_free(k->sym_ctx[dir]); k->sym_ctx[dir] = nullptr; }
    k->sym_slot[dir] = -1;
    ERR_clear_error();
}
static EVP_CIPHER_CTX *capi_key_ctx(capi_key *k, int slot, bool c_enc)
{
    int dir = c_enc ? 1 : 0;
    EVP_CIPHER_CTX *&ctx = k->sym_ctx[dir];
    if (ctx && k->sym_slot[dir] == slot) return ctx;
    const EVP_CIPHER *c = cipher_at(slot);
    if (!c) return nullptr;
    if (!ctx && !(ctx = EVP_CIPHER_CTX_new())) return nullptr;
    k->sym_slot[dir] = -1;
    bool ok = false;
    if (k->algid == CALG_RC2_) {
        std::vector<unsigned char> kk(k->key);
        kk.insert(kk.end(), k->salt.begin(), k->salt.end());
        if (kk.size() > 128) kk.resize(128);
        unsigned bits = k->eff_bits ? k->eff_bits : (unsigned)k->key.size() * 8u;
        if (bits > 1024) bits = 1024;
        OSSL_PARAM prm[2] = { OSSL_PARAM_construct_uint(OSSL_CIPHER_PARAM_RC2_KEYBITS, &bits), OSSL_PARAM_construct_end() };
        ok = EVP_CipherInit_ex(ctx, c, NULL, NULL, NULL, c_enc) > 0 &&
             EVP_CIPHER_CTX_set_key_length(ctx, (int)kk.size()) > 0 &&
             EVP_CIPHER_CTX_set_params(ctx, prm) > 0 &&
             EVP_CipherInit_ex(ctx, NULL, NULL, kk.data(), NULL, c_enc) > 0;
        OPENSSL_cleanse(kk.data(), kk.size());
    } else if (k->algid == CALG_3DES_112_) {
        unsigned char k3[24];
        memcpy(k3, k->key.data(), 16);
        memcpy(k3 + 16, k->key.data(), 8);
        ok = EVP_CipherInit_ex(ctx, c, NULL, k3, NULL, c_enc) > 0;
        OPENSSL_cleanse(k3, sizeof k3);
    } else {
        ok = EVP_CipherInit_ex(ctx, c, NULL, k->key.data(), NULL, c_enc) > 0;
    }
    ok = ok && EVP_CIPHER_CTX_set_padding(ctx, 0) > 0;
    if (!ok) { capi_drop_sym_ctx(k, dir); return nullptr; }
    k->sym_slot[dir] = slot;
    return ctx;
}
/* whole blocks through the cipher with the key's chaining state */
static bool sym_blocks(capi_key *k, bool enc, BYTE *d, DWORD n)
{
    if (!n) return true;
    unsigned bl = sym_block(k->algid);
    bool rc2_cfb8 = false;
    int slot = capi_sym_slot(k, &rc2_cfb8);
    if (slot < 0) return false;
    bool c_enc = rc2_cfb8 ? true : enc;
    int dir = c_enc ? 1 : 0;
    EVP_CIPHER_CTX *ctx = capi_key_ctx(k, slot, c_enc);
    if (!ctx) return false;
    if (rc2_cfb8) {
        for (DWORD i = 0; i < n; i++) {
            unsigned char ks[16];
            int l1 = 0;
            if (EVP_CipherUpdate(ctx, ks, &l1, k->iv_cur, (int)bl) <= 0 || l1 != (int)bl) {
                capi_drop_sym_ctx(k, dir);
                return false;
            }
            unsigned char ct = enc ? (unsigned char)(d[i] ^ ks[0]) : d[i];
            d[i] ^= ks[0];
            memmove(k->iv_cur, k->iv_cur + 1, bl - 1);
            k->iv_cur[bl - 1] = ct;
        }
        return true;
    }
    bool ok = true;
    if (k->mode != 2) ok = EVP_CipherInit_ex(ctx, NULL, NULL, NULL, k->iv_cur, enc) > 0;
    constexpr DWORD kChunk = 0x40000000u; /* 1 GiB: <= INT_MAX and multiple of 8/16 block sizes */
    uint64_t total = 0;
    for (DWORD off = 0; ok && off < n;) {
        DWORD step = (n - off > kChunk) ? kChunk : (n - off);
        int l = 0;
        ok = EVP_CipherUpdate(ctx, d + total, &l, d + off, (int)step) > 0 && l >= 0;
        if (ok) total += (uint64_t)l;
        off += step;
    }
    ok = ok && total == (uint64_t)n;
    if (ok && k->mode != 2) ok = EVP_CIPHER_CTX_get_updated_iv(ctx, k->iv_cur, bl) > 0;
    if (!ok) capi_drop_sym_ctx(k, dir);
    return ok;
}
static void sym_reset(capi_key *k) { memcpy(k->iv_cur, k->iv, sizeof k->iv); k->rc4_ready = false; }

static WINAPI __attribute__((noinline)) BOOL sym_CryptImportKey(ULONG_PTR prov, const BYTE *data, DWORD len, ULONG_PTR pub, DWORD flags, ULONG_PTR *out)
{
    (void)pub;
    ULONG_PTR z = 0;
    if (!out || !tt_probe_poke_copy(out, &z, sizeof z)) return fail(ERROR_INVALID_PARAMETER);
    auto pv = as_prov(prov);
    if (!pv || !data || len < 12 || !tt_mem_readable(data, len)) return fail(ERROR_INVALID_PARAMETER);
    if (data[0] != 8 /* PLAINTEXTKEYBLOB */) return fail(NTE_BAD_TYPE);
    DWORD algid, kl; memcpy(&algid, data + 4, 4); memcpy(&kl, data + 8, 4);
    if (12 + (uint64_t)kl > len) return fail(NTE_BAD_KEY);
    if (algid == CALG_AES_) algid = kl == 16 ? CALG_AES_128_ : kl == 24 ? CALG_AES_192_ : kl == 32 ? CALG_AES_256_ : 0;
    if (sym_alg(algid) && !(flags & 0x100u /* CRYPT_IPSEC_HMAC_KEY */)) {   /* a cipher key: its length must suit the algorithm */
        unsigned want = sym_keylen(algid, 0, pv->base);
        if (algid == CALG_RC4_ || algid == CALG_RC2_) {
            unsigned max_kl = pv->base ? 7u : 16u;
            if (kl < 5 || kl > max_kl) return fail(NTE_BAD_DATA_);
        } else if (kl != want) {
            return fail(NTE_BAD_DATA_);
        }
        capi_key *nk = sym_new(algid, data + 12, kl, flags | CRYPT_NO_SALT_, nullptr, pv.get());
        return capi_publish_out(nk, out);
    }
    capi_key *k = new (std::nothrow) capi_key();
    if (!k) return fail(ERROR_NOT_ENOUGH_MEMORY);
    if (kl) {
        if (!tt::try_vec_grow(k->key, kl)) { delete k; return fail(ERROR_NOT_ENOUGH_MEMORY); }
        k->key.resize(kl);
        if (!tt_probe_peek_copy(k->key.data(), data + 12, kl)) { delete k; return fail(ERROR_INVALID_PARAMETER); }
    }
    k->algid = algid; k->flags = flags;   /* HMAC keys (CRYPT_IPSEC_HMAC_KEY), unbounded */
    k->prov_id = pv->id;
    return capi_publish_out(k, out);
}
static WINAPI TT_NOSP BOOL sym_CryptDestroyKey(ULONG_PTR k) { return capi_destroy_key(k, nullptr); }
static WINAPI __attribute__((noinline)) BOOL sym_CryptGenKey(ULONG_PTR p, DWORD a, DWORD f, ULONG_PTR *k)
{
    auto pv = as_prov(p);
    if (!pv) return fail(ERROR_INVALID_PARAMETER);
    ULONG_PTR z = 0;
    if (!k || !tt_probe_poke_copy(k, &z, sizeof z)) return fail(ERROR_INVALID_PARAMETER);
    if (a == 1 || a == 2) return fail(NTE_NOT_SUPPORTED);   /* AT_KEYEXCHANGE / AT_SIGNATURE: no key containers */
    if (!sym_alg(a)) return fail(NTE_BAD_ALGID);
    unsigned n = sym_keylen(a, f, pv->base);
    if (!n) return fail(NTE_BAD_FLAGS);
    unsigned char key[32];
    RAND_bytes(key, (int)n);
    capi_key *nk = sym_new(a, key, n, f, nullptr, pv.get());
    OPENSSL_cleanse(key, sizeof key);
    return capi_publish_out(nk, k);
}
/* CryptDeriveKey: the key is the start of the hash value; when the hash is shorter than the key,
 * the documented extension: H(0x36-pad ^ hash) || H(0x5C-pad ^ hash) */
static WINAPI __attribute__((noinline)) BOOL crypt_derive_key_ms(ULONG_PTR p, DWORD a, ULONG_PTR hh, DWORD f, ULONG_PTR *k)
{
    auto pv = as_prov(p);
    auto h = as_chash(hh);
    BOOL r = FALSE;
    capi_key *out_key = nullptr;
    {
        obj_lock hash_lock(h.get());
        if (!pv) r = fail(ERROR_INVALID_PARAMETER);
        else if (!h) r = fail(ERROR_INVALID_PARAMETER);
        else if (h->algid == 0x4C02 /* CALG_SCHANNEL_MASTER_HASH */ && (a == 0x4C07 /* CALG_SCHANNEL_ENC_KEY */ || a == 0x4C03 /* CALG_SCHANNEL_MAC_KEY */)) {
            bool is_srv = (f & 0x400u /* CRYPT_SERVER */) != 0;
            size_t mac_len = h->schannel_mac_bits / 8u;
            size_t enc_len = schannel_enc_key_bytes(h->schannel_enc_alg, h->schannel_enc_bits);
            size_t iv_len = h->schannel_enc_alg ? sym_block(h->schannel_enc_alg) : 0u;
            if (a == 0x4C07) {
                if (!h->schannel_enc_alg || !enc_len || !sym_alg(h->schannel_enc_alg) ||
                    2 * mac_len + 2 * enc_len + 2 * iv_len > h->tls_key_block.size())
                    return fail(NTE_BAD_FLAGS);
                size_t koff = 2 * mac_len + (is_srv ? enc_len : 0);
                size_t ioff = 2 * mac_len + 2 * enc_len + (is_srv ? iv_len : 0);
                capi_key *nk = sym_new(h->schannel_enc_alg, h->tls_key_block.data() + koff, (unsigned)enc_len, f | CRYPT_NO_SALT_, nullptr, pv.get());
                if (!nk) return fail(ERROR_NOT_ENOUGH_MEMORY);
                if (iv_len) { memcpy(nk->iv, h->tls_key_block.data() + ioff, iv_len); sym_reset(nk); }
                out_key = nk;
            } else {
                if (!h->schannel_mac_alg || !mac_len || 2 * mac_len > h->tls_key_block.size())
                    return fail(NTE_BAD_FLAGS);
                size_t moff = is_srv ? mac_len : 0;
                capi_key *nk = new (std::nothrow) capi_key();
                if (!nk) return fail(ERROR_NOT_ENOUGH_MEMORY);
                if (mac_len && !tt::try_vec_grow(nk->key, mac_len)) { delete nk; return fail(ERROR_NOT_ENOUGH_MEMORY); }
                nk->algid = CALG_RC2_; nk->flags = f; nk->prov_id = pv->id;
                nk->key.assign(h->tls_key_block.data() + moff, h->tls_key_block.data() + moff + mac_len);
                out_key = nk;
            }
        }
        else if (!sym_alg(a)) r = fail(NTE_BAD_ALGID);
        else if (!sym_keylen(a, f, pv->base)) r = fail(NTE_BAD_FLAGS);
        else if (h->algid == 0x8005 || h->algid == 0x8009 || !capi_start(h.get()) || !capi_hash_finish(h.get())) r = fail(NTE_BAD_HASH);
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
                bool ok_pad = true;
                if (h->h.is_md2) { md2_state::oneshot(p1, 64, buf); md2_state::oneshot(p2, 64, buf + 16); }
                else if (!h->h.type || EVP_Digest(p1, 64, buf, &l1, h->h.type, NULL) != 1 || EVP_Digest(p2, 64, buf + l1, &l2, h->h.type, NULL) != 1)
                    ok_pad = false;
                OPENSSL_cleanse(p1, sizeof p1);
                OPENSSL_cleanse(p2, sizeof p2);
                if (!ok_pad) { OPENSSL_cleanse(buf, sizeof buf); return fail(NTE_BAD_HASH); }
            }
            const unsigned char *ssrc = (!pad && hl > n) ? (buf + n) : nullptr;
            size_t slen = (!pad && hl > n) ? (size_t)(hl - n) : 0;
            out_key = sym_new(a, buf, n, f, ssrc, pv.get(), slen);   /* CRYPT_CREATE_SALT: the rest of the hash */
            OPENSSL_cleanse(buf, sizeof buf);
            if (!out_key) r = fail(ERROR_NOT_ENOUGH_MEMORY);
        }
    }
    if (out_key) r = capi_publish_out(out_key, k);
    TT_TRACE("CryptDeriveKey(alg %#x, flags %#x) -> %d\n", a, f, r);
    return r;
}
static WINAPI TT_NOSP BOOL tt_CryptDeriveKey(ULONG_PTR p, DWORD a, ULONG_PTR hh, DWORD f, ULONG_PTR *k)
{
    ULONG_PTR z = 0;
    if (!k || !tt_probe_poke_copy(k, &z, sizeof z)) return fail(ERROR_INVALID_PARAMETER);
    if (!p || !hh) return fail(ERROR_INVALID_PARAMETER);
    return crypt_derive_key_ms(p, a, hh, f, k);
}
static WINAPI __attribute__((noinline)) BOOL sym_CryptEncrypt(ULONG_PTR kk, ULONG_PTR hh, BOOL fin, DWORD f, BYTE *d, DWORD *l, DWORD bl)
{
    auto k = as_ckey(kk);
    if (!k) return fail(ERROR_INVALID_PARAMETER);
    if (f) return fail(NTE_BAD_FLAGS);
    obj_lock kl(k.get());
    if (!sym_alg(k->algid) || ((sym_block(k->algid) && k->algid != CALG_RC2_) ? k->key.size() != sym_keylen(k->algid, 0, false) : k->key.empty()))
        return fail(NTE_BAD_KEY);
    if (k->algid == CALG_RC2_ && k->key.size() > 16u) return fail(NTE_BAD_KEY);   /* >128-bit RC2 SIMPLEBLOB keys can decrypt/MAC, not encrypt */
    DWORD n = 0;
    if (!l || !tt_mem_writable(l, sizeof *l) || !tt_probe_peek_copy(&n, l, sizeof n)) return fail(ERROR_INVALID_PARAMETER);
    auto h = hh ? as_chash(hh) : capi_ref<capi_hash>();
    if (hh && !h) return fail(ERROR_INVALID_PARAMETER);
    obj_lock hl(h.get());
    unsigned b = sym_block(k->algid);
    if (b && fin && n > UINT32_MAX - b) return fail(NTE_BAD_LEN_);
    DWORD need = b && fin ? (n / b + 1) * b : n;
    if (b && !fin && n % b) {
        if (n <= UINT32_MAX - b) {
            DWORD want = (n / b + 1) * b;
            (void)tt_probe_poke_copy(l, &want, sizeof want);
        }
        return fail(NTE_BAD_DATA_);
    }
    if (!d) {
        if (!tt_probe_poke_copy(l, &need, sizeof need)) return fail(ERROR_INVALID_PARAMETER);
        return TRUE;
    }
    if (need > bl) {
        if (!tt_probe_poke_copy(l, &need, sizeof need)) return fail(ERROR_INVALID_PARAMETER);
        return fail(ERROR_MORE_DATA);
    }
    if (need && !tt_mem_writable(d, need)) return fail(ERROR_INVALID_PARAMETER);
    if (h) {
        if (!capi_start(h.get())) return fail(NTE_BAD_HASH);
        if (h->h.done) return fail(0x8009000C /* NTE_BAD_HASH_STATE */);
        if (!capi_hash_update(h.get(), d, n)) return fail(NTE_BAD_HASH);
    }
    if (!b) rc4_run(k.get(), d, n);
    else {
        if (fin) memset(d + n, (int)(need - n), need - n);   /* PKCS#5 */
        if (!sym_blocks(k.get(), true, d, need)) return fail(NTE_BAD_ALGID);
    }
    if (!tt_probe_poke_copy(l, &need, sizeof need)) return fail(ERROR_INVALID_PARAMETER);
    if (fin) sym_reset(k.get());
    return TRUE;
}
static WINAPI __attribute__((noinline)) BOOL sym_CryptDecrypt(ULONG_PTR kk, ULONG_PTR hh, BOOL fin, DWORD f, BYTE *d, DWORD *l)
{
    auto k = as_ckey(kk);
    if (!k) return fail(ERROR_INVALID_PARAMETER);
    if (f) return fail(NTE_BAD_FLAGS);
    obj_lock kl(k.get());
    if (!sym_alg(k->algid) || ((sym_block(k->algid) && k->algid != CALG_RC2_) ? k->key.size() != sym_keylen(k->algid, 0, false) : k->key.empty()))
        return fail(NTE_BAD_KEY);
    DWORD n = 0;
    if (!l || !tt_mem_writable(l, sizeof *l) || !tt_probe_peek_copy(&n, l, sizeof n) || (!d && n)) return fail(ERROR_INVALID_PARAMETER);
    auto h = hh ? as_chash(hh) : capi_ref<capi_hash>();
    if (hh && !h) return fail(ERROR_INVALID_PARAMETER);
    obj_lock hl(h.get());
    if (h) {
        if (!capi_start(h.get())) return fail(NTE_BAD_HASH);
        if (h->h.done) return fail(0x8009000C /* NTE_BAD_HASH_STATE */);
    }
    unsigned b = sym_block(k->algid);
    if (fin && !n) return fail(0x80090004 /* NTE_BAD_LEN */);
    if (b && n % b) return fail(NTE_BAD_DATA_);
    if (n && !tt_mem_writable(d, n)) return fail(ERROR_INVALID_PARAMETER);
    if (!b) rc4_run(k.get(), d, n);
    else {
        if (!sym_blocks(k.get(), false, d, n)) return fail(NTE_BAD_ALGID);
        if (fin) {   /* strip and check the PKCS#5 padding in constant time */
            if (n < b) { sym_reset(k.get()); return fail(NTE_BAD_DATA_); }
            unsigned pad = d[n - 1];
            unsigned diff = ((pad - 1u) >> 31) | ((b - pad) >> 31);
            for (unsigned i = 0; i < b; i++) {
                unsigned mask = 0u - ((i - pad) >> 31);
                diff |= (d[n - 1 - i] ^ pad) & mask;
            }
            if (diff) { sym_reset(k.get()); return fail(NTE_BAD_DATA_); }
            n -= pad;
        }
    }
    if (h && (!capi_start(h.get()) || !capi_hash_update(h.get(), d, n))) return fail(NTE_BAD_HASH);
    if (!tt_probe_poke_copy(l, &n, sizeof n)) return fail(ERROR_INVALID_PARAMETER);
    if (fin) sym_reset(k.get());
    return TRUE;
}
/* PLAINTEXTKEYBLOB of an exportable session key */
static WINAPI __attribute__((noinline)) BOOL sym_CryptExportKey(ULONG_PTR kk, ULONG_PTR e, DWORD t, DWORD f, BYTE *d, DWORD *l)
{
    (void)f;
    auto k = as_ckey(kk);
    if (!k) return fail(ERROR_INVALID_PARAMETER);
    if (!l || !tt_mem_writable(l, sizeof *l)) return fail(ERROR_INVALID_PARAMETER);
    if (e && !as_ckey(e)) return fail(ERROR_INVALID_PARAMETER);
    if (e) return fail(NTE_BAD_KEY);   /* SIMPLEBLOB needs an exchange key: none exist */
    if (t != 8 /* PLAINTEXTKEYBLOB */) return fail(NTE_BAD_TYPE);
    if (!(k->flags & CRYPT_EXPORTABLE_)) return fail(NTE_BAD_KEY_STATE_);
    obj_lock lk(k.get());
    DWORD need = 12 + (DWORD)k->key.size();
    if (!d) { *l = need; return TRUE; }
    if (*l < need) { *l = need; return fail(ERROR_MORE_DATA); }
    if (!tt_mem_writable(d, need)) return fail(ERROR_INVALID_PARAMETER);
    d[0] = 8; d[1] = 2 /* CUR_BLOB_VERSION */; d[2] = d[3] = 0;
    DWORD kl = (DWORD)k->key.size();
    memcpy(d + 4, &k->algid, 4); memcpy(d + 8, &kl, 4); memcpy(d + 12, k->key.data(), kl);
    *l = need;
    return TRUE;
}
static BOOL put_param(const void *v, DWORD n, BYTE *d, DWORD *l)
{
    if (!l || !tt_mem_writable(l, sizeof *l)) return fail(ERROR_INVALID_PARAMETER);
    if (!d) { *l = n; return TRUE; }
    if (*l < n) { *l = n; return fail(ERROR_MORE_DATA); }
    if (n && !tt_mem_writable(d, n)) return fail(ERROR_INVALID_PARAMETER);
    if (n) memcpy(d, v, n);
    *l = n;
    return TRUE;
}
static WINAPI __attribute__((noinline)) BOOL sym_CryptGetKeyParam(ULONG_PTR kk, DWORD param, BYTE *d, DWORD *l, DWORD f)
{
    auto k = as_ckey(kk);
    if (!k) return fail(ERROR_INVALID_PARAMETER);
    if (!l || !tt_mem_writable(l, sizeof *l)) return fail(ERROR_INVALID_PARAMETER);
    if (f) return fail(NTE_BAD_FLAGS);
    obj_lock kl(k.get());
    DWORD v;
    switch (param) {
    case 7: v = k->algid; break;                                                  /* KP_ALGID */
    case 8: v = sym_block(k->algid) * 8; break;                                   /* KP_BLOCKLEN */
    case 9: v = (DWORD)k->key.size() * 8; break;                                  /* KP_KEYLEN (Win11 rsaenh includes DES/3DES parity bits) */
    case 4: v = sym_block(k->algid) ? k->mode : 0; break;                         /* KP_MODE: 0 for RC4 */
    case 5: if (!sym_block(k->algid)) return fail(NTE_BAD_TYPE); v = 8; break;    /* KP_MODE_BITS */
    case 3: v = sym_block(k->algid) ? 1 : 0; break;                               /* KP_PADDING: PKCS5 for block ciphers, 0 for stream (RC4) */
    case 6: v = 0x3B | ((k->flags & CRYPT_EXPORTABLE_) ? 4 : 0); break;              /* KP_PERMISSIONS */
    case 1: return put_param(k->iv, sym_block(k->algid), d, l);                      /* KP_IV */
    case 2: return put_param(k->salt.data(), (DWORD)k->salt.size(), d, l);           /* KP_SALT */
    case 19:                                                                         /* KP_EFFECTIVE_KEYLEN */
        if (k->algid != CALG_RC2_) return fail(NTE_BAD_KEY);
        v = k->eff_bits ? k->eff_bits : (DWORD)k->key.size() * 8u;
        break;
    default: return fail(NTE_BAD_TYPE);
    }
    return put_param(&v, 4, d, l);
}
static WINAPI __attribute__((noinline)) BOOL crypt_set_key_param_ms(ULONG_PTR kk, DWORD param, const BYTE *d, DWORD f)
{
    auto k = as_ckey(kk);
    if (!k) return fail(ERROR_INVALID_PARAMETER);
    if (!d && param != 14 /* KP_X */) return fail(ERROR_INVALID_PARAMETER);
    if (f) return fail(NTE_BAD_FLAGS);
    obj_lock kl(k.get());
    if (param == 6 /* KP_PERMISSIONS */) {
        DWORD v = 0;
        if (!tt_peek_copy(&v, d, 4)) return fail(ERROR_INVALID_PARAMETER);
        if ((v & 4u /* CRYPT_EXPORT */) && !(k->flags & CRYPT_EXPORTABLE_)) return fail(NTE_BAD_DATA_);
        return TRUE;
    }
    if (param == 11 /* KP_P */ || param == 12 /* KP_G */ || param == 14 /* KP_X */) {
        if (k->algid != 0xAA01 /* CALG_DH_SF */ && k->algid != 0xAA02 /* CALG_DH_EPHEM */)
            return fail(NTE_BAD_TYPE);
        struct CRYPT_DATA_BLOB_ { DWORD cbData; const BYTE *pbData; };
        if (param == 11 || param == 12) {
            CRYPT_DATA_BLOB_ blob = {};
            if (!tt_peek_copy(&blob, d, sizeof blob)) return fail(ERROR_INVALID_PARAMETER);
            if (!blob.cbData || blob.cbData > 512u || !blob.pbData)
                return fail(ERROR_INVALID_PARAMETER);
            std::vector<unsigned char> staged;
            if (!tt::try_vec_grow(staged, blob.cbData)) return fail(ERROR_NOT_ENOUGH_MEMORY);
            staged.resize(blob.cbData);
            if (!tt_peek_copy(staged.data(), blob.pbData, blob.cbData)) return fail(ERROR_INVALID_PARAMETER);
            if (param == 11) { k->dh_p = std::move(staged); if (!k->dss_bits) k->dss_bits = (DWORD)(k->dh_p.size() * 8u); }
            else k->dh_g = std::move(staged);
            return TRUE;
        }
        /* KP_X: generate or import DH private exponent and compute public Y = G^X mod P */
        std::vector<unsigned char> x_in;
        struct CleanseU8Vec {
            std::vector<unsigned char> &v;
            ~CleanseU8Vec() { if (!v.empty()) OPENSSL_cleanse(v.data(), v.size()); }
        } w_x{ x_in };
        if (d) {
            CRYPT_DATA_BLOB_ blob = {};
            if (!tt_peek_copy(&blob, d, sizeof blob)) return fail(ERROR_INVALID_PARAMETER);
            if (!blob.cbData || blob.cbData > 512u || !blob.pbData)
                return fail(ERROR_INVALID_PARAMETER);
            if (!tt::try_vec_grow(x_in, blob.cbData)) return fail(ERROR_NOT_ENOUGH_MEMORY);
            x_in.resize(blob.cbData);
            if (!tt_peek_copy(x_in.data(), blob.pbData, blob.cbData)) return fail(ERROR_INVALID_PARAMETER);
        }
        const auto &pv = k->dh_p, &gv = k->dh_g;
        if (pv.empty() || gv.empty()) return fail(NTE_BAD_KEY_STATE_);
        BIGNUM *p_bn = BN_lebin2bn(pv.data(), (int)pv.size(), nullptr);
        BIGNUM *g_bn = BN_lebin2bn(gv.data(), (int)gv.size(), nullptr);
        BIGNUM *x_bn = nullptr, *y_bn = BN_new();
        BN_CTX *bctx = BN_CTX_new();
        if (p_bn && g_bn && y_bn && bctx) {
            if (!x_in.empty()) {
                x_bn = BN_lebin2bn(x_in.data(), (int)x_in.size(), nullptr);
            } else {
                x_bn = BN_new();
                BIGNUM *lim = BN_dup(p_bn);
                if (x_bn && lim && BN_sub_word(lim, 3) == 1 && BN_rand_range(x_bn, lim) == 1)
                    BN_add_word(x_bn, 2);
                else { BN_clear_free(x_bn); x_bn = nullptr; }
                BN_free(lim);
            }
        }
        EVP_PKEY *pkey = nullptr;
        if (p_bn && g_bn && x_bn && y_bn && bctx && BN_mod_exp(y_bn, g_bn, x_bn, p_bn, bctx) == 1) {
            OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
            EVP_PKEY_CTX *fctx = EVP_PKEY_CTX_new_from_name(nullptr, "DH", nullptr);
            if (bld && fctx &&
                OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_FFC_P, p_bn) &&
                OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_FFC_G, g_bn) &&
                OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, x_bn) &&
                OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PUB_KEY, y_bn)) {
                OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(bld);
                if (params) {
                    if (EVP_PKEY_fromdata_init(fctx) <= 0 || EVP_PKEY_fromdata(fctx, &pkey, EVP_PKEY_KEYPAIR, params) <= 0) {
                        pkey = nullptr; ERR_clear_error();
                    }
                    OSSL_PARAM_free(params);
                }
            }
            EVP_PKEY_CTX_free(fctx);
            OSSL_PARAM_BLD_free(bld);
        }
        BN_CTX_free(bctx); BN_free(p_bn); BN_free(g_bn); BN_free(y_bn); BN_clear_free(x_bn);
        if (!x_in.empty()) OPENSSL_cleanse(x_in.data(), x_in.size());
        if (!pkey) return fail(NTE_FAIL_);
        if (k->pk) EVP_PKEY_free(k->pk);
        k->pk = pkey;
        if (!k->dss_bits) k->dss_bits = (DWORD)(pv.size() * 8u);
        return TRUE;
    }
    if (param == 7 /* KP_ALGID */ && k->dh_agreed) {
        DWORD new_alg = 0;
        if (!tt_peek_copy(&new_alg, d, 4)) return fail(ERROR_INVALID_PARAMETER);
        if (!sym_alg(new_alg)) return fail(NTE_BAD_ALGID);
        unsigned len = sym_keylen(new_alg, 0, k->base);
        if (!len || k->key.size() < len) return fail(NTE_BAD_LEN_);
        k->algid = new_alg;
        if (k->key.size() > len) {
            OPENSSL_cleanse(k->key.data() + len, k->key.size() - len);
            k->key.resize(len);
        }
        k->eff_bits = len * 8u;
        k->dh_agreed = false;
        des_parity(k.get());
        memset(k->iv, 0, sizeof k->iv);
        k->invalidate_sym_ctx();
        sym_reset(k.get());
        return TRUE;
    }
    if (k->pk || !k->raw_rsa_priv_blob.empty()) return fail(NTE_BAD_TYPE);
    if (param == 21 /* KP_CLIENT_RANDOM */ || param == 22 /* KP_SERVER_RANDOM */) {
        if (k->algid != 0x4C06 /* CALG_TLS1_MASTER */ && k->algid != 0x4C01 /* CALG_SSL3_MASTER */)
            return fail(NTE_BAD_TYPE);
        struct CRYPT_DATA_BLOB_ { DWORD cbData; const BYTE *pbData; };
        CRYPT_DATA_BLOB_ b = {};
        if (!tt_peek_copy(&b, d, sizeof b)) return fail(ERROR_INVALID_PARAMETER);
        if (b.cbData > 1024u || (b.cbData && !b.pbData))
            return fail(ERROR_INVALID_PARAMETER);
        std::vector<unsigned char> staged;
        if (b.cbData) {
            if (!tt::try_vec_grow(staged, b.cbData)) return fail(ERROR_NOT_ENOUGH_MEMORY);
            staged.resize(b.cbData);
            if (!tt_peek_copy(staged.data(), b.pbData, b.cbData)) return fail(ERROR_INVALID_PARAMETER);
        }
        auto &dst = (param == 21) ? k->client_random : k->server_random;
        dst = std::move(staged);
        if (!k->master_secret.empty()) { OPENSSL_cleanse(k->master_secret.data(), k->master_secret.size()); k->master_secret.clear(); }
        return TRUE;
    }
    if (param == 20 /* KP_SCHANNEL_ALG */) {
        if (k->algid != 0x4C06 /* CALG_TLS1_MASTER */ && k->algid != 0x4C01 /* CALG_SSL3_MASTER */)
            return fail(NTE_BAD_TYPE);
        struct SCHANNEL_ALG_ { DWORD dwUse; DWORD Algid; DWORD cBits; DWORD dwFlags; DWORD dwReserved; };
        SCHANNEL_ALG_ sa = {};
        if (!tt_peek_copy(&sa, d, sizeof sa)) return fail(ERROR_INVALID_PARAMETER);
        if (sa.cBits == 0 || sa.cBits > 1024u || (sa.cBits % 8u) != 0) return fail(NTE_BAD_DATA_);
        if (sa.dwUse == 0 /* SCHANNEL_MAC_KEY */) { k->schannel_mac_alg = sa.Algid; k->schannel_mac_bits = sa.cBits; return TRUE; }
        if (sa.dwUse == 1 /* SCHANNEL_ENC_KEY */) { k->schannel_enc_alg = sa.Algid; k->schannel_enc_bits = sa.cBits; return TRUE; }
        return fail(NTE_BAD_DATA_);
    }
    unsigned b = sym_block(k->algid);
    switch (param) {
    case 1: {
        if (!b) return fail(NTE_BAD_TYPE);
        unsigned char iv_tmp[16] = {};
        if (!tt_peek_copy(iv_tmp, d, b)) return fail(ERROR_INVALID_PARAMETER);
        memcpy(k->iv, iv_tmp, b); sym_reset(k.get()); return TRUE;   /* KP_IV */
    }
    case 4: {                                                                                       /* KP_MODE */
        DWORD m = 0;
        if (!tt_peek_copy(&m, d, 4)) return fail(ERROR_INVALID_PARAMETER);
        if (!b) return fail(NTE_BAD_TYPE);
        if (m == 3 /* CRYPT_MODE_OFB */) return fail(k->is_dss ? NTE_BAD_DATA_ : 1359 /* ERROR_INTERNAL_ERROR */);
        if (m != 1 && m != 2 && m != 4) return fail(NTE_BAD_DATA_);   /* CBC, ECB, CFB */
        k->mode = m; k->invalidate_sym_ctx(); sym_reset(k.get()); return TRUE;
    }
    case 3: {
        DWORD m = 0;
        if (!tt_peek_copy(&m, d, 4)) return fail(ERROR_INVALID_PARAMETER);
        return m == 1 ? TRUE : fail(NTE_BAD_DATA_);   /* KP_PADDING: PKCS5 only */
    }
    case 2: {   /* KP_SALT */
        if (k->enhanced) {
            k->salt.clear();
            k->invalidate_sym_ctx();
            sym_reset(k.get());
            return TRUE;
        }
        /* Windows rsaenh uses 11-byte salt for <128-bit RC2/RC4 keys in Base/Strong providers (even 56-bit). */
        size_t want = !k->salt.empty() ? k->salt.size() :
                      ((k->algid == CALG_RC2_ || k->algid == CALG_RC4_) && k->key.size() < 16 ? 11u : 0u);
        if (want) {
            std::vector<unsigned char> staged;
            if (!tt::try_vec_grow(staged, want)) return fail(ERROR_NOT_ENOUGH_MEMORY);
            staged.resize(want);
            if (!tt_peek_copy(staged.data(), d, want)) return fail(ERROR_INVALID_PARAMETER);
            k->salt = std::move(staged);
            k->invalidate_sym_ctx();
            sym_reset(k.get());
        }
        return TRUE;
    }
    case 10: {   /* KP_SALT_EX */
        struct CRYPT_DATA_BLOB_ { DWORD cbData; const BYTE *pbData; };
        CRYPT_DATA_BLOB_ blob = {};
        if (!tt_peek_copy(&blob, d, sizeof(blob))) return fail(ERROR_INVALID_PARAMETER);
        if (blob.cbData > 24u) return fail(NTE_BAD_DATA_);
        if (blob.cbData && !blob.pbData) return fail(ERROR_INVALID_PARAMETER);
        std::vector<unsigned char> staged;
        if (blob.cbData) {
            if (!tt::try_vec_grow(staged, blob.cbData)) return fail(ERROR_NOT_ENOUGH_MEMORY);
            staged.resize(blob.cbData);
            if (!tt_peek_copy(staged.data(), blob.pbData, blob.cbData)) return fail(ERROR_INVALID_PARAMETER);
        }
        k->salt = std::move(staged);
        k->invalidate_sym_ctx();
        sym_reset(k.get());
        return TRUE;
    }
    case 19: {   /* KP_EFFECTIVE_KEYLEN */
        if (k->algid != CALG_RC2_) return fail(NTE_BAD_TYPE);
        DWORD eb = 0;
        if (!tt_peek_copy(&eb, d, 4)) return fail(ERROR_INVALID_PARAMETER);
        if (eb < 1u || eb > 1024u) return fail(NTE_BAD_DATA_);
        if (k->base && eb > 40u) return fail(NTE_BAD_DATA_);
        k->eff_bits = eb; k->invalidate_sym_ctx(); sym_reset(k.get()); return TRUE;
    }
    default: return fail(NTE_BAD_TYPE);
    }
}
static WINAPI TT_NOSP BOOL tt_CryptSetKeyParam(ULONG_PTR kk, DWORD param, const BYTE *d, DWORD f)
{
    if (!kk) return fail(ERROR_INVALID_PARAMETER);
    return crypt_set_key_param_ms(kk, param, d, f);
}
#include "crypto_capi_rsa.inc"

/* ================================================================== CryptoAPI CSP (rsaenh.dll / rsabase.dll) */

namespace {
struct cp_vtable_a {
    DWORD Version;
    void *FuncVerifyImage;
    void *FuncReturnhWnd;
    DWORD dwProvType;
    BYTE *pbContextInfo;
    DWORD cbContextInfo;
    const char *pszProvName;
};
struct cp_vtable_w {
    DWORD Version;
    void *FuncVerifyImage;
    void *FuncReturnhWnd;
    DWORD dwProvType;
    BYTE *pbContextInfo;
    DWORD cbContextInfo;
    const WCHAR *pszProvName;
};
static_assert(offsetof(cp_vtable_a, dwProvType) == (TT_64 ? 24 : 12) &&
              offsetof(cp_vtable_a, pszProvName) == (TT_64 ? 48 : 24) &&
              sizeof(cp_vtable_a) == (TT_64 ? 56 : 28), "VTableProvStruc ABI mismatch");
static_assert(offsetof(cp_vtable_w, dwProvType) == (TT_64 ? 24 : 12) &&
              offsetof(cp_vtable_w, pszProvName) == (TT_64 ? 48 : 24) &&
              sizeof(cp_vtable_w) == (TT_64 ? 56 : 28), "VTableProvStrucW ABI mismatch");

static inline capi_ref<capi_prov> cp_prov(ULONG_PTR h)
{
    auto p = as_prov(h);
    if (!p) tt_set_last_error(NTE_BAD_UID);
    return p;
}
static inline capi_ref<capi_key> cp_key(const capi_prov *p, ULONG_PTR hk)
{
    auto k = as_ckey(hk);
    if (!k || k->prov_id != p->id) { tt_set_last_error(NTE_BAD_KEY); return capi_ref<capi_key>(); }
    return k;
}
static inline capi_ref<capi_hash> cp_hash(const capi_prov *p, ULONG_PTR hh)
{
    auto h = as_chash(hh);
    if (!h || h->prov_id != p->id) { tt_set_last_error(NTE_BAD_HASH); return capi_ref<capi_hash>(); }
    return h;
}

template <class C, class VT>
static WINAPI __attribute__((noinline)) BOOL cp_acquire_impl(ULONG_PTR *phProv, const C *pszContainer, DWORD dwFlags, const VT *pVTable, bool is_base)
{
    bool del = (dwFlags & CRYPT_DELETEKEYSET_) != 0;
    ULONG_PTR z = 0;
    if (!del) {
        if (!phProv || !tt_probe_poke_copy(phProv, &z, sizeof(ULONG_PTR)))
            return fail(ERROR_INVALID_PARAMETER);
    } else if (phProv) {
        if (!tt_probe_poke_copy(phProv, &z, sizeof(ULONG_PTR)))
            return fail(ERROR_INVALID_PARAMETER);
    }

    bool raise_av = false;
    BOOL ok = FALSE;
    {
        std::string cont;
        bool has_cont = false;
        if (pszContainer) {
            if constexpr (std::is_same_v<C, WCHAR>) {
                std::u16string tmp;
                if (!tt_peek_guest_wstr(pszContainer, tmp))
                    return fail(ERROR_INVALID_PARAMETER);
                cont = cr::w2u((const WCHAR *)tmp.c_str());
            } else {
                std::string tmp;
                if (!tt_peek_guest_astr(pszContainer, tmp))
                    return fail(ERROR_INVALID_PARAMETER);
                if (!tmp.empty()) {
                    std::vector<WCHAR> w = acp_to_w(tmp.c_str(), tmp.size());
                    cont = cr::w2u(w.data());
                }
            }
            has_cont = true;
        }

        if ((dwFlags & CRYPT_VERIFYCONTEXT_) == CRYPT_VERIFYCONTEXT_ && has_cont && !cont.empty())
            return fail(NTE_BAD_FLAGS);

        DWORD prov_type = is_base ? 1 /* PROV_RSA_FULL */ : 24 /* PROV_RSA_AES */;
        std::string prov_name;
        bool has_prov_name = false;
        bool vtable_set_type = false;

        if (pVTable) {
            DWORD ver = 0;
            if (!tt_probe_peek_copy(&ver, pVTable, sizeof(DWORD)))
                return fail(ERROR_INVALID_PARAMETER);
            if (ver >= 3) {
                VT vt{};
                if (!tt_probe_peek_copy(&vt, pVTable, sizeof(VT)))
                    return fail(ERROR_INVALID_PARAMETER);
                if (vt.dwProvType) {
                    prov_type = vt.dwProvType;
                    vtable_set_type = true;
                }
                /* Win11 26100 rsaenh needs the v3 provider name: CPAcquireContext reads the ANSI one blindly,
                 * CPAcquireContextW fails (error code unobserved). Destroy cont/prov_name before raising. */
                if (!is_base && !vt.pszProvName) {
                    if constexpr (std::is_same_v<C, WCHAR>) return fail(0x80090013 /* NTE_BAD_PROVIDER */);
                    raise_av = true;
                } else if (vt.pszProvName) {
                    std::string raw_name;
                    if constexpr (std::is_same_v<C, WCHAR>) {
                        std::u16string tmp;
                        if (!tt_peek_guest_wstr(vt.pszProvName, tmp))
                            return fail(ERROR_INVALID_PARAMETER);
                        raw_name = cr::w2u((const WCHAR *)tmp.c_str());
                    } else {
                        std::string tmp;
                        if (!tt_peek_guest_astr(vt.pszProvName, tmp))
                            return fail(ERROR_INVALID_PARAMETER);
                        if (!tmp.empty()) {
                            std::vector<WCHAR> w = acp_to_w(tmp.c_str(), tmp.size());
                            raw_name = cr::w2u(w.data());
                        }
                    }
                    if (!raw_name.empty()) {
                        for (const auto &pn : prov_names) {
                            if (!strcasecmp(pn.name, raw_name.c_str())) {
                                prov_name = pn.name;
                                has_prov_name = true;
                                if (!vtable_set_type) {
                                    prov_type = pn.type;
                                    vtable_set_type = true;
                                }
                                break;
                            }
                        }
                    }
                }
            }
        }

        if (!raise_av) {
            if (is_base && prov_type == 1 && !has_prov_name) {
                prov_name = "Microsoft Base Cryptographic Provider v1.0";
                has_prov_name = true;
            }

            ULONG_PTR local_out = 0;
            ok = acquire(&local_out, has_cont ? &cont : nullptr, has_prov_name ? &prov_name : nullptr, prov_type, dwFlags);
            if (ok && phProv && !tt_probe_poke_copy(phProv, &local_out, sizeof(ULONG_PTR))) {
                if (!del && local_out) capi_release_prov(local_out, NTE_BAD_UID);
                return fail(ERROR_INVALID_PARAMETER);
            }
        }
    }
    if (raise_av) {
        ULONG_PTR info[2] = { 0, 0 };
        tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
        return fail(ERROR_INVALID_PARAMETER);
    }
    return ok;
}
} // namespace

static WINAPI TT_NOSP BOOL tt_rsaenh_CPAcquireContext(ULONG_PTR *phProv, const char *pszContainer, DWORD dwFlags, const cp_vtable_a *pVTable)
{
    return cp_acquire_impl(phProv, pszContainer, dwFlags, pVTable, false);
}
static WINAPI TT_NOSP BOOL tt_rsaenh_CPAcquireContextW(ULONG_PTR *phProv, const WCHAR *pszContainer, DWORD dwFlags, const cp_vtable_w *pVTable)
{
    return cp_acquire_impl(phProv, pszContainer, dwFlags, pVTable, false);
}
static WINAPI TT_NOSP BOOL tt_rsabase_CPAcquireContext(ULONG_PTR *phProv, const char *pszContainer, DWORD dwFlags, const cp_vtable_a *pVTable)
{
    return cp_acquire_impl(phProv, pszContainer, dwFlags, pVTable, true);
}
static WINAPI TT_NOSP BOOL tt_rsabase_CPAcquireContextW(ULONG_PTR *phProv, const WCHAR *pszContainer, DWORD dwFlags, const cp_vtable_w *pVTable)
{
    return cp_acquire_impl(phProv, pszContainer, dwFlags, pVTable, true);
}
static WINAPI TT_NOSP BOOL tt_CPReleaseContext(ULONG_PTR hProv, DWORD dwFlags)
{
    if (dwFlags) {
        if (!cp_prov(hProv)) return FALSE;
        return fail(NTE_BAD_FLAGS);
    }
    return capi_release_prov(hProv, NTE_BAD_UID);
}
static WINAPI TT_NOSP BOOL tt_CPGetProvParam(ULONG_PTR hProv, DWORD dwParam, BYTE *pbData, DWORD *pdwDataLen, DWORD dwFlags)
{
    auto p = cp_prov(hProv);
    if (!p) return FALSE;
    if (!capi_probe_writable_ptr(pdwDataLen, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    return tt_CryptGetProvParam(hProv, dwParam, pbData, pdwDataLen, dwFlags);
}
static WINAPI TT_NOSP BOOL tt_CPSetProvParam(ULONG_PTR hProv, DWORD dwParam, const BYTE *pbData, DWORD dwFlags)
{
    auto p = (dwParam != 1 /* PP_CLIENT_HWND */) ? cp_prov(hProv) : capi_ref<capi_prov>();
    if (dwParam != 1 && !p) return FALSE;
    return tt_CryptSetProvParam(hProv, dwParam, pbData, dwFlags);
}
static WINAPI TT_NOSP BOOL tt_CPGenRandom(ULONG_PTR hProv, DWORD dwLen, BYTE *pbBuffer)
{
    auto p = cp_prov(hProv);
    if (!p) return FALSE;
    if (dwLen > 0 && (!pbBuffer || !capi_mem_writable_ms(pbBuffer, dwLen))) return fail(ERROR_INVALID_PARAMETER);
    return tt_CryptGenRandom(hProv, dwLen, pbBuffer);
}
static WINAPI TT_NOSP BOOL tt_CPGenKey(ULONG_PTR hProv, DWORD Algid, DWORD dwFlags, ULONG_PTR *phKey)
{
    if ((dwFlags & 0xFFFFu) & ~0xC05Fu) return fail(NTE_BAD_FLAGS);
    auto p = cp_prov(hProv);
    if (!p) return FALSE;
    if (!capi_probe_writable_ptr(phKey, sizeof(ULONG_PTR))) return fail(ERROR_INVALID_PARAMETER);
    return tt_CryptGenKey(hProv, Algid, dwFlags, phKey);
}
static WINAPI TT_NOSP BOOL tt_CPDeriveKey(ULONG_PTR hProv, DWORD Algid, ULONG_PTR hBaseData, DWORD dwFlags, ULONG_PTR *phKey)
{
    if ((dwFlags & 0xFFFFu) & ~0x445Du) return fail(NTE_BAD_FLAGS);
    auto p = cp_prov(hProv);
    if (!p) return FALSE;
    auto h = cp_hash(p.get(), hBaseData);
    if (!h) return FALSE;
    if (!capi_probe_writable_ptr(phKey, sizeof(ULONG_PTR))) return fail(ERROR_INVALID_PARAMETER);
    return tt_CryptDeriveKey(hProv, Algid, hBaseData, dwFlags, phKey);
}
static WINAPI TT_NOSP BOOL tt_CPDestroyKey(ULONG_PTR hProv, ULONG_PTR hKey)
{
    auto p = cp_prov(hProv);
    if (!p) return FALSE;
    uint64_t pid = p->id;
    return capi_destroy_key(hKey, &pid);
}
static WINAPI TT_NOSP BOOL tt_CPDuplicateKey(ULONG_PTR hProv, ULONG_PTR hKey, DWORD *pdwReserved, DWORD dwFlags, ULONG_PTR *phKey)
{
    if (pdwReserved || dwFlags) return fail(ERROR_INVALID_PARAMETER);
    auto p = cp_prov(hProv);
    if (!p) return FALSE;
    auto k = cp_key(p.get(), hKey);
    if (!k) return FALSE;
    if (!capi_probe_writable_ptr(phKey, sizeof(ULONG_PTR))) return fail(ERROR_INVALID_PARAMETER);
    return tt_CryptDuplicateKey(hKey, pdwReserved, dwFlags, phKey);
}
static WINAPI TT_NOSP BOOL tt_CPExportKey(ULONG_PTR hProv, ULONG_PTR hKey, ULONG_PTR hPubKey, DWORD dwBlobType, DWORD dwFlags, BYTE *pbData, DWORD *pdwDataLen)
{
    if (dwFlags & ~0xC6u) return fail(NTE_BAD_FLAGS);
    if (!pdwDataLen) return fail(ERROR_INVALID_PARAMETER);
    auto p = cp_prov(hProv);
    if (!p) return FALSE;
    auto k = cp_key(p.get(), hKey);
    if (!k) return FALSE;
    auto pub = hPubKey ? cp_key(p.get(), hPubKey) : capi_ref<capi_key>();
    if (hPubKey && !pub) return FALSE;
    if (!capi_probe_writable_ptr(pdwDataLen, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    return tt_CryptExportKey(hKey, hPubKey, dwBlobType, dwFlags, pbData, pdwDataLen);
}
static WINAPI TT_NOSP BOOL tt_CPImportKey(ULONG_PTR hProv, const BYTE *pbData, DWORD dwDataLen, ULONG_PTR hPubKey, DWORD dwFlags, ULONG_PTR *phKey)
{
    if (dwFlags & ~0x41D3u) return fail(NTE_BAD_FLAGS);
    if (!pbData || !phKey || dwDataLen < 8) return fail(ERROR_INVALID_PARAMETER);
    auto p = cp_prov(hProv);
    if (!p) return FALSE;
    auto pub = hPubKey ? cp_key(p.get(), hPubKey) : capi_ref<capi_key>();
    if (hPubKey && !pub) return FALSE;
    if (!capi_probe_writable_ptr(phKey, sizeof(ULONG_PTR))) return fail(ERROR_INVALID_PARAMETER);
    if (!capi_mem_readable_ms(pbData, dwDataLen)) return fail(ERROR_INVALID_PARAMETER);
    return tt_CryptImportKey(hProv, pbData, dwDataLen, hPubKey, dwFlags, phKey);
}
static WINAPI TT_NOSP BOOL tt_CPGetUserKey(ULONG_PTR hProv, DWORD dwKeySpec, ULONG_PTR *phUserKey)
{
    auto p = cp_prov(hProv);
    if (!p) return FALSE;
    if (!capi_probe_writable_ptr(phUserKey, sizeof(ULONG_PTR))) return fail(ERROR_INVALID_PARAMETER);
    return tt_CryptGetUserKey(hProv, dwKeySpec, phUserKey);
}
static WINAPI TT_NOSP BOOL tt_CPGetKeyParam(ULONG_PTR hProv, ULONG_PTR hKey, DWORD dwParam, BYTE *pbData, DWORD *pdwDataLen, DWORD dwFlags)
{
    if (dwFlags) return fail(NTE_BAD_FLAGS);
    auto p = cp_prov(hProv);
    if (!p) return FALSE;
    auto k = cp_key(p.get(), hKey);
    if (!k) return FALSE;
    if (!capi_probe_writable_ptr(pdwDataLen, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    return tt_CryptGetKeyParam(hKey, dwParam, pbData, pdwDataLen, dwFlags);
}
static WINAPI __attribute__((noinline)) BOOL cp_set_key_param_ms(ULONG_PTR hKey, capi_key *kp, DWORD dwParam, const BYTE *pbData, DWORD dwFlags)
{
    obj_lock kl(kp);
    if (kp->pk || !kp->raw_rsa_priv_blob.empty())
        return tt_CryptSetKeyParam(hKey, dwParam, pbData, dwFlags);
    unsigned b = sym_block(kp->algid);
    switch (dwParam) {
    case 1: if (b && !tt_mem_readable(pbData, b)) return fail(ERROR_INVALID_PARAMETER); break;
    case 2: if (!kp->salt.empty() && !tt_mem_readable(pbData, kp->salt.size())) return fail(ERROR_INVALID_PARAMETER); break;
    case 3: case 4: if (!tt_mem_readable(pbData, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER); break;
    default: break;
    }
    return tt_CryptSetKeyParam(hKey, dwParam, pbData, dwFlags);
}
static WINAPI TT_NOSP BOOL tt_CPSetKeyParam(ULONG_PTR hProv, ULONG_PTR hKey, DWORD dwParam, const BYTE *pbData, DWORD dwFlags)
{
    if (dwFlags) return fail(NTE_BAD_FLAGS);
    auto p = cp_prov(hProv);
    if (!p) return FALSE;
    auto k = cp_key(p.get(), hKey);
    if (!k) return FALSE;
    if (!pbData && dwParam != 14 /* KP_X */) return fail(ERROR_INVALID_PARAMETER);
    return cp_set_key_param_ms(hKey, k.get(), dwParam, pbData, dwFlags);
}
static WINAPI TT_NOSP BOOL tt_CPEncrypt(ULONG_PTR hProv, ULONG_PTR hKey, ULONG_PTR hHash, BOOL Final, DWORD dwFlags, BYTE *pbData, DWORD *pdwDataLen, DWORD dwBufLen)
{
    if (dwFlags & ~0x40u) return fail(NTE_BAD_FLAGS);
    auto p = cp_prov(hProv);
    if (!p) return FALSE;
    auto k = cp_key(p.get(), hKey);
    if (!k) return FALSE;
    auto h = hHash ? cp_hash(p.get(), hHash) : capi_ref<capi_hash>();
    if (hHash && !h) return FALSE;
    if (!capi_probe_writable_ptr(pdwDataLen, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    return tt_CryptEncrypt(hKey, hHash, Final, dwFlags, pbData, pdwDataLen, dwBufLen);
}
static WINAPI TT_NOSP BOOL tt_CPDecrypt(ULONG_PTR hProv, ULONG_PTR hKey, ULONG_PTR hHash, BOOL Final, DWORD dwFlags, BYTE *pbData, DWORD *pdwDataLen)
{
    if (dwFlags & ~0x40u) return fail(NTE_BAD_FLAGS);
    auto p = cp_prov(hProv);
    if (!p) return FALSE;
    auto k = cp_key(p.get(), hKey);
    if (!k) return FALSE;
    auto h = hHash ? cp_hash(p.get(), hHash) : capi_ref<capi_hash>();
    if (hHash && !h) return FALSE;
    if (!capi_probe_writable_ptr(pdwDataLen, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    return tt_CryptDecrypt(hKey, hHash, Final, dwFlags, pbData, pdwDataLen);
}
static WINAPI TT_NOSP BOOL tt_CPCreateHash(ULONG_PTR hProv, DWORD Algid, ULONG_PTR hKey, DWORD dwFlags, ULONG_PTR *phHash)
{
    if (dwFlags) return fail(NTE_BAD_FLAGS);
    auto p = cp_prov(hProv);
    if (!p) return FALSE;
    auto k = hKey ? cp_key(p.get(), hKey) : capi_ref<capi_key>();
    if (hKey && !k) return FALSE;
    if (!capi_probe_writable_ptr(phHash, sizeof(ULONG_PTR))) return fail(ERROR_INVALID_PARAMETER);
    return tt_CryptCreateHash(hProv, Algid, hKey, dwFlags, phHash);
}
static WINAPI TT_NOSP BOOL tt_CPDestroyHash(ULONG_PTR hProv, ULONG_PTR hHash)
{
    auto p = cp_prov(hProv);
    if (!p) return FALSE;
    uint64_t pid = p->id;
    return capi_destroy_hash(hHash, &pid);
}
static WINAPI TT_NOSP BOOL tt_CPDuplicateHash(ULONG_PTR hProv, ULONG_PTR hHash, DWORD *pdwReserved, DWORD dwFlags, ULONG_PTR *phHash)
{
    if (pdwReserved || dwFlags) return fail(ERROR_INVALID_PARAMETER);
    auto p = cp_prov(hProv);
    if (!p) return FALSE;
    auto h = cp_hash(p.get(), hHash);
    if (!h) return FALSE;
    if (!capi_probe_writable_ptr(phHash, sizeof(ULONG_PTR))) return fail(ERROR_INVALID_PARAMETER);
    return tt_CryptDuplicateHash(hHash, pdwReserved, dwFlags, phHash);
}
static WINAPI TT_NOSP BOOL tt_CPHashData(ULONG_PTR hProv, ULONG_PTR hHash, const BYTE *pbData, DWORD dwDataLen, DWORD dwFlags)
{
    if (dwFlags & ~1u) return fail(NTE_BAD_FLAGS);
    auto p = cp_prov(hProv);
    if (!p) return FALSE;
    auto h = cp_hash(p.get(), hHash);
    if (!h) return FALSE;
    if (dwDataLen > 0 && (!pbData || !capi_mem_readable_ms(pbData, dwDataLen))) return fail(ERROR_INVALID_PARAMETER);
    return tt_CryptHashData(hHash, pbData, dwDataLen, dwFlags);
}
static WINAPI TT_NOSP BOOL tt_CPHashSessionKey(ULONG_PTR hProv, ULONG_PTR hHash, ULONG_PTR hKey, DWORD dwFlags)
{
    if (dwFlags & ~1u) return fail(NTE_BAD_FLAGS);
    auto p = cp_prov(hProv);
    if (!p) return FALSE;
    auto h = cp_hash(p.get(), hHash);
    if (!h) return FALSE;
    auto k = cp_key(p.get(), hKey);
    if (!k) return FALSE;
    return tt_CryptHashSessionKey(hHash, hKey, dwFlags);
}
static WINAPI TT_NOSP BOOL tt_CPGetHashParam(ULONG_PTR hProv, ULONG_PTR hHash, DWORD dwParam, BYTE *pbData, DWORD *pdwDataLen, DWORD dwFlags)
{
    if (dwFlags) return fail(NTE_BAD_FLAGS);
    auto p = cp_prov(hProv);
    if (!p) return FALSE;
    auto h = cp_hash(p.get(), hHash);
    if (!h) return FALSE;
    if (!capi_probe_writable_ptr(pdwDataLen, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    return tt_CryptGetHashParam(hHash, dwParam, pbData, pdwDataLen, dwFlags);
}
static WINAPI __attribute__((noinline)) BOOL cp_set_hash_param_ms(ULONG_PTR hHash, capi_hash *hp, DWORD dwParam, const BYTE *pbData, DWORD dwFlags)
{
    if (dwParam == 5 /* HP_HMAC_INFO */ && !tt_mem_readable(pbData, sizeof(DWORD)))
        return fail(ERROR_INVALID_PARAMETER);
    obj_lock hl(hp);
    if (dwParam == 2 /* HP_HASHVAL */) {
        if (!capi_start(hp)) return fail(NTE_BAD_HASH);
        DWORD sz = capi_hash_size(hp);
        if (sz && !tt_mem_readable(pbData, sz)) return fail(ERROR_INVALID_PARAMETER);
    }
    return tt_CryptSetHashParam(hHash, dwParam, pbData, dwFlags);
}
static WINAPI TT_NOSP BOOL tt_CPSetHashParam(ULONG_PTR hProv, ULONG_PTR hHash, DWORD dwParam, const BYTE *pbData, DWORD dwFlags)
{
    if (dwFlags) return fail(NTE_BAD_FLAGS);
    auto p = cp_prov(hProv);
    if (!p) return FALSE;
    auto h = cp_hash(p.get(), hHash);
    if (!h) return FALSE;
    if (!pbData) return fail(ERROR_INVALID_PARAMETER);
    return cp_set_hash_param_ms(hHash, h.get(), dwParam, pbData, dwFlags);
}
static WINAPI TT_NOSP BOOL tt_CPSignHash(ULONG_PTR hProv, ULONG_PTR hHash, DWORD dwKeySpec, const WCHAR *sDescription, DWORD dwFlags, BYTE *pbSignature, DWORD *pdwSigLen)
{
    if (dwFlags & ~(1u | 8u)) return fail(NTE_BAD_FLAGS);
    auto p = cp_prov(hProv);
    if (!p) return FALSE;
    auto h = cp_hash(p.get(), hHash);
    if (!h) return FALSE;
    if (!capi_probe_writable_ptr(pdwSigLen, sizeof(DWORD))) return fail(ERROR_INVALID_PARAMETER);
    return tt_CryptSignHashW(hHash, dwKeySpec, sDescription, dwFlags, pbSignature, pdwSigLen);
}
static WINAPI TT_NOSP BOOL tt_CPVerifySignature(ULONG_PTR hProv, ULONG_PTR hHash, const BYTE *pbSignature, DWORD dwSigLen, ULONG_PTR hPubKey, const WCHAR *sDescription, DWORD dwFlags)
{
    if (dwFlags & ~(1u | 8u)) return fail(NTE_BAD_FLAGS);
    auto p = cp_prov(hProv);
    if (!p) return FALSE;
    auto h = cp_hash(p.get(), hHash);
    if (!h) return FALSE;
    auto k = cp_key(p.get(), hPubKey);
    if (!k) return FALSE;
    if (dwSigLen > 0 && (!pbSignature || !capi_mem_readable_ms(pbSignature, dwSigLen))) return fail(ERROR_INVALID_PARAMETER);
    return tt_CryptVerifySignatureW(hHash, pbSignature, dwSigLen, hPubKey, sDescription, dwFlags);
}
static WINAPI HRESULT tt_csp_DllRegisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_csp_DllUnregisterServer(void) { return S_OK; }

/* ---- cryptsp (advapi32 forwards) SystemFunction006-035: the LM/NT one-way functions, the DES block helpers
 * used by SAM/LSA/NTLM (7-byte DES keys, two blocks with a 14-byte key), MD4 of 16 bytes, RC4 on a
 * `struct ustring` and the 16-byte comparison. DES and MD4 come from OpenSSL's legacy provider; when it is
 * unavailable the calls fail with STATUS_UNSUCCESSFUL instead of producing wrong output. Bad guest pointers
 * fail the same way (Windows would fault). Key material on our stack is wiped with explicit_bzero. */
namespace {
struct sf_ustring { DWORD Length; DWORD MaximumLength; BYTE *Buffer; };   /* advapi32's private `struct ustring` */

/* 56 key bits in 7 bytes -> an 8-byte DES key (parity bits left 0: DES ignores them) */
void sf_des_key56(const BYTE *s, BYTE k[8])
{
    k[0] = (BYTE)(s[0] >> 1);
    k[1] = (BYTE)(((s[0] & 0x01) << 6) | (s[1] >> 2));
    k[2] = (BYTE)(((s[1] & 0x03) << 5) | (s[2] >> 3));
    k[3] = (BYTE)(((s[2] & 0x07) << 4) | (s[3] >> 4));
    k[4] = (BYTE)(((s[3] & 0x0f) << 3) | (s[4] >> 5));
    k[5] = (BYTE)(((s[4] & 0x1f) << 2) | (s[5] >> 6));
    k[6] = (BYTE)(((s[5] & 0x3f) << 1) | (s[6] >> 7));
    k[7] = (BYTE)(s[6] & 0x7f);
    for (int i = 0; i < 8; i++) k[i] = (BYTE)(k[i] << 1);
}

static pthread_once_t sf_des_once = PTHREAD_ONCE_INIT;
static EVP_CIPHER *sf_des_cached = nullptr;
static bool sf_des_ready = false;
static void sf_des_init(void)
{
    sf_des_cached = cr::cipher_fetch("DES-ECB");
    __atomic_store_n(&sf_des_ready, true, __ATOMIC_RELEASE);
}
[[gnu::noinline, gnu::cold]] static WINAPI EVP_CIPHER *sf_des_get_slow(void)
{
    pthread_once(&sf_des_once, sf_des_init);
    return sf_des_cached;
}
static inline EVP_CIPHER *sf_des_get(void)
{
    return __builtin_expect(__atomic_load_n(&sf_des_ready, __ATOMIC_ACQUIRE), 1) ? sf_des_cached : sf_des_get_slow();
}

static pthread_once_t sf_md4_once = PTHREAD_ONCE_INIT;
static EVP_MD *sf_md4_cached = nullptr;
static bool sf_md4_ready = false;
static void sf_md4_init(void)
{
    sf_md4_cached = cr::md_fetch("MD4");
    __atomic_store_n(&sf_md4_ready, true, __ATOMIC_RELEASE);
}
[[gnu::noinline, gnu::cold]] static WINAPI EVP_MD *sf_md4_get_slow(void)
{
    pthread_once(&sf_md4_once, sf_md4_init);
    return sf_md4_cached;
}
static inline EVP_MD *sf_md4_get(void)
{
    return __builtin_expect(__atomic_load_n(&sf_md4_ready, __ATOMIC_ACQUIRE), 1) ? sf_md4_cached : sf_md4_get_slow();
}

/* one DES-ECB block; in and out may alias */
bool sf_des_block(const BYTE *key7, const BYTE *in, BYTE *out, bool enc)
{
    EVP_CIPHER *des = sf_des_get();
    if (!des) return false;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    BYTE k[8], src[8], dst[16];
    sf_des_key56(key7, k);
    memcpy(src, in, 8);
    int ol = 0;
    bool ok = EVP_CipherInit_ex2(ctx, des, k, nullptr, enc ? 1 : 0, nullptr) == 1 && EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
              EVP_CipherUpdate(ctx, dst, &ol, src, 8) == 1 && ol == 8;
    if (ok) memcpy(out, dst, 8);
    else ERR_clear_error();
    EVP_CIPHER_CTX_free(ctx);
    explicit_bzero(k, sizeof k);
    explicit_bzero(src, sizeof src);
    explicit_bzero(dst, sizeof dst);
    return ok;
}

bool sf_md4(const void *data, size_t n, BYTE out[16])
{
    EVP_MD *md4 = sf_md4_get();
    unsigned int len = 0;
    if (md4 && EVP_Digest(data, n, out, &len, md4, nullptr) == 1 && len == 16) return true;
    ERR_clear_error();
    return false;
}

bool sf_rd(const void *p, size_t n) { return p && tt_mem_readable(p, n); }
bool sf_wr(void *p, size_t n) { return p && tt_mem_writable(p, n); }

/* two DES blocks (16 bytes) with a 14-byte key: block 0 with key[0..6], block 1 with key[7..13] */
static WINAPI __attribute__((noinline)) NTSTATUS_ sf_des2(const BYTE *in, const BYTE *key14, BYTE *out, bool enc)
{
    BYTE key[14], buf[16];
    if (!in || !key14 || !out || !tt_peek_copy(key, key14, sizeof key) || !tt_peek_copy(buf, in, sizeof buf)) {
        explicit_bzero(key, sizeof key);
        explicit_bzero(buf, sizeof buf);
        return ST_UNSUCCESSFUL;
    }
    bool ok = sf_des_block(key, buf, buf, enc) && sf_des_block(key + 7, buf + 8, buf + 8, enc);
    if (ok && !tt_poke_copy(out, buf, sizeof buf)) ok = false;
    explicit_bzero(key, sizeof key);
    explicit_bzero(buf, sizeof buf);
    return ok ? ST_OK : ST_UNSUCCESSFUL;
}

/* SystemFunction024/025: the 32-bit key repeated to 16 bytes, then as sf_des2 */
static WINAPI __attribute__((noinline)) NTSTATUS_ sf_des2_key32(const BYTE *in, const BYTE *key4, BYTE *out, bool enc)
{
    BYTE k4[4], key[16];
    if (!key4 || !tt_peek_copy(k4, key4, sizeof k4)) return ST_UNSUCCESSFUL;
    for (int i = 0; i < 16; i += 4) memcpy(key + i, k4, 4);
    explicit_bzero(k4, sizeof k4);
    NTSTATUS_ st = sf_des2(in, key, out, enc);
    explicit_bzero(key, sizeof key);
    return st;
}
} // namespace

/* ---- cryptbase.dll: SystemFunction001-005 (DES-ECB single-block and length-prefixed ustring helpers)
 * and SystemFunction040/041 (RtlEncryptMemory/RtlDecryptMemory: in-place AES-256-CBC, 3DES-CBC for lengths not a
 * multiple of 16; random per-process key for SAME_PROCESS, DPAPI-derived keys for CROSS_PROCESS / SAME_LOGON /
 * FOR_SYSTEM — see mem_crypt_run). */
static WINAPI NTSTATUS_ tt_SystemFunction001(const BYTE *data, const BYTE *key, BYTE *output)
{
    if (!sf_rd(data, 8) || !sf_rd(key, 7) || !sf_wr(output, 8)) return ST_UNSUCCESSFUL;
    BYTE k[7], in[8], out[8];
    bool ok = tt_peek_copy(k, key, sizeof k) && tt_peek_copy(in, data, sizeof in) &&
              sf_des_block(k, in, out, true) && tt_poke_copy(output, out, sizeof out);
    explicit_bzero(k, sizeof k);
    explicit_bzero(in, sizeof in);
    explicit_bzero(out, sizeof out);
    return ok ? ST_OK : ST_UNSUCCESSFUL;
}

static WINAPI NTSTATUS_ tt_SystemFunction002(const BYTE *data, const BYTE *key, BYTE *output)
{
    if (!sf_rd(data, 8) || !sf_rd(key, 7) || !sf_wr(output, 8)) return ST_UNSUCCESSFUL;
    BYTE k[7], in[8], out[8];
    bool ok = tt_peek_copy(k, key, sizeof k) && tt_peek_copy(in, data, sizeof in) &&
              sf_des_block(k, in, out, false) && tt_poke_copy(output, out, sizeof out);
    explicit_bzero(k, sizeof k);
    explicit_bzero(in, sizeof in);
    explicit_bzero(out, sizeof out);
    return ok ? ST_OK : ST_UNSUCCESSFUL;
}

static WINAPI NTSTATUS_ tt_SystemFunction003(const BYTE *key, BYTE *output)
{
    if (!sf_rd(key, 7) || !sf_wr(output, 8)) return ST_UNSUCCESSFUL;
    static const BYTE magic[8] = { 'K', 'G', 'S', '!', '@', '#', '$', '%' };
    BYTE k[7], out[8];
    bool ok = tt_peek_copy(k, key, sizeof k) && sf_des_block(k, magic, out, true) &&
              tt_poke_copy(output, out, sizeof out);
    explicit_bzero(k, sizeof k);
    explicit_bzero(out, sizeof out);
    return ok ? ST_OK : ST_UNSUCCESSFUL;
}

static WINAPI NTSTATUS_ tt_SystemFunction004(const sf_ustring *in, const sf_ustring *key, sf_ustring *out)
{
    constexpr NTSTATUS_ ST_INVALID_PARAM_2 = (NTSTATUS_)0xC00000F0;
    sf_ustring in_s{}, key_s{}, out_s{};
    if (!sf_rd(in, sizeof in_s) || !tt_peek_copy(&in_s, in, sizeof in_s) ||
        !sf_rd(key, sizeof key_s) || !tt_peek_copy(&key_s, key, sizeof key_s) ||
        !sf_wr(out, sizeof out_s) || !tt_peek_copy(&out_s, out, sizeof out_s))
        return ST_UNSUCCESSFUL;
    DWORD kn = key_s.Length;
    if (!kn) return ST_INVALID_PARAM_2;
    DWORD kl = kn < 7 ? kn : 7;
    if (!sf_rd(key_s.Buffer, kl)) return ST_UNSUCCESSFUL;
    DWORD in_len = in_s.Length;
    if (in_len && !sf_rd(in_s.Buffer, in_len)) return ST_UNSUCCESSFUL;
    DWORD crypt_len = 0, total = 0;
    if (in_len > 0xFFFFFFF0u) return ST_BUFFER_TOO_SMALL;
    crypt_len = (in_len + 7u) & ~7u;
    if (!tt::checked_add(crypt_len, 8u, &total)) return ST_BUFFER_TOO_SMALL;
    if (out_s.MaximumLength < total) return ST_BUFFER_TOO_SMALL;
    if (!sf_wr(out_s.Buffer, total)) return ST_UNSUCCESSFUL;

    BYTE k[7] = {}, blk[8] = {}, enc[8] = {};
    if (!tt_peek_copy(k, key_s.Buffer, kl)) {
        explicit_bzero(k, sizeof k);
        return ST_UNSUCCESSFUL;
    }
    /* Stage output when in/out overlap so writing the 8-byte header cannot clobber plaintext block 0 */
    uintptr_t in_a = (uintptr_t)in_s.Buffer, out_a = (uintptr_t)out_s.Buffer;
    bool overlap = in_len && (in_a <= out_a ? (out_a - in_a) < in_len : (in_a - out_a) < total);
    BYTE *staged = overlap ? (BYTE *)malloc(total) : nullptr;
    if (overlap && !staged) {
        explicit_bzero(k, sizeof k);
        return ST_NO_MEMORY;
    }
    /* Header block: little-endian { in_len, version=1 } */
    memcpy(blk, &in_len, 4);
    DWORD ver = 1;
    memcpy(blk + 4, &ver, 4);
    bool ok = sf_des_block(k, blk, enc, true);
    if (ok) {
        if (staged) memcpy(staged, enc, 8);
        else ok = tt_poke_copy(out_s.Buffer, enc, 8);
    }
    for (DWORD ofs = 0; ok && ofs < crypt_len; ofs += 8) {
        memset(blk, 0, sizeof blk);
        DWORD rem = in_len > ofs ? in_len - ofs : 0;
        if (rem > 8) rem = 8;
        if (rem && !tt_peek_copy(blk, in_s.Buffer + ofs, rem)) { ok = false; break; }
        ok = sf_des_block(k, blk, enc, true);
        if (ok) {
            if (staged) memcpy(staged + 8 + ofs, enc, 8);
            else ok = tt_poke_copy(out_s.Buffer + 8 + ofs, enc, 8);
        }
    }
    if (staged) {
        if (ok) ok = tt_poke_copy(out_s.Buffer, staged, total);
        explicit_bzero(staged, total);
        free(staged);
    }
    explicit_bzero(k, sizeof k);
    explicit_bzero(blk, sizeof blk);
    explicit_bzero(enc, sizeof enc);
    if (!ok || !tt_poke(&out->Length, total)) return ST_UNSUCCESSFUL;
    return ST_OK;
}

static WINAPI NTSTATUS_ tt_SystemFunction005(const sf_ustring *in, const sf_ustring *key, sf_ustring *out)
{
    constexpr NTSTATUS_ ST_INVALID_PARAM_1 = (NTSTATUS_)0xC00000EF;
    constexpr NTSTATUS_ ST_INVALID_PARAM_2 = (NTSTATUS_)0xC00000F0;
    constexpr NTSTATUS_ ST_UNKNOWN_REVISION = (NTSTATUS_)0xC0000058;
    sf_ustring in_s{}, key_s{}, out_s{};
    if (!sf_rd(in, sizeof in_s) || !tt_peek_copy(&in_s, in, sizeof in_s) ||
        !sf_rd(key, sizeof key_s) || !tt_peek_copy(&key_s, key, sizeof key_s) ||
        !sf_wr(out, sizeof out_s) || !tt_peek_copy(&out_s, out, sizeof out_s))
        return ST_UNSUCCESSFUL;
    DWORD kn = key_s.Length;
    if (!kn) return ST_INVALID_PARAM_2;
    DWORD kl = kn < 7 ? kn : 7;
    if (!sf_rd(key_s.Buffer, kl)) return ST_UNSUCCESSFUL;
    if (in_s.Length < 8) return ST_INVALID_PARAM_1;
    if (!sf_rd(in_s.Buffer, 8)) return ST_UNSUCCESSFUL;

    BYTE k[7] = {}, hdr_in[8] = {}, hdr[8] = {}, cblk[8] = {}, dec[8] = {};
    if (!tt_peek_copy(k, key_s.Buffer, kl) || !tt_peek_copy(hdr_in, in_s.Buffer, 8) ||
        !sf_des_block(k, hdr_in, hdr, false)) {
        explicit_bzero(k, sizeof k);
        explicit_bzero(hdr_in, sizeof hdr_in);
        explicit_bzero(hdr, sizeof hdr);
        return ST_UNSUCCESSFUL;
    }
    explicit_bzero(hdr_in, sizeof hdr_in);
    DWORD orig_len = 0, ver = 0;
    memcpy(&orig_len, hdr, 4);
    memcpy(&ver, hdr + 4, 4);
    explicit_bzero(hdr, sizeof hdr);
    if (ver != 1) {
        explicit_bzero(k, sizeof k);
        return ST_UNKNOWN_REVISION;
    }
    if (orig_len > out_s.MaximumLength) {
        explicit_bzero(k, sizeof k);
        return ST_BUFFER_TOO_SMALL;
    }
    if (orig_len > 0xFFFFFFF0u) {
        explicit_bzero(k, sizeof k);
        return ST_UNSUCCESSFUL;
    }
    DWORD crypt_len = (orig_len + 7u) & ~7u;
    DWORD need_in = 0;
    if (!tt::checked_add(crypt_len, 8u, &need_in) || in_s.Length < need_in ||
        !sf_rd(in_s.Buffer, need_in) || (orig_len && !sf_wr(out_s.Buffer, orig_len))) {
        explicit_bzero(k, sizeof k);
        return ST_UNSUCCESSFUL;
    }
    bool ok = true;
    for (DWORD ofs = 0; ok && ofs < orig_len; ofs += 8) {
        if (!tt_peek_copy(cblk, in_s.Buffer + 8 + ofs, 8)) { ok = false; break; }
        ok = sf_des_block(k, cblk, dec, false);
        if (ok) {
            DWORD take = orig_len - ofs;
            if (take > 8) take = 8;
            ok = tt_poke_copy(out_s.Buffer + ofs, dec, take);
        }
    }
    explicit_bzero(k, sizeof k);
    explicit_bzero(cblk, sizeof cblk);
    explicit_bzero(dec, sizeof dec);
    if (!ok || !tt_poke(&out->Length, orig_len)) return ST_UNSUCCESSFUL;
    return ST_OK;
}

bool tt_dpapi_key(unsigned char key[32], bool reload);   /* crypt_msg.cpp: the prefix's 0600 per-user DPAPI key */

/* RtlEncryptMemory/RtlDecryptMemory: a block mode (equal blocks may show, never the XOR of two plaintexts), AES-256-CBC
 * when the length is a multiple of 16, else 3DES-CBC for the API's 8-byte granularity. SAME_PROCESS keys are random per
 * process; CROSS_PROCESS, SAME_LOGON and FOR_SYSTEM come from the DPAPI key, as CryptProtectMemory's do. */
namespace {
struct mem_crypt_key {
    BYTE key[32];
    BYTE des[24];
    BYTE iv[16];
};

bool mem_crypt_subkeys(mem_crypt_key &k)
{
    BYTE h[32]; unsigned l = 32;
    bool ok = HMAC(EVP_sha256(), k.key, 32, (const unsigned char *)"3des", 4, h, &l) != nullptr;
    if (ok) memcpy(k.des, h, sizeof k.des);
    ok = ok && HMAC(EVP_sha256(), k.key, 32, (const unsigned char *)"iv", 2, h, &l) != nullptr;
    if (ok) memcpy(k.iv, h, sizeof k.iv);
    OPENSSL_cleanse(h, sizeof h);
    return ok;
}

struct TlsCipherCtx {
    EVP_CIPHER_CTX *ctx = nullptr;
    ~TlsCipherCtx() {
        EVP_CIPHER_CTX *c = ctx;
        ctx = nullptr;
        if (c) EVP_CIPHER_CTX_free(c);
    }
};
thread_local TlsCipherCtx g_tls_cipher_ctx;

EVP_CIPHER_CTX *tls_cipher_ctx_get()
{
    EVP_CIPHER_CTX *c = g_tls_cipher_ctx.ctx;
    if (!c) {
        c = EVP_CIPHER_CTX_new();
        if (!c) { ERR_clear_error(); return nullptr; }
        g_tls_cipher_ctx.ctx = c;
    }
    return c;
}

void tls_cipher_ctx_drop()
{
    EVP_CIPHER_CTX *c = g_tls_cipher_ctx.ctx;
    g_tls_cipher_ctx.ctx = nullptr;
    if (c) EVP_CIPHER_CTX_free(c);
    ERR_clear_error();
}

struct mem_crypt_slot {
    std::atomic<uint8_t> ready{0};
    mem_crypt_key k{};
};
mem_crypt_slot mem_crypt_keys[4];
pthread_mutex_t mem_crypt_keys_mu = PTHREAD_MUTEX_INITIALIZER;
std::atomic<EVP_CIPHER *> mem_crypt_des3_ptr{nullptr};
pthread_mutex_t mem_crypt_des3_mu = PTHREAD_MUTEX_INITIALIZER;

__attribute__((noinline, cold)) EVP_CIPHER *mem_crypt_des3_init_cold()
{
    tt::SysvScopedLock lk(mem_crypt_des3_mu);
    EVP_CIPHER *c = mem_crypt_des3_ptr.load(std::memory_order_relaxed);
    if (!c) {
        /* 3DES-CBC is in OpenSSL's default provider; cipher_fetch falls back to the legacy one should that change */
        c = cr::cipher_fetch("DES-EDE3-CBC");
        if (c) mem_crypt_des3_ptr.store(c, std::memory_order_release);
    }
    return c;
}

__attribute__((noinline, cold)) const mem_crypt_key *mem_crypt_scope_key_init_cold(unsigned slot)
{
    tt::SysvScopedLock lk(mem_crypt_keys_mu);
    mem_crypt_slot &s = mem_crypt_keys[slot];
    if (s.ready.load(std::memory_order_relaxed)) return &s.k;
    mem_crypt_key tmp{};
    bool ok = false;
    if (slot == 0) {
        ok = (tt_getrandom_full(tmp.key, sizeof tmp.key, 0) || RAND_bytes(tmp.key, (int)sizeof tmp.key) == 1) &&
             mem_crypt_subkeys(tmp);
    } else {
        unsigned char base[32]; unsigned l = 32;
        if (tt_dpapi_key(base, false)) {
            static const char *const labels[3] = {
                "RtlEncryptMemory cross-process",
                "RtlEncryptMemory same-logon",
                "RtlEncryptMemory for-system",
            };
            const char *label = labels[slot - 1];
            ok = HMAC(EVP_sha256(), base, 32, (const unsigned char *)label, strlen(label), tmp.key, &l) != nullptr &&
                 l == 32 && mem_crypt_subkeys(tmp);
            OPENSSL_cleanse(base, sizeof base);
        }
    }
    if (!ok) {
        OPENSSL_cleanse(&tmp, sizeof tmp);
        ERR_clear_error();
        return nullptr;
    }
    s.k = tmp;
    OPENSSL_cleanse(&tmp, sizeof tmp);
    s.ready.store(1, std::memory_order_release);
    return &s.k;
}

const mem_crypt_key *mem_crypt_scope_key(ULONG flags)
{
    unsigned slot = flags == 0 ? 0u : flags == 1 ? 1u : flags == 2 ? 2u : 3u;
    mem_crypt_slot &s = mem_crypt_keys[slot];
    if (__builtin_expect(s.ready.load(std::memory_order_acquire) != 0, 1)) return &s.k;
    return mem_crypt_scope_key_init_cold(slot);
}

static WINAPI __attribute__((noinline)) NTSTATUS_ mem_crypt_run(void *memory, ULONG length, ULONG flags, bool enc)
{
    constexpr NTSTATUS_ ST_ACCESS_VIOLATION_ = (NTSTATUS_)0xC0000005, ST_ACCESS_DENIED_ = (NTSTATUS_)0xC0000022;
    if (flags != 0 && flags != 1 && flags != 2 && flags != 4) return ST_INVALID_PARAMETER;
    if (!length || (length & 7u) != 0) return ST_INVALID_PARAMETER;   /* nothing to encrypt: Win11 26100 STATUS_INVALID_PARAMETER */
    if (!memory || !tt_mem_writable(memory, length)) return ST_ACCESS_VIOLATION_;

    bool aes = (length & 15u) == 0;
    const EVP_CIPHER *cipher = EVP_aes_256_cbc();
    if (!aes) {
        EVP_CIPHER *des3 = mem_crypt_des3_ptr.load(std::memory_order_acquire);
        if (__builtin_expect(!des3, 0)) des3 = mem_crypt_des3_init_cold();
        if (!des3) return ST_UNSUCCESSFUL;
        cipher = des3;
    }
    const mem_crypt_key *k = mem_crypt_scope_key(flags);
    if (!k) return ST_ACCESS_DENIED_;
    EVP_CIPHER_CTX *ctx = tls_cipher_ctx_get();
    if (!ctx) return ST_NO_MEMORY;
    bool ok = EVP_CipherInit_ex2(ctx, cipher, aes ? k->key : k->des, k->iv, enc ? 1 : 0, nullptr) == 1 &&
              EVP_CIPHER_CTX_set_padding(ctx, 0) == 1;
    BYTE *p = (BYTE *)memory;
    BYTE buf[2048];   /* a multiple of both block sizes: CBC chains across chunks */
    ULONG off = 0;
    size_t high_water = 0;
    while (ok && off < length) {
        ULONG chunk = length - off;
        if (chunk > sizeof buf) chunk = (ULONG)sizeof buf;
        if ((size_t)chunk > high_water) high_water = (size_t)chunk;
        int outl = 0;
        ok = EVP_CipherUpdate(ctx, buf, &outl, p + off, (int)chunk) == 1 && (ULONG)outl == chunk;
        if (ok) memcpy(p + off, buf, chunk);
        off += chunk;
    }
    if (high_water) explicit_bzero(buf, high_water);
    if (!ok) { tls_cipher_ctx_drop(); return ST_UNSUCCESSFUL; }
    return ST_OK;
}
} // namespace

/* CryptProtectMemory/CryptUnprotectMemory (crypt_msg.cpp) are these: each undoes the other's work (Win11 26100) */
NTSTATUS_ tt_rtl_mem_crypt(void *memory, ULONG length, ULONG flags, bool enc) { return mem_crypt_run(memory, length, flags, enc); }

static WINAPI TT_NOSP NTSTATUS_ tt_SystemFunction040(void *memory, ULONG length, ULONG flags)
{
    return mem_crypt_run(memory, length, flags, true);
}

static WINAPI TT_NOSP NTSTATUS_ tt_SystemFunction041(void *memory, ULONG length, ULONG flags)
{
    return mem_crypt_run(memory, length, flags, false);
}

/* LM one-way function: the (already upper-cased OEM) password, at most 14 characters, NUL-padded, split into
 * two DES keys that each encrypt "KGS!@#$%" */
static WINAPI NTSTATUS_ tt_SystemFunction006(const char *password, BYTE *hash)
{
    size_t len = 0;
    if (!tt_safe_strnlen(password, 1, 14, &len) || !sf_wr(hash, 16)) return ST_UNSUCCESSFUL;
    static const BYTE magic[8] = { 'K', 'G', 'S', '!', '@', '#', '$', '%' };
    BYTE pwd[14] = {}, out[16];
    bool ok = (!len || tt_peek_copy(pwd, password, len)) &&
              sf_des_block(pwd, magic, out, true) && sf_des_block(pwd + 7, magic, out + 8, true) &&
              tt_poke_copy(hash, out, sizeof out);
    explicit_bzero(pwd, sizeof pwd);
    explicit_bzero(out, sizeof out);
    return ok ? ST_OK : ST_UNSUCCESSFUL;
}

/* NT one-way function: MD4 of the UTF-16 password bytes */
static WINAPI NTSTATUS_ tt_SystemFunction007(const UNICODE_STRING *string, BYTE *hash)
{
    UNICODE_STRING us{};
    if (!sf_rd(string, sizeof us) || !sf_wr(hash, 16) || !tt_peek_copy(&us, string, sizeof us))
        return ST_UNSUCCESSFUL;
    USHORT n = us.Length;
    if (n && !sf_rd(us.Buffer, n)) return ST_UNSUCCESSFUL;
    BYTE sbo[256];
    tt::TryBuf dyn;
    BYTE *staged = sbo;
    if (n > sizeof sbo) {
        if (!dyn.resize(n)) return ST_NO_MEMORY;
        staged = dyn.bytes();
    }
    BYTE out[16];
    bool ok = (!n || tt_peek_copy(staged, us.Buffer, n)) &&
              sf_md4(n ? (const void *)staged : (const void *)"", n, out) &&
              tt_poke_copy(hash, out, sizeof out);
    if (n) explicit_bzero(staged, n);
    explicit_bzero(out, sizeof out);
    return ok ? ST_OK : ST_UNSUCCESSFUL;
}

/* SystemFunction008/009: the NTLMv1/LM challenge response, 3 DES blocks of the challenge keyed by the 16-byte
 * hash zero-padded to 21 bytes */
static WINAPI NTSTATUS_ tt_SystemFunction008(const BYTE *challenge, const BYTE *hash, BYTE *response)
{
    if (!sf_rd(challenge, 8) || !sf_rd(hash, 16) || !sf_wr(response, 24)) return ST_UNSUCCESSFUL;
    BYTE key[21] = {}, chal[8], out[24];
    bool ok = tt_peek_copy(key, hash, 16) && tt_peek_copy(chal, challenge, 8) &&
              sf_des_block(key, chal, out, true) && sf_des_block(key + 7, chal, out + 8, true) &&
              sf_des_block(key + 14, chal, out + 16, true) &&
              tt_poke_copy(response, out, sizeof out);
    explicit_bzero(key, sizeof key);
    explicit_bzero(chal, sizeof chal);
    explicit_bzero(out, sizeof out);
    return ok ? ST_OK : ST_UNSUCCESSFUL;
}

/* SystemFunction010/011: MD4 of 16 bytes (the first parameter is unused) */
static WINAPI NTSTATUS_ tt_SystemFunction010(void *unknown, const BYTE *data, BYTE *hash)
{
    (void)unknown;
    if (!sf_rd(data, 16) || !sf_wr(hash, 16)) return ST_UNSUCCESSFUL;
    BYTE in[16], out[16];
    bool ok = tt_peek_copy(in, data, sizeof in) && sf_md4(in, sizeof in, out) &&
              tt_poke_copy(hash, out, sizeof out);
    explicit_bzero(in, sizeof in);
    explicit_bzero(out, sizeof out);
    return ok ? ST_OK : ST_UNSUCCESSFUL;
}

/* SystemFunction012/014/016/018/020/022 (encrypt) and 013/015/017/019/021/023 (decrypt) */
static WINAPI TT_NOSP NTSTATUS_ tt_SystemFunction012(const BYTE *in, const BYTE *key, BYTE *out) { return sf_des2(in, key, out, true); }
static WINAPI TT_NOSP NTSTATUS_ tt_SystemFunction013(const BYTE *in, const BYTE *key, BYTE *out) { return sf_des2(in, key, out, false); }
/* SystemFunction024/026 (encrypt) and 025/027 (decrypt) with a 32-bit key */
static WINAPI TT_NOSP NTSTATUS_ tt_SystemFunction024(const BYTE *in, const BYTE *key, BYTE *out) { return sf_des2_key32(in, key, out, true); }
static WINAPI TT_NOSP NTSTATUS_ tt_SystemFunction025(const BYTE *in, const BYTE *key, BYTE *out) { return sf_des2_key32(in, key, out, false); }

/* SystemFunction030/031: are two 16-byte blocks equal (constant time) */
static WINAPI BOOL tt_SystemFunction030(const void *b1, const void *b2)
{
    if (!sf_rd(b1, 16) || !sf_rd(b2, 16)) return FALSE;
    const volatile BYTE *a = (const volatile BYTE *)b1, *b = (const volatile BYTE *)b2;
    BYTE diff = 0;
    for (int i = 0; i < 16; i++) diff |= (BYTE)(a[i] ^ b[i]);
    return diff == 0;
}

/* SystemFunction032/033: RC4 in place over data->Buffer[0..Length) keyed by key->Buffer[0..Length) */
static WINAPI __attribute__((noinline)) NTSTATUS_ sf_rc4_ms(sf_ustring *data, const sf_ustring *key)
{
    if (!sf_rd(data, sizeof *data) || !sf_rd(key, sizeof *key)) return ST_UNSUCCESSFUL;
    DWORD dn = data->Length, kn = key->Length;
    BYTE *dp = data->Buffer;
    const BYTE *kp = key->Buffer;
    if (!kn) return ST_INVALID_PARAMETER;
    if (!sf_rd(kp, kn)) return ST_UNSUCCESSFUL;
    if (dn && !sf_wr(dp, dn)) return ST_UNSUCCESSFUL;
    BYTE s[256];
    for (int i = 0; i < 256; i++) s[i] = (BYTE)i;
    for (unsigned i = 0, j = 0; i < 256; i++) {
        j = (j + s[i] + kp[i % kn]) & 0xff;
        BYTE t = s[i]; s[i] = s[j]; s[j] = t;
    }
    for (DWORD n = 0, i = 0, j = 0; n < dn; n++) {
        i = (i + 1) & 0xff;
        j = (j + s[i]) & 0xff;
        BYTE t = s[i]; s[i] = s[j]; s[j] = t;
        dp[n] ^= s[(s[i] + s[j]) & 0xff];
    }
    explicit_bzero(s, sizeof s);
    return ST_OK;
}
static WINAPI TT_NOSP NTSTATUS_ tt_SystemFunction032(sf_ustring *data, const sf_ustring *key)
{
    if (!data || !key) return ST_UNSUCCESSFUL;
    return sf_rc4_ms(data, key);
}

/* CheckSignatureInFile / SystemFunction035: probe guest path, verify the target exists and is a readable
 * PE image or ASN.1 DER catalog (or a registered system32 builtin CSP module). */
static WINAPI BOOL tt_CheckSignatureInFile(const char *file)
{
    size_t len = 0;
    if (!file || !tt_peek_len(file, &len) || len == 0 || len > (size_t)INT_MAX - 1) {
        tt_set_last_error(87 /* ERROR_INVALID_PARAMETER */);
        return FALSE;
    }
    std::unique_ptr<char[]> snap(new (std::nothrow) char[len + 1]);
    if (!snap) {
        tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */);
        return FALSE;
    }
    if (!tt_peek_copy(snap.get(), file, len)) {
        tt_set_last_error(87 /* ERROR_INVALID_PARAMETER */);
        return FALSE;
    }
    snap[len] = '\0';
    char *u8 = tt_a2u(snap.get(), (int)len, tt_acp);
    if (!u8) {
        tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */);
        return FALSE;
    }
    std::string path(u8);
    free(u8);

    auto check_unix_file = [](const char *upath, bool &found_out) -> bool {
        found_out = false;
        if (!upath) return false;
        struct stat st{};
        int fd = tt_open_regular_ro(upath, &st);
        if (fd < 0) return false;
        found_out = true;
        if (st.st_size < 2) {
            close(fd);
            return false;
        }
        uint8_t hdr[64] = {};
        ssize_t got = tt_pread_some(fd, hdr, sizeof(hdr), 0);
        if (got < 2) {
            close(fd);
            return false;
        }
        /* Valid PE image: MZ header + valid e_lfanew pointing to "PE\0\0" */
        if (hdr[0] == 'M' && hdr[1] == 'Z' && got >= 64) {
            uint32_t lfanew = 0;
            memcpy(&lfanew, hdr + 60, sizeof(lfanew));
            if (lfanew >= 64 && (uint64_t)lfanew + 4 <= (uint64_t)st.st_size) {
                uint8_t sig[4] = {};
                if (tt_pread_all(fd, sig, 4, lfanew) &&
                    sig[0] == 'P' && sig[1] == 'E' && sig[2] == 0 && sig[3] == 0) {
                    close(fd);
                    return true;
                }
            }
        }
        /* Valid ASN.1 DER PKCS#7 ContentInfo catalog: SEQUENCE (0x30) + valid DER length
         * matching file bounds + inner OID tag (0x06) */
        if (hdr[0] == 0x30 && got >= 4) {
            uint64_t content_len = 0;
            size_t hdr_len = 0;
            bool der_ok = false;
            if (hdr[1] < 0x80u) {
                content_len = hdr[1];
                hdr_len = 2;
                der_ok = (content_len >= 2);
            } else if (hdr[1] >= 0x81u && hdr[1] <= 0x84u) {
                size_t nlen = (size_t)(hdr[1] & 0x7Fu);
                if ((size_t)got >= 2 + nlen + 2 && hdr[2] != 0) {
                    for (size_t k = 0; k < nlen; k++)
                        content_len = (content_len << 8) | hdr[2 + k];
                    hdr_len = 2 + nlen;
                    der_ok = (content_len >= 0x80u);
                }
            }
            if (der_ok && hdr_len < (size_t)got && hdr[hdr_len] == 0x06 /* ASN.1 OID */ &&
                hdr_len + content_len <= (uint64_t)st.st_size) {
                close(fd);
                return true;
            }
        }
        close(fd);
        return false;
    };

    bool found = false;
    char *up = tt_win_to_unix(path.c_str());
    bool ok = check_unix_file(up, found);
    free(up);
    if (!found && path.find('\\') == std::string::npos && path.find('/') == std::string::npos) {
        std::string sys = "C:\\windows\\system32\\" + path;
        char *usp = tt_win_to_unix(sys.c_str());
        ok = check_unix_file(usp, found);
        free(usp);
    }
    if (!found) {
        /* System32/SysWOW64 builtin DLLs (e.g. C:\windows\system32\rsaenh.dll) pass even before stub writeout */
        std::string low = path;
        for (char &c : low) {
            if (c == '/') c = '\\';
            else if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
        }
        std::string base;
        if (low.rfind("c:\\windows\\system32\\", 0) == 0) base = low.substr(20);
        else if (low.rfind("c:\\windows\\syswow64\\", 0) == 0) base = low.substr(20);
        else if (low.find('\\') == std::string::npos) base = low;
        if (!base.empty() && base.find('\\') == std::string::npos) {
            std::string stem = base;
            if (stem.size() > 4 && stem.substr(stem.size() - 4) == ".dll")
                stem.resize(stem.size() - 4);
            if (tt_builtin_lookup(stem.c_str(), "CPAcquireContext") ||
                tt_builtin_lookup(stem.c_str(), "DllRegisterServer") ||
                tt_builtin_lookup(stem.c_str(), "CryptAcquireContextW")) {
                tt_set_last_error(0);
                return TRUE;
            }
        }
        tt_set_last_error(2 /* ERROR_FILE_NOT_FOUND */);
        return FALSE;
    }
    if (!ok) {
        tt_set_last_error(13 /* ERROR_INVALID_DATA */);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

#include "crypto_ncrypt.inc"
#include "crypto_ssl.inc"

/* ---- Windows 10+ Multi-Hash & Windows 24H2 ML-KEM (Encapsulate/Decapsulate) ---- */
namespace {
enum { BCRYPT_OPERATION_TYPE_HASH_ = 1u };
enum { BCRYPT_HASH_OPERATION_HASH_DATA_ = 1u, BCRYPT_HASH_OPERATION_FINISH_HASH_ = 2u };
struct BCRYPT_MULTI_HASH_OPERATION_ {
    ULONG iHash;
    ULONG hashOperation;
    BYTE *pbBuffer;
    ULONG cbBuffer;
};
struct cng_multihash {
    ULONG hash_len = 0;
    std::vector<void *> hashes;
    ~cng_multihash() {
        for (void *h : hashes) if (h) tt_BCryptDestroyHash(h);
    }
};
struct MultiHashTable {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::atomic<uintptr_t> seq{0x1000u};
    std::unordered_map<void *, std::shared_ptr<cng_multihash>> map;
};
alignas(MultiHashTable) unsigned char mh_table_buf[sizeof(MultiHashTable)];
pthread_mutex_t mh_table_init_mu = PTHREAD_MUTEX_INITIALIZER;
std::atomic<MultiHashTable *> mh_table_ptr{nullptr};
static WINAPI __attribute__((noinline, cold)) MultiHashTable *mh_table_init_cold()
{
    tt::ScopedLock lk(mh_table_init_mu);
    MultiHashTable *t = mh_table_ptr.load(std::memory_order_relaxed);
    if (!t) {
        t = new (mh_table_buf) MultiHashTable();
        mh_table_ptr.store(t, std::memory_order_release);
    }
    return t;
}
static inline __attribute__((always_inline)) MultiHashTable &mh_table()
{
    MultiHashTable *t = mh_table_ptr.load(std::memory_order_acquire);
    if (__builtin_expect(!t, 0)) t = mh_table_init_cold();
    return *t;
}
} // namespace

static WINAPI __attribute__((noinline)) NTSTATUS_ bcrypt_create_multihash_ms(void *alg, void **out, ULONG nHashes, BYTE *pbHashObject, ULONG cbHashObject,
                                                                             BYTE *pbSecret, ULONG cbSecret, ULONG dwFlags)
{
    cng_alg *a = alg_get(alg);
    if (!a) return ST_INVALID_HANDLE;
    ref<cng_alg> ag(a);
    if (a->d->cls != CLS_HASH) return ST_NOT_SUPPORTED;
    if (nHashes == 0 || (dwFlags & ~0x20u /* BCRYPT_HASH_REUSABLE_FLAG */)) return ST_INVALID_PARAMETER;
    if (cbHashObject && (!pbHashObject || !tt_mem_writable(pbHashObject, cbHashObject))) return ST_INVALID_PARAMETER;
    if (cbSecret && (!pbSecret || !tt_mem_readable(pbSecret, cbSecret))) return ST_INVALID_PARAMETER;

    auto mh = tt::try_make_shared<cng_multihash>();
    if (!mh || !tt::try_vec_grow(mh->hashes, nHashes)) return ST_NO_MEMORY;
    mh->hash_len = a->d->hash_len;
    for (ULONG i = 0; i < nHashes; i++) {
        void *child = nullptr;
        NTSTATUS_ st = create_hash(a, &child, 0, nullptr, pbSecret, cbSecret, dwFlags);
        if (st != ST_OK) return st;   /* ~cng_multihash destroys all already-created children */
        mh->hashes.push_back(child);
    }
    /* Mint an opaque, non-4-byte-aligned monotonic handle (low bits == 2) so obj_get/obj_destroy
     * reject stale handles without dereferencing and freed handles never alias new allocations. */
    auto &t = mh_table();
    void *handle = (void *)((t.seq.fetch_add(1u, std::memory_order_relaxed) << 2) | 2u);
    bool ok;
    {
        tt::SysvScopedLock lk(t.mu);
        if ((ok = tt::try_hash_insert_probe(t.map))) t.map.emplace(handle, std::move(mh));
    }
    if (!ok) return ST_NO_MEMORY;   /* (mh, and its children, go outside the lock) */
    if (!tt_poke(out, handle)) {
        std::shared_ptr<cng_multihash> drop;   /* (released after lk, outside the lock) */
        tt::SysvScopedLock lk(t.mu);
        auto it = t.map.find(handle);
        if (it != t.map.end()) { drop = std::move(it->second); t.map.erase(it); }
        return ST_INVALID_PARAMETER;
    }
    return ST_OK;
}
static WINAPI TT_NOSP NTSTATUS_ tt_BCryptCreateMultiHash(void *alg, void **out, ULONG nHashes, BYTE *pbHashObject, ULONG cbHashObject,
                                                         BYTE *pbSecret, ULONG cbSecret, ULONG dwFlags)
{
    if (!capi_probe_writable_ptr(out, sizeof(void *))) return ST_INVALID_PARAMETER;
    void *z = nullptr; memcpy(out, &z, sizeof z);
    if (!is_pseudo(alg) && (small_handle(alg) || ((uintptr_t)alg & 3u))) return ST_INVALID_HANDLE;
    return bcrypt_create_multihash_ms(alg, out, nHashes, pbHashObject, cbHashObject, pbSecret, cbSecret, dwFlags);
}

static WINAPI __attribute__((noinline)) NTSTATUS_ bcrypt_process_multi_ops_ms(void *hHash, void *pOperations, ULONG cbOperations)
{
    if (cbOperations > 0 && (!pOperations || !tt_mem_readable(pOperations, cbOperations))) return ST_INVALID_PARAMETER;

    std::shared_ptr<cng_multihash> mh;
    if (MultiHashTable *tp = mh_table_ptr.load(std::memory_order_acquire)) {
        tt::SysvScopedLock lk(tp->mu);
        auto it = tp->map.find(hHash);
        if (it != tp->map.end()) mh = it->second;
    }
    if (!mh) return ST_INVALID_HANDLE;

    const ULONG count = cbOperations / (ULONG)sizeof(BCRYPT_MULTI_HASH_OPERATION_);
    const auto *ops_guest = (const BCRYPT_MULTI_HASH_OPERATION_ *)pOperations;
    BYTE chunk[2048];
    struct WipeChunk { BYTE *p; size_t n; ~WipeChunk() { explicit_bzero(p, n); } } wipe{ chunk, sizeof chunk };
    for (ULONG i = 0; i < count; i++) {
        BCRYPT_MULTI_HASH_OPERATION_ op{};
        if (!tt_peek_copy(&op, ops_guest + i, sizeof op)) return ST_INVALID_PARAMETER;
        if (op.iHash >= mh->hashes.size()) return ST_INVALID_PARAMETER;
        if (op.hashOperation == BCRYPT_HASH_OPERATION_HASH_DATA_) {
            if (!op.cbBuffer) {
                NTSTATUS_ st = tt_BCryptHashData(mh->hashes[op.iHash], nullptr, 0, 0);
                if (st != ST_OK) return st;
                continue;
            }
            if (!op.pbBuffer || !tt_mem_readable(op.pbBuffer, op.cbBuffer)) return ST_INVALID_PARAMETER;
            ULONG off = 0;
            while (off < op.cbBuffer) {
                ULONG take = op.cbBuffer - off;
                if (take > sizeof chunk) take = (ULONG)sizeof chunk;
                if (!tt_peek_copy(chunk, op.pbBuffer + off, take)) return ST_INVALID_PARAMETER;
                NTSTATUS_ st = tt_BCryptHashData(mh->hashes[op.iHash], chunk, take, 0);
                if (st != ST_OK) return st;
                off += take;
            }
        } else if (op.hashOperation == BCRYPT_HASH_OPERATION_FINISH_HASH_) {
            if (!op.pbBuffer || op.cbBuffer != mh->hash_len || op.cbBuffer > sizeof chunk ||
                !tt_mem_writable(op.pbBuffer, op.cbBuffer)) return ST_INVALID_PARAMETER;
            NTSTATUS_ st = tt_BCryptFinishHash(mh->hashes[op.iHash], chunk, op.cbBuffer, 0);
            if (st != ST_OK) return st;
            if (!tt_poke_copy(op.pbBuffer, chunk, op.cbBuffer)) return ST_INVALID_PARAMETER;
        } else {
            return ST_INVALID_PARAMETER;
        }
    }
    return ST_OK;
}
static WINAPI TT_NOSP NTSTATUS_ tt_BCryptProcessMultiOperations(void *hHash, ULONG opType, void *pOperations, ULONG cbOperations, ULONG dwFlags)
{
    if (dwFlags != 0 || opType != BCRYPT_OPERATION_TYPE_HASH_) return ST_INVALID_PARAMETER;
    if (cbOperations % sizeof(BCRYPT_MULTI_HASH_OPERATION_) != 0) return ST_INVALID_PARAMETER;
    if (cbOperations > 0 && !pOperations) return ST_INVALID_PARAMETER;
    return bcrypt_process_multi_ops_ms(hHash, pOperations, cbOperations);
}

static WINAPI __attribute__((noinline, cold)) NTSTATUS_ bcrypt_destroy_multihash_ms(void *h)
{
    std::shared_ptr<cng_multihash> mh;
    if (MultiHashTable *tp = mh_table_ptr.load(std::memory_order_acquire)) {
        tt::SysvScopedLock lk(tp->mu);
        auto it = tp->map.find(h);
        if (it != tp->map.end()) {
            mh = std::move(it->second);
            tp->map.erase(it);
        }
    }
    return mh ? ST_OK : ST_INVALID_HANDLE;
}
static WINAPI __attribute__((noinline)) NTSTATUS_ bcrypt_destroy_hash_ms(void *h)
{
    return tt_BCryptDestroyHash(h);
}
static WINAPI TT_NOSP NTSTATUS_ tt_BCryptDestroyHash_wrap(void *h)
{
    if (__builtin_expect(((uintptr_t)h & 3u) == 2u, 0))
        return bcrypt_destroy_multihash_ms(h);
    if (small_handle(h) || ((uintptr_t)h & 3u)) return ST_INVALID_PARAMETER;
    return bcrypt_destroy_hash_ms(h);
}

static inline __attribute__((always_inline)) bool is_mlkem_id(const WCHAR *id)
{
    static constexpr char kMlkem[7] = { 'm', 'l', '-', 'k', 'e', 'm', '\0' };
    if (!id) return false;
    for (size_t i = 0; i < 7; i++) {
        uint16_t ch = 0;
        if (!tt_peek_u16(id + i, &ch)) return false;
        if (i == 6) return ch == 0;
        if (ch >= 'A' && ch <= 'Z') ch = (uint16_t)(ch | 0x20u);
        if (ch != (uint16_t)(unsigned char)kMlkem[i]) return false;
    }
    return false;
}
static WINAPI __attribute__((noinline, cold)) NTSTATUS_ bcrypt_open_mlkem_ms(void **out, const WCHAR *impl, ULONG flags)
{
    if (!capi_probe_writable_ptr(out, sizeof *out)) return ST_INVALID_PARAMETER;
    if (flags) return ST_INVALID_PARAMETER;
    if (impl) {
        std::u16string imw;
        if (!tt_peek_guest_wstr(impl, imw))
            return (NTSTATUS_)0xC0000225u; /* STATUS_NOT_FOUND */
        std::string imp = wstr8((const WCHAR *)imw.c_str());
        if (!imp.empty() && strcasecmp(imp.c_str(), "Microsoft Primitive Provider") != 0)
            return (NTSTATUS_)0xC0000225u; /* STATUS_NOT_FOUND */
    }
    cng_alg *a = alg_new(&mlkem_alg_desc, 0);
    if (!a) return ST_NO_MEMORY;
    publish(a, MAGIC_ALG);
    *out = a;
    return ST_OK;
}
static WINAPI __attribute__((noinline)) NTSTATUS_ bcrypt_open_alg_ms(void **out, const WCHAR *id, const WCHAR *impl, ULONG flags)
{
    return tt_BCryptOpenAlgorithmProvider(out, id, impl, flags);
}
static WINAPI TT_NOSP NTSTATUS_ tt_BCryptOpenAlgorithmProvider_wrap(void **out, const WCHAR *id, const WCHAR *impl, ULONG flags)
{
    if (__builtin_expect(is_mlkem_id(id), 0))
        return bcrypt_open_mlkem_ms(out, impl, flags);
    return bcrypt_open_alg_ms(out, id, impl, flags);
}

static WINAPI __attribute__((noinline)) NTSTATUS_ bcrypt_encapsulate_ms(void *hKey, BYTE *pbSecretKey, ULONG cbSecretKey, ULONG *pcbSecretKey,
                                                                        BYTE *pbCipherText, ULONG cbCipherText, ULONG *pcbCipherText, ULONG dwFlags)
{
    ref<cng_akey> ak(akey_get(hKey));
    ref<cng_key> sk(ak ? nullptr : key_get(hKey));
    if (!ak && !sk) return ST_INVALID_HANDLE;
    if (dwFlags != 0 || !pcbSecretKey || !capi_probe_writable_ptr(pcbSecretKey, sizeof(ULONG)) ||
        !pcbCipherText || !capi_probe_writable_ptr(pcbCipherText, sizeof(ULONG)))
        return ST_INVALID_PARAMETER;
    if (cbSecretKey && (!pbSecretKey || !tt_mem_writable(pbSecretKey, cbSecretKey))) return ST_INVALID_PARAMETER;
    if (cbCipherText && (!pbCipherText || !tt_mem_writable(pbCipherText, cbCipherText))) return ST_INVALID_PARAMETER;
    if (!ak || ak->kind != AK_MLKEM) return ST_NOT_SUPPORTED;
    if (!ak->finalized || !ak->pk) return ST_INVALID_HANDLE;
    int ps = ak->mlkem_set ? ak->mlkem_set : mlkem_ps_from_pkey(ak->pk);
    ULONG ct_need = mlkem_ct_bytes(ps), ss_need = 32u;
    if (!ct_need) return ST_INTERNAL_ERROR;
    if (!pbSecretKey && !pbCipherText) {
        if (!tt_probe_poke_copy(pcbSecretKey, &ss_need, sizeof ss_need) ||
            !tt_probe_poke_copy(pcbCipherText, &ct_need, sizeof ct_need))
            return ST_INVALID_PARAMETER;
        return ST_OK;
    }
    if (!pbSecretKey || !pbCipherText) return ST_INVALID_PARAMETER;
    if (cbSecretKey < ss_need || cbCipherText < ct_need) {
        if (!tt_probe_poke_copy(pcbSecretKey, &ss_need, sizeof ss_need) ||
            !tt_probe_poke_copy(pcbCipherText, &ct_need, sizeof ct_need))
            return ST_INVALID_PARAMETER;
        return ST_BUFFER_TOO_SMALL;
    }
    if (cbSecretKey > ss_need || cbCipherText > ct_need) return ST_INVALID_BUFFER_SIZE;
    if (!tt_mem_writable(pbSecretKey, ss_need) || !tt_mem_writable(pbCipherText, ct_need)) return ST_INVALID_PARAMETER;

    tt::TryBuf ct, ss;
    if (!ct.resize(ct_need) || !ss.resize(ss_need)) return ST_NO_MEMORY;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, ak->pk, NULL);
    size_t ct_len = ct.size(), ss_len = ss.size();
    bool ok = ctx && EVP_PKEY_encapsulate_init(ctx, NULL) == 1 &&
              EVP_PKEY_encapsulate(ctx, ct.bytes(), &ct_len, ss.bytes(), &ss_len) == 1 &&
              ct_len == ct_need && ss_len == ss_need;
    EVP_PKEY_CTX_free(ctx);
    ERR_clear_error();
    if (!ok) {
        OPENSSL_cleanse(ss.data(), ss.size());
        return ST_INTERNAL_ERROR;
    }
    bool wrote = tt_probe_poke_copy(pbSecretKey, ss.data(), ss_need) &&
                 tt_probe_poke_copy(pbCipherText, ct.data(), ct_need);
    OPENSSL_cleanse(ss.data(), ss.size());
    if (!wrote || !tt_probe_poke_copy(pcbSecretKey, &ss_need, sizeof ss_need) ||
        !tt_probe_poke_copy(pcbCipherText, &ct_need, sizeof ct_need))
        return ST_INVALID_PARAMETER;
    return ST_OK;
}
static WINAPI TT_NOSP NTSTATUS_ tt_BCryptEncapsulate(void *hKey, BYTE *pbSecretKey, ULONG cbSecretKey, ULONG *pcbSecretKey,
                                                     BYTE *pbCipherText, ULONG cbCipherText, ULONG *pcbCipherText, ULONG dwFlags)
{
    ULONG zero = 0;
    if (pcbSecretKey && capi_probe_writable_ptr(pcbSecretKey, sizeof(ULONG))) (void)tt_probe_poke_copy(pcbSecretKey, &zero, sizeof zero);
    if (pcbCipherText && capi_probe_writable_ptr(pcbCipherText, sizeof(ULONG))) (void)tt_probe_poke_copy(pcbCipherText, &zero, sizeof zero);
    if (small_handle(hKey) || ((uintptr_t)hKey & 3u)) return ST_INVALID_HANDLE;
    return bcrypt_encapsulate_ms(hKey, pbSecretKey, cbSecretKey, pcbSecretKey, pbCipherText, cbCipherText, pcbCipherText, dwFlags);
}

static WINAPI __attribute__((noinline)) NTSTATUS_ bcrypt_decapsulate_ms(void *hKey, BYTE *pbCipherText, ULONG cbCipherText,
                                                                        BYTE *pbSecretKey, ULONG cbSecretKey, ULONG *pcbSecretKey, ULONG dwFlags)
{
    ref<cng_akey> ak(akey_get(hKey));
    ref<cng_key> sk(ak ? nullptr : key_get(hKey));
    if (!ak && !sk) return ST_INVALID_HANDLE;
    if (dwFlags != 0 || !pcbSecretKey || !capi_probe_writable_ptr(pcbSecretKey, sizeof(ULONG))) return ST_INVALID_PARAMETER;
    if (cbCipherText && (!pbCipherText || !tt_mem_readable(pbCipherText, cbCipherText))) return ST_INVALID_PARAMETER;
    if (cbSecretKey && (!pbSecretKey || !tt_mem_writable(pbSecretKey, cbSecretKey))) return ST_INVALID_PARAMETER;
    if (!ak || ak->kind != AK_MLKEM) return ST_NOT_SUPPORTED;
    if (!ak->finalized || !ak->pk) return ST_INVALID_HANDLE;
    if (!ak->priv) return ST_INVALID_PARAMETER;
    int ps = ak->mlkem_set ? ak->mlkem_set : mlkem_ps_from_pkey(ak->pk);
    ULONG ct_need = mlkem_ct_bytes(ps), ss_need = 32u;
    if (!ct_need) return ST_INTERNAL_ERROR;
    if (!pbSecretKey) {
        return tt_probe_poke_copy(pcbSecretKey, &ss_need, sizeof ss_need) ? ST_OK : ST_INVALID_PARAMETER;
    }
    if (!pbCipherText || cbCipherText != ct_need) return ST_INVALID_PARAMETER;
    if (cbSecretKey < ss_need) {
        return tt_probe_poke_copy(pcbSecretKey, &ss_need, sizeof ss_need) ? ST_BUFFER_TOO_SMALL : ST_INVALID_PARAMETER;
    }
    if (cbSecretKey > ss_need) return ST_INVALID_BUFFER_SIZE;
    if (!tt_mem_writable(pbSecretKey, ss_need)) return ST_INVALID_PARAMETER;

    tt::TryBuf ct_snap, ss;
    if (!ct_snap.resize(ct_need) || !ss.resize(ss_need)) return ST_NO_MEMORY;
    if (!tt_probe_peek_copy(ct_snap.bytes(), pbCipherText, ct_need)) return ST_INVALID_PARAMETER;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, ak->pk, NULL);
    size_t ss_len = ss.size();
    bool ok = ctx && EVP_PKEY_decapsulate_init(ctx, NULL) == 1 &&
              EVP_PKEY_decapsulate(ctx, ss.bytes(), &ss_len, ct_snap.bytes(), ct_snap.size()) == 1 &&
              ss_len == ss_need;
    EVP_PKEY_CTX_free(ctx);
    ERR_clear_error();
    OPENSSL_cleanse(ct_snap.data(), ct_snap.size());
    if (!ok) {
        OPENSSL_cleanse(ss.data(), ss.size());
        return ST_INTERNAL_ERROR;
    }
    bool wrote = tt_probe_poke_copy(pbSecretKey, ss.data(), ss_need);
    OPENSSL_cleanse(ss.data(), ss.size());
    if (!wrote || !tt_probe_poke_copy(pcbSecretKey, &ss_need, sizeof ss_need))
        return ST_INVALID_PARAMETER;
    return ST_OK;
}
static WINAPI TT_NOSP NTSTATUS_ tt_BCryptDecapsulate(void *hKey, BYTE *pbCipherText, ULONG cbCipherText,
                                                     BYTE *pbSecretKey, ULONG cbSecretKey, ULONG *pcbSecretKey, ULONG dwFlags)
{
    ULONG zero = 0;
    if (pcbSecretKey && capi_probe_writable_ptr(pcbSecretKey, sizeof(ULONG))) (void)tt_probe_poke_copy(pcbSecretKey, &zero, sizeof zero);
    if (small_handle(hKey) || ((uintptr_t)hKey & 3u)) return ST_INVALID_HANDLE;
    return bcrypt_decapsulate_ms(hKey, pbCipherText, cbCipherText, pbSecretKey, cbSecretKey, pcbSecretKey, dwFlags);
}

/* ---- Windows 24H2 NCrypt ML-KEM & TLS 1.3 / Session Ticket SSL Provider APIs (20 exports) ---- */
static WINAPI __attribute__((noinline)) LONG ncrypt_encapsulate_ms(ULONG_PTR hKey, BYTE *pbSecretKey, DWORD cbSecretKey, DWORD *pcbSecretKey,
                                                                   BYTE *pbCipherText, DWORD cbCipherText, DWORD *pcbCipherText, DWORD dwFlags)
{
    nc_ref<nc_key> k(as_nckey(hKey));
    if (!k) return NTE_INVALID_HANDLE__;
    if (dwFlags != 0 || !pcbSecretKey || !capi_probe_writable_ptr(pcbSecretKey, sizeof(DWORD)) ||
        !pcbCipherText || !capi_probe_writable_ptr(pcbCipherText, sizeof(DWORD)))
        return NTE_INVALID_PARAMETER__;
    if (cbSecretKey && (!pbSecretKey || !tt_mem_writable(pbSecretKey, cbSecretKey))) return NTE_INVALID_PARAMETER__;
    if (cbCipherText && (!pbCipherText || !tt_mem_writable(pbCipherText, cbCipherText))) return NTE_INVALID_PARAMETER__;
    if (!k->finalized) return NTE_BAD_KEY_STATE___;
    if (!k->k || k->k->kind != AK_MLKEM) return NTE_NOT_SUPPORTED__;
    ULONG ss_r = 0, ct_r = 0;
    NTSTATUS_ st = tt_BCryptEncapsulate(k->k, pbSecretKey, cbSecretKey, &ss_r, pbCipherText, cbCipherText, &ct_r, 0);
    DWORD ss_d = (DWORD)ss_r, ct_d = (DWORD)ct_r;
    if (!tt_probe_poke_copy(pcbSecretKey, &ss_d, sizeof ss_d) || !tt_probe_poke_copy(pcbCipherText, &ct_d, sizeof ct_d))
        return NTE_INVALID_PARAMETER__;
    return nt2nte(st);
}
static WINAPI TT_NOSP LONG tt_NCryptEncapsulate(ULONG_PTR hKey, BYTE *pbSecretKey, DWORD cbSecretKey, DWORD *pcbSecretKey,
                                                BYTE *pbCipherText, DWORD cbCipherText, DWORD *pcbCipherText, DWORD dwFlags)
{
    DWORD zero = 0;
    if (pcbSecretKey && capi_probe_writable_ptr(pcbSecretKey, sizeof(DWORD))) (void)tt_probe_poke_copy(pcbSecretKey, &zero, sizeof zero);
    if (pcbCipherText && capi_probe_writable_ptr(pcbCipherText, sizeof(DWORD))) (void)tt_probe_poke_copy(pcbCipherText, &zero, sizeof zero);
    if (!hKey) return NTE_INVALID_HANDLE__;
    return ncrypt_encapsulate_ms(hKey, pbSecretKey, cbSecretKey, pcbSecretKey, pbCipherText, cbCipherText, pcbCipherText, dwFlags);
}

static WINAPI __attribute__((noinline)) LONG ncrypt_decapsulate_ms(ULONG_PTR hKey, BYTE *pbCipherText, DWORD cbCipherText,
                                                                   BYTE *pbSecretKey, DWORD cbSecretKey, DWORD *pcbSecretKey, DWORD dwFlags)
{
    nc_ref<nc_key> k(as_nckey(hKey));
    if (!k) return NTE_INVALID_HANDLE__;
    if (dwFlags != 0 || !pcbSecretKey || !capi_probe_writable_ptr(pcbSecretKey, sizeof(DWORD))) return NTE_INVALID_PARAMETER__;
    if (cbCipherText && (!pbCipherText || !tt_mem_readable(pbCipherText, cbCipherText))) return NTE_INVALID_PARAMETER__;
    if (cbSecretKey && (!pbSecretKey || !tt_mem_writable(pbSecretKey, cbSecretKey))) return NTE_INVALID_PARAMETER__;
    if (!k->finalized) return NTE_BAD_KEY_STATE___;
    if (!k->k || k->k->kind != AK_MLKEM) return NTE_NOT_SUPPORTED__;
    ULONG ss_r = 0;
    NTSTATUS_ st = tt_BCryptDecapsulate(k->k, pbCipherText, cbCipherText, pbSecretKey, cbSecretKey, &ss_r, 0);
    DWORD ss_d = (DWORD)ss_r;
    if (!tt_probe_poke_copy(pcbSecretKey, &ss_d, sizeof ss_d)) return NTE_INVALID_PARAMETER__;
    return nt2nte(st);
}
static WINAPI TT_NOSP LONG tt_NCryptDecapsulate(ULONG_PTR hKey, BYTE *pbCipherText, DWORD cbCipherText,
                                                BYTE *pbSecretKey, DWORD cbSecretKey, DWORD *pcbSecretKey, DWORD dwFlags)
{
    DWORD zero = 0;
    if (pcbSecretKey && capi_probe_writable_ptr(pcbSecretKey, sizeof(DWORD))) (void)tt_probe_poke_copy(pcbSecretKey, &zero, sizeof zero);
    if (!hKey) return NTE_INVALID_HANDLE__;
    return ncrypt_decapsulate_ms(hKey, pbCipherText, cbCipherText, pbSecretKey, cbSecretKey, pcbSecretKey, dwFlags);
}

static LONG nc_get_schannel_iface(const WCHAR *prov, void **tbl, ULONG flags)
{
    (void)flags;
    if (!tbl || !tt_mem_writable(tbl, sizeof(*tbl))) return NTE_INVALID_PARAMETER__;
    *tbl = nullptr;
    if (prov) {
        std::string ps;
        if (!cng_read_wstr(prov, ps)) return NTE_INVALID_PARAMETER__;
        if (!ps.empty() && strcasecmp(ps.c_str(), "Microsoft SSL Protocol Provider") != 0)
            return NTE_NOT_FOUND__;
    }
    struct NC_SSL_FUNC_TABLE {
        USHORT MajorVersion, MinorVersion;
        void *fn[32];
    };
    static const NC_SSL_FUNC_TABLE ssl_func_table = {
        1, 0, {
            (void *)tt_SslOpenProvider,
            (void *)tt_SslFreeObject,
            (void *)tt_SslFreeBuffer,
            (void *)tt_SslIncrementProviderReferenceCount,
            (void *)tt_SslDecrementProviderReferenceCount,
            (void *)tt_SslEnumProtocolProviders,
            (void *)tt_SslEnumCipherSuites,
            (void *)tt_SslEnumEccCurves,
            (void *)tt_SslLookupCipherSuiteInfo,
            (void *)tt_SslLookupCipherLengths,
            (void *)tt_SslGetCipherSuitePRFHashAlgorithm,
            (void *)tt_SslGetProviderProperty,
            (void *)tt_SslGetKeyProperty,
            (void *)tt_SslOpenPrivateKey,
            (void *)tt_SslCreateEphemeralKey,
            (void *)tt_SslCreateHandshakeHash,
            (void *)tt_SslHashHandshake,
            (void *)tt_SslComputeSessionHash,
            (void *)tt_SslComputeFinishedHash,
            (void *)tt_SslCreateClientAuthHash,
            (void *)tt_SslComputeClientAuthHash,
            (void *)tt_SslGeneratePreMasterKey,
            (void *)tt_SslGenerateMasterKey,
            (void *)tt_SslImportMasterKey,
            (void *)tt_SslGenerateSessionKeys,
            (void *)tt_SslExportKey,
            (void *)tt_SslImportKey,
            (void *)tt_SslEncryptPacket,
            (void *)tt_SslDecryptPacket,
            (void *)tt_SslSignHash,
            (void *)tt_SslVerifySignature,
            (void *)tt_SslExportKeyingMaterial,
        }
    };
    *tbl = (void *)&ssl_func_table;
    return 0;
}

namespace {
static const EVP_MD *ssl13_md(const WCHAR *alg)
{
    std::string s;
    if (alg && cng_read_wstr(alg, s)) {
        std::string u = cng_upper(s);
        if (u.find("384") != std::string::npos) return EVP_sha384();
        if (u.find("512") != std::string::npos) return EVP_sha512();
    }
    return EVP_sha256();
}

static bool ssl13_hkdf_extract(const EVP_MD *md, const BYTE *salt, size_t salt_len,
                               const BYTE *ikm, size_t ikm_len, std::vector<BYTE> &prk)
{
    unsigned int hlen = (unsigned int)EVP_MD_size(md);
    std::vector<BYTE> zsalt(hlen, 0);
    if (!salt || !salt_len) { salt = zsalt.data(); salt_len = hlen; }
    std::vector<BYTE> zikm(hlen, 0);
    if (!ikm || !ikm_len) { ikm = zikm.data(); ikm_len = hlen; }
    prk.resize(hlen);
    unsigned int outl = hlen;
    return HMAC(md, salt, (int)salt_len, ikm, ikm_len, prk.data(), &outl) != nullptr;
}

static bool ssl13_hkdf_expand_label(const EVP_MD *md, const std::vector<BYTE> &secret,
                                    const BYTE *label, size_t label_len,
                                    const BYTE *ctx, size_t ctx_len, size_t out_len,
                                    std::vector<BYTE> &out)
{
    size_t hlen = (size_t)EVP_MD_size(md);
    if (!hlen || label_len > 249u || ctx_len > 255u || out_len > 255u * hlen || out_len > 0xFFFFu) return false;
    static const char pfx[] = "tls13 ";
    std::vector<BYTE> info;
    info.reserve(2u + 1u + 6u + label_len + 1u + ctx_len + 1u);
    info.push_back((BYTE)(out_len >> 8));
    info.push_back((BYTE)(out_len & 0xFFu));
    info.push_back((BYTE)(6u + label_len));
    info.insert(info.end(), (const BYTE *)pfx, (const BYTE *)pfx + 6u);
    if (label_len) info.insert(info.end(), label, label + label_len);
    info.push_back((BYTE)ctx_len);
    if (ctx_len) info.insert(info.end(), ctx, ctx + ctx_len);
    out.clear();
    out.reserve(out_len);
    std::vector<BYTE> prev;
    prev.reserve((size_t)EVP_MD_size(md));
    tt_wipe_on_exit w_prev{ prev };
    unsigned ctr = 1u;
    while (out.size() < out_len) {
        std::vector<BYTE> msg;
        msg.reserve(prev.size() + info.size() + 1u);
        tt_wipe_on_exit w_msg{ msg };
        msg.insert(msg.end(), prev.begin(), prev.end());
        msg.insert(msg.end(), info.begin(), info.end());
        msg.push_back((BYTE)ctr++);
        prev.resize((size_t)EVP_MD_size(md));
        unsigned int ml = (unsigned int)prev.size();
        if (!HMAC(md, secret.data(), (int)secret.size(), msg.data(), msg.size(), prev.data(), &ml)) {
            tt_wipe(out);
            out.clear();
            return false;
        }
        size_t take = (out_len - out.size() < ml) ? (out_len - out.size()) : ml;
        out.insert(out.end(), prev.begin(), prev.begin() + take);
    }
    return true;
}

static LONG ssl13_make_key(std::vector<BYTE> &&secret, ULONG_PTR *phOut)
{
    auto *k = new (std::nothrow) ssl_key();
    if (!k) { tt_wipe(secret); return NTE_NO_MEMORY__; }
    k->secret = std::move(secret);
    return ssl_publish(k, phOut);
}
} // namespace

static WINAPI LONG tt_SslEnumCipherSuitesEx(ULONG_PTR hProv, ULONG_PTR hPrivateKey, void **ppCipherSuite,
                                            void **ppEnumState, DWORD dwFlags)
{
    return tt_SslEnumCipherSuites(hProv, hPrivateKey, (NCRYPT_SSL_CIPHER_SUITE_ **)ppCipherSuite, ppEnumState, dwFlags);
}

static WINAPI LONG tt_SslEnumGroups(ULONG_PTR hProv, DWORD *pdwGroupCount, void **ppGroupList, DWORD dwFlags)
{
    (void)dwFlags;
    ssl_prov *p = ssl_get<ssl_prov>(hProv, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!pdwGroupCount || !ppGroupList || !tt_mem_writable(pdwGroupCount, sizeof(DWORD)) ||
        !tt_mem_writable(ppGroupList, sizeof(void *)) ||
        !tt_poke(pdwGroupCount, (DWORD)0) || !tt_poke(ppGroupList, (void *)nullptr))
        return NTE_INVALID_PARAMETER__;
    struct SslGroup_ { WCHAR name[64]; DWORD id; DWORD bits; DWORD type; };
    static const struct { const char *name; DWORD id; DWORD bits; } kGroups[] = {
        { "X25519", 29u, 256u }, { "nistP256", 23u, 256u }, { "nistP384", 24u, 384u }, { "nistP521", 25u, 521u }
    };
    auto *arr = (SslGroup_ *)tt_local_alloc(sizeof(SslGroup_) * 4u, true);
    if (!arr) return NTE_NO_MEMORY__;
    for (size_t i = 0; i < 4u; i++) {
        ssl_copy_wstr64(arr[i].name, kGroups[i].name);
        arr[i].id = kGroups[i].id;
        arr[i].bits = kGroups[i].bits;
        arr[i].type = 1u;
    }
    DWORD cnt = 4u;
    void *out_arr = arr;
    if (!tt_poke_copy(pdwGroupCount, &cnt, sizeof(cnt)) ||
        !tt_poke_copy(ppGroupList, &out_arr, sizeof(out_arr))) {
        tt_poke(pdwGroupCount, (DWORD)0);
        tt_heap_free(arr);
        return NTE_INVALID_PARAMETER__;
    }
    return 0;
}

static WINAPI LONG tt_SslDuplicateTranscriptHash(ULONG_PTR hProv, ULONG_PTR hHash, ULONG_PTR *phNewHash, DWORD dwFlags)
{
    (void)dwFlags;
    ssl_prov *p = ssl_get<ssl_prov>(hProv, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!phNewHash || !tt_mem_writable(phNewHash, sizeof(ULONG_PTR)) || !tt_poke(phNewHash, (ULONG_PTR)0))
        return NTE_INVALID_PARAMETER__;
    ssl_hash *src = ssl_get<ssl_hash>(hHash, SSL_HASH_MAGIC);
    if (!src) return NTE_INVALID_HANDLE__;
    auto *dst = new (std::nothrow) ssl_hash();
    if (!dst) { ssl_put(src); return NTE_NO_MEMORY__; }
    bool ok = true;
    {
        tt::CallLock lk(&src->lock);
        dst->protocol = src->protocol;
        dst->suite = src->suite;
        dst->md = src->md;
        if (src->ctx) {
            dst->ctx = EVP_MD_CTX_new();
            if (!dst->ctx || EVP_MD_CTX_copy_ex(dst->ctx, src->ctx) != 1) ok = false;
        }
        if (ok && src->md5_ctx) {
            dst->md5_ctx = EVP_MD_CTX_new();
            if (!dst->md5_ctx || EVP_MD_CTX_copy_ex(dst->md5_ctx, src->md5_ctx) != 1) ok = false;
        }
    }
    ssl_put(src);
    if (!ok) { delete dst; return NTE_NO_MEMORY__; }
    return ssl_publish(dst, phNewHash);
}

static WINAPI LONG tt_SslCombineKeys(ULONG_PTR hProv, ULONG_PTR hKey1, ULONG_PTR hKey2, ULONG_PTR *phOutKey, DWORD dwFlags)
{
    (void)dwFlags;
    ssl_prov *p = ssl_get<ssl_prov>(hProv, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!phOutKey || !tt_mem_writable(phOutKey, sizeof(ULONG_PTR)) || !tt_poke(phOutKey, (ULONG_PTR)0))
        return NTE_INVALID_PARAMETER__;
    ssl_key *k1 = ssl_get<ssl_key>(hKey1, SSL_KEY_MAGIC);
    if (!k1) return NTE_INVALID_HANDLE__;
    ssl_key *k2 = ssl_get<ssl_key>(hKey2, SSL_KEY_MAGIC);
    if (!k2) { ssl_put(k1); return NTE_INVALID_HANDLE__; }
    std::vector<BYTE> combined;
    combined.reserve(k1->secret.size() + k2->secret.size());
    tt_wipe_on_exit w_comb{ combined };
    combined.insert(combined.end(), k1->secret.begin(), k1->secret.end());
    combined.insert(combined.end(), k2->secret.begin(), k2->secret.end());
    ssl_put(k2);
    ssl_put(k1);
    std::vector<BYTE> out(32);
    unsigned int ol = 32;
    EVP_Digest(combined.data(), combined.size(), out.data(), &ol, EVP_sha256(), nullptr);
    return ssl13_make_key(std::move(out), phOutKey);
}

static WINAPI LONG tt_SslExtractEarlyKey(ULONG_PTR hProv, ULONG_PTR hPsk, const WCHAR *pszHashAlg,
                                         ULONG_PTR hSalt, const BYTE *pbExtra, ULONG_PTR *phEarlyKey, DWORD dwFlags)
{
    (void)hSalt; (void)pbExtra; (void)dwFlags;
    ssl_prov *p = ssl_get<ssl_prov>(hProv, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!phEarlyKey || !tt_mem_writable(phEarlyKey, sizeof(ULONG_PTR)) || !tt_poke(phEarlyKey, (ULONG_PTR)0))
        return NTE_INVALID_PARAMETER__;
    std::vector<BYTE> ikm;
    tt_wipe_on_exit w_ikm{ ikm };
    if (hPsk) {
        ssl_key *k = ssl_get<ssl_key>(hPsk, SSL_KEY_MAGIC);
        if (!k) return NTE_INVALID_HANDLE__;
        ikm = k->secret;
        ssl_put(k);
    }
    std::vector<BYTE> prk;
    if (!ssl13_hkdf_extract(ssl13_md(pszHashAlg), nullptr, 0, ikm.data(), ikm.size(), prk)) {
        tt_wipe(prk);
        return NTE_NO_MEMORY__;
    }
    return ssl13_make_key(std::move(prk), phEarlyKey);
}

static WINAPI __attribute__((noinline)) LONG tt_SslExtractHandshakeKey(ULONG_PTR hProv, ULONG_PTR hEarlyKey, ULONG_PTR hSharedSecret,
                                             const WCHAR *pszHashAlg, const BYTE *pbExtra, ULONG_PTR *phHandshakeKey, DWORD dwFlags)
{
    (void)pbExtra; (void)dwFlags;
    ssl_prov *p = ssl_get<ssl_prov>(hProv, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!phHandshakeKey || !tt_mem_writable(phHandshakeKey, sizeof(ULONG_PTR)) || !tt_poke(phHandshakeKey, (ULONG_PTR)0))
        return NTE_INVALID_PARAMETER__;
    ssl_key *ek = hEarlyKey ? ssl_get<ssl_key>(hEarlyKey, SSL_KEY_MAGIC) : nullptr;
    if (hEarlyKey && !ek) return NTE_INVALID_HANDLE__;
    ssl_key *ss = hSharedSecret ? ssl_get<ssl_key>(hSharedSecret, SSL_KEY_MAGIC) : nullptr;
    if (hSharedSecret && !ss) { if (ek) ssl_put(ek); return NTE_INVALID_HANDLE__; }
    const EVP_MD *md = ssl13_md(pszHashAlg);
    std::vector<BYTE> salt, prk;
    tt_wipe_on_exit w_salt{ salt };
    if (ek) {
        BYTE empty_hash[64] = {};
        unsigned int hl = (unsigned int)EVP_MD_size(md);
        if (EVP_Digest("", 0, empty_hash, &hl, md, nullptr) != 1 ||
            !ssl13_hkdf_expand_label(md, ek->secret, (const BYTE *)"derived", 7u, empty_hash, hl, hl, salt)) {
            ssl_put(ek);
            if (ss) ssl_put(ss);
            return NTE_NO_MEMORY__;
        }
        ssl_put(ek);
    }
    std::vector<BYTE> ikm;
    tt_wipe_on_exit w_ikm{ ikm };
    if (ss) { ikm = ss->secret; ssl_put(ss); }
    if (!ssl13_hkdf_extract(md, salt.data(), salt.size(), ikm.data(), ikm.size(), prk)) {
        tt_wipe(prk);
        return NTE_NO_MEMORY__;
    }
    return ssl13_make_key(std::move(prk), phHandshakeKey);
}

static WINAPI TT_NOSP LONG tt_SslExtractMasterKey(ULONG_PTR hProv, ULONG_PTR hHandshakeKey, const WCHAR *pszHashAlg,
                                                  ULONG_PTR *phMasterKey, DWORD dwFlags)
{
    return tt_SslExtractHandshakeKey(hProv, hHandshakeKey, 0, pszHashAlg, nullptr, phMasterKey, dwFlags);
}

static LONG ssl13_expand_key_pinned(ULONG_PTR hProv, ULONG_PTR hBaseKey, const WCHAR *pszHashAlg,
                                    ULONG_PTR hTranscriptHash, const BYTE *pbLabel, DWORD cbLabel,
                                    ssl_key **out_key)
{
    ssl_prov *p = ssl_get<ssl_prov>(hProv, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (cbLabel && (!pbLabel || !tt_mem_readable(pbLabel, cbLabel))) return NTE_INVALID_PARAMETER__;
    ssl_key *bk = ssl_get<ssl_key>(hBaseKey, SSL_KEY_MAGIC);
    if (!bk) return NTE_INVALID_HANDLE__;
    const EVP_MD *md = ssl13_md(pszHashAlg);
    BYTE ctx_hash[64] = {};
    unsigned int ctx_len = 0;
    if (hTranscriptHash) {
        ssl_hash *th = ssl_get<ssl_hash>(hTranscriptHash, SSL_HASH_MAGIC);
        if (!th) { ssl_put(bk); return NTE_INVALID_HANDLE__; }
        bool dup_ok = ssl_digest_dup(th, ctx_hash, &ctx_len);
        ssl_put(th);
        if (!dup_ok) { ssl_put(bk); return NTE_BAD_DATA___; }
    }
    std::vector<BYTE> out;
    bool ok = ssl13_hkdf_expand_label(md, bk->secret, pbLabel, cbLabel, ctx_hash, ctx_len, (size_t)EVP_MD_size(md), out);
    ssl_put(bk);
    if (!ok) { tt_wipe(out); return NTE_INVALID_PARAMETER__; }
    auto *k = new (std::nothrow) ssl_key();
    if (!k) { tt_wipe(out); return NTE_NO_MEMORY__; }
    k->secret = std::move(out);
    k->refs.fetch_add(1, std::memory_order_relaxed); /* pin address against ABA during poke */
    if (!ssl_register(k)) {
        k->refs.fetch_sub(1, std::memory_order_relaxed);
        ssl_put(k);
        return NTE_NO_MEMORY__;
    }
    *out_key = k;
    return 0;
}

static WINAPI __attribute__((noinline)) LONG ssl13_expand_key_impl(ULONG_PTR hProv, ULONG_PTR hBaseKey, const WCHAR *pszHashAlg,
                                  ULONG_PTR hTranscriptHash, const BYTE *pbLabel, DWORD cbLabel,
                                  ULONG_PTR *phTrafficKey)
{
    ssl_prov *p = ssl_get<ssl_prov>(hProv, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!phTrafficKey || !tt_mem_writable(phTrafficKey, sizeof(ULONG_PTR)) || !tt_poke(phTrafficKey, (ULONG_PTR)0))
        return NTE_INVALID_PARAMETER__;
    ssl_key *k = nullptr;
    LONG rc = ssl13_expand_key_pinned(hProv, hBaseKey, pszHashAlg, hTranscriptHash, pbLabel, cbLabel, &k);
    if (rc != 0) return rc;
    if (!tt_poke(phTrafficKey, (ULONG_PTR)k)) {
        ssl_close((ULONG_PTR)k);
        rc = NTE_INVALID_PARAMETER__;
    }
    ssl_put(k);
    return rc;
}

static WINAPI LONG tt_SslExpandTrafficKeys(ULONG_PTR hProv, ULONG_PTR hBaseKey, const WCHAR *pszHashAlg,
                                           ULONG_PTR hTranscriptHash, ULONG_PTR *phClientKey, ULONG_PTR *phServerKey,
                                           DWORD dwFlags)
{
    (void)dwFlags;
    if (!phClientKey && !phServerKey) return NTE_INVALID_PARAMETER__;
    if (phClientKey) {
        if (!tt_mem_writable(phClientKey, sizeof(ULONG_PTR)) || !tt_poke(phClientKey, (ULONG_PTR)0))
            return NTE_INVALID_PARAMETER__;
    }
    if (phServerKey) {
        if (!tt_mem_writable(phServerKey, sizeof(ULONG_PTR)) || !tt_poke(phServerKey, (ULONG_PTR)0))
            return NTE_INVALID_PARAMETER__;
    }
    static const BYTE c_lbl[] = "c hs traffic", s_lbl[] = "s hs traffic";
    ssl_key *ck = nullptr, *sk = nullptr;
    LONG rc = 0;
    if (phClientKey) {
        rc = ssl13_expand_key_pinned(hProv, hBaseKey, pszHashAlg, hTranscriptHash, c_lbl, sizeof(c_lbl) - 1u, &ck);
    }
    if (rc == 0 && phServerKey) {
        rc = ssl13_expand_key_pinned(hProv, hBaseKey, pszHashAlg, hTranscriptHash, s_lbl, sizeof(s_lbl) - 1u, &sk);
        if (rc != 0) {
            if (ck) { ssl_close((ULONG_PTR)ck); ssl_put(ck); }
            return rc;
        }
    }
    if (rc == 0) {
        bool ok = (!phServerKey || tt_poke(phServerKey, (ULONG_PTR)sk)) &&
                  (!phClientKey || tt_poke(phClientKey, (ULONG_PTR)ck));
        if (!ok) {
            if (phServerKey) tt_poke(phServerKey, (ULONG_PTR)0);
            if (sk) ssl_close((ULONG_PTR)sk);
            if (ck) ssl_close((ULONG_PTR)ck);
            rc = NTE_INVALID_PARAMETER__;
        }
    }
    if (sk) ssl_put(sk);
    if (ck) ssl_put(ck);
    return rc;
}

static WINAPI TT_NOSP LONG tt_SslExpandNextGenTrafficKey(ULONG_PTR hProv, ULONG_PTR hTrafficKey, const WCHAR *pszHashAlg,
                                                        ULONG_PTR *phNextKey, DWORD dwFlags)
{
    (void)dwFlags;
    static const BYTE lbl[] = "traffic upd";
    return ssl13_expand_key_impl(hProv, hTrafficKey, pszHashAlg, 0, lbl, sizeof(lbl) - 1u, phNextKey);
}

static WINAPI TT_NOSP LONG tt_SslExpandWriteKey(ULONG_PTR hProv, ULONG_PTR hTrafficKey, const WCHAR *pszHashAlg,
                                                ULONG_PTR *phWriteKey, DWORD dwFlags)
{
    (void)dwFlags;
    static const BYTE lbl[] = "key";
    return ssl13_expand_key_impl(hProv, hTrafficKey, pszHashAlg, 0, lbl, sizeof(lbl) - 1u, phWriteKey);
}

static WINAPI TT_NOSP LONG tt_SslExpandBinderKey(ULONG_PTR hProv, ULONG_PTR hEarlyKey, const WCHAR *pszHashAlg,
                                                 ULONG_PTR *phBinderKey, DWORD dwFlags)
{
    (void)dwFlags;
    static const BYTE lbl[] = "res binder";
    return ssl13_expand_key_impl(hProv, hEarlyKey, pszHashAlg, 0, lbl, sizeof(lbl) - 1u, phBinderKey);
}

static WINAPI TT_NOSP LONG tt_SslExpandExporterMasterKey(ULONG_PTR hProv, ULONG_PTR hMasterKey, const WCHAR *pszHashAlg,
                                                         ULONG_PTR hTranscriptHash, ULONG_PTR *phExporterKey, DWORD dwFlags)
{
    (void)dwFlags;
    static const BYTE lbl[] = "exp master";
    return ssl13_expand_key_impl(hProv, hMasterKey, pszHashAlg, hTranscriptHash, lbl, sizeof(lbl) - 1u, phExporterKey);
}

static WINAPI TT_NOSP LONG tt_SslExpandResumptionMasterKey(ULONG_PTR hProv, ULONG_PTR hMasterKey, const WCHAR *pszHashAlg,
                                                           ULONG_PTR hTranscriptHash, ULONG_PTR *phResumptionKey, DWORD dwFlags)
{
    (void)dwFlags;
    static const BYTE lbl[] = "res master";
    return ssl13_expand_key_impl(hProv, hMasterKey, pszHashAlg, hTranscriptHash, lbl, sizeof(lbl) - 1u, phResumptionKey);
}

static WINAPI LONG tt_SslExpandPreSharedKey(ULONG_PTR hProv, ULONG_PTR hResumptionKey, const WCHAR *pszHashAlg,
                                            const BYTE *pbNonce, DWORD cbNonce, ULONG_PTR *phPsk, DWORD dwFlags)
{
    (void)dwFlags;
    ssl_prov *p = ssl_get<ssl_prov>(hProv, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!phPsk || !tt_mem_writable(phPsk, sizeof(ULONG_PTR)) || !tt_poke(phPsk, (ULONG_PTR)0))
        return NTE_INVALID_PARAMETER__;
    if (cbNonce && (!pbNonce || !tt_mem_readable(pbNonce, cbNonce))) return NTE_INVALID_PARAMETER__;
    ssl_key *rk = ssl_get<ssl_key>(hResumptionKey, SSL_KEY_MAGIC);
    if (!rk) return NTE_INVALID_HANDLE__;
    const EVP_MD *md = ssl13_md(pszHashAlg);
    static const BYTE lbl[] = "resumption";
    std::vector<BYTE> out;
    bool ok = ssl13_hkdf_expand_label(md, rk->secret, lbl, sizeof(lbl) - 1u, pbNonce, cbNonce, (size_t)EVP_MD_size(md), out);
    ssl_put(rk);
    return ok ? ssl13_make_key(std::move(out), phPsk) : NTE_INVALID_PARAMETER__;
}

static WINAPI LONG tt_SslDeriveSessionTicketKey(ULONG_PTR hProv, ULONG_PTR *phKey, const BYTE *pbSeed, DWORD cbSeed, DWORD dwFlags)
{
    (void)dwFlags;
    ssl_prov *p = ssl_get<ssl_prov>(hProv, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!phKey || !tt_mem_writable(phKey, sizeof(ULONG_PTR)) || !tt_poke(phKey, (ULONG_PTR)0))
        return NTE_INVALID_PARAMETER__;
    if (cbSeed && (!pbSeed || !tt_mem_readable(pbSeed, cbSeed))) return NTE_INVALID_PARAMETER__;
    std::vector<BYTE> key(32);
    if (cbSeed) {
        unsigned int ol = 32;
        EVP_Digest(pbSeed, cbSeed, key.data(), &ol, EVP_sha256(), nullptr);
    } else {
        if (RAND_bytes(key.data(), 32) != 1) return NTE_NO_MEMORY__;
    }
    return ssl13_make_key(std::move(key), phKey);
}

static WINAPI LONG tt_SslGetSessionTicketProtectionHeaderSize(ULONG_PTR hProv, ULONG_PTR hKey, DWORD *pcbHeader, DWORD dwFlags)
{
    (void)dwFlags;
    ssl_prov *p = ssl_get<ssl_prov>(hProv, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    ssl_key *k = ssl_get<ssl_key>(hKey, SSL_KEY_MAGIC);
    if (!k) return NTE_INVALID_HANDLE__;
    ssl_put(k);
    if (!pcbHeader || !tt_mem_writable(pcbHeader, sizeof(DWORD))) return NTE_INVALID_PARAMETER__;
    *pcbHeader = 28u; /* 12-byte GCM IV + 16-byte GCM tag */
    return 0;
}

static WINAPI LONG tt_SslProtectSessionTicket(ULONG_PTR hProv, ULONG_PTR hKey, const BYTE *pbPlain, DWORD cbPlain,
                                             BYTE *pbProtected, DWORD cbProtected, DWORD *pcbResult, DWORD dwFlags)
{
    (void)dwFlags;
    if (pcbResult && tt_mem_writable(pcbResult, sizeof(DWORD))) *pcbResult = 0;
    ssl_prov *p = ssl_get<ssl_prov>(hProv, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    ssl_key *k = ssl_get<ssl_key>(hKey, SSL_KEY_MAGIC);
    if (!k) return NTE_INVALID_HANDLE__;
    if (!pcbResult || !tt_mem_writable(pcbResult, sizeof(DWORD)) ||
        (cbPlain && (!pbPlain || !tt_mem_readable(pbPlain, cbPlain)))) {
        ssl_put(k); return NTE_INVALID_PARAMETER__;
    }
    DWORD need = 0;
    if (!tt::checked_add(cbPlain, (DWORD)28u, &need)) { ssl_put(k); return NTE_INVALID_PARAMETER__; }
    *pcbResult = need;
    if (!pbProtected) { ssl_put(k); return 0; }
    if (cbProtected < need) { ssl_put(k); return NTE_BUFFER_TOO_SMALL__; }
    if (!tt_mem_writable(pbProtected, need)) { ssl_put(k); return NTE_INVALID_PARAMETER__; }
    BYTE key32[32] = {};
    if (k->secret.size() >= 32u) memcpy(key32, k->secret.data(), 32u);
    else if (!k->secret.empty()) memcpy(key32, k->secret.data(), k->secret.size());
    ssl_put(k);
    BYTE iv[12] = {}, tag[16] = {};
    if (RAND_bytes(iv, sizeof iv) != 1) { OPENSSL_cleanse(key32, sizeof key32); return NTE_NO_MEMORY__; }
    uintptr_t p0 = (uintptr_t)pbPlain, d0 = (uintptr_t)pbProtected;
    bool overlap = cbPlain > 0 && p0 < d0 + need && d0 < p0 + cbPlain;
    BYTE sbuf[512];
    BYTE *ct_heap = nullptr;
    BYTE *ct_dst = pbProtected + 12u;
    if (overlap) {
        if (cbPlain <= sizeof sbuf) ct_dst = sbuf;
        else {
            ct_heap = (BYTE *)malloc(cbPlain);
            if (!ct_heap) { OPENSSL_cleanse(key32, sizeof key32); return NTE_NO_MEMORY__; }
            ct_dst = ct_heap;
        }
    }
    EVP_CIPHER_CTX *ctx = tls_cipher_ctx_get();
    if (!ctx) {
        free(ct_heap);
        OPENSSL_cleanse(key32, sizeof key32);
        return NTE_NO_MEMORY__;
    }
    uint64_t out_total = 0;
    int out2 = 0;
    bool ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
              EVP_EncryptInit_ex(ctx, nullptr, nullptr, key32, iv) == 1;
    constexpr DWORD kChunk = 0x40000000u;
    for (DWORD off = 0; ok && off < cbPlain;) {
        DWORD step = (cbPlain - off > kChunk) ? kChunk : (cbPlain - off);
        int out1 = 0;
        ok = EVP_EncryptUpdate(ctx, ct_dst + out_total, &out1, pbPlain + off, (int)step) == 1 && out1 >= 0;
        if (ok) out_total += (uint64_t)out1;
        off += step;
    }
    if (ok) {
        ok = EVP_EncryptFinal_ex(ctx, ct_dst + out_total, &out2) == 1 && out2 >= 0;
        if (ok) out_total += (uint64_t)out2;
    }
    if (ok) ok = out_total == (uint64_t)cbPlain && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1;
    OPENSSL_cleanse(key32, sizeof key32);
    if (!ok) {
        tls_cipher_ctx_drop();
        if (overlap) OPENSSL_cleanse(ct_dst, cbPlain);
        free(ct_heap);
        return NTE_BAD_DATA___;
    }
    memcpy(pbProtected, iv, 12u);
    if (overlap) {
        if (out_total > 0) memcpy(pbProtected + 12u, ct_dst, (size_t)out_total);
        OPENSSL_cleanse(ct_dst, cbPlain);
        free(ct_heap);
    }
    memcpy(pbProtected + 12u + (size_t)out_total, tag, 16u);
    *pcbResult = 12u + (DWORD)out_total + 16u;
    return 0;
}

static WINAPI LONG tt_SslUnprotectSessionTicket(ULONG_PTR hProv, ULONG_PTR hKey, const BYTE *pbProtected, DWORD cbProtected,
                                               BYTE *pbPlain, DWORD cbPlain, DWORD *pcbResult, DWORD dwFlags)
{
    (void)dwFlags;
    if (pcbResult && tt_mem_writable(pcbResult, sizeof(DWORD))) *pcbResult = 0;
    ssl_prov *p = ssl_get<ssl_prov>(hProv, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    ssl_key *k = ssl_get<ssl_key>(hKey, SSL_KEY_MAGIC);
    if (!k) return NTE_INVALID_HANDLE__;
    if (!pcbResult || !tt_mem_writable(pcbResult, sizeof(DWORD)) ||
        !pbProtected || cbProtected < 28u || !tt_mem_readable(pbProtected, cbProtected)) {
        ssl_put(k); return NTE_INVALID_PARAMETER__;
    }
    DWORD pt_len = cbProtected - 28u;
    *pcbResult = pt_len;
    if (!pbPlain) { ssl_put(k); return 0; }
    if (cbPlain < pt_len) { ssl_put(k); return NTE_BUFFER_TOO_SMALL__; }
    if (pt_len && !tt_mem_writable(pbPlain, pt_len)) { ssl_put(k); return NTE_INVALID_PARAMETER__; }
    BYTE key32[32] = {};
    if (k->secret.size() >= 32u) memcpy(key32, k->secret.data(), 32u);
    else if (!k->secret.empty()) memcpy(key32, k->secret.data(), k->secret.size());
    ssl_put(k);
    BYTE sbuf[512];
    BYTE *pt_heap = nullptr;
    BYTE *pt_dst = sbuf;
    if (pt_len > sizeof sbuf) {
        pt_heap = (BYTE *)malloc(pt_len);
        if (!pt_heap) { OPENSSL_cleanse(key32, sizeof key32); return NTE_NO_MEMORY__; }
        pt_dst = pt_heap;
    }
    EVP_CIPHER_CTX *ctx = tls_cipher_ctx_get();
    if (!ctx) { free(pt_heap); OPENSSL_cleanse(key32, sizeof key32); return NTE_NO_MEMORY__; }
    uint64_t out_total = 0;
    int out2 = 0;
    BYTE tag[16];
    memcpy(tag, pbProtected + 12u + pt_len, 16u);
    bool ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
              EVP_DecryptInit_ex(ctx, nullptr, nullptr, key32, pbProtected) == 1;
    constexpr DWORD kChunk = 0x40000000u;
    for (DWORD off = 0; ok && off < pt_len;) {
        DWORD step = (pt_len - off > kChunk) ? kChunk : (pt_len - off);
        int out1 = 0;
        ok = EVP_DecryptUpdate(ctx, pt_dst + out_total, &out1, pbProtected + 12u + off, (int)step) == 1 && out1 >= 0;
        if (ok) out_total += (uint64_t)out1;
        off += step;
    }
    if (ok) {
        ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag) == 1 &&
             EVP_DecryptFinal_ex(ctx, pt_dst + out_total, &out2) == 1 && out2 >= 0;
        if (ok) out_total += (uint64_t)out2;
    }
    OPENSSL_cleanse(key32, sizeof key32);
    if (!ok || out_total > (uint64_t)pt_len) {
        tls_cipher_ctx_drop();
        if (pt_len) OPENSSL_cleanse(pt_dst, pt_len);
        free(pt_heap);
        return NTE_BAD_DATA___;
    }
    DWORD total = (DWORD)out_total;
    if (total) memcpy(pbPlain, pt_dst, total);
    if (pt_len) OPENSSL_cleanse(pt_dst, pt_len);
    free(pt_heap);
    *pcbResult = total;
    return 0;
}

/* ---- bcryptprimitives!Get*Interface: the primitive provider's dispatch tables (bcrypt_provider.h
 * BCRYPT_*_FUNCTION_TABLE: an interface version, then function pointers), routed to the BCrypt* entry
 * points above. shortcut: the KDF and KEM table layouts follow the other tables' pattern, unverified. */
static WINAPI TT_NOSP NTSTATUS_ bcp_open(void **out, const WCHAR *id, ULONG flags) { return tt_BCryptOpenAlgorithmProvider_wrap(out, id, nullptr, flags); }
namespace {
struct bcp_table { USHORT major, minor; void *fn[14]; };
#define BCP_PROV (void *)bcp_open, (void *)tt_BCryptGetProperty, (void *)tt_BCryptSetProperty, (void *)tt_BCryptCloseAlgorithmProvider
const bcp_table bcp_tables[] = {   /* indexed by kind - 1: the CLS_* order, then 8 = key encapsulation */
    { 1, 0, { BCP_PROV, (void *)tt_BCryptGenerateSymmetricKey, (void *)tt_BCryptEncrypt, (void *)tt_BCryptDecrypt,
              (void *)tt_BCryptImportKey, (void *)tt_BCryptExportKey, (void *)tt_BCryptDuplicateKey, (void *)tt_BCryptDestroyKey } },
    { 1, 0, { BCP_PROV, (void *)tt_BCryptCreateHash, (void *)tt_BCryptHashData, (void *)tt_BCryptFinishHash,
              (void *)tt_BCryptDuplicateHash, (void *)tt_BCryptDestroyHash_wrap } },
    { 1, 0, { BCP_PROV, (void *)tt_BCryptGenerateKeyPair, (void *)tt_BCryptFinalizeKeyPair, (void *)tt_BCryptEncrypt,
              (void *)tt_BCryptDecrypt, (void *)tt_BCryptImportKeyPair, (void *)tt_BCryptExportKey, (void *)tt_BCryptDestroyKey,
              (void *)tt_BCryptSignHash, (void *)tt_BCryptVerifySignature } },
    { 1, 0, { BCP_PROV, (void *)tt_BCryptSecretAgreement, (void *)tt_BCryptDeriveKey, (void *)tt_BCryptDestroySecret,
              (void *)tt_BCryptGenerateKeyPair, (void *)tt_BCryptFinalizeKeyPair, (void *)tt_BCryptImportKeyPair,
              (void *)tt_BCryptExportKey, (void *)tt_BCryptDestroyKey } },
    { 1, 0, { BCP_PROV, (void *)tt_BCryptGenerateKeyPair, (void *)tt_BCryptFinalizeKeyPair, (void *)tt_BCryptSignHash,
              (void *)tt_BCryptVerifySignature, (void *)tt_BCryptImportKeyPair, (void *)tt_BCryptExportKey,
              (void *)tt_BCryptDestroyKey } },
    { 1, 0, { BCP_PROV, (void *)tt_BCryptGenRandom } },
    { 1, 0, { BCP_PROV, (void *)tt_BCryptGenerateSymmetricKey, (void *)tt_BCryptKeyDerivation, (void *)tt_BCryptImportKey,
              (void *)tt_BCryptDestroyKey } },
    { 1, 0, { BCP_PROV, (void *)tt_BCryptGenerateKeyPair, (void *)tt_BCryptFinalizeKeyPair, (void *)tt_BCryptImportKeyPair,
              (void *)tt_BCryptExportKey, (void *)tt_BCryptDestroyKey, (void *)tt_BCryptEncapsulate, (void *)tt_BCryptDecapsulate } },
};
#undef BCP_PROV
} // namespace
/* kind: 1 cipher, 2 hash, 3 asymmetric encryption, 4 secret agreement, 5 signature, 6 RNG (alg ignored),
 * 7 key derivation, 8 key encapsulation. Win11 26100: an algorithm of another class (RSA for signatures)
 * is STATUS_NOT_SUPPORTED with *out untouched; a bad out pointer for a supported one faults. */
extern "C" WINAPI NTSTATUS tt_bcp_get_interface(int kind, const WCHAR *alg, void **out)
{
    if (kind < 1 || kind > 8) return ST_NOT_SUPPORTED;
    if (kind != 6) {
        std::u16string aw;
        if (!alg || !tt_peek_guest_wstr(alg, aw)) return ST_NOT_SUPPORTED;
        std::string n = wstr8((const WCHAR *)aw.c_str());
        for (auto &c : n) c = (char)toupper((unsigned char)c);
        const alg_desc *d = kind == 8 ? nullptr : alg_find(n);
        if (kind == 8 ? n != "ML-KEM" : (!d || d->cls != kind)) return ST_NOT_SUPPORTED;
    }
    const void *t = &bcp_tables[kind - 1];
    if (!out || !tt_poke_copy(out, &t, sizeof t)) {
        ULONG_PTR info[2] = { 1, (ULONG_PTR)out };
        tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
        return ST_INVALID_PARAMETER;
    }
    return ST_OK;
}

TT_EXPORTS("bcrypt", bcrypt_cng,
    { "BCryptOpenAlgorithmProvider", (void *)tt_BCryptOpenAlgorithmProvider_wrap }, TT_X(BCryptCloseAlgorithmProvider),
    TT_X(BCryptGetProperty), TT_X(BCryptSetProperty),
    TT_X(BCryptCreateHash), TT_X(BCryptCreateMultiHash), TT_X(BCryptHashData), TT_X(BCryptFinishHash),
    TT_X(BCryptProcessMultiOperations), { "BCryptDestroyHash", (void *)tt_BCryptDestroyHash_wrap }, TT_X(BCryptDuplicateHash),
    TT_X(BCryptEncapsulate), TT_X(BCryptDecapsulate),
    TT_X(BCryptHash), TT_X(BCryptGenerateSymmetricKey), TT_X(BCryptDestroyKey), TT_X(BCryptEncrypt), TT_X(BCryptDecrypt),
    TT_X(BCryptDeriveKeyPBKDF2), TT_X(BCryptGetFipsAlgorithmMode), TT_X(BCryptGenerateKeyPair), TT_X(BCryptFinalizeKeyPair),
    TT_X(BCryptImportKeyPair), TT_X(BCryptExportKey), TT_X(BCryptImportKey), TT_X(BCryptSecretAgreement), TT_X(BCryptDestroySecret),
    TT_X(BCryptDeriveKey), TT_X(BCryptSignHash), TT_X(BCryptVerifySignature), TT_X(BCryptGenRandom),
    TT_X(BCryptDuplicateKey), TT_X(BCryptKeyDerivation), TT_X(BCryptDeriveKeyCapi), TT_X(BCryptEnumAlgorithms), TT_X(BCryptFreeBuffer),
    TT_X(BCryptAddContextFunction), TT_X(BCryptRemoveContextFunction), TT_X(BCryptAddContextFunctionProvider),
    TT_X(BCryptRemoveContextFunctionProvider), TT_X(BCryptEnumContextFunctions),
    TT_X(BCryptRegisterProvider), TT_X(BCryptUnregisterProvider),
    TT_X(BCryptEnumProviders), TT_X(BCryptEnumRegisteredProviders), TT_X(BCryptQueryProviderRegistration),
    TT_X(BCryptCreateContext), TT_X(BCryptDeleteContext), TT_X(BCryptEnumContexts),
    TT_X(BCryptConfigureContext), TT_X(BCryptQueryContextConfiguration),
    TT_X(BCryptConfigureContextFunction), TT_X(BCryptQueryContextFunctionConfiguration),
    TT_X(BCryptEnumContextFunctionProviders), TT_X(BCryptSetContextFunctionProperty), TT_X(BCryptQueryContextFunctionProperty),
    TT_X(BCryptResolveProviders), TT_X(BCryptRegisterConfigChangeNotify), TT_X(BCryptUnregisterConfigChangeNotify),
    TT_X(BCryptSetAuditingInterface),
    TT_X(GetAsymmetricEncryptionInterface), TT_X(GetCipherInterface), TT_X(GetHashInterface),
    TT_X(GetRngInterface), TT_X(GetSecretAgreementInterface), TT_X(GetSignatureInterface))
TT_EXPORTS("ncrypt", ncrypt,
    TT_X(NCryptOpenStorageProvider), TT_X(NCryptFreeObject), TT_X(NCryptIsKeyHandle), TT_X(NCryptFreeBuffer), TT_X(NCryptIsAlgSupported),
    TT_X(NCryptCreatePersistedKey), TT_X(NCryptFinalizeKey), TT_X(NCryptOpenKey), TT_X(NCryptDeleteKey), TT_X(NCryptGetProperty), TT_X(NCryptSetProperty),
    TT_X(NCryptImportKey), TT_X(NCryptExportKey), TT_X(NCryptSignHash), TT_X(NCryptVerifySignature), TT_X(NCryptEncrypt), TT_X(NCryptDecrypt),
    TT_X(NCryptCreateClaim), TT_X(NCryptEnumAlgorithms), TT_X(NCryptEnumKeys), TT_X(NCryptTranslateHandle),
    TT_X(NCryptSecretAgreement), TT_X(NCryptDeriveKey), TT_X(NCryptKeyDerivation), TT_X(NCryptVerifyClaim), TT_X(NCryptNotifyChangeKey),
    TT_X(NCryptEnumStorageProviders),
    TT_X(GetIsolationServerInterface), TT_X(GetKeyStorageInterface), TT_X(GetSChannelInterface),
    TT_X(NCryptSetAuditingInterface),
    TT_X(NCryptCreateProtectionDescriptor), TT_X(NCryptCloseProtectionDescriptor), TT_X(NCryptGetProtectionDescriptorInfo),
    TT_X(NCryptProtectSecret), TT_X(NCryptUnprotectSecret),
    TT_X(NCryptRegisterProtectionDescriptorName), TT_X(NCryptQueryProtectionDescriptorName),
    TT_X(NCryptStreamOpenToProtect), TT_X(NCryptStreamOpenToUnprotect), TT_X(NCryptStreamOpenToUnprotectEx),
    TT_X(NCryptStreamUpdate), TT_X(NCryptStreamClose),
    TT_X(NCryptOpenKeyProtector), TT_X(NCryptCloseKeyProtector), TT_X(NCryptDuplicateKeyProtectorHandle),
    TT_X(NCryptProtectKey), TT_X(NCryptUnprotectKey),
    TT_X(SslOpenProvider), TT_X(SslFreeObject), TT_X(SslFreeBuffer),
    TT_X(SslIncrementProviderReferenceCount), TT_X(SslDecrementProviderReferenceCount),
    TT_X(SslEnumProtocolProviders), TT_X(SslEnumCipherSuites), TT_X(SslEnumEccCurves),
    TT_X(SslLookupCipherSuiteInfo), TT_X(SslLookupCipherLengths), TT_X(SslGetCipherSuitePRFHashAlgorithm),
    TT_X(SslGetProviderProperty), TT_X(SslGetKeyProperty), TT_X(SslOpenPrivateKey), TT_X(SslCreateEphemeralKey),
    TT_X(SslCreateHandshakeHash), TT_X(SslHashHandshake), TT_X(SslComputeSessionHash), TT_X(SslComputeFinishedHash),
    TT_X(SslCreateClientAuthHash), TT_X(SslComputeClientAuthHash),
    TT_X(SslGeneratePreMasterKey), TT_X(SslGenerateMasterKey), TT_X(SslImportMasterKey), TT_X(SslGenerateSessionKeys),
    TT_X(SslExportKey), TT_X(SslImportKey), TT_X(SslEncryptPacket), TT_X(SslDecryptPacket),
    TT_X(SslSignHash), TT_X(SslVerifySignature), TT_X(SslExportKeyingMaterial), TT_X(SslComputeEapKeyBlock),
    TT_X(SslChangeNotify),
    /* Windows 24H2 NCrypt ML-KEM & TLS 1.3 / Session Ticket SSL Provider APIs */
    TT_X(NCryptEncapsulate), TT_X(NCryptDecapsulate),
    TT_X(SslCombineKeys), TT_X(SslDeriveSessionTicketKey), TT_X(SslDuplicateTranscriptHash),
    TT_X(SslEnumCipherSuitesEx), TT_X(SslEnumGroups),
    TT_X(SslExpandBinderKey), TT_X(SslExpandExporterMasterKey), TT_X(SslExpandNextGenTrafficKey),
    TT_X(SslExpandPreSharedKey), TT_X(SslExpandResumptionMasterKey), TT_X(SslExpandTrafficKeys),
    TT_X(SslExpandWriteKey), TT_X(SslExtractEarlyKey), TT_X(SslExtractHandshakeKey), TT_X(SslExtractMasterKey),
    TT_X(SslGetSessionTicketProtectionHeaderSize), TT_X(SslProtectSessionTicket), TT_X(SslUnprotectSessionTicket),
    /* BCRYPT.* forwarders exported by ncrypt.dll on Windows 10.0.26100 (60 exports) */
    { "BCryptOpenAlgorithmProvider", (void *)tt_BCryptOpenAlgorithmProvider_wrap }, TT_X(BCryptCloseAlgorithmProvider),
    TT_X(BCryptGetProperty), TT_X(BCryptSetProperty),
    TT_X(BCryptCreateHash), TT_X(BCryptCreateMultiHash), TT_X(BCryptHashData), TT_X(BCryptFinishHash),
    TT_X(BCryptProcessMultiOperations), { "BCryptDestroyHash", (void *)tt_BCryptDestroyHash_wrap }, TT_X(BCryptDuplicateHash),
    TT_X(BCryptEncapsulate), TT_X(BCryptDecapsulate),
    TT_X(BCryptHash), TT_X(BCryptGenerateSymmetricKey), TT_X(BCryptDestroyKey), TT_X(BCryptEncrypt), TT_X(BCryptDecrypt),
    TT_X(BCryptDeriveKeyPBKDF2), TT_X(BCryptGetFipsAlgorithmMode), TT_X(BCryptGenerateKeyPair), TT_X(BCryptFinalizeKeyPair),
    TT_X(BCryptImportKeyPair), TT_X(BCryptExportKey), TT_X(BCryptImportKey), TT_X(BCryptSecretAgreement), TT_X(BCryptDestroySecret),
    TT_X(BCryptDeriveKey), TT_X(BCryptSignHash), TT_X(BCryptVerifySignature), TT_X(BCryptGenRandom),
    TT_X(BCryptDuplicateKey), TT_X(BCryptKeyDerivation), TT_X(BCryptDeriveKeyCapi), TT_X(BCryptEnumAlgorithms), TT_X(BCryptFreeBuffer),
    TT_X(BCryptAddContextFunction), TT_X(BCryptRemoveContextFunction), TT_X(BCryptAddContextFunctionProvider),
    TT_X(BCryptRemoveContextFunctionProvider), TT_X(BCryptEnumContextFunctions),
    TT_X(BCryptRegisterProvider), TT_X(BCryptUnregisterProvider),
    TT_X(BCryptEnumProviders), TT_X(BCryptEnumRegisteredProviders), TT_X(BCryptQueryProviderRegistration),
    TT_X(BCryptCreateContext), TT_X(BCryptDeleteContext), TT_X(BCryptEnumContexts),
    TT_X(BCryptConfigureContext), TT_X(BCryptQueryContextConfiguration),
    TT_X(BCryptConfigureContextFunction), TT_X(BCryptQueryContextFunctionConfiguration),
    TT_X(BCryptEnumContextFunctionProviders), TT_X(BCryptSetContextFunctionProperty), TT_X(BCryptQueryContextFunctionProperty),
    TT_X(BCryptResolveProviders), TT_X(BCryptRegisterConfigChangeNotify), TT_X(BCryptUnregisterConfigChangeNotify),
    TT_X(BCryptSetAuditingInterface))
TT_EXPORTS("advapi32", capi,
    TT_X(CryptAcquireContextW), TT_X(CryptAcquireContextA), TT_X(CryptReleaseContext), TT_X(CryptContextAddRef),
    TT_X(CryptGenRandom), TT_X(CryptGetProvParam), TT_X(CryptEnumProvidersW), TT_X(CryptEnumProvidersA),
    TT_X(CryptEnumProviderTypesW), TT_X(CryptEnumProviderTypesA),
    TT_X(CryptGetDefaultProviderW), TT_X(CryptGetDefaultProviderA),
    TT_X(CryptSetProviderW), TT_X(CryptSetProviderA), TT_X(CryptSetProviderExW), TT_X(CryptSetProviderExA),
    TT_X(CryptCreateHash), TT_X(CryptSetHashParam), TT_X(CryptHashData), TT_X(CryptHashSessionKey),
    TT_X(CryptGetHashParam), TT_X(CryptDestroyHash), TT_X(CryptDuplicateHash), TT_X(CryptImportKey), TT_X(CryptDestroyKey),
    TT_X(CryptGenKey), TT_X(CryptDeriveKey), TT_X(CryptEncrypt), TT_X(CryptDecrypt), TT_X(CryptExportKey), TT_X(CryptGetKeyParam), TT_X(CryptSetKeyParam), TT_X(CryptGetUserKey),
    TT_X(CryptSignHashW), TT_X(CryptVerifySignatureW), TT_X(CryptSignHashA), TT_X(CryptVerifySignatureA), TT_X(CryptSetProvParam), TT_X(CryptDuplicateKey))
/* advapi32's SystemFunction006-035 (Windows: forwarded to cryptsp, which picks them up via loader.cpp's
 * cryptsp_name filter; 017/019 are advapi32-only aliases) */
TT_EXPORTS("advapi32", capi_sysfn,
    TT_X(SystemFunction006), TT_X(SystemFunction007), TT_X(SystemFunction008), { "SystemFunction009", (void *)tt_SystemFunction008 },
    TT_X(SystemFunction010), { "SystemFunction011", (void *)tt_SystemFunction010 },
    TT_X(SystemFunction012), TT_X(SystemFunction013),
    { "SystemFunction014", (void *)tt_SystemFunction012 }, { "SystemFunction015", (void *)tt_SystemFunction013 },
    { "SystemFunction016", (void *)tt_SystemFunction012 }, { "SystemFunction017", (void *)tt_SystemFunction013 },
    { "SystemFunction018", (void *)tt_SystemFunction012 }, { "SystemFunction019", (void *)tt_SystemFunction013 },
    { "SystemFunction020", (void *)tt_SystemFunction012 }, { "SystemFunction021", (void *)tt_SystemFunction013 },
    { "SystemFunction022", (void *)tt_SystemFunction012 }, { "SystemFunction023", (void *)tt_SystemFunction013 },
    TT_X(SystemFunction024), TT_X(SystemFunction025),
    { "SystemFunction026", (void *)tt_SystemFunction024 }, { "SystemFunction027", (void *)tt_SystemFunction025 },
    TT_X(SystemFunction030), { "SystemFunction031", (void *)tt_SystemFunction030 },
    TT_X(SystemFunction032), { "SystemFunction033", (void *)tt_SystemFunction032 },
    { "SystemFunction035", (void *)tt_CheckSignatureInFile })
TT_EXPORTS("cryptbase", cryptbase_fns,
    TT_X(SystemFunction001), TT_X(SystemFunction002), TT_X(SystemFunction003),
    TT_X(SystemFunction004), TT_X(SystemFunction005),
    TT_X(SystemFunction040), TT_X(SystemFunction041))
TT_EXPORTS("cryptsp", cryptsp_sig, TT_X(CheckSignatureInFile))
TT_EXPORTS("crypt32", crypt32_capi, { "CryptAcquireContextU", (void *)tt_CryptAcquireContextW })
TT_EXPORTS("rsaenh", rsaenh_csp,
    { "CPAcquireContext", (void *)tt_rsaenh_CPAcquireContext },
    { "CPAcquireContextW", (void *)tt_rsaenh_CPAcquireContextW },
    TT_X(CPReleaseContext), TT_X(CPGetProvParam), TT_X(CPSetProvParam), TT_X(CPGenRandom),
    TT_X(CPGenKey), TT_X(CPDeriveKey), TT_X(CPDestroyKey), TT_X(CPDuplicateKey),
    TT_X(CPExportKey), TT_X(CPImportKey), TT_X(CPGetUserKey), TT_X(CPGetKeyParam), TT_X(CPSetKeyParam),
    TT_X(CPEncrypt), TT_X(CPDecrypt),
    TT_X(CPCreateHash), TT_X(CPDestroyHash), TT_X(CPDuplicateHash),
    TT_X(CPHashData), TT_X(CPHashSessionKey), TT_X(CPGetHashParam), TT_X(CPSetHashParam),
    TT_X(CPSignHash), TT_X(CPVerifySignature),
    { "DllRegisterServer", (void *)tt_csp_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_csp_DllUnregisterServer })
TT_EXPORTS("rsabase", rsabase_csp,
    { "CPAcquireContext", (void *)tt_rsabase_CPAcquireContext },
    { "CPAcquireContextW", (void *)tt_rsabase_CPAcquireContextW },
    TT_X(CPReleaseContext), TT_X(CPGetProvParam), TT_X(CPSetProvParam), TT_X(CPGenRandom),
    TT_X(CPGenKey), TT_X(CPDeriveKey), TT_X(CPDestroyKey), TT_X(CPDuplicateKey),
    TT_X(CPExportKey), TT_X(CPImportKey), TT_X(CPGetUserKey), TT_X(CPGetKeyParam), TT_X(CPSetKeyParam),
    TT_X(CPEncrypt), TT_X(CPDecrypt),
    TT_X(CPCreateHash), TT_X(CPDestroyHash), TT_X(CPDuplicateHash),
    TT_X(CPHashData), TT_X(CPHashSessionKey), TT_X(CPGetHashParam), TT_X(CPSetHashParam),
    TT_X(CPSignHash), TT_X(CPVerifySignature),
    { "DllRegisterServer", (void *)tt_csp_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_csp_DllUnregisterServer })

/* SHA-256 for other subsystems (AppContainer SIDs) */
bool tt_sha256(const void *data, size_t n, uint8_t out[32])
{
    /* not EVP_Digest: each program start hashes the names of the network cards, and the first digest through EVP
     * sets up OpenSSL's provider and its list of names for it (4 million instructions) */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
    SHA256_CTX c;
    return SHA256_Init(&c) && SHA256_Update(&c, data, n) && SHA256_Final(out, &c);
#pragma GCC diagnostic pop
}
