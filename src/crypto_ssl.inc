/* CNG SSL Protocol Provider APIs (ncrypt.dll: Ssl* exports, included by crypto.cpp).
 *
 * Implements the 34 Ssl* CNG SSL provider exports backed by OpenSSL:
 *   - Provider lifecycle & enumeration (SslOpenProvider, SslEnumProtocolProviders,
 *     SslEnumCipherSuites, SslEnumEccCurves, SslLookupCipherSuiteInfo,
 *     SslLookupCipherLengths, SslGetCipherSuitePRFHashAlgorithm, SslGetProviderProperty,
 *     SslIncrementProviderReferenceCount, SslDecrementProviderReferenceCount)
 *   - Running handshake & client-auth hashes (SHA-256 / SHA-384 / MD5+SHA1)
 *   - Real TLS 1.2 PRF (P_SHA256 / P_SHA384) for Finished, MasterKey, SessionKeys,
 *     ExportKeyingMaterial (RFC 5705), and EAP-TLS KeyBlock (RFC 5216)
 *   - Real OpenSSL AES-GCM / AES-CBC packet encryption & decryption
 *   - Real OpenSSL ECDHE / RSA ephemeral keys, export/import, signing & verification
 */
#include <openssl/hmac.h>

namespace {
constexpr DWORD SSL_PROV_MAGIC = 0x504C5353u; /* 'SSLP' */
constexpr DWORD SSL_KEY_MAGIC  = 0x4B4C5353u; /* 'SSLK' */
constexpr DWORD SSL_HASH_MAGIC = 0x484C5353u; /* 'SSLH' */

constexpr DWORD SSL_MAX_NAME_SIZE_ = 64u;
constexpr DWORD SSL_CLIENT_FLAG_   = 0x00000001u;
constexpr DWORD SSL_SERVER_FLAG_   = 0x00000002u;

struct NCRYPT_SSL_CIPHER_SUITE_ {
    DWORD dwProtocol;
    DWORD dwCipherSuite;
    DWORD dwBaseCipherSuite;
    WCHAR szCipherSuite[SSL_MAX_NAME_SIZE_];
    WCHAR szCipher[SSL_MAX_NAME_SIZE_];
    DWORD dwCipherLen;
    DWORD dwCipherBlockLen;
    WCHAR szHash[SSL_MAX_NAME_SIZE_];
    DWORD dwHashLen;
    WCHAR szExchange[SSL_MAX_NAME_SIZE_];
    DWORD dwMinExchangeLen;
    DWORD dwMaxExchangeLen;
    WCHAR szCertificate[SSL_MAX_NAME_SIZE_];
    DWORD dwKeyType;
};

struct NCRYPT_SSL_CIPHER_LENGTHS_ {
    DWORD cbLength;
    DWORD dwHeaderLen;
    DWORD dwFixedLength;
    DWORD dwMaximumCipherLength;
    DWORD dwTrailerLen;
};

struct NCRYPT_SSL_ECC_CURVE_ {
    WCHAR szCurveName[SSL_MAX_NAME_SIZE_];
    DWORD dwCurveId;
    DWORD dwCurveType;
    DWORD dwFlags;
};

struct SslSuiteDesc {
    DWORD protocol;
    DWORD suite;
    const char *name;
    const char *cipher;
    DWORD cipher_bits;
    DWORD block_len;
    const char *hash;
    DWORD hash_bits;
    const char *exchange;
    DWORD min_exch;
    DWORD max_exch;
    const char *cert;
    DWORD key_type;
    bool is_gcm;
    bool sha384_prf;
};

const SslSuiteDesc kSslSuites[] = {
    { 0x0304, 0x1302, "TLS_AES_256_GCM_SHA384",                  "AES", 256, 16, "SHA384", 384, "ECDHE", 256, 521, "ECDSA", 0, true,  true  },
    { 0x0304, 0x1301, "TLS_AES_128_GCM_SHA256",                  "AES", 128, 16, "SHA256", 256, "ECDHE", 256, 521, "ECDSA", 0, true,  false },
    { 0x0303, 0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "AES", 256, 16, "SHA384", 384, "ECDH",  256, 521, "ECDSA", 0, true,  true  },
    { 0x0303, 0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "AES", 128, 16, "SHA256", 256, "ECDH",  256, 521, "ECDSA", 0, true,  false },
    { 0x0303, 0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",   "AES", 256, 16, "SHA384", 384, "ECDH",  256, 521, "RSA",   0, true,  true  },
    { 0x0303, 0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",   "AES", 128, 16, "SHA256", 256, "ECDH",  256, 521, "RSA",   0, true,  false },
    { 0x0303, 0xC028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",   "AES", 256, 16, "SHA384", 384, "ECDH",  256, 521, "RSA",   0, false, true  },
    { 0x0303, 0xC027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",   "AES", 128, 16, "SHA256", 256, "ECDH",  256, 521, "RSA",   0, false, false },
    { 0x0303, 0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384",         "AES", 256, 16, "SHA384", 384, "RSA",  1024, 4096, "RSA",  0, true,  true  },
    { 0x0303, 0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256",         "AES", 128, 16, "SHA256", 256, "RSA",  1024, 4096, "RSA",  0, true,  false },
    { 0x0303, 0x003D, "TLS_RSA_WITH_AES_256_CBC_SHA256",         "AES", 256, 16, "SHA256", 256, "RSA",  1024, 4096, "RSA",  0, false, false },
    { 0x0303, 0x003C, "TLS_RSA_WITH_AES_128_CBC_SHA256",         "AES", 128, 16, "SHA256", 256, "RSA",  1024, 4096, "RSA",  0, false, false },
};

const SslSuiteDesc *ssl_find_suite(DWORD protocol, DWORD suite)
{
    for (const auto &s : kSslSuites)
        if (s.suite == suite && (protocol == 0 || s.protocol == protocol || (protocol == 0x0303 && s.protocol == 0x0303)))
            return &s;
    for (const auto &s : kSslSuites)
        if (s.suite == suite) return &s;
    return nullptr;
}

void ssl_copy_wstr64(WCHAR dst[SSL_MAX_NAME_SIZE_], const char *src)
{
    memset(dst, 0, SSL_MAX_NAME_SIZE_ * sizeof(WCHAR));
    if (!src) return;
    size_t i = 0;
    for (; src[i] && i + 1 < SSL_MAX_NAME_SIZE_; i++) dst[i] = (WCHAR)(unsigned char)src[i];
}

void ssl_fill_suite(NCRYPT_SSL_CIPHER_SUITE_ *dst, const SslSuiteDesc &s)
{
    memset(dst, 0, sizeof(*dst));
    dst->dwProtocol = s.protocol;
    dst->dwCipherSuite = s.suite;
    dst->dwBaseCipherSuite = s.suite;
    ssl_copy_wstr64(dst->szCipherSuite, s.name);
    ssl_copy_wstr64(dst->szCipher, s.cipher);
    dst->dwCipherLen = s.cipher_bits;
    dst->dwCipherBlockLen = s.block_len;
    ssl_copy_wstr64(dst->szHash, s.hash);
    dst->dwHashLen = s.hash_bits;
    ssl_copy_wstr64(dst->szExchange, s.exchange);
    dst->dwMinExchangeLen = s.min_exch;
    dst->dwMaxExchangeLen = s.max_exch;
    ssl_copy_wstr64(dst->szCertificate, s.cert);
    dst->dwKeyType = s.key_type;
}

struct ssl_obj {
    DWORD magic;
    std::atomic<LONG> refs { 1 };
};
struct ssl_prov : ssl_obj {
    LONG handles = 1; /* guarded by ssl_state().lock */
    ssl_prov() { magic = SSL_PROV_MAGIC; }
};
struct SslCleanBuf {
    BYTE *p = nullptr;
    size_t n = 0;
    SslCleanBuf() = default;
    SslCleanBuf(const SslCleanBuf &) = delete;
    SslCleanBuf &operator=(const SslCleanBuf &) = delete;
    SslCleanBuf(SslCleanBuf &&o) noexcept : p(o.p), n(o.n) { o.p = nullptr; o.n = 0; }
    SslCleanBuf &operator=(SslCleanBuf &&o) noexcept {
        if (this != &o) { reset(); p = o.p; n = o.n; o.p = nullptr; o.n = 0; }
        return *this;
    }
    ~SslCleanBuf() { reset(); }
    void reset() { if (p) { OPENSSL_cleanse(p, n); free(p); p = nullptr; } n = 0; }
    bool alloc(size_t sz) {
        reset();
        if (!sz) return true;
        BYTE *q = (BYTE *)malloc(sz);
        if (!q) return false;
        p = q; n = sz;
        return true;
    }
    bool copy_from(const void *src, size_t sz) {
        if (!alloc(sz)) return false;
        if (sz) memcpy(p, src, sz);
        return true;
    }
    BYTE *data() { return p; }
    const BYTE *data() const { return p; }
    size_t size() const { return n; }
    bool empty() const { return n == 0; }
};

bool ssl_peek_cstr_len(const char *s, size_t *out)
{
    if (!s) return false;
    for (size_t n = 0;;) {
        uint8_t c = 0;
        if (!tt_peek_u8(s + n, &c)) return false;
        if (!c) { *out = n; return true; }
        n++;
    }
}

bool ssl_fits_long(size_t n)
{
    if constexpr (sizeof(long) >= 8) return true;
    else return n <= (size_t)LONG_MAX;
}

enum SslKeyKind { SSLK_PREMASTER = 1, SSLK_MASTER = 2, SSLK_SESSION = 3, SSLK_ASYM = 4 };
struct ssl_key : ssl_obj {
    SslKeyKind kind = SSLK_SESSION;
    DWORD protocol = 0x0303;
    DWORD suite = 0xC02F;
    bool is_gcm = true;
    bool sha384_prf = false;
    std::vector<BYTE> secret;  /* premaster / master / symmetric key (shared with TLS 1.3 in crypto.cpp) */
    SslCleanBuf big_secret;    /* fallible storage for unbounded caller-supplied premaster secret */
    std::vector<BYTE> iv;      /* implicit IV (4 bytes for GCM, 16 bytes for CBC) */
    std::vector<BYTE> mac_key; /* MAC key for CBC suites */
    EVP_PKEY *pkey = nullptr;  /* for SSLK_ASYM */
    tt::CallMutex ctx_lock;
    EVP_CIPHER_CTX *enc_ctx = nullptr;
    EVP_CIPHER_CTX *dec_ctx = nullptr;
    ssl_key() { magic = SSL_KEY_MAGIC; }
    ~ssl_key() {
        if (enc_ctx) EVP_CIPHER_CTX_free(enc_ctx);
        if (dec_ctx) EVP_CIPHER_CTX_free(dec_ctx);
        if (!secret.empty()) OPENSSL_cleanse(secret.data(), secret.size());
        if (!mac_key.empty()) OPENSSL_cleanse(mac_key.data(), mac_key.size());
        if (pkey) EVP_PKEY_free(pkey);
    }
    const BYTE *secret_data() const { return big_secret.size() ? big_secret.data() : secret.data(); }
    size_t secret_size() const { return big_secret.size() ? big_secret.size() : secret.size(); }
};
struct ssl_hash : ssl_obj {
    tt::CallMutex lock;   /* obj_lock */
    DWORD protocol = 0x0303;
    DWORD suite = 0xC02F;
    const EVP_MD *md = nullptr;
    EVP_MD_CTX *ctx = nullptr;
    EVP_MD_CTX *md5_ctx = nullptr; /* for TLS 1.0/1.1 dual hash */
    ssl_hash() { magic = SSL_HASH_MAGIC; }
    ~ssl_hash() {
        if (ctx) EVP_MD_CTX_free(ctx);
        if (md5_ctx) EVP_MD_CTX_free(md5_ctx);
    }
};

struct SslState {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::set<void *> handles;
};
pthread_once_t g_ssl_state_once = PTHREAD_ONCE_INIT;
SslState *g_ssl_state = nullptr;
alignas(SslState) unsigned char g_ssl_state_buf[sizeof(SslState)];
void ssl_state_construct(void)
{
    SslState *s = new (g_ssl_state_buf) SslState();
    __atomic_store_n(&g_ssl_state, s, __ATOMIC_RELEASE);
}
WINAPI __attribute__((noinline, cold)) SslState *ssl_state_init()
{
    pthread_once(&g_ssl_state_once, ssl_state_construct);
    return __atomic_load_n(&g_ssl_state, __ATOMIC_ACQUIRE);
}
inline SslState &ssl_state()
{
    SslState *s = __atomic_load_n(&g_ssl_state, __ATOMIC_ACQUIRE);
    return __builtin_expect(s != nullptr, 1) ? *s : *ssl_state_init();
}

bool ssl_register(ssl_obj *o)
{
    auto &st = ssl_state();
    tt::SysvScopedLock lk(st.lock);
    if (!tt::try_alloc_probe(sizeof(void *) + 64u)) return false;
    st.handles.insert(o);
    return true;
}
WINAPI __attribute__((noinline)) void ssl_put(ssl_obj *o)
{
    if (!o || o->refs.fetch_sub(1, std::memory_order_acq_rel) != 1) return;
    DWORD m = o->magic;
    tt::kill_magic(o->magic);
    if (m == SSL_PROV_MAGIC) delete (ssl_prov *)o;
    else if (m == SSL_KEY_MAGIC) delete (ssl_key *)o;
    else if (m == SSL_HASH_MAGIC) delete (ssl_hash *)o;
}
void obj_put(ssl_hash *h) { ssl_put(h); }   /* for obj_lock */
template <class T> WINAPI T *ssl_get(ULONG_PTR h, DWORD magic)
{
    auto &st = ssl_state();
    tt::ScopedLock lk(st.lock);
    if (!h || !st.handles.count((void *)h)) return nullptr;
    T *t = (T *)h;
    if (t->magic != magic) return nullptr;
    t->refs.fetch_add(1, std::memory_order_relaxed);
    return t;
}
template <class T> T *ssl_get_sysv(ULONG_PTR h, DWORD magic)
{
    auto &st = ssl_state();
    tt::SysvScopedLock lk(st.lock);
    if (!h || !st.handles.count((void *)h)) return nullptr;
    T *t = (T *)h;
    if (t->magic != magic) return nullptr;
    t->refs.fetch_add(1, std::memory_order_relaxed);
    return t;
}
bool ssl_close(ULONG_PTR h)
{
    ssl_obj *o = nullptr;
    {
        auto &st = ssl_state();
        tt::SysvScopedLock lk(st.lock);
        if (!h || !st.handles.count((void *)h)) return false;
        o = (ssl_obj *)h;
        if (o->magic == SSL_PROV_MAGIC && --((ssl_prov *)o)->handles > 0) {
            /* still held by additional provider handle reference(s) */
        } else {
            st.handles.erase((void *)h);
        }
    }
    ssl_put(o);
    return true;
}
LONG ssl_publish(ssl_obj *o, ULONG_PTR *ph_out)
{
    o->refs.fetch_add(1, std::memory_order_relaxed); /* pin address against ABA during poke */
    if (!ssl_register(o)) {
        o->refs.fetch_sub(1, std::memory_order_relaxed);
        ssl_put(o);
        return NTE_NO_MEMORY__;
    }
    LONG rc = 0;
    if (!tt_poke(ph_out, (ULONG_PTR)o)) {
        ssl_close((ULONG_PTR)o);
        rc = NTE_INVALID_PARAMETER__;
    }
    ssl_put(o);
    return rc;
}

std::atomic<EVP_MAC *> ssl_hmac_cache { nullptr };
const EVP_MAC *ssl_hmac_mac()
{
    EVP_MAC *m = ssl_hmac_cache.load(std::memory_order_acquire);
    if (m) return m;
    m = EVP_MAC_fetch(nullptr, "HMAC", nullptr);
    if (!m) return nullptr;
    EVP_MAC *exp = nullptr;
    if (!ssl_hmac_cache.compare_exchange_strong(exp, m)) { EVP_MAC_free(m); m = exp; }
    return m;
}

/* RFC 5246 TLS 1.2 PRF: P_hash(secret, label + seed) */
bool tls_prf(const EVP_MD *md, const BYTE *secret, size_t nsecret,
             const char *label, const BYTE *seed, size_t nseed,
             BYTE *out, size_t nout, bool *oom = nullptr)
{
    if (oom) *oom = false;
    if (!md || !out || nsecret > (size_t)INT_MAX) return false;
    if (nout == 0) return true;
    int md_sz = EVP_MD_size(md);
    if (md_sz <= 0 || md_sz > EVP_MAX_MD_SIZE) return false;
    size_t llab = label ? strlen(label) : 0;
    const EVP_MAC *mac = ssl_hmac_mac();
    if (!mac) { ERR_clear_error(); return false; }
    EVP_MAC_CTX *mctx = EVP_MAC_CTX_new(const_cast<EVP_MAC *>(mac));
    if (!mctx) {
        if (oom) *oom = true;
        ERR_clear_error();
        return false;
    }
    OSSL_PARAM params[2] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, (char *)EVP_MD_get0_name(md), 0),
        OSSL_PARAM_construct_end()
    };
    static const BYTE empty = 0;
    const BYTE *kp = (secret && nsecret) ? secret : &empty;
    unsigned char a[EVP_MAX_MD_SIZE];
    unsigned char next_a[EVP_MAX_MD_SIZE];
    unsigned char block[EVP_MAX_MD_SIZE];
    size_t alen = 0;
    bool ok = EVP_MAC_init(mctx, kp, nsecret, params) == 1 &&
              (!llab || EVP_MAC_update(mctx, (const BYTE *)label, llab) == 1) &&
              (!nseed || EVP_MAC_update(mctx, seed, nseed) == 1) &&
              EVP_MAC_final(mctx, a, &alen, sizeof(a)) == 1 && alen == (size_t)md_sz;
    if (ok) {
        size_t pos = 0;
        while (pos < nout) {
            size_t blen = 0;
            if (EVP_MAC_init(mctx, nullptr, 0, nullptr) != 1 ||
                EVP_MAC_update(mctx, a, alen) != 1 ||
                (llab && EVP_MAC_update(mctx, (const BYTE *)label, llab) != 1) ||
                (nseed && EVP_MAC_update(mctx, seed, nseed) != 1) ||
                EVP_MAC_final(mctx, block, &blen, sizeof(block)) != 1) {
                ok = false;
                break;
            }
            size_t take = std::min<size_t>(blen, nout - pos);
            memcpy(out + pos, block, take);
            pos += take;
            if (pos < nout) {
                size_t nlen = 0;
                if (EVP_MAC_init(mctx, nullptr, 0, nullptr) != 1 ||
                    EVP_MAC_update(mctx, a, alen) != 1 ||
                    EVP_MAC_final(mctx, next_a, &nlen, sizeof(next_a)) != 1) {
                    ok = false;
                    break;
                }
                memcpy(a, next_a, nlen);
                alen = nlen;
            }
        }
    }
    EVP_MAC_CTX_free(mctx);
    OPENSSL_cleanse(a, sizeof(a));
    OPENSSL_cleanse(next_a, sizeof(next_a));
    OPENSSL_cleanse(block, sizeof(block));
    if (!ok) ERR_clear_error();
    return ok;
}

bool ssl_digest_dup(ssl_hash *h, BYTE *out, unsigned int *out_len)
{
    tt::CallLock lk(&h->lock);
    if (!h->ctx) return false;
    EVP_MD_CTX *dup = EVP_MD_CTX_new();
    if (!dup) return false;
    bool ok = EVP_MD_CTX_copy_ex(dup, h->ctx) == 1 && EVP_DigestFinal_ex(dup, out, out_len) == 1;
    EVP_MD_CTX_free(dup);
    return ok;
}

const EVP_MD *ssl_md_by_name(const WCHAR *alg)
{
    if (!alg) return EVP_sha256();
    std::string s;
    if (!cng_read_wstr(alg, s)) return nullptr;
    s = cng_upper(s);
    if (s == "SHA256") return EVP_sha256();
    if (s == "SHA384") return EVP_sha384();
    if (s == "SHA512") return EVP_sha512();
    if (s == "SHA1")   return EVP_sha1();
    if (s == "MD5")    return EVP_md5();
    return nullptr;
}

struct NCryptBuffer_ { ULONG cbBuffer; ULONG BufferType; void *pvBuffer; };
struct NCryptBufferDesc_ { ULONG ulVersion; ULONG cBuffers; NCryptBuffer_ *pBuffers; };

bool ssl_extract_randoms(const NCryptBufferDesc_ *desc, tt::TryBuf &client_rnd, tt::TryBuf &server_rnd)
{
    constexpr ULONG NCRYPTBUFFER_SSL_CLIENT_RANDOM_ = 20u;
    constexpr ULONG NCRYPTBUFFER_SSL_SERVER_RANDOM_ = 21u;
    NCryptBufferDesc_ d{};
    size_t arr_bytes = 0;
    if (!desc || !tt_peek_copy(&d, desc, sizeof(d)) || d.cBuffers == 0 || !d.pBuffers ||
        !tt::checked_mul((size_t)d.cBuffers, sizeof(NCryptBuffer_), &arr_bytes) ||
        !tt_mem_readable(d.pBuffers, arr_bytes))
        return true;
    BYTE chunk[2048];
    for (ULONG i = 0; i < d.cBuffers; i++) {
        NCryptBuffer_ b{};
        if (!tt_peek_copy(&b, d.pBuffers + i, sizeof(b))) break;
        if (!b.pvBuffer || b.cbBuffer == 0)
            continue;
        if (b.BufferType != NCRYPTBUFFER_SSL_CLIENT_RANDOM_ && b.BufferType != NCRYPTBUFFER_SSL_SERVER_RANDOM_)
            continue;
        tt::TryBuf tmp;
        bool bad_ptr = false;
        for (ULONG off = 0; off < b.cbBuffer;) {
            size_t take = std::min<size_t>((size_t)(b.cbBuffer - off), sizeof chunk);
            if (!tt_peek_copy(chunk, (const BYTE *)b.pvBuffer + off, take)) { bad_ptr = true; break; }
            if (!tmp.append(chunk, take)) return false;
            off += (ULONG)take;
        }
        if (bad_ptr) continue;
        if (b.BufferType == NCRYPTBUFFER_SSL_CLIENT_RANDOM_) client_rnd = std::move(tmp);
        else server_rnd = std::move(tmp);
    }
    return true;
}
}

static WINAPI LONG tt_SslOpenProvider(ULONG_PTR *ph_prov, const WCHAR *prov_name, DWORD flags)
{
    if (flags != 0) return NTE_BAD_FLAGS__;
    if (!ph_prov || !tt_mem_writable(ph_prov, sizeof(*ph_prov)) || !tt_poke(ph_prov, (ULONG_PTR)0))
        return NTE_INVALID_PARAMETER__;
    if (prov_name) {
        std::string s;
        if (!cng_read_wstr(prov_name, s)) return NTE_INVALID_PARAMETER__;
        if (cng_upper(s) != "MICROSOFT SSL PROTOCOL PROVIDER") return NTE_NOT_FOUND__;
    }
    auto *p = new (std::nothrow) ssl_prov();
    if (!p) return NTE_NO_MEMORY__;
    return ssl_publish(p, ph_prov);
}

static WINAPI LONG tt_SslFreeObject(ULONG_PTR h_obj, DWORD flags)
{
    (void)flags;
    if (ssl_close(h_obj)) return 0;
    /* Also allow freeing NCrypt key handles passed to Ssl* APIs */
    if (nc_close(h_obj)) return 0;
    return NTE_INVALID_HANDLE__;
}

static WINAPI LONG tt_SslFreeBuffer(void *pv)
{
    if (pv) tt_heap_free(pv);
    return 0;
}

static WINAPI LONG tt_SslIncrementProviderReferenceCount(ULONG_PTR h_prov)
{
    auto &st = ssl_state();
    tt::ScopedLock lk(st.lock);
    if (!h_prov || !st.handles.count((void *)h_prov)) return NTE_INVALID_HANDLE__;
    ssl_obj *o = (ssl_obj *)h_prov;
    if (o->magic != SSL_PROV_MAGIC) return NTE_INVALID_HANDLE__;
    ((ssl_prov *)o)->handles++;
    o->refs.fetch_add(1, std::memory_order_relaxed);
    return 0;
}

static WINAPI LONG tt_SslDecrementProviderReferenceCount(ULONG_PTR h_prov)
{
    ssl_obj *o = nullptr;
    {
        auto &st = ssl_state();
        tt::SysvScopedLock lk(st.lock);
        if (!h_prov || !st.handles.count((void *)h_prov)) return NTE_INVALID_HANDLE__;
        o = (ssl_obj *)h_prov;
        if (o->magic != SSL_PROV_MAGIC) return NTE_INVALID_HANDLE__;
        if (--((ssl_prov *)o)->handles == 0) st.handles.erase((void *)h_prov);
    }
    ssl_put(o);
    return 0;
}

static WINAPI LONG tt_SslEnumProtocolProviders(DWORD *count, void **list, DWORD flags)
{
    if (flags != 0) return NTE_BAD_FLAGS__;
    if (!count || !list || !tt_mem_writable(count, sizeof(*count)) || !tt_mem_writable(list, sizeof(*list)))
        return NTE_INVALID_PARAMETER__;
    struct ProvName { WCHAR *name; WCHAR *comment; };
    std::vector<WCHAR> wn = cr::u2w("Microsoft SSL Protocol Provider");
    size_t total = sizeof(ProvName) + wn.size() * sizeof(WCHAR) * 2;
    BYTE *b = (BYTE *)tt_local_alloc(total, true);
    if (!b) return NTE_NO_MEMORY__;
    ProvName *pn = (ProvName *)b;
    WCHAR *s1 = (WCHAR *)(b + sizeof(ProvName));
    WCHAR *s2 = s1 + wn.size();
    memcpy(s1, wn.data(), wn.size() * sizeof(WCHAR));
    memcpy(s2, wn.data(), wn.size() * sizeof(WCHAR));
    pn->name = s1;
    pn->comment = s2;
    DWORD one = 1;
    void *out_b = b;
    if (!tt_poke_copy(count, &one, sizeof(one)) || !tt_poke_copy(list, &out_b, sizeof(out_b))) {
        tt_poke(count, (DWORD)0);
        tt_heap_free(b);
        return NTE_INVALID_PARAMETER__;
    }
    return 0;
}

static WINAPI LONG tt_SslEnumCipherSuites(ULONG_PTR h_prov, ULONG_PTR h_priv_key, NCRYPT_SSL_CIPHER_SUITE_ **pp_suite,
                                          void **pp_enum_state, DWORD flags)
{
    (void)h_priv_key;
    if (flags != 0) return NTE_BAD_FLAGS__;
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!pp_suite || !pp_enum_state || !tt_mem_writable(pp_suite, sizeof(*pp_suite)) ||
        !tt_mem_writable(pp_enum_state, sizeof(*pp_enum_state)))
        return NTE_INVALID_PARAMETER__;
    if (!tt_poke(pp_suite, (NCRYPT_SSL_CIPHER_SUITE_ *)nullptr)) return NTE_INVALID_PARAMETER__;
    void *state = nullptr;
    if (!tt_peek_copy(&state, pp_enum_state, sizeof(state))) return NTE_INVALID_PARAMETER__;
    size_t pos = 0;
    if (state) {
        if (!tt_mem_writable(state, sizeof(size_t)) || !tt_peek_copy(&pos, state, sizeof(pos)))
            return NTE_INVALID_PARAMETER__;
    }
    constexpr size_t nsuites = sizeof(kSslSuites) / sizeof(kSslSuites[0]);
    if (pos >= nsuites) return NTE_NO_MORE_ITEMS__;
    auto *out = (NCRYPT_SSL_CIPHER_SUITE_ *)tt_local_alloc(sizeof(NCRYPT_SSL_CIPHER_SUITE_), true);
    if (!out) return NTE_NO_MEMORY__;
    ssl_fill_suite(out, kSslSuites[pos]);
    bool alloc_state = (state == nullptr);
    if (alloc_state) {
        state = tt_local_alloc(sizeof(size_t), true);
        if (!state) { tt_heap_free(out); return NTE_NO_MEMORY__; }
    }
    size_t next_pos = pos + 1;
    if (!tt_poke_copy(state, &next_pos, sizeof(next_pos))) {
        if (alloc_state) tt_heap_free(state);
        tt_heap_free(out);
        return NTE_INVALID_PARAMETER__;
    }
    if (!tt_poke(pp_suite, out)) {
        if (alloc_state) tt_heap_free(state);
        tt_heap_free(out);
        return NTE_INVALID_PARAMETER__;
    }
    if (alloc_state && !tt_poke(pp_enum_state, state)) {
        tt_poke(pp_suite, (NCRYPT_SSL_CIPHER_SUITE_ *)nullptr);
        tt_heap_free(state);
        tt_heap_free(out);
        return NTE_INVALID_PARAMETER__;
    }
    return 0;
}

static WINAPI LONG tt_SslEnumEccCurves(ULONG_PTR h_prov, DWORD *count, NCRYPT_SSL_ECC_CURVE_ **list, DWORD flags)
{
    if (flags != 0) return NTE_BAD_FLAGS__;
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!count || !list || !tt_mem_writable(count, sizeof(*count)) || !tt_mem_writable(list, sizeof(*list)))
        return NTE_INVALID_PARAMETER__;
    struct CurveEnt { const char *name; DWORD id; };
    static const CurveEnt curves[] = {
        { "nistP256", 23 }, { "nistP384", 24 }, { "nistP521", 25 }, { "curve25519", 29 }
    };
    constexpr DWORD n = (DWORD)(sizeof(curves) / sizeof(curves[0]));
    auto *arr = (NCRYPT_SSL_ECC_CURVE_ *)tt_local_alloc(n * sizeof(NCRYPT_SSL_ECC_CURVE_), true);
    if (!arr) return NTE_NO_MEMORY__;
    for (DWORD i = 0; i < n; i++) {
        ssl_copy_wstr64(arr[i].szCurveName, curves[i].name);
        arr[i].dwCurveId = curves[i].id;
        arr[i].dwCurveType = 1; /* prime curve */
        arr[i].dwFlags = 0;
    }
    DWORD cnt = n;
    NCRYPT_SSL_ECC_CURVE_ *out_arr = arr;
    if (!tt_poke_copy(count, &cnt, sizeof(cnt)) || !tt_poke_copy(list, &out_arr, sizeof(out_arr))) {
        tt_poke(count, (DWORD)0);
        tt_heap_free(arr);
        return NTE_INVALID_PARAMETER__;
    }
    return 0;
}

static WINAPI LONG tt_SslLookupCipherSuiteInfo(ULONG_PTR h_prov, DWORD protocol, DWORD suite, DWORD key_type,
                                              NCRYPT_SSL_CIPHER_SUITE_ *out, DWORD flags)
{
    (void)key_type; (void)flags;
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!out || !tt_mem_writable(out, sizeof(*out))) return NTE_INVALID_PARAMETER__;
    const SslSuiteDesc *s = ssl_find_suite(protocol, suite);
    if (!s) return NTE_NOT_FOUND__;
    ssl_fill_suite(out, *s);
    return 0;
}

static WINAPI LONG tt_SslLookupCipherLengths(ULONG_PTR h_prov, DWORD protocol, DWORD suite, DWORD key_type,
                                             NCRYPT_SSL_CIPHER_LENGTHS_ *out, DWORD cb_out, DWORD flags)
{
    (void)key_type; (void)flags;
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!out || cb_out < sizeof(*out) || !tt_mem_writable(out, sizeof(*out))) return NTE_INVALID_PARAMETER__;
    const SslSuiteDesc *s = ssl_find_suite(protocol, suite);
    if (!s) return NTE_NOT_FOUND__;
    out->cbLength = sizeof(*out);
    if (s->is_gcm) {
        out->dwHeaderLen = 8;  /* 8-byte explicit nonce */
        out->dwFixedLength = 0;
        out->dwMaximumCipherLength = 16384 + 24;
        out->dwTrailerLen = 16; /* 16-byte GCM tag */
    } else {
        out->dwHeaderLen = 16; /* explicit IV */
        out->dwFixedLength = 16;
        out->dwMaximumCipherLength = 16384 + 64;
        out->dwTrailerLen = (s->hash_bits / 8) + 16;
    }
    return 0;
}

static WINAPI LONG tt_SslGetCipherSuitePRFHashAlgorithm(ULONG_PTR h_prov, DWORD protocol, DWORD suite, DWORD key_type,
                                                       WCHAR prf_hash[SSL_MAX_NAME_SIZE_], DWORD flags)
{
    (void)key_type; (void)flags;
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!prf_hash || !tt_mem_writable(prf_hash, SSL_MAX_NAME_SIZE_ * sizeof(WCHAR))) return NTE_INVALID_PARAMETER__;
    const SslSuiteDesc *s = ssl_find_suite(protocol, suite);
    if (!s) return NTE_NOT_FOUND__;
    ssl_copy_wstr64(prf_hash, s->sha384_prf ? "SHA384" : "SHA256");
    return 0;
}

static WINAPI LONG tt_SslGetProviderProperty(ULONG_PTR h_prov, const WCHAR *prop, BYTE **ppb_out, DWORD *pcb_out,
                                             void **pp_enum_state, DWORD flags)
{
    (void)pp_enum_state; (void)flags;
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!ppb_out || !pcb_out || !tt_mem_writable(ppb_out, sizeof(*ppb_out)) || !tt_mem_writable(pcb_out, sizeof(*pcb_out)))
        return NTE_INVALID_PARAMETER__;
    *ppb_out = nullptr;
    *pcb_out = 0;
    std::string ps;
    if (!cng_read_wstr(prop, ps)) return NTE_INVALID_PARAMETER__;
    if (cng_upper(ps) == "NAME") {
        std::vector<WCHAR> w = cr::u2w("Microsoft SSL Protocol Provider");
        size_t nb = w.size() * sizeof(WCHAR);
        BYTE *b = (BYTE *)tt_local_alloc(nb, true);
        if (!b) return NTE_NO_MEMORY__;
        memcpy(b, w.data(), nb);
        DWORD out_cb = (DWORD)nb;
        if (!tt_poke_copy(pcb_out, &out_cb, sizeof(out_cb)) ||
            !tt_poke_copy(ppb_out, &b, sizeof(b))) {
            tt_heap_free(b);
            return NTE_INVALID_PARAMETER__;
        }
        return 0;
    }
    if (cng_upper(ps) == "VERSION") {
        DWORD *v = (DWORD *)tt_local_alloc(sizeof(DWORD), true);
        if (!v) return NTE_NO_MEMORY__;
        *v = 0x00010000u;
        BYTE *vp = (BYTE *)v;
        DWORD out_cb = sizeof(DWORD);
        if (!tt_poke_copy(pcb_out, &out_cb, sizeof(out_cb)) ||
            !tt_poke_copy(ppb_out, &vp, sizeof(vp))) {
            tt_heap_free(v);
            return NTE_INVALID_PARAMETER__;
        }
        return 0;
    }
    return NTE_NOT_SUPPORTED__;
}

static WINAPI LONG tt_SslGetKeyProperty(ULONG_PTR h_key, const WCHAR *prop, BYTE **ppb_out, DWORD *pcb_out, DWORD flags)
{
    (void)flags;
    if (!ppb_out || !pcb_out || !tt_mem_writable(ppb_out, sizeof(*ppb_out)) || !tt_mem_writable(pcb_out, sizeof(*pcb_out)))
        return NTE_INVALID_PARAMETER__;
    *ppb_out = nullptr;
    *pcb_out = 0;
    std::string ps;
    if (!cng_read_wstr(prop, ps)) return NTE_INVALID_PARAMETER__;
    ssl_key *k = ssl_get<ssl_key>(h_key, SSL_KEY_MAGIC);
    if (!k) return NTE_INVALID_HANDLE__;
    std::string pu = cng_upper(ps);
    LONG rc = NTE_NOT_SUPPORTED__;
    if (pu == "LENGTH" || pu == "KEY LENGTH") {
        DWORD bits = 0;
        if (k->pkey) {
            DWORD b = (DWORD)EVP_PKEY_get_bits(k->pkey);
            bits = (EVP_PKEY_get_base_id(k->pkey) == EVP_PKEY_RSA) ? ((b + 7u) & ~7u) : b;
        } else {
            bits = (DWORD)(k->secret_size() * 8);
        }
        DWORD *v = (DWORD *)tt_local_alloc(sizeof(DWORD), true);
        if (!v) rc = NTE_NO_MEMORY__;
        else {
            *v = bits;
            BYTE *vp = (BYTE *)v;
            DWORD out_cb = sizeof(DWORD);
            if (!tt_poke_copy(pcb_out, &out_cb, sizeof(out_cb)) ||
                !tt_poke_copy(ppb_out, &vp, sizeof(vp))) {
                tt_heap_free(v);
                rc = NTE_INVALID_PARAMETER__;
            } else rc = 0;
        }
    } else if (pu == "ALGORITHM NAME") {
        const char *alg = k->pkey ? (EVP_PKEY_get_base_id(k->pkey) == EVP_PKEY_RSA ? "RSA" : "ECDH") : "AES";
        std::vector<WCHAR> w = cr::u2w(alg);
        size_t nb = w.size() * sizeof(WCHAR);
        BYTE *b = (BYTE *)tt_local_alloc(nb, true);
        if (!b) rc = NTE_NO_MEMORY__;
        else {
            memcpy(b, w.data(), nb);
            DWORD out_cb = (DWORD)nb;
            if (!tt_poke_copy(pcb_out, &out_cb, sizeof(out_cb)) ||
                !tt_poke_copy(ppb_out, &b, sizeof(b))) {
                tt_heap_free(b);
                rc = NTE_INVALID_PARAMETER__;
            } else rc = 0;
        }
    }
    ssl_put(k);
    return rc;
}

static WINAPI LONG tt_SslOpenPrivateKey(ULONG_PTR h_prov, ULONG_PTR *ph_key, const void *cert_ctx, DWORD flags)
{
    (void)flags;
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!ph_key || !tt_mem_writable(ph_key, sizeof(*ph_key)) || !cert_ctx || !tt_mem_readable(cert_ctx, sizeof(void *) * 4))
        return NTE_INVALID_PARAMETER__;
    *ph_key = 0;
    return NTE_BAD_KEYSET___;
}

static WINAPI LONG tt_SslCreateEphemeralKey(ULONG_PTR h_prov, ULONG_PTR *ph_key, DWORD protocol, DWORD suite,
                                            DWORD key_type, DWORD bit_len, BYTE *params, DWORD cb_params, DWORD flags)
{
    (void)key_type; (void)params; (void)cb_params; (void)flags;
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!ph_key || !tt_mem_writable(ph_key, sizeof(*ph_key)) || !tt_poke(ph_key, (ULONG_PTR)0))
        return NTE_INVALID_PARAMETER__;
    const SslSuiteDesc *s = ssl_find_suite(protocol, suite);
    EVP_PKEY *pk = nullptr;
    if (!s || !strcmp(s->exchange, "ECDH") || !strcmp(s->exchange, "ECDHE")) {
        const char *curve = (bit_len >= 521) ? "P-521" : (bit_len >= 384) ? "P-384" : "P-256";
        EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
        if (pctx && EVP_PKEY_keygen_init(pctx) == 1 &&
            EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, !strcmp(curve, "P-521") ? NID_secp521r1 :
                                                         !strcmp(curve, "P-384") ? NID_secp384r1 : NID_X9_62_prime256v1) == 1) {
            EVP_PKEY_keygen(pctx, &pk);
        }
        if (pctx) EVP_PKEY_CTX_free(pctx);
    } else {
        int rbits = (bit_len >= 1024 && bit_len <= 4096) ? (int)bit_len : 2048;
        EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
        if (pctx && EVP_PKEY_keygen_init(pctx) == 1 && EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, rbits) == 1)
            EVP_PKEY_keygen(pctx, &pk);
        if (pctx) EVP_PKEY_CTX_free(pctx);
    }
    if (!pk) { ERR_clear_error(); return NTE_FAIL__; }
    auto *k = new (std::nothrow) ssl_key();
    if (!k) { EVP_PKEY_free(pk); return NTE_NO_MEMORY__; }
    k->kind = SSLK_ASYM;
    k->protocol = protocol ? protocol : 0x0303;
    k->suite = suite ? suite : 0xC02F;
    k->is_gcm = s ? s->is_gcm : true;
    k->sha384_prf = s ? s->sha384_prf : false;
    k->pkey = pk;
    return ssl_publish(k, ph_key);
}

static WINAPI LONG tt_SslCreateHandshakeHash(ULONG_PTR h_prov, ULONG_PTR *ph_hash, DWORD protocol, DWORD suite, DWORD flags)
{
    if (flags != 0) return NTE_BAD_FLAGS__;
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!ph_hash || !tt_mem_writable(ph_hash, sizeof(*ph_hash)) || !tt_poke(ph_hash, (ULONG_PTR)0))
        return NTE_INVALID_PARAMETER__;
    const SslSuiteDesc *s = ssl_find_suite(protocol, suite);
    const EVP_MD *md = (s && s->sha384_prf) ? EVP_sha384() : EVP_sha256();
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx || EVP_DigestInit_ex(ctx, md, nullptr) != 1) {
        if (ctx) EVP_MD_CTX_free(ctx);
        return NTE_NO_MEMORY__;
    }
    auto *h = new (std::nothrow) ssl_hash();
    if (!h) { EVP_MD_CTX_free(ctx); return NTE_NO_MEMORY__; }
    h->protocol = protocol ? protocol : 0x0303;
    h->suite = suite;
    h->md = md;
    h->ctx = ctx;
    return ssl_publish(h, ph_hash);
}

static WINAPI LONG tt_SslHashHandshake(ULONG_PTR h_prov, ULONG_PTR h_hash, BYTE *pb_in, DWORD cb_in, DWORD flags)
{
    (void)flags;
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (cb_in > 0 && (!pb_in || !tt_mem_readable(pb_in, cb_in))) return NTE_INVALID_PARAMETER__;
    ssl_hash *h = ssl_get_sysv<ssl_hash>(h_hash, SSL_HASH_MAGIC);
    if (!h) return NTE_INVALID_HANDLE__;
    LONG rc = 0;
    {
        obj_lock lk(h);
        if (cb_in > 0 && EVP_DigestUpdate(h->ctx, pb_in, cb_in) != 1) rc = NTE_FAIL__;
    }
    ssl_put(h);
    return rc;
}

static WINAPI LONG tt_SslComputeSessionHash(ULONG_PTR h_prov, ULONG_PTR h_hash, DWORD protocol,
                                            BYTE *pb_out, DWORD cb_out, DWORD *pcb_res, DWORD flags)
{
    (void)protocol; (void)flags;
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!pcb_res || !tt_mem_writable(pcb_res, sizeof(*pcb_res))) return NTE_INVALID_PARAMETER__;
    ssl_hash *h = ssl_get_sysv<ssl_hash>(h_hash, SSL_HASH_MAGIC);
    if (!h) return NTE_INVALID_HANDLE__;
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    bool ok = ssl_digest_dup(h, digest, &dlen);
    ssl_put(h);
    if (!ok) return NTE_FAIL__;
    *pcb_res = dlen;
    if (!pb_out) return 0;
    if (cb_out < dlen) return NTE_BUFFER_TOO_SMALL__;
    if (!tt_mem_writable(pb_out, dlen)) return NTE_INVALID_PARAMETER__;
    memcpy(pb_out, digest, dlen);
    return 0;
}

static WINAPI LONG tt_SslComputeFinishedHash(ULONG_PTR h_prov, ULONG_PTR h_master, ULONG_PTR h_hash,
                                             BYTE *pb_out, DWORD cb_out, DWORD flags)
{
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!pb_out || cb_out == 0 || !tt_mem_writable(pb_out, cb_out)) return NTE_INVALID_PARAMETER__;
    ssl_key *mk = ssl_get<ssl_key>(h_master, SSL_KEY_MAGIC);
    if (!mk) return NTE_INVALID_HANDLE__;
    ssl_hash *h = ssl_get_sysv<ssl_hash>(h_hash, SSL_HASH_MAGIC);
    if (!h) { ssl_put(mk); return NTE_INVALID_HANDLE__; }
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    bool ok = ssl_digest_dup(h, digest, &dlen);
    const EVP_MD *prf_md = mk->sha384_prf ? EVP_sha384() : EVP_sha256();
    const char *label = (flags & SSL_SERVER_FLAG_) ? "server finished" : "client finished";
    bool prf_oom = false;
    if (ok) ok = tls_prf(prf_md, mk->secret_data(), mk->secret_size(), label, digest, dlen, pb_out, cb_out, &prf_oom);
    ssl_put(h);
    ssl_put(mk);
    return ok ? 0 : (prf_oom ? NTE_NO_MEMORY__ : NTE_FAIL__);
}

static WINAPI LONG tt_SslCreateClientAuthHash(ULONG_PTR h_prov, ULONG_PTR *ph_hash, DWORD protocol, DWORD suite,
                                              const WCHAR *alg_id, DWORD flags)
{
    if (flags != 0) return NTE_BAD_FLAGS__;
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!ph_hash || !tt_mem_writable(ph_hash, sizeof(*ph_hash)) || !tt_poke(ph_hash, (ULONG_PTR)0))
        return NTE_INVALID_PARAMETER__;
    const EVP_MD *md = ssl_md_by_name(alg_id);
    if (!md) return NTE_NOT_SUPPORTED__;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx || EVP_DigestInit_ex(ctx, md, nullptr) != 1) {
        if (ctx) EVP_MD_CTX_free(ctx);
        return NTE_NO_MEMORY__;
    }
    auto *h = new (std::nothrow) ssl_hash();
    if (!h) { EVP_MD_CTX_free(ctx); return NTE_NO_MEMORY__; }
    h->protocol = protocol;
    h->suite = suite;
    h->md = md;
    h->ctx = ctx;
    return ssl_publish(h, ph_hash);
}

static WINAPI LONG tt_SslComputeClientAuthHash(ULONG_PTR h_prov, ULONG_PTR h_master, ULONG_PTR h_hash, const WCHAR *alg_id,
                                               BYTE *pb_out, DWORD cb_out, DWORD *pcb_res, DWORD flags)
{
    (void)h_master; (void)alg_id; (void)flags;
    return tt_SslComputeSessionHash(h_prov, h_hash, 0x0303, pb_out, cb_out, pcb_res, 0);
}

static WINAPI LONG tt_SslGeneratePreMasterKey(ULONG_PTR h_prov, ULONG_PTR *ph_pmk, DWORD protocol, DWORD suite,
                                              BYTE *pb_secret, DWORD cb_secret, BYTE *pb_out, DWORD cb_out,
                                              DWORD *pcb_res, DWORD flags)
{
    (void)flags;
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!ph_pmk || !tt_mem_writable(ph_pmk, sizeof(*ph_pmk)) || !tt_poke(ph_pmk, (ULONG_PTR)0))
        return NTE_INVALID_PARAMETER__;
    SslCleanBuf pms;
    if (pb_secret && cb_secret > 0) {
        if ((size_t)cb_secret > (size_t)INT_MAX || !tt_mem_readable(pb_secret, cb_secret)) return NTE_INVALID_PARAMETER__;
        if (!pms.alloc(cb_secret)) return NTE_NO_MEMORY__;
        if (!tt_peek_copy(pms.data(), pb_secret, cb_secret)) return NTE_INVALID_PARAMETER__;
    } else {
        if (!pms.alloc(48)) return NTE_NO_MEMORY__;
        if (RAND_bytes(pms.data(), 48) != 1) { ERR_clear_error(); return NTE_FAIL__; }
        pms.data()[0] = (BYTE)((protocol >> 8) & 0xFF);
        pms.data()[1] = (BYTE)(protocol & 0xFF);
    }
    if (pcb_res) {
        if (!tt_mem_writable(pcb_res, sizeof(*pcb_res)) || !tt_poke(pcb_res, (DWORD)pms.size()))
            return NTE_INVALID_PARAMETER__;
    }
    if (pb_out) {
        if (cb_out < pms.size()) return NTE_BUFFER_TOO_SMALL__;
        if (!tt_mem_writable(pb_out, pms.size()) || !tt_poke_copy(pb_out, pms.data(), pms.size()))
            return NTE_INVALID_PARAMETER__;
    }
    const SslSuiteDesc *s = ssl_find_suite(protocol, suite);
    auto *k = new (std::nothrow) ssl_key();
    if (!k) return NTE_NO_MEMORY__;
    k->kind = SSLK_PREMASTER;
    k->protocol = protocol ? protocol : 0x0303;
    k->suite = suite ? suite : 0xC02F;
    k->is_gcm = s ? s->is_gcm : true;
    k->sha384_prf = s ? s->sha384_prf : false;
    if (pms.size() <= 4096) k->secret.assign(pms.data(), pms.data() + pms.size());
    else k->big_secret = std::move(pms);
    return ssl_publish(k, ph_pmk);
}

static WINAPI LONG tt_SslGenerateMasterKey(ULONG_PTR h_prov, ULONG_PTR h_priv, ULONG_PTR h_pub, ULONG_PTR *ph_master,
                                           DWORD protocol, DWORD suite, NCryptBufferDesc_ *params,
                                           BYTE *pb_out, DWORD cb_out, DWORD *pcb_res, DWORD flags)
{
    (void)flags;
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!ph_master || !tt_mem_writable(ph_master, sizeof(*ph_master))) return NTE_INVALID_PARAMETER__;
    if (!tt_poke(ph_master, (ULONG_PTR)0)) return NTE_INVALID_PARAMETER__;
    SslCleanBuf pms;
    EVP_PKEY *rsa_pub = nullptr;
    if (h_priv) {
        ssl_key *k1 = ssl_get<ssl_key>(h_priv, SSL_KEY_MAGIC);
        if (!k1) return NTE_INVALID_HANDLE__;
        if (k1->kind == SSLK_PREMASTER || k1->kind == SSLK_MASTER) {
            if (!pms.copy_from(k1->secret_data(), k1->secret_size())) { ssl_put(k1); return NTE_NO_MEMORY__; }
        } else if (k1->pkey && h_pub) {
            ssl_key *k2 = ssl_get<ssl_key>(h_pub, SSL_KEY_MAGIC);
            if (!k2 || !k2->pkey) {
                if (k2) ssl_put(k2);
                ssl_put(k1);
                return NTE_INVALID_HANDLE__;
            }
            EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new(k1->pkey, nullptr);
            size_t slen = 0;
            bool oom = false;
            bool ok = dctx && EVP_PKEY_derive_init(dctx) == 1 && EVP_PKEY_derive_set_peer(dctx, k2->pkey) == 1 &&
                      EVP_PKEY_derive(dctx, nullptr, &slen) == 1 && slen > 0;
            if (ok) {
                if (!pms.alloc(slen)) { ok = false; oom = true; }
                else if (EVP_PKEY_derive(dctx, pms.data(), &slen) == 1) pms.n = slen;
                else { pms.reset(); ok = false; }
            }
            if (dctx) EVP_PKEY_CTX_free(dctx);
            ssl_put(k2);
            if (!ok) {
                ERR_clear_error();
                ssl_put(k1);
                return oom ? NTE_NO_MEMORY__ : NTE_FAIL__;
            }
        } else {
            ssl_put(k1);
            return NTE_INVALID_HANDLE__;
        }
        ssl_put(k1);
    } else if (h_pub) {
        ssl_key *kpub = ssl_get<ssl_key>(h_pub, SSL_KEY_MAGIC);
        if (kpub) {
            if (kpub->kind == SSLK_PREMASTER || kpub->kind == SSLK_MASTER) {
                bool ok = pms.copy_from(kpub->secret_data(), kpub->secret_size());
                ssl_put(kpub);
                if (!ok) return NTE_NO_MEMORY__;
            } else if (kpub->pkey && EVP_PKEY_get_base_id(kpub->pkey) == EVP_PKEY_RSA) {
                EVP_PKEY_up_ref(kpub->pkey);
                rsa_pub = kpub->pkey;
                ssl_put(kpub);
            } else {
                ssl_put(kpub);
                return NTE_INVALID_PARAMETER__;
            }
        } else {
            EVP_PKEY *npk = cr::ncrypt_key_pkey(h_pub);
            if (!npk) return NTE_INVALID_HANDLE__;
            if (EVP_PKEY_get_base_id(npk) != EVP_PKEY_RSA) {
                EVP_PKEY_free(npk);
                return NTE_INVALID_PARAMETER__;
            }
            rsa_pub = npk;
        }
    }
    if (rsa_pub) {
        if (!pcb_res || !tt_mem_writable(pcb_res, sizeof(*pcb_res))) {
            EVP_PKEY_free(rsa_pub);
            return NTE_INVALID_PARAMETER__;
        }
        int rsz = EVP_PKEY_get_size(rsa_pub);
        if (rsz <= 0) {
            EVP_PKEY_free(rsa_pub);
            return NTE_FAIL__;
        }
        if (!pb_out) {
            DWORD out_sz = (DWORD)rsz;
            EVP_PKEY_free(rsa_pub);
            return tt_poke(pcb_res, out_sz) ? 0 : NTE_INVALID_PARAMETER__;
        }
        if (cb_out < (DWORD)rsz) {
            DWORD out_sz = (DWORD)rsz;
            EVP_PKEY_free(rsa_pub);
            return tt_poke(pcb_res, out_sz) ? NTE_BUFFER_TOO_SMALL__ : NTE_INVALID_PARAMETER__;
        }
        if (!tt_mem_writable(pb_out, (size_t)rsz)) {
            EVP_PKEY_free(rsa_pub);
            return NTE_INVALID_PARAMETER__;
        }
    }
    if (pms.empty()) {
        if (!pms.alloc(48)) { if (rsa_pub) EVP_PKEY_free(rsa_pub); return NTE_NO_MEMORY__; }
        if (RAND_bytes(pms.data(), 48) != 1) { ERR_clear_error(); if (rsa_pub) EVP_PKEY_free(rsa_pub); return NTE_FAIL__; }
        DWORD ver = protocol ? protocol : 0x0303u;
        pms.data()[0] = (BYTE)((ver >> 8) & 0xFF);
        pms.data()[1] = (BYTE)(ver & 0xFF);
    }
    SslCleanBuf ct;
    if (rsa_pub) {
        EVP_PKEY_CTX *ectx = EVP_PKEY_CTX_new(rsa_pub, nullptr);
        size_t clen = 0;
        bool oom = false;
        bool ok = ectx && EVP_PKEY_encrypt_init(ectx) == 1 &&
                  EVP_PKEY_CTX_set_rsa_padding(ectx, RSA_PKCS1_PADDING) == 1 &&
                  EVP_PKEY_encrypt(ectx, nullptr, &clen, pms.data(), pms.size()) == 1 && clen > 0;
        if (ok && clen > cb_out) {
            DWORD out_sz = (DWORD)clen;
            EVP_PKEY_CTX_free(ectx);
            EVP_PKEY_free(rsa_pub);
            return tt_poke(pcb_res, out_sz) ? NTE_BUFFER_TOO_SMALL__ : NTE_INVALID_PARAMETER__;
        }
        if (ok) {
            if (!ct.alloc(clen)) { ok = false; oom = true; }
            else if (EVP_PKEY_encrypt(ectx, ct.data(), &clen, pms.data(), pms.size()) == 1 && clen > 0) ct.n = clen;
            else { ct.reset(); ok = false; }
        }
        if (ectx) EVP_PKEY_CTX_free(ectx);
        EVP_PKEY_free(rsa_pub);
        rsa_pub = nullptr;
        if (!ok) {
            ERR_clear_error();
            return oom ? NTE_NO_MEMORY__ : NTE_FAIL__;
        }
    }
    tt::TryBuf crnd, srnd, seed;
    if (!ssl_extract_randoms(params, crnd, srnd) ||
        !seed.append(crnd.data(), crnd.size()) ||
        !seed.append(srnd.data(), srnd.size()))
        return NTE_NO_MEMORY__;
    const SslSuiteDesc *s = ssl_find_suite(protocol, suite);
    const EVP_MD *md = (s && s->sha384_prf) ? EVP_sha384() : EVP_sha256();
    SslCleanBuf master;
    if (!master.alloc(48)) return NTE_NO_MEMORY__;
    bool prf_oom = false;
    bool prf_ok = tls_prf(md, pms.data(), pms.size(), "master secret", (const BYTE *)seed.data(), seed.size(), master.data(), 48, &prf_oom);
    pms.reset();
    if (!prf_ok) return prf_oom ? NTE_NO_MEMORY__ : NTE_FAIL__;
    auto *mk = new (std::nothrow) ssl_key();
    if (!mk) return NTE_NO_MEMORY__;
    mk->kind = SSLK_MASTER;
    mk->protocol = protocol ? protocol : 0x0303;
    mk->suite = suite ? suite : 0xC02F;
    mk->is_gcm = s ? s->is_gcm : true;
    mk->sha384_prf = s ? s->sha384_prf : false;
    mk->secret.assign(master.data(), master.data() + master.size());
    if (!ct.empty()) {
        DWORD out_sz = (DWORD)ct.size();
        if (!tt_poke_copy(pb_out, ct.data(), ct.size()) || !tt_poke(pcb_res, out_sz)) {
            delete mk;
            return NTE_INVALID_PARAMETER__;
        }
    } else if (pcb_res && tt_mem_writable(pcb_res, sizeof(*pcb_res))) {
        DWORD zero = 0;
        tt_poke(pcb_res, zero);
    }
    return ssl_publish(mk, ph_master);
}

static WINAPI LONG tt_SslImportMasterKey(ULONG_PTR h_prov, ULONG_PTR h_priv, ULONG_PTR *ph_master, DWORD protocol,
                                         DWORD suite, NCryptBufferDesc_ *params, BYTE *pb_enc, DWORD cb_enc, DWORD flags)
{
    (void)flags;
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!ph_master || !tt_mem_writable(ph_master, sizeof(*ph_master))) return NTE_INVALID_PARAMETER__;
    if (!pb_enc || cb_enc == 0 || (size_t)cb_enc > (size_t)INT_MAX || !tt_mem_readable(pb_enc, cb_enc)) return NTE_INVALID_PARAMETER__;
    if (!tt_poke(ph_master, (ULONG_PTR)0)) return NTE_INVALID_PARAMETER__;
    SslCleanBuf enc_in;
    if (!enc_in.alloc(cb_enc)) return NTE_NO_MEMORY__;
    if (!tt_peek_copy(enc_in.data(), pb_enc, cb_enc)) return NTE_INVALID_PARAMETER__;
    SslCleanBuf pms;
    if (h_priv) {
        EVP_PKEY *priv_pk = nullptr;
        EVP_PKEY *owned_pk = nullptr;
        ssl_key *sk = ssl_get<ssl_key>(h_priv, SSL_KEY_MAGIC);
        if (sk) priv_pk = sk->pkey;
        else { owned_pk = cr::ncrypt_key_pkey(h_priv); priv_pk = owned_pk; }
        if (!priv_pk) { if (sk) ssl_put(sk); return NTE_INVALID_HANDLE__; }
        if (EVP_PKEY_get_base_id(priv_pk) != EVP_PKEY_RSA) {
            if (owned_pk) EVP_PKEY_free(owned_pk);
            if (sk) ssl_put(sk);
            return NTE_INVALID_PARAMETER__;
        }
        EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new(priv_pk, nullptr);
        size_t dlen = 0;
        bool oom = false;
        bool ok = dctx && EVP_PKEY_decrypt_init(dctx) == 1 &&
                  EVP_PKEY_CTX_set_rsa_padding(dctx, RSA_PKCS1_PADDING) == 1;
        if (ok) EVP_PKEY_CTX_ctrl_str(dctx, "rsa_pkcs1_implicit_rejection", "0");
        if (ok) ok = EVP_PKEY_decrypt(dctx, nullptr, &dlen, enc_in.data(), enc_in.size()) == 1 && dlen > 0;
        if (ok) {
            if (!pms.alloc(dlen)) { ok = false; oom = true; }
            else if (EVP_PKEY_decrypt(dctx, pms.data(), &dlen, enc_in.data(), enc_in.size()) == 1 && dlen > 0) pms.n = dlen;
            else { pms.reset(); ok = false; }
        }
        if (dctx) EVP_PKEY_CTX_free(dctx);
        if (owned_pk) EVP_PKEY_free(owned_pk);
        if (sk) ssl_put(sk);
        if (!ok) {
            ERR_clear_error();
            return oom ? NTE_NO_MEMORY__ : NTE_BAD_DATA___;
        }
    } else {
        pms = std::move(enc_in);
    }
    enc_in.reset();
    tt::TryBuf crnd, srnd, seed;
    if (!ssl_extract_randoms(params, crnd, srnd) ||
        !seed.append(crnd.data(), crnd.size()) ||
        !seed.append(srnd.data(), srnd.size()))
        return NTE_NO_MEMORY__;
    const SslSuiteDesc *s = ssl_find_suite(protocol, suite);
    const EVP_MD *md = (s && s->sha384_prf) ? EVP_sha384() : EVP_sha256();
    SslCleanBuf master;
    if (!master.alloc(48)) return NTE_NO_MEMORY__;
    bool prf_oom = false;
    bool prf_ok = tls_prf(md, pms.data(), pms.size(), "master secret", (const BYTE *)seed.data(), seed.size(), master.data(), 48, &prf_oom);
    pms.reset();
    if (!prf_ok) return prf_oom ? NTE_NO_MEMORY__ : NTE_FAIL__;
    auto *mk = new (std::nothrow) ssl_key();
    if (!mk) return NTE_NO_MEMORY__;
    mk->kind = SSLK_MASTER;
    mk->protocol = protocol ? protocol : 0x0303;
    mk->suite = suite ? suite : 0xC02F;
    mk->is_gcm = s ? s->is_gcm : true;
    mk->sha384_prf = s ? s->sha384_prf : false;
    mk->secret.assign(master.data(), master.data() + master.size());
    return ssl_publish(mk, ph_master);
}

static WINAPI LONG tt_SslGenerateSessionKeys(ULONG_PTR h_prov, ULONG_PTR h_master, ULONG_PTR *ph_read,
                                            ULONG_PTR *ph_write, NCryptBufferDesc_ *params, DWORD flags)
{
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!ph_read || !ph_write || !tt_mem_writable(ph_read, sizeof(*ph_read)) || !tt_mem_writable(ph_write, sizeof(*ph_write)) ||
        !tt_poke(ph_read, (ULONG_PTR)0) || !tt_poke(ph_write, (ULONG_PTR)0))
        return NTE_INVALID_PARAMETER__;
    ssl_key *mk = ssl_get<ssl_key>(h_master, SSL_KEY_MAGIC);
    if (!mk) return NTE_INVALID_HANDLE__;
    const SslSuiteDesc *s = ssl_find_suite(mk->protocol, mk->suite);
    size_t key_len = (s && s->cipher_bits == 256) ? 32 : 16;
    size_t iv_len  = mk->is_gcm ? 4 : 16;
    size_t mac_len = mk->is_gcm ? 0 : (s ? s->hash_bits / 8 : 32);
    tt::TryBuf crnd, srnd, seed;
    if (!ssl_extract_randoms(params, crnd, srnd) ||
        !seed.append(srnd.data(), srnd.size()) ||
        !seed.append(crnd.data(), crnd.size())) {
        ssl_put(mk);
        return NTE_NO_MEMORY__;
    }
    const EVP_MD *md = mk->sha384_prf ? EVP_sha384() : EVP_sha256();
    size_t kb_len = 2 * (mac_len + key_len + iv_len);
    SslCleanBuf kb;
    if (!kb.alloc(kb_len)) { ssl_put(mk); return NTE_NO_MEMORY__; }
    bool prf_oom = false;
    bool ok = tls_prf(md, mk->secret_data(), mk->secret_size(), "key expansion", (const BYTE *)seed.data(), seed.size(), kb.data(), kb_len, &prf_oom);
    DWORD proto = mk->protocol, suite = mk->suite;
    bool is_gcm = mk->is_gcm, sha384_prf = mk->sha384_prf;
    ssl_put(mk);
    if (!ok) return prf_oom ? NTE_NO_MEMORY__ : NTE_FAIL__;
    bool is_server = (flags & SSL_SERVER_FLAG_) != 0;
    auto make_sk = [&](bool client_dir) -> ssl_key * {
        auto *sk = new (std::nothrow) ssl_key();
        if (!sk) return nullptr;
        sk->kind = SSLK_SESSION;
        sk->protocol = proto;
        sk->suite = suite;
        sk->is_gcm = is_gcm;
        sk->sha384_prf = sha384_prf;
        size_t m_off = client_dir ? 0 : mac_len;
        size_t k_off = 2 * mac_len + (client_dir ? 0 : key_len);
        size_t i_off = 2 * mac_len + 2 * key_len + (client_dir ? 0 : iv_len);
        sk->secret.assign(kb.data() + k_off, kb.data() + k_off + key_len);
        if (mac_len) sk->mac_key.assign(kb.data() + m_off, kb.data() + m_off + mac_len);
        sk->iv.assign(kb.data() + i_off, kb.data() + i_off + iv_len);
        sk->refs.fetch_add(1, std::memory_order_relaxed);
        if (!ssl_register(sk)) { sk->refs.fetch_sub(1, std::memory_order_relaxed); ssl_put(sk); return nullptr; }
        return sk;
    };
    /* Client writes with client_write_key, reads with server_write_key; server is opposite */
    ssl_key *wr = make_sk(!is_server);
    ssl_key *rd = wr ? make_sk(is_server) : nullptr;
    if (!rd) {
        if (wr) { ssl_close((ULONG_PTR)wr); ssl_put(wr); }
        return NTE_NO_MEMORY__;
    }
    LONG rc = 0;
    if (!tt_poke(ph_read, (ULONG_PTR)rd) || !tt_poke(ph_write, (ULONG_PTR)wr)) {
        tt_poke(ph_read, (ULONG_PTR)0);
        ssl_close((ULONG_PTR)rd);
        ssl_close((ULONG_PTR)wr);
        rc = NTE_INVALID_PARAMETER__;
    }
    ssl_put(rd);
    ssl_put(wr);
    return rc;
}

static WINAPI LONG tt_SslExportKey(ULONG_PTR h_prov, ULONG_PTR h_key, const WCHAR *blob_type,
                                   BYTE *pb_out, DWORD cb_out, DWORD *pcb_res, DWORD flags)
{
    (void)flags;
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!pcb_res || !tt_mem_writable(pcb_res, sizeof(*pcb_res))) return NTE_INVALID_PARAMETER__;
    std::string bt;
    if (!cng_read_wstr(blob_type, bt)) return NTE_INVALID_PARAMETER__;
    ssl_key *k = ssl_get<ssl_key>(h_key, SSL_KEY_MAGIC);
    if (!k) return NTE_INVALID_HANDLE__;
    SslCleanBuf data;
    bool oom = false;
    if (k->pkey) {
        unsigned char *der = nullptr;
        int len = i2d_PUBKEY(k->pkey, &der);
        if (len > 0 && der) {
            if (!data.copy_from(der, (size_t)len)) oom = true;
            OPENSSL_free(der);
        }
    } else {
        /* Pack symmetric session/master key metadata + raw bytes */
        size_t ssz = k->secret_size();
        size_t total = 16;
        if (!tt::checked_add(total, ssz, &total) ||
            !tt::checked_add(total, k->iv.size(), &total) ||
            !tt::checked_add(total, k->mac_key.size(), &total) ||
            total > UINT32_MAX ||
            !data.alloc(total)) {
            oom = true;
        } else {
            uint32_t hdr[4] = { k->protocol, k->suite, (uint32_t)ssz, (uint32_t)k->iv.size() };
            memcpy(data.data(), hdr, 16);
            BYTE *q = data.data() + 16;
            if (ssz) { memcpy(q, k->secret_data(), ssz); q += ssz; }
            if (!k->iv.empty()) { memcpy(q, k->iv.data(), k->iv.size()); q += k->iv.size(); }
            if (!k->mac_key.empty()) memcpy(q, k->mac_key.data(), k->mac_key.size());
        }
    }
    ssl_put(k);
    if (oom) return NTE_NO_MEMORY__;
    if (data.empty()) return NTE_FAIL__;
    *pcb_res = (DWORD)data.size();
    LONG rc = 0;
    if (pb_out) {
        if (cb_out < data.size()) rc = NTE_BUFFER_TOO_SMALL__;
        else if (!tt_mem_writable(pb_out, data.size())) rc = NTE_INVALID_PARAMETER__;
        else memcpy(pb_out, data.data(), data.size());
    }
    return rc;
}

static WINAPI LONG tt_SslImportKey(ULONG_PTR h_prov, ULONG_PTR *ph_key, const WCHAR *blob_type,
                                   BYTE *pb_blob, DWORD cb_blob, DWORD flags)
{
    (void)flags;
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!ph_key || !tt_mem_writable(ph_key, sizeof(*ph_key)) || !tt_poke(ph_key, (ULONG_PTR)0))
        return NTE_INVALID_PARAMETER__;
    std::string bt;
    if (!cng_read_wstr(blob_type, bt) || !pb_blob || cb_blob == 0 || !tt_mem_readable(pb_blob, cb_blob))
        return NTE_INVALID_PARAMETER__;
    if (ssl_fits_long(cb_blob)) {
        const unsigned char *q = pb_blob;
        EVP_PKEY *pk = d2i_PUBKEY(nullptr, &q, (long)cb_blob);
        if (pk) {
            auto *k = new (std::nothrow) ssl_key();
            if (!k) { EVP_PKEY_free(pk); return NTE_NO_MEMORY__; }
            k->kind = SSLK_ASYM;
            k->pkey = pk;
            return ssl_publish(k, ph_key);
        }
        ERR_clear_error();
    }
    if (cb_blob >= 16) {
        uint32_t hdr[4];
        memcpy(hdr, pb_blob, 16);
        size_t slen = hdr[2], ilen = hdr[3];
        size_t off_iv = 0, moff = 0;
        if ((slen == 16 || slen == 32 || slen == 48) && ilen <= 64u &&
            tt::checked_add((size_t)16u, slen, &off_iv) &&
            tt::checked_add(off_iv, ilen, &moff) &&
            moff <= (size_t)cb_blob && ((size_t)cb_blob - moff) <= 64u) {
            const SslSuiteDesc *s = ssl_find_suite(hdr[0], hdr[1]);
            auto *k = new (std::nothrow) ssl_key();
            if (!k) return NTE_NO_MEMORY__;
            k->secret.assign(pb_blob + 16, pb_blob + off_iv);
            k->kind = (slen == 48 && ilen == 0) ? SSLK_MASTER : SSLK_SESSION;
            k->protocol = hdr[0];
            k->suite = hdr[1];
            k->is_gcm = s ? s->is_gcm : true;
            k->sha384_prf = s ? s->sha384_prf : false;
            k->iv.assign(pb_blob + off_iv, pb_blob + moff);
            if (moff < cb_blob) k->mac_key.assign(pb_blob + moff, pb_blob + cb_blob);
            return ssl_publish(k, ph_key);
        }
    }
    return NTE_BAD_DATA___;
}

static bool ssl_evp_update_chunked(EVP_CIPHER_CTX *ctx, bool encrypt, BYTE *out, size_t *out_len,
                                   const BYTE *in, size_t in_len)
{
    size_t pos = 0, out_pos = 0;
    constexpr size_t kChunk = 16u * 1024u * 1024u;
    while (pos < in_len) {
        int step = (int)std::min<size_t>(in_len - pos, kChunk);
        int wrote = 0;
        int ok = encrypt ? EVP_EncryptUpdate(ctx, out + out_pos, &wrote, in + pos, step)
                         : EVP_DecryptUpdate(ctx, out + out_pos, &wrote, in + pos, step);
        if (ok != 1 || wrote < 0) return false;
        out_pos += (size_t)wrote;
        pos += (size_t)step;
    }
    *out_len = out_pos;
    return true;
}

/* Cached pre-keyed EVP_CIPHER_CTX on ssl_key (caller holds k->ctx_lock). */
static EVP_CIPHER_CTX *ssl_key_get_ctx_locked(ssl_key *k, bool enc)
{
    EVP_CIPHER_CTX *&slot = enc ? k->enc_ctx : k->dec_ctx;
    if (slot) return slot;
    const EVP_CIPHER *c = k->is_gcm
        ? ((k->secret.size() == 32) ? EVP_aes_256_gcm() : EVP_aes_128_gcm())
        : ((k->secret.size() == 32) ? EVP_aes_256_cbc() : EVP_aes_128_cbc());
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return nullptr;
    bool ok = true;
    if (k->is_gcm) {
        ok = (enc ? EVP_EncryptInit_ex(ctx, c, nullptr, nullptr, nullptr)
                  : EVP_DecryptInit_ex(ctx, c, nullptr, nullptr, nullptr)) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
             (enc ? EVP_EncryptInit_ex(ctx, nullptr, nullptr, k->secret.data(), nullptr)
                  : EVP_DecryptInit_ex(ctx, nullptr, nullptr, k->secret.data(), nullptr)) == 1;
    } else {
        ok = (enc ? EVP_EncryptInit_ex(ctx, c, nullptr, k->secret.data(), nullptr)
                  : EVP_DecryptInit_ex(ctx, c, nullptr, k->secret.data(), nullptr)) == 1;
    }
    if (!ok) {
        EVP_CIPHER_CTX_free(ctx);
        return nullptr;
    }
    slot = ctx;
    return ctx;
}

static void ssl_key_drop_ctx_locked(ssl_key *k, bool enc)
{
    EVP_CIPHER_CTX *&slot = enc ? k->enc_ctx : k->dec_ctx;
    if (slot) { EVP_CIPHER_CTX_free(slot); slot = nullptr; }
}

static bool ssl_bufs_overlap(const BYTE *a, size_t na, const BYTE *b, size_t nb)
{
    if (!na || !nb) return false;
    uintptr_t ua = (uintptr_t)a, ub = (uintptr_t)b;
    return ua < ub + nb && ub < ua + na;
}

static WINAPI LONG tt_SslEncryptPacket(ULONG_PTR h_prov, ULONG_PTR h_key, BYTE *pb_in, DWORD cb_in,
                                       BYTE *pb_out, DWORD cb_out, DWORD *pcb_res,
                                       ULONGLONG seq_num, DWORD content_type, DWORD flags)
{
    (void)flags;
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!pcb_res || !tt_mem_writable(pcb_res, sizeof(*pcb_res))) return NTE_INVALID_PARAMETER__;
    if (cb_in > 0 && (!pb_in || !tt_mem_readable(pb_in, cb_in))) return NTE_INVALID_PARAMETER__;
    ssl_key *k = ssl_get<ssl_key>(h_key, SSL_KEY_MAGIC);
    if (!k) return NTE_INVALID_HANDLE__;
    if (k->kind != SSLK_SESSION || (k->secret.size() != 16 && k->secret.size() != 32)) {
        ssl_put(k);
        return NTE_INVALID_HANDLE__;
    }
    constexpr size_t kStackMax = 16640u; /* covers standard <=16 KiB TLS records without heap alloc */
    /* TLS 1.2 AES-GCM wire format: 8-byte explicit nonce || ciphertext(cb_in) || 16-byte GCM tag */
    if (k->is_gcm) {
        size_t need = 0;
        if (!tt::checked_add((size_t)cb_in, (size_t)24, &need) || need > UINT32_MAX) { ssl_put(k); return NTE_INVALID_PARAMETER__; }
        *pcb_res = (DWORD)need;
        if (!pb_out) { ssl_put(k); return 0; }
        if (cb_out < need) { ssl_put(k); return NTE_BUFFER_TOO_SMALL__; }
        if (!tt_mem_writable(pb_out, need)) { ssl_put(k); return NTE_INVALID_PARAMETER__; }
        BYTE nonce[12] = {};
        if (k->iv.size() >= 4) memcpy(nonce, k->iv.data(), 4);
        for (int i = 0; i < 8; i++) nonce[4 + i] = (BYTE)((seq_num >> ((7 - i) * 8)) & 0xFF);
        BYTE aad[13];
        for (int i = 0; i < 8; i++) aad[i] = (BYTE)((seq_num >> ((7 - i) * 8)) & 0xFF);
        aad[8]  = (BYTE)(content_type & 0xFF);
        aad[9]  = (BYTE)((k->protocol >> 8) & 0xFF);
        aad[10] = (BYTE)(k->protocol & 0xFF);
        aad[11] = (BYTE)((cb_in >> 8) & 0xFF);
        aad[12] = (BYTE)(cb_in & 0xFF);
        const bool direct = !ssl_bufs_overlap(pb_out, need, pb_in, cb_in);
        BYTE stk[kStackMax];
        SslCleanBuf heap_tmp;
        BYTE *dst = pb_out;
        if (!direct) {
            if (need <= sizeof(stk)) dst = stk;
            else {
                if (!heap_tmp.alloc(need)) { ssl_put(k); return NTE_NO_MEMORY__; }
                dst = heap_tmp.data();
            }
        }
        memcpy(dst, nonce + 4, 8);
        bool ok = false;
        {
            tt::CallLock lk(&k->ctx_lock);
            EVP_CIPHER_CTX *ctx = ssl_key_get_ctx_locked(k, true);
            int aad_len = 0, l2 = 0;
            size_t l1 = 0;
            ok = ctx &&
                EVP_EncryptInit_ex(ctx, nullptr, nullptr, nullptr, nonce) == 1 &&
                EVP_EncryptUpdate(ctx, nullptr, &aad_len, aad, 13) == 1 &&
                ssl_evp_update_chunked(ctx, true, dst + 8, &l1, pb_in, cb_in) &&
                EVP_EncryptFinal_ex(ctx, dst + 8 + l1, &l2) == 1 &&
                EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, dst + 8 + l1 + l2) == 1;
            if (!ok) ssl_key_drop_ctx_locked(k, true);
        }
        ssl_put(k);
        if (!direct) {
            if (ok) memcpy(pb_out, dst, need);
            if (dst == stk) OPENSSL_cleanse(stk, need);
        }
        if (!ok) ERR_clear_error();
        return ok ? 0 : NTE_FAIL__;
    }
    /* AES-CBC fallback: 16-byte IV || PKCS#7-padded ciphertext */
    size_t padded = 0, need = 0;
    if (!tt::checked_add((size_t)cb_in, (size_t)16, &padded)) { ssl_put(k); return NTE_INVALID_PARAMETER__; }
    padded &= ~(size_t)15;
    if (!tt::checked_add((size_t)16, padded, &need) || need > UINT32_MAX) { ssl_put(k); return NTE_INVALID_PARAMETER__; }
    *pcb_res = (DWORD)need;
    if (!pb_out) { ssl_put(k); return 0; }
    if (cb_out < need) { ssl_put(k); return NTE_BUFFER_TOO_SMALL__; }
    if (!tt_mem_writable(pb_out, need)) { ssl_put(k); return NTE_INVALID_PARAMETER__; }
    BYTE iv[16];
    if (RAND_bytes(iv, 16) != 1) { ERR_clear_error(); ssl_put(k); return NTE_FAIL__; }
    const bool direct = !ssl_bufs_overlap(pb_out, need, pb_in, cb_in);
    BYTE stk[kStackMax];
    SslCleanBuf heap_tmp;
    BYTE *dst = pb_out;
    if (!direct) {
        if (need <= sizeof(stk)) dst = stk;
        else {
            if (!heap_tmp.alloc(need)) { ssl_put(k); return NTE_NO_MEMORY__; }
            dst = heap_tmp.data();
        }
    }
    memcpy(dst, iv, 16);
    size_t l1 = 0;
    int l2 = 0;
    bool ok = false;
    {
        tt::CallLock lk(&k->ctx_lock);
        EVP_CIPHER_CTX *ctx = ssl_key_get_ctx_locked(k, true);
        ok = ctx &&
            EVP_EncryptInit_ex(ctx, nullptr, nullptr, nullptr, iv) == 1 &&
            ssl_evp_update_chunked(ctx, true, dst + 16, &l1, pb_in, cb_in) &&
            EVP_EncryptFinal_ex(ctx, dst + 16 + l1, &l2) == 1;
        if (!ok) ssl_key_drop_ctx_locked(k, true);
    }
    ssl_put(k);
    if (ok) {
        DWORD out_len = (DWORD)(16 + l1 + (size_t)l2);
        if (!direct) memcpy(pb_out, dst, out_len);
        *pcb_res = out_len;
    } else {
        ERR_clear_error();
    }
    if (!direct && dst == stk) OPENSSL_cleanse(stk, need);
    return ok ? 0 : NTE_FAIL__;
}

static WINAPI LONG tt_SslDecryptPacket(ULONG_PTR h_prov, ULONG_PTR h_key, BYTE *pb_in, DWORD cb_in,
                                       BYTE *pb_out, DWORD cb_out, DWORD *pcb_res,
                                       ULONGLONG seq_num, DWORD flags)
{
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!pcb_res || !tt_mem_writable(pcb_res, sizeof(*pcb_res))) return NTE_INVALID_PARAMETER__;
    if (!pb_in || cb_in == 0 || !tt_mem_readable(pb_in, cb_in)) return NTE_INVALID_PARAMETER__;
    ssl_key *k = ssl_get<ssl_key>(h_key, SSL_KEY_MAGIC);
    if (!k) return NTE_INVALID_HANDLE__;
    if (k->kind != SSLK_SESSION || (k->secret.size() != 16 && k->secret.size() != 32)) {
        ssl_put(k);
        return NTE_INVALID_HANDLE__;
    }
    constexpr size_t kStackMax = 16640u;
    if (k->is_gcm) {
        if (cb_in < 24) { ssl_put(k); return NTE_BAD_DATA___; }
        DWORD plain_len = cb_in - 24;
        *pcb_res = plain_len;
        if (!pb_out) { ssl_put(k); return 0; }
        if (cb_out < plain_len) { ssl_put(k); return NTE_BUFFER_TOO_SMALL__; }
        if (plain_len > 0 && !tt_mem_writable(pb_out, plain_len)) { ssl_put(k); return NTE_INVALID_PARAMETER__; }
        BYTE nonce[12] = {};
        if (k->iv.size() >= 4) memcpy(nonce, k->iv.data(), 4);
        memcpy(nonce + 4, pb_in, 8);
        /* Content type is carried in low byte of flags on TLS 1.2 SslDecryptPacket (default 23 = app_data) */
        BYTE ctype = (flags & 0xFFu) ? (BYTE)(flags & 0xFFu) : 23u;
        BYTE aad[13];
        for (int i = 0; i < 8; i++) aad[i] = (BYTE)((seq_num >> ((7 - i) * 8)) & 0xFF);
        aad[8]  = ctype;
        aad[9]  = (BYTE)((k->protocol >> 8) & 0xFF);
        aad[10] = (BYTE)(k->protocol & 0xFF);
        aad[11] = (BYTE)((plain_len >> 8) & 0xFF);
        aad[12] = (BYTE)(plain_len & 0xFF);
        /* Keep GCM plaintext off pb_out until authentication tag succeeds. */
        BYTE stk[kStackMax];
        SslCleanBuf heap_tmp;
        BYTE *dst = stk;
        if (plain_len > sizeof(stk)) {
            if (!heap_tmp.alloc(plain_len)) { ssl_put(k); return NTE_NO_MEMORY__; }
            dst = heap_tmp.data();
        }
        BYTE tag[16];
        memcpy(tag, pb_in + 8 + plain_len, 16);
        bool ok = false;
        {
            tt::CallLock lk(&k->ctx_lock);
            EVP_CIPHER_CTX *ctx = ssl_key_get_ctx_locked(k, false);
            int aad_len = 0, l2 = 0;
            size_t l1 = 0;
            ok = ctx &&
                EVP_DecryptInit_ex(ctx, nullptr, nullptr, nullptr, nonce) == 1 &&
                EVP_DecryptUpdate(ctx, nullptr, &aad_len, aad, 13) == 1 &&
                ssl_evp_update_chunked(ctx, false, dst, &l1, pb_in + 8, plain_len) &&
                EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag) == 1 &&
                EVP_DecryptFinal_ex(ctx, dst + l1, &l2) == 1;
            if (!ok) ssl_key_drop_ctx_locked(k, false);
        }
        ssl_put(k);
        if (ok && plain_len > 0) memcpy(pb_out, dst, plain_len);
        else if (!ok) ERR_clear_error();
        if (dst == stk && plain_len > 0) OPENSSL_cleanse(stk, plain_len);
        return ok ? 0 : NTE_BAD_DATA___;
    }
    if (cb_in < 32 || (cb_in - 16) % 16 != 0) { ssl_put(k); return NTE_BAD_DATA___; }
    size_t ct_len = cb_in - 16;
    BYTE stk[kStackMax];
    SslCleanBuf heap_tmp;
    BYTE *dst = stk;
    if (ct_len > sizeof(stk)) {
        if (!heap_tmp.alloc(ct_len)) { ssl_put(k); return NTE_NO_MEMORY__; }
        dst = heap_tmp.data();
    }
    size_t l1 = 0;
    int l2 = 0;
    bool ok = false;
    {
        tt::CallLock lk(&k->ctx_lock);
        EVP_CIPHER_CTX *ctx = ssl_key_get_ctx_locked(k, false);
        ok = ctx &&
            EVP_DecryptInit_ex(ctx, nullptr, nullptr, nullptr, pb_in) == 1 &&
            ssl_evp_update_chunked(ctx, false, dst, &l1, pb_in + 16, ct_len) &&
            EVP_DecryptFinal_ex(ctx, dst + l1, &l2) == 1;
        if (!ok) ssl_key_drop_ctx_locked(k, false);
    }
    ssl_put(k);
    if (!ok) {
        ERR_clear_error();
        if (dst == stk) OPENSSL_cleanse(stk, ct_len);
        return NTE_BAD_DATA___;
    }
    DWORD plain_len = (DWORD)(l1 + (size_t)l2);
    *pcb_res = plain_len;
    LONG rc = 0;
    if (pb_out) {
        if (cb_out < plain_len) rc = NTE_BUFFER_TOO_SMALL__;
        else if (plain_len > 0 && !tt_mem_writable(pb_out, plain_len)) rc = NTE_INVALID_PARAMETER__;
        else if (plain_len > 0) memcpy(pb_out, dst, plain_len);
    }
    if (dst == stk) OPENSSL_cleanse(stk, ct_len);
    return rc;
}

static WINAPI LONG tt_SslSignHash(ULONG_PTR h_prov, ULONG_PTR h_key, BYTE *pb_hash, DWORD cb_hash,
                                  BYTE *pb_sig, DWORD cb_sig, DWORD *pcb_res, DWORD flags)
{
    (void)flags;
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!pcb_res || !tt_mem_writable(pcb_res, sizeof(*pcb_res))) return NTE_INVALID_PARAMETER__;
    if (!pb_hash || cb_hash == 0 || !tt_mem_readable(pb_hash, cb_hash)) return NTE_INVALID_PARAMETER__;
    EVP_PKEY *pk = nullptr;
    EVP_PKEY *owned_pk = nullptr;
    ssl_key *sk = ssl_get<ssl_key>(h_key, SSL_KEY_MAGIC);
    if (sk) {
        pk = sk->pkey;
    } else {
        owned_pk = cr::ncrypt_key_pkey(h_key);
        pk = owned_pk;
    }
    if (!pk) { if (sk) ssl_put(sk); return NTE_INVALID_HANDLE__; }
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pk, nullptr);
    size_t slen = 0;
    bool ok = ctx && EVP_PKEY_sign_init(ctx) == 1;
    if (ok && EVP_PKEY_get_base_id(pk) == EVP_PKEY_RSA)
        ok = EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) == 1;
    if (ok) ok = EVP_PKEY_sign(ctx, nullptr, &slen, pb_hash, cb_hash) == 1;
    if (!ok) {
        ERR_clear_error();
        if (ctx) EVP_PKEY_CTX_free(ctx);
        if (owned_pk) EVP_PKEY_free(owned_pk);
        if (sk) ssl_put(sk);
        return NTE_FAIL__;
    }
    *pcb_res = (DWORD)slen;
    LONG rc = 0;
    if (pb_sig) {
        if (cb_sig < slen) rc = NTE_BUFFER_TOO_SMALL__;
        else if (!tt_mem_writable(pb_sig, slen)) rc = NTE_INVALID_PARAMETER__;
        else {
            size_t outl = cb_sig;
            if (EVP_PKEY_sign(ctx, pb_sig, &outl, pb_hash, cb_hash) != 1) { ERR_clear_error(); rc = NTE_FAIL__; }
            else *pcb_res = (DWORD)outl;
        }
    }
    EVP_PKEY_CTX_free(ctx);
    if (owned_pk) EVP_PKEY_free(owned_pk);
    if (sk) ssl_put(sk);
    return rc;
}

static WINAPI LONG tt_SslVerifySignature(ULONG_PTR h_prov, ULONG_PTR h_key, BYTE *pb_hash, DWORD cb_hash,
                                         BYTE *pb_sig, DWORD cb_sig, DWORD flags)
{
    (void)flags;
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!pb_hash || cb_hash == 0 || !tt_mem_readable(pb_hash, cb_hash)) return NTE_INVALID_PARAMETER__;
    if (!pb_sig || cb_sig == 0 || !tt_mem_readable(pb_sig, cb_sig)) return NTE_INVALID_PARAMETER__;
    EVP_PKEY *pk = nullptr;
    EVP_PKEY *owned_pk = nullptr;
    ssl_key *sk = ssl_get<ssl_key>(h_key, SSL_KEY_MAGIC);
    if (sk) {
        pk = sk->pkey;
    } else {
        owned_pk = cr::ncrypt_key_pkey(h_key);
        pk = owned_pk;
    }
    if (!pk) { if (sk) ssl_put(sk); return NTE_INVALID_HANDLE__; }
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pk, nullptr);
    bool ok = ctx && EVP_PKEY_verify_init(ctx) == 1;
    if (ok && EVP_PKEY_get_base_id(pk) == EVP_PKEY_RSA)
        ok = EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) == 1;
    int vr = ok ? EVP_PKEY_verify(ctx, pb_sig, cb_sig, pb_hash, cb_hash) : 0;
    if (vr != 1) ERR_clear_error();
    if (ctx) EVP_PKEY_CTX_free(ctx);
    if (owned_pk) EVP_PKEY_free(owned_pk);
    if (sk) ssl_put(sk);
    return vr == 1 ? 0 : NTE_BAD_SIGNATURE___;
}

static WINAPI LONG tt_SslExportKeyingMaterial(ULONG_PTR h_prov, ULONG_PTR h_master, char *label,
                                             BYTE *pb_randoms, DWORD cb_randoms,
                                             BYTE *pb_ctx, WORD cb_ctx,
                                             BYTE *pb_out, DWORD cb_out, DWORD flags)
{
    (void)flags;
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!label || !pb_out || cb_out == 0 || !tt_mem_writable(pb_out, cb_out))
        return NTE_INVALID_PARAMETER__;
    size_t llen = 0;
    if (!ssl_peek_cstr_len(label, &llen)) return NTE_INVALID_PARAMETER__;
    if (cb_randoms > 0 && (!pb_randoms || !tt_mem_readable(pb_randoms, cb_randoms)))
        return NTE_INVALID_PARAMETER__;
    if (cb_ctx > 0 && (!pb_ctx || !tt_mem_readable(pb_ctx, cb_ctx))) return NTE_INVALID_PARAMETER__;
    ssl_key *mk = ssl_get<ssl_key>(h_master, SSL_KEY_MAGIC);
    if (!mk) return NTE_INVALID_HANDLE__;
    tt::TryBuf seed, lab;
    BYTE chunk[2048];
    for (DWORD off = 0; off < cb_randoms;) {
        size_t take = std::min<size_t>((size_t)(cb_randoms - off), sizeof chunk);
        if (!tt_peek_copy(chunk, pb_randoms + off, take)) { ssl_put(mk); return NTE_INVALID_PARAMETER__; }
        if (!seed.append(chunk, take)) { ssl_put(mk); return NTE_NO_MEMORY__; }
        off += (DWORD)take;
    }
    if (pb_ctx) {
        BYTE hdr2[2] = { (BYTE)((cb_ctx >> 8) & 0xFF), (BYTE)(cb_ctx & 0xFF) };
        if (!seed.append(hdr2, 2)) { ssl_put(mk); return NTE_NO_MEMORY__; }
        for (DWORD off = 0; off < cb_ctx;) {
            size_t take = std::min<size_t>((size_t)(cb_ctx - off), sizeof chunk);
            if (!tt_peek_copy(chunk, pb_ctx + off, take)) { ssl_put(mk); return NTE_INVALID_PARAMETER__; }
            if (!seed.append(chunk, take)) { ssl_put(mk); return NTE_NO_MEMORY__; }
            off += (DWORD)take;
        }
    }
    for (size_t off = 0; off < llen;) {
        size_t take = std::min<size_t>(llen - off, sizeof chunk);
        if (!tt_peek_copy(chunk, label + off, take)) { ssl_put(mk); return NTE_INVALID_PARAMETER__; }
        if (!lab.append(chunk, take)) { ssl_put(mk); return NTE_NO_MEMORY__; }
        off += take;
    }
    char z = 0;
    if (!lab.append(&z, 1)) { ssl_put(mk); return NTE_NO_MEMORY__; }
    const EVP_MD *md = mk->sha384_prf ? EVP_sha384() : EVP_sha256();
    bool prf_oom = false;
    bool ok = tls_prf(md, mk->secret_data(), mk->secret_size(), lab.data(), (const BYTE *)seed.data(), seed.size(), pb_out, cb_out, &prf_oom);
    ssl_put(mk);
    return ok ? 0 : (prf_oom ? NTE_NO_MEMORY__ : NTE_FAIL__);
}

static WINAPI LONG tt_SslComputeEapKeyBlock(ULONG_PTR h_prov, ULONG_PTR h_master, BYTE *pb_randoms, DWORD cb_randoms,
                                           BYTE *pb_out, DWORD cb_out, DWORD *pcb_res, DWORD flags)
{
    (void)flags;
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!pcb_res || !tt_mem_writable(pcb_res, sizeof(*pcb_res))) return NTE_INVALID_PARAMETER__;
    if (cb_randoms > 0 && (!pb_randoms || !tt_mem_readable(pb_randoms, cb_randoms)))
        return NTE_INVALID_PARAMETER__;
    ssl_key *mk = ssl_get<ssl_key>(h_master, SSL_KEY_MAGIC);
    if (!mk) return NTE_INVALID_HANDLE__;
    constexpr DWORD EAP_KB_LEN = 128; /* 64-byte MSK + 64-byte EMSK (RFC 5216) */
    *pcb_res = EAP_KB_LEN;
    if (!pb_out) { ssl_put(mk); return 0; }
    if (cb_out < EAP_KB_LEN) { ssl_put(mk); return NTE_BUFFER_TOO_SMALL__; }
    if (!tt_mem_writable(pb_out, EAP_KB_LEN)) { ssl_put(mk); return NTE_INVALID_PARAMETER__; }
    const EVP_MD *md = mk->sha384_prf ? EVP_sha384() : EVP_sha256();
    bool prf_oom = false;
    bool ok = tls_prf(md, mk->secret_data(), mk->secret_size(), "client EAP encryption",
                      pb_randoms, cb_randoms, pb_out, EAP_KB_LEN, &prf_oom);
    ssl_put(mk);
    return ok ? 0 : (prf_oom ? NTE_NO_MEMORY__ : NTE_FAIL__);
}

static WINAPI LONG tt_SslChangeNotify(HANDLE h_event, DWORD flags)
{
    (void)flags;
    if (!h_event) return NTE_INVALID_HANDLE__;
    return 0;
}
