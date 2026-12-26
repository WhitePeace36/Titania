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
enum SslKeyKind { SSLK_PREMASTER = 1, SSLK_MASTER = 2, SSLK_SESSION = 3, SSLK_ASYM = 4 };
struct ssl_key : ssl_obj {
    SslKeyKind kind = SSLK_SESSION;
    DWORD protocol = 0x0303;
    DWORD suite = 0xC02F;
    bool is_gcm = true;
    bool sha384_prf = false;
    std::vector<BYTE> secret;  /* premaster / master / symmetric key */
    std::vector<BYTE> iv;      /* implicit IV (4 bytes for GCM, 16 bytes for CBC) */
    std::vector<BYTE> mac_key; /* MAC key for CBC suites */
    EVP_PKEY *pkey = nullptr;  /* for SSLK_ASYM */
    ssl_key() { magic = SSL_KEY_MAGIC; }
    ~ssl_key() {
        if (!secret.empty()) OPENSSL_cleanse(secret.data(), secret.size());
        if (!mac_key.empty()) OPENSSL_cleanse(mac_key.data(), mac_key.size());
        if (pkey) EVP_PKEY_free(pkey);
    }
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
SslState &ssl_state() { static SslState s; return s; }

void ssl_register(ssl_obj *o)
{
    auto &st = ssl_state();
    tt::ScopedLock lk(st.lock);
    st.handles.insert(o);
}
void ssl_put(ssl_obj *o)
{
    if (!o || o->refs.fetch_sub(1, std::memory_order_acq_rel) != 1) return;
    DWORD m = o->magic;
    tt::kill_magic(o->magic);
    if (m == SSL_PROV_MAGIC) delete (ssl_prov *)o;
    else if (m == SSL_KEY_MAGIC) delete (ssl_key *)o;
    else if (m == SSL_HASH_MAGIC) delete (ssl_hash *)o;
}
void obj_put(ssl_hash *h) { ssl_put(h); }   /* for obj_lock */
template <class T> T *ssl_get(ULONG_PTR h, DWORD magic)
{
    auto &st = ssl_state();
    tt::ScopedLock lk(st.lock);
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
        tt::ScopedLock lk(st.lock);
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

/* RFC 5246 TLS 1.2 PRF: P_hash(secret, label + seed) */
bool tls_prf(const EVP_MD *md, const BYTE *secret, size_t nsecret,
             const char *label, const BYTE *seed, size_t nseed,
             BYTE *out, size_t nout)
{
    if (!md || !out || nsecret > (size_t)INT_MAX) return false;
    if (nout == 0) return true;
    size_t llab = label ? strlen(label) : 0;
    size_t seed_sz = 0;
    if (!tt::checked_add(llab, nseed, &seed_sz) || seed_sz > 1024u * 1024u) return false;
    std::vector<BYTE> full_seed(seed_sz);
    if (llab) memcpy(full_seed.data(), label, llab);
    if (nseed) memcpy(full_seed.data() + llab, seed, nseed);
    unsigned char a[EVP_MAX_MD_SIZE];
    unsigned char block[EVP_MAX_MD_SIZE];
    unsigned int alen = 0;
    bool ok = HMAC(md, secret, (int)nsecret, full_seed.data(), full_seed.size(), a, &alen) != nullptr;
    std::vector<BYTE> buf;
    if (ok) {
        size_t pos = 0;
        buf.reserve(alen + full_seed.size());
        while (pos < nout) {
            buf.assign(a, a + alen);
            buf.insert(buf.end(), full_seed.begin(), full_seed.end());
            unsigned int blen = 0;
            if (!HMAC(md, secret, (int)nsecret, buf.data(), buf.size(), block, &blen)) { ok = false; break; }
            size_t take = std::min<size_t>(blen, nout - pos);
            memcpy(out + pos, block, take);
            pos += take;
            if (pos < nout) {
                if (!HMAC(md, secret, (int)nsecret, a, alen, a, &alen)) { ok = false; break; }
            }
        }
    }
    OPENSSL_cleanse(a, sizeof(a));
    OPENSSL_cleanse(block, sizeof(block));
    if (!buf.empty()) OPENSSL_cleanse(buf.data(), buf.size());
    if (!full_seed.empty()) OPENSSL_cleanse(full_seed.data(), full_seed.size());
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

void ssl_extract_randoms(const NCryptBufferDesc_ *desc, std::vector<BYTE> &client_rnd, std::vector<BYTE> &server_rnd)
{
    constexpr ULONG NCRYPTBUFFER_SSL_CLIENT_RANDOM_ = 20u;
    constexpr ULONG NCRYPTBUFFER_SSL_SERVER_RANDOM_ = 21u;
    NCryptBufferDesc_ d{};
    if (!desc || !tt_peek_copy(&d, desc, sizeof(d)) || d.cBuffers == 0 || d.cBuffers > 64 || !d.pBuffers)
        return;
    NCryptBuffer_ bufs[64];
    if (!tt_peek_copy(bufs, d.pBuffers, (size_t)d.cBuffers * sizeof(NCryptBuffer_)))
        return;
    for (ULONG i = 0; i < d.cBuffers; i++) {
        const NCryptBuffer_ &b = bufs[i];
        if (!b.pvBuffer || b.cbBuffer == 0 || b.cbBuffer > 4096)
            continue;
        if (b.BufferType != NCRYPTBUFFER_SSL_CLIENT_RANDOM_ && b.BufferType != NCRYPTBUFFER_SSL_SERVER_RANDOM_)
            continue;
        std::vector<BYTE> tmp(b.cbBuffer);
        if (!tt_peek_copy(tmp.data(), b.pvBuffer, b.cbBuffer))
            continue;
        if (b.BufferType == NCRYPTBUFFER_SSL_CLIENT_RANDOM_) client_rnd = std::move(tmp);
        else server_rnd = std::move(tmp);
    }
}
}

static WINAPI LONG tt_SslOpenProvider(ULONG_PTR *ph_prov, const WCHAR *prov_name, DWORD flags)
{
    if (flags != 0) return NTE_BAD_FLAGS__;
    if (!ph_prov || !tt_mem_writable(ph_prov, sizeof(*ph_prov))) return NTE_INVALID_PARAMETER__;
    *ph_prov = 0;
    if (prov_name) {
        std::string s;
        if (!cng_read_wstr(prov_name, s)) return NTE_INVALID_PARAMETER__;
        if (cng_upper(s) != "MICROSOFT SSL PROTOCOL PROVIDER") return NTE_NOT_FOUND__;
    }
    auto *p = new (std::nothrow) ssl_prov();
    if (!p) return NTE_NO_MEMORY__;
    ssl_register(p);
    *ph_prov = (ULONG_PTR)p;
    return 0;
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
        tt::ScopedLock lk(st.lock);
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
    *count = 1;
    *list = b;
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
    *pp_suite = nullptr;
    size_t pos = 0;
    if (*pp_enum_state) {
        if (!tt_mem_writable(*pp_enum_state, sizeof(size_t))) return NTE_INVALID_PARAMETER__;
        pos = *(size_t *)*pp_enum_state;
    }
    constexpr size_t nsuites = sizeof(kSslSuites) / sizeof(kSslSuites[0]);
    if (pos >= nsuites) return NTE_NO_MORE_ITEMS__;
    auto *out = (NCRYPT_SSL_CIPHER_SUITE_ *)tt_local_alloc(sizeof(NCRYPT_SSL_CIPHER_SUITE_), true);
    if (!out) return NTE_NO_MEMORY__;
    ssl_fill_suite(out, kSslSuites[pos]);
    if (!*pp_enum_state) {
        *pp_enum_state = tt_local_alloc(sizeof(size_t), true);
        if (!*pp_enum_state) { tt_heap_free(out); return NTE_NO_MEMORY__; }
    }
    *(size_t *)*pp_enum_state = pos + 1;
    *pp_suite = out;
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
    *count = n;
    *list = arr;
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
        *ppb_out = b;
        *pcb_out = (DWORD)nb;
        return 0;
    }
    if (cng_upper(ps) == "VERSION") {
        DWORD *v = (DWORD *)tt_local_alloc(sizeof(DWORD), true);
        if (!v) return NTE_NO_MEMORY__;
        *v = 0x00010000u;
        *ppb_out = (BYTE *)v;
        *pcb_out = sizeof(DWORD);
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
            bits = (DWORD)(k->secret.size() * 8);
        }
        DWORD *v = (DWORD *)tt_local_alloc(sizeof(DWORD), true);
        if (!v) rc = NTE_NO_MEMORY__;
        else { *v = bits; *ppb_out = (BYTE *)v; *pcb_out = sizeof(DWORD); rc = 0; }
    } else if (pu == "ALGORITHM NAME") {
        const char *alg = k->pkey ? (EVP_PKEY_get_base_id(k->pkey) == EVP_PKEY_RSA ? "RSA" : "ECDH") : "AES";
        std::vector<WCHAR> w = cr::u2w(alg);
        size_t nb = w.size() * sizeof(WCHAR);
        BYTE *b = (BYTE *)tt_local_alloc(nb, true);
        if (!b) rc = NTE_NO_MEMORY__;
        else { memcpy(b, w.data(), nb); *ppb_out = b; *pcb_out = (DWORD)nb; rc = 0; }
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
    if (!ph_key || !tt_mem_writable(ph_key, sizeof(*ph_key))) return NTE_INVALID_PARAMETER__;
    *ph_key = 0;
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
    ssl_register(k);
    *ph_key = (ULONG_PTR)k;
    return 0;
}

static WINAPI LONG tt_SslCreateHandshakeHash(ULONG_PTR h_prov, ULONG_PTR *ph_hash, DWORD protocol, DWORD suite, DWORD flags)
{
    if (flags != 0) return NTE_BAD_FLAGS__;
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!ph_hash || !tt_mem_writable(ph_hash, sizeof(*ph_hash))) return NTE_INVALID_PARAMETER__;
    *ph_hash = 0;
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
    ssl_register(h);
    *ph_hash = (ULONG_PTR)h;
    return 0;
}

static WINAPI LONG tt_SslHashHandshake(ULONG_PTR h_prov, ULONG_PTR h_hash, BYTE *pb_in, DWORD cb_in, DWORD flags)
{
    (void)flags;
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (cb_in > 0x1000000u || (cb_in > 0 && (!pb_in || !tt_mem_readable(pb_in, cb_in)))) return NTE_INVALID_PARAMETER__;
    ssl_hash *h = ssl_get<ssl_hash>(h_hash, SSL_HASH_MAGIC);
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
    ssl_hash *h = ssl_get<ssl_hash>(h_hash, SSL_HASH_MAGIC);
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
    ssl_hash *h = ssl_get<ssl_hash>(h_hash, SSL_HASH_MAGIC);
    if (!h) { ssl_put(mk); return NTE_INVALID_HANDLE__; }
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    bool ok = ssl_digest_dup(h, digest, &dlen);
    const EVP_MD *prf_md = mk->sha384_prf ? EVP_sha384() : EVP_sha256();
    const char *label = (flags & SSL_SERVER_FLAG_) ? "server finished" : "client finished";
    if (ok) ok = tls_prf(prf_md, mk->secret.data(), mk->secret.size(), label, digest, dlen, pb_out, cb_out);
    ssl_put(h);
    ssl_put(mk);
    return ok ? 0 : NTE_FAIL__;
}

static WINAPI LONG tt_SslCreateClientAuthHash(ULONG_PTR h_prov, ULONG_PTR *ph_hash, DWORD protocol, DWORD suite,
                                              const WCHAR *alg_id, DWORD flags)
{
    if (flags != 0) return NTE_BAD_FLAGS__;
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!ph_hash || !tt_mem_writable(ph_hash, sizeof(*ph_hash))) return NTE_INVALID_PARAMETER__;
    *ph_hash = 0;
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
    ssl_register(h);
    *ph_hash = (ULONG_PTR)h;
    return 0;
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
    if (!ph_pmk || !tt_mem_writable(ph_pmk, sizeof(*ph_pmk))) return NTE_INVALID_PARAMETER__;
    *ph_pmk = 0;
    std::vector<BYTE> pms(48);
    if (pb_secret && cb_secret > 0) {
        if (cb_secret > 65536u || !tt_mem_readable(pb_secret, cb_secret)) return NTE_INVALID_PARAMETER__;
        pms.assign(pb_secret, pb_secret + cb_secret);
    } else {
        if (RAND_bytes(pms.data(), 48) != 1) { ERR_clear_error(); return NTE_FAIL__; }
        pms[0] = (BYTE)((protocol >> 8) & 0xFF);
        pms[1] = (BYTE)(protocol & 0xFF);
    }
    if (pcb_res) {
        if (!tt_mem_writable(pcb_res, sizeof(*pcb_res))) { OPENSSL_cleanse(pms.data(), pms.size()); return NTE_INVALID_PARAMETER__; }
        *pcb_res = (DWORD)pms.size();
    }
    if (pb_out) {
        if (cb_out < pms.size()) { OPENSSL_cleanse(pms.data(), pms.size()); return NTE_BUFFER_TOO_SMALL__; }
        if (!tt_mem_writable(pb_out, pms.size())) { OPENSSL_cleanse(pms.data(), pms.size()); return NTE_INVALID_PARAMETER__; }
        memcpy(pb_out, pms.data(), pms.size());
    }
    const SslSuiteDesc *s = ssl_find_suite(protocol, suite);
    auto *k = new (std::nothrow) ssl_key();
    if (!k) { OPENSSL_cleanse(pms.data(), pms.size()); return NTE_NO_MEMORY__; }
    k->kind = SSLK_PREMASTER;
    k->protocol = protocol ? protocol : 0x0303;
    k->suite = suite ? suite : 0xC02F;
    k->is_gcm = s ? s->is_gcm : true;
    k->sha384_prf = s ? s->sha384_prf : false;
    k->secret = std::move(pms);
    ssl_register(k);
    *ph_pmk = (ULONG_PTR)k;
    return 0;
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
    *ph_master = 0;
    std::vector<BYTE> pms;
    if (h_priv) {
        ssl_key *k1 = ssl_get<ssl_key>(h_priv, SSL_KEY_MAGIC);
        if (!k1) return NTE_INVALID_HANDLE__;
        if (k1->kind == SSLK_PREMASTER || k1->kind == SSLK_MASTER) {
            pms = k1->secret;
        } else if (k1->pkey && h_pub) {
            ssl_key *k2 = ssl_get<ssl_key>(h_pub, SSL_KEY_MAGIC);
            if (!k2 || !k2->pkey) {
                if (k2) ssl_put(k2);
                ssl_put(k1);
                return NTE_INVALID_HANDLE__;
            }
            EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new(k1->pkey, nullptr);
            size_t slen = 0;
            bool ok = dctx && EVP_PKEY_derive_init(dctx) == 1 && EVP_PKEY_derive_set_peer(dctx, k2->pkey) == 1 &&
                      EVP_PKEY_derive(dctx, nullptr, &slen) == 1 && slen > 0;
            if (ok) {
                pms.resize(slen);
                if (EVP_PKEY_derive(dctx, pms.data(), &slen) == 1) pms.resize(slen);
                else { OPENSSL_cleanse(pms.data(), pms.size()); pms.clear(); ok = false; }
            }
            if (dctx) EVP_PKEY_CTX_free(dctx);
            ssl_put(k2);
            if (!ok) {
                ERR_clear_error();
                ssl_put(k1);
                return NTE_FAIL__;
            }
        } else {
            ssl_put(k1);
            return NTE_INVALID_HANDLE__;
        }
        ssl_put(k1);
    }
    if (pms.empty()) {
        pms.resize(48);
        if (RAND_bytes(pms.data(), 48) != 1) { ERR_clear_error(); return NTE_FAIL__; }
        pms[0] = (BYTE)((protocol >> 8) & 0xFF);
        pms[1] = (BYTE)(protocol & 0xFF);
    }
    std::vector<BYTE> crnd, srnd;
    ssl_extract_randoms(params, crnd, srnd);
    std::vector<BYTE> seed;
    seed.insert(seed.end(), crnd.begin(), crnd.end());
    seed.insert(seed.end(), srnd.begin(), srnd.end());
    const SslSuiteDesc *s = ssl_find_suite(protocol, suite);
    const EVP_MD *md = (s && s->sha384_prf) ? EVP_sha384() : EVP_sha256();
    std::vector<BYTE> master(48);
    bool prf_ok = tls_prf(md, pms.data(), pms.size(), "master secret", seed.data(), seed.size(), master.data(), 48);
    OPENSSL_cleanse(pms.data(), pms.size());
    if (!prf_ok) { OPENSSL_cleanse(master.data(), master.size()); return NTE_FAIL__; }
    if (pcb_res && tt_mem_writable(pcb_res, sizeof(*pcb_res))) *pcb_res = 0;
    (void)pb_out; (void)cb_out;
    auto *mk = new (std::nothrow) ssl_key();
    if (!mk) { OPENSSL_cleanse(master.data(), master.size()); return NTE_NO_MEMORY__; }
    mk->kind = SSLK_MASTER;
    mk->protocol = protocol ? protocol : 0x0303;
    mk->suite = suite ? suite : 0xC02F;
    mk->is_gcm = s ? s->is_gcm : true;
    mk->sha384_prf = s ? s->sha384_prf : false;
    mk->secret = std::move(master);
    ssl_register(mk);
    *ph_master = (ULONG_PTR)mk;
    return 0;
}

static WINAPI LONG tt_SslImportMasterKey(ULONG_PTR h_prov, ULONG_PTR h_priv, ULONG_PTR *ph_master, DWORD protocol,
                                         DWORD suite, NCryptBufferDesc_ *params, BYTE *pb_enc, DWORD cb_enc, DWORD flags)
{
    (void)h_priv; (void)flags;
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!ph_master || !tt_mem_writable(ph_master, sizeof(*ph_master))) return NTE_INVALID_PARAMETER__;
    if (!pb_enc || cb_enc == 0 || cb_enc > 65536u || !tt_mem_readable(pb_enc, cb_enc)) return NTE_INVALID_PARAMETER__;
    *ph_master = 0;
    std::vector<BYTE> crnd, srnd;
    ssl_extract_randoms(params, crnd, srnd);
    std::vector<BYTE> seed;
    seed.insert(seed.end(), crnd.begin(), crnd.end());
    seed.insert(seed.end(), srnd.begin(), srnd.end());
    const SslSuiteDesc *s = ssl_find_suite(protocol, suite);
    const EVP_MD *md = (s && s->sha384_prf) ? EVP_sha384() : EVP_sha256();
    std::vector<BYTE> master(48);
    if (!tls_prf(md, pb_enc, cb_enc, "master secret", seed.data(), seed.size(), master.data(), 48))
        return NTE_FAIL__;
    auto *mk = new (std::nothrow) ssl_key();
    if (!mk) { OPENSSL_cleanse(master.data(), master.size()); return NTE_NO_MEMORY__; }
    mk->kind = SSLK_MASTER;
    mk->protocol = protocol ? protocol : 0x0303;
    mk->suite = suite ? suite : 0xC02F;
    mk->is_gcm = s ? s->is_gcm : true;
    mk->sha384_prf = s ? s->sha384_prf : false;
    mk->secret = std::move(master);
    ssl_register(mk);
    *ph_master = (ULONG_PTR)mk;
    return 0;
}

static WINAPI LONG tt_SslGenerateSessionKeys(ULONG_PTR h_prov, ULONG_PTR h_master, ULONG_PTR *ph_read,
                                            ULONG_PTR *ph_write, NCryptBufferDesc_ *params, DWORD flags)
{
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!ph_read || !ph_write || !tt_mem_writable(ph_read, sizeof(*ph_read)) || !tt_mem_writable(ph_write, sizeof(*ph_write)))
        return NTE_INVALID_PARAMETER__;
    *ph_read = 0; *ph_write = 0;
    ssl_key *mk = ssl_get<ssl_key>(h_master, SSL_KEY_MAGIC);
    if (!mk) return NTE_INVALID_HANDLE__;
    const SslSuiteDesc *s = ssl_find_suite(mk->protocol, mk->suite);
    size_t key_len = (s && s->cipher_bits == 256) ? 32 : 16;
    size_t iv_len  = mk->is_gcm ? 4 : 16;
    size_t mac_len = mk->is_gcm ? 0 : (s ? s->hash_bits / 8 : 32);
    std::vector<BYTE> crnd, srnd;
    ssl_extract_randoms(params, crnd, srnd);
    std::vector<BYTE> seed;
    seed.insert(seed.end(), srnd.begin(), srnd.end());
    seed.insert(seed.end(), crnd.begin(), crnd.end());
    const EVP_MD *md = mk->sha384_prf ? EVP_sha384() : EVP_sha256();
    size_t kb_len = 2 * (mac_len + key_len + iv_len);
    std::vector<BYTE> kb(kb_len);
    bool ok = tls_prf(md, mk->secret.data(), mk->secret.size(), "key expansion", seed.data(), seed.size(), kb.data(), kb_len);
    DWORD proto = mk->protocol, suite = mk->suite;
    bool is_gcm = mk->is_gcm, sha384_prf = mk->sha384_prf;
    ssl_put(mk);
    if (!ok) return NTE_FAIL__;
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
        if (mac_len) sk->mac_key.assign(kb.begin() + (ptrdiff_t)m_off, kb.begin() + (ptrdiff_t)(m_off + mac_len));
        sk->secret.assign(kb.begin() + (ptrdiff_t)k_off, kb.begin() + (ptrdiff_t)(k_off + key_len));
        sk->iv.assign(kb.begin() + (ptrdiff_t)i_off, kb.begin() + (ptrdiff_t)(i_off + iv_len));
        ssl_register(sk);
        return sk;
    };
    /* Client writes with client_write_key, reads with server_write_key; server is opposite */
    ssl_key *wr = make_sk(!is_server);
    ssl_key *rd = wr ? make_sk(is_server) : nullptr;
    OPENSSL_cleanse(kb.data(), kb.size());
    if (!rd) {
        if (wr) ssl_close((ULONG_PTR)wr);
        return NTE_NO_MEMORY__;
    }
    *ph_read  = (ULONG_PTR)rd;
    *ph_write = (ULONG_PTR)wr;
    return 0;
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
    std::vector<BYTE> data;
    if (k->pkey) {
        unsigned char *der = nullptr;
        int len = i2d_PUBKEY(k->pkey, &der);
        if (len > 0 && der) { data.assign(der, der + len); OPENSSL_free(der); }
    } else {
        /* Pack symmetric session/master key metadata + raw bytes */
        data.resize(16 + k->secret.size() + k->iv.size() + k->mac_key.size());
        uint32_t hdr[4] = { k->protocol, k->suite, (uint32_t)k->secret.size(), (uint32_t)k->iv.size() };
        memcpy(data.data(), hdr, 16);
        BYTE *q = data.data() + 16;
        if (!k->secret.empty()) { memcpy(q, k->secret.data(), k->secret.size()); q += k->secret.size(); }
        if (!k->iv.empty()) { memcpy(q, k->iv.data(), k->iv.size()); q += k->iv.size(); }
        if (!k->mac_key.empty()) memcpy(q, k->mac_key.data(), k->mac_key.size());
    }
    ssl_put(k);
    if (data.empty()) return NTE_FAIL__;
    *pcb_res = (DWORD)data.size();
    LONG rc = 0;
    if (pb_out) {
        if (cb_out < data.size()) rc = NTE_BUFFER_TOO_SMALL__;
        else if (!tt_mem_writable(pb_out, data.size())) rc = NTE_INVALID_PARAMETER__;
        else memcpy(pb_out, data.data(), data.size());
    }
    OPENSSL_cleanse(data.data(), data.size());
    return rc;
}

static WINAPI LONG tt_SslImportKey(ULONG_PTR h_prov, ULONG_PTR *ph_key, const WCHAR *blob_type,
                                   BYTE *pb_blob, DWORD cb_blob, DWORD flags)
{
    (void)flags;
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!ph_key || !tt_mem_writable(ph_key, sizeof(*ph_key))) return NTE_INVALID_PARAMETER__;
    *ph_key = 0;
    std::string bt;
    if (!cng_read_wstr(blob_type, bt) || !pb_blob || cb_blob == 0 || cb_blob > 65536u || !tt_mem_readable(pb_blob, cb_blob))
        return NTE_INVALID_PARAMETER__;
    const unsigned char *q = pb_blob;
    EVP_PKEY *pk = d2i_PUBKEY(nullptr, &q, (long)cb_blob);
    if (pk) {
        auto *k = new (std::nothrow) ssl_key();
        if (!k) { EVP_PKEY_free(pk); return NTE_NO_MEMORY__; }
        k->kind = SSLK_ASYM;
        k->pkey = pk;
        ssl_register(k);
        *ph_key = (ULONG_PTR)k;
        return 0;
    }
    ERR_clear_error();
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
            k->kind = (slen == 48 && ilen == 0) ? SSLK_MASTER : SSLK_SESSION;
            k->protocol = hdr[0];
            k->suite = hdr[1];
            k->is_gcm = s ? s->is_gcm : true;
            k->sha384_prf = s ? s->sha384_prf : false;
            k->secret.assign(pb_blob + 16, pb_blob + off_iv);
            k->iv.assign(pb_blob + off_iv, pb_blob + moff);
            if (moff < cb_blob) k->mac_key.assign(pb_blob + moff, pb_blob + cb_blob);
            ssl_register(k);
            *ph_key = (ULONG_PTR)k;
            return 0;
        }
    }
    return NTE_BAD_DATA___;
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
    if (cb_in > 0x1000000u || (cb_in > 0 && (!pb_in || !tt_mem_readable(pb_in, cb_in)))) return NTE_INVALID_PARAMETER__;
    ssl_key *k = ssl_get<ssl_key>(h_key, SSL_KEY_MAGIC);
    if (!k) return NTE_INVALID_HANDLE__;
    if (k->kind != SSLK_SESSION || (k->secret.size() != 16 && k->secret.size() != 32)) {
        ssl_put(k);
        return NTE_INVALID_HANDLE__;
    }
    /* TLS 1.2 AES-GCM wire format: 8-byte explicit nonce || ciphertext(cb_in) || 16-byte GCM tag */
    if (k->is_gcm) {
        size_t need = 0;
        if (!tt::checked_add((size_t)cb_in, (size_t)24, &need) || need > 0x7FFFFFFFu) { ssl_put(k); return NTE_INVALID_PARAMETER__; }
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
        std::vector<BYTE> tmp(need);
        memcpy(tmp.data(), nonce + 4, 8);
        const EVP_CIPHER *c = (k->secret.size() == 32) ? EVP_aes_256_gcm() : EVP_aes_128_gcm();
        EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
        int aad_len = 0, l1 = 0, l2 = 0;
        bool ok = ctx &&
            EVP_EncryptInit_ex(ctx, c, nullptr, nullptr, nullptr) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
            EVP_EncryptInit_ex(ctx, nullptr, nullptr, k->secret.data(), nonce) == 1 &&
            EVP_EncryptUpdate(ctx, nullptr, &aad_len, aad, 13) == 1 &&
            (cb_in == 0 || EVP_EncryptUpdate(ctx, tmp.data() + 8, &l1, pb_in, (int)cb_in) == 1) &&
            EVP_EncryptFinal_ex(ctx, tmp.data() + 8 + l1, &l2) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tmp.data() + 8 + l1 + l2) == 1;
        if (ctx) EVP_CIPHER_CTX_free(ctx);
        ssl_put(k);
        if (ok) memcpy(pb_out, tmp.data(), need);
        else ERR_clear_error();
        OPENSSL_cleanse(tmp.data(), tmp.size());
        return ok ? 0 : NTE_FAIL__;
    }
    /* AES-CBC fallback: 16-byte IV || PKCS#7-padded ciphertext */
    size_t padded = ((size_t)cb_in + 16) & ~(size_t)15;
    size_t need = 16 + padded;
    *pcb_res = (DWORD)need;
    if (!pb_out) { ssl_put(k); return 0; }
    if (cb_out < need) { ssl_put(k); return NTE_BUFFER_TOO_SMALL__; }
    if (!tt_mem_writable(pb_out, need)) { ssl_put(k); return NTE_INVALID_PARAMETER__; }
    BYTE iv[16];
    if (RAND_bytes(iv, 16) != 1) { ERR_clear_error(); ssl_put(k); return NTE_FAIL__; }
    std::vector<BYTE> tmp(need);
    memcpy(tmp.data(), iv, 16);
    const EVP_CIPHER *c = (k->secret.size() == 32) ? EVP_aes_256_cbc() : EVP_aes_128_cbc();
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int l1 = 0, l2 = 0;
    bool ok = ctx &&
        EVP_EncryptInit_ex(ctx, c, nullptr, k->secret.data(), iv) == 1 &&
        (cb_in == 0 || EVP_EncryptUpdate(ctx, tmp.data() + 16, &l1, pb_in, (int)cb_in) == 1) &&
        EVP_EncryptFinal_ex(ctx, tmp.data() + 16 + l1, &l2) == 1;
    if (ctx) EVP_CIPHER_CTX_free(ctx);
    ssl_put(k);
    if (ok) {
        DWORD out_len = (DWORD)(16 + l1 + l2);
        memcpy(pb_out, tmp.data(), out_len);
        *pcb_res = out_len;
    } else {
        ERR_clear_error();
    }
    OPENSSL_cleanse(tmp.data(), tmp.size());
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
    if (!pb_in || cb_in == 0 || cb_in > 0x1000000u || !tt_mem_readable(pb_in, cb_in)) return NTE_INVALID_PARAMETER__;
    ssl_key *k = ssl_get<ssl_key>(h_key, SSL_KEY_MAGIC);
    if (!k) return NTE_INVALID_HANDLE__;
    if (k->kind != SSLK_SESSION || (k->secret.size() != 16 && k->secret.size() != 32)) {
        ssl_put(k);
        return NTE_INVALID_HANDLE__;
    }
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
        std::vector<BYTE> tmp(plain_len ? plain_len : 1);
        const EVP_CIPHER *c = (k->secret.size() == 32) ? EVP_aes_256_gcm() : EVP_aes_128_gcm();
        EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
        int aad_len = 0, l1 = 0, l2 = 0;
        BYTE tag[16];
        memcpy(tag, pb_in + 8 + plain_len, 16);
        bool ok = ctx &&
            EVP_DecryptInit_ex(ctx, c, nullptr, nullptr, nullptr) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
            EVP_DecryptInit_ex(ctx, nullptr, nullptr, k->secret.data(), nonce) == 1 &&
            EVP_DecryptUpdate(ctx, nullptr, &aad_len, aad, 13) == 1 &&
            (plain_len == 0 || EVP_DecryptUpdate(ctx, tmp.data(), &l1, pb_in + 8, (int)plain_len) == 1) &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag) == 1 &&
            EVP_DecryptFinal_ex(ctx, tmp.data() + l1, &l2) == 1;
        if (ctx) EVP_CIPHER_CTX_free(ctx);
        ssl_put(k);
        if (ok && plain_len > 0) memcpy(pb_out, tmp.data(), plain_len);
        else if (!ok) ERR_clear_error();
        OPENSSL_cleanse(tmp.data(), tmp.size());
        return ok ? 0 : NTE_BAD_DATA___;
    }
    if (cb_in < 32 || (cb_in - 16) % 16 != 0) { ssl_put(k); return NTE_BAD_DATA___; }
    std::vector<BYTE> tmp(cb_in - 16);
    const EVP_CIPHER *c = (k->secret.size() == 32) ? EVP_aes_256_cbc() : EVP_aes_128_cbc();
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int l1 = 0, l2 = 0;
    bool ok = ctx &&
        EVP_DecryptInit_ex(ctx, c, nullptr, k->secret.data(), pb_in) == 1 &&
        EVP_DecryptUpdate(ctx, tmp.data(), &l1, pb_in + 16, (int)(cb_in - 16)) == 1 &&
        EVP_DecryptFinal_ex(ctx, tmp.data() + l1, &l2) == 1;
    if (ctx) EVP_CIPHER_CTX_free(ctx);
    ssl_put(k);
    if (!ok) {
        ERR_clear_error();
        OPENSSL_cleanse(tmp.data(), tmp.size());
        return NTE_BAD_DATA___;
    }
    DWORD plain_len = (DWORD)(l1 + l2);
    *pcb_res = plain_len;
    LONG rc = 0;
    if (pb_out) {
        if (cb_out < plain_len) rc = NTE_BUFFER_TOO_SMALL__;
        else if (plain_len > 0 && !tt_mem_writable(pb_out, plain_len)) rc = NTE_INVALID_PARAMETER__;
        else if (plain_len > 0) memcpy(pb_out, tmp.data(), plain_len);
    }
    OPENSSL_cleanse(tmp.data(), tmp.size());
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
    if (!pb_hash || cb_hash == 0 || cb_hash > 1024u || !tt_mem_readable(pb_hash, cb_hash)) return NTE_INVALID_PARAMETER__;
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
    if (!pb_hash || cb_hash == 0 || cb_hash > 1024u || !tt_mem_readable(pb_hash, cb_hash)) return NTE_INVALID_PARAMETER__;
    if (!pb_sig || cb_sig == 0 || cb_sig > 8192u || !tt_mem_readable(pb_sig, cb_sig)) return NTE_INVALID_PARAMETER__;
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
    if (!label || !pb_out || cb_out == 0 || cb_out > 16u * 1024u * 1024u || !tt_mem_writable(pb_out, cb_out))
        return NTE_INVALID_PARAMETER__;
    size_t llen = 0;
    if (!tt_safe_strnlen(label, 1, 512, &llen) || llen >= 512) return NTE_INVALID_PARAMETER__;
    if (cb_randoms > 65536u || (cb_randoms > 0 && (!pb_randoms || !tt_mem_readable(pb_randoms, cb_randoms))))
        return NTE_INVALID_PARAMETER__;
    if (cb_ctx > 0 && (!pb_ctx || !tt_mem_readable(pb_ctx, cb_ctx))) return NTE_INVALID_PARAMETER__;
    ssl_key *mk = ssl_get<ssl_key>(h_master, SSL_KEY_MAGIC);
    if (!mk) return NTE_INVALID_HANDLE__;
    std::vector<BYTE> seed;
    if (cb_randoms) seed.insert(seed.end(), pb_randoms, pb_randoms + cb_randoms);
    if (pb_ctx) {
        seed.push_back((BYTE)((cb_ctx >> 8) & 0xFF));
        seed.push_back((BYTE)(cb_ctx & 0xFF));
        if (cb_ctx) seed.insert(seed.end(), pb_ctx, pb_ctx + cb_ctx);
    }
    const EVP_MD *md = mk->sha384_prf ? EVP_sha384() : EVP_sha256();
    std::string lab(label, llen);
    bool ok = tls_prf(md, mk->secret.data(), mk->secret.size(), lab.c_str(), seed.data(), seed.size(), pb_out, cb_out);
    ssl_put(mk);
    return ok ? 0 : NTE_FAIL__;
}

static WINAPI LONG tt_SslComputeEapKeyBlock(ULONG_PTR h_prov, ULONG_PTR h_master, BYTE *pb_randoms, DWORD cb_randoms,
                                           BYTE *pb_out, DWORD cb_out, DWORD *pcb_res, DWORD flags)
{
    (void)flags;
    ssl_prov *p = ssl_get<ssl_prov>(h_prov, SSL_PROV_MAGIC);
    if (!p) return NTE_INVALID_HANDLE__;
    ssl_put(p);
    if (!pcb_res || !tt_mem_writable(pcb_res, sizeof(*pcb_res))) return NTE_INVALID_PARAMETER__;
    if (cb_randoms > 65536u || (cb_randoms > 0 && (!pb_randoms || !tt_mem_readable(pb_randoms, cb_randoms))))
        return NTE_INVALID_PARAMETER__;
    ssl_key *mk = ssl_get<ssl_key>(h_master, SSL_KEY_MAGIC);
    if (!mk) return NTE_INVALID_HANDLE__;
    constexpr DWORD EAP_KB_LEN = 128; /* 64-byte MSK + 64-byte EMSK (RFC 5216) */
    *pcb_res = EAP_KB_LEN;
    if (!pb_out) { ssl_put(mk); return 0; }
    if (cb_out < EAP_KB_LEN) { ssl_put(mk); return NTE_BUFFER_TOO_SMALL__; }
    if (!tt_mem_writable(pb_out, EAP_KB_LEN)) { ssl_put(mk); return NTE_INVALID_PARAMETER__; }
    const EVP_MD *md = mk->sha384_prf ? EVP_sha384() : EVP_sha256();
    bool ok = tls_prf(md, mk->secret.data(), mk->secret.size(), "client EAP encryption",
                      pb_randoms, cb_randoms, pb_out, EAP_KB_LEN);
    ssl_put(mk);
    return ok ? 0 : NTE_FAIL__;
}

static WINAPI LONG tt_SslChangeNotify(HANDLE h_event, DWORD flags)
{
    (void)flags;
    if (!h_event) return NTE_INVALID_HANDLE__;
    return 0;
}
