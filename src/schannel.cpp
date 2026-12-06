/*
 * SSPI with the Schannel package (secur32 / sspicli / security.dll) on the host's OpenSSL:
 * TLS client contexts the way Windows programs drive them -- InitializeSecurityContext exchanges
 * handshake tokens, EncryptMessage / DecryptMessage work on stream buffers (STREAM_HEADER, DATA,
 * STREAM_TRAILER, EXTRA/MISSING), ApplyControlToken(SCHANNEL_SHUTDOWN) sends close_notify.
 *
 * Like Windows 10's Schannel, TLS 1.0-1.2 unless the credentials ask for TLS 1.3 (TLS 1.3 sends
 * post-handshake messages many Schannel clients do not expect). Only AEAD cipher suites are
 * offered, so a record is header + ciphertext of the plaintext's length + tag, the layout the
 * stream buffers describe. Server certificates are verified against the host's CA store and the
 * target name unless the program validates them itself (SCH_CRED_MANUAL_CRED_VALIDATION or
 * ISC_REQ_MANUAL_CRED_VALIDATION); SECPKG_ATTR_REMOTE_CERT_CONTEXT returns a crypt32 context whose
 * store holds the chain the server sent. Client certificates, servers (AcceptSecurityContext),
 * ALPN and NTLM/Kerberos/Negotiate are not implemented.
 */
#include "titania.h"
unsigned tt_tls_trust_generation(void);                                              /* src/crypt32.cpp */
bool tt_tls_has_disallowed(void);                                                    /* src/crypt32.cpp */
bool tt_tls_is_disallowed_der(const unsigned char *der, size_t len);                 /* src/crypt32.cpp */
void *tt_tls_get_x509_store(unsigned *out_gen);                                      /* src/crypt32.cpp */
#include <arpa/inet.h>
#include <ctype.h>
#include <list>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <string>
#include <time.h>
#include <unordered_map>
#include <vector>

typedef LONG SECURITY_STATUS;
#define SEC_E_OK                   0
#define SEC_I_CONTINUE_NEEDED      0x00090312
#define SEC_I_CONTEXT_EXPIRED      0x00090317
#define SEC_I_RENEGOTIATE          0x00090321
#define SEC_E_INSUFFICIENT_MEMORY  ((LONG)0x80090300)
#define SEC_E_INVALID_HANDLE       ((LONG)0x80090301)
#define SEC_E_UNSUPPORTED_FUNCTION ((LONG)0x80090302)
#define SEC_E_TARGET_UNKNOWN       ((LONG)0x80090303)
#define SEC_E_INTERNAL_ERROR       ((LONG)0x80090304)
#define SEC_E_SECPKG_NOT_FOUND     ((LONG)0x80090305)
#define SEC_E_INVALID_TOKEN        ((LONG)0x80090308)
#define SEC_E_NO_CREDENTIALS       ((LONG)0x8009030E)
#define SEC_E_MESSAGE_ALTERED      ((LONG)0x8009030F)
#define SEC_E_INCOMPLETE_MESSAGE   ((LONG)0x80090318)
#define SEC_E_BUFFER_TOO_SMALL     ((LONG)0x80090321)
#define SEC_E_WRONG_PRINCIPAL      ((LONG)0x80090322)
#define SEC_E_UNTRUSTED_ROOT       ((LONG)0x80090325)
#define SEC_E_ILLEGAL_MESSAGE      ((LONG)0x80090326)
#define SEC_E_CERT_UNKNOWN         ((LONG)0x80090327)
#define SEC_E_CERT_EXPIRED         ((LONG)0x80090328)
#define SEC_E_DECRYPT_FAILURE      ((LONG)0x80090330)
#define SEC_E_ALGORITHM_MISMATCH   ((LONG)0x80090331)
#define SEC_E_INVALID_PARAMETER    ((LONG)0x8009035D)

enum { SECBUFFER_EMPTY = 0, SECBUFFER_DATA = 1, SECBUFFER_TOKEN = 2, SECBUFFER_MISSING = 4, SECBUFFER_EXTRA = 5,
       SECBUFFER_STREAM_TRAILER = 6, SECBUFFER_STREAM_HEADER = 7, SECBUFFER_ALERT = 17 };
struct SecBuffer { ULONG cbBuffer, BufferType; void *pvBuffer; };
struct SecBufferDesc { ULONG ulVersion, cBuffers; SecBuffer *pBuffers; };
struct SecHandle { ULONG_PTR dwLower, dwUpper; };
struct SecPkgInfoW { ULONG fCapabilities; USHORT wVersion, wRPCID; ULONG cbMaxToken; WCHAR *Name, *Comment; };
struct SecPkgInfoA { ULONG fCapabilities; USHORT wVersion, wRPCID; ULONG cbMaxToken; char *Name, *Comment; };
struct StreamSizes { ULONG cbHeader, cbTrailer, cbMaximumMessage, cBuffers, cbBlockSize; };
struct ConnectionInfo { DWORD dwProtocol; DWORD aiCipher, dwCipherStrength, aiHash, dwHashStrength, aiExch, dwExchStrength; };

#define ISC_REQ_ALLOCATE_MEMORY      0x00000100
#define ISC_REQ_MANUAL_CRED_VALIDATION 0x00080000
#define ISC_RET_ALLOCATED_MEMORY     0x00000100
#define SCH_CRED_MANUAL_CRED_VALIDATION 0x00000008
#define SCH_CRED_DISABLE_RECONNECTS     0x00000080
#define SP_PROT_TLS1_0_CLIENT 0x00000080
#define SP_PROT_TLS1_1_CLIENT 0x00000200
#define SP_PROT_TLS1_2_CLIENT 0x00000800
#define SP_PROT_TLS1_3_CLIENT 0x00002000

namespace {
constexpr ULONG_PTR CRED_MAGIC = 0x53434352, CTX_MAGIC = 0x53435458;
struct sch_cred { SSL_CTX *ssl_ctx; unsigned raw_gen = 0, eff_gen = 0; bool manual, no_reconnect; int min_ver, max_ver; };
struct sch_ctx {
    sch_cred *cred; SSL *ssl; BIO *rb, *wb;
    unsigned trust_gen = 0;
    bool done = false, manual = false, no_reconnect = false, shutdown = false, closed = false, tried_resume = false;
    bool pending_out = false;
    bool accepted = false;               /* manual validation: the program used the connection (accept_peer) */
    int min_ver = 0, max_ver = 0;
    STACK_OF(X509) *resume_chain = nullptr;   /* the cached session's server chain, for a resumed handshake */
    SSL_SESSION *pending_sess = nullptr;      /* manual validation: a new session held back until accepted */
    STACK_OF(X509) *pending_chain = nullptr;
    SECURITY_STATUS pending_st = SEC_E_OK;
    size_t pending_extra = 0;
    std::string target;
};

/* Process-wide SSL_CTX cache (keyed by (min_ver, max_ver)) sharing one initialized X509_STORE
 * from crypt32's unified TLS trust store (rebuilt automatically when trust_generation() bumps),
 * plus a bounded LRU SSL_SESSION cache keyed by (lowercase host, min_ver, max_ver, manual) so
 * verified and manual/unverified sessions are strictly isolated and never cross-reused. */
static pthread_mutex_t ctx_cache_lock = PTHREAD_MUTEX_INITIALIZER;
static X509_STORE *shared_root_store = nullptr;
static unsigned ctx_cache_raw_gen = 0, ctx_cache_eff_gen = 0;
static std::unordered_map<uint64_t, SSL_CTX *> ctx_cache;
static int ssl_ex_idx = -1;
static pthread_once_t ssl_ex_once = PTHREAD_ONCE_INIT;
static void init_ssl_ex() { ssl_ex_idx = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr); }

static pthread_mutex_t sess_cache_lock = PTHREAD_MUTEX_INITIALIZER;
static constexpr size_t MAX_SESS_CACHE = 64;
/* A resumed handshake carries no Certificate message, so OpenSSL may report no peer chain for it
 * (SSL_get_peer_cert_chain(3)); each entry keeps the chain the full handshake saw, which
 * SECPKG_ATTR_REMOTE_CERT_CONTEXT hands out again on resumption (CertGetCertificateChain needs the
 * intermediates). */
struct SessEntry { std::string key; SSL_SESSION *sess; STACK_OF(X509) *chain; unsigned trust_gen; };
static std::list<SessEntry> sess_lru;
static std::unordered_map<std::string, std::list<SessEntry>::iterator> sess_map;

static void free_chain(STACK_OF(X509) *chain) { if (chain) sk_X509_pop_free(chain, X509_free); }

static std::string sess_key(const std::string &target, int min_ver, int max_ver, bool manual)
{
    std::string k;
    k.reserve(target.size() + 24);
    for (unsigned char ch : target) k.push_back((char)tolower(ch));
    char suf[24];
    snprintf(suf, sizeof suf, "|%x|%x|%d", min_ver, max_ver, manual ? 1 : 0);
    k += suf;
    return k;
}

/* takes ownership of sess and chain */
static void sess_cache_put(const std::string &key, SSL_SESSION *sess, STACK_OF(X509) *chain, unsigned trust_gen)
{
    tt::ScopedLock l(sess_cache_lock);
    auto it = sess_map.find(key);
    if (it != sess_map.end()) {
        SSL_SESSION_free(it->second->sess);
        free_chain(it->second->chain);
        it->second->sess = sess;
        it->second->chain = chain;
        it->second->trust_gen = trust_gen;
        sess_lru.splice(sess_lru.begin(), sess_lru, it->second);
        return;
    }
    while (sess_lru.size() >= MAX_SESS_CACHE) {
        auto &back = sess_lru.back();
        SSL_SESSION_free(back.sess);
        free_chain(back.chain);
        sess_map.erase(back.key);
        sess_lru.pop_back();
    }
    sess_lru.push_front({ key, sess, chain, trust_gen });
    sess_map[key] = sess_lru.begin();
}

/* the server's chain for a session of this connection: the handshake's own, or (resumed) the cached one */
static STACK_OF(X509) *conn_chain(const sch_ctx *c)
{
    STACK_OF(X509) *chain = SSL_get_peer_cert_chain(c->ssl);
    if ((!chain || !sk_X509_num(chain)) && SSL_session_reused(c->ssl)) chain = c->resume_chain;
    return chain;
}

static int on_new_session(SSL *ssl, SSL_SESSION *sess)
{
    if (ssl_ex_idx < 0 || !sess) return 0;
    sch_ctx *c = (sch_ctx *)SSL_get_ex_data(ssl, ssl_ex_idx);
    if (!c || c->no_reconnect || c->target.empty()) return 0;
    if (!c->manual && SSL_get_verify_result(ssl) != X509_V_OK) return 0;
    STACK_OF(X509) *chain = conn_chain(c);
    chain = chain ? X509_chain_up_ref(chain) : nullptr;
    /* manual validation: the program has not judged the server's certificate yet. Hold the session
     * back until it uses the connection (EncryptMessage/DecryptMessage); a program that rejects the
     * certificate deletes the context and the session dies with it, never to be resumed. */
    if (c->manual && !c->accepted) {
        if (c->pending_sess) SSL_SESSION_free(c->pending_sess);
        free_chain(c->pending_chain);
        c->pending_sess = sess; c->pending_chain = chain;
        return 1;
    }
    sess_cache_put(sess_key(c->target, c->min_ver, c->max_ver, c->manual), sess, chain, c->trust_gen);
    return 1;   /* cache took ownership of sess */
}

/* the program uses the connection, so it accepted the server's certificate: publish a held-back session */
static void accept_peer(sch_ctx *c)
{
    if (c->accepted) return;
    c->accepted = true;
    if (!c->pending_sess) return;
    sess_cache_put(sess_key(c->target, c->min_ver, c->max_ver, c->manual), c->pending_sess, c->pending_chain, c->trust_gen);
    c->pending_sess = nullptr; c->pending_chain = nullptr;
}

/* returns a session reference (and in *chain a chain reference, or null) the caller owns */
static SSL_SESSION *sess_cache_get(const std::string &target, int min_ver, int max_ver, bool manual, unsigned trust_gen, STACK_OF(X509) **chain)
{
    *chain = nullptr;
    std::string key = sess_key(target, min_ver, max_ver, manual);
    tt::ScopedLock l(sess_cache_lock);
    auto it = sess_map.find(key);
    if (it == sess_map.end()) return nullptr;
    SSL_SESSION *s = it->second->sess;
#if OPENSSL_VERSION_NUMBER >= 0x30400000L
    int64_t t = SSL_SESSION_get_time_ex(s);
#else
    int64_t t = (int64_t)SSL_SESSION_get_time(s);
#endif
    long to = SSL_SESSION_get_timeout(s);
    if ((!manual && it->second->trust_gen != trust_gen) ||
        !SSL_SESSION_is_resumable(s) || (to > 0 && (int64_t)time(nullptr) >= t + to)) {
        SSL_SESSION_free(s);
        free_chain(it->second->chain);
        sess_lru.erase(it->second);
        sess_map.erase(it);
        return nullptr;
    }
    if (SSL_SESSION_get_protocol_version(s) >= TLS1_3_VERSION) {
        /* TLS 1.3 tickets are single-use by design; pop and let NewSessionTicket refresh. */
        *chain = it->second->chain;
        sess_lru.erase(it->second);
        sess_map.erase(it);
        return s;   /* caller owns reference */
    }
    sess_lru.splice(sess_lru.begin(), sess_lru, it->second);
    SSL_SESSION_up_ref(s);
    if (it->second->chain) *chain = X509_chain_up_ref(it->second->chain);
    return s;
}

static void sess_cache_evict(const std::string &target, int min_ver, int max_ver, bool manual)
{
    std::string key = sess_key(target, min_ver, max_ver, manual);
    tt::ScopedLock l(sess_cache_lock);
    auto it = sess_map.find(key);
    if (it == sess_map.end()) return;
    SSL_SESSION_free(it->second->sess);
    free_chain(it->second->chain);
    sess_lru.erase(it->second);
    sess_map.erase(it);
}

static int schannel_verify_cb(int ok, X509_STORE_CTX *xctx)
{
    if (!ok) return 0;
    if (!tt_tls_has_disallowed()) return 1;
    X509 *cert = X509_STORE_CTX_get_current_cert(xctx);
    if (cert) {
        unsigned char *der = nullptr;
        int n = i2d_X509(cert, &der);
        bool bad = n > 0 && tt_tls_is_disallowed_der(der, (size_t)n);
        OPENSSL_free(der);
        if (bad) {
            X509_STORE_CTX_set_error(xctx, X509_V_ERR_CERT_REJECTED);
            return 0;
        }
    }
    return 1;
}

static SSL_CTX *get_shared_ssl_ctx(int min_ver, int max_ver, unsigned *out_raw_gen, unsigned *out_eff_gen)
{
    pthread_once(&ssl_ex_once, init_ssl_ex);
    unsigned cur_raw = tt_tls_trust_generation();
    uint64_t key = ((uint64_t)(uint32_t)min_ver << 32) | (uint32_t)max_ver;
    {
        tt::ScopedLock l(ctx_cache_lock);
        if (ctx_cache_raw_gen == cur_raw && shared_root_store) {
            auto it = ctx_cache.find(key);
            if (it != ctx_cache.end()) {
                SSL_CTX_up_ref(it->second);
                if (out_raw_gen) *out_raw_gen = ctx_cache_raw_gen;
                if (out_eff_gen) *out_eff_gen = ctx_cache_eff_gen;
                return it->second;
            }
        }
    }
    unsigned store_eff = 0;
    X509_STORE *fresh_store = (X509_STORE *)tt_tls_get_x509_store(&store_eff);
    if (!fresh_store) return nullptr;

    std::vector<SSL_CTX *> old_ctxs;
    X509_STORE *old_store = nullptr;
    SSL_CTX *ret = nullptr;
    unsigned ret_raw = cur_raw, ret_eff = store_eff;
    {
        tt::ScopedLock l(ctx_cache_lock);
        if (!shared_root_store || !ctx_cache_eff_gen || (int32_t)(store_eff - ctx_cache_eff_gen) > 0) {
            for (auto &kv : ctx_cache) old_ctxs.push_back(kv.second);
            ctx_cache.clear();
            old_store = shared_root_store;
            shared_root_store = fresh_store;
            fresh_store = nullptr;
            ctx_cache_eff_gen = store_eff;
        }
        if (!ctx_cache_raw_gen || (int32_t)(cur_raw - ctx_cache_raw_gen) > 0)
            ctx_cache_raw_gen = cur_raw;
        ret_raw = ctx_cache_raw_gen;
        ret_eff = ctx_cache_eff_gen;
        auto it = ctx_cache.find(key);
        if (it != ctx_cache.end()) {
            SSL_CTX_up_ref(it->second);
            ret = it->second;
        } else {
            SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
            if (ctx) {
                SSL_CTX_set_min_proto_version(ctx, min_ver);
                SSL_CTX_set_max_proto_version(ctx, max_ver);
                SSL_CTX_set_cipher_list(ctx, "ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:DHE+CHACHA20:RSA+AESGCM:@SECLEVEL=1");
                SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_COMPRESSION);
                X509_STORE_up_ref(shared_root_store);
                SSL_CTX_set_cert_store(ctx, shared_root_store);
                SSL_CTX_set_mode(ctx, SSL_MODE_RELEASE_BUFFERS);
                SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
                SSL_CTX_sess_set_new_cb(ctx, on_new_session);
                ctx_cache[key] = ctx;
                SSL_CTX_up_ref(ctx);   /* caller's ref in addition to cache's ref */
                ret = ctx;
            }
        }
    }
    if (fresh_store) X509_STORE_free(fresh_store);
    if (old_store) X509_STORE_free(old_store);
    for (SSL_CTX *oc : old_ctxs) SSL_CTX_free(oc);
    if (out_raw_gen) *out_raw_gen = ret_raw;
    if (out_eff_gen) *out_eff_gen = ret_eff;
    return ret;
}
sch_cred *get_cred(SecHandle *h) { return h && h->dwUpper == CRED_MAGIC ? (sch_cred *)h->dwLower : nullptr; }
sch_ctx *get_ctx(SecHandle *h) { return h && h->dwUpper == CTX_MAGIC ? (sch_ctx *)h->dwLower : nullptr; }
ULONG btype(const SecBuffer &b) { return b.BufferType & 0x0FFFFFFF; }
SecBuffer *find(SecBufferDesc *d, ULONG type) { if (d && d->pBuffers) for (ULONG i = 0; i < d->cBuffers; i++) if (btype(d->pBuffers[i]) == type) return &d->pBuffers[i]; return nullptr; }
bool is_schannel(const std::string &n)
{
    return !strcasecmp(n.c_str(), "Microsoft Unified Security Protocol Provider") || !strcasecmp(n.c_str(), "Schannel") ||
           !strcasecmp(n.c_str(), "Default TLS SSP") || !strcasecmp(n.c_str(), "Microsoft TLS 1.0");
}
std::string u8(const WCHAR *w) { if (!w) return ""; tt::U8 s(w); return s.c_str() ? s.c_str() : ""; }
/* bytes of complete TLS records at the start of p; *need: bytes still missing for the next one */
size_t complete_records(const uint8_t *p, size_t n, size_t *need)
{
    size_t used = 0;
    *need = 0;
    while (n - used >= 5) {
        size_t len = 5 + ((size_t)p[used + 3] << 8 | p[used + 4]);
        if (n - used < len) { *need = len - (n - used); return used; }
        used += len;
    }
    if (n - used) *need = 5 - (n - used);
    return used;
}
/* the next record only */
size_t first_record(const uint8_t *p, size_t n, size_t *need)
{
    *need = 0;
    if (n < 5) { *need = 5 - n; return 0; }
    size_t len = 5 + ((size_t)p[3] << 8 | p[4]);
    if (n < len) { *need = len - n; return 0; }
    return len;
}
SECURITY_STATUS verify_error(SSL *ssl)
{
    long v = SSL_get_verify_result(ssl);
    switch (v) {
    case X509_V_OK: return SEC_E_ILLEGAL_MESSAGE;
    case X509_V_ERR_HOSTNAME_MISMATCH: case X509_V_ERR_IP_ADDRESS_MISMATCH: return SEC_E_WRONG_PRINCIPAL;
    case X509_V_ERR_CERT_HAS_EXPIRED: case X509_V_ERR_CERT_NOT_YET_VALID: return SEC_E_CERT_EXPIRED;
    case X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT: case X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN:
    case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY: case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT:
    case X509_V_ERR_CERT_UNTRUSTED: case X509_V_ERR_CERT_REJECTED: return SEC_E_UNTRUSTED_ROOT;
    default: return SEC_E_CERT_UNKNOWN;
    }
}
/* the TLS record's fixed overhead for the negotiated cipher: header part and trailer part */
void record_overhead(SSL *ssl, ULONG *hdr, ULONG *trl)
{
    const SSL_CIPHER *c = SSL_get_current_cipher(ssl);
    bool tls13 = SSL_version(ssl) == TLS1_3_VERSION;
    bool chacha = c && strstr(SSL_CIPHER_get_name(c), "CHACHA20");
    *hdr = 5 + (tls13 || chacha ? 0 : 8);   /* TLS 1.2 AES-GCM: explicit 8-byte nonce */
    *trl = 16 + (tls13 ? 1 : 0);            /* tag (+ TLS 1.3's inner content type) */
}
void *out_alloc(size_t n) { return malloc(n ? n : 1); }   /* FreeContextBuffer frees */

SECURITY_STATUS acquire(const std::string &package, ULONG use, void *auth, SecHandle *out, int64_t *expiry)
{
    if (!is_schannel(package)) { TT_TRACE("Schannel: AcquireCredentialsHandle(%s): unsupported package\n", package.c_str()); return SEC_E_SECPKG_NOT_FOUND; }
    if (!out) return SEC_E_INVALID_PARAMETER;
    if (!(use & 2 /* SECPKG_CRED_OUTBOUND */)) { TT_FIXME("Schannel: server credentials not implemented\n"); return SEC_E_NO_CREDENTIALS; }
    DWORD flags = 0, protocols = 0;
    if (auth) {
        DWORD ver = 0;
        memcpy(&ver, auth, sizeof ver);
        if (ver == 4 /* SCHANNEL_CRED_VERSION */) {
            /* dwVersion, cCreds, paCred, hRootStore, cMappers, aphMappers, cSupportedAlgs, palgSupportedAlgs, grbitEnabledProtocols, ... dwFlags */
            const uint8_t *p = (const uint8_t *)auth;
            size_t ptr = sizeof(void *);
            size_t off_prot = 8 + ptr + ptr + 4 + (TT_64 ? 4 : 0) + ptr + 4 + (TT_64 ? 4 : 0) + ptr;
            memcpy(&protocols, p + off_prot, sizeof protocols);
            memcpy(&flags, p + off_prot + 16, sizeof flags);
        } else if (ver == 5 /* SCH_CREDENTIALS_VERSION */) {
            /* dwVersion, dwCredFormat, cCreds, paCred, hRootStore, cMappers, aphMappers, dwSessionLifespan, dwFlags */
            const uint8_t *p = (const uint8_t *)auth;
            size_t ptr = sizeof(void *);
            size_t off = 12 + (TT_64 ? 4 : 0) + ptr + ptr + 4 + (TT_64 ? 4 : 0) + ptr + 4;
            memcpy(&flags, p + off, sizeof flags);
        }
    }
    sch_cred *c = new sch_cred;
    c->manual = (flags & SCH_CRED_MANUAL_CRED_VALIDATION) != 0;
    c->no_reconnect = (flags & SCH_CRED_DISABLE_RECONNECTS) != 0;
    c->min_ver = TLS1_VERSION; c->max_ver = TLS1_2_VERSION;
    if (protocols) {   /* explicit protocol set */
        if (protocols & SP_PROT_TLS1_3_CLIENT) c->max_ver = TLS1_3_VERSION;
        c->min_ver = protocols & SP_PROT_TLS1_0_CLIENT ? TLS1_VERSION : protocols & SP_PROT_TLS1_1_CLIENT ? TLS1_1_VERSION :
                     protocols & SP_PROT_TLS1_2_CLIENT ? TLS1_2_VERSION : TLS1_3_VERSION;
        if (!(protocols & (SP_PROT_TLS1_3_CLIENT | SP_PROT_TLS1_2_CLIENT)) && (protocols & SP_PROT_TLS1_1_CLIENT)) c->max_ver = TLS1_1_VERSION;
    }
    c->ssl_ctx = get_shared_ssl_ctx(c->min_ver, c->max_ver, &c->raw_gen, &c->eff_gen);
    if (!c->ssl_ctx) { delete c; return SEC_E_INTERNAL_ERROR; }
    out->dwLower = (ULONG_PTR)c; out->dwUpper = CRED_MAGIC;
    if (expiry) *expiry = 0x7FFFFFFFFFFFFFFFll;
    TT_TRACE("Schannel: credentials (TLS %x-%x, %s validation)\n", c->min_ver, c->max_ver, c->manual ? "manual" : "automatic");
    return SEC_E_OK;
}

/* handshake (and shutdown) tokens */
SECURITY_STATUS initialize(SecHandle *cred, SecHandle *ctx, const std::string &target, ULONG req, SecBufferDesc *in, SecHandle *newctx, SecBufferDesc *out, ULONG *attr)
{
    sch_ctx *c = get_ctx(ctx);
    if (!c) {
        sch_cred *cr = get_cred(cred);
        if (!cr) return SEC_E_INVALID_HANDLE;
        c = new sch_ctx;
        c->cred = cr; c->target = target;
        c->min_ver = cr->min_ver; c->max_ver = cr->max_ver;
        c->manual = cr->manual || (req & ISC_REQ_MANUAL_CRED_VALIDATION);
        c->no_reconnect = cr->no_reconnect;
        if (cr->raw_gen == tt_tls_trust_generation()) {
            c->trust_gen = cr->eff_gen;
            c->ssl = SSL_new(cr->ssl_ctx);
        } else {
            SSL_CTX *fresh = get_shared_ssl_ctx(cr->min_ver, cr->max_ver, nullptr, &c->trust_gen);
            c->ssl = fresh ? SSL_new(fresh) : nullptr;
            if (fresh) SSL_CTX_free(fresh);
        }
        c->rb = BIO_new(BIO_s_mem()); c->wb = BIO_new(BIO_s_mem());
        if (!c->ssl || !c->rb || !c->wb) {
            if (c->ssl) SSL_free(c->ssl);
            BIO_free(c->rb); BIO_free(c->wb);
            delete c;
            return SEC_E_INTERNAL_ERROR;
        }
        SSL_set_bio(c->ssl, c->rb, c->wb);
        SSL_set_connect_state(c->ssl);
        if (ssl_ex_idx >= 0) SSL_set_ex_data(c->ssl, ssl_ex_idx, c);
        std::string host = target;
        if (host.size() > 2 && host.front() == '[' && host.back() == ']')
            host = host.substr(1, host.size() - 2);
        unsigned char ip_buf[16];
        bool ip = !host.empty() && (inet_pton(AF_INET, host.c_str(), ip_buf) == 1 ||
                                    inet_pton(AF_INET6, host.c_str(), ip_buf) == 1);
        if (!target.empty() && !ip) SSL_set_tlsext_host_name(c->ssl, target.c_str());
        if (!c->manual) {
            SSL_set_verify(c->ssl, SSL_VERIFY_PEER, schannel_verify_cb);
            if (!target.empty()) {
                int ok = ip ? X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(c->ssl), host.c_str())
                            : X509_VERIFY_PARAM_set1_host(SSL_get0_param(c->ssl), target.c_str(), target.size());
                if (ok != 1) { if (ssl_ex_idx >= 0) SSL_set_ex_data(c->ssl, ssl_ex_idx, nullptr); SSL_free(c->ssl); delete c; return SEC_E_INTERNAL_ERROR; }
            }
        }
        if (!c->no_reconnect && !target.empty()) {
            STACK_OF(X509) *chain = nullptr;
            if (SSL_SESSION *cached = sess_cache_get(target, c->min_ver, c->max_ver, c->manual, c->trust_gen, &chain)) {
                if (SSL_set_session(c->ssl, cached) == 1) { c->tried_resume = true; c->resume_chain = chain; chain = nullptr; }
                SSL_SESSION_free(cached);
            }
            free_chain(chain);
        }
        if (newctx) { newctx->dwLower = (ULONG_PTR)c; newctx->dwUpper = CTX_MAGIC; }
        TT_TRACE("Schannel: handshake with %s\n", target.c_str());
    } else if (newctx && newctx != ctx) *newctx = *ctx;

    SecBuffer *tin = find(in, SECBUFFER_TOKEN);
    size_t extra = 0;
    SECURITY_STATUS st = SEC_E_OK;
    if (c->pending_out) {
        st = c->pending_st;
        extra = c->pending_extra;
    } else if (c->done && !c->shutdown && BIO_ctrl_pending(c->wb) > 0) {
        if (tin && tin->cbBuffer) extra = tin->cbBuffer;
    } else {
        if (tin && tin->cbBuffer && tin->pvBuffer && !c->shutdown) {
            size_t need, used = complete_records((const uint8_t *)tin->pvBuffer, tin->cbBuffer, &need);
            if (!used) {
                if (in && in->pBuffers && in->cBuffers > 1 && btype(in->pBuffers[1]) == SECBUFFER_EMPTY) { in->pBuffers[1].BufferType = SECBUFFER_MISSING; in->pBuffers[1].cbBuffer = (ULONG)need; }
                return SEC_E_INCOMPLETE_MESSAGE;
            }
            BIO_write(c->rb, tin->pvBuffer, (int)used);
            extra = tin->cbBuffer - used;
        }
        if (c->shutdown) {   /* after ApplyControlToken(SCHANNEL_SHUTDOWN): the close_notify alert */
            SSL_shutdown(c->ssl);
            c->closed = true;
            st = SEC_E_OK;
        } else {
            ERR_clear_error();
            int r = SSL_do_handshake(c->ssl);
            if (r == 1) { st = SEC_E_OK; c->done = true; }
            else {
                int e = SSL_get_error(c->ssl, r);
                if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) st = SEC_I_CONTINUE_NEEDED;
                else {
                    if (c->tried_resume) { sess_cache_evict(c->target, c->min_ver, c->max_ver, c->manual); c->tried_resume = false; }
                    long vr = SSL_get_verify_result(c->ssl);
                    st = verify_error(c->ssl);
                    char buf[256]; ERR_error_string_n(ERR_peek_last_error(), buf, sizeof buf);
                    tt_log("Schannel: handshake with %s failed -> %#x: %s (verify %ld: %s)\n",
                           c->target.c_str(), (unsigned)st, buf, vr, X509_verify_cert_error_string(vr));
                }
            }
        }
    }
    /* output token: what OpenSSL wants to send (also an alert after a failure) */
    size_t pending = BIO_ctrl_pending(c->wb);
    SecBuffer *tout = find(out, SECBUFFER_TOKEN);
    if (!tout && (tout = find(out, SECBUFFER_EMPTY))) tout->BufferType = SECBUFFER_TOKEN;   /* Schannel accepts an EMPTY buffer for the token */
    if (tout) {
        if (req & ISC_REQ_ALLOCATE_MEMORY) {
            if (pending) {
                tout->pvBuffer = out_alloc(pending);
                if (!tout->pvBuffer) {
                    c->pending_out = true; c->pending_st = st; c->pending_extra = extra;
                    return SEC_E_INSUFFICIENT_MEMORY;
                }
                int n = BIO_read(c->wb, tout->pvBuffer, (int)pending);
                tout->cbBuffer = n > 0 ? (ULONG)n : 0;
            } else {
                tout->pvBuffer = nullptr;
                tout->cbBuffer = 0;
            }
        } else if (pending > tout->cbBuffer) {
            c->pending_out = true; c->pending_st = st; c->pending_extra = extra;
            tout->cbBuffer = (ULONG)pending;
            return SEC_E_BUFFER_TOO_SMALL;
        } else if (pending && !tout->pvBuffer) {
            c->pending_out = true; c->pending_st = st; c->pending_extra = extra;
            return SEC_E_INVALID_TOKEN;
        } else { int n = pending ? BIO_read(c->wb, tout->pvBuffer, (int)pending) : 0; tout->cbBuffer = n > 0 ? (ULONG)n : 0; }
    }
    if (BIO_ctrl_pending(c->wb) == 0) {
        c->pending_out = false; c->pending_st = SEC_E_OK; c->pending_extra = 0;
    } else {
        c->pending_out = true; c->pending_st = st; c->pending_extra = extra;
    }
    if (extra && in && in->pBuffers && in->cBuffers > 1) {   /* bytes past the handshake: the program passes them to DecryptMessage */
        in->pBuffers[1].BufferType = SECBUFFER_EXTRA;
        in->pBuffers[1].cbBuffer = (ULONG)extra;
    }
    /* the ISC_RET_* bits mirror the ISC_REQ_* bits Schannel honours (clients compare them) */
    if (attr) *attr = (req & 0x0009C1FF) | 0x8000 /* STREAM */;
    if (st == SEC_E_OK && c->done && !c->closed) {
        const SSL_CIPHER *ci = SSL_get_current_cipher(c->ssl);
        TT_TRACE("Schannel: %s connected, %s %s\n", c->target.c_str(), SSL_get_version(c->ssl), ci ? SSL_CIPHER_get_name(ci) : "?");
    }
    return st;
}

SECURITY_STATUS encrypt(SecHandle *h, SecBufferDesc *d)
{
    sch_ctx *c = get_ctx(h);
    if (!c || !c->done) return SEC_E_INVALID_HANDLE;
    if (c->manual) accept_peer(c);
    SecBuffer *hb = find(d, SECBUFFER_STREAM_HEADER), *db = find(d, SECBUFFER_DATA), *tb = find(d, SECBUFFER_STREAM_TRAILER);
    if (!hb || !db || !tb) return SEC_E_INVALID_TOKEN;
    if (!hb->pvBuffer || !tb->pvBuffer || (db->cbBuffer && !db->pvBuffer)) return SEC_E_INVALID_TOKEN;
    ULONG hdr, trl; record_overhead(c->ssl, &hdr, &trl);
    if (db->cbBuffer > 16384) return SEC_E_INVALID_PARAMETER;
    if (hb->cbBuffer < hdr || tb->cbBuffer < trl) return SEC_E_BUFFER_TOO_SMALL;
    if (db->cbBuffer == 0) {
        hb->cbBuffer = 0;
        tb->cbBuffer = 0;
        return SEC_E_OK;
    }
    ERR_clear_error();
    int r = SSL_write(c->ssl, db->pvBuffer, (int)db->cbBuffer);
    if (r <= 0) {
        int e = SSL_get_error(c->ssl, r);
        char buf[256]; ERR_error_string_n(ERR_peek_last_error(), buf, sizeof buf);
        tt_log("Schannel: EncryptMessage: ssl_err=%d %s\n", e, buf);
        return SEC_E_INTERNAL_ERROR;
    }
    size_t n = BIO_ctrl_pending(c->wb);
    if (n != hdr + db->cbBuffer + trl) {
        BIO_reset(c->wb);
        tt_log("Schannel: record layout %zu != %u+%u+%u\n", n, hdr, db->cbBuffer, trl);
        return SEC_E_INTERNAL_ERROR;
    }
    BIO_read(c->wb, hb->pvBuffer, (int)hdr); hb->cbBuffer = hdr;
    if (db->cbBuffer) BIO_read(c->wb, db->pvBuffer, (int)db->cbBuffer);
    BIO_read(c->wb, tb->pvBuffer, (int)trl); tb->cbBuffer = trl;
    return SEC_E_OK;
}

SECURITY_STATUS decrypt(SecHandle *h, SecBufferDesc *d)
{
    sch_ctx *c = get_ctx(h);
    if (!c || !d) return SEC_E_INVALID_HANDLE;
    SecBuffer *db = find(d, SECBUFFER_DATA);
    if (!db || !db->pvBuffer) return SEC_E_INVALID_TOKEN;
    uint8_t *p = (uint8_t *)db->pvBuffer;
    size_t total = db->cbBuffer, need;
    size_t len = first_record(p, total, &need);
    if (!len) {
        for (ULONG i = 0; i < d->cBuffers; i++) if (btype(d->pBuffers[i]) == SECBUFFER_EMPTY) { d->pBuffers[i].BufferType = SECBUFFER_MISSING; d->pBuffers[i].cbBuffer = (ULONG)need; break; }
        return SEC_E_INCOMPLETE_MESSAGE;
    }
    if (d->cBuffers < 4) return SEC_E_INVALID_TOKEN;   /* header, data, trailer, extra */
    if (c->manual && c->done) accept_peer(c);   /* before SSL_read: TLS 1.3 tickets arrive in it */
    BIO_write(c->rb, p, (int)len);
    uint8_t plain[16384 + 256];
    size_t got = 0;
    SECURITY_STATUS st = SEC_E_OK;
    for (;;) {
        ERR_clear_error();
        int r = SSL_read(c->ssl, plain + got, (int)(sizeof plain - got));
        if (r > 0) { got += (size_t)r; continue; }
        int e = SSL_get_error(c->ssl, r);
        if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) break;   /* the record is used up */
        if (e == SSL_ERROR_ZERO_RETURN) { st = SEC_I_CONTEXT_EXPIRED; break; }   /* close_notify */
        char buf[256]; ERR_error_string_n(ERR_peek_last_error(), buf, sizeof buf);
        tt_log("Schannel: DecryptMessage: ssl_err=%d %s\n", e, buf);
        return SEC_E_DECRYPT_FAILURE;
    }
    /* Flush a pending TLS 1.3 KeyUpdate reply into c->wb and signal SEC_I_RENEGOTIATE
     * instead of dropping c->wb (which would desynchronize traffic keys). */
    if (st == SEC_E_OK && SSL_get_key_update_type(c->ssl) != SSL_KEY_UPDATE_NONE) {
        size_t wr = 0;
        (void)SSL_write_ex(c->ssl, "", 0, &wr);
    }
    if (st == SEC_E_OK && BIO_ctrl_pending(c->wb) > 0) st = SEC_I_RENEGOTIATE;
    /* in place, like Schannel: header, plaintext, trailer, then the bytes of the next records */
    ULONG hdr = 5;
    if (got > len - hdr) got = len - hdr;
    memmove(p + hdr, plain, got);
    SecBuffer *b = d->pBuffers;
    ULONG nb = d->cBuffers;
    if (nb < 4) return SEC_E_INVALID_TOKEN;
    b[0].BufferType = SECBUFFER_STREAM_HEADER; b[0].pvBuffer = p; b[0].cbBuffer = hdr;
    b[1].BufferType = SECBUFFER_DATA; b[1].pvBuffer = p + hdr; b[1].cbBuffer = (ULONG)got;
    b[2].BufferType = SECBUFFER_STREAM_TRAILER; b[2].pvBuffer = p + hdr + got; b[2].cbBuffer = (ULONG)(len - hdr - got);
    if (total > len) { b[3].BufferType = SECBUFFER_EXTRA; b[3].pvBuffer = p + len; b[3].cbBuffer = (ULONG)(total - len); }
    else { b[3].BufferType = SECBUFFER_EMPTY; b[3].pvBuffer = nullptr; b[3].cbBuffer = 0; }
    return st;
}

/* SECPKG_ATTR_REMOTE_CERT_CONTEXT: the leaf as a crypt32 context; its store holds the server's chain */
void *remote_cert(sch_ctx *c)
{
    typedef void *(WINAPI *open_fn)(const char *, DWORD, ULONG_PTR, DWORD, const void *);
    typedef BOOL (WINAPI *add_fn)(void *, DWORD, const BYTE *, DWORD, DWORD, void **);
    typedef BOOL (WINAPI *close_fn)(void *, DWORD);
    static open_fn open = (open_fn)tt_builtin_lookup("crypt32", "CertOpenStore");
    static add_fn add = (add_fn)tt_builtin_lookup("crypt32", "CertAddEncodedCertificateToStore");
    static close_fn close = (close_fn)tt_builtin_lookup("crypt32", "CertCloseStore");
    X509 *leaf = SSL_get1_peer_certificate(c->ssl);
    if (!leaf || !open || !add) { if (leaf) X509_free(leaf); return nullptr; }
    void *store = open((const char *)2 /* CERT_STORE_PROV_MEMORY */, 0, 0, 0, nullptr);
    STACK_OF(X509) *chain = conn_chain(c);
    for (int i = 0; chain && i < sk_X509_num(chain); i++) {
        X509 *x = sk_X509_value(chain, i);
        if (!X509_cmp(x, leaf)) continue;
        unsigned char *der = nullptr; int n = i2d_X509(x, &der);
        if (n > 0) add(store, 0x10001, der, (DWORD)n, 4 /* CERT_STORE_ADD_ALWAYS */, nullptr);
        OPENSSL_free(der);
    }
    unsigned char *der = nullptr; int n = i2d_X509(leaf, &der);
    void *ctx = nullptr;
    if (n > 0) add(store, 0x10001, der, (DWORD)n, 4, &ctx);
    OPENSSL_free(der);
    X509_free(leaf);
    if (close) close(store, 0);   /* the context keeps the store alive */
    return ctx;
}
SECURITY_STATUS query_attr(SecHandle *h, ULONG attr, void *buf, bool wide)
{
    sch_ctx *c = get_ctx(h);
    if (!c) return SEC_E_INVALID_HANDLE;
    if (!buf) return SEC_E_INVALID_PARAMETER;
    switch (attr) {
    case 4: {   /* SECPKG_ATTR_STREAM_SIZES */
        if (!c->done) return SEC_E_INVALID_HANDLE;
        StreamSizes s = {};
        record_overhead(c->ssl, &s.cbHeader, &s.cbTrailer);
        s.cbMaximumMessage = 16384; s.cBuffers = 4; s.cbBlockSize = 1;
        memcpy(buf, &s, sizeof s);
        return SEC_E_OK;
    }
    case 0x5a: {   /* SECPKG_ATTR_CONNECTION_INFO */
        if (!c->done) return SEC_E_INVALID_HANDLE;
        ConnectionInfo ci = {};
        int v = SSL_version(c->ssl);
        ci.dwProtocol = v == TLS1_3_VERSION ? SP_PROT_TLS1_3_CLIENT : v == TLS1_2_VERSION ? SP_PROT_TLS1_2_CLIENT : v == TLS1_1_VERSION ? SP_PROT_TLS1_1_CLIENT : SP_PROT_TLS1_0_CLIENT;
        const SSL_CIPHER *cp = SSL_get_current_cipher(c->ssl);
        int bits = cp ? SSL_CIPHER_get_bits(cp, nullptr) : 0;
        const char *name = cp ? SSL_CIPHER_get_name(cp) : "";
        ci.aiCipher = strstr(name, "CHACHA") ? 0 : bits == 256 ? 0x6610 /* CALG_AES_256 */ : 0x660e /* CALG_AES_128 */;
        ci.dwCipherStrength = (DWORD)bits;
        ci.aiHash = strstr(name, "SHA384") ? 0x800d : 0x800c; ci.dwHashStrength = strstr(name, "SHA384") ? 384 : 256;
        ci.aiExch = strstr(name, "ECDHE") || v == TLS1_3_VERSION ? 0xae06 /* CALG_ECDH_EPHEM */ : strstr(name, "DHE") ? 0xaa02 : 0xa400;
        ci.dwExchStrength = 256;
        memcpy(buf, &ci, sizeof ci);
        return SEC_E_OK;
    }
    case 0x53: case 0x54: {   /* SECPKG_ATTR_REMOTE_CERT_CONTEXT, LOCAL_CERT_CONTEXT */
        void *cert = (attr == 0x54) ? nullptr : remote_cert(c);
        memcpy(buf, &cert, sizeof cert);
        return cert ? SEC_E_OK : SEC_E_NO_CREDENTIALS;
    }
    case 0x23: {   /* SECPKG_ATTR_APPLICATION_PROTOCOL: no ALPN negotiated */
        memset(buf, 0, 8 + 256);
        return SEC_E_OK;
    }
    case 0: {   /* SECPKG_ATTR_SIZES */
        ULONG s[4] = { 0, 16384, 1, 0 };
        memcpy(buf, s, sizeof s);
        return SEC_E_OK;
    }
    case 10: {   /* SECPKG_ATTR_PACKAGE_INFO */
        (void)wide;
        return SEC_E_UNSUPPORTED_FUNCTION;
    }
    }
    TT_TRACE("Schannel: QueryContextAttributes(%#x) not supported\n", attr);
    return SEC_E_UNSUPPORTED_FUNCTION;
}
} // namespace

/* ---- package information ---- */
static const char *const PKG_NAME = "Microsoft Unified Security Protocol Provider";
static const char *const PKG_COMMENT = "Schannel Security Package";
template <class P, class C> static P *pkg_info(int count)
{
    /* one block: the structs, then the strings (FreeContextBuffer frees it) */
    const char *names[2] = { PKG_NAME, "Schannel" };
    size_t sz = sizeof(P) * count;
    for (int i = 0; i < count; i++) sz += (strlen(names[i]) + strlen(PKG_COMMENT) + 2) * sizeof(C);
    P *p = (P *)calloc(1, sz);
    C *s = (C *)(p + count);
    for (int i = 0; i < count; i++) {
        p[i].fCapabilities = 0x107b3; p[i].wVersion = 1; p[i].wRPCID = 14; p[i].cbMaxToken = 0x6000;
        p[i].Name = s; for (const char *q = names[i]; *q; q++) *s++ = (C)*q; *s++ = 0;
        p[i].Comment = s; for (const char *q = PKG_COMMENT; *q; q++) *s++ = (C)*q; *s++ = 0;
    }
    return p;
}
static WINAPI SECURITY_STATUS tt_QuerySecurityPackageInfoW(const WCHAR *name, SecPkgInfoW **info)
{
    if (!info) return SEC_E_INVALID_PARAMETER;
    *info = nullptr;
    if (!is_schannel(u8(name))) return SEC_E_SECPKG_NOT_FOUND;
    *info = pkg_info<SecPkgInfoW, WCHAR>(1);
    return SEC_E_OK;
}
static WINAPI SECURITY_STATUS tt_QuerySecurityPackageInfoA(const char *name, SecPkgInfoA **info)
{
    if (!info) return SEC_E_INVALID_PARAMETER;
    *info = nullptr;
    if (!name || !is_schannel(name)) return SEC_E_SECPKG_NOT_FOUND;
    *info = pkg_info<SecPkgInfoA, char>(1);
    return SEC_E_OK;
}
static WINAPI SECURITY_STATUS tt_EnumerateSecurityPackagesW(ULONG *n, SecPkgInfoW **info) { if (!n || !info) return SEC_E_INVALID_PARAMETER; *n = 2; *info = pkg_info<SecPkgInfoW, WCHAR>(2); return SEC_E_OK; }
static WINAPI SECURITY_STATUS tt_EnumerateSecurityPackagesA(ULONG *n, SecPkgInfoA **info) { if (!n || !info) return SEC_E_INVALID_PARAMETER; *n = 2; *info = pkg_info<SecPkgInfoA, char>(2); return SEC_E_OK; }
static WINAPI SECURITY_STATUS tt_FreeContextBuffer(void *p) { free(p); return SEC_E_OK; }

/* ---- credentials and contexts ---- */
static WINAPI SECURITY_STATUS tt_AcquireCredentialsHandleW(const WCHAR *principal, const WCHAR *package, ULONG use, void *logon, void *auth, void *fn, void *arg, SecHandle *cred, int64_t *expiry)
{ (void)principal; (void)logon; (void)fn; (void)arg; return acquire(u8(package), use, auth, cred, expiry); }
static WINAPI SECURITY_STATUS tt_AcquireCredentialsHandleA(const char *principal, const char *package, ULONG use, void *logon, void *auth, void *fn, void *arg, SecHandle *cred, int64_t *expiry)
{ (void)principal; (void)logon; (void)fn; (void)arg; return acquire(package ? package : "", use, auth, cred, expiry); }
static WINAPI SECURITY_STATUS tt_FreeCredentialsHandle(SecHandle *h)
{
    sch_cred *c = get_cred(h);
    if (!c) return SEC_E_INVALID_HANDLE;
    SSL_CTX_free(c->ssl_ctx);   /* reference-counted: live contexts keep it */
    h->dwUpper = 0;
    delete c;
    return SEC_E_OK;
}
static WINAPI SECURITY_STATUS tt_QueryCredentialsAttributesW(SecHandle *h, ULONG attr, void *buf)
{
    sch_cred *c = get_cred(h);
    if (!c) return SEC_E_INVALID_HANDLE;
    if (attr == 0x58 /* SECPKG_ATTR_SUPPORTED_PROTOCOLS */) {
        if (!buf) return SEC_E_INVALID_PARAMETER;
        DWORD p = 0;
        if (c->min_ver <= TLS1_VERSION) p |= SP_PROT_TLS1_0_CLIENT;
        if (c->min_ver <= TLS1_1_VERSION && c->max_ver >= TLS1_1_VERSION) p |= SP_PROT_TLS1_1_CLIENT;
        if (c->max_ver >= TLS1_2_VERSION) p |= SP_PROT_TLS1_2_CLIENT;
        if (c->max_ver >= TLS1_3_VERSION) p |= SP_PROT_TLS1_3_CLIENT;
        memcpy(buf, &p, sizeof p);
        return SEC_E_OK;
    }
    return SEC_E_UNSUPPORTED_FUNCTION;
}
static SECURITY_STATUS traced_initialize(SecHandle *cred, SecHandle *ctx, const std::string &target, ULONG req, SecBufferDesc *in, SecHandle *nctx, SecBufferDesc *out, ULONG *attr)
{
    SecBuffer *tin = find(in, SECBUFFER_TOKEN);
    ULONG inlen = tin ? tin->cbBuffer : 0;
    SecBuffer *tout = find(out, SECBUFFER_TOKEN);
    ULONG outcap = tout ? tout->cbBuffer : 0;
    SECURITY_STATUS st = initialize(cred, ctx, target, req, in, nctx, out, attr);
    if (tt_debug > 1) {
        ULONG extra = in && in->pBuffers && in->cBuffers > 1 && btype(in->pBuffers[1]) == SECBUFFER_EXTRA ? in->pBuffers[1].cbBuffer : 0;
        TT_TRACE("Schannel: ISC(%s) req %#x in %u (bufs %u) out %u/%u (%u bufs) -> %#x extra %u\n", target.c_str(), req, inlen, in ? in->cBuffers : 0,
                 tout ? tout->cbBuffer : 0, outcap, out ? out->cBuffers : 0, (unsigned)st, extra);
    }
    return st;
}
static WINAPI SECURITY_STATUS tt_InitializeSecurityContextW(SecHandle *cred, SecHandle *ctx, const WCHAR *target, ULONG req, ULONG r1, ULONG rep, SecBufferDesc *in, ULONG r2, SecHandle *nctx, SecBufferDesc *out, ULONG *attr, int64_t *expiry)
{ (void)r1; (void)rep; (void)r2; if (expiry) *expiry = 0x7FFFFFFFFFFFFFFFll; return traced_initialize(cred, ctx, u8(target), req, in, nctx, out, attr); }
static WINAPI SECURITY_STATUS tt_InitializeSecurityContextA(SecHandle *cred, SecHandle *ctx, const char *target, ULONG req, ULONG r1, ULONG rep, SecBufferDesc *in, ULONG r2, SecHandle *nctx, SecBufferDesc *out, ULONG *attr, int64_t *expiry)
{ (void)r1; (void)rep; (void)r2; if (expiry) *expiry = 0x7FFFFFFFFFFFFFFFll; return traced_initialize(cred, ctx, target ? target : "", req, in, nctx, out, attr); }
static WINAPI SECURITY_STATUS tt_AcceptSecurityContext(SecHandle *cred, SecHandle *ctx, SecBufferDesc *in, ULONG req, ULONG rep, SecHandle *nctx, SecBufferDesc *out, ULONG *attr, int64_t *expiry)
{ (void)cred; (void)ctx; (void)in; (void)req; (void)rep; (void)nctx; (void)out; (void)attr; (void)expiry; TT_FIXME("AcceptSecurityContext: TLS servers not implemented\n"); return SEC_E_UNSUPPORTED_FUNCTION; }
static WINAPI SECURITY_STATUS tt_DeleteSecurityContext(SecHandle *h)
{
    sch_ctx *c = get_ctx(h);
    if (!c) return SEC_E_INVALID_HANDLE;
    if (ssl_ex_idx >= 0) SSL_set_ex_data(c->ssl, ssl_ex_idx, nullptr);
    /* Programs often close the socket without a close_notify (ApplyControlToken(SCHANNEL_SHUTDOWN)), and
     * Schannel still resumes the session (TLS 1.1+ allows it, RFC 4346 F.1.4). OpenSSL's SSL_free would mark
     * the session not resumable for a connection that was not shut down: a cached session never resumed. */
    if (c->done) SSL_set_shutdown(c->ssl, SSL_get_shutdown(c->ssl) | SSL_SENT_SHUTDOWN);
    SSL_free(c->ssl);   /* frees both BIOs */
    free_chain(c->resume_chain);
    if (c->pending_sess) SSL_SESSION_free(c->pending_sess);   /* never accepted: never cached */
    free_chain(c->pending_chain);
    h->dwUpper = 0;
    delete c;
    return SEC_E_OK;
}
static WINAPI SECURITY_STATUS tt_ApplyControlToken(SecHandle *h, SecBufferDesc *in)
{
    sch_ctx *c = get_ctx(h);
    if (!c) return SEC_E_INVALID_HANDLE;
    SecBuffer *t = find(in, SECBUFFER_TOKEN);
    DWORD tok = 0;
    if (t && t->pvBuffer && t->cbBuffer >= 4) {
        memcpy(&tok, t->pvBuffer, sizeof tok);
        if (tok == 1 /* SCHANNEL_SHUTDOWN */) { c->shutdown = true; return SEC_E_OK; }
    }
    TT_TRACE("Schannel: ApplyControlToken(%u, len=%u) not supported\n",
             (unsigned)tok, t ? (unsigned)t->cbBuffer : 0u);
    return SEC_E_UNSUPPORTED_FUNCTION;
}
static WINAPI SECURITY_STATUS tt_QueryContextAttributesW(SecHandle *h, ULONG attr, void *buf) { SECURITY_STATUS st = query_attr(h, attr, buf, true); if (tt_debug > 1) TT_TRACE("Schannel: QueryContextAttributes(%#x) -> %#x\n", attr, (unsigned)st); return st; }
static WINAPI SECURITY_STATUS tt_QueryContextAttributesA(SecHandle *h, ULONG attr, void *buf) { return query_attr(h, attr, buf, false); }
static WINAPI SECURITY_STATUS tt_SetContextAttributesW(SecHandle *h, ULONG attr, void *buf, ULONG n) { (void)attr; (void)buf; (void)n; return get_ctx(h) ? SEC_E_OK : SEC_E_INVALID_HANDLE; }
static void trace_bufs(const char *what, SecBufferDesc *d, SECURITY_STATUS st)
{
    if (tt_debug < 2 || !d || !d->pBuffers) return;
    char b[256]; int o = 0; b[0] = '\0';
    for (ULONG i = 0; i < d->cBuffers && o < 200; i++) o += snprintf(b + o, sizeof b - o, " [%u:%u]", btype(d->pBuffers[i]), d->pBuffers[i].cbBuffer);
    TT_TRACE("Schannel: %s ->%#x%s\n", what, (unsigned)st, b);
}
static WINAPI SECURITY_STATUS tt_EncryptMessage(SecHandle *h, ULONG qop, SecBufferDesc *d, ULONG seq) { (void)qop; (void)seq; SECURITY_STATUS st = encrypt(h, d); trace_bufs("EncryptMessage", d, st); return st; }
static WINAPI SECURITY_STATUS tt_DecryptMessage(SecHandle *h, SecBufferDesc *d, ULONG seq, ULONG *qop)
{
    (void)seq; if (qop) *qop = 0;
    if (tt_debug > 1) trace_bufs("DecryptMessage in", d, 0);
    SECURITY_STATUS st = decrypt(h, d); trace_bufs("DecryptMessage", d, st); return st;
}
static WINAPI SECURITY_STATUS tt_CompleteAuthToken(SecHandle *h, SecBufferDesc *d) { (void)h; (void)d; return SEC_E_OK; }
static WINAPI SECURITY_STATUS tt_unsupported_sspi(void) { return SEC_E_UNSUPPORTED_FUNCTION; }

/* InitSecurityInterface: the dispatch table (SECURITY_SUPPORT_PROVIDER_INTERFACE_VERSION_4 layout) */
struct SecurityFunctionTable {
    ULONG dwVersion;
    void *EnumerateSecurityPackages, *QueryCredentialsAttributes, *AcquireCredentialsHandle, *FreeCredentialsHandle, *Reserved2,
         *InitializeSecurityContext, *AcceptSecurityContext, *CompleteAuthToken, *DeleteSecurityContext, *ApplyControlToken,
         *QueryContextAttributes, *ImpersonateSecurityContext, *RevertSecurityContext, *MakeSignature, *VerifySignature,
         *FreeContextBuffer, *QuerySecurityPackageInfo, *Reserved3, *Reserved4, *ExportSecurityContext, *ImportSecurityContext,
         *AddCredentials, *Reserved8, *QuerySecurityContextToken, *EncryptMessage, *DecryptMessage, *SetContextAttributes,
         *SetCredentialsAttributes, *ChangeAccountPassword;
};
static SecurityFunctionTable table_w = { 4,
    (void *)tt_EnumerateSecurityPackagesW, (void *)tt_QueryCredentialsAttributesW, (void *)tt_AcquireCredentialsHandleW, (void *)tt_FreeCredentialsHandle, nullptr,
    (void *)tt_InitializeSecurityContextW, (void *)tt_AcceptSecurityContext, (void *)tt_CompleteAuthToken, (void *)tt_DeleteSecurityContext, (void *)tt_ApplyControlToken,
    (void *)tt_QueryContextAttributesW, (void *)tt_unsupported_sspi, (void *)tt_unsupported_sspi, (void *)tt_unsupported_sspi, (void *)tt_unsupported_sspi,
    (void *)tt_FreeContextBuffer, (void *)tt_QuerySecurityPackageInfoW, nullptr, nullptr, (void *)tt_unsupported_sspi, (void *)tt_unsupported_sspi,
    (void *)tt_unsupported_sspi, nullptr, (void *)tt_unsupported_sspi, (void *)tt_EncryptMessage, (void *)tt_DecryptMessage, (void *)tt_SetContextAttributesW,
    (void *)tt_unsupported_sspi, (void *)tt_unsupported_sspi };
static SecurityFunctionTable table_a = { 4,
    (void *)tt_EnumerateSecurityPackagesA, (void *)tt_QueryCredentialsAttributesW, (void *)tt_AcquireCredentialsHandleA, (void *)tt_FreeCredentialsHandle, nullptr,
    (void *)tt_InitializeSecurityContextA, (void *)tt_AcceptSecurityContext, (void *)tt_CompleteAuthToken, (void *)tt_DeleteSecurityContext, (void *)tt_ApplyControlToken,
    (void *)tt_QueryContextAttributesA, (void *)tt_unsupported_sspi, (void *)tt_unsupported_sspi, (void *)tt_unsupported_sspi, (void *)tt_unsupported_sspi,
    (void *)tt_FreeContextBuffer, (void *)tt_QuerySecurityPackageInfoA, nullptr, nullptr, (void *)tt_unsupported_sspi, (void *)tt_unsupported_sspi,
    (void *)tt_unsupported_sspi, nullptr, (void *)tt_unsupported_sspi, (void *)tt_EncryptMessage, (void *)tt_DecryptMessage, (void *)tt_SetContextAttributesW,
    (void *)tt_unsupported_sspi, (void *)tt_unsupported_sspi };
static WINAPI SecurityFunctionTable *tt_InitSecurityInterfaceW(void) { return &table_w; }
static WINAPI SecurityFunctionTable *tt_InitSecurityInterfaceA(void) { return &table_a; }

TT_EXPORTS("kernel32", schannel,
    TT_X(InitSecurityInterfaceW), TT_X(InitSecurityInterfaceA), TT_X(QuerySecurityPackageInfoW), TT_X(QuerySecurityPackageInfoA),
    TT_X(EnumerateSecurityPackagesW), TT_X(EnumerateSecurityPackagesA), TT_X(FreeContextBuffer),
    TT_X(AcquireCredentialsHandleW), TT_X(AcquireCredentialsHandleA), TT_X(FreeCredentialsHandle), TT_X(QueryCredentialsAttributesW),
    { "QueryCredentialsAttributesA", (void *)tt_QueryCredentialsAttributesW },
    TT_X(InitializeSecurityContextW), TT_X(InitializeSecurityContextA), TT_X(AcceptSecurityContext), TT_X(DeleteSecurityContext),
    TT_X(ApplyControlToken), TT_X(QueryContextAttributesW), TT_X(QueryContextAttributesA), TT_X(SetContextAttributesW),
    TT_X(EncryptMessage), TT_X(DecryptMessage), TT_X(CompleteAuthToken))
