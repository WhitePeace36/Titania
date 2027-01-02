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
 * store holds the chain the server sent. NTLM: same-process loopback handshakes, and an NTLMv2 client
 * ([MS-NLMP]) with explicit credentials against real servers; Kerberos is not implemented.
 */
#include "titania.h"
#include <limits.h>
#define TT_NOSP __attribute__((no_stack_protector))
#define SCH_CACHED_BUILTIN(dll, name) ({ static void *tt_cached_slot_ = nullptr; tt_cached_builtin(&tt_cached_slot_, "" dll, "" name); })
#include "util/ascii.h"
#include "util/crc32.h"
#include "util/idn.h"
#include "util/endian.h"
#include "util/filetime.h"
#include "util/guest_array.h"
#include "util/guest_probe.h"
#include "util/guest_raise.h"
#include "util/plain_lock.h"
#include "util/retire_drain.h"
#include "util/tls_certs.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/io_threads.h"
#include "util/sysv_lock.h"
extern __thread bool tt_unwind_ending;   /* seh_host_unwind.cpp */
#include "fingerprint.h"
#include "nls.h"
unsigned tt_tls_trust_generation(void);                                              /* src/crypt32.cpp */
bool tt_tls_has_disallowed(void);                                                    /* src/crypt32.cpp */
bool tt_tls_is_disallowed_der(const unsigned char *der, size_t len);                 /* src/crypt32.cpp */
void *tt_tls_get_x509_store(unsigned *out_gen);                                      /* src/crypt32.cpp */
#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <ctype.h>
#include <list>
#include <memory>
#include <optional>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <string.h>
#include <string>
#include <time.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>
DWORD tt_tls_revocation(const std::vector<std::string> &ders, DWORD chain_flags, bool no_list_ok, bool offline_ok);   /* src/crypt_chain.cpp */

typedef LONG SECURITY_STATUS;
#define SEC_E_OK                   0
#define SEC_I_CONTINUE_NEEDED      0x00090312
#define SEC_I_CONTEXT_EXPIRED      0x00090317
#define SEC_I_RENEGOTIATE          0x00090321
#define SEC_I_NO_RENEGOTIATION     0x00090360
#define SEC_E_INSUFFICIENT_MEMORY  ((LONG)0x80090300)
#define SEC_E_INVALID_HANDLE       ((LONG)0x80090301)
#define SEC_E_UNSUPPORTED_FUNCTION ((LONG)0x80090302)
#define SEC_E_TARGET_UNKNOWN       ((LONG)0x80090303)
#define SEC_E_INTERNAL_ERROR       ((LONG)0x80090304)
#define SEC_E_SECPKG_NOT_FOUND     ((LONG)0x80090305)
#define SEC_E_INVALID_TOKEN        ((LONG)0x80090308)
#define SEC_E_LOGON_DENIED         ((LONG)0x8009030C)
#define SEC_E_UNKNOWN_CREDENTIALS  ((LONG)0x8009030D)
#define SEC_E_NO_CREDENTIALS       ((LONG)0x8009030E)
#define SEC_E_MESSAGE_ALTERED      ((LONG)0x8009030F)
#define SEC_E_INCOMPLETE_MESSAGE   ((LONG)0x80090318)
#define SEC_E_NO_IMPERSONATION     ((LONG)0x8009030B)
#define SEC_E_CONTEXT_EXPIRED      ((LONG)0x80090317)
#define SEC_E_BUFFER_TOO_SMALL     ((LONG)0x80090321)
#define SEC_E_WRONG_PRINCIPAL      ((LONG)0x80090322)
#define SEC_E_UNTRUSTED_ROOT       ((LONG)0x80090325)
#define SEC_E_ILLEGAL_MESSAGE      ((LONG)0x80090326)
#define SEC_E_CERT_UNKNOWN         ((LONG)0x80090327)
#define SEC_E_CERT_EXPIRED         ((LONG)0x80090328)
#define SEC_E_ENCRYPT_FAILURE      ((LONG)0x80090329)
#define SEC_E_DECRYPT_FAILURE      ((LONG)0x80090330)
#define SEC_E_ALGORITHM_MISMATCH   ((LONG)0x80090331)
#define SEC_E_INVALID_PARAMETER    ((LONG)0x8009035D)

enum { SECBUFFER_EMPTY = 0, SECBUFFER_DATA = 1, SECBUFFER_TOKEN = 2, SECBUFFER_MISSING = 4, SECBUFFER_EXTRA = 5,
       SECBUFFER_STREAM_TRAILER = 6, SECBUFFER_STREAM_HEADER = 7, SECBUFFER_ALERT = 17,
       SECBUFFER_APPLICATION_PROTOCOLS = 18, SECBUFFER_DTLS_MTU = 24 };
struct SecBuffer { ULONG cbBuffer, BufferType; void *pvBuffer; };
struct SecBufferDesc { ULONG ulVersion, cBuffers; SecBuffer *pBuffers; };
struct SecHandle { ULONG_PTR dwLower, dwUpper; };
struct SecPkgInfoW { ULONG fCapabilities; USHORT wVersion, wRPCID; ULONG cbMaxToken; WCHAR *Name, *Comment; };
struct SecPkgInfoA { ULONG fCapabilities; USHORT wVersion, wRPCID; ULONG cbMaxToken; char *Name, *Comment; };
struct StreamSizes { ULONG cbHeader, cbTrailer, cbMaximumMessage, cBuffers, cbBlockSize; };
struct ConnectionInfo { DWORD dwProtocol; DWORD aiCipher, dwCipherStrength, aiHash, dwHashStrength, aiExch, dwExchStrength; };

#define ISC_REQ_ALLOCATE_MEMORY      0x00000100
#define ISC_REQ_DATAGRAM             0x00000400
#define ISC_REQ_MANUAL_CRED_VALIDATION 0x00080000
#define ISC_RET_ALLOCATED_MEMORY     0x00000100
#define SCH_CRED_MANUAL_CRED_VALIDATION 0x00000008
#define SCH_CRED_DISABLE_RECONNECTS     0x00000080
#define SCH_CRED_REVOCATION_CHECK_END_CERT           0x00000100
#define SCH_CRED_REVOCATION_CHECK_CHAIN              0x00000200
#define SCH_CRED_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT 0x00000400
#define SCH_CRED_IGNORE_NO_REVOCATION_CHECK          0x00000800
#define SCH_CRED_IGNORE_REVOCATION_OFFLINE           0x00001000
constexpr DWORD SCH_REVOCATION = 0x700, SCH_REVOCATION_HOW = 0x1F00;   /* the three that ask for the check; with the two above */
#define SP_PROT_SSL3_SERVER   0x00000010
#define SP_PROT_SSL3_CLIENT   0x00000020
#define SP_PROT_TLS1_0_SERVER 0x00000040
#define SP_PROT_TLS1_0_CLIENT 0x00000080
#define SP_PROT_TLS1_1_SERVER 0x00000100
#define SP_PROT_TLS1_1_CLIENT 0x00000200
#define SP_PROT_TLS1_2_SERVER 0x00000400
#define SP_PROT_TLS1_2_CLIENT 0x00000800
#define SP_PROT_TLS1_3_SERVER 0x00001000
#define SP_PROT_TLS1_3_CLIENT 0x00002000
#define SP_PROT_DTLS_SERVER   0x00010000
#define SP_PROT_DTLS_CLIENT   0x00020000
#define SP_PROT_DTLS1_2_SERVER 0x00040000
#define SP_PROT_DTLS1_2_CLIENT 0x00080000

namespace cr {
EVP_PKEY *capi_prov_key(ULONG_PTR hprov, DWORD keyspec, bool *exportable = nullptr);
EVP_PKEY *ncrypt_key_pkey(ULONG_PTR h);
EVP_MD *md_fetch(const char *name);
bool store_is(void *h);
}

namespace {
constexpr uint32_t CRED_MAGIC_HI = 0x53430000u, CTX_MAGIC_HI = 0x53540000u;
constexpr ULONG SSPI_SIG_SIZE = 4 + 32;     /* 4-byte LE fQOP + 32-byte HMAC-SHA256 (non-NTLM) */
constexpr ULONG NTLM_SIG_SIZE = 16;         /* MS-NLMP 16-byte NTLMSSP_MESSAGE_SIGNATURE */
constexpr ULONG NTLM_TRAILER_SIZE = 16;     /* 4-byte LE version=1 + 8-byte MAC + 4-byte LE counter */
struct cipher_limits_s {
    DWORD min_bits = 0, max_bits = 0;   /* 0: the system's own */
    bool no_aes = false, no_gcm = false, no_cbc = false, no_chacha = false;   /* no_gcm, no_cbc: with AES */
    bool any() const { return min_bits || max_bits || no_aes || no_gcm || no_cbc || no_chacha; }
    bool allows(const SSL_CIPHER *ci) const
    {
        const DWORD bits = (DWORD)SSL_CIPHER_get_bits(ci, nullptr);
        const int nid = SSL_CIPHER_get_cipher_nid(ci);
        return !(min_bits && min_bits != ~0u && bits < min_bits) && !(max_bits && bits > max_bits) &&
               !(no_aes && strstr(SSL_CIPHER_get_name(ci), "AES")) && !(no_cbc && (nid == NID_aes_128_cbc || nid == NID_aes_256_cbc)) &&
               !(no_gcm && (nid == NID_aes_128_gcm || nid == NID_aes_256_gcm)) && !(no_chacha && nid == NID_chacha20_poly1305);
    }
};
struct cred_tls_param {
    std::vector<std::string> alpn_ids;   /* empty = default/wildcard set */
    DWORD disabled_protocols = 0;
    cipher_limits_s limits;
    DWORD flags = 0;
};
struct sch_cred {
    uint32_t slot_idx = UINT32_MAX;
    SecHandle handle = {};
    SSL_CTX *ssl_ctx = nullptr;
    X509 *cert = nullptr;
    EVP_PKEY *pkey = nullptr;
    std::vector<X509 *> cert_chain;
    unsigned raw_gen = 0, eff_gen = 0;
    bool manual = false, no_reconnect = false, has_root_store = false;
    DWORD session_lifespan_ms = 0;       /* 0: Schannel default (10 hours = 36000000 ms) */
    DWORD revocation = 0;                /* SCH_CRED_REVOCATION_* and what to ignore; 0: no check */
    std::string ciphers, suites;         /* what is left of ours when the program forbids some; empty: all */
    int min_ver = 0, max_ver = 0;
    bool ntlm = false, has_auth_id = false, is_server = false, is_dtls = false, nego = false, kerberos = false, wdigest = false, explicit_empty_user = false;
    ULONG cred_use = 0;
    DWORD enabled_protocols = 0;
    std::string user_name;
    std::u16string nt_user, nt_domain;   /* explicit NTLM credentials: names and the NT hash (MD4 of the password) */
    uint8_t nt_hash[16] = {};
    bool has_nt_hash = false;
    std::vector<cred_tls_param> tls_params;
    std::string kdc_proxy_settings;
};
/* one direction of an NTLM session with a real server ([MS-NLMP] 3.4.4.1 legacy / 3.4.4.2 ESS) */
struct nlmp_dir {
    uint8_t sign[16];
    uint8_t S[256];
    uint8_t i, j, seal_len, pad;
    uint32_t seq;
    uint8_t seal_key[16];
};
static_assert(sizeof(nlmp_dir) == 296, "nlmp_dir ABI size");
/* Reusable per-direction TLS record scratch buffer owned atomically by sch_ctx. */
struct RecScratch {
    RecScratch *retired_next;
    size_t cap;
    uint8_t data[];
};
static std::atomic<RecScratch *> g_retired_scratch{nullptr};
WINAPI __attribute__((noinline, cold)) void tls_scratch_drain_retired();
struct sch_ctx {
    uint32_t slot_idx = UINT32_MAX;
    SecHandle handle = {};
    SSL *ssl = nullptr; BIO *rb = nullptr, *wb = nullptr;
    /* one call on the connection at a time: OpenSSL forbids concurrent use of one SSL, and .NET's SslStream
     * encrypts and decrypts on two threads at once (bug: dropped HTTP/2 and WebSocket connections) */
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t rev_cond = PTHREAD_COND_INITIALIZER;
    bool revoking = false;   /* InitializeSecurityContext is waiting in ask_revocation() off-lock */
    unsigned trust_gen = 0;
    bool done = false, manual = false, no_reconnect = false, closed = false, peer_closed = false, tried_resume = false;
    SecHandle cred_h = {};               /* credential handle that created this context (SCN-4) */
    DWORD session_lifespan_ms = 0;       /* as in sch_cred */
    bool pending_out = false;
    DWORD revocation = 0;                /* as in sch_cred */
    bool revocation_known = false;       /* the lists were asked, off the lock: */
    SECURITY_STATUS revocation_st = SEC_E_OK;
    int kind() const { return manual ? 1 : (int)revocation; }   /* sessions of connections that were checked differently stay apart */
    bool accepted = false;               /* manual validation: the program used the connection (accept_peer) */
    bool ntlm = false, ntlm_server = false, ntlm_mutual = false, has_auth_id = false, nego = false, is_dtls = false, dtls_started = false;
    bool alert_pending = false;
    uint8_t alert_level = 0, alert_desc = 0;
    bool hello_asked = false;            /* a TLS 1.2 server asked for a new handshake: the next InitializeSecurityContext begins it */
    ULONG rec_hdr = 5;                   /* the header of a record as DecryptMessage gives it out (keep_overhead) */
    ULONG seal_hdr = 5, seal_trl = 0;    /* cached record_overhead() for lock-free EncryptMessage fast path */
    bool ready_fast = false;             /* atomic release once done && (!manual || accepted) && overhead cached */
    std::atomic<RecScratch *> enc_scratch{nullptr}, dec_scratch{nullptr};
    uint16_t dtls_mtu = 1200;
    uint8_t ntlm_stage = 0;
    ULONG ntlm_flags = 0;
    uint32_t ntlm_counter = 0;
    uint8_t ntlm_challenge[8] = {};
    int min_ver = 0, max_ver = 0;
    STACK_OF(X509) *resume_chain = nullptr;   /* the cached session's server chain, for a resumed handshake */
    SSL_SESSION *pending_sess = nullptr;      /* manual validation: a new session held back until accepted */
    STACK_OF(X509) *pending_chain = nullptr;
    SECURITY_STATUS pending_st = SEC_E_OK;
    size_t pending_extra = 0;
    std::string target;
    std::vector<uint8_t> alpn_protos;
    std::vector<cred_tls_param> tls_params;
    std::vector<uint8_t> dtls_hello;
    uint8_t dtls_retrans_seq = 0;
    uint8_t sign_key[32] = {};
    /* client authenticated to a real NTLM server: MS-NLMP sign/seal instead of the loopback scheme */
    bool ntlm_remote = false, has_ntowf = false;
    nlmp_dir nl_out = {}, nl_in = {};
    std::u16string nt_user, nt_domain;
    uint8_t ntowf2[16] = {};             /* NTOWFv2: the response key of the explicit credentials */
    std::vector<uint8_t> ntlm_neg_msg, ntlm_chal_msg; /* saved Type 1 / Type 2 bytes for NTLMv2 MIC */
    HANDLE imp_token = nullptr;          /* optional token passed to ImportSecurityContext */
    EVP_CIPHER_CTX *ntlm_ctr_ctx = nullptr;
    bool ntlm_ctr_keyed = false;
    EVP_MAC_CTX *ntlm_mac_ctx = nullptr;
    ~sch_ctx() {
        if (ntlm_ctr_ctx) EVP_CIPHER_CTX_free(ntlm_ctr_ctx);
        if (ntlm_mac_ctx) EVP_MAC_CTX_free(ntlm_mac_ctx);
        if (RecScratch *p = enc_scratch.exchange(nullptr, std::memory_order_relaxed)) { explicit_bzero(p->data, p->cap); free(p); }
        if (RecScratch *p = dec_scratch.exchange(nullptr, std::memory_order_relaxed)) { explicit_bzero(p->data, p->cap); free(p); }
        if (__builtin_expect(g_retired_scratch.load(std::memory_order_relaxed) != nullptr, 0)) tls_scratch_drain_retired();
        pthread_cond_destroy(&rev_cond);
        pthread_mutex_destroy(&lock);
    }
};

/* Process-wide SSL_CTX cache (keyed by (min_ver, max_ver)) sharing one initialized X509_STORE
 * from crypt32's unified TLS trust store (rebuilt automatically when trust_generation() bumps),
 * plus a bounded LRU SSL_SESSION cache keyed by (lowercase host, cred_h, min_ver, max_ver, kind)
 * matching Win11's CredHandle-scoped Schannel session cache. */
static pthread_mutex_t ctx_cache_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t cred_attr_lock = PTHREAD_MUTEX_INITIALIZER;
static bool cred_take_cert(const sch_cred *cr, X509 **xc, EVP_PKEY **pk, std::vector<X509 *> *chain = nullptr)
{
    *xc = nullptr; *pk = nullptr;
    if (chain) chain->clear();
    tt::SysvScopedLock l(cred_attr_lock);
    if (cr->cert && cr->pkey) {
        if (chain && !cr->cert_chain.empty() && !tt::try_vec_grow(*chain, cr->cert_chain.size()))
            return false;
        if (X509_up_ref(cr->cert) == 1) {
            if (EVP_PKEY_up_ref(cr->pkey) == 1) {
                *xc = cr->cert;
                *pk = cr->pkey;
                if (chain) {
                    for (X509 *ix : cr->cert_chain) {
                        if (ix && X509_up_ref(ix) == 1) chain->push_back(ix);
                    }
                }
            } else {
                X509_free(cr->cert);
            }
        }
    }
    return true;
}
static X509_STORE *shared_root_store = nullptr;
static unsigned ctx_cache_raw_gen = 0, ctx_cache_eff_gen = 0;
static std::unordered_map<uint64_t, SSL_CTX *> ctx_cache;
static int ssl_ex_idx = -1;
static pthread_once_t ssl_ex_once = PTHREAD_ONCE_INIT;
static void init_ssl_ex() { ssl_ex_idx = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr); }

static pthread_mutex_t sess_cache_lock = PTHREAD_MUTEX_INITIALIZER;
static constexpr size_t MAX_SESS_CACHE = 1024;
static constexpr int64_t SCH_DEFAULT_LIFESPAN_MS = 36000000ll;   /* Win11 Schannel default: 10 hours */
/* A resumed handshake carries no Certificate message, so OpenSSL may report no peer chain for it
 * (SSL_get_peer_cert_chain(3)); each entry keeps the chain the full handshake saw, which
 * SECPKG_ATTR_REMOTE_CERT_CONTEXT hands out again on resumption (CertGetCertificateChain needs the
 * intermediates). */
struct SessEntry {
    std::string key;
    SecHandle cred_h;
    SSL_SESSION *sess;
    STACK_OF(X509) *chain;
    unsigned trust_gen;
    int64_t expire_mono_ms;
};
static int64_t sch_mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000ll + (int64_t)(ts.tv_nsec / 1000000ll);
}
static bool cred_handle_live(SecHandle h);
static std::list<SessEntry> sess_lru;
static std::unordered_map<std::string, std::list<SessEntry>::iterator> sess_map;

static void free_chain(STACK_OF(X509) *chain) { if (chain) sk_X509_pop_free(chain, X509_free); }

/* Prefix stays "<lowercase target>|" so SslEmptyCacheW/A(target) purges across all CredHandles. */
static std::string sess_key(SecHandle cred_h, const std::string &target, int min_ver, int max_ver, int kind)
{
    std::string k;
    size_t need = 0;
    if (__builtin_add_overflow(target.size(), (size_t)64u, &need) || !tt::try_str_reserve(k, need))
        return {};
    for (unsigned char ch : target) k.push_back((char)tt_ascii_tolower(ch));
    char suf[64];
    snprintf(suf, sizeof suf, "|%llx|%llx|%x|%x|%x",
             (unsigned long long)cred_h.dwLower, (unsigned long long)cred_h.dwUpper,
             min_ver, max_ver, kind);
    k += suf;
    return k;
}

/* takes ownership of sess and chain */
static void sess_cache_put(SecHandle cred_h, const std::string &key, SSL_SESSION *sess, STACK_OF(X509) *chain, unsigned trust_gen, DWORD lifespan_ms)
{
    if (key.empty()) {
        SSL_SESSION_free(sess);
        free_chain(chain);
        return;
    }
    int64_t ttl_ms = lifespan_ms ? (int64_t)lifespan_ms : SCH_DEFAULT_LIFESPAN_MS;
    long to = SSL_SESSION_get_timeout(sess);
    if (to > 0 && (int64_t)to <= INT64_MAX / 1000ll) {
        int64_t ossl_ms = (int64_t)to * 1000ll;
        if (ossl_ms < ttl_ms) ttl_ms = ossl_ms;
    }
    int64_t expire_ms = sch_mono_ms() + ttl_ms;
    tt::SysvScopedLock l(sess_cache_lock);
    if (!cred_handle_live(cred_h)) {
        SSL_SESSION_free(sess);
        free_chain(chain);
        return;
    }
    auto it = sess_map.find(key);
    if (it != sess_map.end()) {
        SSL_SESSION_free(it->second->sess);
        free_chain(it->second->chain);
        it->second->cred_h = cred_h;
        it->second->sess = sess;
        it->second->chain = chain;
        it->second->trust_gen = trust_gen;
        it->second->expire_mono_ms = expire_ms;
        sess_lru.splice(sess_lru.begin(), sess_lru, it->second);
        return;
    }
    std::string map_key, lru_key;
    if (!tt::try_str_reserve(map_key, key.size()) || !tt::try_str_reserve(lru_key, key.size())) {
        SSL_SESSION_free(sess);
        free_chain(chain);
        return;
    }
    map_key.assign(key);
    lru_key.assign(key);
    if (sess_lru.size() >= MAX_SESS_CACHE) {
        while (sess_lru.size() > MAX_SESS_CACHE) {
            auto &back = sess_lru.back();
            SSL_SESSION_free(back.sess);
            free_chain(back.chain);
            sess_map.erase(back.key);
            sess_lru.pop_back();
        }
        auto lit = std::prev(sess_lru.end());
        auto vit = sess_map.find(lit->key);
        SSL_SESSION_free(lit->sess);
        free_chain(lit->chain);
        if (vit != sess_map.end()) {
            auto nh = sess_map.extract(vit);
            lit->key = std::move(lru_key);
            lit->cred_h = cred_h;
            lit->sess = sess;
            lit->chain = chain;
            lit->trust_gen = trust_gen;
            lit->expire_mono_ms = expire_ms;
            sess_lru.splice(sess_lru.begin(), sess_lru, lit);
            nh.key() = std::move(map_key);
            nh.mapped() = lit;
            auto ins = sess_map.insert(std::move(nh));
            if (!ins.inserted) {
                SSL_SESSION_free(ins.position->second->sess);
                free_chain(ins.position->second->chain);
                ins.position->second->cred_h = cred_h;
                ins.position->second->sess = sess;
                ins.position->second->chain = chain;
                ins.position->second->trust_gen = trust_gen;
                ins.position->second->expire_mono_ms = expire_ms;
                sess_lru.splice(sess_lru.begin(), sess_lru, ins.position->second);
                sess_lru.erase(lit);
            }
            return;
        }
        sess_lru.pop_back();
    }
    if (!tt::try_hash_insert_probe(sess_map, sizeof(SessEntry) + 64u)) {
        SSL_SESSION_free(sess);
        free_chain(chain);
        return;
    }
    sess_lru.push_front({ std::move(lru_key), cred_h, sess, chain, trust_gen, expire_ms });
    sess_map.emplace(std::move(map_key), sess_lru.begin());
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
    if (!c || c->no_reconnect || c->target.empty() || (!c->cred_h.dwLower && !c->cred_h.dwUpper)) return 0;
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
    sess_cache_put(c->cred_h, sess_key(c->cred_h, c->target, c->min_ver, c->max_ver, c->kind()), sess, chain, c->trust_gen, c->session_lifespan_ms);
    return 1;   /* cache took ownership of sess */
}

/* the program uses the connection, so it accepted the server's certificate: publish a held-back session. Not during a new
 * handshake, whose certificate it has not seen yet */
static void accept_peer(sch_ctx *c)
{
    if (c->accepted || SSL_in_init(c->ssl)) return;
    c->accepted = true;
    if (c->pending_sess) {
        sess_cache_put(c->cred_h, sess_key(c->cred_h, c->target, c->min_ver, c->max_ver, c->kind()), c->pending_sess, c->pending_chain, c->trust_gen, c->session_lifespan_ms);
        c->pending_sess = nullptr; c->pending_chain = nullptr;
    }
    if (c->done && __atomic_load_n(&c->seal_trl, __ATOMIC_RELAXED))
        __atomic_store_n(&c->ready_fast, true, __ATOMIC_RELEASE);
}

/* returns a session reference (and in *chain a chain reference, or null) the caller owns */
static SSL_SESSION *sess_cache_get(SecHandle cred_h, const std::string &target, int min_ver, int max_ver, int kind, unsigned trust_gen, STACK_OF(X509) **chain)
{
    *chain = nullptr;
    if (!cred_h.dwLower && !cred_h.dwUpper) return nullptr;
    std::string key = sess_key(cred_h, target, min_ver, max_ver, kind);
    if (key.empty()) return nullptr;
    int64_t now_ms = sch_mono_ms();
    tt::SysvScopedLock l(sess_cache_lock);
    auto it = sess_map.find(key);
    if (it == sess_map.end()) return nullptr;
    SSL_SESSION *s = it->second->sess;
    if ((kind != 1 && it->second->trust_gen != trust_gen) ||
        !SSL_SESSION_is_resumable(s) || now_ms >= it->second->expire_mono_ms) {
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

static void sess_cache_evict(SecHandle cred_h, const std::string &target, int min_ver, int max_ver, int kind)
{
    if (!cred_h.dwLower && !cred_h.dwUpper) return;
    std::string key = sess_key(cred_h, target, min_ver, max_ver, kind);
    if (key.empty()) return;
    tt::SysvScopedLock l(sess_cache_lock);
    auto it = sess_map.find(key);
    if (it == sess_map.end()) return;
    SSL_SESSION_free(it->second->sess);
    free_chain(it->second->chain);
    sess_lru.erase(it->second);
    sess_map.erase(it);
}

static void sess_cache_clear_cred(SecHandle cred_h)
{
    if (!cred_h.dwLower && !cred_h.dwUpper) return;
    tt::SysvScopedLock l(sess_cache_lock);
    for (auto it = sess_lru.begin(); it != sess_lru.end(); ) {
        if (it->cred_h.dwLower == cred_h.dwLower && it->cred_h.dwUpper == cred_h.dwUpper) {
            SSL_SESSION_free(it->sess);
            free_chain(it->chain);
            sess_map.erase(it->key);
            it = sess_lru.erase(it);
        } else {
            ++it;
        }
    }
}

/* Session cache expiry & lookup helpers */

static void sess_cache_clear(const std::string &target)
{
    tt::SysvScopedLock l(sess_cache_lock);
    if (target.empty()) {
        for (auto &e : sess_lru) {
            SSL_SESSION_free(e.sess);
            free_chain(e.chain);
        }
        sess_lru.clear();
        sess_map.clear();
        return;
    }
    const size_t tlen = target.size();
    for (auto it = sess_lru.begin(); it != sess_lru.end(); ) {
        bool match = it->key.size() > tlen && it->key[tlen] == '|';
        for (size_t i = 0; match && i < tlen; i++) {
            if (it->key[i] != (char)tt_ascii_tolower((unsigned char)target[i])) match = false;
        }
        if (match) {
            SSL_SESSION_free(it->sess);
            free_chain(it->chain);
            sess_map.erase(it->key);
            it = sess_lru.erase(it);
        } else {
            ++it;
        }
    }
}

static int schannel_verify_cb(int ok, X509_STORE_CTX *xctx)
{
    if (!ok) return 0;
    X509 *cert = tt_tls_has_disallowed() ? X509_STORE_CTX_get_current_cert(xctx) : nullptr;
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
    if (X509_STORE_CTX_get_error_depth(xctx)) return 1;
    /* the server's own certificate comes last, all else is good. The lists are downloaded without the context's lock: the handshake
     * stops here (SSL_ERROR_WANT_RETRY_VERIFY) and initialize goes on with it when their answer is there */
    SSL *ssl = (SSL *)X509_STORE_CTX_get_ex_data(xctx, SSL_get_ex_data_X509_STORE_CTX_idx());
    const sch_ctx *c = ssl && ssl_ex_idx >= 0 ? (sch_ctx *)SSL_get_ex_data(ssl, ssl_ex_idx) : nullptr;
    if (!c || !c->revocation) return 1;
    if (!c->revocation_known) SSL_set_retry_verify(ssl);
    else if (c->revocation_st) {
        X509_STORE_CTX_set_error(xctx, c->revocation_st == (LONG)0x80092010 /* CRYPT_E_REVOKED */ ? X509_V_ERR_CERT_REVOKED : X509_V_ERR_UNABLE_TO_GET_CRL);
        return 0;
    }
    return 1;
}

/* what the lists say about the server's chain, as the program's flags ask for it. For a context whose lock is not held */
static SECURITY_STATUS ask_revocation(const std::vector<std::string> &ders, DWORD how)
{
    /* several at once: the one that covers the most. They are CERT_CHAIN_REVOCATION_CHECK_*, 20 bits lower */
    const DWORD which = how & SCH_CRED_REVOCATION_CHECK_CHAIN ? SCH_CRED_REVOCATION_CHECK_CHAIN : how & SCH_CRED_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT ? SCH_CRED_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT : SCH_CRED_REVOCATION_CHECK_END_CERT;
    return (SECURITY_STATUS)tt_tls_revocation(ders, which << 20, how & SCH_CRED_IGNORE_NO_REVOCATION_CHECK, how & SCH_CRED_IGNORE_REVOCATION_OFFLINE);
}

static SSL_CTX *get_shared_ssl_ctx(int min_ver, int max_ver, unsigned *out_raw_gen, unsigned *out_eff_gen, bool is_dtls = false)
{
    pthread_once(&ssl_ex_once, init_ssl_ex);
    unsigned cur_raw = tt_tls_trust_generation();
    uint64_t key = ((uint64_t)(is_dtls ? 1u : 0u) << 48) | ((uint64_t)(uint16_t)min_ver << 16) | (uint16_t)max_ver;
    {
        tt::SysvScopedLock l(ctx_cache_lock);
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

    std::unordered_map<uint64_t, SSL_CTX *> old_ctxs;
    X509_STORE *old_store = nullptr;
    SSL_CTX *ret = nullptr;
    unsigned ret_raw = cur_raw, ret_eff = store_eff;
    {
        tt::SysvScopedLock l(ctx_cache_lock);
        if (!shared_root_store || !ctx_cache_eff_gen || (int32_t)(store_eff - ctx_cache_eff_gen) > 0) {
            old_ctxs.swap(ctx_cache);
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
            SSL_CTX *ctx = SSL_CTX_new(is_dtls ? DTLS_client_method() : TLS_client_method());
            if (ctx) {
                SSL_CTX_set_min_proto_version(ctx, min_ver);
                SSL_CTX_set_max_proto_version(ctx, max_ver);
                if (is_dtls) {
                    if (min_ver == DTLS1_VERSION) SSL_CTX_set_security_level(ctx, 0);
                    SSL_CTX_set_options(ctx, SSL_OP_NO_QUERY_MTU);
                    X509_STORE_up_ref(shared_root_store);
                    SSL_CTX_set_cert_store(ctx, shared_root_store);
                } else {
                    if (max_ver < TLS1_2_VERSION) {
                        SSL_CTX_set_security_level(ctx, 0);
                        SSL_CTX_set_cipher_list(ctx, "DEFAULT:@SECLEVEL=0");
                    } else {
                        SSL_CTX_set_cipher_list(ctx, "ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:DHE+CHACHA20:RSA+AESGCM:@SECLEVEL=1");
                    }
                    SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_COMPRESSION | SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS);
                    X509_STORE_up_ref(shared_root_store);
                    SSL_CTX_set_cert_store(ctx, shared_root_store);
                    SSL_CTX_set_mode(ctx, SSL_MODE_RELEASE_BUFFERS);
                    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
                    SSL_CTX_sess_set_new_cb(ctx, on_new_session);
                }
                if (tt::try_hash_insert_probe(ctx_cache)) {
                    ctx_cache.emplace(key, ctx);
                    SSL_CTX_up_ref(ctx);   /* caller's ref in addition to cache's ref */
                }
                ret = ctx;
            }
        }
    }
    if (fresh_store) X509_STORE_free(fresh_store);
    if (old_store) X509_STORE_free(old_store);
    for (auto &kv : old_ctxs) SSL_CTX_free(kv.second);
    if (out_raw_gen) *out_raw_gen = ret_raw;
    if (out_eff_gen) *out_eff_gen = ret_eff;
    return ret;
}
static void cred_destroy(sch_cred *c)
{
    if (!c) return;
    sess_cache_clear_cred(c->handle);
    if (c->ssl_ctx) SSL_CTX_free(c->ssl_ctx);   /* reference-counted: live contexts keep it */
    if (c->cert) X509_free(c->cert);
    if (c->pkey) EVP_PKEY_free(c->pkey);
    for (X509 *ix : c->cert_chain) X509_free(ix);
    c->cert_chain.clear();
    explicit_bzero(c->nt_hash, sizeof c->nt_hash);
    delete c;
}
static void ctx_destroy(sch_ctx *c)
{
    if (!c) return;
    if (c->ssl) {
        if (ssl_ex_idx >= 0) SSL_set_ex_data(c->ssl, ssl_ex_idx, nullptr);
        /* Programs often close the socket without a close_notify (ApplyControlToken(SCHANNEL_SHUTDOWN)), and
         * Schannel still resumes the session (TLS 1.1+ allows it, RFC 4346 F.1.4). OpenSSL's SSL_free would mark
         * the session not resumable for a connection that was not shut down: a cached session never resumed. */
        if (c->done) SSL_set_shutdown(c->ssl, SSL_get_shutdown(c->ssl) | SSL_SENT_SHUTDOWN);
        SSL_free(c->ssl);   /* frees both BIOs */
    }
    free_chain(c->resume_chain);
    if (c->pending_sess) SSL_SESSION_free(c->pending_sess);   /* never accepted: never cached */
    free_chain(c->pending_chain);
    if (c->imp_token) {
        typedef BOOL (WINAPI *close_t)(HANDLE);
        if (auto closeh = (close_t)SCH_CACHED_BUILTIN("kernel32", "CloseHandle")) closeh(c->imp_token);
        c->imp_token = nullptr;
    }
    explicit_bzero(c->sign_key, sizeof c->sign_key);
    explicit_bzero(c->ntowf2, sizeof c->ntowf2);
    explicit_bzero(&c->nl_out, sizeof c->nl_out);
    explicit_bzero(&c->nl_in, sizeof c->nl_in);
    delete c;
}

/* Lock c->lock and wait for any off-lock ask_revocation() in InitializeSecurityContext to finish
 * so concurrent SSL mutators never race c->ssl/rb/wb during SSL_ERROR_WANT_RETRY_VERIFY. */
struct CtxLock {
    sch_ctx *c;
    bool locked = false;
    [[gnu::noinline, gnu::cold]] static void wait_revoking(sch_ctx *ctx) {
        while (ctx->revoking && !tt_process_is_terminating() && !tt_process_only_exiter())
            tt_cond_wait_look(&ctx->rev_cond, &ctx->lock);
    }
    __attribute__((always_inline)) explicit CtxLock(sch_ctx *ctx) : c(ctx) {
        tt_mutex_lock_ns(&c->lock);
        locked = true;
        if (__builtin_expect(c->revoking, 0)) wait_revoking(c);
    }
    __attribute__((always_inline)) ~CtxLock() { unlock(); }
    __attribute__((always_inline)) void unlock() { if (locked) { locked = false; tt_mutex_unlock_ns(&c->lock); } }
    __attribute__((always_inline)) void relock() { if (c && !locked) { tt_mutex_lock_ns(&c->lock); locked = true; } }
    CtxLock(const CtxLock &) = delete;
    CtxLock &operator=(const CtxLock &) = delete;
};

/* Lock-free atomic slot table: state packs (gen:32 | LIVE:1 | refs:31) in the slot itself so hot
 * get()/remove() never lock a mutex and never dereference a freed object before holding a ref.
 * Dynamically grows via power-of-2 slabs (256, 512, 1024, ...) with zero artificial handle cap. */
template <class T, uint32_t MAGIC_HI, void (*Destroy)(T *)> struct HandleTable {
    static constexpr uint32_t BASE_BITS = 8, BASE_SIZE = 1u << BASE_BITS;
    static constexpr uint32_t MAX_SLABS = 24;
    static constexpr uint32_t MAX_SLOTS = 0xFFFFFEFFu;
    static constexpr uint64_t LIVE_BIT = 1ull << 31, REF_MASK = LIVE_BIT - 1;
    struct Slot { std::atomic<uint64_t> state{0}; T *ptr = nullptr; uint32_t next_free = 0; };

    std::atomic<Slot *> slabs[MAX_SLABS]{};
    pthread_mutex_t alloc_lock = PTHREAD_MUTEX_INITIALIZER;
    uint32_t next_idx = 1;   /* 1..MAX_SLOTS: dwLower is never 0 or ~0 on 32-bit or 64-bit */
    uint32_t free_head = 0, free_tail = 0;

    static void locate(uint32_t idx, uint32_t *slab_out, uint32_t *off_out)
    {
        uint32_t pos = idx + BASE_SIZE;
        uint32_t slab = (31u - (uint32_t)__builtin_clz(pos)) - BASE_BITS;
        *slab_out = slab;
        *off_out = pos - (BASE_SIZE << slab);
    }
    Slot *slot_ptr(uint32_t idx)
    {
        uint32_t slab = 0, off = 0;
        locate(idx, &slab, &off);
        Slot *arr = slabs[slab].load(std::memory_order_acquire);
        return arr ? &arr[off] : nullptr;
    }
    Slot &slot_at(uint32_t idx)
    {
        uint32_t slab = 0, off = 0;
        locate(idx, &slab, &off);
        return slabs[slab].load(std::memory_order_relaxed)[off];
    }
#ifdef __x86_64__
    static constexpr uint32_t GEN_MASK = 0xFFFFFFFFu;
    static SecHandle encode(uint32_t idx, uint32_t gen)
    {
        return { (ULONG_PTR)idx, (ULONG_PTR)(((uint64_t)MAGIC_HI << 32) | (uint64_t)gen) };
    }
    static bool decode(SecHandle h, uint32_t *out_idx, uint32_t *out_gen)
    {
        if ((uint64_t)h.dwLower == 0 || (uint64_t)h.dwLower > MAX_SLOTS) return false;
        if (((uint64_t)h.dwUpper >> 32) != (uint64_t)MAGIC_HI) return false;
        uint32_t gen = (uint32_t)h.dwUpper;
        if (gen == 0) return false;
        *out_idx = (uint32_t)h.dwLower; *out_gen = gen;
        return true;
    }
#else
    static constexpr uint32_t GEN_MASK = 0xFFFFu;
    static SecHandle encode(uint32_t idx, uint32_t gen)
    {
        return { (ULONG_PTR)idx, (ULONG_PTR)(MAGIC_HI | (gen & 0xFFFFu)) };
    }
    static bool decode(SecHandle h, uint32_t *out_idx, uint32_t *out_gen)
    {
        uint32_t idx = (uint32_t)h.dwLower, hi = (uint32_t)h.dwUpper;
        if ((hi & 0xFFFF0000u) != MAGIC_HI) return false;
        uint32_t gen = hi & 0xFFFFu;
        if (idx == 0 || idx > MAX_SLOTS || gen == 0) return false;
        *out_idx = idx; *out_gen = gen;
        return true;
    }
#endif
    bool insert(T *obj, SecHandle *out_h, uint32_t init_refs = 1)
    {
        tt::SysvScopedLock l(alloc_lock);
        uint32_t idx = 0;
        if (free_head) {
            idx = free_head;
            Slot &fs = slot_at(idx);
            free_head = fs.next_free;
            if (!free_head) free_tail = 0;
            fs.next_free = 0;
        } else if (next_idx <= MAX_SLOTS) {
            uint32_t slab = 0, off = 0;
            locate(next_idx, &slab, &off);
            if (!slabs[slab].load(std::memory_order_relaxed)) {
                size_t count = (size_t)BASE_SIZE << slab;
                if (count > SIZE_MAX / sizeof(Slot) || !tt::can_alloc_hw(count * sizeof(Slot)))
                    return false;
                Slot *arr = new (std::nothrow) Slot[count]();
                if (!arr) return false;
                slabs[slab].store(arr, std::memory_order_release);
            }
            idx = next_idx++;
        } else {
            return false;
        }
        Slot &s = slot_at(idx);
        uint32_t gen = ((uint32_t)(s.state.load(std::memory_order_relaxed) >> 32) + 1u) & GEN_MASK;
        if (!gen) gen = 1u;
        s.ptr = obj;
        obj->slot_idx = idx;
        obj->handle = encode(idx, gen);
        s.state.store(((uint64_t)gen << 32) | LIVE_BIT | (uint64_t)init_refs, std::memory_order_release);
        *out_h = obj->handle;
        return true;
    }
    T *get(SecHandle h)
    {
        uint32_t idx = 0, gen = 0;
        if (!decode(h, &idx, &gen)) return nullptr;
        Slot *sp = slot_ptr(idx);
        if (!sp) return nullptr;
        Slot &s = *sp;
        uint64_t st = s.state.load(std::memory_order_acquire);
        for (;;) {
            if ((uint32_t)(st >> 32) != gen || !(st & LIVE_BIT)) return nullptr;
            uint32_t refs = (uint32_t)(st & REF_MASK);
            if (refs == 0 || refs >= REF_MASK) return nullptr;
            if (s.state.compare_exchange_weak(st, st + 1, std::memory_order_acquire, std::memory_order_relaxed))
                return s.ptr;
        }
    }
    bool live(SecHandle h)
    {
        uint32_t idx = 0, gen = 0;
        if (!decode(h, &idx, &gen)) return false;
        Slot *sp = slot_ptr(idx);
        if (!sp) return false;
        uint64_t st = sp->state.load(std::memory_order_acquire);
        return (uint32_t)(st >> 32) == gen && (st & LIVE_BIT) != 0;
    }
    bool known(SecHandle h)
    {
        uint32_t idx = 0, gen = 0;
        if (!decode(h, &idx, &gen) || !gen) return false;
        Slot *sp = slot_ptr(idx);
        if (!sp) return false;
        uint32_t cur_gen = (uint32_t)(sp->state.load(std::memory_order_acquire) >> 32);
        return cur_gen != 0 && gen <= cur_gen;
    }
    bool remove(SecHandle h)
    {
        uint32_t idx = 0, gen = 0;
        if (!decode(h, &idx, &gen)) return false;
        Slot *sp = slot_ptr(idx);
        if (!sp) return false;
        Slot &s = *sp;
        uint64_t st = s.state.load(std::memory_order_acquire);
        for (;;) {
            if ((uint32_t)(st >> 32) != gen || !(st & LIVE_BIT)) return false;
            uint64_t next = (st & ~LIVE_BIT) - 1;
            if (s.state.compare_exchange_weak(st, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                if ((next & REF_MASK) == 0) reclaim(idx, s);
                return true;
            }
        }
    }
    void unref(uint32_t idx)
    {
        Slot &s = *slot_ptr(idx);
        uint64_t prev = s.state.fetch_sub(1, std::memory_order_acq_rel);
        if ((prev & REF_MASK) == 1) reclaim(idx, s);
    }
    WINAPI __attribute__((noinline, cold)) void reclaim(uint32_t idx, Slot &s)
    {
        T *p = s.ptr;
        s.ptr = nullptr;
        Destroy(p);
        tt::SysvScopedLock l(alloc_lock);
        s.next_free = 0;
        if (free_tail) slot_at(free_tail).next_free = idx;
        else free_head = idx;
        free_tail = idx;
    }
};

static HandleTable<sch_cred, CRED_MAGIC_HI, cred_destroy> cred_table;
static HandleTable<sch_ctx, CTX_MAGIC_HI, ctx_destroy> ctx_table;
static bool cred_handle_live(SecHandle h) { return cred_table.live(h); }

static WINAPI void cred_unref(sch_cred *c)
{
    if (!c) return;
    if (c->slot_idx != UINT32_MAX) cred_table.unref(c->slot_idx);
    else cred_destroy(c);
}
static WINAPI void ctx_unref(sch_ctx *c)
{
    if (!c) return;
    if (c->slot_idx != UINT32_MAX) ctx_table.unref(c->slot_idx);
    else ctx_destroy(c);
}
template <class T, void (WINAPI *Unref)(T *)> struct sch_ref {
    T *p = nullptr;
    sch_ref() = default;
    explicit sch_ref(T *x) : p(x) {}
    ~sch_ref() { Unref(p); }
    sch_ref(const sch_ref &) = delete;
    sch_ref &operator=(const sch_ref &) = delete;
    sch_ref(sch_ref &&o) noexcept : p(o.p) { o.p = nullptr; }
    sch_ref &operator=(sch_ref &&o) noexcept { if (this != &o) { Unref(p); p = o.p; o.p = nullptr; } return *this; }
    T *operator->() const { return p; }
    T *get() const { return p; }
    explicit operator bool() const { return p != nullptr; }
};
using cred_ref = sch_ref<sch_cred, cred_unref>;
using ctx_ref = sch_ref<sch_ctx, ctx_unref>;
cred_ref get_cred(SecHandle *h)
{
    SecHandle copy;
    if (!h || !tt_peek_copy(&copy, h, sizeof(copy))) return {};
    return cred_ref(cred_table.get(copy));
}
ctx_ref get_ctx(SecHandle *h)
{
    SecHandle copy;
    if (!h || !tt_peek_copy(&copy, h, sizeof(copy))) return {};
    return ctx_ref(ctx_table.get(copy));
}
ULONG btype(const SecBuffer &b) { return b.BufferType & 0x0FFFFFFF; }
struct SecBufSnap {
    SecBuffer *guest = nullptr;
    ULONG version = 0;
    ULONG count = 0;
    SecBuffer bufs[64];
};
bool snap_bufdesc(SecBufferDesc *d, SecBufSnap &s, bool need_write, bool allow_empty = false)
{
    s = {};
    SecBufferDesc hd;
    if (!d || !tt_peek_copy(&hd, d, sizeof hd)) return false;
    if (hd.cBuffers > 64) return false;
    if (!hd.cBuffers) {
        if (!allow_empty) return false;
        s.version = hd.ulVersion;
        s.guest = hd.pBuffers;
        return true;
    }
    if (!hd.pBuffers) return false;
    size_t bytes = (size_t)hd.cBuffers * sizeof(SecBuffer);
    if (need_write && !tt_mem_writable(hd.pBuffers, bytes)) return false;
    if (!tt_peek_copy(s.bufs, hd.pBuffers, bytes)) return false;
    s.version = hd.ulVersion;
    s.guest = hd.pBuffers;
    s.count = hd.cBuffers;
    return true;
}
int snap_find(const SecBufSnap &s, ULONG type)
{
    for (ULONG i = 0; i < s.count; i++) if (btype(s.bufs[i]) == type) return (int)i;
    return -1;
}
/* A context's lock (sch_ctx::lock) is a no-suspend region, where an access violation in the program's memory ends the
 * process: a probe before the access does not help, another thread can free the buffer in between. So nothing under it
 * touches that memory directly: messages are copied in before and out after it, the handshake uses the copies below. */
bool try_alloc_probe_sch(size_t bytes)
{
    if (!bytes) return true;
    void *p = malloc(bytes);
    asm volatile("" : "+r"(p) :: "memory");
    if (!p) return false;
    free(p);
    return true;
}
/* the handshake bytes the program passed; false: too long or not readable */
bool copy_token(const SecBuffer *t, std::vector<uint8_t> &v)
{
    SecBuffer sb = {};
    if (!t || !tt_peek_copy(&sb, t, sizeof sb)) return false;
    if (!sb.pvBuffer || !tt_mem_readable(sb.pvBuffer, sb.cbBuffer)) return false;
    v.clear();
    if (!tt::try_vec_grow(v, sb.cbBuffer)) return false;
    v.resize(sb.cbBuffer);
    return sb.cbBuffer == 0 || tt_peek_copy(v.data(), sb.pvBuffer, sb.cbBuffer);
}
/* what OpenSSL wants to send, still in the BIO: a buffer that is too small gets it with the next call */
bool peek_out(BIO *wb, std::vector<uint8_t> &out)
{
    out.clear();
    char *p = nullptr;
    long n = BIO_get_mem_data(wb, &p);
    if (n <= 0) return true;
    if (!tt::try_vec_grow(out, (size_t)n)) return false;
    out.assign((const uint8_t *)p, (const uint8_t *)p + n);
    return true;
}
WINAPI void put_buf(SecBuffer *g, ULONG type, size_t cb)
{
    if (tt_poke(&g->BufferType, type)) tt_poke(&g->cbBuffer, (ULONG)cb);
}
bool is_schannel(const std::string &n)
{
    return !strcasecmp(n.c_str(), "Microsoft Unified Security Protocol Provider") || !strcasecmp(n.c_str(), "Schannel") ||
           !strcasecmp(n.c_str(), "Default TLS SSP") || !strcasecmp(n.c_str(), "Microsoft TLS 1.0");
}
bool is_kerberos(const std::string &n) { return !strcasecmp(n.c_str(), "Kerberos"); }
bool is_ntlm(const std::string &n) { return !strcasecmp(n.c_str(), "NTLM"); }
bool is_negotiate(const std::string &n) { return !strcasecmp(n.c_str(), "Negotiate"); }
bool is_wdigest(const std::string &n) { return !strcasecmp(n.c_str(), "WDigest"); }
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
size_t first_record(const uint8_t *p, size_t n, size_t *need, bool dtls = false)
{
    *need = 0;
    size_t hlen = dtls ? 13 : 5;
    if (n < hlen) { *need = hlen - n; return 0; }
    size_t loff = dtls ? 11 : 3;
    size_t len = hlen + ((size_t)p[loff] << 8 | p[loff + 1]);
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
/* the TLS/DTLS record's overhead for the negotiated cipher: header part and upper-bound trailer part */
void record_overhead(SSL *ssl, ULONG *hdr, ULONG *trl)
{
    const SSL_CIPHER *c = SSL_get_current_cipher(ssl);
    int ver = SSL_version(ssl);
    if (ver == TLS1_3_VERSION) {
        *hdr = 5;
        *trl = 17;   /* 16-byte AEAD tag + 1-byte inner content type */
        return;
    }
    ULONG rec_hdr = (ver == DTLS1_VERSION || ver == DTLS1_2_VERSION || ver == DTLS1_BAD_VER) ? 13u : 5u;
    int cnid = c ? SSL_CIPHER_get_cipher_nid(c) : NID_undef;
    const EVP_CIPHER *ec = cnid != NID_undef ? EVP_get_cipherbynid(cnid) : nullptr;
    if (ec && EVP_CIPHER_get_mode(ec) == EVP_CIPH_CBC_MODE) {
        ULONG blk = (ULONG)EVP_CIPHER_get_block_size(ec);
        if (!blk) blk = 16;
        int dnid = SSL_CIPHER_get_digest_nid(c);
        const EVP_MD *md = dnid != NID_undef ? EVP_get_digestbynid(dnid) : nullptr;
        ULONG mac = md ? (ULONG)EVP_MD_get_size(md) : 48;
        *hdr = rec_hdr + ((ver >= TLS1_1_VERSION || rec_hdr == 13u) ? blk : 0);   /* TLS 1.1/1.2 / DTLS CBC explicit IV */
        *trl = mac + blk;                                                         /* MAC + block padding */
        return;
    }
    if (ec && !(EVP_CIPHER_get_flags(ec) & EVP_CIPH_FLAG_AEAD_CIPHER)) {
        int dnid = SSL_CIPHER_get_digest_nid(c);
        const EVP_MD *md = dnid != NID_undef ? EVP_get_digestbynid(dnid) : nullptr;
        *hdr = rec_hdr;
        *trl = md ? (ULONG)EVP_MD_get_size(md) : 20;
        return;
    }
    bool chacha = c && strstr(SSL_CIPHER_get_name(c), "CHACHA20");
    *hdr = rec_hdr + (chacha ? 0 : 8);   /* TLS 1.2 / DTLS 1.2 AES-GCM/CCM: explicit 8-byte nonce */
    *trl = 16;                            /* AEAD tag */
}
/* after a handshake, the lock held: DecryptMessage counts the nonce of a TLS 1.2 record to its header, as SECPKG_ATTR_STREAM_SIZES
 * does (Win11 26100, q1440.sspi_sizes.*); of older versions nothing is recorded */
void keep_overhead(sch_ctx *c)
{
    ULONG shdr = 5, strl = 0;
    record_overhead(c->ssl, &shdr, &strl);
    ULONG rhdr = c->is_dtls ? 13u : (SSL_version(c->ssl) == TLS1_2_VERSION ? shdr : 5u);
    __atomic_store_n(&c->rec_hdr, rhdr, __ATOMIC_RELAXED);
    __atomic_store_n(&c->seal_hdr, shdr, __ATOMIC_RELAXED);
    __atomic_store_n(&c->seal_trl, strl, __ATOMIC_RELAXED);
    if (!c->manual || c->accepted)
        __atomic_store_n(&c->ready_fast, true, __ATOMIC_RELEASE);
}
/* a new handshake on a finished TLS connection up to 1.2 (the lock held); how: SSL_renegotiate or SSL_renegotiate_abbreviated.
 * SSL_OP_NO_RENEGOTIATION is there against what the peer begins by itself */
bool renegotiate(SSL *ssl, int (*how)(SSL *))
{
    ERR_clear_error();
    SSL_clear_options(ssl, SSL_OP_NO_RENEGOTIATION);
    const bool ok = how(ssl) == 1;
    SSL_set_options(ssl, SSL_OP_NO_RENEGOTIATION);
    return ok;
}
/* the token for ApplyControlToken's alert or shutdown (the lock held) */
void queue_alert(sch_ctx *c)
{
    if (!c->done) {
        uint8_t rec[7] = { 0x15, 0x03, 0x01, 0x00, 0x02, c->alert_level, c->alert_desc };
        BIO_write(c->wb, rec, sizeof rec);
    } else if (c->alert_level == 1 && c->alert_desc == 0) {
        SSL_shutdown(c->ssl);
    }
    c->alert_pending = false;
    c->hello_asked = false;   /* no new handshake after the end */
    c->closed = true;
}
/* Tracked context-buffer allocator so FreeContextBuffer safely ignores double-frees & foreign pointers;
 * 64-way cache-line-aligned sharding avoids serializing concurrent TLS connections. */
constexpr size_t CTX_BUF_SHARDS = 64;
struct alignas(64) CtxBufShard {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_set<void *> bufs;
};
static CtxBufShard ctx_buf_shards[CTX_BUF_SHARDS];
static inline CtxBufShard &ctx_buf_shard(void *p)
{
    uintptr_t v = (uintptr_t)p;
    v ^= v >> 16;
    v *= (uintptr_t)0x9E3779B1u;
    return ctx_buf_shards[(v >> 16) & (CTX_BUF_SHARDS - 1)];
}

void *out_alloc(size_t n)
{
    void *p = tt_heap_alloc(n ? n : 1, true);
    if (p) {
        CtxBufShard &sh = ctx_buf_shard(p);
        tt::SysvScopedLock l(sh.lock);
        if (!tt::try_hash_insert_probe(sh.bufs)) {
            l.unlock();
            tt_heap_free(p);
            return nullptr;
        }
        sh.bufs.insert(p);
    }
    return p;
}
WINAPI bool ctx_buf_free(void *p)
{
    if (!p) return true;
    {
        CtxBufShard &sh = ctx_buf_shard(p);
        tt::ScopedLock l(sh.lock);
        auto it = sh.bufs.find(p);
        if (it == sh.bufs.end()) return false;
        sh.bufs.erase(it);
    }
    tt_heap_free(p);
    return true;
}
bool ctx_buf_free_wipe(void *p, size_t n)
{
    if (!p) return true;
    {
        CtxBufShard &sh = ctx_buf_shard(p);
        tt::SysvScopedLock l(sh.lock);
        auto it = sh.bufs.find(p);
        if (it == sh.bufs.end()) return false;
        sh.bufs.erase(it);
    }
    if (n) explicit_bzero(p, n);
    tt_heap_free(p);
    return true;
}

} /* anonymous namespace */
void *tt_schannel_ctx_buf_alloc(size_t n) { return out_alloc(n); }
namespace {

bool valid_tls_version(int v)
{
    return v == TLS1_VERSION || v == TLS1_1_VERSION || v == TLS1_2_VERSION || v == TLS1_3_VERSION;
}
bool valid_dtls_version(int v)
{
    return v == DTLS1_VERSION || v == DTLS1_2_VERSION;
}

bool configure_ssl_peer(SSL *ssl, const std::string &target, bool manual)
{
    std::string host = target;
    if (host.size() > 2 && host.front() == '[' && host.back() == ']')
        host = host.substr(1, host.size() - 2);
    unsigned char ip_buf[16];
    bool ip = !host.empty() && (inet_pton(AF_INET, host.c_str(), ip_buf) == 1 ||
                                inet_pton(AF_INET6, host.c_str(), ip_buf) == 1);
    std::string sni = target;
    if (!ip && !sni.empty()) {
        std::string ascii;
        if (!tt_idn_to_ascii_u8(sni, ascii)) return false;
        sni = std::move(ascii);
    }
    if (!sni.empty() && !ip) SSL_set_tlsext_host_name(ssl, sni.c_str());
    if (!manual) {
        SSL_set_verify(ssl, SSL_VERIFY_PEER, schannel_verify_cb);
        if (!sni.empty()) {
            int ok = ip ? X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), host.c_str())
                        : X509_VERIFY_PARAM_set1_host(SSL_get0_param(ssl), sni.c_str(), sni.size());
            if (ok != 1) return false;
        }
    }
    return true;
}

static std::string capture_current_sam_user()
{
    typedef BOOL (WINAPI *ott_t)(HANDLE, DWORD, BOOL, HANDLE *);
    typedef BOOL (WINAPI *gti_t)(HANDLE, DWORD, void *, DWORD, DWORD *);
    typedef BOOL (WINAPI *las_t)(const char *, void *, char *, DWORD *, char *, DWORD *, DWORD *);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    typedef BOOLEAN (WINAPI *ex_t)(int, char *, ULONG *);
    auto ott = (ott_t)SCH_CACHED_BUILTIN("advapi32", "OpenThreadToken");
    auto gti = (gti_t)SCH_CACHED_BUILTIN("advapi32", "GetTokenInformation");
    auto las = (las_t)SCH_CACHED_BUILTIN("advapi32", "LookupAccountSidA");
    auto ch = (ch_t)SCH_CACHED_BUILTIN("kernel32", "CloseHandle");
    DWORD saved_err = tt_get_last_error();
    HANDLE tok = nullptr;
    if (ott && gti && las && ott((HANDLE)(intptr_t)-2, 0x0008 /* TOKEN_QUERY */, TRUE, &tok)) {
        DWORD need = 0;
        gti(tok, 1 /* TokenUser */, nullptr, 0, &need);
        if (need >= sizeof(void *)) {
            tt::guest_array<uint8_t, 512> tb(need);
            if (tb.p && gti(tok, 1, tb.p, need, &need)) {
                void *sid = *(void **)tb.p;
                char uname[256] = {}, dname[256] = {};
                DWORD ul = sizeof uname, dl = sizeof dname, use = 0;
                if (sid && las(nullptr, sid, uname, &ul, dname, &dl, &use)) {
                    if (ch) ch(tok);
                    tt_set_last_error(saved_err);
                    return dname[0] ? (std::string(dname) + "\\" + uname) : std::string(uname);
                }
            }
        }
        if (ch) ch(tok);
    }
    auto ex = (ex_t)SCH_CACHED_BUILTIN("secur32", "GetUserNameExA");
    ULONG n = 0;
    if (ex && !ex(2 /* NameSamCompatible */, nullptr, &n) && n > 0) {
        tt::guest_array<char, 256> s(n);
        if (s.p && ex(2, s.p, &n)) {
            size_t slen = strnlen(s.p, n);
            tt_set_last_error(saved_err);
            return std::string(s.p, slen);
        }
    }
    tt_set_last_error(saved_err);
    return {};
}

bool ntlm_cred_secret(const void *auth, sch_cred *c);   /* after decode_auth_identity */
int parse_winnt_auth_id_ex2(const void *auth, std::string *out_user, bool *out_empty_user);

/* 1 = parsed ok, 0 = unreadable/malformed, -1 = Flags lacks ANSI/UNICODE (Win11 q1440.ident.*.all_zero) */
static int parse_winnt_auth_id(const void *auth, std::string *out_user, bool *out_empty_user = nullptr)
{
    ULONG hdr[2] = {};
    if (!auth || !tt_peek_copy(hdr, auth, sizeof hdr)) return 0;
    ULONG first_dw = hdr[0], len_dw = hdr[1];
    if (first_dw == 0x201u /* SEC_WINNT_AUTH_IDENTITY_VERSION_2 */)
        return parse_winnt_auth_id_ex2(auth, out_user, out_empty_user);
    const uint8_t *base = (const uint8_t *)auth;
    if (first_dw == 0x200u /* SEC_WINNT_AUTH_IDENTITY_VERSION */ &&
        len_dw >= (TT_64 ? 56u : 36u) && len_dw <= 128u) {
        /* SEC_WINNT_AUTH_IDENTITY_EX: ULONG Version, ULONG Length, then User, UserLength, Domain, DomainLength, Password, PasswordLength, Flags */
        base += sizeof(ULONG) * 2;
    }
    struct AuthId { const void *User; ULONG UserLength; const void *Domain; ULONG DomainLength; const void *Password; ULONG PasswordLength; ULONG Flags; };
    AuthId id{};
    if (!tt_peek_copy(&id, base, sizeof id)) return 0;
    if (!(id.Flags & 3u /* SEC_WINNT_AUTH_IDENTITY_ANSI | SEC_WINNT_AUTH_IDENTITY_UNICODE */)) return -1;
    bool unicode = (id.Flags & 2u /* SEC_WINNT_AUTH_IDENTITY_UNICODE */) != 0;
    auto rd_str = [&](const void *p, ULONG len) -> std::string {
        if (!p || !len) return {};
        if (unicode) {
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)len, sizeof(WCHAR), &bytes) || !tt_mem_readable(p, bytes))
                return {};
            tt::TryBuf tb;
            constexpr size_t CHUNK = 65536;
            WCHAR *tmp = (WCHAR *)malloc((CHUNK + 1) * sizeof(WCHAR));
            if (!tmp) return {};
            size_t off = 0;
            while (off < len) {
                size_t take = (len - off) < CHUNK ? (len - off) : CHUNK;
                if (!tt_peek_copy(tmp, (const WCHAR *)p + off, take * sizeof(WCHAR))) { free(tmp); return {}; }
                size_t eff = take;
                for (size_t k = 0; k < take; k++) { if (tmp[k] == 0) { eff = k; break; } }
                if (eff == take && off + take < len && tmp[take - 1] >= 0xD800 && tmp[take - 1] <= 0xDBFF) {
                    if (!tt_peek_copy(tmp + take, (const WCHAR *)p + off + take, sizeof(WCHAR))) { free(tmp); return {}; }
                    if (tmp[take] != 0) eff = take + 1;
                }
                if (eff) {
                    char *s = tt_w2u(tmp, (int)eff);
                    if (!s) { free(tmp); return {}; }
                    bool ok = tb.append(s, strlen(s));
                    free(s);
                    if (!ok) { free(tmp); return {}; }
                }
                if (eff < take) break;
                off += eff;
            }
            free(tmp);
            if (!tb.size()) return {};
            size_t need = 0;
            if (!tt::checked_add(tb.size(), (size_t)1, &need) || !try_alloc_probe_sch(need)) return {};
            return std::string(tb.data(), tb.size());
        }
        if (!tt_mem_readable(p, len)) return {};
        tt::guest_array<char, 256> a(len);
        if (!a.p || !tt_peek_copy(a.p, p, len)) return {};
        size_t need = 0;
        if (!tt::checked_add((size_t)len, (size_t)1, &need) || !try_alloc_probe_sch(need)) return {};
        return std::string(a.p, len);
    };
    std::string u = rd_str(id.User, id.UserLength);
    std::string d = rd_str(id.Domain, id.DomainLength);
    if (out_empty_user) *out_empty_user = (id.User != nullptr && id.UserLength == 0);
    if (out_user) {
        if (!d.empty() && !u.empty()) *out_user = d + "\\" + u;
        else if (!u.empty()) *out_user = u;
        else if (id.User != nullptr && id.UserLength == 0) out_user->clear();
        else *out_user = d;
    }
    return 1;
}

inline uint16_t rd_le16(const uint8_t *p) { return tt_rd16_le(p); }
inline uint32_t rd_le32(const uint8_t *p) { return tt_rd32_le(p); }
inline void wr_le16(uint8_t *p, uint16_t v) { tt_wr16_le(p, v); }
inline void wr_le32(uint8_t *p, uint32_t v) { tt_wr32_le(p, v); }

static bool extract_alpn_list(SecBufferDesc *in, std::vector<uint8_t> *out)
{
    SecBufSnap s;
    if (!snap_bufdesc(in, s, false)) return false;
    int ai = snap_find(s, SECBUFFER_APPLICATION_PROTOCOLS);
    if (ai < 0) return false;
    const SecBuffer ab = s.bufs[ai];
    if (!ab.pvBuffer || ab.cbBuffer < 10) return false;
    tt::guest_array<uint8_t, 512> copy(ab.cbBuffer);
    if (!copy.p || !copy.read(ab.pvBuffer, ab.cbBuffer)) return false;
    const uint8_t *p = copy.p;
    uint32_t ext_len = rd_le32(p);
    if (ext_len < 6u || ext_len > ab.cbBuffer - 4u) return false;
    size_t end = 4u + (size_t)ext_len;
    size_t off = 4u;
    while (off + 6u <= end) {
        uint32_t ext_type = rd_le32(p + off);
        uint16_t list_len = rd_le16(p + off + 4u);
        if ((size_t)list_len > end - (off + 6u)) return false;
        if (ext_type == 2u /* SecApplicationProtocolNegotiationExt_ALPN */) {
            if (!list_len) return false;
            const uint8_t *list = p + off + 6u;
            size_t pos = 0;
            while (pos < list_len) {
                uint8_t len = list[pos];
                if (!len || pos + 1u + len > list_len) return false;
                pos += 1u + len;
            }
            out->assign(list, list + list_len);
            return true;
        }
        off += 6u + (size_t)list_len;
    }
    return false;
}

static void apply_limits_to_ssl(SSL *ssl, const cipher_limits_s &limits, int min_ver, int max_ver)
{
    if (!ssl || !limits.any()) return;
    std::string ciphers, suites;
    STACK_OF(SSL_CIPHER) *all = SSL_get_ciphers(ssl);
    bool fewer = false;
    for (int i = 0; all && i < sk_SSL_CIPHER_num(all); i++) {
        const SSL_CIPHER *ci = sk_SSL_CIPHER_value(all, i);
        if (!limits.allows(ci)) { fewer = true; continue; }
        std::string &to = (SSL_CIPHER_get_protocol_id(ci) >> 8) == 0x13 ? suites : ciphers;
        if (!to.empty()) to += ':';
        to += SSL_CIPHER_get_name(ci);
    }
    if (!fewer || ciphers.empty() || (min_ver == TLS1_3_VERSION && suites.empty())) return;
    SSL_set_cipher_list(ssl, ciphers.c_str());
    if (!suites.empty()) SSL_set_ciphersuites(ssl, suites.c_str());
    else if (max_ver == TLS1_3_VERSION) SSL_set_max_proto_version(ssl, TLS1_2_VERSION);
}

static const cred_tls_param *match_tls_param_for_alpn(const std::vector<cred_tls_param> &params, const unsigned char *proto, size_t len)
{
    const cred_tls_param *fallback = nullptr;
    for (const auto &tp : params) {
        if (tp.alpn_ids.empty()) { if (!fallback) fallback = &tp; continue; }
        for (const auto &id : tp.alpn_ids) {
            if (id.size() == len && (!len || memcmp(id.data(), proto, len) == 0)) return &tp;
        }
    }
    return fallback;
}

static void apply_tls_param_to_ssl(SSL *ssl, const cred_tls_param &tp, bool is_server, int cur_min, int cur_max)
{
    DWORD tls_mask = is_server ? (SP_PROT_TLS1_2_SERVER | SP_PROT_TLS1_3_SERVER)
                               : (SP_PROT_TLS1_2_CLIENT | SP_PROT_TLS1_3_CLIENT);
    DWORD enabled = tls_mask & ~tp.disabled_protocols;
    if (enabled) {
        DWORD pbits = is_server ? (enabled << 1) : enabled;
        int mn = 0, mx = 0;
        if (pbits & SP_PROT_TLS1_2_CLIENT) { if (!mn) mn = TLS1_2_VERSION; mx = TLS1_2_VERSION; }
        if (pbits & SP_PROT_TLS1_3_CLIENT) { if (!mn) mn = TLS1_3_VERSION; mx = TLS1_3_VERSION; }
        if (mn) {
            int eff_min = std::max(cur_min, mn);
            int eff_max = std::min(cur_max, mx);
            if (eff_min <= eff_max) {
                SSL_set_min_proto_version(ssl, eff_min);
                SSL_set_max_proto_version(ssl, eff_max);
                cur_min = eff_min; cur_max = eff_max;
            }
        }
    }
    apply_limits_to_ssl(ssl, tp.limits, cur_min, cur_max);
}

static int alpn_select_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                          const unsigned char *in, unsigned int inlen, void *arg)
{
    (void)arg;
    sch_ctx *c = ssl_ex_idx >= 0 ? (sch_ctx *)SSL_get_ex_data(ssl, ssl_ex_idx) : nullptr;
    if (!c || c->alpn_protos.empty()) return SSL_TLSEXT_ERR_NOACK;
    if (SSL_select_next_proto((unsigned char **)out, outlen,
                              c->alpn_protos.data(), (unsigned int)c->alpn_protos.size(),
                              in, inlen) == OPENSSL_NPN_NEGOTIATED) {
        if (!c->tls_params.empty() && *out && *outlen) {
            if (const cred_tls_param *tp = match_tls_param_for_alpn(c->tls_params, *out, *outlen))
                apply_tls_param_to_ssl(ssl, *tp, true, c->min_ver, c->max_ver);
        }
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

static SECURITY_STATUS validate_schannel_certs(DWORD cCreds, const void *paCred, X509 **out_cert, EVP_PKEY **out_pkey,
                                               std::vector<X509 *> *out_chain = nullptr)
{
    if (!cCreds) return SEC_E_OK;
    size_t pa_bytes = 0;
    if (!paCred || !tt::checked_mul((size_t)cCreds, sizeof(void *), &pa_bytes) || !tt_mem_readable(paCred, pa_bytes))
        return SEC_E_UNKNOWN_CREDENTIALS;
    typedef BOOL (WINAPI *acpk_t)(const void *, DWORD, void *, ULONG_PTR *, DWORD *, BOOL *);
    typedef BOOL (WINAPI *crc_t)(ULONG_PTR, DWORD);
    typedef LONG (WINAPI *nfo_t)(ULONG_PTR);
    auto acpk = (acpk_t)SCH_CACHED_BUILTIN("crypt32", "CryptAcquireCertificatePrivateKey");
    auto crc = (crc_t)SCH_CACHED_BUILTIN("advapi32", "CryptReleaseContext");
    auto nfo = (nfo_t)SCH_CACHED_BUILTIN("ncrypt", "NCryptFreeObject");
    struct CertCtxPrefix { DWORD enc; const BYTE *der; DWORD der_len; };
    bool missing_key = false;
    X509 *first_cert = nullptr;
    EVP_PKEY *first_pkey = nullptr;
    std::vector<X509 *> first_chain;
    auto free_all = [&]() {
        X509_free(first_cert);
        EVP_PKEY_free(first_pkey);
        for (X509 *ix : first_chain) X509_free(ix);
        first_chain.clear();
    };
    for (DWORD i = 0; i < cCreds; i++) {
        const void *cert = nullptr;
        if (!tt_peek_copy(&cert, (const uint8_t *)paCred + (size_t)i * sizeof(void *), sizeof cert) || !cert) {
            free_all();
            return SEC_E_UNKNOWN_CREDENTIALS;
        }
        CertCtxPrefix cp{};
        if (!tt_peek_copy(&cp, cert, sizeof cp)) { free_all(); return SEC_E_UNKNOWN_CREDENTIALS; }
        if (!cp.der || !cp.der_len || (sizeof(long) < 8 && cp.der_len > (DWORD)LONG_MAX)) {
            free_all();
            return SEC_E_UNKNOWN_CREDENTIALS;
        }
        tt::guest_array<uint8_t, 2048> der_snap(cp.der_len);
        if (!der_snap.p) { free_all(); return SEC_E_INSUFFICIENT_MEMORY; }
        if (!tt_peek_copy(der_snap.p, cp.der, cp.der_len)) { free_all(); return SEC_E_UNKNOWN_CREDENTIALS; }
        const unsigned char *p = der_snap.p;
        X509 *x = d2i_X509(nullptr, &p, (long)cp.der_len);
        if (!x) { free_all(); return SEC_E_UNKNOWN_CREDENTIALS; }
        if (!acpk) { X509_free(x); missing_key = true; continue; }
        ULONG_PTR hkey = 0;
        DWORD key_spec = 0;
        BOOL free_key = FALSE;
        DWORD saved_err = tt_get_last_error();
        BOOL ok = acpk(cert, 0x00010000u /* CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG */, nullptr, &hkey, &key_spec, &free_key);
        if (!ok) {
            tt_set_last_error(saved_err);
            X509_free(x);
            missing_key = true;
            continue;
        }
        if (out_cert && out_pkey && !first_cert) {
            EVP_PKEY *pk = (key_spec == 0xFFFFFFFFu /* CERT_NCRYPT_KEY_SPEC */)
                ? cr::ncrypt_key_pkey(hkey)
                : cr::capi_prov_key(hkey, key_spec ? key_spec : 1u);
            if (!pk && key_spec != 0xFFFFFFFFu && key_spec != 2u)
                pk = cr::capi_prov_key(hkey, 2u);
            if (pk) {
                first_pkey = pk;
                first_cert = x;
                x = nullptr;
                if (out_chain) first_chain = tt_cert_store_intermediates_x509(cert, first_cert);
            }
        }
        tt_set_last_error(saved_err);
        X509_free(x);
        if (free_key && hkey) {
            if (key_spec == 0xFFFFFFFFu /* CERT_NCRYPT_KEY_SPEC */) { if (nfo) nfo(hkey); }
            else { if (crc) crc(hkey, 0); }
        }
    }
    if (missing_key) { free_all(); return SEC_E_NO_CREDENTIALS; }
    if (out_cert) *out_cert = first_cert; else X509_free(first_cert);
    if (out_pkey) *out_pkey = first_pkey; else EVP_PKEY_free(first_pkey);
    if (out_chain) *out_chain = std::move(first_chain);
    else { for (X509 *ix : first_chain) X509_free(ix); }
    return SEC_E_OK;
}

/* Snapshot certs from a crypt32 HCERTSTORE into a dedicated X509_STORE (and optional server CA list). */
static bool load_hrootstore(const void *hRootStore, bool want_ca_list, X509_STORE **out_store, STACK_OF(X509_NAME) **out_ca_list)
{
    *out_store = nullptr;
    if (out_ca_list) *out_ca_list = nullptr;
    if (!cr::store_is((void *)hRootStore)) return false;
    typedef const void *(WINAPI *enum_fn)(void *, const void *);
    auto pEnum = (enum_fn)SCH_CACHED_BUILTIN("crypt32", "CertEnumCertificatesInStore");
    if (!pEnum) return false;
    X509_STORE *st = X509_STORE_new();
    if (!st) return false;
    STACK_OF(X509_NAME) *ca_list = want_ca_list ? sk_X509_NAME_new_null() : nullptr;
    if (want_ca_list && !ca_list) { X509_STORE_free(st); return false; }

    struct CertCtxPrefix { DWORD enc; const BYTE *der; DWORD der_len; };
    DWORD saved_err = tt_get_last_error();
    const void *cur = nullptr;
    while ((cur = pEnum((void *)hRootStore, cur)) != nullptr) {
        CertCtxPrefix cp{};
        if (!tt_peek_copy(&cp, cur, sizeof cp)) continue;
        if (!cp.der || !cp.der_len || (sizeof(long) < 8 && cp.der_len > (DWORD)LONG_MAX))
            continue;
        tt::guest_array<uint8_t, 2048> der_snap(cp.der_len);
        if (!der_snap.p || !tt_peek_copy(der_snap.p, cp.der, cp.der_len)) continue;
        const unsigned char *p = der_snap.p;
        X509 *x = d2i_X509(nullptr, &p, (long)cp.der_len);
        if (!x) continue;
        X509_STORE_add_cert(st, x);
        if (ca_list) {
            if (X509_NAME *nm = X509_NAME_dup(X509_get_subject_name(x))) {
                if (!sk_X509_NAME_push(ca_list, nm)) X509_NAME_free(nm);
            }
        }
        X509_free(x);
    }
    ERR_clear_error();
    tt_set_last_error(saved_err);
    *out_store = st;
    if (out_ca_list) *out_ca_list = ca_list;
    return true;
}

static SSL_CTX *make_dedicated_client_ctx(int min_ver, int max_ver, bool is_dtls, X509_STORE *store)
{
    pthread_once(&ssl_ex_once, init_ssl_ex);
    SSL_CTX *ctx = SSL_CTX_new(is_dtls ? DTLS_client_method() : TLS_client_method());
    if (!ctx) return nullptr;
    SSL_CTX_set_min_proto_version(ctx, min_ver);
    SSL_CTX_set_max_proto_version(ctx, max_ver);
    if (is_dtls) {
        if (min_ver == DTLS1_VERSION) SSL_CTX_set_security_level(ctx, 0);
        SSL_CTX_set_options(ctx, SSL_OP_NO_QUERY_MTU);
    } else {
        if (max_ver < TLS1_2_VERSION) {
            SSL_CTX_set_security_level(ctx, 0);
            SSL_CTX_set_cipher_list(ctx, "DEFAULT:@SECLEVEL=0");
        } else {
            SSL_CTX_set_cipher_list(ctx, "ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:DHE+CHACHA20:RSA+AESGCM:@SECLEVEL=1");
        }
        SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_COMPRESSION | SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS);
        SSL_CTX_set_mode(ctx, SSL_MODE_RELEASE_BUFFERS);
        SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    }
    SSL_CTX_set_cert_store(ctx, store);   /* takes ownership of store */
    return ctx;
}

/* The ciphers a program forbids: the strengths of SCHANNEL_CRED, the names of TLS_PARAMETERS::pDisabledCrypto. What the documentation
 * leaves open changes nothing: palgSupportedAlgs, entries with bit lengths, key exchanges, signatures, hashes (SNU-6) */
using cipher_limits = cipher_limits_s;
void read_disabled(const void *list, DWORD n, cipher_limits &out)
{
    struct Name { USHORT len, cap; const WCHAR *str; };
    struct Crypto { int usage; Name alg; DWORD nmodes; const Name *modes; DWORD min_bits, max_bits; };
    static_assert(sizeof(Crypto) == (TT_64 ? 48 : 28), "CRYPTO_SETTINGS ABI");
    auto is = [](const Name &m, const char16_t *want) {
        WCHAR w[32];
        const size_t len = std::char_traits<char16_t>::length(want);
        return m.len == len * 2 && len <= 32 && tt_peek_copy(w, m.str, m.len) && !memcmp(w, want, m.len);
    };
    for (DWORD i = 0; i < n && i < 16 /* SCH_CRED_MAX_SUPPORTED_CRYPTO_SETTINGS */; i++) {
        Crypto cs;
        if (!tt_peek_copy(&cs, (const uint8_t *)list + i * sizeof cs, sizeof cs)) return;
        if (cs.usage != 2 /* TlsParametersCngAlgUsageCipher */ || cs.min_bits || cs.max_bits) continue;
        if (is(cs.alg, u"CHACHA20_POLY1305")) out.no_chacha = true;
        if (!is(cs.alg, u"AES")) continue;
        if (!cs.nmodes) out.no_aes = true;
        for (DWORD k = 0; k < cs.nmodes && k < 16 /* SCH_CRED_MAX_SUPPORTED_CHAINING_MODES */; k++) {
            Name m;
            if (!tt_peek_copy(&m, cs.modes + k, sizeof m)) break;
            if (is(m, u"ChainingModeGCM")) out.no_gcm = true;
            if (is(m, u"ChainingModeCBC")) out.no_cbc = true;
        }
    }
}
/* nothing left: Windows' answer is not recorded, the list stays whole */
void allowed_ciphers(sch_cred *c, const cipher_limits &limits)
{
    std::string ciphers, suites;   /* up to TLS 1.2; TLS 1.3 */
    STACK_OF(SSL_CIPHER) *all = SSL_CTX_get_ciphers(c->ssl_ctx);
    bool fewer = false;
    for (int i = 0; i < sk_SSL_CIPHER_num(all); i++) {
        const SSL_CIPHER *ci = sk_SSL_CIPHER_value(all, i);
        if (!limits.allows(ci)) { fewer = true; continue; }
        std::string &to = SSL_CIPHER_get_protocol_id(ci) >> 8 == 0x13 ? suites : ciphers;
        if (!to.empty()) to += ':';
        to += SSL_CIPHER_get_name(ci);
    }
    if (!fewer || ciphers.empty() || (c->min_ver == TLS1_3_VERSION && suites.empty())) return;
    c->ciphers = std::move(ciphers); c->suites = std::move(suites);
    c->no_reconnect = true;   /* a session kept from a connection with other ciphers does not fit */
}
void use_ciphers(SSL *ssl, const sch_cred *cr)
{
    if (cr->ciphers.empty()) return;
    SSL_set_cipher_list(ssl, cr->ciphers.c_str());
    if (!cr->suites.empty()) SSL_set_ciphersuites(ssl, cr->suites.c_str());
    else if (cr->max_ver == TLS1_3_VERSION) SSL_set_max_proto_version(ssl, TLS1_2_VERSION);
}

SECURITY_STATUS acquire(const std::string &package, ULONG use, void *auth, SecHandle *out, int64_t *expiry)
{
    if (is_kerberos(package) || is_ntlm(package) || is_negotiate(package) || is_wdigest(package)) {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return SEC_E_INVALID_PARAMETER;
        bool wdig = is_wdigest(package);
        bool allow_inbound = is_ntlm(package) || is_negotiate(package);
        if (!(use & (allow_inbound || wdig ? 3u : 2u))) {
            tt_set_last_error(1 /* ERROR_INVALID_FUNCTION */);
            return SEC_E_UNSUPPORTED_FUNCTION;
        }
        bool wdig_out = wdig && (use & 2u /* SECPKG_CRED_OUTBOUND */);
        if (wdig_out && !auth) return SEC_E_NO_CREDENTIALS;   /* Win11 q1440.ident.WDigest.{OUTBOUND,BOTH}.none */
        std::string parsed_user;
        bool empty_user = false;
        int auth_rc = 0;
        if (auth && (!wdig || wdig_out)) {
            auth_rc = parse_winnt_auth_id(auth, &parsed_user, &empty_user);
            if (auth_rc < 0) return is_negotiate(package) ? SEC_E_NO_CREDENTIALS : SEC_E_INVALID_TOKEN;   /* Win11 q1440.ident.*.all_zero */
        }
        sch_cred *c = new (std::nothrow) sch_cred{};
        if (!c) return SEC_E_INSUFFICIENT_MEMORY;
        c->ntlm = allow_inbound;
        c->nego = is_negotiate(package);
        c->kerberos = is_kerberos(package);
        c->wdigest = wdig;
        c->cred_use = use & 3u;
        if (auth && auth_rc > 0) {
            c->has_auth_id = true;
            c->explicit_empty_user = empty_user;
            c->user_name = std::move(parsed_user);
            if (c->ntlm) c->has_nt_hash = ntlm_cred_secret(auth, c);
        } else if (!wdig) {
            c->user_name = capture_current_sam_user();
        }
        SecHandle nh{};
        if (!cred_table.insert(c, &nh)) { cred_destroy(c); return SEC_E_INSUFFICIENT_MEMORY; }
        if (!tt_poke_copy(out, &nh, sizeof(nh))) { cred_table.remove(nh); return SEC_E_INVALID_PARAMETER; }
        if (expiry) { int64_t exp = 0x7FFFFFFFFFFFFFFFll; (void)tt_poke_copy(expiry, &exp, sizeof(exp)); }
        return SEC_E_OK;
    }
    if (!is_schannel(package)) { TT_TRACE("Schannel: AcquireCredentialsHandle(%s): unsupported package\n", package.c_str()); return SEC_E_SECPKG_NOT_FOUND; }
    if (!(use & 3u) || ((use & 1u) && !auth)) return SEC_E_NO_CREDENTIALS;
    DWORD flags = 0, protocols = 0, cCreds = 0, session_lifespan_ms = 0;
    const void *paCred = nullptr, *hRootStore = nullptr;
    bool is_v5 = false;
    cipher_limits limits;
    std::vector<cred_tls_param> parsed_tls_params;
    if (auth) {
        DWORD ver = 0;
        if (!tt_peek_copy(&ver, auth, sizeof ver)) return SEC_E_UNKNOWN_CREDENTIALS;
        /* Win11 26100 (secur32:schannel:468,473): SCH_CRED_V3 rejected with SEC_E_UNKNOWN_CREDENTIALS */
        if (ver == 3 /* SCH_CRED_V3 */) return SEC_E_UNKNOWN_CREDENTIALS;
        if (ver == 4 /* SCHANNEL_CRED_VERSION */) {
            /* dwVersion, cCreds, paCred, hRootStore, cMappers, aphMappers, cSupportedAlgs, palgSupportedAlgs, grbitEnabledProtocols, ... dwFlags */
            size_t ptr = sizeof(void *);
            size_t off_prot = 8 + ptr + ptr + 4 + (TT_64 ? 4 : 0) + ptr + 4 + (TT_64 ? 4 : 0) + ptr;
            uint8_t v4buf[128] = {};
            if (!tt_peek_copy(v4buf, auth, off_prot + 20)) return SEC_E_UNKNOWN_CREDENTIALS;
            memcpy(&cCreds, v4buf + 4, sizeof cCreds);
            memcpy(&paCred, v4buf + 8, sizeof paCred);
            memcpy(&hRootStore, v4buf + 8 + ptr, sizeof hRootStore);
            memcpy(&protocols, v4buf + off_prot, sizeof protocols);
            memcpy(&limits.min_bits, v4buf + off_prot + 4, sizeof limits.min_bits);
            memcpy(&limits.max_bits, v4buf + off_prot + 8, sizeof limits.max_bits);
            memcpy(&session_lifespan_ms, v4buf + off_prot + 12, sizeof session_lifespan_ms);
            memcpy(&flags, v4buf + off_prot + 16, sizeof flags);
        } else if (ver == 5 /* SCH_CREDENTIALS_VERSION */) {
            struct TlsParams {
                DWORD cAlpnIds;
                const void *rgstrAlpnIds;
                DWORD grbitDisabledProtocols;
                DWORD cDisabledCrypto;
                const void *pDisabledCrypto;
                DWORD dwFlags;
            };
            struct SchCredV5 {
                DWORD dwVersion, dwCredFormat, cCreds;
                const void *paCred, *hRootStore;
                DWORD cMappers;
                const void *aphMappers;
                DWORD dwSessionLifespan, dwFlags, cTlsParameters;
                const TlsParams *pTlsParameters;
            };
            static_assert(sizeof(TlsParams) == (TT_64 ? 40 : 24), "TLS_PARAMETERS ABI");
            static_assert(sizeof(SchCredV5) == (TT_64 ? 72 : 44), "SCH_CREDENTIALS ABI");
            SchCredV5 sc5{};
            if (!tt_peek_copy(&sc5, auth, sizeof sc5)) return SEC_E_UNKNOWN_CREDENTIALS;
            cCreds = sc5.cCreds;
            paCred = sc5.paCred;
            hRootStore = sc5.hRootStore;
            session_lifespan_ms = sc5.dwSessionLifespan;
            flags = sc5.dwFlags;
            is_v5 = true;
            if (sc5.cTlsParameters) {
                size_t tp_bytes = 0;
                if (!sc5.pTlsParameters ||
                    !tt::checked_mul((size_t)sc5.cTlsParameters, sizeof(TlsParams), &tp_bytes) ||
                    !tt_mem_readable(sc5.pTlsParameters, tp_bytes))
                    return SEC_E_UNKNOWN_CREDENTIALS;
                struct UName { USHORT len, cap; const WCHAR *str; };
                static_assert(sizeof(UName) == (TT_64 ? 16 : 8), "UNICODE_STRING ABI");
                DWORD disabled = 0xFFFFFFFFu;
                size_t probe_bytes = 0;
                if ((size_t)sc5.cTlsParameters > parsed_tls_params.max_size() ||
                    !tt::checked_mul((size_t)sc5.cTlsParameters, sizeof(cred_tls_param), &probe_bytes) ||
                    !tt::try_alloc_probe(probe_bytes))
                    return SEC_E_INSUFFICIENT_MEMORY;
                parsed_tls_params.reserve(sc5.cTlsParameters);
                for (DWORD i = 0; i < sc5.cTlsParameters; i++) {
                    TlsParams tp{};
                    if (!tt_peek_copy(&tp, (const uint8_t *)sc5.pTlsParameters + (size_t)i * sizeof(TlsParams), sizeof tp))
                        return SEC_E_UNKNOWN_CREDENTIALS;
                    disabled &= tp.grbitDisabledProtocols;
                    cred_tls_param entry{};
                    entry.disabled_protocols = tp.grbitDisabledProtocols;
                    entry.flags = tp.dwFlags;
                    if (tp.cDisabledCrypto && tp.pDisabledCrypto)
                        read_disabled(tp.pDisabledCrypto, tp.cDisabledCrypto, entry.limits);
                    if (tp.cAlpnIds) {
                        size_t abytes = 0;
                        if (!tp.rgstrAlpnIds ||
                            !tt::checked_mul((size_t)tp.cAlpnIds, sizeof(UName), &abytes) ||
                            !tt_mem_readable(tp.rgstrAlpnIds, abytes))
                            return SEC_E_UNKNOWN_CREDENTIALS;
                        for (DWORD a = 0; a < tp.cAlpnIds; a++) {
                            UName un{};
                            if (!tt_peek_copy(&un, (const uint8_t *)tp.rgstrAlpnIds + (size_t)a * sizeof(UName), sizeof un))
                                return SEC_E_UNKNOWN_CREDENTIALS;
                            if (!un.len || (un.len & 1u) || !un.str) continue;
                            size_t wchars = un.len / 2u;
                            if (wchars > 255u) continue;
                            WCHAR wbuf[256];
                            if (!tt_peek_copy(wbuf, un.str, un.len)) return SEC_E_UNKNOWN_CREDENTIALS;
                            wbuf[wchars] = 0;
                            std::string aid = u8(wbuf);
                            if (aid.empty() || aid.size() > 255u) continue;
                            if (!tt::try_vec_grow(entry.alpn_ids, entry.alpn_ids.size() + 1u))
                                return SEC_E_INSUFFICIENT_MEMORY;
                            entry.alpn_ids.push_back(std::move(aid));
                        }
                    }
                    parsed_tls_params.push_back(std::move(entry));
                }
                /* Win11 24H2 (26100): SSL 3.0, TLS 1.0, TLS 1.1 disabled by default; TLS 1.2 + 1.3 enabled */
                DWORD tls_mask = (use == 3u)
                    ? (SP_PROT_TLS1_2_CLIENT | SP_PROT_TLS1_3_CLIENT | SP_PROT_TLS1_2_SERVER | SP_PROT_TLS1_3_SERVER)
                    : ((use & 1u)
                        ? (SP_PROT_TLS1_2_SERVER | SP_PROT_TLS1_3_SERVER)
                        : (SP_PROT_TLS1_2_CLIENT | SP_PROT_TLS1_3_CLIENT));
                protocols = tls_mask & ~disabled;
                if (!protocols) return SEC_E_ALGORITHM_MISMATCH;
                if (parsed_tls_params.size() == 1 && parsed_tls_params[0].alpn_ids.empty())
                    limits = parsed_tls_params[0].limits;
            }
        } else {
            return SEC_E_UNKNOWN_CREDENTIALS;
        }
    }
    constexpr DWORD ALL_TLS_CLIENT = SP_PROT_SSL3_CLIENT | SP_PROT_TLS1_0_CLIENT | SP_PROT_TLS1_1_CLIENT | SP_PROT_TLS1_2_CLIENT | SP_PROT_TLS1_3_CLIENT;
    constexpr DWORD ALL_TLS_SERVER = SP_PROT_SSL3_SERVER | SP_PROT_TLS1_0_SERVER | SP_PROT_TLS1_1_SERVER | SP_PROT_TLS1_2_SERVER | SP_PROT_TLS1_3_SERVER;
    constexpr DWORD EN_TLS_CLIENT = SP_PROT_TLS1_2_CLIENT | SP_PROT_TLS1_3_CLIENT;
    constexpr DWORD EN_TLS_SERVER = SP_PROT_TLS1_2_SERVER | SP_PROT_TLS1_3_SERVER;
    constexpr DWORD ALL_DTLS_CLIENT = SP_PROT_DTLS_CLIENT | SP_PROT_DTLS1_2_CLIENT;
    constexpr DWORD ALL_DTLS_SERVER = SP_PROT_DTLS_SERVER | SP_PROT_DTLS1_2_SERVER;
    if (protocols) {
        bool has_dtls = (protocols & (ALL_DTLS_CLIENT | ALL_DTLS_SERVER)) != 0;
        bool has_tls = (protocols & (ALL_TLS_CLIENT | ALL_TLS_SERVER | 0x0Fu)) != 0;
        if (has_dtls && has_tls) return SEC_E_ALGORITHM_MISMATCH;
        if ((use & 2u) && !(protocols & (EN_TLS_CLIENT | ALL_DTLS_CLIENT))) return SEC_E_ALGORITHM_MISMATCH;
        if ((use & 1u) && !(protocols & (EN_TLS_SERVER | ALL_DTLS_SERVER))) return SEC_E_ALGORITHM_MISMATCH;
        if (has_tls) protocols &= (use == 3u) ? (EN_TLS_CLIENT | EN_TLS_SERVER) : ((use & 1u) ? EN_TLS_SERVER : EN_TLS_CLIENT);
    }
    X509 *cred_cert = nullptr;
    EVP_PKEY *cred_pkey = nullptr;
    std::vector<X509 *> cred_chain;
    auto free_cred_certs = [&]() {
        X509_free(cred_cert);
        EVP_PKEY_free(cred_pkey);
        for (X509 *ix : cred_chain) X509_free(ix);
        cred_chain.clear();
    };
    if (cCreds) {
        SECURITY_STATUS cst = validate_schannel_certs(cCreds, paCred, &cred_cert, &cred_pkey, &cred_chain);
        if (cst != SEC_E_OK) return cst;
    }
    X509_STORE *root_store = nullptr;
    STACK_OF(X509_NAME) *root_ca_list = nullptr;
    auto free_root_store = [&]() {
        if (root_store) { X509_STORE_free(root_store); root_store = nullptr; }
        if (root_ca_list) { sk_X509_NAME_pop_free(root_ca_list, X509_NAME_free); root_ca_list = nullptr; }
    };
    if (hRootStore) {
        if (!load_hrootstore(hRootStore, (use & 1u) != 0, &root_store, &root_ca_list)) {
            free_cred_certs();
            return SEC_E_UNKNOWN_CREDENTIALS;
        }
    }
    if (!out || !tt_mem_writable(out, sizeof(*out))) { free_root_store(); free_cred_certs(); return SEC_E_INVALID_PARAMETER; }
    sch_cred *c = new (std::nothrow) sch_cred;
    if (!c) { free_root_store(); free_cred_certs(); return SEC_E_INSUFFICIENT_MEMORY; }
    c->cred_use = use & 3u;
    c->is_server = (use & 1u) != 0;
    c->is_dtls = (protocols & (ALL_DTLS_CLIENT | ALL_DTLS_SERVER)) != 0;
    c->enabled_protocols = protocols;
    c->manual = (flags & SCH_CRED_MANUAL_CRED_VALIDATION) != 0;
    c->has_root_store = (root_store != nullptr);
    c->no_reconnect = ((flags & SCH_CRED_DISABLE_RECONNECTS) != 0) || c->has_root_store;
    c->session_lifespan_ms = session_lifespan_ms;
    /* no check with SCH_CRED_REVOCATION_CHECK_CACHE_ONLY or SCH_CRED_CACHE_ONLY_URL_RETRIEVAL: they forbid the download, and what Windows
     * answers without a list in its cache is not recorded (TLSB-3) */
    if ((flags & SCH_REVOCATION) && !(flags & 0xC000)) c->revocation = flags & SCH_REVOCATION_HOW;
    c->min_ver = TLS1_2_VERSION; c->max_ver = is_v5 ? TLS1_3_VERSION : TLS1_2_VERSION;
    c->cert = cred_cert; c->pkey = cred_pkey; c->cert_chain = std::move(cred_chain);
    if (c->is_dtls) {
        int dmin = (protocols & (SP_PROT_DTLS_CLIENT | SP_PROT_DTLS_SERVER)) ? DTLS1_VERSION : DTLS1_2_VERSION;
        int dmax = (protocols & (SP_PROT_DTLS1_2_CLIENT | SP_PROT_DTLS1_2_SERVER)) ? DTLS1_2_VERSION : DTLS1_VERSION;
        c->min_ver = dmin; c->max_ver = dmax;
        if (!c->is_server) {
            if (root_store) {
                c->ssl_ctx = make_dedicated_client_ctx(dmin, dmax, true, root_store);
                if (c->ssl_ctx) root_store = nullptr;
            } else {
                c->ssl_ctx = get_shared_ssl_ctx(dmin, dmax, &c->raw_gen, &c->eff_gen, true);
            }
        } else {
            pthread_once(&ssl_ex_once, init_ssl_ex);
            c->ssl_ctx = SSL_CTX_new(c->cred_use == 3u ? DTLS_method() : DTLS_server_method());
            if (c->ssl_ctx) {
                SSL_CTX_set_min_proto_version(c->ssl_ctx, dmin);
                SSL_CTX_set_max_proto_version(c->ssl_ctx, dmax);
                if (dmin == DTLS1_VERSION) SSL_CTX_set_security_level(c->ssl_ctx, 0);
                SSL_CTX_set_options(c->ssl_ctx, SSL_OP_NO_QUERY_MTU);
                if (c->no_reconnect) {
                    SSL_CTX_set_session_cache_mode(c->ssl_ctx, SSL_SESS_CACHE_OFF);
                    SSL_CTX_set_options(c->ssl_ctx, SSL_OP_NO_TICKET);
                } else if (c->session_lifespan_ms) {
                    uint64_t secs = ((uint64_t)c->session_lifespan_ms + 999u) / 1000u;
                    SSL_CTX_set_timeout(c->ssl_ctx, secs > (uint64_t)LONG_MAX ? LONG_MAX : (long)secs);
                }
                SSL_CTX_set_alpn_select_cb(c->ssl_ctx, alpn_select_cb, nullptr);
                if ((c->cert && SSL_CTX_use_certificate(c->ssl_ctx, c->cert) != 1) ||
                    (c->pkey && SSL_CTX_use_PrivateKey(c->ssl_ctx, c->pkey) != 1)) {
                    free_root_store();
                    cred_destroy(c);
                    return SEC_E_UNKNOWN_CREDENTIALS;
                }
                for (X509 *ix : c->cert_chain) SSL_CTX_add1_chain_cert(c->ssl_ctx, ix);
                if (root_store) {
                    SSL_CTX_set_cert_store(c->ssl_ctx, root_store);
                    root_store = nullptr;
                    if (root_ca_list) {
                        SSL_CTX_set_client_CA_list(c->ssl_ctx, root_ca_list);
                        root_ca_list = nullptr;
                    }
                } else if (c->cred_use & 2u /* SECPKG_CRED_OUTBOUND */) {
                    c->raw_gen = tt_tls_trust_generation();
                    if (X509_STORE *st = (X509_STORE *)tt_tls_get_x509_store(&c->eff_gen))
                        SSL_CTX_set_cert_store(c->ssl_ctx, st);
                }
            }
        }
    } else if (c->is_server) {
        if (protocols) {
            DWORD pbits = protocols << 1;
            int mn = 0, mx = 0;
            if (pbits & SP_PROT_TLS1_0_CLIENT) { if (!mn) mn = TLS1_VERSION; mx = TLS1_VERSION; }
            if (pbits & SP_PROT_TLS1_1_CLIENT) { if (!mn) mn = TLS1_1_VERSION; mx = TLS1_1_VERSION; }
            if (pbits & SP_PROT_TLS1_2_CLIENT) { if (!mn) mn = TLS1_2_VERSION; mx = TLS1_2_VERSION; }
            if (pbits & SP_PROT_TLS1_3_CLIENT) { if (!mn) mn = TLS1_3_VERSION; mx = TLS1_3_VERSION; }
            if (mn) { c->min_ver = mn; c->max_ver = mx; }
        }
        pthread_once(&ssl_ex_once, init_ssl_ex);
        c->ssl_ctx = SSL_CTX_new(c->cred_use == 3u ? TLS_method() : TLS_server_method());
        if (c->ssl_ctx) {
            SSL_CTX_set_min_proto_version(c->ssl_ctx, c->min_ver);
            SSL_CTX_set_max_proto_version(c->ssl_ctx, c->max_ver);
            SSL_CTX_set_security_level(c->ssl_ctx, 0);
            SSL_CTX_set_cipher_list(c->ssl_ctx, "DEFAULT:@SECLEVEL=0");
            SSL_CTX_set_options(c->ssl_ctx, SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_COMPRESSION | SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS);
            if (c->no_reconnect) {
                SSL_CTX_set_session_cache_mode(c->ssl_ctx, SSL_SESS_CACHE_OFF);
                SSL_CTX_set_options(c->ssl_ctx, SSL_OP_NO_TICKET);
            } else if (c->session_lifespan_ms) {
                uint64_t secs = ((uint64_t)c->session_lifespan_ms + 999u) / 1000u;
                SSL_CTX_set_timeout(c->ssl_ctx, secs > (uint64_t)LONG_MAX ? LONG_MAX : (long)secs);
            }
            SSL_CTX_set_alpn_select_cb(c->ssl_ctx, alpn_select_cb, nullptr);
            if ((c->cert && SSL_CTX_use_certificate(c->ssl_ctx, c->cert) != 1) ||
                (c->pkey && SSL_CTX_use_PrivateKey(c->ssl_ctx, c->pkey) != 1)) {
                free_root_store();
                cred_destroy(c);
                return SEC_E_UNKNOWN_CREDENTIALS;
            }
            for (X509 *ix : c->cert_chain) SSL_CTX_add1_chain_cert(c->ssl_ctx, ix);
            if (root_store) {
                SSL_CTX_set_cert_store(c->ssl_ctx, root_store);
                root_store = nullptr;
                if (root_ca_list) {
                    SSL_CTX_set_client_CA_list(c->ssl_ctx, root_ca_list);
                    root_ca_list = nullptr;
                }
            } else if (c->cred_use & 2u /* SECPKG_CRED_OUTBOUND */) {
                if (X509_STORE *st = (X509_STORE *)tt_tls_get_x509_store(&c->eff_gen))
                    SSL_CTX_set_cert_store(c->ssl_ctx, st);
            }
        }
    } else {
        if (protocols) {   /* explicit protocol set */
            int mn = 0, mx = 0;
            if (protocols & SP_PROT_TLS1_0_CLIENT) { if (!mn) mn = TLS1_VERSION; mx = TLS1_VERSION; }
            if (protocols & SP_PROT_TLS1_1_CLIENT) { if (!mn) mn = TLS1_1_VERSION; mx = TLS1_1_VERSION; }
            if (protocols & SP_PROT_TLS1_2_CLIENT) { if (!mn) mn = TLS1_2_VERSION; mx = TLS1_2_VERSION; }
            if (protocols & SP_PROT_TLS1_3_CLIENT) { if (!mn) mn = TLS1_3_VERSION; mx = TLS1_3_VERSION; }
            if (mn) { c->min_ver = mn; c->max_ver = mx; }
        }
        if (root_store) {
            c->ssl_ctx = make_dedicated_client_ctx(c->min_ver, c->max_ver, false, root_store);
            if (c->ssl_ctx) root_store = nullptr;
        } else {
            c->ssl_ctx = get_shared_ssl_ctx(c->min_ver, c->max_ver, &c->raw_gen, &c->eff_gen);
        }
    }
    free_root_store();
    if (!c->ssl_ctx) { cred_destroy(c); return SEC_E_INTERNAL_ERROR; }
    c->tls_params = std::move(parsed_tls_params);
    if (limits.any()) allowed_ciphers(c, limits);
    SecHandle nh{};
    if (!cred_table.insert(c, &nh)) { cred_destroy(c); return SEC_E_INSUFFICIENT_MEMORY; }
    if (!tt_poke_copy(out, &nh, sizeof(nh))) { cred_table.remove(nh); return SEC_E_INVALID_PARAMETER; }
    if (expiry) { int64_t exp = 0x7FFFFFFFFFFFFFFFll; (void)tt_poke_copy(expiry, &exp, sizeof(exp)); }
    TT_TRACE("Schannel: credentials (TLS %x-%x, %s validation)\n", c->min_ver, c->max_ver, c->manual ? "manual" : "automatic");
    return SEC_E_OK;
}

/* Process-local NTLM loopback secret (mirrors Windows NTLMSSP_NEGOTIATE_LOCAL_CALL same-host auth).
 * shortcut: authenticates local loopback handshakes only; remote domain Type 2 challenges return SEC_E_NO_CREDENTIALS. */
static pthread_once_t ntlm_secret_once = PTHREAD_ONCE_INIT;
static uint8_t ntlm_loopback_secret[32] = {};
static bool ntlm_secret_ok = false;
static void init_ntlm_secret() { ntlm_secret_ok = RAND_bytes(ntlm_loopback_secret, sizeof ntlm_loopback_secret) == 1; }

using byte_parts = std::initializer_list<std::pair<const void *, size_t>>;

static std::atomic<EVP_MAC *> g_sch_hmac_mac{nullptr};
static EVP_MAC *sch_hmac_mac()
{
    EVP_MAC *m = g_sch_hmac_mac.load(std::memory_order_acquire);
    if (m) return m;
    m = EVP_MAC_fetch(nullptr, "HMAC", nullptr);
    if (!m) return nullptr;
    EVP_MAC *exp = nullptr;
    if (!g_sch_hmac_mac.compare_exchange_strong(exp, m)) { EVP_MAC_free(m); m = exp; }
    return m;
}
static void sch_drop_mac(sch_ctx *c)
{
    if (c->ntlm_mac_ctx) { EVP_MAC_CTX_free(c->ntlm_mac_ctx); c->ntlm_mac_ctx = nullptr; }
    ERR_clear_error();
}
static void sch_drop_ctr(sch_ctx *c)
{
    if (c->ntlm_ctr_ctx) { EVP_CIPHER_CTX_free(c->ntlm_ctr_ctx); c->ntlm_ctr_ctx = nullptr; }
    c->ntlm_ctr_keyed = false;
    ERR_clear_error();
}
static EVP_MAC_CTX *sch_ctx_mac(sch_ctx *c)
{
    if (c->ntlm_mac_ctx) return c->ntlm_mac_ctx;
    EVP_MAC *m = sch_hmac_mac();
    if (!m) return nullptr;
    c->ntlm_mac_ctx = EVP_MAC_CTX_new(m);
    return c->ntlm_mac_ctx;
}
static EVP_CIPHER_CTX *sch_ctx_aes256_ctr(sch_ctx *c, const uint8_t iv[16])
{
    if (!c->ntlm_ctr_ctx) {
        c->ntlm_ctr_ctx = EVP_CIPHER_CTX_new();
        if (!c->ntlm_ctr_ctx) return nullptr;
        c->ntlm_ctr_keyed = false;
    }
    if (!c->ntlm_ctr_keyed) {
        if (EVP_EncryptInit_ex(c->ntlm_ctr_ctx, EVP_aes_256_ctr(), nullptr, c->sign_key, iv) != 1) {
            sch_drop_ctr(c);
            return nullptr;
        }
        c->ntlm_ctr_keyed = true;
    } else {
        if (EVP_EncryptInit_ex(c->ntlm_ctr_ctx, nullptr, nullptr, nullptr, iv) != 1) {
            sch_drop_ctr(c);
            return nullptr;
        }
    }
    return c->ntlm_ctr_ctx;
}

static EVP_MAC_CTX *hmac_new(const char *md, const uint8_t *key, size_t klen)
{
    EVP_MAC *mac_alg = sch_hmac_mac();
    EVP_MAC_CTX *mctx = mac_alg ? EVP_MAC_CTX_new(mac_alg) : nullptr;
    OSSL_PARAM params[] = { OSSL_PARAM_construct_utf8_string("digest", (char *)md, 0), OSSL_PARAM_construct_end() };
    if (mctx && EVP_MAC_init(mctx, key, klen, params) != 1) { EVP_MAC_CTX_free(mctx); mctx = nullptr; }
    return mctx;
}

static bool hmac_parts_reuse(sch_ctx *c, const char *md, size_t olen, const uint8_t *key, size_t klen, byte_parts parts, uint8_t *out)
{
    EVP_MAC_CTX *mctx = sch_ctx_mac(c);
    if (!mctx) return false;
    OSSL_PARAM params[] = { OSSL_PARAM_construct_utf8_string("digest", (char *)md, 0), OSSL_PARAM_construct_end() };
    bool ok = EVP_MAC_init(mctx, key, klen, params) == 1;
    for (auto &p : parts)
        if (ok && p.second) ok = EVP_MAC_update(mctx, (const unsigned char *)p.first, p.second) == 1;
    size_t mlen = 0;
    if (ok) ok = EVP_MAC_final(mctx, out, &mlen, olen) == 1 && mlen == olen;
    if (!ok) sch_drop_mac(c);
    return ok;
}

/* frees mctx */
static bool hmac_final(EVP_MAC_CTX *mctx, bool ok, uint8_t *out, size_t olen)
{
    size_t mlen = 0;
    if (ok) ok = EVP_MAC_final(mctx, out, &mlen, olen) == 1 && mlen == olen;
    EVP_MAC_CTX_free(mctx);
    return ok;
}

static bool hmac_parts(const char *md, size_t olen, const uint8_t *key, size_t klen, byte_parts parts, uint8_t *out)
{
    EVP_MAC_CTX *mctx = hmac_new(md, key, klen);
    if (!mctx) return false;
    bool ok = true;
    for (auto &p : parts)
        if (ok && p.second) ok = EVP_MAC_update(mctx, (const unsigned char *)p.first, p.second) == 1;
    return hmac_final(mctx, ok, out, olen);
}

bool hmac_sha256_parts(const uint8_t *key, size_t klen, byte_parts parts, uint8_t out[32])
{
    return hmac_parts("SHA256", 32, key, klen, parts, out);
}

static bool hmac_md5_parts(const uint8_t *key, size_t klen, byte_parts parts, uint8_t out[16])
{
    return hmac_parts("MD5", 16, key, klen, parts, out);
}

static bool md5_parts(byte_parts parts, uint8_t out[16])
{
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    bool ok = m && EVP_DigestInit_ex(m, EVP_md5(), nullptr) == 1;
    for (auto &p : parts)
        if (ok && p.second) ok = EVP_DigestUpdate(m, p.first, p.second) == 1;
    unsigned n = 0;
    if (ok) ok = EVP_DigestFinal_ex(m, out, &n) == 1 && n == 16;
    EVP_MD_CTX_free(m);
    return ok;
}

/* ---- [MS-NLMP] NTLMv2 with extended session security and legacy RC4/CRC32 sign/seal ---- */
static void rc4_init_len(nlmp_dir &d, const uint8_t *key, size_t klen)
{
    size_t save_len = klen > sizeof(d.seal_key) ? sizeof(d.seal_key) : klen;
    uint8_t ktmp[16] = {};
    if (save_len) memcpy(ktmp, key, save_len);   /* key may alias d.seal_key on RESET_NEW re-init */
    memcpy(d.seal_key, ktmp, sizeof d.seal_key);
    d.seal_len = (uint8_t)save_len;
    d.pad = 0;
    for (int i = 0; i < 256; i++) d.S[i] = (uint8_t)i;
    for (int i = 0, j = 0; i < 256; i++) {
        j = (j + d.S[i] + ktmp[i % save_len]) & 0xFF;
        std::swap(d.S[i], d.S[j]);
    }
    explicit_bzero(ktmp, sizeof ktmp);
    d.i = d.j = 0;
}

static void rc4_init(nlmp_dir &d, const uint8_t key[16]) { rc4_init_len(d, key, 16); }

static void rc4_run(nlmp_dir &d, uint8_t *p, size_t n)
{
    for (size_t k = 0; k < n; k++) {
        d.i = (uint8_t)(d.i + 1);
        d.j = (uint8_t)(d.j + d.S[d.i]);
        std::swap(d.S[d.i], d.S[d.j]);
        p[k] ^= d.S[(uint8_t)(d.S[d.i] + d.S[d.j])];
    }
}

/* SIGNKEY/SEALKEY ([MS-NLMP] 3.4.5.2-3, 128-bit ESS; or 3.4.5.1 legacy non-ESS) */
static bool nlmp_derive_keys(sch_ctx *c, const uint8_t esk[16], uint32_t neg)
{
    if (!(neg & 0x00080000u /* NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY */)) {
        uint8_t key[16];
        memcpy(key, esk, 16);
        size_t klen = 16;
        if (!(neg & 0x20000000u /* NTLMSSP_NEGOTIATE_128 */)) {
            if (neg & 0x80000000u /* NTLMSSP_NEGOTIATE_56 */) { key[7] = 0xA0; klen = 8; }
            else { key[5] = 0xE5; key[6] = 0x38; key[7] = 0xB0; klen = 8; }
        }
        memset(c->nl_out.sign, 0, sizeof c->nl_out.sign);
        memset(c->nl_in.sign, 0, sizeof c->nl_in.sign);
        rc4_init_len(c->nl_out, key, klen);
        rc4_init_len(c->nl_in, key, klen);
        c->nl_out.seq = c->nl_in.seq = 0;
        explicit_bzero(key, sizeof key);
        return true;
    }
    static const char cs_sign[] = "session key to client-to-server signing key magic constant";
    static const char sc_sign[] = "session key to server-to-client signing key magic constant";
    static const char cs_seal[] = "session key to client-to-server sealing key magic constant";
    static const char sc_seal[] = "session key to server-to-client sealing key magic constant";
    const char *o_sign = c->ntlm_server ? sc_sign : cs_sign;
    const char *i_sign = c->ntlm_server ? cs_sign : sc_sign;
    const char *o_seal = c->ntlm_server ? sc_seal : cs_seal;
    const char *i_seal = c->ntlm_server ? cs_seal : sc_seal;
    size_t o_sign_n = c->ntlm_server ? sizeof sc_sign : sizeof cs_sign;
    size_t i_sign_n = c->ntlm_server ? sizeof cs_sign : sizeof sc_sign;
    size_t o_seal_n = c->ntlm_server ? sizeof sc_seal : sizeof cs_seal;
    size_t i_seal_n = c->ntlm_server ? sizeof cs_seal : sizeof sc_seal;
    uint8_t out_seal[16], in_seal[16];
    bool ok = md5_parts({ { esk, 16 }, { o_sign, o_sign_n } }, c->nl_out.sign) &&
              md5_parts({ { esk, 16 }, { i_sign, i_sign_n } }, c->nl_in.sign) &&
              md5_parts({ { esk, 16 }, { o_seal, o_seal_n } }, out_seal) &&
              md5_parts({ { esk, 16 }, { i_seal, i_seal_n } }, in_seal);
    if (ok) {
        rc4_init(c->nl_out, out_seal);
        rc4_init(c->nl_in, in_seal);
        c->nl_out.seq = c->nl_in.seq = 0;
    }
    explicit_bzero(out_seal, sizeof out_seal);
    explicit_bzero(in_seal, sizeof in_seal);
    return ok;
}

static bool nlmp_crc32(SecBufferDesc *m, uint32_t *out_crc)
{
    uint32_t crc = 0;
    for (ULONG i = 0; i < m->cBuffers; i++) {
        const SecBuffer &b = m->pBuffers[i];
        if (btype(b) != SECBUFFER_DATA || (b.BufferType & 0x80000000u) || !b.cbBuffer) continue;
        if (!b.pvBuffer || !tt_mem_readable(b.pvBuffer, b.cbBuffer)) return false;
        crc = tt_crc32_update(crc, (const uint8_t *)b.pvBuffer, b.cbBuffer);
    }
    *out_crc = crc;
    return true;
}

/* HMAC_MD5(SigningKey, SeqNum || every DATA buffer except SECBUFFER_READONLY ones)[0..7]; READONLY_WITH_CHECKSUM
 * buffers are signed */
static bool nlmp_checksum(sch_ctx *c, const nlmp_dir &d, SecBufferDesc *m, uint8_t cks[8])
{
    EVP_MAC_CTX *mctx = sch_ctx_mac(c);
    if (!mctx) return false;
    char md[] = "MD5";
    OSSL_PARAM params[] = { OSSL_PARAM_construct_utf8_string("digest", md, 0), OSSL_PARAM_construct_end() };
    if (EVP_MAC_init(mctx, d.sign, sizeof d.sign, params) != 1) { sch_drop_mac(c); return false; }
    uint8_t seq[4], mac[16];
    wr_le32(seq, d.seq);
    bool ok = EVP_MAC_update(mctx, seq, 4) == 1;
    for (ULONG i = 0; ok && i < m->cBuffers; i++) {
        const SecBuffer &b = m->pBuffers[i];
        if (btype(b) != SECBUFFER_DATA || (b.BufferType & 0x80000000u) || !b.cbBuffer) continue;
        ok = b.pvBuffer && tt_mem_readable(b.pvBuffer, b.cbBuffer) &&
             EVP_MAC_update(mctx, (const unsigned char *)b.pvBuffer, b.cbBuffer) == 1;
    }
    size_t mlen = 0;
    if (ok) ok = EVP_MAC_final(mctx, mac, &mlen, sizeof mac) == 1 && mlen == sizeof mac;
    if (!ok) sch_drop_mac(c);
    memcpy(cks, mac, 8);
    explicit_bzero(mac, sizeof mac);
    return ok;
}

/* NTLMSSP_MESSAGE_SIGNATURE: Version 1, the checksum (RC4-sealed after a key exchange), SeqNum */
static void nlmp_signature(nlmp_dir &d, bool key_exch, uint8_t cks[8], uint8_t sig[16])
{
    if (key_exch) rc4_run(d, cks, 8);
    wr_le32(sig, 1u);
    memcpy(sig + 4, cks, 8);
    wr_le32(sig + 12, d.seq++);
}

/* RC4 over the writable DATA buffers (READONLY_WITH_CHECKSUM ones are only signed, READONLY ones neither) */
static void nlmp_crypt_data(nlmp_dir &d, SecBufferDesc *m)
{
    for (ULONG i = 0; i < m->cBuffers; i++) {
        SecBuffer &b = m->pBuffers[i];
        if (btype(b) == SECBUFFER_DATA && !(b.BufferType & 0x90000000u)) rc4_run(d, (uint8_t *)b.pvBuffer, b.cbBuffer);
    }
}

/* MakeSignature/VerifySignature/EncryptMessage/DecryptMessage of a real-server context (c->lock held, buffers
 * validated); connection-oriented NTLM numbers the messages itself, the caller's MessageSeqNo is not used */
static SECURITY_STATUS nlmp_sign(sch_ctx *c, SecBufferDesc *m, bool seal, uint8_t sig[16])
{
    if (!(c->ntlm_flags & 0x00080000u /* NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY */)) {
        uint32_t crc = 0;
        if (!nlmp_crc32(m, &crc)) return SEC_E_INVALID_TOKEN;
        if (seal) nlmp_crypt_data(c->nl_out, m);
        wr_le32(sig, 1u);
        wr_le32(sig + 4, 0u /* RandomPad */);
        wr_le32(sig + 8, crc);
        wr_le32(sig + 12, c->nl_out.seq++);
        rc4_run(c->nl_out, sig + 4, 12);
        return SEC_E_OK;
    }
    uint8_t cks[8];
    if (!nlmp_checksum(c, c->nl_out, m, cks)) return SEC_E_INVALID_TOKEN;
    if (seal) nlmp_crypt_data(c->nl_out, m);
    nlmp_signature(c->nl_out, (c->ntlm_flags & 0x40000000u) != 0, cks, sig);
    explicit_bzero(cks, sizeof cks);
    return SEC_E_OK;
}

static SECURITY_STATUS nlmp_verify(sch_ctx *c, SecBufferDesc *m, bool sealed, const uint8_t got[16])
{
    if (!(c->ntlm_flags & 0x00080000u /* NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY */)) {
        if (rd_le32(got) != 1u) return SEC_E_MESSAGE_ALTERED;
        if (sealed) nlmp_crypt_data(c->nl_in, m);
        uint32_t crc = 0;
        if (!nlmp_crc32(m, &crc)) return SEC_E_INVALID_TOKEN;
        uint8_t dec[16];
        memcpy(dec, got, 16);
        rc4_run(c->nl_in, dec + 4, 12);
        uint32_t got_crc = rd_le32(dec + 8);
        uint32_t got_seq = rd_le32(dec + 12);
        explicit_bzero(dec, sizeof dec);
        uint32_t exp_seq = c->nl_in.seq++;
        return (got_crc == crc && got_seq == exp_seq) ? SEC_E_OK : SEC_E_MESSAGE_ALTERED;
    }
    if (sealed) nlmp_crypt_data(c->nl_in, m);
    uint8_t cks[8], sig[16];
    if (!nlmp_checksum(c, c->nl_in, m, cks)) return SEC_E_INVALID_TOKEN;
    nlmp_signature(c->nl_in, (c->ntlm_flags & 0x40000000u) != 0, cks, sig);
    int diff = CRYPTO_memcmp(sig, got, 16);
    explicit_bzero(cks, sizeof cks);
    explicit_bzero(sig, sizeof sig);
    return diff ? SEC_E_MESSAGE_ALTERED : SEC_E_OK;
}

SECURITY_STATUS ntlm_read_in_token(SecBufferDesc *in, std::vector<uint8_t> &tok)
{
    tok.clear();
    SecBufSnap s;
    if (!snap_bufdesc(in, s, false)) return SEC_E_INVALID_TOKEN;
    int ti = snap_find(s, SECBUFFER_TOKEN);
    if (ti < 0) return SEC_E_INVALID_TOKEN;
    const SecBuffer tin = s.bufs[ti];
    if (!tin.pvBuffer || !tin.cbBuffer || !copy_token(&tin, tok))
        return SEC_E_INVALID_TOKEN;
    return SEC_E_OK;
}

SECURITY_STATUS ntlm_write_out_token(SecBufferDesc *out, ULONG req, const void *data, size_t len)
{
    SecBufSnap s;
    if (!snap_bufdesc(out, s, false)) return SEC_E_BUFFER_TOO_SMALL;
    int ti = snap_find(s, SECBUFFER_TOKEN);
    bool was_empty = false;
    if (ti < 0) {
        ti = snap_find(s, SECBUFFER_EMPTY);
        was_empty = (ti >= 0);
    }
    if (ti < 0) return SEC_E_BUFFER_TOO_SMALL;
    SecBuffer *gt = &s.guest[ti];
    if (!tt_mem_writable(gt, sizeof *gt)) return SEC_E_BUFFER_TOO_SMALL;
    if (was_empty && !tt_poke(&gt->BufferType, (ULONG)SECBUFFER_TOKEN)) return SEC_E_BUFFER_TOO_SMALL;
    const SecBuffer tb = s.bufs[ti];
    if (req & ISC_REQ_ALLOCATE_MEMORY) {
        void *p = out_alloc(len);
        if (!p) return SEC_E_INSUFFICIENT_MEMORY;
        memcpy(p, data, len);
        SecBuffer nb = tb;
        nb.BufferType = was_empty ? (ULONG)SECBUFFER_TOKEN : tb.BufferType;
        nb.pvBuffer = p;
        nb.cbBuffer = (ULONG)len;
        if (!tt_poke_copy(gt, &nb, sizeof nb)) {
            ctx_buf_free(p);
            return SEC_E_BUFFER_TOO_SMALL;
        }
        return SEC_E_OK;
    }
    if (tb.cbBuffer < len) return SEC_E_BUFFER_TOO_SMALL;   /* any size short of the token (Win11 26100) */
    if (!tb.pvBuffer || !tt_mem_writable(tb.pvBuffer, len) || !tt_poke_copy(tb.pvBuffer, data, len))
        return SEC_E_INTERNAL_ERROR;
    if (!tt_poke(&gt->cbBuffer, (ULONG)len)) return SEC_E_BUFFER_TOO_SMALL;
    return SEC_E_OK;
}

static ULONG ntlm_client_attr(ULONG req, ULONG flags, bool stage1, bool mutual, bool nego)
{
    ULONG ret = req & (ISC_REQ_ALLOCATE_MEMORY | 0x800 /* CONNECTION */);
    if (stage1) {
        if (nego) return ret | 0x1000 /* INTERMEDIATE_RETURN; nothing of what was asked (Win11 26100, q1440.ntlm.Negotiate.*) */;
        ret |= req & (4 | 8 | 0x10 | 0x10000);
        if (req & 0x10 /* CONFIDENTIALITY */) ret |= 0x10000 /* INTEGRITY */;
        return ret;
    }
    if (nego) ret |= 0x1000;
    if (mutual || nego) ret |= 2u /* ISC_RET_MUTUAL_AUTH */;
    if (flags & 0x10 /* NTLMSSP_NEGOTIATE_SIGN */) ret |= 0x10000 | 8 | 4;
    if (flags & 0x20 /* NTLMSSP_NEGOTIATE_SEAL */) ret |= 0x10 | 0x10000 | 8 | 4;
    return ret;
}

/* Win11 26100 (q1440.ntlm.*): a CHALLENGE reports what the server asked for beside what the client's flags give */
static ULONG ntlm_server_attr(ULONG req, ULONG flags, bool stage1)
{
    ULONG ret = req & ((stage1 ? ISC_REQ_ALLOCATE_MEMORY : 0u) | 0x800 /* CONNECTION */);
    if (stage1) ret |= req & (4 | 8 | 0x10 | 0x20000 /* ASC_REQ_INTEGRITY */);
    if (flags & 0x10 /* NTLMSSP_NEGOTIATE_SIGN */) ret |= (stage1 ? 0u : 0x20000u /* ASC_RET_INTEGRITY */) | 8 | 4;
    if (flags & 0x20 /* NTLMSSP_NEGOTIATE_SEAL */) ret |= 0x10 | (stage1 ? 0u : 0x20000u) | 8 | 4;
    return ret;
}

static std::u16string ntlm_workstation_name()
{
    typedef BOOL (WINAPI *gcn_t)(WCHAR *, DWORD *);
    auto gcn = (gcn_t)SCH_CACHED_BUILTIN("kernel32", "GetComputerNameW");
    WCHAR w[64] = {};
    DWORD n = 64;
    if (gcn && gcn(w, &n) && n > 0 && n < 64) return std::u16string((const char16_t *)w, n);
    return u"TITANIA";
}

/* AUTHENTICATE_MESSAGE with an NTLMv2 response ([MS-NLMP] 3.1.5.1.2, 3.3.2), MsvAvFlags=0x0002 MIC,
 * workstation name, and both ESS and legacy RC4/CRC32 sign/seal support. */
static SECURITY_STATUS ntlm_client_remote(sch_ctx *c, const std::string &eff_target, ULONG req, const uint8_t *tok, size_t tlen, uint32_t our_flags,
                                          SecBufferDesc *out, uint32_t *neg_out)
{
    if (!c->has_ntowf) return SEC_E_UNSUPPORTED_FUNCTION;   /* no password (EX2 packed credentials) */
    uint32_t neg = rd_le32(tok + 20) & (our_flags | 0x00800000u /* NEGOTIATE_TARGET_INFO */);
    if (neg & 0x00080000u /* EXTENDED_SESSIONSECURITY */) neg &= ~0x80u /* LM_KEY */;
    if (neg & 1u /* UNICODE */) neg &= ~2u /* OEM */;   /* [MS-NLMP] 3.1.5.1.2: only one character set */
    /* Windows' default NtlmMinClientSec requires 128-bit keys for signing/sealing (Win11 26100). */
    if ((neg & 0x30u /* SIGN | SEAL */) && !(neg & 0x20000000u /* NTLMSSP_NEGOTIATE_128 */)) {
        if (req & 0x1001Cu /* INTEGRITY, CONFIDENTIALITY, REPLAY, SEQUENCE */) return SEC_E_UNSUPPORTED_FUNCTION;
        neg &= ~0x30u;   /* SIGN is always offered; a program that did not ask for it still signs in to an old server */
    }
    const uint8_t *ti = nullptr;
    size_t tilen = 0;
    if (neg & 0x00800000u) {
        uint32_t off = rd_le32(tok + 44);
        tilen = rd_le16(tok + 40);
        if (off > tlen || tilen > tlen - off) return SEC_E_INVALID_TOKEN;
        ti = tok + off;
    }
    uint64_t now = 0;   /* the server's MsvAvTimestamp, else the current FILETIME */
    bool av_time = false;
    bool has_av_flags = false;
    for (size_t p = 0; ti && p + 4 <= tilen;) {
        uint16_t id = rd_le16(ti + p), len = rd_le16(ti + p + 2);
        if (id == 0 /* MsvAvEOL */ || len > tilen - p - 4) break;
        if (id == 7 /* MsvAvTimestamp */ && len == 8) { memcpy(&now, ti + p + 4, 8); av_time = true; }
        if (id == 6 /* MsvAvFlags */ && len == 4) has_av_flags = true;
        p += 4 + (size_t)len;
    }
    std::vector<uint8_t> neg_msg_copy;
    {
        tt::SysvScopedLock l(c->lock);
        if (!c->ntlm_neg_msg.empty()) {
            if (!tt::try_vec_grow(neg_msg_copy, c->ntlm_neg_msg.size())) return SEC_E_INSUFFICIENT_MEMORY;
            neg_msg_copy = c->ntlm_neg_msg;
        }
    }
    /* Emit MsvAvFlags=0x0002 + 16-byte MIC when an SPN target is specified, server already sent MsvAvFlags,
     * or server omitted TargetInfo; preserve verbatim TargetInfo layout when anonymous-target caller omits SPN. */
    bool compute_mic = !neg_msg_copy.empty() && (!eff_target.empty() || has_av_flags || !ti || tilen == 0);
    std::vector<uint8_t> ti_mod;
    if (compute_mic) {
        for (size_t p = 0; ti && p + 4 <= tilen;) {
            uint16_t id = rd_le16(ti + p), len = rd_le16(ti + p + 2);
            if (id == 0 /* MsvAvEOL */ || len > tilen - p - 4) break;
            uint8_t pair_hdr[4];
            wr_le16(pair_hdr, id); wr_le16(pair_hdr + 2, len);
            ti_mod.insert(ti_mod.end(), pair_hdr, pair_hdr + 4);
            if (id == 6 && len == 4) {
                uint32_t fl = rd_le32(ti + p + 4) | 0x00000002u; /* MsvAvFlags: MIC present */
                uint8_t flb[4]; wr_le32(flb, fl);
                ti_mod.insert(ti_mod.end(), flb, flb + 4);
            } else {
                ti_mod.insert(ti_mod.end(), ti + p + 4, ti + p + 4 + len);
            }
            p += 4 + (size_t)len;
        }
        if (!has_av_flags) {
            uint8_t avf[8];
            wr_le16(avf, 6u /* MsvAvFlags */); wr_le16(avf + 2, 4u); wr_le32(avf + 4, 0x00000002u);
            ti_mod.insert(ti_mod.end(), avf, avf + 8);
        }
        uint8_t eol[4] = {};
        ti_mod.insert(ti_mod.end(), eol, eol + 4);
    } else if (ti && tilen) {
        ti_mod.assign(ti, ti + tilen);
    }
    if (!av_time) now = tt_now_ft100();
    /* NtChallengeResponse = NTProofStr || temp, temp = 1, 1, Z(6), Time, ClientChallenge, Z(4), ServerName, Z(4) */
    std::vector<uint8_t> nt(16 + 28 + ti_mod.size() + 4, 0);
    uint8_t *temp = nt.data() + 16, cc[8], lm[24] = {}, sbk[16], esk[16], enc_key[16];
    temp[0] = temp[1] = 1;
    memcpy(temp + 8, &now, 8);
    if (RAND_bytes(cc, sizeof cc) != 1) return SEC_E_INTERNAL_ERROR;
    memcpy(temp + 16, cc, 8);
    if (!ti_mod.empty()) memcpy(temp + 28, ti_mod.data(), ti_mod.size());
    bool ok = hmac_md5_parts(c->ntowf2, 16, { { tok + 24, 8 }, { temp, nt.size() - 16 } }, nt.data()) &&
              hmac_md5_parts(c->ntowf2, 16, { { nt.data(), 16 } }, sbk);   /* SessionBaseKey = KeyExchangeKey */
    /* LMv2 only without a server timestamp ([MS-NLMP] 3.1.5.1.2: Z(24) otherwise) */
    if (ok && !av_time) {
        ok = hmac_md5_parts(c->ntowf2, 16, { { tok + 24, 8 }, { cc, 8 } }, lm);
        memcpy(lm + 16, cc, 8);
    }
    if (ok && (neg & 0x40000000u /* KEY_EXCH */)) {
        ok = RAND_bytes(esk, sizeof esk) == 1;
        nlmp_dir k;
        rc4_init(k, sbk);
        memcpy(enc_key, esk, 16);
        rc4_run(k, enc_key, 16);
        explicit_bzero(&k, sizeof k);
    } else {
        memcpy(esk, sbk, 16);
    }
    explicit_bzero(sbk, sizeof sbk);
    if (!ok) { explicit_bzero(esk, sizeof esk); return SEC_E_INTERNAL_ERROR; }

    bool uni = neg & 1u /* NEGOTIATE_UNICODE */;
    auto enc = [uni](const std::u16string &str) {
        std::vector<uint8_t> v;
        for (char16_t ch : str) {
            if (uni) { v.push_back((uint8_t)ch); v.push_back((uint8_t)(ch >> 8)); }
            else v.push_back(ch < 0x80 ? (uint8_t)ch : (uint8_t)'?');
        }
        return v;
    };
    std::vector<uint8_t> dom = enc(c->nt_domain), usr = enc(c->nt_user), ws = enc(ntlm_workstation_name());
    /* 88-byte AUTHENTICATE_MESSAGE header includes the 16-byte MIC field at offset 72..87 */
    std::vector<uint8_t> m(compute_mic ? 88 : 72, 0);
    memcpy(m.data(), "NTLMSSP\0", 8);
    wr_le32(&m[8], 3u);
    auto field = [&m](size_t at, const uint8_t *p, size_t n) {
        if (n > 0xFFFF) return false;
        wr_le16(&m[at], (uint16_t)n); wr_le16(&m[at + 2], (uint16_t)n); wr_le32(&m[at + 4], (uint32_t)m.size());
        if (n) m.insert(m.end(), p, p + n);
        return true;
    };
    ok = field(12, lm, sizeof lm) && field(20, nt.data(), nt.size()) && field(28, dom.data(), dom.size()) &&
         field(36, usr.data(), usr.size()) && field(44, ws.data(), ws.size()) &&
         field(52, enc_key, (neg & 0x40000000u) ? 16 : 0);
    wr_le32(&m[60], neg);
    const uint8_t ver[8] = { TT_WIN_MAJOR, TT_WIN_MINOR, TT_WIN_BUILD & 0xFF, TT_WIN_BUILD >> 8, 0, 0, 0, 15 };
    memcpy(&m[64], ver, 8);
    if (ok && compute_mic) {
        uint8_t mic[16] = {};
        ok = hmac_md5_parts(esk, 16, { { neg_msg_copy.data(), neg_msg_copy.size() }, { tok, tlen }, { m.data(), m.size() } }, mic);
        if (ok) memcpy(&m[72], mic, 16);
        explicit_bzero(mic, sizeof mic);
    }
    SECURITY_STATUS st = ok ? ntlm_write_out_token(out, req, m.data(), m.size()) : SEC_E_INVALID_TOKEN;
    if (st == SEC_E_OK) {
        tt::SysvScopedLock l(c->lock);
        if (c->ntlm_server || c->ntlm_stage != 1) st = SEC_E_INVALID_HANDLE;
        else if (!nlmp_derive_keys(c, esk, neg)) st = SEC_E_INTERNAL_ERROR;
        else {
            memset(c->sign_key, 0, sizeof c->sign_key);
            memcpy(c->sign_key, esk, 16);   /* SECPKG_ATTR_SESSION_KEY: the exported session key */
            c->ntlm_flags = neg;
            c->ntlm_remote = true;
            c->ntlm_stage = 2;
            c->done = true;
        }
    }
    explicit_bzero(esk, sizeof esk);
    *neg_out = neg;
    return st;
}

SECURITY_STATUS ntlm_client_init(sch_cred *cr, ctx_ref &c, SecHandle *ctx, const std::string &target, ULONG req, SecBufferDesc *in, SecHandle *newctx, SecBufferDesc *out, ULONG *attr)
{
    if (!c) {
        if (ctx) return SEC_E_INVALID_HANDLE;
        if (!cr || !(cr->cred_use & 2u /* SECPKG_CRED_OUTBOUND */)) return SEC_E_NO_CREDENTIALS;
        if (!newctx || !tt_mem_writable(newctx, sizeof *newctx)) return SEC_E_INVALID_TOKEN;
        struct { char sig[8]; ULONG type, flags, domain[2], workstation[2]; uint8_t version[8]; } m =
            { { 'N', 'T', 'L', 'M', 'S', 'S', 'P', 0 }, 1, 0xE2088297u /* SIGN and LM_KEY always (Win11 26100) */, {}, {}, { TT_WIN_MAJOR, TT_WIN_MINOR, TT_WIN_BUILD & 0xFF, TT_WIN_BUILD >> 8, 0, 0, 0, 15 /* NTLMSSP_REVISION_W2K3 */ } };
        static_assert(sizeof m == 40);
        if (req & 0x10 /* CONFIDENTIALITY */) m.flags |= 0x20;   /* SEAL */
        sch_ctx *nc = new (std::nothrow) sch_ctx;
        if (!nc) return SEC_E_INSUFFICIENT_MEMORY;
        SECURITY_STATUS st = ntlm_write_out_token(out, req, &m, sizeof m);
        if (st != SEC_E_OK) { ctx_unref(nc); return st; }
        nc->ntlm = true;
        nc->target = target;
        nc->ntlm_mutual = (req & 2u /* ISC_REQ_MUTUAL_AUTH */) != 0;
        nc->has_auth_id = cr->has_auth_id;
        nc->nego = cr->nego;
        if (cr->has_nt_hash) {
            /* NTOWFv2 = HMAC_MD5(NT hash, UNICODE(Uppercase(User)) || UNICODE(UserDom)) */
            std::u16string up = cr->nt_user;
            for (char16_t &ch : up) ch = (char16_t)tt_upcase16_hot((WCHAR)ch);
            nc->nt_user = cr->nt_user;
            nc->nt_domain = cr->nt_domain;
            nc->has_ntowf = hmac_md5_parts(cr->nt_hash, sizeof cr->nt_hash,
                                           { { up.data(), up.size() * sizeof(char16_t) },
                                             { cr->nt_domain.data(), cr->nt_domain.size() * sizeof(char16_t) } }, nc->ntowf2);
        }
        nc->ntlm_stage = 1;
        nc->ntlm_flags = m.flags;
        nc->ntlm_neg_msg.assign((const uint8_t *)&m, (const uint8_t *)&m + sizeof m);
        SecHandle nh{};
        if (!ctx_table.insert(nc, &nh)) { ctx_destroy(nc); return SEC_E_INSUFFICIENT_MEMORY; }
        if (!tt_poke_copy(newctx, &nh, sizeof nh)) { ctx_table.remove(nh); return SEC_E_INVALID_TOKEN; }
        if (attr) (void)tt_poke(attr, ntlm_client_attr(req, m.flags, true, nc->ntlm_mutual, nc->nego));
        return SEC_I_CONTINUE_NEEDED;
    }
    uint32_t ntlm_flags = 0;
    bool has_auth_id = false, ntlm_mutual = false;
    std::string eff_target;
    {
        tt::SysvScopedLock l(c->lock);
        if (c->ntlm_server || c->ntlm_stage != 1) return SEC_E_INVALID_HANDLE;
        ntlm_flags = c->ntlm_flags;
        has_auth_id = c->has_auth_id;
        ntlm_mutual = c->ntlm_mutual;
        if (!target.empty()) {
            if (!tt::try_str_reserve(c->target, target.size())) return SEC_E_INSUFFICIENT_MEMORY;
            c->target = target;
        }
        if (!c->target.empty()) {
            if (!tt::try_str_reserve(eff_target, c->target.size())) return SEC_E_INSUFFICIENT_MEMORY;
            eff_target = c->target;
        }
    }
    std::vector<uint8_t> tok_buf;
    SECURITY_STATUS st = ntlm_read_in_token(in, tok_buf);
    if (st != SEC_E_OK) return st;
    const uint8_t *tok = tok_buf.data(); size_t tlen = tok_buf.size();
    if (tlen < 48 || memcmp(tok, "NTLMSSP\0", 8) != 0 || rd_le32(tok + 8) != 2u) return SEC_E_INVALID_TOKEN;
    if ((rd_le32(tok + 20) & 0x02000000u /* NTLMSSP_NEGOTIATE_VERSION */) && tlen < 56) return SEC_E_INVALID_TOKEN;
    pthread_once(&ntlm_secret_once, init_ntlm_secret);
    if (!ntlm_secret_ok) return SEC_E_INTERNAL_ERROR;
    uint8_t tag[32] = {};
    if (!hmac_sha256_parts(ntlm_loopback_secret, sizeof ntlm_loopback_secret, { { "NTLM-L2", 7 }, { tok + 24, 8 } }, tag))
        return SEC_E_INTERNAL_ERROR;
    int match = CRYPTO_memcmp(tag, tok + 32, 8);
    explicit_bzero(tag, sizeof tag);
    /* a challenge from a real server: an NTLMv2 response from the caller's explicit credentials; without them
       fail honestly so the caller falls back to another scheme (bug: an anonymous dummy AUTHENTICATE came back
       with SEC_E_OK, and HTTP clients looped on the server's next 401/407) */
    if (match != 0) {
        if (!has_auth_id) return SEC_E_NO_CREDENTIALS;
        uint32_t neg = 0;
        st = ntlm_client_remote(c.get(), eff_target, req, tok, tlen, ntlm_flags, out, &neg);
        if (st != SEC_E_OK) return st;
        if (newctx && newctx != ctx) (void)tt_poke_copy(newctx, &c->handle, sizeof c->handle);
        if (attr) (void)tt_poke(attr, ntlm_client_attr(req, neg, false, ntlm_mutual, c->nego));
        return SEC_E_OK;
    }

    uint32_t neg_flags = ntlm_flags | 0x02004000u;
    uint8_t client_nonce[16] = {}, sess_key[32] = {}, proof[32] = {};
    if (RAND_bytes(client_nonce, sizeof client_nonce) != 1 ||
        !hmac_sha256_parts(ntlm_loopback_secret, sizeof ntlm_loopback_secret,
                           { { "NTLM-KEY", 8 }, { tok + 24, 8 }, { client_nonce, sizeof client_nonce } }, sess_key) ||
        !hmac_sha256_parts(sess_key, sizeof sess_key,
                           { { "NTLM-L3", 7 }, { tok + 24, 8 }, { client_nonce, sizeof client_nonce } }, proof)) {
        explicit_bzero(sess_key, sizeof sess_key);
        explicit_bzero(proof, sizeof proof);
        return SEC_E_INTERNAL_ERROR;
    }
    /* NTLM Type 3 AUTHENTICATE_MESSAGE ([MS-NLMP] 2.2.1.3): 72-byte header + 16-byte proof + 16-byte client_nonce */
    uint8_t msg3[104] = {};
    memcpy(msg3, "NTLMSSP\0", 8);
    wr_le32(msg3 + 8, 3u);
    wr_le32(msg3 + 16, 72u);                  /* LmChallengeResponse offset */
    wr_le16(msg3 + 20, 16u); wr_le16(msg3 + 22, 16u); wr_le32(msg3 + 24, 72u); /* NtChallengeResponse */
    wr_le32(msg3 + 32, 88u); wr_le32(msg3 + 40, 88u); wr_le32(msg3 + 48, 88u); /* Domain/User/Workstation */
    wr_le16(msg3 + 52, 16u); wr_le16(msg3 + 54, 16u); wr_le32(msg3 + 56, 88u); /* EncryptedRandomSessionKey */
    wr_le32(msg3 + 60, neg_flags);
    uint8_t ver[8] = { TT_WIN_MAJOR, TT_WIN_MINOR, TT_WIN_BUILD & 0xFF, TT_WIN_BUILD >> 8, 0, 0, 0, 15 };
    memcpy(msg3 + 64, ver, 8);
    memcpy(msg3 + 72, proof, 16);
    memcpy(msg3 + 88, client_nonce, 16);
    explicit_bzero(proof, sizeof proof);

    st = ntlm_write_out_token(out, req, msg3, sizeof msg3);
    if (st != SEC_E_OK) { explicit_bzero(sess_key, sizeof sess_key); return st; }
    {
        tt::SysvScopedLock l(c->lock);
        if (c->ntlm_server || c->ntlm_stage != 1) { explicit_bzero(sess_key, sizeof sess_key); return SEC_E_INVALID_HANDLE; }
        memcpy(c->sign_key, sess_key, sizeof c->sign_key);
        c->ntlm_flags = neg_flags;
        c->ntlm_stage = 2;
        c->done = true;
    }
    explicit_bzero(sess_key, sizeof sess_key);
    if (newctx && newctx != ctx) (void)tt_poke_copy(newctx, &c->handle, sizeof c->handle);
    if (attr) (void)tt_poke(attr, ntlm_client_attr(req, neg_flags, false, ntlm_mutual, c->nego));
    return SEC_E_OK;
}

static SECURITY_STATUS tls_server_accept(sch_cred *cr, SecHandle *cred_h, ctx_ref &c, SecHandle *ctx, SecBufferDesc *in, ULONG req, SecHandle *newctx, SecBufferDesc *out, ULONG *attr)
{
    bool is_new = !c;
    SecBufSnap in_s;
    bool has_in = snap_bufdesc(in, in_s, false);
    int tin_i = has_in ? snap_find(in_s, SECBUFFER_TOKEN) : -1;
    const SecBuffer *tin = tin_i >= 0 ? &in_s.bufs[tin_i] : nullptr;
    std::vector<uint8_t> tok;
    bool tok_ok = copy_token(tin, tok);
    if (is_new) {
        if (!cr || !cr->ssl_ctx) return SEC_E_INVALID_HANDLE;
        if (!(cr->cred_use & 1u /* SECPKG_CRED_INBOUND */)) return SEC_E_NO_CREDENTIALS;
        if (!newctx) return SEC_E_INVALID_HANDLE;
        if (!tt_mem_writable(newctx, sizeof *newctx)) return SEC_E_INVALID_PARAMETER;
        if (!tin || !tin->cbBuffer) return SEC_E_INCOMPLETE_MESSAGE;
        if (!tok_ok) return SEC_E_INVALID_TOKEN;
        if (!cr->is_dtls) {
            size_t need = 0;
            if (!complete_records(tok.data(), tok.size(), &need)) {
                if (int ei = snap_find(in_s, SECBUFFER_EMPTY); ei >= 0) put_buf(&in_s.guest[ei], SECBUFFER_MISSING, need);
                return SEC_E_INCOMPLETE_MESSAGE;
            }
        }
        sch_ctx *nc = new (std::nothrow) sch_ctx;
        if (!nc) return SEC_E_INSUFFICIENT_MEMORY;
        nc->min_ver = cr->min_ver; nc->max_ver = cr->max_ver;
        nc->is_dtls = cr->is_dtls;
        nc->manual = true;
        nc->cred_h = cr->handle;
        nc->session_lifespan_ms = cr->session_lifespan_ms;
        if (RAND_bytes(nc->sign_key, sizeof nc->sign_key) != 1) {
            explicit_bzero(nc->sign_key, sizeof nc->sign_key);
            delete nc;
            return SEC_E_INTERNAL_ERROR;
        }
        nc->ssl = SSL_new(cr->ssl_ctx);
        nc->rb = BIO_new(BIO_s_mem()); nc->wb = BIO_new(BIO_s_mem());
        if (!nc->ssl || !nc->rb || !nc->wb) {
            if (nc->ssl) SSL_free(nc->ssl);
            BIO_free(nc->rb); BIO_free(nc->wb);
            explicit_bzero(nc->sign_key, sizeof nc->sign_key);
            delete nc;
            return SEC_E_INTERNAL_ERROR;
        }
        SSL_set_bio(nc->ssl, nc->rb, nc->wb);
        SSL_set_accept_state(nc->ssl);
        use_ciphers(nc->ssl, cr);
        {
            X509 *xc = nullptr; EVP_PKEY *pk = nullptr;
            std::vector<X509 *> chain;
            if (!cred_take_cert(cr, &xc, &pk, &chain)) {
                SSL_free(nc->ssl);
                explicit_bzero(nc->sign_key, sizeof nc->sign_key);
                delete nc;
                return SEC_E_INSUFFICIENT_MEMORY;
            }
            if (xc && pk) {
                bool cok = (SSL_use_certificate(nc->ssl, xc) == 1 && SSL_use_PrivateKey(nc->ssl, pk) == 1);
                if (cok) {
                    for (X509 *ix : chain) SSL_add1_chain_cert(nc->ssl, ix);
                }
                X509_free(xc); EVP_PKEY_free(pk);
                for (X509 *ix : chain) X509_free(ix);
                if (!cok) {
                    SSL_free(nc->ssl);
                    explicit_bzero(nc->sign_key, sizeof nc->sign_key);
                    delete nc;
                    return SEC_E_UNKNOWN_CREDENTIALS;
                }
            } else {
                for (X509 *ix : chain) X509_free(ix);
            }
        }
        if (nc->is_dtls) SSL_set_mtu(nc->ssl, 1200);
        if (req & 0x2u /* ASC_REQ_MUTUAL_AUTH */)
            SSL_set_verify(nc->ssl, SSL_VERIFY_PEER, [](int, X509_STORE_CTX *) { return 1; });
        if (ssl_ex_idx >= 0) SSL_set_ex_data(nc->ssl, ssl_ex_idx, nc);
        nc->tls_params = cr->tls_params;
        extract_alpn_list(in, &nc->alpn_protos);
        SecHandle nh{};
        if (!ctx_table.insert(nc, &nh, 2)) { ctx_destroy(nc); return SEC_E_INSUFFICIENT_MEMORY; }
        if (!tt_poke_copy(newctx, &nh, sizeof nh)) { ctx_table.remove(nh); ctx_unref(nc); return SEC_E_INVALID_PARAMETER; }
        c = ctx_ref(nc);
    } else if (newctx && newctx != ctx) {
        if (!tt_poke_copy(newctx, &c->handle, sizeof c->handle)) return SEC_E_INVALID_PARAMETER;
    }
    CtxLock l(c.get());
    size_t extra = 0;
    SECURITY_STATUS st = SEC_E_OK;
    if (c->pending_out) {
        st = c->pending_st;
        extra = c->pending_extra;
    } else if (c->alert_pending && c->done) {   /* (bug: a server had no close_notify to send) */
        /* Win11 26100 q1440.late.AcceptSecurityContext.close_notify.*: server requires its original open credential handle */
        cred_ref chk = get_cred(cred_h);
        if (!chk || chk->handle.dwLower != c->cred_h.dwLower || chk->handle.dwUpper != c->cred_h.dwUpper) {
            SecBufSnap os;
            if (snap_bufdesc(out, os, false)) {
                int ti = snap_find(os, SECBUFFER_TOKEN);
                if (ti < 0) ti = snap_find(os, SECBUFFER_EMPTY);
                if (ti >= 0) tt_poke(&os.guest[ti].cbBuffer, (ULONG)0);
            }
            return SEC_E_INVALID_HANDLE;
        }
        if (tin) extra = tin->cbBuffer;
        queue_alert(c.get());
    } else if (c->done && !c->is_dtls && !SSL_in_init(c->ssl) && !BIO_ctrl_pending(c->wb) && (!tin || !tin->cbBuffer)) {
        /* the program asks for a new handshake (Win11 26100, q1440.sspi_reneg.*, feed.*.nothing), it does not fetch the answer to
         * a KeyUpdate (DecryptMessage said SEC_I_RENEGOTIATE) */
        if (SSL_version(c->ssl) == TLS1_3_VERSION) st = c->closed ? SEC_E_OK : SEC_I_NO_RENEGOTIATION;   /* (closed: not recorded) */
        else if (c->closed) return SEC_E_INCOMPLETE_MESSAGE;
        else {
            if (req & 0x2u /* ASC_REQ_MUTUAL_AUTH */) {
                SSL_set_verify(c->ssl, SSL_VERIFY_PEER, [](int, X509_STORE_CTX *) { return 1; });
                SSL_set_options(c->ssl, SSL_OP_NO_SESSION_RESUMPTION_ON_RENEGOTIATION);   /* a resumed session asks for no certificate */
            }
            __atomic_store_n(&c->ready_fast, false, __ATOMIC_RELEASE);
            if (!renegotiate(c->ssl, SSL_renegotiate) || SSL_do_handshake(c->ssl) != 1) return SEC_E_INTERNAL_ERROR;   /* the HelloRequest */
        }
    } else {
        size_t used = 0;
        bool peek_err = false;
        if (tin && tin->cbBuffer) {
            if (!tok_ok) return SEC_E_INVALID_TOKEN;
            /* a ClientHello on a finished TLS <= 1.2 connection (either answering our HelloRequest or client-initiated
             * renegotiation, SCN-1): only reading begins the handshake. Anything else goes back whole so DecryptMessage sees it. */
            const bool unasked = c->done && !c->closed && !c->is_dtls && !SSL_in_init(c->ssl) &&
                                 SSL_version(c->ssl) <= TLS1_2_VERSION && !SSL_renegotiate_pending(c->ssl) && tok[0] == 0x16;
            const bool answer = unasked || (c->done && !c->is_dtls && !SSL_in_init(c->ssl) && SSL_renegotiate_pending(c->ssl) && tok[0] == 0x16);
            if (c->is_dtls) {
                BIO_write(c->rb, tok.data(), (int)tok.size());
            } else {
                size_t need = 0;
                used = complete_records(tok.data(), tok.size(), &need);
                if (!used) {
                    if (int ei = snap_find(in_s, SECBUFFER_EMPTY); ei >= 0) put_buf(&in_s.guest[ei], SECBUFFER_MISSING, need);
                    return SEC_E_INCOMPLETE_MESSAGE;
                }
                if (answer) used = first_record(tok.data(), tok.size(), &need);
                BIO_write(c->rb, tok.data(), (int)used);
                extra = tok.size() - used;
                char b;
                ERR_clear_error();
                if (answer) {
                    __atomic_store_n(&c->ready_fast, false, __ATOMIC_RELEASE);
                    if (unasked && (req & 0x2u /* ASC_REQ_MUTUAL_AUTH */)) {
                        SSL_set_verify(c->ssl, SSL_VERIFY_PEER, [](int, X509_STORE_CTX *) { return 1; });
                        SSL_set_options(c->ssl, SSL_OP_NO_SESSION_RESUMPTION_ON_RENEGOTIATION);
                    }
                    if (unasked) {
                        SSL_clear_options(c->ssl, SSL_OP_NO_RENEGOTIATION);
                        SSL_set_options(c->ssl, SSL_OP_ALLOW_CLIENT_RENEGOTIATION);
                    }
                    int pr = SSL_peek(c->ssl, &b, 1);
                    if (unasked) {
                        SSL_clear_options(c->ssl, SSL_OP_ALLOW_CLIENT_RENEGOTIATION);
                        SSL_set_options(c->ssl, SSL_OP_NO_RENEGOTIATION);
                    }
                    if (pr <= 0) {
                        int pe = SSL_get_error(c->ssl, pr);
                        if (pe != SSL_ERROR_WANT_READ && pe != SSL_ERROR_WANT_WRITE) peek_err = true;
                    }
                }
            }
        }
        if (peek_err) {
            st = SEC_E_ILLEGAL_MESSAGE;
        } else {
            ERR_clear_error();
            int r = SSL_do_handshake(c->ssl);
            if (r == 1) {
                c->done = true;
                keep_overhead(c.get());
                if (!c->is_dtls) {
                    size_t rem = BIO_ctrl_pending(c->rb);
                    if (rem > 0 && rem <= used) {
                        BIO_reset(c->rb);
                        extra += rem;
                    }
                }
                uint8_t exported[32] = {};
                if (SSL_export_keying_material(c->ssl, exported, sizeof exported, "EXPORTER-titania-sspi-sig", 25, nullptr, 0, 0) == 1)
                    memcpy(c->sign_key, exported, sizeof c->sign_key);
                explicit_bzero(exported, sizeof exported);
            } else {
                int e = SSL_get_error(c->ssl, r);
                st = (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) ? SEC_I_CONTINUE_NEEDED : SEC_E_ILLEGAL_MESSAGE;
            }
        }
    }
    std::vector<uint8_t> flight;
    if (!peek_out(c->wb, flight)) {
        c->pending_out = true; c->pending_st = st; c->pending_extra = extra;
        return SEC_E_INSUFFICIENT_MEMORY;
    }
    size_t pending = flight.size();
    SecBufSnap out_s;
    bool has_out = snap_bufdesc(out, out_s, false);
    int tout_i = has_out ? snap_find(out_s, SECBUFFER_TOKEN) : -1;
    bool tout_was_empty = false;
    if (tout_i < 0 && has_out) {
        tout_i = snap_find(out_s, SECBUFFER_EMPTY);
        tout_was_empty = tout_i >= 0;
    }
    if (tout_i >= 0) {
        SecBuffer *gtout = &out_s.guest[tout_i];
        if (!tt_mem_writable(gtout, sizeof *gtout)) {
            c->pending_out = true; c->pending_st = st; c->pending_extra = extra;
            return SEC_E_INVALID_TOKEN;
        }
        if (tout_was_empty) tt_poke(&gtout->BufferType, (ULONG)SECBUFFER_TOKEN);
        const SecBuffer st_out = out_s.bufs[tout_i];
        if (req & ISC_REQ_ALLOCATE_MEMORY) {
            if (pending) {
                void *apv = out_alloc(pending);
                if (!apv) {
                    c->pending_out = true; c->pending_st = st; c->pending_extra = extra;
                    return SEC_E_INSUFFICIENT_MEMORY;
                }
                memcpy(apv, flight.data(), pending);
                if (!tt_poke(&gtout->pvBuffer, apv)) {
                    ctx_buf_free(apv);
                    c->pending_out = true; c->pending_st = st; c->pending_extra = extra;
                    return SEC_E_INVALID_TOKEN;
                }
                BIO_reset(c->wb);
            } else tt_poke(&gtout->pvBuffer, (void *)nullptr);
            tt_poke(&gtout->cbBuffer, (ULONG)pending);
        } else if (pending > st_out.cbBuffer) {
            c->pending_out = true; c->pending_st = st; c->pending_extra = extra;
            tt_poke(&gtout->cbBuffer, (ULONG)pending);
            return SEC_E_INSUFFICIENT_MEMORY;
        } else if (pending && (!st_out.pvBuffer || !tt_mem_writable(st_out.pvBuffer, pending) ||
                               !tt_poke_copy(st_out.pvBuffer, flight.data(), pending))) {
            c->pending_out = true; c->pending_st = st; c->pending_extra = extra;
            return SEC_E_INVALID_TOKEN;
        } else {
            if (pending) BIO_reset(c->wb);
            tt_poke(&gtout->cbBuffer, (ULONG)pending);
        }
    }
    if (BIO_ctrl_pending(c->wb) == 0) {
        c->pending_out = false; c->pending_st = SEC_E_OK; c->pending_extra = 0;
    } else {
        c->pending_out = true; c->pending_st = st; c->pending_extra = extra;
    }
    if (extra && has_in) {
        if (int ei = snap_find(in_s, SECBUFFER_EMPTY); ei >= 0) put_buf(&in_s.guest[ei], SECBUFFER_EXTRA, extra);
    }
    if (attr) tt_poke(attr, (ULONG)((req & 0x0009C5FDu /* never MUTUAL_AUTH (Win11 26100, q1440.mutual.*) */) | 0x10000u /* ASC_RET_STREAM */ | (c->is_dtls ? 0x00000400u /* ASC_RET_DATAGRAM */ : 0u)));
    return st;
}

WINAPI SECURITY_STATUS ntlm_server_accept(SecHandle *cred, SecHandle *ctx, SecBufferDesc *in, ULONG req, SecHandle *newctx, SecBufferDesc *out, ULONG *attr, int64_t *expiry)
{
    if (expiry) { int64_t exp = 0x7FFFFFFFFFFFFFFFll; (void)tt_poke_copy(expiry, &exp, sizeof exp); }
    ctx_ref c = get_ctx(ctx);
    if (!c) {
        if (ctx) return SEC_E_INVALID_HANDLE;
        cred_ref cr = get_cred(cred);
        if (!cr) return SEC_E_INVALID_HANDLE;
        if (!cr->ntlm) return tls_server_accept(cr.get(), cred, c, ctx, in, req, newctx, out, attr);
        if (!(cr->cred_use & 1u /* SECPKG_CRED_INBOUND */)) return SEC_E_NO_CREDENTIALS;
        if (!newctx || !tt_mem_writable(newctx, sizeof *newctx)) return SEC_E_INVALID_TOKEN;
        std::vector<uint8_t> tok_buf;
        SECURITY_STATUS st = ntlm_read_in_token(in, tok_buf);
        if (st != SEC_E_OK) return st;
        const uint8_t *tok = tok_buf.data(); size_t tlen = tok_buf.size();
        if (tlen < 32 || memcmp(tok, "NTLMSSP\0", 8) != 0 || rd_le32(tok + 8) != 1u) return SEC_E_INVALID_TOKEN;
        uint32_t t1_flags = rd_le32(tok + 12);
        /* [MS-NLMP] 2.2.1.1: VERSION flag requires 8-byte Version field (40B total); validate supplied SecurityBuffers. */
        if ((t1_flags & 0x02000000u /* NTLMSSP_NEGOTIATE_VERSION */) && tlen < 40) return SEC_E_INVALID_TOKEN;
        if (t1_flags & 0x00001000u /* NTLMSSP_NEGOTIATE_OEM_DOMAIN_SUPPLIED */) {
            uint16_t dlen = rd_le16(tok + 16), dmax = rd_le16(tok + 18);
            uint32_t doff = rd_le32(tok + 20);
            if (dlen > dmax || (dlen && (doff < 32u || doff > tlen || dlen > tlen - doff))) return SEC_E_INVALID_TOKEN;
        }
        if (t1_flags & 0x00002000u /* NTLMSSP_NEGOTIATE_OEM_WORKSTATION_SUPPLIED */) {
            uint16_t wlen = rd_le16(tok + 24), wmax = rd_le16(tok + 26);
            uint32_t woff = rd_le32(tok + 28);
            if (wlen > wmax || (wlen && (woff < 32u || woff > tlen || wlen > tlen - woff))) return SEC_E_INVALID_TOKEN;
        }
        pthread_once(&ntlm_secret_once, init_ntlm_secret);
        if (!ntlm_secret_ok) return SEC_E_INTERNAL_ERROR;
        uint8_t chal[8] = {}, tag[32] = {};
        if (RAND_bytes(chal, sizeof chal) != 1 ||
            !hmac_sha256_parts(ntlm_loopback_secret, sizeof ntlm_loopback_secret, { { "NTLM-L2", 7 }, { chal, sizeof chal } }, tag))
            return SEC_E_INTERNAL_ERROR;
        /* NTLM Type 2 CHALLENGE_MESSAGE ([MS-NLMP] 2.2.1.2): 56 bytes */
        uint32_t flags = (rd_le32(tok + 12) & 0xE20882B7u) | 0x02004000u; /* VERSION | NEGOTIATE_LOCAL_CALL */
        uint8_t msg2[56] = {};
        memcpy(msg2, "NTLMSSP\0", 8);
        wr_le32(msg2 + 8, 2u);
        wr_le32(msg2 + 16, 56u);                  /* TargetName offset */
        wr_le32(msg2 + 20, flags);
        memcpy(msg2 + 24, chal, 8);
        memcpy(msg2 + 32, tag, 8);                /* Reserved: loopback challenge tag */
        explicit_bzero(tag, sizeof tag);
        wr_le32(msg2 + 44, 56u);                  /* TargetInfo offset */
        uint8_t ver[8] = { TT_WIN_MAJOR, TT_WIN_MINOR, TT_WIN_BUILD & 0xFF, TT_WIN_BUILD >> 8, 0, 0, 0, 15 };
        memcpy(msg2 + 48, ver, 8);

        sch_ctx *nc = new (std::nothrow) sch_ctx;
        if (!nc) return SEC_E_INSUFFICIENT_MEMORY;
        st = ntlm_write_out_token(out, req, msg2, sizeof msg2);
        if (st != SEC_E_OK) { ctx_unref(nc); return st; }
        nc->ntlm = true;
        nc->ntlm_server = true;
        nc->ntlm_stage = 1;
        nc->ntlm_flags = flags;
        if (cr->has_nt_hash) {
            std::u16string up = cr->nt_user;
            for (char16_t &ch : up) ch = (char16_t)tt_upcase16_hot((WCHAR)ch);
            nc->nt_user = cr->nt_user;
            nc->nt_domain = cr->nt_domain;
            nc->has_ntowf = hmac_md5_parts(cr->nt_hash, sizeof cr->nt_hash,
                                           { { up.data(), up.size() * sizeof(char16_t) },
                                             { cr->nt_domain.data(), cr->nt_domain.size() * sizeof(char16_t) } }, nc->ntowf2);
        }
        memcpy(nc->ntlm_challenge, chal, sizeof chal);
        nc->ntlm_neg_msg.assign(tok, tok + tlen);
        nc->ntlm_chal_msg.assign(msg2, msg2 + sizeof msg2);
        SecHandle nh{};
        if (!ctx_table.insert(nc, &nh)) { ctx_destroy(nc); return SEC_E_INSUFFICIENT_MEMORY; }
        if (!tt_poke_copy(newctx, &nh, sizeof nh)) { ctx_table.remove(nh); return SEC_E_INVALID_TOKEN; }
        if (attr) (void)tt_poke(attr, ntlm_server_attr(req, flags, true));
        return SEC_I_CONTINUE_NEEDED;
    }
    if (!c->ntlm) return tls_server_accept(nullptr, cred, c, ctx, in, req, newctx, out, attr);
    uint8_t chal[8] = {}, ntowf2[16] = {};
    uint32_t srv_flags = 0;
    bool has_ntowf = false;
    std::vector<uint8_t> neg_msg, chal_msg;
    {
        tt::SysvScopedLock l(c->lock);
        if (!c->ntlm_server || c->ntlm_stage != 1) return SEC_E_INVALID_HANDLE;
        memcpy(chal, c->ntlm_challenge, sizeof chal);
        srv_flags = c->ntlm_flags;
        has_ntowf = c->has_ntowf;
        if (has_ntowf) {
            memcpy(ntowf2, c->ntowf2, sizeof ntowf2);
            if ((!c->ntlm_neg_msg.empty() && !tt::try_vec_grow(neg_msg, c->ntlm_neg_msg.size())) ||
                (!c->ntlm_chal_msg.empty() && !tt::try_vec_grow(chal_msg, c->ntlm_chal_msg.size()))) {
                explicit_bzero(ntowf2, sizeof ntowf2);
                return SEC_E_INSUFFICIENT_MEMORY;
            }
            neg_msg = c->ntlm_neg_msg;
            chal_msg = c->ntlm_chal_msg;
        }
    }
    std::vector<uint8_t> tok_buf;
    SECURITY_STATUS st = ntlm_read_in_token(in, tok_buf);
    if (st != SEC_E_OK) { explicit_bzero(ntowf2, sizeof ntowf2); return st; }
    const uint8_t *tok = tok_buf.data(); size_t tlen = tok_buf.size();
    if (tlen < 72 || memcmp(tok, "NTLMSSP\0", 8) != 0 || rd_le32(tok + 8) != 3u) {
        explicit_bzero(ntowf2, sizeof ntowf2);
        return SEC_E_INVALID_TOKEN;
    }
    uint16_t nt_len = rd_le16(tok + 20), sk_len = rd_le16(tok + 52);
    uint32_t nt_off = rd_le32(tok + 24), sk_off = rd_le32(tok + 56);
    if (has_ntowf && nt_len >= 44 && nt_off <= tlen && nt_len <= tlen - nt_off) {
        /* Real NTLMv2 + MIC verification ([MS-NLMP] 3.2.5.1.2) */
        const uint8_t *nt_proof = tok + nt_off;
        const uint8_t *blob = nt_proof + 16;
        size_t blob_len = (size_t)nt_len - 16;
        if (blob_len < 28 || blob[0] != 1 || blob[1] != 1) {
            explicit_bzero(ntowf2, sizeof ntowf2);
            return SEC_E_INVALID_TOKEN;
        }
        uint8_t exp_proof[16] = {}, sbk[16] = {}, esk[16] = {};
        bool ok = hmac_md5_parts(ntowf2, 16, { { chal, 8 }, { blob, blob_len } }, exp_proof) &&
                  CRYPTO_memcmp(exp_proof, nt_proof, 16) == 0 &&
                  hmac_md5_parts(ntowf2, 16, { { nt_proof, 16 } }, sbk);
        explicit_bzero(ntowf2, sizeof ntowf2);
        explicit_bzero(exp_proof, sizeof exp_proof);
        if (!ok) { explicit_bzero(sbk, sizeof sbk); return SEC_E_LOGON_DENIED; }
        uint32_t t3_flags = rd_le32(tok + 60);
        if (t3_flags & 0x40000000u /* KEY_EXCH */) {
            if (sk_len != 16 || sk_off > tlen || 16u > tlen - sk_off) {
                explicit_bzero(sbk, sizeof sbk);
                return SEC_E_INVALID_TOKEN;
            }
            memcpy(esk, tok + sk_off, 16);
            nlmp_dir r{};
            rc4_init(r, sbk);
            rc4_run(r, esk, 16);
            explicit_bzero(&r, sizeof r);
        } else {
            memcpy(esk, sbk, 16);
        }
        explicit_bzero(sbk, sizeof sbk);
        /* Check AV_PAIRs in blob[28..] for MsvAvFlags bit 0x2 (MIC present) */
        bool has_mic = false;
        for (size_t p = 28; p + 4 <= blob_len; ) {
            uint16_t id = rd_le16(blob + p), alen = rd_le16(blob + p + 2);
            if (alen > blob_len - (p + 4)) break;
            if (id == 0) break;
            if (id == 6 && alen == 4 && (rd_le32(blob + p + 4) & 2u)) has_mic = true;
            p += 4 + alen;
        }
        if (has_mic) {
            if (tlen < 88) { explicit_bzero(esk, sizeof esk); return SEC_E_INVALID_TOKEN; }
            static const uint8_t zeros16[16] = {};
            uint8_t exp_mic[16] = {};
            bool mok = hmac_md5_parts(esk, 16, {
                { neg_msg.data(), neg_msg.size() },
                { chal_msg.data(), chal_msg.size() },
                { tok, 72 },
                { zeros16, 16 },
                { tok + 88, tlen - 88 }
            }, exp_mic) && CRYPTO_memcmp(exp_mic, tok + 72, 16) == 0;
            explicit_bzero(exp_mic, sizeof exp_mic);
            if (!mok) { explicit_bzero(esk, sizeof esk); return SEC_E_LOGON_DENIED; }
        }
        {
            tt::SysvScopedLock l(c->lock);
            if (!c->ntlm_server || c->ntlm_stage != 1) { explicit_bzero(esk, sizeof esk); return SEC_E_INVALID_HANDLE; }
            if (!nlmp_derive_keys(c.get(), esk, t3_flags)) { explicit_bzero(esk, sizeof esk); return SEC_E_INTERNAL_ERROR; }
            memset(c->sign_key, 0, sizeof c->sign_key);
            memcpy(c->sign_key, esk, 16);
            c->ntlm_flags = t3_flags;
            c->ntlm_remote = true;
            c->ntlm_stage = 2;
            c->done = true;
        }
        explicit_bzero(esk, sizeof esk);
        SecBufSnap os;
        if (snap_bufdesc(out, os, false)) {
            int ti = snap_find(os, SECBUFFER_TOKEN);
            if (ti >= 0) {
                (void)tt_poke(&os.guest[ti].cbBuffer, (ULONG)0);
                if (req & ISC_REQ_ALLOCATE_MEMORY) (void)tt_poke(&os.guest[ti].pvBuffer, (void *)nullptr);
            }
        }
        if (newctx && newctx != ctx) (void)tt_poke_copy(newctx, &c->handle, sizeof c->handle);
        if (attr) (void)tt_poke(attr, ntlm_server_attr(req, t3_flags, false));
        return SEC_E_OK;
    }
    explicit_bzero(ntowf2, sizeof ntowf2);
    if (nt_len != 16 || sk_len != 16 || nt_off > tlen || 16u > tlen - nt_off || sk_off > tlen || 16u > tlen - sk_off)
        return SEC_E_INVALID_TOKEN;
    pthread_once(&ntlm_secret_once, init_ntlm_secret);
    if (!ntlm_secret_ok) return SEC_E_INTERNAL_ERROR;
    uint8_t sess_key[32] = {}, expected[32] = {};
    if (!hmac_sha256_parts(ntlm_loopback_secret, sizeof ntlm_loopback_secret,
                           { { "NTLM-KEY", 8 }, { chal, 8 }, { tok + sk_off, 16 } }, sess_key) ||
        !hmac_sha256_parts(sess_key, sizeof sess_key,
                           { { "NTLM-L3", 7 }, { chal, 8 }, { tok + sk_off, 16 } }, expected)) {
        explicit_bzero(sess_key, sizeof sess_key);
        explicit_bzero(expected, sizeof expected);
        return SEC_E_INTERNAL_ERROR;
    }
    int diff = CRYPTO_memcmp(expected, tok + nt_off, 16);
    explicit_bzero(expected, sizeof expected);
    if (diff != 0) { explicit_bzero(sess_key, sizeof sess_key); return SEC_E_LOGON_DENIED; }
    {
        tt::SysvScopedLock l(c->lock);
        if (!c->ntlm_server || c->ntlm_stage != 1) { explicit_bzero(sess_key, sizeof sess_key); return SEC_E_INVALID_HANDLE; }
        memcpy(c->sign_key, sess_key, sizeof c->sign_key);
        c->ntlm_stage = 2;
        c->done = true;
    }
    explicit_bzero(sess_key, sizeof sess_key);
    SecBufSnap os;
    if (snap_bufdesc(out, os, false)) {
        int ti = snap_find(os, SECBUFFER_TOKEN);
        if (ti >= 0) {
            (void)tt_poke(&os.guest[ti].cbBuffer, (ULONG)0);
            if (req & ISC_REQ_ALLOCATE_MEMORY) (void)tt_poke(&os.guest[ti].pvBuffer, (void *)nullptr);
        }
    }
    if (newctx && newctx != ctx) (void)tt_poke_copy(newctx, &c->handle, sizeof c->handle);
    if (attr) (void)tt_poke(attr, ntlm_server_attr(req, srv_flags, false));
    return SEC_E_OK;
}

bool validate_ntlm_data_bufs(SecBufferDesc *d, size_t *out_total)
{
    size_t total = 0;
    for (ULONG i = 0; i < d->cBuffers; i++) {
        const SecBuffer &b = d->pBuffers[i];
        if (btype(b) != SECBUFFER_DATA || (b.BufferType & 0x80000000u)) continue;
        if (b.BufferType & 0x10000000u /* SECBUFFER_READONLY_WITH_CHECKSUM */) {
            if (b.cbBuffer && (!b.pvBuffer || !tt_mem_readable(b.pvBuffer, b.cbBuffer)))
                return false;
            continue;
        }
        size_t next_total = 0;
        if (!tt::checked_add(total, (size_t)b.cbBuffer, &next_total)) return false;
        if (b.cbBuffer && (!b.pvBuffer || !tt_mem_writable(b.pvBuffer, b.cbBuffer))) return false;
        total = next_total;
    }
    if (out_total) *out_total = total;
    return true;
}

static bool ntlm_compute_cipher_mac(sch_ctx *c, const uint8_t key[32], uint32_t counter, ULONG seq, const char *dir,
                                    SecBufferDesc *d, uint8_t out_mac[32])
{
    EVP_MAC_CTX *mctx = sch_ctx_mac(c);
    if (!mctx) return false;
    char digest[] = "SHA256";
    OSSL_PARAM params[] = { OSSL_PARAM_construct_utf8_string("digest", digest, 0), OSSL_PARAM_construct_end() };
    bool ok = EVP_MAC_init(mctx, key, 32, params) == 1;
    uint8_t hdr[16] = { 'N', 'T', 'L', 'M', 'M', 'A', 'C', '1' };
    wr_le32(hdr + 8, counter);
    wr_le32(hdr + 12, seq);
    if (ok) ok = EVP_MAC_update(mctx, hdr, sizeof hdr) == 1 && EVP_MAC_update(mctx, (const unsigned char *)dir, 1) == 1;
    /* Frame total AAD (READONLY_WITH_CHECKSUM) vs DATA stream lengths: prevents category-boundary
     * sliding while preserving Windows SSPI scatter/gather (encrypt 1 DATA buf, decrypt split across N). */
    uint64_t aad_total = 0, data_total = 0;
    for (ULONG i = 0; i < d->cBuffers; i++) {
        const SecBuffer &b = d->pBuffers[i];
        if (btype(b) != SECBUFFER_DATA || (b.BufferType & 0x80000000u) || !b.cbBuffer) continue;
        if (b.BufferType & 0x10000000u) aad_total += b.cbBuffer;
        else data_total += b.cbBuffer;
    }
    uint8_t lbuf[8];
    wr_le32(lbuf, (uint32_t)aad_total); wr_le32(lbuf + 4, (uint32_t)(aad_total >> 32));
    if (ok) ok = EVP_MAC_update(mctx, lbuf, 8) == 1;
    for (ULONG i = 0; ok && i < d->cBuffers; i++) {
        const SecBuffer &b = d->pBuffers[i];
        if (btype(b) != SECBUFFER_DATA || (b.BufferType & 0x80000000u) || !(b.BufferType & 0x10000000u) || !b.cbBuffer) continue;
        ok = EVP_MAC_update(mctx, (const unsigned char *)b.pvBuffer, b.cbBuffer) == 1;
    }
    wr_le32(lbuf, (uint32_t)data_total); wr_le32(lbuf + 4, (uint32_t)(data_total >> 32));
    if (ok) ok = EVP_MAC_update(mctx, lbuf, 8) == 1;
    for (ULONG i = 0; ok && i < d->cBuffers; i++) {
        const SecBuffer &b = d->pBuffers[i];
        if (btype(b) != SECBUFFER_DATA || (b.BufferType & 0x90000000u) || !b.cbBuffer) continue;
        ok = EVP_MAC_update(mctx, (const unsigned char *)b.pvBuffer, b.cbBuffer) == 1;
    }
    size_t mlen = 0;
    if (ok) ok = EVP_MAC_final(mctx, out_mac, &mlen, 32) == 1 && mlen == 32;
    if (!ok) sch_drop_mac(c);
    return ok;
}

/* the DATA buffers of a message in our memory, for the time under the context's lock: load() points s at the copies,
 * store() writes them back to the program */
struct ntlm_data {
    std::unique_ptr<uint8_t[]> mem;
    void *app[64];
    static bool copied(const SecBuffer &b) { return btype(b) == SECBUFFER_DATA && !(b.BufferType & 0x80000000u) && b.cbBuffer; }
    bool load(SecBufSnap &s)
    {
        size_t total = 0;
        for (ULONG i = 0; i < s.count; i++)
            if (copied(s.bufs[i]) && (!s.bufs[i].pvBuffer ||
                                      !tt::checked_add(total, (size_t)s.bufs[i].cbBuffer, &total))) return false;
        if (!total) return true;
        mem.reset(new (std::nothrow) uint8_t[total]);
        if (!mem) return false;
        uint8_t *at = mem.get();
        for (ULONG i = 0; i < s.count; i++) {
            SecBuffer &b = s.bufs[i];
            if (!copied(b)) continue;
            if (!tt_peek_copy(at, b.pvBuffer, b.cbBuffer)) return false;
            app[i] = b.pvBuffer;
            b.pvBuffer = at;
            at += b.cbBuffer;
        }
        return true;
    }
    bool store(const SecBufSnap &s) const
    {
        bool ok = true;
        for (ULONG i = 0; i < s.count; i++) {
            const SecBuffer &b = s.bufs[i];
            if (copied(b) && !(b.BufferType & 0x10000000u)) ok = tt_poke_copy(app[i], b.pvBuffer, b.cbBuffer) && ok;
        }
        return ok;
    }
};

SECURITY_STATUS ntlm_encrypt(sch_ctx *c, ULONG qop, SecBufferDesc *d, ULONG seq)
{
    {
        tt::SysvScopedLock l(c->lock);
        if (!c->done) return SEC_E_INVALID_HANDLE;
        if (!(c->ntlm_flags & 0x30u)) return SEC_E_UNSUPPORTED_FUNCTION;   /* (fixed from here on) */
    }
    SecBufSnap s;
    if (!snap_bufdesc(d, s, false)) return SEC_E_INVALID_TOKEN;
    int ti = snap_find(s, SECBUFFER_TOKEN);
    if (ti < 0) return SEC_E_INVALID_TOKEN;
    const SecBuffer tok = s.bufs[ti];
    if (!tok.pvBuffer || (tok.BufferType & 0x80000000u /* SECBUFFER_READONLY */)) return SEC_E_INVALID_TOKEN;
    if (tok.cbBuffer < NTLM_TRAILER_SIZE) return SEC_E_BUFFER_TOO_SMALL;
    if (!tt_mem_writable(&s.guest[ti], sizeof(SecBuffer)) || !tt_mem_writable(tok.pvBuffer, NTLM_TRAILER_SIZE)) return SEC_E_INVALID_TOKEN;
    SecBufferDesc sd{ 0, s.count, s.bufs };
    if (!validate_ntlm_data_bufs(&sd, nullptr)) return SEC_E_INVALID_TOKEN;
    (void)qop;
    ntlm_data data;
    if (!data.load(s)) return SEC_E_INVALID_TOKEN;
    uint8_t sig[NTLM_TRAILER_SIZE];
    auto finish = [&]() -> SECURITY_STATUS {
        return data.store(s) && tt_poke_copy(tok.pvBuffer, sig, sizeof sig) && tt_poke(&s.guest[ti].cbBuffer, NTLM_TRAILER_SIZE)
             ? SEC_E_OK : SEC_E_INVALID_TOKEN;
    };
    tt::SysvScopedLock l(c->lock);
    if (c->ntlm_remote) {   /* sealed also when only SIGN was negotiated (Win11 26100, q1440.ntlm.*.client_INTEGRITY.*) */
        SECURITY_STATUS st = nlmp_sign(c, &sd, true, sig);
        l.unlock();
        return st == SEC_E_OK ? finish() : st;
    }
    const uint32_t counter = c->ntlm_counter++;   /* from 0, one count with MakeSignature (Win11 26100) */
    uint8_t iv_full[32] = {}, c_le[4], s_le[4];
    wr_le32(c_le, counter); wr_le32(s_le, seq);
    const char *dir = c->ntlm_server ? "S" : "C";
    if (!hmac_parts_reuse(c, "SHA256", 32, c->sign_key, 32, { { "NTLM-CTR", 8 }, { dir, 1 }, { c_le, 4 }, { s_le, 4 } }, iv_full))
        return SEC_E_INTERNAL_ERROR;
    EVP_CIPHER_CTX *ec = sch_ctx_aes256_ctr(c, iv_full);
    explicit_bzero(iv_full, sizeof iv_full);
    if (!ec) return SEC_E_INSUFFICIENT_MEMORY;
    int outl = 0;
    bool ok = true;
    constexpr ULONG kChunk = 0x40000000u;
    for (ULONG i = 0; ok && i < s.count; i++) {
        SecBuffer &b = s.bufs[i];
        if (btype(b) != SECBUFFER_DATA || (b.BufferType & 0x90000000u) || !b.cbBuffer) continue;
        unsigned char *p = (unsigned char *)b.pvBuffer;
        for (ULONG off = 0; ok && off < b.cbBuffer;) {
            ULONG step = (b.cbBuffer - off > kChunk) ? kChunk : (b.cbBuffer - off);
            ok = EVP_EncryptUpdate(ec, p + off, &outl, p + off, (int)step) == 1 && outl == (int)step;
            off += step;
        }
    }
    if (!ok) sch_drop_ctr(c);
    uint8_t mac[32] = {};
    if (ok) ok = ntlm_compute_cipher_mac(c, c->sign_key, counter, seq, dir, &sd, mac);
    if (!ok) { explicit_bzero(mac, sizeof mac); return SEC_E_INVALID_TOKEN; }
    l.unlock();
    wr_le32(sig, 1u /* NTLMSSP_MESSAGE_SIGNATURE Version = 1 */);
    memcpy(sig + 4, mac, 8);
    wr_le32(sig + 12, counter);
    explicit_bzero(mac, sizeof mac);
    return finish();
}

SECURITY_STATUS ntlm_decrypt(sch_ctx *c, SecBufferDesc *d, ULONG seq, ULONG *pfQOP)
{
    (void)pfQOP;
    {
        tt::SysvScopedLock l(c->lock);
        if (!c->done) return SEC_E_INVALID_HANDLE;
        if (!(c->ntlm_flags & 0x30u)) return SEC_E_UNSUPPORTED_FUNCTION;   /* (fixed from here on) */
    }
    SecBufSnap s;
    if (!snap_bufdesc(d, s, false)) return SEC_E_INVALID_TOKEN;
    int ti = snap_find(s, SECBUFFER_TOKEN);
    if (ti < 0) return SEC_E_INVALID_TOKEN;
    const SecBuffer tok = s.bufs[ti];
    if (!tok.pvBuffer) return SEC_E_INVALID_TOKEN;
    if (tok.cbBuffer != NTLM_TRAILER_SIZE) return SEC_E_MESSAGE_ALTERED;
    uint8_t src[NTLM_TRAILER_SIZE];
    if (!tt_peek_copy(src, tok.pvBuffer, sizeof src)) return SEC_E_INVALID_TOKEN;
    if (rd_le32(src) != 1u) return SEC_E_MESSAGE_ALTERED;
    uint32_t counter = rd_le32(src + 12);
    SecBufferDesc sd{ 0, s.count, s.bufs };
    if (!validate_ntlm_data_bufs(&sd, nullptr)) return SEC_E_INVALID_TOKEN;
    ntlm_data data;
    if (!data.load(s)) return SEC_E_INVALID_TOKEN;
    tt::SysvScopedLock l(c->lock);
    if (c->ntlm_remote) {
        SECURITY_STATUS st = nlmp_verify(c, &sd, true, src);
        l.unlock();
        return data.store(s) ? st : SEC_E_INVALID_TOKEN;
    }
    const char *dir = c->ntlm_server ? "C" : "S";
    uint8_t mac[32] = {};
    if (!ntlm_compute_cipher_mac(c, c->sign_key, counter, seq, dir, &sd, mac)) {
        explicit_bzero(mac, sizeof mac);
        return SEC_E_INVALID_TOKEN;
    }
    int diff = CRYPTO_memcmp(mac, src + 4, 8);
    explicit_bzero(mac, sizeof mac);
    if (diff != 0) return SEC_E_MESSAGE_ALTERED;
    uint8_t iv_full[32] = {}, c_le[4], s_le[4];
    wr_le32(c_le, counter); wr_le32(s_le, seq);
    if (!hmac_parts_reuse(c, "SHA256", 32, c->sign_key, 32, { { "NTLM-CTR", 8 }, { dir, 1 }, { c_le, 4 }, { s_le, 4 } }, iv_full))
        return SEC_E_INTERNAL_ERROR;
    EVP_CIPHER_CTX *dc = sch_ctx_aes256_ctr(c, iv_full);
    explicit_bzero(iv_full, sizeof iv_full);
    if (!dc) return SEC_E_INSUFFICIENT_MEMORY;
    int outl = 0;
    bool ok = true;
    constexpr ULONG kChunk = 0x40000000u;
    for (ULONG i = 0; ok && i < s.count; i++) {
        SecBuffer &b = s.bufs[i];
        if (btype(b) != SECBUFFER_DATA || (b.BufferType & 0x90000000u) || !b.cbBuffer) continue;
        unsigned char *p = (unsigned char *)b.pvBuffer;
        for (ULONG off = 0; ok && off < b.cbBuffer;) {
            ULONG step = (b.cbBuffer - off > kChunk) ? kChunk : (b.cbBuffer - off);
            ok = EVP_EncryptUpdate(dc, p + off, &outl, p + off, (int)step) == 1 && outl == (int)step;
            off += step;
        }
    }
    if (!ok) sch_drop_ctr(c);
    l.unlock();
    if (!ok) return SEC_E_MESSAGE_ALTERED;
    return data.store(s) ? SEC_E_OK : SEC_E_INVALID_TOKEN;
}

/* handshake (and shutdown) tokens */
SECURITY_STATUS initialize(SecHandle *cred, SecHandle *ctx, const std::string &target, ULONG req, SecBufferDesc *in, SecHandle *newctx, SecBufferDesc *out, ULONG *attr, int64_t *expiry)
{
    ctx_ref c = get_ctx(ctx);
    if (c && c->ntlm) return ntlm_client_init(nullptr, c, ctx, target, req, in, newctx, out, attr);
    bool is_new = !c;
    if (is_new) {
        if (ctx && !tt_mem_readable(ctx, sizeof *ctx)) return SEC_E_INVALID_HANDLE;   /* (sweep142 ...phContext.noaccess) */
        cred_ref cr = get_cred(cred);
        if (!cr) return SEC_E_INVALID_HANDLE;
        if (cr->ntlm) return ntlm_client_init(cr.get(), c, ctx, target, req, in, newctx, out, attr);
        if (!cr->ssl_ctx) return SEC_E_UNSUPPORTED_FUNCTION;
        /* Check output buffer availability before creating context (Win11 does not populate newctx on SEC_E_INSUFFICIENT_MEMORY) */
        SecBufSnap out_chk;
        bool has_out_chk = snap_bufdesc(out, out_chk, false);
        int alert_chk_i = has_out_chk ? snap_find(out_chk, SECBUFFER_ALERT) : -1;
        if (alert_chk_i >= 0 && !(req & ISC_REQ_ALLOCATE_MEMORY) && out_chk.bufs[alert_chk_i].cbBuffer == 0) {
            if (expiry) { int64_t z = 0; (void)tt_poke_copy(expiry, &z, sizeof z); }
            return SEC_E_INSUFFICIENT_MEMORY;
        }
        int tok_chk_i = has_out_chk ? snap_find(out_chk, SECBUFFER_TOKEN) : -1;
        if (tok_chk_i < 0 && has_out_chk) tok_chk_i = snap_find(out_chk, SECBUFFER_EMPTY);
        if (tok_chk_i >= 0 && !(req & ISC_REQ_ALLOCATE_MEMORY) && out_chk.bufs[tok_chk_i].cbBuffer == 0) {
            if (expiry) { int64_t z = 0; (void)tt_poke_copy(expiry, &z, sizeof z); }
            return SEC_E_INSUFFICIENT_MEMORY;
        }
        if (newctx && !tt_mem_writable(newctx, sizeof *newctx)) return SEC_E_INVALID_PARAMETER;
        sch_ctx *nc = new (std::nothrow) sch_ctx;
        if (!nc) return SEC_E_INSUFFICIENT_MEMORY;
        nc->target = target;
        nc->min_ver = cr->min_ver; nc->max_ver = cr->max_ver;
        nc->is_dtls = cr->is_dtls;
        nc->cred_h = cr->handle;
        nc->session_lifespan_ms = cr->session_lifespan_ms;
        nc->manual = cr->manual || (req & ISC_REQ_MANUAL_CRED_VALIDATION);
        if (!nc->manual) nc->revocation = cr->revocation;
        X509 *cred_xc = nullptr; EVP_PKEY *cred_pk = nullptr;
        std::vector<X509 *> cred_chain;
        if (!cred_take_cert(cr.get(), &cred_xc, &cred_pk, &cred_chain)) {
            delete nc;
            return SEC_E_INSUFFICIENT_MEMORY;
        }
        struct CredCertGuard {
            X509 *c; EVP_PKEY *k; std::vector<X509 *> *ch;
            ~CredCertGuard() {
                if (c) X509_free(c);
                if (k) EVP_PKEY_free(k);
                if (ch) { for (X509 *ix : *ch) X509_free(ix); ch->clear(); }
            }
        } ccg{ cred_xc, cred_pk, &cred_chain };
        nc->no_reconnect = cr->no_reconnect || (cred_xc != nullptr);
        if (RAND_bytes(nc->sign_key, sizeof nc->sign_key) != 1) {
            explicit_bzero(nc->sign_key, sizeof nc->sign_key);
            delete nc;
            return SEC_E_INTERNAL_ERROR;
        }
        if (cr->has_root_store || (!cr->is_server && cr->raw_gen == tt_tls_trust_generation())) {
            nc->trust_gen = cr->eff_gen;
            nc->ssl = SSL_new(cr->ssl_ctx);
        } else {
            SSL_CTX *fresh = get_shared_ssl_ctx(cr->min_ver, cr->max_ver, nullptr, &nc->trust_gen, nc->is_dtls);
            nc->ssl = fresh ? SSL_new(fresh) : nullptr;
            if (fresh) SSL_CTX_free(fresh);
        }
        nc->rb = BIO_new(BIO_s_mem()); nc->wb = BIO_new(BIO_s_mem());
        if (!nc->ssl || !nc->rb || !nc->wb) {
            if (nc->ssl) SSL_free(nc->ssl);
            BIO_free(nc->rb); BIO_free(nc->wb);
            explicit_bzero(nc->sign_key, sizeof nc->sign_key);
            delete nc;
            return SEC_E_INTERNAL_ERROR;
        }
        SSL_set_bio(nc->ssl, nc->rb, nc->wb);
        SSL_set_connect_state(nc->ssl);
        use_ciphers(nc->ssl, cr.get());
        if (cred_xc && cred_pk) {
            if (SSL_use_certificate(nc->ssl, cred_xc) != 1 || SSL_use_PrivateKey(nc->ssl, cred_pk) != 1) {
                SSL_free(nc->ssl);
                explicit_bzero(nc->sign_key, sizeof nc->sign_key);
                delete nc;
                return SEC_E_UNKNOWN_CREDENTIALS;
            }
            for (X509 *ix : cred_chain) SSL_add1_chain_cert(nc->ssl, ix);
        }
        if (!nc->is_dtls) {
            /* Win11 26100: TLS_PARAMETERS::rgstrAlpnIds scopes per-ALPN restrictions; only caller SECBUFFER_APPLICATION_PROTOCOLS advertises ALPN. */
            extract_alpn_list(in, &nc->alpn_protos);
            if (!nc->alpn_protos.empty()) {
                SSL_set_alpn_protos(nc->ssl, nc->alpn_protos.data(), (unsigned int)nc->alpn_protos.size());
                if (!cr->tls_params.empty()) {
                    /* Apply per-ALPN TLS parameters when a single ALPN entry matches */
                    uint8_t first_len = nc->alpn_protos[0];
                    if (first_len && (size_t)first_len + 1u == nc->alpn_protos.size()) {
                        if (const cred_tls_param *tp = match_tls_param_for_alpn(cr->tls_params, nc->alpn_protos.data() + 1, first_len))
                            apply_tls_param_to_ssl(nc->ssl, *tp, false, nc->min_ver, nc->max_ver);
                    }
                }
            }
        }
        if (nc->is_dtls) {
            long mtu = 1200;
            SecBufSnap in_mtu;
            if (snap_bufdesc(in, in_mtu, false)) {
                int mi = snap_find(in_mtu, SECBUFFER_DTLS_MTU);
                uint8_t mbuf[2];
                if (mi >= 0 && in_mtu.bufs[mi].pvBuffer && in_mtu.bufs[mi].cbBuffer >= 2 &&
                    tt_peek_copy(mbuf, in_mtu.bufs[mi].pvBuffer, 2)) {
                    uint16_t m = rd_le16(mbuf);
                    if (m >= 256) mtu = m;
                }
            }
            nc->dtls_mtu = (uint16_t)mtu;
            SSL_set_mtu(nc->ssl, mtu);
        }
        if (ssl_ex_idx >= 0) SSL_set_ex_data(nc->ssl, ssl_ex_idx, nc);
        if (!configure_ssl_peer(nc->ssl, target, nc->manual)) {
            if (ssl_ex_idx >= 0) SSL_set_ex_data(nc->ssl, ssl_ex_idx, nullptr);
            SSL_free(nc->ssl);
            explicit_bzero(nc->sign_key, sizeof nc->sign_key);
            delete nc;
            return SEC_E_INTERNAL_ERROR;
        }
        if (!nc->is_dtls && !nc->no_reconnect && !target.empty()) {
            STACK_OF(X509) *chain = nullptr;
            if (SSL_SESSION *cached = sess_cache_get(nc->cred_h, target, nc->min_ver, nc->max_ver, nc->kind(), nc->trust_gen, &chain)) {
                if (SSL_set_session(nc->ssl, cached) == 1) { nc->tried_resume = true; nc->resume_chain = chain; chain = nullptr; }
                SSL_SESSION_free(cached);
            }
            free_chain(chain);
        }
        if (newctx) {
            SecHandle nh{};
            if (!ctx_table.insert(nc, &nh, 2)) { ctx_destroy(nc); return SEC_E_INSUFFICIENT_MEMORY; }
            if (!tt_poke_copy(newctx, &nh, sizeof nh)) { ctx_table.remove(nh); ctx_unref(nc); return SEC_E_INVALID_PARAMETER; }
        }
        c = ctx_ref(nc);
        TT_TRACE("Schannel: handshake with %s\n", target.c_str());
    }
    SecBufSnap out_s;
    bool has_out = snap_bufdesc(out, out_s, false);
    int alert_i = has_out ? snap_find(out_s, SECBUFFER_ALERT) : -1;
    if (alert_i >= 0 && !(req & ISC_REQ_ALLOCATE_MEMORY) && out_s.bufs[alert_i].cbBuffer == 0) {
        if (attr) (void)tt_poke(attr, (ULONG)(req & (0x10 | 8 | 4)));
        if (expiry) { int64_t z = 0; (void)tt_poke_copy(expiry, &z, sizeof z); }
        return SEC_E_INSUFFICIENT_MEMORY;
    }

    SecBufSnap in_s;
    bool has_in = snap_bufdesc(in, in_s, false, true);
    int tin_i = has_in ? snap_find(in_s, SECBUFFER_TOKEN) : -1;
    const SecBuffer *tin = tin_i >= 0 ? &in_s.bufs[tin_i] : nullptr;
    std::vector<uint8_t> tok;
    bool tok_ok = copy_token(tin, tok);
    /* H81-DLK-01: declare UnwindUndo before CtxLock (tt_nosuspend == 0) so tt_undo_grow never runs under lock. */
    tt::UnwindUndo rev_undo((void *)nullptr, [](void *v) {
        if (!v) return;
        sch_ctx *x = (sch_ctx *)v;
        { tt::PlainLock pl(x->lock); x->revoking = false; }
        pthread_cond_broadcast(&x->rev_cond);
    }, /*at_end=*/true);
    CtxLock l(c.get());
    size_t extra = 0;
    SECURITY_STATUS st = SEC_E_OK;
    if (c->pending_out) {
        st = c->pending_st;
        extra = c->pending_extra;
    } else if (c->done && !c->alert_pending && BIO_ctrl_pending(c->wb) > 0) {
        if (tin && tin->cbBuffer) extra = tin->cbBuffer;
    } else if (c->hello_asked && !c->alert_pending) {   /* the ClientHello (bug: OpenSSL refused, and the server ended the connection) */
        if (tin) extra = tin->cbBuffer;   /* not looked at */
        c->hello_asked = false;
        /* the server's certificate is judged again, by the program or here */
        c->accepted = false;
        __atomic_store_n(&c->ready_fast, false, __ATOMIC_RELEASE);
        c->revocation_known = false; c->revocation_st = SEC_E_OK;
        if (!renegotiate(c->ssl, SSL_renegotiate_abbreviated)) return SEC_E_INTERNAL_ERROR;
        const int r = SSL_do_handshake(c->ssl);
        if (r == 1 || SSL_get_error(c->ssl, r) != SSL_ERROR_WANT_READ) return SEC_E_INTERNAL_ERROR;
        st = SEC_I_CONTINUE_NEEDED;
    } else if (!is_new && c->done && !c->closed && !c->alert_pending && !c->is_dtls &&
               !SSL_in_init(c->ssl) && SSL_version(c->ssl) <= TLS1_2_VERSION &&
               (!in || has_in) && (!tin || !tin->cbBuffer) &&
               has_out && (snap_find(out_s, SECBUFFER_TOKEN) >= 0 || snap_find(out_s, SECBUFFER_EMPTY) >= 0)) {
        /* SCN-1 (Win11 26100 q1440.reneg.*): client-initiated TLS 1.2 renegotiation on a finished context;
         * invalid null-pBuffers descriptors (tests/schannel.c:281) fail has_in/has_out and stay SEC_E_OK. */
        c->accepted = false;
        __atomic_store_n(&c->ready_fast, false, __ATOMIC_RELEASE);
        c->revocation_known = false; c->revocation_st = SEC_E_OK;
        if (!renegotiate(c->ssl, SSL_renegotiate)) return SEC_E_INTERNAL_ERROR;
        const int r = SSL_do_handshake(c->ssl);
        if (r == 1 || SSL_get_error(c->ssl, r) != SSL_ERROR_WANT_READ) return SEC_E_INTERNAL_ERROR;
        st = SEC_I_CONTINUE_NEEDED;
    } else if (!is_new && (!c->done || SSL_in_init(c->ssl) || (c->closed && SSL_version(c->ssl) != TLS1_3_VERSION)) && !c->alert_pending && !c->is_dtls && (!tin || !tin->cbBuffer)) {
        return SEC_E_INCOMPLETE_MESSAGE;
    } else {
        if (c->is_dtls && !is_new && (!tin || !tin->cbBuffer) && !c->dtls_hello.empty() && !c->alert_pending) {
            /* DTLS retransmission with incremented record sequence number (byte 10 in DTLS 1.0/1.2 record header) */
            std::vector<uint8_t> pkt;
            if (!tt::try_vec_grow(pkt, c->dtls_hello.size())) return SEC_E_INSUFFICIENT_MEMORY;
            pkt = c->dtls_hello;
            if (pkt.size() > 10) pkt[10] = ++c->dtls_retrans_seq;
            BIO_write(c->wb, pkt.data(), (int)pkt.size());
            st = SEC_I_CONTINUE_NEEDED;
        } else {
            size_t used = 0;
            if (tin && tin->cbBuffer && tin->pvBuffer && !c->alert_pending) {
                if (!tok_ok) return SEC_E_INVALID_TOKEN;
                if (c->is_dtls) {
                    BIO_write(c->rb, tok.data(), (int)tok.size());
                } else {
                    size_t need;
                    used = complete_records(tok.data(), tok.size(), &need);
                    if (!used) {
                        if (int ei = snap_find(in_s, SECBUFFER_EMPTY); ei >= 0) put_buf(&in_s.guest[ei], SECBUFFER_MISSING, need);
                        return SEC_E_INCOMPLETE_MESSAGE;
                    }
                    BIO_write(c->rb, tok.data(), (int)used);
                    extra = tok.size() - used;
                }
            }
            if (c->alert_pending) {
                /* Win11 26100 q1440.late.InitializeSecurityContext.close_notify.*: requires an open credential handle */
                if (!get_cred(cred)) {
                    if (has_out) {
                        int ti = snap_find(out_s, SECBUFFER_TOKEN);
                        if (ti < 0) ti = snap_find(out_s, SECBUFFER_EMPTY);
                        if (ti >= 0) tt_poke(&out_s.guest[ti].cbBuffer, (ULONG)0);
                    }
                    return SEC_E_INVALID_HANDLE;
                }
                queue_alert(c.get());
            } else {
                ERR_clear_error();
                int r = SSL_do_handshake(c->ssl), e = r == 1 ? SSL_ERROR_NONE : SSL_get_error(c->ssl, r);
                if (e == SSL_ERROR_WANT_RETRY_VERIFY) {   /* schannel_verify_cb: the lists may take 15 s, nobody waits for the lock meanwhile */
                    const std::vector<std::string> ders = tt_tls_sent_certs(c->ssl);
                    const DWORD rev = c->revocation;
                    c->revoking = true;
                    rev_undo.held(c.get());
                    l.unlock();
                    const SECURITY_STATUS rst = ask_revocation(ders, rev);
                    l.relock();
                    c->revoking = false;
                    pthread_cond_broadcast(&c->rev_cond);
                    rev_undo.end();
                    c->revocation_st = rst;
                    c->revocation_known = true;
                    ERR_clear_error();
                    r = SSL_do_handshake(c->ssl);
                    e = r == 1 ? SSL_ERROR_NONE : SSL_get_error(c->ssl, r);
                }
                if (r == 1) {
                    st = SEC_E_OK;
                    c->done = true;
                    keep_overhead(c.get());
                    if (!c->is_dtls) {
                        size_t rem = BIO_ctrl_pending(c->rb);
                        if (rem > 0 && rem <= used) {
                            BIO_reset(c->rb);
                            extra += rem;
                        }
                    }
                    uint8_t exported[32] = {};
                    if (SSL_export_keying_material(c->ssl, exported, sizeof exported, "EXPORTER-titania-sspi-sig", 25, nullptr, 0, 0) == 1)
                        memcpy(c->sign_key, exported, sizeof c->sign_key);
                    explicit_bzero(exported, sizeof exported);
                } else {
                    if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) st = SEC_I_CONTINUE_NEEDED;
                    else {
                        if (c->tried_resume) { sess_cache_evict(c->cred_h, c->target, c->min_ver, c->max_ver, c->kind()); c->tried_resume = false; }
                        long vr = SSL_get_verify_result(c->ssl);
                        st = c->revocation_st ? c->revocation_st : verify_error(c->ssl);
                        char buf[256]; ERR_error_string_n(ERR_peek_last_error(), buf, sizeof buf);
                        tt_log("Schannel: handshake with %s failed -> %#x: %s (verify %ld: %s)\n",
                               c->target.c_str(), (unsigned)st, buf, vr, X509_verify_cert_error_string(vr));
                    }
                }
            }
        }
    }
    if (!is_new && newctx && newctx != ctx && !tt_poke_copy(newctx, &c->handle, sizeof c->handle)) return SEC_E_INVALID_PARAMETER;
    /* output token: what OpenSSL wants to send (also an alert after a failure) */
    std::vector<uint8_t> flight;
    if (!peek_out(c->wb, flight)) {
        c->pending_out = true; c->pending_st = st; c->pending_extra = extra;
        return SEC_E_INSUFFICIENT_MEMORY;
    }
    size_t pending = flight.size();
    int tout_i = has_out ? snap_find(out_s, SECBUFFER_TOKEN) : -1;
    bool tout_was_empty = false;
    if (tout_i < 0 && has_out) {
        tout_i = snap_find(out_s, SECBUFFER_EMPTY);   /* Schannel accepts an EMPTY buffer for the token */
        tout_was_empty = tout_i >= 0;
    }
    if (tout_i >= 0) {
        SecBuffer *gtout = &out_s.guest[tout_i];
        if (!tt_mem_writable(gtout, sizeof *gtout)) {
            c->pending_out = true; c->pending_st = st; c->pending_extra = extra;
            return SEC_E_INVALID_TOKEN;
        }
        if (tout_was_empty) tt_poke(&gtout->BufferType, (ULONG)SECBUFFER_TOKEN);
        const SecBuffer st_out = out_s.bufs[tout_i];
        if ((req & ISC_REQ_ALLOCATE_MEMORY) || (is_new && !st_out.pvBuffer && st_out.cbBuffer >= pending)) {
            if (pending) {
                void *apv = out_alloc(pending);
                if (!apv) {
                    c->pending_out = true; c->pending_st = st; c->pending_extra = extra;
                    return SEC_E_INSUFFICIENT_MEMORY;
                }
                memcpy(apv, flight.data(), pending);
                if (!tt_poke(&gtout->pvBuffer, apv)) {
                    ctx_buf_free(apv);
                    c->pending_out = true; c->pending_st = st; c->pending_extra = extra;
                    return SEC_E_INVALID_TOKEN;
                }
                BIO_reset(c->wb);
            } else tt_poke(&gtout->pvBuffer, (void *)nullptr);
            tt_poke(&gtout->cbBuffer, (ULONG)pending);
        } else if (pending > st_out.cbBuffer) {
            bool zero_cap = (st_out.cbBuffer == 0);
            c->pending_out = true; c->pending_st = st; c->pending_extra = extra;
            tt_poke(&gtout->cbBuffer, (ULONG)pending);
            return zero_cap ? SEC_E_INSUFFICIENT_MEMORY : SEC_E_BUFFER_TOO_SMALL;
        } else if (pending && (!st_out.pvBuffer || !tt_mem_writable(st_out.pvBuffer, pending) ||
                               !tt_poke_copy(st_out.pvBuffer, flight.data(), pending))) {
            c->pending_out = true; c->pending_st = st; c->pending_extra = extra;
            return SEC_E_INVALID_TOKEN;
        } else {
            if (pending) BIO_reset(c->wb);
            tt_poke(&gtout->cbBuffer, (ULONG)pending);
        }
        if (c->is_dtls && !c->dtls_started && pending) {
            if (tt::try_vec_grow(c->dtls_hello, flight.size())) {
                c->dtls_hello = flight;
                c->dtls_retrans_seq = c->dtls_hello.size() > 10 ? c->dtls_hello[10] : 0;
                c->dtls_started = true;
            }
        }
    }
    if (alert_i >= 0 && tt_mem_writable(&out_s.guest[alert_i], sizeof(SecBuffer))) {
        tt_poke(&out_s.guest[alert_i].cbBuffer, (ULONG)0);
        if (req & ISC_REQ_ALLOCATE_MEMORY) tt_poke(&out_s.guest[alert_i].pvBuffer, (void *)nullptr);
    }
    if (BIO_ctrl_pending(c->wb) == 0) {
        c->pending_out = false; c->pending_st = SEC_E_OK; c->pending_extra = 0;
    } else {
        c->pending_out = true; c->pending_st = st; c->pending_extra = extra;
    }
    if (extra && has_in) {
        if (int ei = snap_find(in_s, SECBUFFER_EMPTY); ei >= 0) put_buf(&in_s.guest[ei], SECBUFFER_EXTRA, extra);
    }   /* bytes past the handshake: the program passes them to DecryptMessage */
    /* the ISC_RET_* bits mirror the ISC_REQ_* bits Schannel honours (clients compare them) */
    if (attr) tt_poke(attr, (ULONG)((req & 0x0009C5FFu) | 0x8000u /* STREAM */ | (c->is_dtls ? ISC_REQ_DATAGRAM : 0u)));
    const int64_t forever = (c->is_dtls && is_new) ? 0ll : 0x7FFFFFFFFFFFFFFFll;
    if (expiry) tt_poke_copy(expiry, &forever, sizeof forever);
    if (__builtin_expect(tt_debug, 0) && st == SEC_E_OK && c->done && !c->closed) {
        const SSL_CIPHER *ci = SSL_get_current_cipher(c->ssl);
        TT_TRACE("Schannel: %s connected, %s %s\n", c->target.c_str(), SSL_get_version(c->ssl), ci ? SSL_CIPHER_get_name(ci) : "?");
    }
    return st;
}

__attribute__((noinline, cold)) void trace_ssl_error(const char *api, int e)
{
    char buf[256];
    ERR_error_string_n(ERR_peek_last_error(), buf, sizeof buf);
    tt_log("Schannel: %s: ssl_err=%d %s\n", api, e, buf);
}
/* EncryptMessage and DecryptMessage on a TLS context raise in the program for memory of it that is not there (Windows 11 26100,
 * sweep142 q1440.sspi_msg_tls12.*, tls13.*), so no lock and nothing that needs a destructor is held while they touch it: they have the
 * context only inside the noinline functions below. */
struct tls_look { ULONG hdr, trl; bool dtls; };   /* (trl: only when sealing) */
WINAPI __attribute__((noinline, cold)) bool tls_ready_slow(sch_ctx *c, bool seal, tls_look *t)
{
    CtxLock l(c);
    if (!c->done) return false;
    if (!seal) {
        t->hdr = t->dtls ? 13 : __atomic_load_n(&c->rec_hdr, __ATOMIC_RELAXED);
        return true;
    }
    if (c->manual) accept_peer(c);
    record_overhead(c->ssl, &t->hdr, &t->trl);
    if (!SSL_in_init(c->ssl) && (!c->manual || c->accepted)) {
        __atomic_store_n(&c->seal_hdr, t->hdr, __ATOMIC_RELAXED);
        __atomic_store_n(&c->seal_trl, t->trl, __ATOMIC_RELAXED);
        __atomic_store_n(&c->ready_fast, true, __ATOMIC_RELEASE);
    }
    return true;
}
/* false: no TLS context, or (sealing) not connected yet */
TT_NOSP WINAPI __attribute__((noinline)) bool tls_ready(const SecHandle &h, bool seal, tls_look *t)
{
    ctx_ref c(ctx_table.get(h));
    if (!c || c->ntlm) return false;
    t->dtls = c->is_dtls;
    if (__builtin_expect(__atomic_load_n(&c->ready_fast, __ATOMIC_ACQUIRE), 1)) {
        t->hdr = seal ? __atomic_load_n(&c->seal_hdr, __ATOMIC_RELAXED)
                      : (t->dtls ? 13 : __atomic_load_n(&c->rec_hdr, __ATOMIC_RELAXED));
        t->trl = __atomic_load_n(&c->seal_trl, __ATOMIC_RELAXED);
        return true;
    }
    return tls_ready_slow(c.get(), seal, t);
}
static void tls_scratch_drain_hook(void);
TT_RETIRE_DRAIN_HOOK(g_tls_scratch_drain_hook, tls_scratch_drain_hook)
static void tls_scratch_repush_retired(void *p)
{
    auto *list = static_cast<RecScratch *>(p);
    if (!list) return;
    RecScratch *tail = list;
    while (tail->retired_next) tail = tail->retired_next;
    RecScratch *head = g_retired_scratch.load(std::memory_order_relaxed);
    do {
        tail->retired_next = head;
    } while (!g_retired_scratch.compare_exchange_weak(head, list, std::memory_order_release, std::memory_order_relaxed));
    tt_retire_drain_mark(&g_tls_scratch_drain_hook);
}
WINAPI __attribute__((noinline, cold)) void tls_scratch_drain_retired()
{
    if (__builtin_expect(g_retired_scratch.load(std::memory_order_acquire) == nullptr, 1)) return;
    if (__builtin_expect(tt_unwind_ending || tt_nosuspend || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_tls_scratch_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, tls_scratch_repush_retired, /*at_end=*/true);
    RecScratch *list = nullptr;
    {
        tt::NoStop ns;
        list = g_retired_scratch.exchange(nullptr, std::memory_order_acq_rel);
        repush.held(list);
    }
    while (list) {
        RecScratch *cur = list;
        {
            tt::NoStop ns;
            list = cur->retired_next;
            repush.held(list);
            cur->retired_next = nullptr;
        }
        free(cur);
    }
    repush.end();
}
static void tls_scratch_drain_hook(void) { tls_scratch_drain_retired(); }
static void tls_scratch_wipe_retire(void *p)
{
    RecScratch *rs = (RecScratch *)p;
    if (!rs) return;
    explicit_bzero(rs->data, rs->cap);
    RecScratch *head = g_retired_scratch.load(std::memory_order_relaxed);
    do {
        rs->retired_next = head;
    } while (!g_retired_scratch.compare_exchange_weak(head, rs, std::memory_order_release, std::memory_order_relaxed));
    tt_retire_drain_mark(&g_tls_scratch_drain_hook);
}
static void tls_scratch_wipe_free(void *p)
{
    RecScratch *rs = (RecScratch *)p;
    if (!rs) return;
    explicit_bzero(rs->data, rs->cap);
    free(rs);
}
WINAPI __attribute__((noinline, cold)) RecScratch *tls_scratch_grow(RecScratch *rs, size_t need)
{
    tls_scratch_wipe_free(rs);
    if (need > SIZE_MAX - sizeof(RecScratch)) return nullptr;
    RecScratch *grown = (RecScratch *)malloc(sizeof(RecScratch) + need);
    if (!grown) return nullptr;
    grown->retired_next = nullptr;
    grown->cap = need;
    return grown;
}
/* Steal or lazily grow a per-direction TLS record scratch buffer (no artificial cap). */
TT_NOSP WINAPI __attribute__((noinline)) RecScratch *tls_scratch_take(const SecHandle &h, bool enc, size_t need)
{
    if (__builtin_expect(g_retired_scratch.load(std::memory_order_relaxed) != nullptr, 0))
        tls_scratch_drain_retired();
    RecScratch *rs = nullptr;
    if (ctx_ref c{ctx_table.get(h)}) {
        auto &slot = enc ? c->enc_scratch : c->dec_scratch;
        rs = slot.exchange(nullptr, std::memory_order_acquire);
    }
    if (__builtin_expect(!rs || rs->cap < need, 0)) return tls_scratch_grow(rs, need);
    return rs;
}
WINAPI __attribute__((noinline, cold)) void tls_scratch_free_cold(RecScratch *rs) { tls_scratch_wipe_free(rs); }
TT_NOSP WINAPI __attribute__((noinline)) void tls_scratch_put(const SecHandle &h, bool enc, RecScratch *rs)
{
    if (!rs) return;
    if (ctx_ref c{ctx_table.get(h)}) {
        auto &slot = enc ? c->enc_scratch : c->dec_scratch;
        if (RecScratch *old = slot.exchange(rs, std::memory_order_acq_rel)) tls_scratch_free_cold(old);
        return;
    }
    tls_scratch_free_cold(rs);
}
/* the plaintext at the start of rec becomes the record */
WINAPI __attribute__((noinline)) SECURITY_STATUS tls_seal(const SecHandle &h, uint8_t *rec, size_t cap, ULONG hdr, ULONG len, ULONG trl_cap, ULONG *trl)
{
    ctx_ref c(ctx_table.get(h));
    if (!c) return SEC_E_INVALID_HANDLE;
    CtxLock l(c.get());
    /* NCJ-2 (Win11 26100 sweep470 end12/end13): EncryptMessage on closed connection -> SEC_E_CONTEXT_EXPIRED */
    if (c->peer_closed || (c->closed && !SSL_is_server(c->ssl))) return SEC_E_CONTEXT_EXPIRED;
    /* the answer to a KeyUpdate (DecryptMessage said SEC_I_RENEGOTIATE) goes out through InitializeSecurityContext, and
     * before any record made with the new key (bug: it was thrown away here, which ended the connection). INFERRED, not
     * measured: that a call before it is refused, and with this code; Windows question 99. */
    if (BIO_ctrl_pending(c->wb)) return SEC_E_INTERNAL_ERROR;
    ERR_clear_error();
    int r = SSL_write(c->ssl, rec, (int)len);
    if (r <= 0) {
        if (__builtin_expect(tt_debug, 0)) trace_ssl_error("EncryptMessage", SSL_get_error(c->ssl, r));
        return SEC_E_INTERNAL_ERROR;
    }
    size_t n = BIO_ctrl_pending(c->wb);
    if (n < (size_t)hdr + len || n - hdr - len > trl_cap || n > cap) {
        BIO_reset(c->wb);
        TT_TRACE("Schannel: record layout %zu incompatible with hdr=%u data=%u trl_cap=%u\n", n, hdr, len, trl_cap);
        return SEC_E_INTERNAL_ERROR;
    }
    *trl = (ULONG)(n - hdr - len);
    BIO_read(c->wb, rec, (int)n);
    return SEC_E_OK;
}
/* the record at the start of rec becomes its plaintext (*got bytes). *token: it belongs to a new handshake, nothing was done with
 * it, the program hands it to AcceptSecurityContext or InitializeSecurityContext */
WINAPI __attribute__((noinline)) SECURITY_STATUS tls_open(const SecHandle &h, uint8_t *rec, size_t len, size_t cap, size_t *got, bool *token)
{
    ctx_ref c(ctx_table.get(h));
    if (!c) return SEC_E_INVALID_HANDLE;
    CtxLock l(c.get());
    if (c->manual && c->done) accept_peer(c.get());   /* before SSL_read: TLS 1.3 tickets arrive in it */
    int shut = -1;   /* a server's request for a new handshake: SSL_get_shutdown before it */
    if (__builtin_expect(rec[0] != 0x17, 0) && c->done && !c->closed && !c->is_dtls && SSL_version(c->ssl) <= TLS1_2_VERSION) {
        if ((rec[0] == 0x16 || rec[0] == 0x14) && (SSL_renegotiate_pending(c->ssl) || (rec[0] == 0x16 && SSL_is_server(c->ssl)))) { *token = true; return SEC_I_RENEGOTIATE; }
        /* OpenSSL checks and drops handshake messages once it has sent a close_notify. Else it would refuse the request, or begin
         * the handshake here, and on Windows messages still go out until the program calls InitializeSecurityContext (recorded) */
        if (rec[0] == 0x16 && !SSL_is_server(c->ssl)) SSL_set_shutdown(c->ssl, (shut = SSL_get_shutdown(c->ssl)) | SSL_SENT_SHUTDOWN);
    }
    BIO_write(c->rb, rec, (int)len);
    SECURITY_STATUS st = SEC_E_OK;
    for (;;) {
        ERR_clear_error();
        int r = SSL_read(c->ssl, rec + *got, (int)(cap - *got));
        if (r > 0) { *got += (size_t)r; continue; }
        int e = SSL_get_error(c->ssl, r);
        if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) break;   /* the record is used up */
        if (e == SSL_ERROR_ZERO_RETURN) { c->peer_closed = true; st = SEC_I_CONTEXT_EXPIRED; break; }   /* close_notify */
        if (__builtin_expect(tt_debug, 0)) trace_ssl_error("DecryptMessage", e);
        if (c->tried_resume) { sess_cache_evict(c->cred_h, c->target, c->min_ver, c->max_ver, c->kind()); c->tried_resume = false; }
        if (shut >= 0) SSL_set_shutdown(c->ssl, shut);
        return SEC_E_DECRYPT_FAILURE;
    }
    if (shut >= 0) {
        SSL_set_shutdown(c->ssl, shut);
        c->hello_asked = true;
        return SEC_I_RENEGOTIATE;
    }
    /* Flush a pending TLS 1.3 KeyUpdate reply into c->wb and signal SEC_I_RENEGOTIATE
     * instead of dropping c->wb (which would desynchronize traffic keys). */
    if (st == SEC_E_OK && SSL_get_key_update_type(c->ssl) != SSL_KEY_UPDATE_NONE) {
        size_t wr = 0;
        (void)SSL_write_ex(c->ssl, "", 0, &wr);
    }
    if (st == SEC_E_OK && BIO_ctrl_pending(c->wb) > 0) st = SEC_I_RENEGOTIATE;
    return st;
}
static WINAPI __attribute__((noinline, cold)) void sch_raise_fault(bool write) { tt_raise_guest_fault(write); }
static inline void sch_guest_read(void *dst, const void *src, size_t n)
{
    while (__builtin_expect(!tt_peek_copy(dst, src, n), 0)) sch_raise_fault(false);
}
static inline void sch_guest_write(void *dst, const void *src, size_t n)
{
    while (__builtin_expect(!tt_poke_copy(dst, src, n), 0)) sch_raise_fault(true);
}
static inline void sch_guest_touch(void *p, size_t n)
{
    const uintptr_t a = (uintptr_t)p, last = a + n - 1 < a ? ~(uintptr_t)0 : a + n - 1;
    for (uintptr_t at = a;; at = (at | 4095u) + 1) {
        while (__builtin_expect(!tt_touch_write_byte((void *)at), 0)) sch_raise_fault(true);
        if ((at | 4095u) >= last) return;
    }
}
/* a copy of the message's description, as snap_bufdesc makes it; one that cannot be read raises */
TT_NOSP WINAPI bool read_bufdesc(SecBufferDesc *d, SecBufSnap &s)
{
    SecBufferDesc hd;
    sch_guest_read(&hd, d, sizeof hd);
    if (!hd.cBuffers || hd.cBuffers > 64) return false;
    sch_guest_read(s.bufs, hd.pBuffers, (size_t)hd.cBuffers * sizeof(SecBuffer));
    s.version = hd.ulVersion; s.guest = hd.pBuffers; s.count = hd.cBuffers;
    return true;
}
TT_NOSP WINAPI __attribute__((noinline)) SECURITY_STATUS tls_encrypt(const SecHandle &h, SecBufferDesc *d, const tls_look &t)
{
    SecBufSnap s;
    if (!read_bufdesc(d, s)) return SEC_E_INVALID_TOKEN;
    int hi = snap_find(s, SECBUFFER_STREAM_HEADER);
    int di = snap_find(s, SECBUFFER_DATA);
    int ti = snap_find(s, SECBUFFER_STREAM_TRAILER);
    if (hi < 0 || di < 0 || ti < 0) return SEC_E_INVALID_TOKEN;
    const SecBuffer hb = s.bufs[hi], db = s.bufs[di], tb = s.bufs[ti];
    if (db.cbBuffer > 16384) return SEC_E_ENCRYPT_FAILURE;   /* Win11 26100 q1440.sspi_sizes.EncryptMessage.*.16385_bytes */
    ULONG hdr = 0, trl = 0;
    if (db.cbBuffer) {
        const size_t need = std::max<size_t>(16384u + 512u, (size_t)db.cbBuffer + 512u);
        if (__builtin_expect(g_retired_scratch.load(std::memory_order_relaxed) != nullptr, 0))
            tls_scratch_drain_retired();
        tt::UnwindUndo rec_undo((void *)nullptr, tls_scratch_wipe_retire, /*at_end=*/true);
        RecScratch *rs = nullptr;
        {
            tt::NoStop ns;
            rs = tls_scratch_take(h, true, need);
            if (rs) rec_undo.held(rs);
        }
        if (!rs) return SEC_E_INSUFFICIENT_MEMORY;
        struct ScratchPut {
            const SecHandle &h; RecScratch *rs; tt::UnwindUndo &undo;
            ~ScratchPut() { tt::NoStop ns; undo.end(); tls_scratch_put(h, true, rs); }
        } put_guard{ h, rs, rec_undo };
        uint8_t *rec = rs->data;
        const size_t rec_cap = rs->cap;
        /* Read data before size check so bad/NULL data raises AV even with mismatched header/trailer sizes (q1440.enc.*.data_NULL) */
        sch_guest_read(rec, db.pvBuffer, db.cbBuffer);
        /* Win11 26100 q1440.enc.* & q1440.order.EncryptMessage: header must match exactly; trailer must be >= t.trl (shrunk on output) */
        if (hb.cbBuffer != t.hdr || tb.cbBuffer < t.trl) return SEC_E_ENCRYPT_FAILURE;
        hdr = t.hdr;
        if (SECURITY_STATUS st = tls_seal(h, rec, rec_cap, hdr, db.cbBuffer, tb.cbBuffer, &trl)) return st;
        sch_guest_write(hb.pvBuffer, rec, hdr);
        sch_guest_write(db.pvBuffer, rec + hdr, db.cbBuffer);
        sch_guest_write(tb.pvBuffer, rec + hdr + db.cbBuffer, trl);
    } else if (hb.cbBuffer != t.hdr || tb.cbBuffer < t.trl) {
        return SEC_E_ENCRYPT_FAILURE;
    }
    sch_guest_write(&s.guest[hi].cbBuffer, &hdr, sizeof hdr);
    sch_guest_write(&s.guest[ti].cbBuffer, &trl, sizeof trl);
    return SEC_E_OK;
}
TT_NOSP WINAPI __attribute__((noinline)) SECURITY_STATUS tls_decrypt(const SecHandle &h, SecBufferDesc *d, const tls_look &t)
{
    const bool dtls = t.dtls;
    SecBufSnap s;
    if (!read_bufdesc(d, s)) return SEC_E_INVALID_TOKEN;
    int di = snap_find(s, SECBUFFER_DATA);
    if (di < 0 || !s.bufs[di].pvBuffer) return SEC_E_INVALID_TOKEN;   /* (recorded: null data raises only in EncryptMessage) */
    uint8_t *p = (uint8_t *)s.bufs[di].pvBuffer;
    size_t total = s.bufs[di].cbBuffer, need;
    uint8_t head[13];
    sch_guest_read(head, p, std::min<size_t>(total, 13));
    size_t len = first_record(head, total, &need, dtls);
    if (!len) {
        if (total < 5) need = t.hdr - total;   /* recorded: 10 of 13 when 3 bytes are there */
        /* SCN-3 (Win11 26100 q1440.feed.*half_a_data_record): mark both the data buffer and the first empty buffer SECBUFFER_MISSING */
        put_buf(&s.guest[di], SECBUFFER_MISSING, need);
        for (ULONG i = 0; i < s.count; i++) if (btype(s.bufs[i]) == SECBUFFER_EMPTY) { put_buf(&s.guest[i], SECBUFFER_MISSING, need); break; }
        return SEC_E_INCOMPLETE_MESSAGE;
    }
    if (s.count < 4) return SEC_E_INVALID_TOKEN;   /* header, data, trailer, extra */
    constexpr size_t REC_INIT = 16384u + 2048u + 13u;
    const size_t scratch_need = std::max<size_t>(len, REC_INIT);
    if (__builtin_expect(g_retired_scratch.load(std::memory_order_relaxed) != nullptr, 0))
        tls_scratch_drain_retired();
    tt::UnwindUndo rec_undo((void *)nullptr, tls_scratch_wipe_retire, /*at_end=*/true);
    RecScratch *rs = nullptr;
    {
        tt::NoStop ns;
        rs = tls_scratch_take(h, false, scratch_need);
        if (rs) rec_undo.held(rs);
    }
    if (!rs) return SEC_E_INSUFFICIENT_MEMORY;
    struct ScratchPut {
        const SecHandle &h; RecScratch *rs; tt::UnwindUndo &undo;
        ~ScratchPut() { tt::NoStop ns; undo.end(); tls_scratch_put(h, false, rs); }
    } put_guard{ h, rs, rec_undo };
    uint8_t *rec = rs->data;
    const size_t rec_cap = rs->cap;
    sch_guest_read(rec, p, len);
    sch_guest_touch(p, len);   /* before the record counts: recorded, the next message cannot be read then */
    size_t got = 0;
    bool token = false;
    SECURITY_STATUS st = tls_open(h, rec, len, rec_cap, &got, &token);
    if (st < 0) return st;
    /* in place, like Schannel: header, plaintext, trailer, then the bytes of the next records (a token itself too, q1440.reneg.*) */
    const ULONG hdr = (ULONG)std::min<size_t>(t.hdr, len);
    const size_t next = token ? 0 : len;
    if (got > len - hdr) got = len - hdr;
    const SecBuffer b[4] = { { hdr, SECBUFFER_STREAM_HEADER, p }, { (ULONG)got, SECBUFFER_DATA, p + hdr },
                             { (ULONG)(len - hdr - got), SECBUFFER_STREAM_TRAILER, p + hdr + got },
                             { (ULONG)(total - next), (ULONG)(total > next ? SECBUFFER_EXTRA : SECBUFFER_EMPTY), total > next ? p + next : nullptr } };
    sch_guest_write(p + hdr, rec, got);
    sch_guest_write(s.guest, b, sizeof b);   /* recorded: the record has counted when the array turns out to be read-only */
    return st;
}
/* Helper with no C++ destructors in frame so tt_guest_read can raise AV cleanly */
__attribute__((noinline)) void raise_null_desc(SecBufferDesc *d)
{
    SecBufferDesc tmp;
    tt_guest_read(&tmp, d, sizeof tmp);
}
__attribute__((noinline)) bool ntlm_done_check(const SecHandle &h, bool *is_ntlm_out)
{
    ctx_ref c(ctx_table.get(h));
    if (!c) { *is_ntlm_out = false; return false; }
    *is_ntlm_out = c->ntlm;
    if (!c->ntlm) return false;
    tt::SysvScopedLock l(c->lock);
    return c->done;
}
/* a message for a context that is no (connected) TLS one: checks handle & done first, raises on NULL desc for finished NTLM (q1440.order.*) */
WINAPI __attribute__((noinline)) SECURITY_STATUS other_message(SecHandle h, bool seal, ULONG qop, SecBufferDesc *d, ULONG seq, ULONG *pfQOP)
{
    bool is_ntlm = false;
    if (!ntlm_done_check(h, &is_ntlm)) return SEC_E_INVALID_HANDLE;
    if (!d) raise_null_desc(d);
    if (!tt_mem_readable(d, sizeof(SecBufferDesc))) return SEC_E_INVALID_TOKEN;
    ctx_ref c(ctx_table.get(h));
    if (!c || !c->ntlm) return SEC_E_INVALID_HANDLE;
    SecBufSnap s;
    if (!snap_bufdesc(d, s, false, true)) return SEC_E_INVALID_TOKEN;
    return seal ? ntlm_encrypt(c.get(), qop, d, seq) : ntlm_decrypt(c.get(), d, seq, pfQOP);
}

/* SECPKG_ATTR_REMOTE_CERT_CONTEXT: the leaf as a crypt32 context; its store holds the server's chain */
void *remote_cert(sch_ctx *c)
{
    X509 *leaf = SSL_get1_peer_certificate(c->ssl);
    if (!leaf) return nullptr;
    void *ctx = (void *)tt_tls_cert_context_with_chain(leaf, conn_chain(c));
    X509_free(leaf);
    return ctx;
}
/* SECPKG_ATTR_LOCAL_CERT_CONTEXT: the local endpoint's certificate as a crypt32 context */
void *local_cert(sch_ctx *c)
{
    typedef void *(WINAPI *open_fn)(const char *, DWORD, ULONG_PTR, DWORD, const void *);
    typedef BOOL (WINAPI *add_fn)(void *, DWORD, const BYTE *, DWORD, DWORD, void **);
    typedef BOOL (WINAPI *close_fn)(void *, DWORD);
    open_fn open = (open_fn)SCH_CACHED_BUILTIN("crypt32", "CertOpenStore");
    add_fn add = (add_fn)SCH_CACHED_BUILTIN("crypt32", "CertAddEncodedCertificateToStore");
    close_fn close = (close_fn)SCH_CACHED_BUILTIN("crypt32", "CertCloseStore");
    X509 *leaf = c->ssl ? SSL_get_certificate(c->ssl) : nullptr;
    if (!leaf || !open || !add) return nullptr;
    void *store = open((const char *)2 /* CERT_STORE_PROV_MEMORY */, 0, 0, 0, nullptr);
    if (!store) return nullptr;
    unsigned char *der = nullptr; int n = i2d_X509(leaf, &der);
    void *ctx = nullptr;
    if (n > 0) add(store, 0x10001, der, (DWORD)n, 4 /* CERT_STORE_ADD_ALWAYS */, &ctx);
    OPENSSL_free(der);
    if (close) close(store, 0);
    return ctx;
}
} // namespace
static WINAPI SECURITY_STATUS tt_QuerySecurityPackageInfoW(const WCHAR *name, SecPkgInfoW **info);
static WINAPI SECURITY_STATUS tt_QuerySecurityPackageInfoA(const char *name, SecPkgInfoA **info);
namespace {
WINAPI SECURITY_STATUS query_attr(SecHandle *h, ULONG attr, void *buf, bool wide)
{
    ctx_ref c = get_ctx(h);
    if (!c) return SEC_E_INVALID_HANDLE;
    if (!buf) return SEC_E_INVALID_PARAMETER;
    bool is_ntlm = false, is_done = false, is_server = false, is_dtls = false;
    ULONG ntlm_flags = 0;
    {
        tt::SysvScopedLock l(c->lock);
        is_ntlm = c->ntlm;
        is_done = c->done;
        is_server = c->ntlm_server;
        is_dtls = c->is_dtls;
        ntlm_flags = c->ntlm_flags;
    }
    auto dup_str = [&](const char *s) -> void * {
        size_t len = strlen(s) + 1;
        if (wide) {
            WCHAR *w = (WCHAR *)out_alloc(len * sizeof(WCHAR));
            if (!w) return nullptr;
            for (size_t i = 0; i < len; i++) w[i] = (WCHAR)(unsigned char)s[i];
            return w;
        }
        char *a = (char *)out_alloc(len);
        if (!a) return nullptr;
        memcpy(a, s, len);
        return a;
    };
    if (is_ntlm) {
        if (!is_done) return SEC_E_INVALID_HANDLE;
        if (attr == 0 /* SECPKG_ATTR_SIZES */) {
            if (!tt_mem_writable(buf, 16)) return SEC_E_INVALID_PARAMETER;
            ULONG s[4] = { 2888, NTLM_SIG_SIZE, ntlm_flags & 0x20u ? 1u : 0u /* cbBlockSize: 1 with SEAL, on both sides (Win11 26100) */, NTLM_TRAILER_SIZE };
            return tt_poke_copy(buf, s, sizeof s) ? SEC_E_OK : SEC_E_INVALID_PARAMETER;
        }
        if (attr == 14 /* SECPKG_ATTR_FLAGS */) {
            if (!tt_mem_writable(buf, sizeof(ULONG))) return SEC_E_INVALID_PARAMETER;
            /* (own logon: MUTUAL_AUTH too; the server cannot tell that yet, W19-78) */
            ULONG f = ntlm_flags & 0x30u ? (is_server ? 0x2000Cu : c->has_auth_id ? 0x1000Cu : 0x1000Eu) | (ntlm_flags & 0x20u ? 0x10u : 0u) : 0u;
            return tt_poke_copy(buf, &f, sizeof f) ? SEC_E_OK : SEC_E_INVALID_PARAMETER;
        }
        if (attr == 5 /* SECPKG_ATTR_KEY_INFO */) {
            struct KeyInfo { void *sig_name, *enc_name; ULONG key_size, sig_alg, enc_alg; };
            if (!tt_mem_writable(buf, sizeof(KeyInfo))) return SEC_E_INVALID_PARAMETER;
            void *sn = dup_str("HMAC-MD5");
            void *en = dup_str("RSADSI RC4");
            if (!sn || !en) { ctx_buf_free(sn); ctx_buf_free(en); return SEC_E_INSUFFICIENT_MEMORY; }
            KeyInfo ki = { sn, en, 128u, 0xFFFFFF76u, 0x6801u /* CALG_RC4 */ };
            if (!tt_poke_copy(buf, &ki, sizeof ki)) { ctx_buf_free(sn); ctx_buf_free(en); return SEC_E_INVALID_PARAMETER; }
            return SEC_E_OK;
        }
        if (attr == 9 /* SECPKG_ATTR_SESSION_KEY */) {
            struct SessionKey { ULONG len; uint8_t *key; };
            if (!tt_mem_writable(buf, sizeof(SessionKey))) return SEC_E_INVALID_PARAMETER;
            uint8_t *k = (uint8_t *)out_alloc(16);
            if (!k) return SEC_E_INSUFFICIENT_MEMORY;
            { tt::SysvScopedLock l(c->lock); memcpy(k, c->sign_key, 16); }
            SessionKey sk = { 16u, k };
            if (!tt_poke_copy(buf, &sk, sizeof sk)) { ctx_buf_free_wipe(k, 16); return SEC_E_INVALID_PARAMETER; }
            return SEC_E_OK;
        }
        if (attr == 10 /* SECPKG_ATTR_PACKAGE_INFO */) {
            if (!tt_mem_writable(buf, sizeof(void *))) return SEC_E_INVALID_PARAMETER;
            void *pi = nullptr;
            SECURITY_STATUS st = wide ? tt_QuerySecurityPackageInfoW((const WCHAR *)u"NTLM", (SecPkgInfoW **)&pi)
                                      : tt_QuerySecurityPackageInfoA("NTLM", (SecPkgInfoA **)&pi);
            if (st == SEC_E_OK && !tt_poke_copy(buf, &pi, sizeof pi)) { ctx_buf_free(pi); return SEC_E_INVALID_PARAMETER; }
            return st;
        }
        if (attr == 12 /* SECPKG_ATTR_NEGOTIATION_INFO */) {
            struct NegoInfo { void *pkg_info; ULONG state; };
            if (!tt_mem_writable(buf, sizeof(NegoInfo))) return SEC_E_INVALID_PARAMETER;
            void *pi = nullptr;
            SECURITY_STATUS st = wide ? tt_QuerySecurityPackageInfoW((const WCHAR *)u"NTLM", (SecPkgInfoW **)&pi)
                                      : tt_QuerySecurityPackageInfoA("NTLM", (SecPkgInfoA **)&pi);
            if (st != SEC_E_OK) return st;
            NegoInfo ni = { pi, 0u /* SECPKG_NEGOTIATION_COMPLETE */ };
            if (!tt_poke_copy(buf, &ni, sizeof ni)) { ctx_buf_free(pi); return SEC_E_INVALID_PARAMETER; }
            return SEC_E_OK;
        }
        return SEC_E_UNSUPPORTED_FUNCTION;
    }
    auto copy_w = [](WCHAR *dst, size_t cap, const char *s) {
        size_t i = 0;
        if (s) {
            for (; s[i] && i + 1 < cap; i++) dst[i] = (WCHAR)(unsigned char)s[i];
        }
        dst[i] = 0;
    };
    /* Win11 26100 q1440.attr.*: attr 0x22 (SECPKG_ATTR_DTLS_MTU) -> 80090304 on TLS; unfinished allows only 0x0a, 0x0c (0x06 -> 80090302, rest -> 80090301) */
    if (attr == 0x22 /* SECPKG_ATTR_DTLS_MTU */ && !is_dtls) return SEC_E_INTERNAL_ERROR;
    if (!is_done) {
        if (attr == 12 /* SECPKG_ATTR_NEGOTIATION_INFO */) {
            if (!tt_mem_writable(buf, sizeof(void *) + sizeof(ULONG))) return SEC_E_INVALID_PARAMETER;
            void *pi = nullptr;
            SECURITY_STATUS st = wide ? tt_QuerySecurityPackageInfoW((const WCHAR *)u"Microsoft Unified Security Protocol Provider", (SecPkgInfoW **)&pi)
                                      : tt_QuerySecurityPackageInfoA("Microsoft Unified Security Protocol Provider", (SecPkgInfoA **)&pi);
            if (st != SEC_E_OK) return st;
            ULONG state = 1u /* SECPKG_NEGOTIATION_IN_PROGRESS */;
            if (!tt_poke_copy(buf, &pi, sizeof pi) || !tt_poke_copy((uint8_t *)buf + sizeof pi, &state, sizeof state)) {
                ctx_buf_free(pi);
                return SEC_E_INVALID_PARAMETER;
            }
            return SEC_E_OK;
        }
        if (attr == 6) return SEC_E_UNSUPPORTED_FUNCTION;
        if (attr != 10 /* SECPKG_ATTR_PACKAGE_INFO */ && !(attr == 0x22 /* SECPKG_ATTR_DTLS_MTU */ && is_dtls)) return SEC_E_INVALID_HANDLE;
    }
    auto x509_name_str = [](const X509_NAME *nm) -> std::string {
        if (!nm) return {};
        BIO *b = BIO_new(BIO_s_mem());
        if (!b) return {};
        X509_NAME_print_ex(b, nm, 0, XN_FLAG_RFC2253);
        char *p = nullptr;
        long len = BIO_get_mem_data(b, &p);
        std::string res = (p && len > 0) ? std::string(p, (size_t)len) : std::string();
        BIO_free(b);
        return res;
    };
    switch (attr) {
    case 1: case 6: {   /* SECPKG_ATTR_NAMES, SECPKG_ATTR_AUTHORITY (client only when peer cert exists; server without client cert -> 80090302) */
        if (!tt_mem_writable(buf, sizeof(void *))) return SEC_E_INVALID_PARAMETER;
        X509 *cert = nullptr;
        {
            tt::SysvScopedLock l(c->lock);
            if (!c->ssl || SSL_is_server(c->ssl)) return SEC_E_UNSUPPORTED_FUNCTION;
            cert = SSL_get0_peer_certificate(c->ssl);
            if (!cert && c->resume_chain && sk_X509_num(c->resume_chain) > 0) cert = sk_X509_value(c->resume_chain, 0);
            if (!cert) return SEC_E_UNSUPPORTED_FUNCTION;
            X509_up_ref(cert);
        }
        std::string nm = x509_name_str(attr == 1 ? X509_get_subject_name(cert) : X509_get_issuer_name(cert));
        X509_free(cert);
        void *s = dup_str(nm.c_str());
        if (!s) return SEC_E_INSUFFICIENT_MEMORY;
        if (!tt_poke_copy(buf, &s, sizeof s)) { ctx_buf_free(s); return SEC_E_INVALID_PARAMETER; }
        return SEC_E_OK;
    }
    case 2: {   /* SECPKG_ATTR_LIFESPAN */
        struct Lifespan { int64_t start, expiry; };
        if (!tt_mem_writable(buf, sizeof(Lifespan))) return SEC_E_INVALID_PARAMETER;
        Lifespan ls = { 0, 0x7FFFFFFFFFFFFFFFll };
        return tt_poke_copy(buf, &ls, sizeof ls) ? SEC_E_OK : SEC_E_INVALID_PARAMETER;
    }
    case 7: {   /* SECPKG_ATTR_PROTO_INFO */
        struct ProtoInfo { void *name; ULONG major, minor; };
        if (!tt_mem_writable(buf, sizeof(ProtoInfo))) return SEC_E_INVALID_PARAMETER;
        const char *pname = "TLS 1.2"; ULONG maj = 3, min = 3;
        {
            tt::SysvScopedLock l(c->lock);
            int v = c->ssl ? SSL_version(c->ssl) : TLS1_2_VERSION;
            if (v == TLS1_3_VERSION) { pname = "TLS 1.3"; maj = 3; min = 4; }
            else if (v == DTLS1_2_VERSION) { pname = "DTLS 1.2"; maj = 1; min = 2; }
            else if (v == DTLS1_VERSION) { pname = "DTLS 1.0"; maj = 1; min = 0; }
        }
        void *ns = dup_str(pname);
        if (!ns) return SEC_E_INSUFFICIENT_MEMORY;
        ProtoInfo pi = { ns, maj, min };
        if (!tt_poke_copy(buf, &pi, sizeof pi)) { ctx_buf_free(ns); return SEC_E_INVALID_PARAMETER; }
        return SEC_E_OK;
    }
    case 0x12: /* SECPKG_ATTR_ACCESS_TOKEN */
        return SEC_E_NO_IMPERSONATION;
    case 0x24: {   /* SECPKG_ATTR_NEGOTIATED_TLS_EXTENSIONS */
        struct NegTlsExt { ULONG count; USHORT *exts; };
        if (!tt_mem_writable(buf, sizeof(NegTlsExt))) return SEC_E_INVALID_PARAMETER;
        NegTlsExt ne = { 0, nullptr };
        return tt_poke_copy(buf, &ne, sizeof ne) ? SEC_E_OK : SEC_E_INVALID_PARAMETER;
    }
    case 4: {   /* SECPKG_ATTR_STREAM_SIZES */
        if (!tt_mem_writable(buf, sizeof(StreamSizes))) return SEC_E_INVALID_PARAMETER;
        StreamSizes s = {};
        {
            tt::SysvScopedLock l(c->lock);
            if (!c->done) return SEC_E_INVALID_HANDLE;
            record_overhead(c->ssl, &s.cbHeader, &s.cbTrailer);
        }
        s.cbMaximumMessage = 16384; s.cBuffers = 4; s.cbBlockSize = 1;
        return tt_poke_copy(buf, &s, sizeof s) ? SEC_E_OK : SEC_E_INVALID_PARAMETER;
    }
    case 0x5a: {   /* SECPKG_ATTR_CONNECTION_INFO */
        if (!tt_mem_writable(buf, sizeof(ConnectionInfo))) return SEC_E_INVALID_PARAMETER;
        ConnectionInfo ci = {};
        {
            tt::SysvScopedLock l(c->lock);
            if (!c->done) return SEC_E_INVALID_HANDLE;
            int v = SSL_version(c->ssl);
            bool srv = SSL_is_server(c->ssl) != 0;
            ci.dwProtocol = v == TLS1_3_VERSION ? (srv ? SP_PROT_TLS1_3_SERVER : SP_PROT_TLS1_3_CLIENT)
                          : v == TLS1_2_VERSION ? (srv ? SP_PROT_TLS1_2_SERVER : SP_PROT_TLS1_2_CLIENT)
                          : v == TLS1_1_VERSION ? (srv ? SP_PROT_TLS1_1_SERVER : SP_PROT_TLS1_1_CLIENT)
                          : v == DTLS1_2_VERSION ? (srv ? SP_PROT_DTLS1_2_SERVER : SP_PROT_DTLS1_2_CLIENT)
                          : v == DTLS1_VERSION ? (srv ? SP_PROT_DTLS_SERVER : SP_PROT_DTLS_CLIENT)
                          : (srv ? SP_PROT_TLS1_0_SERVER : SP_PROT_TLS1_0_CLIENT);
            const SSL_CIPHER *cp = SSL_get_current_cipher(c->ssl);
            int bits = cp ? SSL_CIPHER_get_bits(cp, nullptr) : 0;
            const char *name = cp ? SSL_CIPHER_get_name(cp) : "";
            ci.aiCipher = strstr(name, "CHACHA") ? 0 : bits == 256 ? 0x6610 /* CALG_AES_256 */ : 0x660e /* CALG_AES_128 */;
            ci.dwCipherStrength = (DWORD)bits;
            ci.aiHash = strstr(name, "SHA384") ? 0x800d : 0x800c; ci.dwHashStrength = strstr(name, "SHA384") ? 384 : 256;
            ci.aiExch = strstr(name, "ECDHE") || v == TLS1_3_VERSION ? 0xae06 /* CALG_ECDH_EPHEM */ : strstr(name, "DHE") ? 0xaa02 : 0xa400;
            ci.dwExchStrength = 256;
        }
        return tt_poke_copy(buf, &ci, sizeof ci) ? SEC_E_OK : SEC_E_INVALID_PARAMETER;
    }
    case 0x64: {   /* SECPKG_ATTR_CIPHER_INFO */
        struct CipherInfo {
            DWORD dwVersion, dwProtocol, dwCipherSuite, dwBaseCipherSuite;
            WCHAR szCipherSuite[64], szCipher[64];
            DWORD dwCipherLen, dwCipherBlockLen;
            WCHAR szHash[64];
            DWORD dwHashLen;
            WCHAR szExchange[64];
            DWORD dwMinExchangeLen, dwMaxExchangeLen;
            WCHAR szCertificate[64];
            DWORD dwKeyType;
        };
        static_assert(sizeof(CipherInfo) == 680, "SecPkgContext_CipherInfo ABI size");
        if (!tt_mem_writable(buf, sizeof(CipherInfo))) return SEC_E_INVALID_PARAMETER;
        CipherInfo ci{};
        {
            tt::SysvScopedLock l(c->lock);
            if (!c->done || !c->ssl) return SEC_E_INVALID_HANDLE;
            int v = SSL_version(c->ssl);
            const SSL_CIPHER *cp = SSL_get_current_cipher(c->ssl);
            int bits = cp ? SSL_CIPHER_get_bits(cp, nullptr) : 0;
            const char *std_name = cp ? SSL_CIPHER_standard_name(cp) : nullptr;
            const char *name = (std_name && std_name[0]) ? std_name : (cp ? SSL_CIPHER_get_name(cp) : "");
            ci.dwVersion = 1u /* SECPKGCONTEXT_CIPHERINFO_V1 */;
            ci.dwProtocol = (DWORD)v;
            ci.dwCipherSuite = ci.dwBaseCipherSuite = cp ? (DWORD)SSL_CIPHER_get_protocol_id(cp) : 0u;
            copy_w(ci.szCipherSuite, 64, name);
            bool is_chacha = strstr(name, "CHACHA") != nullptr;
            bool is_3des = strstr(name, "3DES") != nullptr || strstr(name, "DES") != nullptr;
            copy_w(ci.szCipher, 64, is_chacha ? "CHACHA20" : is_3des ? "3DES" : "AES");
            ci.dwCipherLen = (DWORD)bits;
            ci.dwCipherBlockLen = is_chacha ? 1u : is_3des ? 8u : 16u;
            bool is_aead = is_chacha || strstr(name, "GCM") != nullptr || strstr(name, "CCM") != nullptr;
            if (!is_aead) {
                if (strstr(name, "SHA384")) { copy_w(ci.szHash, 64, "SHA384"); ci.dwHashLen = 384; }
                else if (strstr(name, "SHA256")) { copy_w(ci.szHash, 64, "SHA256"); ci.dwHashLen = 256; }
                else { copy_w(ci.szHash, 64, "SHA1"); ci.dwHashLen = 160; }
            }
            bool is_ecdh = (v == TLS1_3_VERSION) || strstr(name, "ECDHE") != nullptr || strstr(name, "ECDH") != nullptr;
            bool is_dh = !is_ecdh && (strstr(name, "DHE") != nullptr || strstr(name, "_DH_") != nullptr);
            copy_w(ci.szExchange, 64, is_ecdh ? "ECDH" : is_dh ? "DH" : "RSA");
            ci.dwMinExchangeLen = 0;
            ci.dwMaxExchangeLen = 65536;
            bool is_ecdsa = strstr(name, "ECDSA") != nullptr;
            X509 *cert = SSL_is_server(c->ssl) ? SSL_get_certificate(c->ssl) : SSL_get0_peer_certificate(c->ssl);
            if (!cert && !SSL_is_server(c->ssl) && c->resume_chain && sk_X509_num(c->resume_chain) > 0)
                cert = sk_X509_value(c->resume_chain, 0);
            if (cert) {
                EVP_PKEY *pk = X509_get0_pubkey(cert);
                if (pk) {
                    int bid = EVP_PKEY_get_base_id(pk);
                    if (bid == EVP_PKEY_EC) is_ecdsa = true;
                    else if (bid == EVP_PKEY_RSA || bid == EVP_PKEY_RSA_PSS) is_ecdsa = false;
                }
            }
            copy_w(ci.szCertificate, 64, is_ecdsa ? "ECDSA" : "RSA");
            if (is_ecdh) {
                int nid = (int)SSL_get_negotiated_group(c->ssl);
                ci.dwKeyType = (nid == NID_X25519) ? 0x1du
                             : (nid == NID_X9_62_prime256v1) ? 0x17u
                             : (nid == NID_secp384r1) ? 0x18u
                             : (nid == NID_secp521r1) ? 0x19u
                             : 0x17u;
            }
        }
        return tt_poke_copy(buf, &ci, sizeof ci) ? SEC_E_OK : SEC_E_INVALID_PARAMETER;
    }
    case 5: {   /* SECPKG_ATTR_KEY_INFO */
        struct KeyInfo { void *sig_name, *enc_name; ULONG key_size, sig_alg, enc_alg; };
        if (!tt_mem_writable(buf, sizeof(KeyInfo))) return SEC_E_INVALID_PARAMETER;
        const char *sig_s = "RSA", *enc_s = "AES";
        ULONG key_bits = 0, sig_alg = 0x2400u /* CALG_RSA_SIGN */, enc_alg = 0x660eu /* CALG_AES_128 */;
        {
            tt::SysvScopedLock l(c->lock);
            if (!c->done || !c->ssl) return SEC_E_INVALID_HANDLE;
            const SSL_CIPHER *cp = SSL_get_current_cipher(c->ssl);
            int bits = cp ? SSL_CIPHER_get_bits(cp, nullptr) : 0;
            const char *std_name = cp ? SSL_CIPHER_standard_name(cp) : nullptr;
            const char *name = (std_name && std_name[0]) ? std_name : (cp ? SSL_CIPHER_get_name(cp) : "");
            key_bits = (ULONG)bits;
            if (strstr(name, "CHACHA")) { enc_s = "CHACHA20"; enc_alg = 0u; }
            else if (strstr(name, "3DES")) { enc_s = "3DES"; enc_alg = 0x6603u /* CALG_3DES */; }
            else { enc_s = "AES"; enc_alg = (bits >= 256) ? 0x6610u /* CALG_AES_256 */ : 0x660eu /* CALG_AES_128 */; }
            bool is_ecdsa = strstr(name, "ECDSA") != nullptr;
            X509 *cert = SSL_is_server(c->ssl) ? SSL_get_certificate(c->ssl) : SSL_get0_peer_certificate(c->ssl);
            if (!cert && !SSL_is_server(c->ssl) && c->resume_chain && sk_X509_num(c->resume_chain) > 0)
                cert = sk_X509_value(c->resume_chain, 0);
            if (cert) {
                EVP_PKEY *pk = X509_get0_pubkey(cert);
                if (pk) {
                    int bid = EVP_PKEY_get_base_id(pk);
                    if (bid == EVP_PKEY_EC) is_ecdsa = true;
                    else if (bid == EVP_PKEY_RSA || bid == EVP_PKEY_RSA_PSS) is_ecdsa = false;
                }
            }
            if (is_ecdsa) { sig_s = "ECDSA"; sig_alg = 0x2203u /* CALG_ECDSA */; }
        }
        void *sn = dup_str(sig_s);
        void *en = dup_str(enc_s);
        if (!sn || !en) { ctx_buf_free(sn); ctx_buf_free(en); return SEC_E_INSUFFICIENT_MEMORY; }
        KeyInfo ki = { sn, en, key_bits, sig_alg, enc_alg };
        if (!tt_poke_copy(buf, &ki, sizeof ki)) { ctx_buf_free(sn); ctx_buf_free(en); return SEC_E_INVALID_PARAMETER; }
        return SEC_E_OK;
    }
    case 0x59: {   /* SECPKG_ATTR_ISSUER_LIST_EX */
        struct CertNameBlob { DWORD cbData; uint8_t *pbData; };
        struct IssuerListEx { CertNameBlob *aIssuers; DWORD cIssuers; };
        if (!tt_mem_writable(buf, sizeof(IssuerListEx))) return SEC_E_INVALID_PARAMETER;
        std::vector<std::vector<uint8_t>> ders;
        {
            tt::SysvScopedLock l(c->lock);
            if (!c->ssl) return SEC_E_INVALID_HANDLE;
            STACK_OF(X509_NAME) *list = SSL_get_client_CA_list(c->ssl);
            int n = list ? sk_X509_NAME_num(list) : 0;
            for (int i = 0; i < n; i++) {
                X509_NAME *nm = sk_X509_NAME_value(list, i);
                int len = nm ? i2d_X509_NAME(nm, nullptr) : 0;
                if (len > 0) {
                    std::vector<uint8_t> d;
                    if (!tt::try_vec_grow(d, (size_t)len) || !tt::try_vec_grow(ders, ders.size() + 1u))
                        return SEC_E_INSUFFICIENT_MEMORY;
                    d.resize((size_t)len);
                    unsigned char *p = d.data();
                    if (i2d_X509_NAME(nm, &p) == len) ders.push_back(std::move(d));
                }
            }
        }
        IssuerListEx il = { nullptr, 0 };
        if (!ders.empty()) {
            size_t hdr_sz = 0, total = 0;
            if (!tt::checked_mul(ders.size(), sizeof(CertNameBlob), &hdr_sz)) return SEC_E_INSUFFICIENT_MEMORY;
            total = hdr_sz;
            for (const auto &d : ders) {
                if (!tt::checked_add(total, d.size(), &total)) return SEC_E_INSUFFICIENT_MEMORY;
            }
            uint8_t *mem = (uint8_t *)out_alloc(total);
            if (!mem) return SEC_E_INSUFFICIENT_MEMORY;
            auto *blobs = (CertNameBlob *)mem;
            uint8_t *dst = mem + hdr_sz;
            for (size_t i = 0; i < ders.size(); i++) {
                blobs[i].cbData = (DWORD)ders[i].size();
                blobs[i].pbData = dst;
                memcpy(dst, ders[i].data(), ders[i].size());
                dst += ders[i].size();
            }
            il.aIssuers = blobs;
            il.cIssuers = (DWORD)ders.size();
        }
        if (!tt_poke_copy(buf, &il, sizeof il)) { ctx_buf_free(il.aIssuers); return SEC_E_INVALID_PARAMETER; }
        return SEC_E_OK;
    }
    case 0x5d: {   /* SECPKG_ATTR_SESSION_INFO */
        struct SessionInfo { DWORD dwFlags; DWORD cbSessionId; uint8_t rgbSessionId[32]; };
        static_assert(sizeof(SessionInfo) == 40, "SecPkgContext_SessionInfo ABI size");
        if (!tt_mem_writable(buf, sizeof(SessionInfo))) return SEC_E_INVALID_PARAMETER;
        SessionInfo si{};
        {
            tt::SysvScopedLock l(c->lock);
            if (!c->done || !c->ssl) return SEC_E_INVALID_HANDLE;
            si.dwFlags = SSL_session_reused(c->ssl) ? 1u /* SSL_SESSION_RECONNECT */ : 0u;
            SSL_SESSION *sess = SSL_get_session(c->ssl);
            if (sess) {
                unsigned int id_len = 0;
                const unsigned char *id = SSL_SESSION_get_id(sess, &id_len);
                if (id && id_len > 0) {
                    si.cbSessionId = id_len < sizeof(si.rgbSessionId) ? (DWORD)id_len : (DWORD)sizeof(si.rgbSessionId);
                    memcpy(si.rgbSessionId, id, si.cbSessionId);
                }
            }
        }
        return tt_poke_copy(buf, &si, sizeof si) ? SEC_E_OK : SEC_E_INVALID_PARAMETER;
    }
    case 0x19: case 0x1a: {   /* SECPKG_ATTR_UNIQUE_BINDINGS, SECPKG_ATTR_ENDPOINT_BINDINGS */
        struct SecChannelBindings {
            ULONG dwInitiatorAddrType, cbInitiatorLength, dwInitiatorOffset;
            ULONG dwAcceptorAddrType, cbAcceptorLength, dwAcceptorOffset;
            ULONG cbApplicationDataLength, dwApplicationDataOffset;
        };
        static_assert(sizeof(SecChannelBindings) == 32, "SEC_CHANNEL_BINDINGS ABI size");
        struct SecBindings { ULONG BindingsLength; SecChannelBindings *Bindings; };
        if (!tt_mem_writable(buf, sizeof(SecBindings))) return SEC_E_INVALID_PARAMETER;
        uint8_t app_data[256] = {};
        size_t app_len = 0;
        {
            tt::SysvScopedLock l(c->lock);
            if (!c->done || !c->ssl) return SEC_E_INVALID_HANDLE;
            if (attr == 0x19) {
                uint8_t fin[128] = {};
                bool srv = SSL_is_server(c->ssl) != 0;
                bool reused = SSL_session_reused(c->ssl) != 0;
                size_t flen = (srv != reused) ? SSL_get_peer_finished(c->ssl, fin, sizeof fin)
                                              : SSL_get_finished(c->ssl, fin, sizeof fin);
                if (!flen) return SEC_E_UNSUPPORTED_FUNCTION;
                static const char kPref[] = "tls-unique:";
                constexpr size_t plen = sizeof(kPref) - 1;
                memcpy(app_data, kPref, plen);
                memcpy(app_data + plen, fin, flen);
                app_len = plen + flen;
            } else {
                X509 *cert = SSL_is_server(c->ssl) ? SSL_get_certificate(c->ssl) : SSL_get0_peer_certificate(c->ssl);
                if (!cert && !SSL_is_server(c->ssl) && c->resume_chain && sk_X509_num(c->resume_chain) > 0)
                    cert = sk_X509_value(c->resume_chain, 0);
                if (!cert) return SEC_E_NO_CREDENTIALS;
                int md_nid = NID_undef;
                X509_get_signature_info(cert, &md_nid, nullptr, nullptr, nullptr);
                const EVP_MD *md = (md_nid == NID_undef || md_nid == NID_md5 || md_nid == NID_sha1)
                                 ? EVP_sha256() : EVP_get_digestbynid(md_nid);
                if (!md) md = EVP_sha256();
                unsigned char dig[EVP_MAX_MD_SIZE] = {};
                unsigned int dlen = 0;
                if (!X509_digest(cert, md, dig, &dlen) || !dlen) return SEC_E_INTERNAL_ERROR;
                static const char kPref[] = "tls-server-end-point:";
                constexpr size_t plen = sizeof(kPref) - 1;
                memcpy(app_data, kPref, plen);
                memcpy(app_data + plen, dig, dlen);
                app_len = plen + dlen;
            }
        }
        size_t total = sizeof(SecChannelBindings) + app_len;
        uint8_t *mem = (uint8_t *)out_alloc(total);
        if (!mem) return SEC_E_INSUFFICIENT_MEMORY;
        memset(mem, 0, sizeof(SecChannelBindings));
        auto *cb = (SecChannelBindings *)mem;
        cb->cbApplicationDataLength = (ULONG)app_len;
        cb->dwApplicationDataOffset = (ULONG)sizeof(SecChannelBindings);
        memcpy(mem + sizeof(SecChannelBindings), app_data, app_len);
        SecBindings sb = { (ULONG)total, cb };
        if (!tt_poke_copy(buf, &sb, sizeof sb)) { ctx_buf_free(mem); return SEC_E_INVALID_PARAMETER; }
        return SEC_E_OK;
    }
    case 0x53: case 0x54: {   /* SECPKG_ATTR_REMOTE_CERT_CONTEXT, LOCAL_CERT_CONTEXT */
        if (!tt_mem_writable(buf, sizeof(void *))) return SEC_E_INVALID_PARAMETER;
        void *cert = nullptr;
        {
            tt::SysvScopedLock l(c->lock);
            cert = (attr == 0x54) ? local_cert(c.get()) : remote_cert(c.get());
        }
        if (!tt_poke_copy(buf, &cert, sizeof cert)) {
            if (cert) {
                auto fc = TT_BUILTIN_FN("crypt32", CertFreeCertificateContext, BOOL, const void *);
                if (fc) fc(cert);
            }
            return SEC_E_INVALID_PARAMETER;
        }
        return cert ? SEC_E_OK : SEC_E_NO_CREDENTIALS;
    }
    case 0x22: {   /* SECPKG_ATTR_DTLS_MTU (DTLS contexts only; TLS handled above) */
        if (!tt_mem_writable(buf, 2)) return SEC_E_INVALID_PARAMETER;
        uint16_t mtu = 1200;
        {
            tt::SysvScopedLock l(c->lock);
            mtu = c->dtls_mtu;
        }
        return tt_poke_copy(buf, &mtu, sizeof mtu) ? SEC_E_OK : SEC_E_INVALID_PARAMETER;
    }
    case 0x23: {   /* SECPKG_ATTR_APPLICATION_PROTOCOL */
        struct AppProto { ULONG status, ext; uint8_t size; uint8_t id[255]; };
        static_assert(sizeof(AppProto) == 264, "SecPkgContext_ApplicationProtocol ABI size");
        if (!tt_mem_writable(buf, sizeof(AppProto))) return SEC_E_INVALID_PARAMETER;
        AppProto ap{};
        {
            tt::SysvScopedLock l(c->lock);
            const unsigned char *alpn = nullptr;
            unsigned int alpn_len = 0;
            if (c->ssl) SSL_get0_alpn_selected(c->ssl, &alpn, &alpn_len);
            if (alpn && alpn_len > 0 && alpn_len <= sizeof ap.id) {
                ap.status = 1u /* SecApplicationProtocolNegotiationStatus_Success */;
                ap.ext = 2u /* SecApplicationProtocolNegotiationExt_ALPN */;
                ap.size = (uint8_t)alpn_len;
                memcpy(ap.id, alpn, alpn_len);
            }
        }
        return tt_poke_copy(buf, &ap, sizeof ap) ? SEC_E_OK : SEC_E_INVALID_PARAMETER;
    }
    case 0: {   /* SECPKG_ATTR_SIZES */
        if (!tt_mem_writable(buf, 16)) return SEC_E_INVALID_PARAMETER;
        ULONG s[4] = { 0, 16384, 1, 0 };
        return tt_poke_copy(buf, s, sizeof s) ? SEC_E_OK : SEC_E_INVALID_PARAMETER;
    }
    case 10: {   /* SECPKG_ATTR_PACKAGE_INFO */
        if (!tt_mem_writable(buf, sizeof(void *))) return SEC_E_INVALID_PARAMETER;
        void *pi = nullptr;
        SECURITY_STATUS st = wide ? tt_QuerySecurityPackageInfoW((const WCHAR *)u"Microsoft Unified Security Protocol Provider", (SecPkgInfoW **)&pi)
                                  : tt_QuerySecurityPackageInfoA("Microsoft Unified Security Protocol Provider", (SecPkgInfoA **)&pi);
        if (st == SEC_E_OK && !tt_poke_copy(buf, &pi, sizeof pi)) { ctx_buf_free(pi); return SEC_E_INVALID_PARAMETER; }
        return st;
    }
    }
    TT_TRACE("Schannel: QueryContextAttributes(%#x) not supported\n", attr);
    return SEC_E_UNSUPPORTED_FUNCTION;
}
} // namespace

/* ---- package information ---- */
static const char *const PKG_NAME = "Microsoft Unified Security Protocol Provider";
static const char *const PKG_COMMENT = "Schannel Security Package";
struct PkgDef { ULONG caps; USHORT rpcid; ULONG max_token; const char *name, *comment; };
static const PkgDef k_pkgs[] = {   /* fCapabilities as Win11 26100 reports them */
    { 0x00883BB3u, 9,  48256,  "Negotiate", "Microsoft Package Negotiator" },
    { 0x02882B37u, 10, 2888,   "NTLM",      "NTLM Security Package" },
    { 0x004107B3u, 14, 0x6000, PKG_NAME,    PKG_COMMENT },
    { 0x004107B3u, 14, 0x6000, "Schannel",  PKG_COMMENT },
    { 0x028F3BBFu, 16, 48000,  "Kerberos",  "Microsoft Kerberos V1.0" },
    { 0x00800304u, 21, 4096,   "WDigest",   "Digest Authentication for Windows" },
    { 0x00810733u, 0xFFFF, 90567, "CredSSP", "Microsoft CredSSP Security Provider" },
    { 0x00810230u, 22, 48256,  "TSSSP",     "TS Service Security Package" },
};
template <class P, class C> static P *pack_pkg_info(const PkgDef *defs, ULONG count)
{
    size_t sz = sizeof(P) * count;
    for (ULONG i = 0; i < count; i++) sz += (strlen(defs[i].name) + strlen(defs[i].comment) + 2) * sizeof(C);
    P *p = (P *)out_alloc(sz);
    if (!p) return nullptr;
    C *s = (C *)(p + count);
    for (ULONG i = 0; i < count; i++) {
        p[i].fCapabilities = defs[i].caps; p[i].wVersion = 1; p[i].wRPCID = defs[i].rpcid; p[i].cbMaxToken = defs[i].max_token;
        p[i].Name = s; for (const char *q = defs[i].name; *q; q++) *s++ = (C)*q; *s++ = 0;
        p[i].Comment = s; for (const char *q = defs[i].comment; *q; q++) *s++ = (C)*q; *s++ = 0;
    }
    return p;
}
static const PkgDef *find_pkg_def(const std::string &n)
{
    if (is_negotiate(n)) return &k_pkgs[0];
    if (is_ntlm(n)) return &k_pkgs[1];
    if (!strcasecmp(n.c_str(), "Schannel")) return &k_pkgs[3];
    if (is_schannel(n)) return &k_pkgs[2];
    if (is_kerberos(n)) return &k_pkgs[4];
    if (!strcasecmp(n.c_str(), "WDigest")) return &k_pkgs[5];
    if (!strcasecmp(n.c_str(), "CredSSP")) return &k_pkgs[6];
    if (!strcasecmp(n.c_str(), "TSSSP")) return &k_pkgs[7];
    return nullptr;
}
/* 0: fault, 1: valid (out set), 2: >=256 chars (no known SSPI package) */
static int read_pkg_name_w(const WCHAR *name, std::string &out)
{
    std::u16string w;
    switch (tt_peek_cstr_u16(name, w, 256, false)) {
    case TT_PROBE_STR_OK:       out = u8((const WCHAR *)w.c_str()); return 1;
    case TT_PROBE_STR_TOO_LONG: return 2;
    default:                    return 0;
    }
}
static int read_pkg_name_a(const char *name, std::string &out)
{
    switch (tt_peek_cstr_u8(name, out, 256, false)) {
    case TT_PROBE_STR_OK:       return 1;
    case TT_PROBE_STR_TOO_LONG: return 2;
    default:                    return 0;
    }
}
static WINAPI SECURITY_STATUS tt_QuerySecurityPackageInfoW(const WCHAR *name, SecPkgInfoW **info)
{
    if (!name) return SEC_E_SECPKG_NOT_FOUND;
    std::string pname;
    int r = read_pkg_name_w(name, pname);
    if (!r) return SEC_E_INVALID_PARAMETER;
    const PkgDef *d = r == 1 ? find_pkg_def(pname) : nullptr;
    if (!d) return SEC_E_SECPKG_NOT_FOUND;
    if (!info || !tt_mem_writable(info, sizeof(*info))) return SEC_E_INVALID_PARAMETER;
    SecPkgInfoW *p = pack_pkg_info<SecPkgInfoW, WCHAR>(d, 1);
    if (!p) return SEC_E_INSUFFICIENT_MEMORY;
    if (!tt_poke(info, p)) { ctx_buf_free(p); return SEC_E_INVALID_PARAMETER; }
    return SEC_E_OK;
}
static WINAPI SECURITY_STATUS tt_QuerySecurityPackageInfoA(const char *name, SecPkgInfoA **info)
{
    if (!name) return SEC_E_SECPKG_NOT_FOUND;
    std::string pname;
    int r = read_pkg_name_a(name, pname);
    if (!r) return SEC_E_INVALID_PARAMETER;
    const PkgDef *d = r == 1 ? find_pkg_def(pname) : nullptr;
    if (!d) return SEC_E_SECPKG_NOT_FOUND;
    if (!info || !tt_mem_writable(info, sizeof(*info))) return SEC_E_INVALID_PARAMETER;
    SecPkgInfoA *p = pack_pkg_info<SecPkgInfoA, char>(d, 1);
    if (!p) return SEC_E_INSUFFICIENT_MEMORY;
    if (!tt_poke(info, p)) { ctx_buf_free(p); return SEC_E_INVALID_PARAMETER; }
    return SEC_E_OK;
}
template <class P, class C> static WINAPI SECURITY_STATUS enum_pkg_info(ULONG *n, P **info)
{
    if (!n || !info || !tt_mem_writable(n, sizeof(*n)) || !tt_mem_writable(info, sizeof(*info))) return SEC_E_INVALID_PARAMETER;
    constexpr ULONG count = (ULONG)(sizeof k_pkgs / sizeof k_pkgs[0]);
    P *p = pack_pkg_info<P, C>(k_pkgs, count);
    if (!p) return SEC_E_INSUFFICIENT_MEMORY;
    if (!tt_poke(n, count) || !tt_poke(info, p)) { ctx_buf_free(p); return SEC_E_INVALID_PARAMETER; }
    return SEC_E_OK;
}
static TT_NOSP WINAPI SECURITY_STATUS tt_EnumerateSecurityPackagesW(ULONG *n, SecPkgInfoW **info) { return enum_pkg_info<SecPkgInfoW, WCHAR>(n, info); }
static TT_NOSP WINAPI SECURITY_STATUS tt_EnumerateSecurityPackagesA(ULONG *n, SecPkgInfoA **info) { return enum_pkg_info<SecPkgInfoA, char>(n, info); }
static TT_NOSP WINAPI SECURITY_STATUS tt_FreeContextBuffer(void *p) { return (!p || ctx_buf_free(p)) ? SEC_E_OK : SEC_E_INVALID_HANDLE; }

/* ---- credentials and contexts ---- */
static WINAPI SECURITY_STATUS tt_AcquireCredentialsHandleW(const WCHAR *principal, const WCHAR *package, ULONG use, void *logon, void *auth, void *fn, void *arg, SecHandle *cred, int64_t *expiry)
{
    (void)principal; (void)logon; (void)fn; (void)arg;
    std::string pname;
    if (package) {
        int r = read_pkg_name_w(package, pname);
        if (!r) return SEC_E_INVALID_PARAMETER;
        if (r == 2) return SEC_E_SECPKG_NOT_FOUND;
    }
    SECURITY_STATUS st = acquire(pname, use, auth, cred, expiry);
    if (st >= 0) tt_set_last_error(0);
    return st;
}
static WINAPI SECURITY_STATUS tt_AcquireCredentialsHandleA(const char *principal, const char *package, ULONG use, void *logon, void *auth, void *fn, void *arg, SecHandle *cred, int64_t *expiry)
{
    (void)principal; (void)logon; (void)fn; (void)arg;
    std::string pname;
    if (package) {
        int r = read_pkg_name_a(package, pname);
        if (!r) return SEC_E_INVALID_PARAMETER;
        if (r == 2) return SEC_E_SECPKG_NOT_FOUND;
    }
    SECURITY_STATUS st = acquire(pname, use, auth, cred, expiry);
    if (st >= 0) tt_set_last_error(0);
    return st;
}
static WINAPI SECURITY_STATUS tt_FreeCredentialsHandle(SecHandle *h)
{
    SecHandle copy;
    if (!h || !tt_peek_copy(&copy, h, sizeof copy) || !tt_mem_writable(h, sizeof(SecHandle))) return SEC_E_INVALID_HANDLE;
    if (!cred_table.remove(copy)) return SEC_E_INVALID_HANDLE;
    sess_cache_clear_cred(copy);
    SecHandle zero = { 0, 0 };
    (void)tt_poke_copy(h, &zero, sizeof zero);
    return SEC_E_OK;
}
static WINAPI SECURITY_STATUS query_cred(SecHandle *h, ULONG attr, void *buf, bool wide)
{
    cred_ref c = get_cred(h);
    if (!c) return SEC_E_INVALID_HANDLE;
    if (attr == 1 /* SECPKG_CRED_ATTR_NAMES */) {
        if (!c->ntlm && !c->wdigest) return SEC_E_NO_CREDENTIALS;
        if (!buf || !tt_mem_writable(buf, sizeof(void *))) return SEC_E_INVALID_PARAMETER;
        std::string name = (c->explicit_empty_user || c->wdigest) ? c->user_name : (c->user_name.empty() ? capture_current_sam_user() : c->user_name);
        if (wide) {
            tt::U16 w(name.c_str());
            if (!w.c_str()) return SEC_E_INSUFFICIENT_MEMORY;
            size_t cnt = tt_wcslen(w.c_str()) + 1;
            void *s = out_alloc(cnt * sizeof(WCHAR));
            if (!s) return SEC_E_INSUFFICIENT_MEMORY;
            memcpy(s, w.c_str(), cnt * sizeof(WCHAR));
            if (!tt_poke_copy(buf, &s, sizeof s)) { ctx_buf_free(s); return SEC_E_INVALID_PARAMETER; }
            return SEC_E_OK;
        }
        void *s = out_alloc(name.size() + 1);
        if (!s) return SEC_E_INSUFFICIENT_MEMORY;
        memcpy(s, name.c_str(), name.size() + 1);
        if (!tt_poke_copy(buf, &s, sizeof s)) { ctx_buf_free(s); return SEC_E_INVALID_PARAMETER; }
        return SEC_E_OK;
    }
    if (attr == 0x56 /* SECPKG_ATTR_SUPPORTED_ALGS */ && c->ssl_ctx) {
        struct SupportedAlgs { DWORD count; DWORD *algs; };
        if (!buf || !tt_mem_writable(buf, sizeof(SupportedAlgs))) return SEC_E_INTERNAL_ERROR;
        static const DWORD k_algs[] = {
            0x660Eu /* CALG_AES_128 */, 0x6610u /* CALG_AES_256 */,
            0x800Cu /* CALG_SHA_256 */, 0x800Du /* CALG_SHA_384 */,
            0xA400u /* CALG_RSA_KEYX */, 0x2400u /* CALG_RSA_SIGN */,
            0xAE06u /* CALG_ECDH_EPHEM */, 0x2203u /* CALG_ECDSA */,
        };
        DWORD *arr = (DWORD *)out_alloc(sizeof(k_algs));
        if (!arr) return SEC_E_INSUFFICIENT_MEMORY;
        memcpy(arr, k_algs, sizeof(k_algs));
        SupportedAlgs out{};
        out.count = (DWORD)(sizeof(k_algs) / sizeof(k_algs[0]));
        out.algs = arr;
        if (!tt_poke_copy(buf, &out, sizeof out)) { ctx_buf_free(arr); return SEC_E_INTERNAL_ERROR; }
        return SEC_E_OK;
    }
    if (attr == 0x57 /* SECPKG_ATTR_CIPHER_STRENGTHS */ && c->ssl_ctx) {
        struct CipherStrengths { DWORD min_bits, max_bits; };
        if (!buf || !tt_mem_writable(buf, sizeof(CipherStrengths))) return SEC_E_INTERNAL_ERROR;
        CipherStrengths out = { 128, 256 };
        return tt_poke_copy(buf, &out, sizeof out) ? SEC_E_OK : SEC_E_INTERNAL_ERROR;
    }
    if (attr == 0x58 /* SECPKG_ATTR_SUPPORTED_PROTOCOLS */ && c->ssl_ctx) {
        if (!buf || !tt_mem_writable(buf, sizeof(DWORD))) return SEC_E_INTERNAL_ERROR;
        DWORD p = c->enabled_protocols;
        if (!p) {
            bool srv = (c->cred_use & 1u) != 0, cli = (c->cred_use & 2u) != 0;
            if (c->min_ver <= TLS1_VERSION) { if (srv) p |= SP_PROT_TLS1_0_SERVER; if (cli) p |= SP_PROT_TLS1_0_CLIENT; }
            if (c->min_ver <= TLS1_1_VERSION && c->max_ver >= TLS1_1_VERSION) { if (srv) p |= SP_PROT_TLS1_1_SERVER; if (cli) p |= SP_PROT_TLS1_1_CLIENT; }
            if (c->max_ver >= TLS1_2_VERSION) { if (srv) p |= SP_PROT_TLS1_2_SERVER; if (cli) p |= SP_PROT_TLS1_2_CLIENT; }
            if (c->max_ver >= TLS1_3_VERSION) { if (srv) p |= SP_PROT_TLS1_3_SERVER; if (cli) p |= SP_PROT_TLS1_3_CLIENT; }
        }
        return tt_poke_copy(buf, &p, sizeof p) ? SEC_E_OK : SEC_E_INTERNAL_ERROR;
    }
    return c->ntlm ? SEC_E_INVALID_TOKEN : SEC_E_UNSUPPORTED_FUNCTION;
}
static TT_NOSP WINAPI SECURITY_STATUS tt_QueryCredentialsAttributesW(SecHandle *h, ULONG attr, void *buf) { return query_cred(h, attr, buf, true); }
static TT_NOSP WINAPI SECURITY_STATUS tt_QueryCredentialsAttributesA(SecHandle *h, ULONG attr, void *buf) { return query_cred(h, attr, buf, false); }
static SECURITY_STATUS traced_initialize(SecHandle *cred, SecHandle *ctx, const std::string &target, ULONG req, SecBufferDesc *in, SecHandle *nctx, SecBufferDesc *out, ULONG *attr, int64_t *expiry)
{
    ULONG inlen = 0, outcap = 0;
    if (tt_debug > 1) {
        SecBufSnap s;
        if (snap_bufdesc(in, s, false)) { int i = snap_find(s, SECBUFFER_TOKEN); if (i >= 0) inlen = s.bufs[i].cbBuffer; }
        if (snap_bufdesc(out, s, false)) { int i = snap_find(s, SECBUFFER_TOKEN); if (i >= 0) outcap = s.bufs[i].cbBuffer; }
    }
    SECURITY_STATUS st = initialize(cred, ctx, target, req, in, nctx, out, attr, expiry);
    if (tt_debug > 1) {
        extern bool tt_trace_budget(unsigned *n, const char *what);
        static unsigned isc_n[64];
        if (tt_trace_budget(&isc_n[(unsigned)st % 64], "Schannel ISC")) {
            SecBufSnap is, os;
            bool hi = snap_bufdesc(in, is, false, true), ho = snap_bufdesc(out, os, false, true);
            ULONG extra = 0, out_cb = 0;
            if (hi) { int i = snap_find(is, SECBUFFER_EXTRA); if (i >= 0) extra = is.bufs[i].cbBuffer; }
            if (ho) { int i = snap_find(os, SECBUFFER_TOKEN); if (i >= 0) out_cb = os.bufs[i].cbBuffer; }
            TT_TRACE("Schannel: ISC(%s) req %#x in %u (bufs %u) out %u/%u (%u bufs) -> %#x extra %u\n", target.c_str(), req, inlen,
                     hi ? is.count : 0u, out_cb, outcap, ho ? os.count : 0u, (unsigned)st, extra);
        }
    }
    if (st >= 0) tt_set_last_error(0);
    return st;
}
/* What Windows 11 26100 raises for, with all three packages alike (sweep142 q1440.sspi_*.InitializeSecurityContextW.*), before anything
 * has happened. A handle that is not good is an error code and comes first. The rest is not recorded and stays with initialize. */
__attribute__((noinline)) static bool good_handle(SecHandle *cred, SecHandle *ctx) { return ctx ? (bool)get_ctx(ctx) : (bool)get_cred(cred); }
template <class C> static void handshake_args(SecHandle *cred, SecHandle *ctx, const C *target, ULONG req, SecBufferDesc *in, SecHandle *nctx, SecBufferDesc *out, ULONG *attr, int64_t *expiry)
{
    if (!good_handle(cred, ctx)) return;
    SecBufferDesc hd;
    SecBufSnap s;
    if (!ctx && target) tt_guest_need_str(target);
    if (in) {
        tt_guest_read(&hd, in, sizeof hd);
        if (ctx && hd.pBuffers && read_bufdesc(in, s))
            if (int i = snap_find(s, SECBUFFER_TOKEN); i >= 0 && s.bufs[i].pvBuffer && s.bufs[i].cbBuffer) tt_guest_need(s.bufs[i].pvBuffer, s.bufs[i].cbBuffer);
    }
    if (out) {
        tt_guest_read(&hd, out, sizeof hd);
        if (hd.pBuffers && read_bufdesc(out, s)) {
            tt_guest_touch(s.guest, (size_t)s.count * sizeof(SecBuffer));
            /* (its first byte: the token's size is not known yet) */
            if (int i = snap_find(s, SECBUFFER_TOKEN); i >= 0 && s.bufs[i].pvBuffer && s.bufs[i].cbBuffer && !(req & ISC_REQ_ALLOCATE_MEMORY)) tt_guest_touch(s.bufs[i].pvBuffer, 1);
        }
    }
    if (nctx) tt_guest_touch(nctx, sizeof *nctx);
    tt_guest_touch(attr, sizeof *attr);   /* (also null) */
    if (expiry) tt_guest_touch(expiry, sizeof *expiry);
}
static WINAPI SECURITY_STATUS tt_InitializeSecurityContextW(SecHandle *cred, SecHandle *ctx, const WCHAR *target, ULONG req, ULONG r1, ULONG rep, SecBufferDesc *in, ULONG r2, SecHandle *nctx, SecBufferDesc *out, ULONG *attr, int64_t *expiry)
{ (void)r1; (void)rep; (void)r2; handshake_args(cred, ctx, target, req, in, nctx, out, attr, expiry); if (expiry) { int64_t exp = 0x7FFFFFFFFFFFFFFFll; (void)tt_poke_copy(expiry, &exp, sizeof exp); } return traced_initialize(cred, ctx, u8(target), req, in, nctx, out, attr, expiry); }
static WINAPI SECURITY_STATUS tt_InitializeSecurityContextA(SecHandle *cred, SecHandle *ctx, const char *target, ULONG req, ULONG r1, ULONG rep, SecBufferDesc *in, ULONG r2, SecHandle *nctx, SecBufferDesc *out, ULONG *attr, int64_t *expiry)
{ (void)r1; (void)rep; (void)r2; handshake_args(cred, ctx, target, req, in, nctx, out, attr, expiry); if (expiry) { int64_t exp = 0x7FFFFFFFFFFFFFFFll; (void)tt_poke_copy(expiry, &exp, sizeof exp); } return traced_initialize(cred, ctx, target ? target : "", req, in, nctx, out, attr, expiry); }
static TT_NOSP WINAPI SECURITY_STATUS tt_AcceptSecurityContext(SecHandle *cred, SecHandle *ctx, SecBufferDesc *in, ULONG req, ULONG rep, SecHandle *nctx, SecBufferDesc *out, ULONG *attr, int64_t *expiry)
{
    (void)rep;
    return ntlm_server_accept(cred, ctx, in, req, nctx, out, attr, expiry);
}
static WINAPI SECURITY_STATUS tt_DeleteSecurityContext(SecHandle *h)
{
    SecHandle copy;
    if (!h || !tt_peek_copy(&copy, h, sizeof copy) || !tt_mem_writable(h, sizeof(SecHandle))) return SEC_E_INVALID_HANDLE;
    if (copy.dwUpper == 0 && copy.dwLower == 0) return SEC_E_OK;
    if (!ctx_table.remove(copy)) return SEC_E_INVALID_HANDLE;
    SecHandle inv = { ~(ULONG_PTR)0, ~(ULONG_PTR)0 };
    (void)tt_poke_copy(h, &inv, sizeof inv);
    return SEC_E_OK;
}
static WINAPI SECURITY_STATUS tt_ApplyControlToken(SecHandle *h, SecBufferDesc *in)
{
    SecHandle hc;
    if (!h || !tt_peek_copy(&hc, h, sizeof hc)) return SEC_E_INVALID_HANDLE;
    SecBufferDesc hd{};
    if (!in || !tt_peek_copy(&hd, in, sizeof hd))
        return (ctx_table.known(hc) || cred_table.known(hc)) ? SEC_E_INTERNAL_ERROR : SEC_E_INVALID_HANDLE;
    ctx_ref c(ctx_table.get(hc));
    if (!c) return SEC_E_INVALID_HANDLE;
    if (c->ntlm) return SEC_E_UNSUPPORTED_FUNCTION;
    SecBuffer t{};
    if (hd.cBuffers != 1 || !hd.pBuffers || !tt_peek_copy(&t, hd.pBuffers, sizeof t))
        return SEC_E_INVALID_TOKEN;
    if (btype(t) != SECBUFFER_TOKEN) return SEC_E_INVALID_TOKEN;
    DWORD tok = 0;
    if (!t.pvBuffer || t.cbBuffer < 4 || !tt_peek_copy(&tok, t.pvBuffer, sizeof tok))
        return SEC_E_UNSUPPORTED_FUNCTION;
    if (tok == 1 /* SCHANNEL_SHUTDOWN */) {
        CtxLock l(c.get());
        c->alert_pending = true;
        c->alert_level = 1;
        c->alert_desc = 0;
        return SEC_E_OK;
    }
    DWORD vals[3];
    if (tok == 2 /* SCHANNEL_ALERT */ && t.cbBuffer >= 12 && tt_peek_copy(vals, t.pvBuffer, sizeof vals)) {
        CtxLock l(c.get());
        c->alert_pending = true;
        c->alert_level = (uint8_t)vals[1];
        c->alert_desc = (uint8_t)vals[2];
        return SEC_E_OK;
    }
    TT_TRACE("Schannel: ApplyControlToken(%u, len=%u) not supported\n",
             (unsigned)tok, (unsigned)t.cbBuffer);
    return SEC_E_UNSUPPORTED_FUNCTION;
}
static WINAPI __attribute__((noinline, cold)) void trace_qca(ULONG attr, SECURITY_STATUS st)
{
    extern bool tt_trace_budget(unsigned *n, const char *what);
    static unsigned qca_n[64];
    if (tt_trace_budget(&qca_n[(unsigned)st % 64], "Schannel QueryContextAttributes"))
        TT_TRACE("Schannel: QueryContextAttributes(%#x) -> %#x\n", attr, (unsigned)st);
}
static TT_NOSP WINAPI SECURITY_STATUS tt_QueryContextAttributesW(SecHandle *h, ULONG attr, void *buf)
{
    SECURITY_STATUS st = query_attr(h, attr, buf, true);
    if (__builtin_expect(tt_debug > 1, 0)) trace_qca(attr, st);
    return st;
}
static TT_NOSP WINAPI SECURITY_STATUS tt_QueryContextAttributesA(SecHandle *h, ULONG attr, void *buf) { return query_attr(h, attr, buf, false); }
static WINAPI SECURITY_STATUS set_context_attr(SecHandle *h, ULONG attr, void *buf, ULONG n)
{
    ctx_ref c = get_ctx(h);
    if (!c) return SEC_E_INVALID_HANDLE;
    if (n && (!buf || !tt_mem_readable(buf, n))) return SEC_E_INVALID_PARAMETER;
    if (!n || attr == 0x62 || attr == 0x68 || attr == 0x69) return SEC_E_OK;
    if (attr == 0x22 /* SECPKG_ATTR_DTLS_MTU */) {
        if (!c->is_dtls) return SEC_E_UNSUPPORTED_FUNCTION;
        if (n < 2) return SEC_E_INVALID_PARAMETER;
        uint16_t mtu = 0;
        if (!tt_peek_copy(&mtu, buf, sizeof mtu)) return SEC_E_INVALID_PARAMETER;
        if (mtu < 256) return SEC_E_INVALID_PARAMETER;
        CtxLock l(c.get());
        c->dtls_mtu = mtu;
        if (c->ssl && c->is_dtls) SSL_set_mtu(c->ssl, mtu);
        return SEC_E_OK;
    }
    if (attr == 0x23 /* SECPKG_ATTR_APPLICATION_PROTOCOL */) {
        if (c->ntlm || c->is_dtls) return SEC_E_UNSUPPORTED_FUNCTION;
        if (n < 6) return SEC_E_INVALID_PARAMETER;
        tt::guest_array<uint8_t, 512> copy(n);
        if (!copy.p) return SEC_E_INSUFFICIENT_MEMORY;
        if (!copy.read(buf, n)) return SEC_E_INVALID_PARAMETER;
        std::vector<uint8_t> wire;
        if (n == 264) {
            /* SecPkgContext_ApplicationProtocol { status, ext, size, id[255] } */
            uint8_t sz = copy.p[8];
            if (sz > 0) {
                wire.push_back(sz);
                wire.insert(wire.end(), copy.p + 9, copy.p + 9 + sz);
            }
        } else {
            /* SEC_APPLICATION_PROTOCOLS or SEC_APPLICATION_PROTOCOL_LIST */
            SecBuffer sb{ n, SECBUFFER_APPLICATION_PROTOCOLS, copy.p };
            SecBufferDesc sbd{ 0, 1, &sb };
            extract_alpn_list(&sbd, &wire);
        }
        if (wire.empty()) return SEC_E_INVALID_PARAMETER;
        CtxLock l(c.get());
        c->alpn_protos = std::move(wire);
        if (c->ssl && !c->done && !c->is_dtls)
            SSL_set_alpn_protos(c->ssl, c->alpn_protos.data(), (unsigned int)c->alpn_protos.size());
        return SEC_E_OK;
    }
    return SEC_E_UNSUPPORTED_FUNCTION;
}
static TT_NOSP WINAPI SECURITY_STATUS tt_SetContextAttributesW(SecHandle *h, ULONG attr, void *buf, ULONG n)
{
    return set_context_attr(h, attr, buf, n);
}
static TT_NOSP WINAPI SECURITY_STATUS tt_SetContextAttributesA(SecHandle *h, ULONG attr, void *buf, ULONG n)
{
    return set_context_attr(h, attr, buf, n);
}
static WINAPI __attribute__((noinline, cold)) void trace_bufs(const char *what, SecBufferDesc *d, SECURITY_STATUS st)
{
    extern bool tt_trace_budget(unsigned *n, const char *what);
    static unsigned msg_n[64];
    SecBufSnap s;
    if (tt_debug < 2 || !d || !tt_trace_budget(&msg_n[(unsigned)st % 64], "Schannel Encrypt/DecryptMessage") || !snap_bufdesc(d, s, false)) return;
    char b[256]; int o = 0; b[0] = '\0';
    for (ULONG i = 0; i < s.count && o < 200; i++) o += snprintf(b + o, sizeof b - o, " [%u:%u]", btype(s.bufs[i]), s.bufs[i].cbBuffer);
    TT_TRACE("Schannel: %s ->%#x%s\n", what, (unsigned)st, b);
}
static TT_NOSP WINAPI SECURITY_STATUS tt_EncryptMessage(SecHandle *h, ULONG qop, SecBufferDesc *d, ULONG seq)
{
    SecHandle hc;
    if (!h || !tt_peek_copy(&hc, h, sizeof hc)) return SEC_E_INVALID_HANDLE;
    tls_look t;
    SECURITY_STATUS st = tls_ready(hc, true, &t) ? tls_encrypt(hc, d, t) : other_message(hc, true, qop, d, seq, nullptr);
    if (__builtin_expect(tt_debug >= 2, 0)) trace_bufs("EncryptMessage", d, st);
    return st;
}
static TT_NOSP WINAPI SECURITY_STATUS tt_DecryptMessage(SecHandle *h, SecBufferDesc *d, ULONG seq, ULONG *qop)
{
    SecHandle hc;
    if (!h || !tt_peek_copy(&hc, h, sizeof hc)) return SEC_E_INVALID_HANDLE;
    if (__builtin_expect(tt_debug >= 2, 0)) trace_bufs("DecryptMessage in", d, 0);
    tls_look t;
    SECURITY_STATUS st;
    if (tls_ready(hc, false, &t)) {
        if (qop) tt_poke(qop, (ULONG)0);   /* one that cannot be written is no error (recorded) */
        st = tls_decrypt(hc, d, t);
    } else st = other_message(hc, false, 0, d, seq, qop);
    if (__builtin_expect(tt_debug >= 2, 0)) trace_bufs("DecryptMessage", d, st);
    return st;
}
static TT_NOSP WINAPI SECURITY_STATUS tt_SealMessage(SecHandle *h, ULONG qop, SecBufferDesc *d, ULONG seq) { return tt_EncryptMessage(h, qop, d, seq); }
static TT_NOSP WINAPI SECURITY_STATUS tt_UnsealMessage(SecHandle *h, SecBufferDesc *d, ULONG seq, ULONG *qop) { return tt_DecryptMessage(h, d, seq, qop); }

static bool validate_buf_desc(SecBufferDesc *d)
{
    SecBufSnap s;
    if (!snap_bufdesc(d, s, false, true) || s.version != 0 /* SECBUFFER_VERSION */) return false;
    for (ULONG i = 0; i < s.count; i++) {
        const SecBuffer &b = s.bufs[i];
        if (b.cbBuffer && (!b.pvBuffer || !tt_mem_readable(b.pvBuffer, b.cbBuffer))) return false;
    }
    return true;
}

static WINAPI SECURITY_STATUS tt_CompleteAuthToken(SecHandle *h, SecBufferDesc *d)
{
    if (!get_ctx(h)) return SEC_E_INVALID_HANDLE;
    if (!validate_buf_desc(d)) return SEC_E_INVALID_TOKEN;
    return SEC_E_OK;
}

/* Streaming HMAC-SHA256 message signature bound to the context's TLS-exporter/session sign_key (O(1) memory) */
namespace {
bool compute_sspi_mac(sch_ctx *c, const uint8_t key[32], ULONG seq, ULONG qop, SecBufferDesc *d, uint8_t out_mac[32])
{
    EVP_MAC_CTX *mctx = sch_ctx_mac(c);
    if (!mctx) return false;
    char digest[] = "SHA256";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string("digest", digest, 0),
        OSSL_PARAM_construct_end()
    };
    bool ok = EVP_MAC_init(mctx, key, 32, params) == 1;
    auto feed_u32 = [&](uint32_t v) {
        if (!ok) return;
        uint8_t le[4] = { (uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24) };
        ok = EVP_MAC_update(mctx, le, sizeof le) == 1;
    };
    feed_u32(seq);
    feed_u32(qop);
    for (ULONG i = 0; ok && i < d->cBuffers; i++) {
        const SecBuffer &b = d->pBuffers[i];
        if (btype(b) != SECBUFFER_DATA) continue;
        if (b.BufferType & 0x80000000u /* SECBUFFER_READONLY */) continue;
        if (b.cbBuffer && (!b.pvBuffer || !tt_mem_readable(b.pvBuffer, b.cbBuffer))) { ok = false; break; }
        feed_u32(b.cbBuffer);
        if (ok && b.cbBuffer)
            ok = EVP_MAC_update(mctx, (const unsigned char *)b.pvBuffer, b.cbBuffer) == 1;
    }
    size_t mlen = 0;
    if (ok) ok = EVP_MAC_final(mctx, out_mac, &mlen, 32) == 1 && mlen == 32;
    if (!ok) sch_drop_mac(c);
    return ok;
}
} // namespace

static WINAPI SECURITY_STATUS tt_MakeSignature(SecHandle *h, ULONG fQOP, SecBufferDesc *d, ULONG seq)
{
    SecHandle hc;
    if (!h || !tt_peek_copy(&hc, h, sizeof hc)) return SEC_E_INVALID_HANDLE;
    bool is_ntlm = false;
    bool ntlm_ok = ntlm_done_check(hc, &is_ntlm);
    if (is_ntlm) {
        if (!ntlm_ok) return SEC_E_INVALID_HANDLE;
        if (!d) raise_null_desc(d);
    }
    ctx_ref c(ctx_table.get(hc));
    if (!c) return SEC_E_INVALID_HANDLE;
    SecBufSnap s;
    if (!snap_bufdesc(d, s, false) || s.version != 0) return SEC_E_INVALID_TOKEN;
    int ti = snap_find(s, SECBUFFER_TOKEN);
    if (ti < 0) return SEC_E_INVALID_TOKEN;
    const SecBuffer tb = s.bufs[ti];
    if (!tb.pvBuffer || (tb.BufferType & 0x80000000u /* SECBUFFER_READONLY */)) return SEC_E_INVALID_TOKEN;
    ULONG sig_sz = c->ntlm ? NTLM_SIG_SIZE : SSPI_SIG_SIZE;
    if (tb.cbBuffer < sig_sz) return SEC_E_BUFFER_TOO_SMALL;
    SecBuffer *gt = &s.guest[ti];
    if (!tt_mem_writable(gt, sizeof(SecBuffer)) || !tt_mem_writable(tb.pvBuffer, sig_sz))
        return SEC_E_INVALID_TOKEN;
    SecBufferDesc sd = { 0, s.count, s.bufs };
    ntlm_data data;
    const bool have = data.load(s);
    uint8_t mac[32] = {}, nsig[NTLM_SIG_SIZE] = {};
    bool dummy_ntlm = false;
    uint32_t number = 0;   /* a message of a context of this process: EncryptMessage's count */
    {
        tt::SysvScopedLock l(c->lock);
        if (c->ntlm && !c->done) return SEC_E_INVALID_HANDLE;
        if (c->ntlm && !(c->ntlm_flags & 0x30u)) {
            dummy_ntlm = true;
        } else if (!have) {
            return SEC_E_INVALID_TOKEN;
        } else if (c->ntlm_remote) {
            SECURITY_STATUS st = nlmp_sign(c.get(), &sd, false, nsig);
            if (st != SEC_E_OK) return st;
        } else if (!compute_sspi_mac(c.get(), c->sign_key, seq, c->ntlm ? number = c->ntlm_counter++ : fQOP, &sd, mac)) {
            explicit_bzero(mac, sizeof mac);
            return SEC_E_INVALID_TOKEN;
        }
    }
    uint8_t out_sig[SSPI_SIG_SIZE] = {};
    if (c->ntlm) {
        wr_le32(out_sig, 1u /* NTLMSSP Version = 1 */);
        if (c->ntlm_remote && !dummy_ntlm) {
            memcpy(out_sig, nsig, NTLM_SIG_SIZE);
        } else if (!dummy_ntlm) {
            memcpy(out_sig + 4, mac, 8);
            wr_le32(out_sig + 12, number);
        }
    } else {
        wr_le32(out_sig, fQOP);
        memcpy(out_sig + 4, mac, 32);
    }
    explicit_bzero(mac, sizeof mac);
    explicit_bzero(nsig, sizeof nsig);
    bool poked = tt_poke_copy(tb.pvBuffer, out_sig, sig_sz) && tt_poke(&gt->cbBuffer, sig_sz);
    explicit_bzero(out_sig, sizeof out_sig);
    return poked ? SEC_E_OK : SEC_E_INVALID_TOKEN;
}

static WINAPI SECURITY_STATUS tt_VerifySignature(SecHandle *h, SecBufferDesc *d, ULONG seq, ULONG *pfQOP)
{
    SecHandle hc;
    if (!h || !tt_peek_copy(&hc, h, sizeof hc)) return SEC_E_INVALID_HANDLE;
    bool is_ntlm = false;
    bool ntlm_ok = ntlm_done_check(hc, &is_ntlm);
    if (is_ntlm) {
        if (!ntlm_ok) return SEC_E_INVALID_HANDLE;
        if (!d) raise_null_desc(d);
    }
    ctx_ref c(ctx_table.get(hc));
    if (!c) return SEC_E_INVALID_HANDLE;
    if (pfQOP && !tt_mem_writable(pfQOP, sizeof *pfQOP)) return SEC_E_INVALID_PARAMETER;
    SecBufSnap s;
    if (!snap_bufdesc(d, s, false) || s.version != 0) return SEC_E_INVALID_TOKEN;
    int ti = snap_find(s, SECBUFFER_TOKEN);
    if (ti < 0) return SEC_E_INVALID_TOKEN;
    const SecBuffer tb = s.bufs[ti];
    if (!tb.pvBuffer) return SEC_E_INVALID_TOKEN;
    ULONG sig_sz = c->ntlm ? NTLM_SIG_SIZE : SSPI_SIG_SIZE;
    if (tb.cbBuffer != sig_sz) return SEC_E_MESSAGE_ALTERED;
    uint8_t src[SSPI_SIG_SIZE] = {};
    if (!tt_peek_copy(src, tb.pvBuffer, sig_sz)) return SEC_E_INVALID_TOKEN;
    SecBufferDesc sd = { 0, s.count, s.bufs };
    ntlm_data data;
    const bool have = data.load(s);
    if (c->ntlm) {
        uint8_t expected[NTLM_SIG_SIZE] = {};
        wr_le32(expected, 1u);
        {
            tt::SysvScopedLock l(c->lock);
            if (!c->done) return SEC_E_INVALID_HANDLE;
            if (!have && (c->ntlm_flags & 0x30u)) return SEC_E_INVALID_TOKEN;
            if (c->ntlm_remote && (c->ntlm_flags & 0x30u)) return nlmp_verify(c.get(), &sd, false, src);
            if (c->ntlm_flags & 0x30u) {
                uint8_t mac[32] = {};
                if (!compute_sspi_mac(c.get(), c->sign_key, seq, rd_le32(src + 12), &sd, mac)) {
                    explicit_bzero(mac, sizeof mac);
                    return SEC_E_INVALID_TOKEN;
                }
                memcpy(expected + 4, mac, 8);
                memcpy(expected + 12, src + 12, 4);   /* (part of the checksum) */
                explicit_bzero(mac, sizeof mac);
            }
        }
        if (CRYPTO_memcmp(expected, src, NTLM_SIG_SIZE) != 0) return SEC_E_MESSAGE_ALTERED;
        return SEC_E_OK;
    }
    ULONG qop = rd_le32(src);
    uint8_t mac[32] = {};
    {
        tt::SysvScopedLock l(c->lock);
        if (!have || !compute_sspi_mac(c.get(), c->sign_key, seq, qop, &sd, mac)) {
            explicit_bzero(mac, sizeof mac);
            return SEC_E_INVALID_TOKEN;
        }
    }
    int diff = CRYPTO_memcmp(mac, src + 4, 32);
    explicit_bzero(mac, sizeof mac);
    if (diff != 0) return SEC_E_MESSAGE_ALTERED;
    if (pfQOP && !tt_poke(pfQOP, qop)) return SEC_E_INVALID_PARAMETER;
    return SEC_E_OK;
}

/* Context token & thread impersonation */
static HANDLE dup_current_imp_token()
{
    typedef BOOL (WINAPI *opt_t)(HANDLE, DWORD, HANDLE *);
    typedef BOOL (WINAPI *dup_t)(HANDLE, DWORD, void *, int, int, HANDLE *);
    typedef BOOL (WINAPI *close_t)(HANDLE);
    opt_t opt = (opt_t)SCH_CACHED_BUILTIN("advapi32", "OpenProcessToken");
    dup_t dup = (dup_t)SCH_CACHED_BUILTIN("advapi32", "DuplicateTokenEx");
    close_t closeh = (close_t)SCH_CACHED_BUILTIN("kernel32", "CloseHandle");
    if (!opt || !dup || !closeh) return nullptr;
    HANDLE ptok = nullptr, itok = nullptr;
    if (!opt((HANDLE)(intptr_t)-1, 0x2 | 0x8 /* TOKEN_DUPLICATE | TOKEN_QUERY */, &ptok)) return nullptr;
    BOOL ok = dup(ptok, 0xF01FF /* TOKEN_ALL_ACCESS */, nullptr, 2 /* SecurityImpersonation */, 2 /* TokenImpersonation */, &itok);
    closeh(ptok);
    extern void tt_token_of_user(HANDLE h);
    if (ok) tt_token_of_user(itok);   /* TKS-2: SSPI client token does not inherit service's SeDebugPrivilege */
    return ok ? itok : nullptr;
}
static HANDLE dup_imp_token_from(HANDLE src)
{
    if (!src) return dup_current_imp_token();
    typedef BOOL (WINAPI *dup_t)(HANDLE, DWORD, void *, int, int, HANDLE *);
    dup_t dup = (dup_t)SCH_CACHED_BUILTIN("advapi32", "DuplicateTokenEx");
    if (!dup) return nullptr;
    HANDLE itok = nullptr;
    if (!dup(src, 0xF01FF /* TOKEN_ALL_ACCESS */, nullptr, 2 /* SecurityImpersonation */, 2 /* TokenImpersonation */, &itok))
        return nullptr;
    return itok;
}
static WINAPI SECURITY_STATUS tt_QuerySecurityContextToken(SecHandle *h, HANDLE *phToken)
{
    ctx_ref c = get_ctx(h);
    if (!c) return SEC_E_INVALID_HANDLE;
    HANDLE nullh = nullptr;
    if (!phToken || !tt_poke_copy(phToken, &nullh, sizeof nullh)) return SEC_E_INVALID_PARAMETER;
    HANDLE src = nullptr;
    {
        tt::SysvScopedLock l(c->lock);
        src = c->imp_token;
    }
    HANDLE tok = dup_imp_token_from(src);
    if (!tok) return SEC_E_INTERNAL_ERROR;
    tt::Ref tok_obj = tt::handle(tok, 0);
    if (!tt_poke_copy(phToken, &tok, sizeof tok)) {
        if (tok_obj) tt_handle_close_if(tok, tok_obj.get());
        return SEC_E_INVALID_PARAMETER;
    }
    return SEC_E_OK;
}
static WINAPI SECURITY_STATUS tt_ImpersonateSecurityContext(SecHandle *h)
{
    ctx_ref c = get_ctx(h);
    if (!c) return SEC_E_INVALID_HANDLE;
    HANDLE src = nullptr;
    {
        tt::SysvScopedLock l(c->lock);
        if (c->ntlm && !c->done) return SEC_E_INVALID_HANDLE;
        src = c->imp_token;
    }
    typedef BOOL (WINAPI *stt_t)(HANDLE *, HANDLE);
    typedef BOOL (WINAPI *close_t)(HANDLE);
    stt_t stt = (stt_t)SCH_CACHED_BUILTIN("advapi32", "SetThreadToken");
    close_t closeh = (close_t)SCH_CACHED_BUILTIN("kernel32", "CloseHandle");
    if (!stt || !closeh) return SEC_E_INTERNAL_ERROR;
    HANDLE tok = dup_imp_token_from(src);
    if (!tok) return SEC_E_INTERNAL_ERROR;
    BOOL ok = stt(nullptr, tok);
    closeh(tok);
    return ok ? SEC_E_OK : SEC_E_INTERNAL_ERROR;
}
static WINAPI SECURITY_STATUS tt_RevertSecurityContext(SecHandle *h)
{
    if (!get_ctx(h)) return SEC_E_INVALID_HANDLE;
    typedef BOOL (WINAPI *rts_t)(void);
    rts_t rts = (rts_t)SCH_CACHED_BUILTIN("advapi32", "RevertToSelf");
    if (!rts || !rts()) return SEC_E_INTERNAL_ERROR;
    return SEC_E_OK;
}

/* ExportSecurityContext / ImportSecurityContextA/W: versioned binary serialization */
namespace {
struct ExportedCtxHdrV1 {
    uint8_t magic[4];   /* "TTEX" */
    uint32_t version;   /* 1 or 2 */
    int32_t min_ver;
    int32_t max_ver;
    uint32_t flags;     /* bit 0: manual, bit 1: no_reconnect, bit 2: is_dtls, bit 3: is_server, SCH_REVOCATION_HOW */
    uint32_t target_len;
    uint32_t sess_len;
    uint8_t sign_key[32];
};
static_assert(sizeof(ExportedCtxHdrV1) == 60, "ExportedCtxHdrV1 ABI size");
struct ExportedCtxHdrV2 : ExportedCtxHdrV1 {
    uint16_t dtls_mtu;
    uint16_t pad;
    uint32_t alpn_len;
    uint32_t tls_params_len;
};
static_assert(sizeof(ExportedCtxHdrV2) == 72, "ExportedCtxHdrV2 ABI size");
struct ExportedNtlmHdr {
    uint8_t magic[4];      /* "TTNM" */
    uint32_t version;      /* 2 */
    uint32_t flags;        /* bit 0: server, 1: mutual, 2: has_auth_id, 3: nego, 4: remote, 5: done */
    uint32_t ntlm_flags;
    uint32_t ntlm_counter;
    uint8_t ntlm_stage;
    uint8_t pad[3];
    uint8_t sign_key[32];
    nlmp_dir nl_out;
    nlmp_dir nl_in;
    uint32_t user_chars;
    uint32_t domain_chars;
};
static_assert(sizeof(ExportedNtlmHdr) == 56 + 2 * sizeof(nlmp_dir) + 8, "ExportedNtlmHdr ABI size");

static bool serialize_tls_params(const std::vector<cred_tls_param> &params, std::vector<uint8_t> &out)
{
    out.clear();
    if (params.empty()) return true;
    auto push_bytes = [&](const void *p, size_t n) -> bool {
        size_t need = 0;
        if (!tt::checked_add(out.size(), n, &need) || !tt::try_vec_grow(out, need)) return false;
        const uint8_t *b = (const uint8_t *)p;
        out.insert(out.end(), b, b + n);
        return true;
    };
    auto push_u16 = [&](uint16_t v) -> bool { uint8_t b[2]; wr_le16(b, v); return push_bytes(b, 2); };
    auto push_u32 = [&](uint32_t v) -> bool { uint8_t b[4]; wr_le32(b, v); return push_bytes(b, 4); };
    if constexpr (sizeof(size_t) > 4) {
        if (params.size() > (size_t)UINT32_MAX) return false;
    }
    if (!push_u32((uint32_t)params.size())) return false;
    for (const auto &tp : params) {
        uint8_t lf = (tp.limits.no_aes ? 1u : 0u) | (tp.limits.no_gcm ? 2u : 0u) |
                     (tp.limits.no_cbc ? 4u : 0u) | (tp.limits.no_chacha ? 8u : 0u);
        if constexpr (sizeof(size_t) > 4) {
            if (tp.alpn_ids.size() > (size_t)UINT32_MAX) return false;
        }
        if (!push_u32(tp.disabled_protocols) || !push_u32(tp.flags) ||
            !push_u32(tp.limits.min_bits) || !push_u32(tp.limits.max_bits) ||
            !push_bytes(&lf, 1) || !push_u32((uint32_t)tp.alpn_ids.size()))
            return false;
        for (const auto &id : tp.alpn_ids) {
            if (id.size() > 255u) return false;
            if (!push_u16((uint16_t)id.size()) || !push_bytes(id.data(), id.size())) return false;
        }
    }
    return true;
}

static bool deserialize_tls_params(const uint8_t *p, size_t len, std::vector<cred_tls_param> &out)
{
    out.clear();
    if (!len) return true;
    size_t off = 0;
    auto rd32 = [&](uint32_t &v) -> bool { if (len - off < 4) return false; v = rd_le32(p + off); off += 4; return true; };
    auto rd16 = [&](uint16_t &v) -> bool { if (len - off < 2) return false; v = rd_le16(p + off); off += 2; return true; };
    uint32_t count = 0;
    if (!rd32(count) || (size_t)count > (len - off) / 21u) return false;
    if (count && !tt::try_vec_grow(out, (size_t)count)) return false;
    for (uint32_t i = 0; i < count; i++) {
        cred_tls_param tp{};
        uint32_t dp = 0, fl = 0, mn = 0, mx = 0, ac = 0;
        if (!rd32(dp) || !rd32(fl) || !rd32(mn) || !rd32(mx) || len - off < 1) return false;
        uint8_t lf = p[off++];
        if (!rd32(ac) || (size_t)ac > (len - off) / 2u) return false;
        tp.disabled_protocols = dp;
        tp.flags = fl;
        tp.limits.min_bits = mn;
        tp.limits.max_bits = mx;
        tp.limits.no_aes = (lf & 1u) != 0;
        tp.limits.no_gcm = (lf & 2u) != 0;
        tp.limits.no_cbc = (lf & 4u) != 0;
        tp.limits.no_chacha = (lf & 8u) != 0;
        if (ac && !tt::try_vec_grow(tp.alpn_ids, (size_t)ac)) return false;
        for (uint32_t a = 0; a < ac; a++) {
            uint16_t al = 0;
            if (!rd16(al) || al > 255u || len - off < al) return false;
            if (al > 15u && !tt::try_alloc_probe((size_t)al + 64u)) return false;
            tp.alpn_ids.emplace_back((const char *)(p + off), al);
            off += al;
        }
        out.push_back(std::move(tp));
    }
    return off == len;
}
} // namespace

static WINAPI SECURITY_STATUS tt_ExportSecurityContext(SecHandle *h, ULONG fFlags, SecBuffer *pPackedContext, void **pToken)
{
    ctx_ref c = get_ctx(h);
    if (!c) return SEC_E_INVALID_HANDLE;
    if (!pPackedContext || !tt_mem_writable(pPackedContext, sizeof(SecBuffer))) return SEC_E_INVALID_PARAMETER;
    void *nullp = nullptr;
    if (pToken && !tt_poke_copy(pToken, &nullp, sizeof nullp)) return SEC_E_INVALID_PARAMETER;
    if (fFlags & 0x4 /* SECPKG_CONTEXT_EXPORT_TO_KERNEL */) return SEC_E_UNSUPPORTED_FUNCTION;
    if (c->ntlm) {
        uint8_t *blob = nullptr;
        size_t total = 0;
        HANDLE src_tok = nullptr;
        {
            tt::SysvScopedLock l(c->lock);
            if (!c->done) return SEC_E_INVALID_HANDLE;
            if (c->nt_user.size() > UINT32_MAX / 2u || c->nt_domain.size() > UINT32_MAX / 2u)
                return SEC_E_INTERNAL_ERROR;
            size_t ubytes = c->nt_user.size() * sizeof(char16_t);
            size_t dbytes = c->nt_domain.size() * sizeof(char16_t);
            total = sizeof(ExportedNtlmHdr);
            if (!tt::checked_add(total, ubytes, &total) || !tt::checked_add(total, dbytes, &total) || total > UINT32_MAX)
                return SEC_E_INSUFFICIENT_MEMORY;
            blob = (uint8_t *)out_alloc(total);
            if (!blob) return SEC_E_INSUFFICIENT_MEMORY;
            ExportedNtlmHdr hdr = {};
            memcpy(hdr.magic, "TTNM", 4);
            hdr.version = 2;
            hdr.flags = (c->ntlm_server ? 1u : 0u) | (c->ntlm_mutual ? 2u : 0u) |
                        (c->has_auth_id ? 4u : 0u) | (c->nego ? 8u : 0u) |
                        (c->ntlm_remote ? 16u : 0u) | (c->done ? 32u : 0u);
            hdr.ntlm_flags = c->ntlm_flags;
            hdr.ntlm_counter = (fFlags & 0x1u /* SECPKG_CONTEXT_EXPORT_RESET_NEW */) ? 0u : c->ntlm_counter;
            hdr.ntlm_stage = c->ntlm_stage;
            memcpy(hdr.sign_key, c->sign_key, sizeof hdr.sign_key);
            hdr.nl_out = c->nl_out;
            hdr.nl_in = c->nl_in;
            if (fFlags & 0x1u /* SECPKG_CONTEXT_EXPORT_RESET_NEW */) {
                hdr.nl_out.seq = 0;
                hdr.nl_in.seq = 0;
                if (hdr.nl_out.seal_len) rc4_init_len(hdr.nl_out, hdr.nl_out.seal_key, hdr.nl_out.seal_len);
                if (hdr.nl_in.seal_len) rc4_init_len(hdr.nl_in, hdr.nl_in.seal_key, hdr.nl_in.seal_len);
            }
            hdr.user_chars = (uint32_t)c->nt_user.size();
            hdr.domain_chars = (uint32_t)c->nt_domain.size();
            memcpy(blob, &hdr, sizeof hdr);
            explicit_bzero(&hdr, sizeof hdr);
            size_t off = sizeof hdr;
            if (ubytes) { memcpy(blob + off, c->nt_user.data(), ubytes); off += ubytes; }
            if (dbytes) { memcpy(blob + off, c->nt_domain.data(), dbytes); off += dbytes; }
            src_tok = c->imp_token;
        }
        HANDLE tok = nullptr;
        tt::Ref tok_obj;
        if (pToken) {
            tok = dup_imp_token_from(src_tok);
            if (!tok) {
                ctx_buf_free_wipe(blob, total);
                return SEC_E_INTERNAL_ERROR;
            }
            tok_obj = tt::handle(tok, 0);
        }
        bool ok = tt_poke(&pPackedContext->cbBuffer, (ULONG)total) &&
                  (!pToken || tt_poke_copy(pToken, &tok, sizeof tok)) &&
                  tt_poke(&pPackedContext->pvBuffer, (void *)blob);
        if (!ok) {
            (void)tt_poke(&pPackedContext->pvBuffer, (void *)nullptr);
            (void)tt_poke(&pPackedContext->cbBuffer, (ULONG)0);
            if (pToken) { HANDLE z = nullptr; (void)tt_poke_copy(pToken, &z, sizeof z); }
            if (tok && tok_obj) tt_handle_close_if(tok, tok_obj.get());
            ctx_buf_free_wipe(blob, total);
            return SEC_E_INVALID_PARAMETER;
        }
        if (fFlags & 0x2 /* SECPKG_CONTEXT_EXPORT_DELETE_OLD */)
            tt_DeleteSecurityContext(h);
        return SEC_E_OK;
    }

    uint8_t *blob = nullptr;
    size_t total = 0;
    {
        CtxLock l(c.get());
        std::unique_ptr<uint8_t[]> sess_der;
        size_t sess_len = 0;
        auto wipe_der = [&]() { if (sess_der && sess_len) explicit_bzero(sess_der.get(), sess_len); };
        if (SSL_SESSION *s = SSL_get1_session(c->ssl)) {
            int n = i2d_SSL_SESSION(s, nullptr);
            if (n > 0) {
                sess_der.reset(new (std::nothrow) uint8_t[(size_t)n]);
                if (sess_der) {
                    sess_len = (size_t)n;
                    unsigned char *p = sess_der.get();
                    if (i2d_SSL_SESSION(s, &p) != n) { wipe_der(); sess_der.reset(); sess_len = 0; }
                }
            }
            SSL_SESSION_free(s);
        }
        std::vector<uint8_t> tp_blob;
        if (!serialize_tls_params(c->tls_params, tp_blob)) { wipe_der(); return SEC_E_INTERNAL_ERROR; }
        if (c->target.size() > UINT32_MAX || sess_len > UINT32_MAX ||
            c->alpn_protos.size() > UINT32_MAX || tp_blob.size() > UINT32_MAX) {
            wipe_der();
            return SEC_E_INTERNAL_ERROR;
        }
        total = sizeof(ExportedCtxHdrV2);
        if (!tt::checked_add(total, c->target.size(), &total) ||
            !tt::checked_add(total, sess_len, &total) ||
            !tt::checked_add(total, c->alpn_protos.size(), &total) ||
            !tt::checked_add(total, tp_blob.size(), &total) ||
            total > UINT32_MAX) {
            wipe_der();
            return SEC_E_INSUFFICIENT_MEMORY;
        }

        blob = (uint8_t *)out_alloc(total);
        if (!blob) { wipe_der(); return SEC_E_INSUFFICIENT_MEMORY; }
        bool is_srv = c->ssl && SSL_is_server(c->ssl) != 0;
        ExportedCtxHdrV2 hdr = {};
        memcpy(hdr.magic, "TTEX", 4);
        hdr.version = 2;
        hdr.min_ver = c->min_ver;
        hdr.max_ver = c->max_ver;
        hdr.flags = (c->manual ? 1u : 0u) | (c->no_reconnect ? 2u : 0u) |
                    (c->is_dtls ? 4u : 0u) | (is_srv ? 8u : 0u) | c->revocation;
        hdr.target_len = (uint32_t)c->target.size();
        hdr.sess_len = (uint32_t)sess_len;
        memcpy(hdr.sign_key, c->sign_key, sizeof hdr.sign_key);
        hdr.dtls_mtu = c->dtls_mtu;
        hdr.alpn_len = (uint32_t)c->alpn_protos.size();
        hdr.tls_params_len = (uint32_t)tp_blob.size();
        memcpy(blob, &hdr, sizeof hdr);
        explicit_bzero(&hdr, sizeof hdr);
        size_t off = sizeof hdr;
        if (!c->target.empty()) { memcpy(blob + off, c->target.data(), c->target.size()); off += c->target.size(); }
        if (sess_len) { memcpy(blob + off, sess_der.get(), sess_len); off += sess_len; }
        if (!c->alpn_protos.empty()) { memcpy(blob + off, c->alpn_protos.data(), c->alpn_protos.size()); off += c->alpn_protos.size(); }
        if (!tp_blob.empty()) { memcpy(blob + off, tp_blob.data(), tp_blob.size()); off += tp_blob.size(); }
        wipe_der();
    }
    if (!tt_poke(&pPackedContext->cbBuffer, (ULONG)total) || !tt_poke(&pPackedContext->pvBuffer, (void *)blob)) {
        (void)tt_poke(&pPackedContext->pvBuffer, (void *)nullptr);
        (void)tt_poke(&pPackedContext->cbBuffer, (ULONG)0);
        ctx_buf_free_wipe(blob, total);
        return SEC_E_INVALID_PARAMETER;
    }

    if (fFlags & 0x2 /* SECPKG_CONTEXT_EXPORT_DELETE_OLD */)
        tt_DeleteSecurityContext(h);
    return SEC_E_OK;
}

static SECURITY_STATUS import_context_impl(const std::string &pkg, SecBuffer *pPackedContext, void *token, SecHandle *phContext)
{
    bool pkg_ntlm = is_ntlm(pkg) || is_negotiate(pkg);
    if (!is_schannel(pkg) && !pkg_ntlm) return SEC_E_SECPKG_NOT_FOUND;
    if (!phContext || !tt_mem_writable(phContext, sizeof(SecHandle))) return SEC_E_INVALID_PARAMETER;
    if (!pPackedContext || !tt_mem_readable(pPackedContext, sizeof(SecBuffer))) return SEC_E_INVALID_TOKEN;
    SecBuffer sb = {};
    if (!tt_peek_copy(&sb, pPackedContext, sizeof(sb))) return SEC_E_INVALID_TOKEN;
    size_t min_sz = pkg_ntlm ? sizeof(ExportedNtlmHdr) : sizeof(ExportedCtxHdrV1);
    if (!sb.pvBuffer || sb.cbBuffer < min_sz || !tt_mem_readable(sb.pvBuffer, sb.cbBuffer))
        return SEC_E_INVALID_TOKEN;

    tt::guest_array<uint8_t, 512> copy(sb.cbBuffer);
    if (!copy.p) return SEC_E_INSUFFICIENT_MEMORY;
    struct WipeCopy {
        uint8_t *p;
        size_t n;
        ~WipeCopy() { if (p && n) explicit_bzero(p, n); }
    } wipe_copy{ copy.p, sb.cbBuffer };
    if (!copy.read(sb.pvBuffer, sb.cbBuffer)) return SEC_E_INVALID_TOKEN;

    const uint8_t *blob = copy.p;
    if (pkg_ntlm) {
        ExportedNtlmHdr hdr = {};
        auto wipe_nh = [&]() { explicit_bzero(&hdr, sizeof hdr); };
        memcpy(&hdr, blob, sizeof hdr);
        if (memcmp(hdr.magic, "TTNM", 4) != 0 || hdr.version != 2) { wipe_nh(); return SEC_E_INVALID_TOKEN; }
        size_t ubytes = 0, dbytes = 0, need = sizeof(ExportedNtlmHdr);
        if (!tt::checked_mul((size_t)hdr.user_chars, sizeof(char16_t), &ubytes) ||
            !tt::checked_mul((size_t)hdr.domain_chars, sizeof(char16_t), &dbytes) ||
            !tt::checked_add(need, ubytes, &need) || !tt::checked_add(need, dbytes, &need) ||
            need != sb.cbBuffer || hdr.nl_out.seal_len > 16u || hdr.nl_in.seal_len > 16u) {
            wipe_nh();
            return SEC_E_INVALID_TOKEN;
        }
        HANDLE dup_tok = nullptr;
        if (token) {
            dup_tok = dup_imp_token_from((HANDLE)token);
            if (!dup_tok) { wipe_nh(); return SEC_E_INVALID_HANDLE; }
        }
        sch_ctx *c = new (std::nothrow) sch_ctx;
        if (!c) {
            if (dup_tok) {
                typedef BOOL (WINAPI *close_t)(HANDLE);
                if (auto closeh = (close_t)SCH_CACHED_BUILTIN("kernel32", "CloseHandle")) closeh(dup_tok);
            }
            wipe_nh();
            return SEC_E_INSUFFICIENT_MEMORY;
        }
        c->ntlm = true;
        c->ntlm_server = (hdr.flags & 1u) != 0;
        c->ntlm_mutual = (hdr.flags & 2u) != 0;
        c->has_auth_id = (hdr.flags & 4u) != 0;
        c->nego = (hdr.flags & 8u) != 0;
        c->ntlm_remote = (hdr.flags & 16u) != 0;
        c->done = (hdr.flags & 32u) != 0;
        c->ntlm_flags = hdr.ntlm_flags;
        c->ntlm_counter = hdr.ntlm_counter;
        c->ntlm_stage = hdr.ntlm_stage;
        memcpy(c->sign_key, hdr.sign_key, sizeof c->sign_key);
        c->nl_out = hdr.nl_out;
        c->nl_in = hdr.nl_in;
        c->imp_token = dup_tok;
        size_t off = sizeof hdr;
        if (hdr.user_chars) {
            if (!try_alloc_probe_sch(ubytes + 2u)) { ctx_destroy(c); wipe_nh(); return SEC_E_INSUFFICIENT_MEMORY; }
            c->nt_user.resize(hdr.user_chars);
            memcpy(c->nt_user.data(), blob + off, ubytes);
            off += ubytes;
        }
        if (hdr.domain_chars) {
            if (!try_alloc_probe_sch(dbytes + 2u)) { ctx_destroy(c); wipe_nh(); return SEC_E_INSUFFICIENT_MEMORY; }
            c->nt_domain.resize(hdr.domain_chars);
            memcpy(c->nt_domain.data(), blob + off, dbytes);
        }
        wipe_nh();
        SecHandle nh{};
        if (!ctx_table.insert(c, &nh)) { ctx_destroy(c); return SEC_E_INSUFFICIENT_MEMORY; }
        if (!tt_poke_copy(phContext, &nh, sizeof nh)) { ctx_table.remove(nh); return SEC_E_INVALID_PARAMETER; }
        return SEC_E_OK;
    }
    ExportedCtxHdrV2 hdr = {};
    auto wipe_hdr = [&]() { explicit_bzero(&hdr, sizeof hdr); };
    memcpy(&hdr, blob, sizeof(ExportedCtxHdrV1));
    if (memcmp(hdr.magic, "TTEX", 4) != 0 || (hdr.version != 1 && hdr.version != 2)) {
        wipe_hdr();
        return SEC_E_INVALID_TOKEN;
    }
    size_t hdr_sz = (hdr.version == 2) ? sizeof(ExportedCtxHdrV2) : sizeof(ExportedCtxHdrV1);
    if (sb.cbBuffer < hdr_sz) { wipe_hdr(); return SEC_E_INVALID_TOKEN; }
    if (hdr.version == 2) memcpy(&hdr, blob, sizeof(ExportedCtxHdrV2));
    bool is_dtls = (hdr.version == 2) && ((hdr.flags & 4u) != 0);
    bool is_server = (hdr.version == 2) && ((hdr.flags & 8u) != 0);
    if (is_dtls) {
        if (!valid_dtls_version(hdr.min_ver) || !valid_dtls_version(hdr.max_ver) || hdr.min_ver < hdr.max_ver) {
            wipe_hdr();
            return SEC_E_INVALID_TOKEN;
        }
    } else {
        if (!valid_tls_version(hdr.min_ver) || !valid_tls_version(hdr.max_ver) || hdr.min_ver > hdr.max_ver) {
            wipe_hdr();
            return SEC_E_INVALID_TOKEN;
        }
    }
    size_t need = hdr_sz;
    if (!tt::checked_add(need, (size_t)hdr.target_len, &need) ||
        !tt::checked_add(need, (size_t)hdr.sess_len, &need) ||
        !tt::checked_add(need, (size_t)hdr.alpn_len, &need) ||
        !tt::checked_add(need, (size_t)hdr.tls_params_len, &need) ||
        need != sb.cbBuffer || (sizeof(long) < 8 && hdr.sess_len > (uint32_t)LONG_MAX)) {
        wipe_hdr();
        return SEC_E_INVALID_TOKEN;
    }

    unsigned eff_gen = 0;
    SSL_CTX *sctx = nullptr;
    if (is_server) {
        pthread_once(&ssl_ex_once, init_ssl_ex);
        sctx = SSL_CTX_new(is_dtls ? DTLS_server_method() : TLS_server_method());
        if (sctx) {
            SSL_CTX_set_min_proto_version(sctx, hdr.min_ver);
            SSL_CTX_set_max_proto_version(sctx, hdr.max_ver);
            if (is_dtls) {
                if (hdr.min_ver == DTLS1_VERSION) SSL_CTX_set_security_level(sctx, 0);
                SSL_CTX_set_options(sctx, SSL_OP_NO_QUERY_MTU);
            } else {
                SSL_CTX_set_security_level(sctx, 0);
                SSL_CTX_set_cipher_list(sctx, "DEFAULT:@SECLEVEL=0");
                SSL_CTX_set_options(sctx, SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_COMPRESSION | SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS);
            }
            SSL_CTX_set_alpn_select_cb(sctx, alpn_select_cb, nullptr);
        }
    } else {
        sctx = get_shared_ssl_ctx(hdr.min_ver, hdr.max_ver, nullptr, &eff_gen, is_dtls);
    }
    if (!sctx) { wipe_hdr(); return SEC_E_INTERNAL_ERROR; }
    sch_ctx *c = new (std::nothrow) sch_ctx;
    if (!c) { SSL_CTX_free(sctx); wipe_hdr(); return SEC_E_INSUFFICIENT_MEMORY; }
    c->min_ver = hdr.min_ver;
    c->max_ver = hdr.max_ver;
    c->manual = (hdr.flags & 1u) != 0;
    c->no_reconnect = (hdr.flags & 2u) != 0;
    c->is_dtls = is_dtls;
    c->dtls_mtu = (is_dtls && hdr.dtls_mtu >= 256u) ? hdr.dtls_mtu : 1200u;
    c->revocation = hdr.flags & SCH_REVOCATION_HOW;
    c->trust_gen = eff_gen;
    if (hdr.target_len) {
        size_t tsz = 0;
        if (!tt::checked_add((size_t)hdr.target_len, (size_t)1, &tsz) || !try_alloc_probe_sch(tsz)) {
            SSL_CTX_free(sctx); delete c; wipe_hdr(); return SEC_E_INSUFFICIENT_MEMORY;
        }
        c->target.assign((const char *)(blob + hdr_sz), hdr.target_len);
    }
    if (hdr.alpn_len) {
        const uint8_t *ap = blob + hdr_sz + hdr.target_len + hdr.sess_len;
        if (!try_alloc_probe_sch(hdr.alpn_len)) {
            SSL_CTX_free(sctx); delete c; wipe_hdr(); return SEC_E_INSUFFICIENT_MEMORY;
        }
        c->alpn_protos.assign(ap, ap + hdr.alpn_len);
    }
    if (hdr.tls_params_len) {
        const uint8_t *tp = blob + hdr_sz + hdr.target_len + hdr.sess_len + hdr.alpn_len;
        if (!deserialize_tls_params(tp, hdr.tls_params_len, c->tls_params)) {
            SSL_CTX_free(sctx); delete c; wipe_hdr(); return SEC_E_INVALID_TOKEN;
        }
    }
    memcpy(c->sign_key, hdr.sign_key, sizeof c->sign_key);
    uint32_t target_len = hdr.target_len;
    uint32_t sess_len = hdr.sess_len;
    wipe_hdr();

    c->ssl = SSL_new(sctx);
    SSL_CTX_free(sctx);
    c->rb = BIO_new(BIO_s_mem());
    c->wb = BIO_new(BIO_s_mem());
    if (!c->ssl || !c->rb || !c->wb) {
        if (c->ssl) SSL_free(c->ssl);
        BIO_free(c->rb); BIO_free(c->wb);
        explicit_bzero(c->sign_key, sizeof c->sign_key);
        delete c;
        return SEC_E_INTERNAL_ERROR;
    }
    SSL_set_bio(c->ssl, c->rb, c->wb);
    if (is_server) SSL_set_accept_state(c->ssl);
    else SSL_set_connect_state(c->ssl);
    if (c->is_dtls) SSL_set_mtu(c->ssl, c->dtls_mtu);
    if (!is_server && !c->is_dtls && !c->alpn_protos.empty())
        SSL_set_alpn_protos(c->ssl, c->alpn_protos.data(), (unsigned int)c->alpn_protos.size());
    if (ssl_ex_idx >= 0) SSL_set_ex_data(c->ssl, ssl_ex_idx, c);
    if (!is_server && !configure_ssl_peer(c->ssl, c->target, c->manual)) {
        if (ssl_ex_idx >= 0) SSL_set_ex_data(c->ssl, ssl_ex_idx, nullptr);
        SSL_free(c->ssl);
        explicit_bzero(c->sign_key, sizeof c->sign_key);
        delete c;
        return SEC_E_INTERNAL_ERROR;
    }
    if (sess_len) {
        const unsigned char *sp = blob + hdr_sz + target_len;
        const unsigned char *end = sp + sess_len;
        SSL_SESSION *ss = d2i_SSL_SESSION(nullptr, &sp, (long)sess_len);
        bool sess_ok = ss != nullptr && sp == end && SSL_set_session(c->ssl, ss) == 1;
        if (ss) SSL_SESSION_free(ss);
        if (!sess_ok) {
            if (ssl_ex_idx >= 0) SSL_set_ex_data(c->ssl, ssl_ex_idx, nullptr);
            SSL_free(c->ssl);
            explicit_bzero(c->sign_key, sizeof c->sign_key);
            delete c;
            return SEC_E_INVALID_TOKEN;
        }
    }
    SecHandle nh{};
    if (!ctx_table.insert(c, &nh)) { ctx_destroy(c); return SEC_E_INSUFFICIENT_MEMORY; }
    if (!tt_poke_copy(phContext, &nh, sizeof nh)) { ctx_table.remove(nh); return SEC_E_INVALID_PARAMETER; }
    return SEC_E_OK;
}
static WINAPI SECURITY_STATUS tt_ImportSecurityContextW(const WCHAR *pkg, SecBuffer *packed, void *tok, SecHandle *out)
{
    if (!pkg) return SEC_E_SECPKG_NOT_FOUND;
    std::string pname;
    int r = read_pkg_name_w(pkg, pname);
    if (!r) return SEC_E_INVALID_PARAMETER;
    if (r == 2) return SEC_E_SECPKG_NOT_FOUND;
    return import_context_impl(pname, packed, tok, out);
}
static WINAPI SECURITY_STATUS tt_ImportSecurityContextA(const char *pkg, SecBuffer *packed, void *tok, SecHandle *out)
{
    if (!pkg) return SEC_E_SECPKG_NOT_FOUND;
    std::string pname;
    int r = read_pkg_name_a(pkg, pname);
    if (!r) return SEC_E_INVALID_PARAMETER;
    if (r == 2) return SEC_E_SECPKG_NOT_FOUND;
    return import_context_impl(pname, packed, tok, out);
}

static SECURITY_STATUS add_creds_impl(SecHandle *h, const std::string &pkg, bool has_pkg, ULONG use, void *auth, int64_t *expiry)
{
    cred_ref c = get_cred(h);
    if (!c) return SEC_E_INVALID_HANDLE;
    if (has_pkg && !pkg.empty() && !is_schannel(pkg)) return SEC_E_SECPKG_NOT_FOUND;
    if (!(use & 3u /* INBOUND | OUTBOUND */)) return SEC_E_INVALID_PARAMETER;
    if (!(use & 2u /* SECPKG_CRED_OUTBOUND */)) return SEC_E_NO_CREDENTIALS;
    if (auth && !tt_mem_readable(auth, sizeof(DWORD))) return SEC_E_INVALID_PARAMETER;
    if (expiry) {
        int64_t exp = 0x7FFFFFFFFFFFFFFFll;
        if (!tt_poke_copy(expiry, &exp, sizeof exp)) return SEC_E_INVALID_PARAMETER;
    }
    return SEC_E_OK;
}
static WINAPI SECURITY_STATUS tt_AddCredentialsW(SecHandle *h, const WCHAR *principal, const WCHAR *pkg, ULONG use, void *auth, void *fn, void *arg, int64_t *expiry)
{
    (void)principal; (void)fn; (void)arg;
    std::string p;
    if (pkg) {
        int r = read_pkg_name_w(pkg, p);
        if (!r) return SEC_E_INVALID_PARAMETER;
        if (r == 2) return SEC_E_SECPKG_NOT_FOUND;
    }
    return add_creds_impl(h, p, pkg != nullptr, use, auth, expiry);
}
static WINAPI SECURITY_STATUS tt_AddCredentialsA(SecHandle *h, const char *principal, const char *pkg, ULONG use, void *auth, void *fn, void *arg, int64_t *expiry)
{
    (void)principal; (void)fn; (void)arg;
    std::string p;
    if (pkg) {
        int r = read_pkg_name_a(pkg, p);
        if (!r) return SEC_E_INVALID_PARAMETER;
        if (r == 2) return SEC_E_SECPKG_NOT_FOUND;
    }
    return add_creds_impl(h, p, pkg != nullptr, use, auth, expiry);
}

static WINAPI SECURITY_STATUS tt_AddSecurityPackageW(const WCHAR *name, void *opts)
{
    size_t n = 0;
    if (!name || !tt_safe_wcsnlen(name, 256, &n) || n == 0) return SEC_E_INVALID_PARAMETER;
    if (opts) {
        DWORD sz = 0;
        if (!tt_peek_copy(&sz, opts, sizeof sz)) return SEC_E_INVALID_PARAMETER;
        if (sz < 16 + sizeof(void *)) return SEC_E_INVALID_PARAMETER;
    }
    return SEC_E_UNSUPPORTED_FUNCTION;
}
static WINAPI SECURITY_STATUS tt_AddSecurityPackageA(const char *name, void *opts)
{
    size_t n = 0;
    if (!name || !tt_safe_strnlen(name, 1, 256, &n) || n == 0) return SEC_E_INVALID_PARAMETER;
    if (opts) {
        DWORD sz = 0;
        if (!tt_peek_copy(&sz, opts, sizeof sz)) return SEC_E_INVALID_PARAMETER;
        if (sz < 16 + sizeof(void *)) return SEC_E_INVALID_PARAMETER;
    }
    return SEC_E_UNSUPPORTED_FUNCTION;
}
static WINAPI SECURITY_STATUS tt_DeleteSecurityPackageW(const WCHAR *name)
{
    if (!name) return SEC_E_INVALID_PARAMETER;
    std::string p;
    int r = read_pkg_name_w(name, p);
    if (!r || (r == 1 && p.empty())) return SEC_E_INVALID_PARAMETER;
    if (r == 2) return SEC_E_SECPKG_NOT_FOUND;
    return is_schannel(p) ? SEC_E_UNSUPPORTED_FUNCTION : SEC_E_SECPKG_NOT_FOUND;
}
static WINAPI SECURITY_STATUS tt_DeleteSecurityPackageA(const char *name)
{
    if (!name) return SEC_E_INVALID_PARAMETER;
    std::string p;
    int r = read_pkg_name_a(name, p);
    if (!r || (r == 1 && p.empty())) return SEC_E_INVALID_PARAMETER;
    if (r == 2) return SEC_E_SECPKG_NOT_FOUND;
    return is_schannel(p) ? SEC_E_UNSUPPORTED_FUNCTION : SEC_E_SECPKG_NOT_FOUND;
}

static WINAPI BOOL tt_SslEmptyCacheW(const WCHAR *target, DWORD flags)
{
    (void)flags;
    if (!target) { sess_cache_clear(""); tt_set_last_error(0); return TRUE; }
    std::u16string ws;
    bool oom = false;
    if (!tt_peek_guest_wstr(target, ws, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS);
        return FALSE;
    }
    if (ws.size() > (size_t)INT_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::U8 u((const WCHAR *)ws.data(), (int)ws.size());
    if (!u.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    sess_cache_clear(u.c_str());
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_SslEmptyCacheA(const char *target, DWORD flags)
{
    (void)flags;
    if (!target) { sess_cache_clear(""); tt_set_last_error(0); return TRUE; }
    std::string as;
    bool oom = false;
    if (!tt_peek_guest_astr(target, as, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS);
        return FALSE;
    }
    sess_cache_clear(as);
    tt_set_last_error(0);
    return TRUE;
}

/* ---- SSPI Auth Identity APIs (SEC_WINNT_AUTH_IDENTITY_EX2 & legacy forms) ---- */
namespace {
constexpr ULONG SSPI_ID_VER_1           = 0x200;
constexpr ULONG SSPI_ID_VER_2           = 0x201;
constexpr ULONG SSPI_ID_ANSI            = 0x1;
constexpr ULONG SSPI_ID_UNICODE         = 0x2;
constexpr ULONG SSPI_ID_MARSHALLED      = 0x4;
constexpr ULONG SSPI_ID_NULL_USER       = 0x20000;
constexpr ULONG SSPI_ID_NULL_DOMAIN     = 0x40000;

struct SspiAuthIdEx2 {
    ULONG  Version;
    USHORT cbHeaderLength;
    ULONG  cbStructureLength;
    ULONG  UserOffset;
    USHORT UserLength;
    ULONG  DomainOffset;
    USHORT DomainLength;
    ULONG  PackedCredentialsOffset;
    USHORT PackedCredentialsLength;
    ULONG  Flags;
    ULONG  PackageListOffset;
    USHORT PackageListLength;
};
static_assert(sizeof(SspiAuthIdEx2) == 48, "SEC_WINNT_AUTH_IDENTITY_EX2 ABI size");
static_assert(offsetof(SspiAuthIdEx2, cbStructureLength) == 8, "cbStructureLength offset");
static_assert(offsetof(SspiAuthIdEx2, Flags) == 36, "Flags offset");

struct SspiAuthIdLegacy {
    void *User;
    ULONG UserLength;
    void *Domain;
    ULONG DomainLength;
    void *Password;
    ULONG PasswordLength;
    ULONG Flags;
};
struct SspiAuthIdEx1 {
    ULONG Version;
    ULONG Length;
    void *User;
    ULONG UserLength;
    void *Domain;
    ULONG DomainLength;
    void *Password;
    ULONG PasswordLength;
    ULONG Flags;
    void *PackageList;
    ULONG PackageListLength;
};

struct DecodedAuthId {
    bool has_user = false, has_domain = false, has_packed = false;
    std::u16string user, domain, packed;
    ULONG flags = SSPI_ID_UNICODE;
    ~DecodedAuthId() {
        if (!user.empty()) explicit_bzero(user.data(), user.size() * sizeof(char16_t));
        if (!domain.empty()) explicit_bzero(domain.data(), domain.size() * sizeof(char16_t));
        if (!packed.empty()) explicit_bzero(packed.data(), packed.size() * sizeof(char16_t));
    }
};

bool validate_ex2_slice(const SspiAuthIdEx2 &h, ULONG off, USHORT len)
{
    if (off == 0) return len == 0;
    if (off < h.cbHeaderLength) return false;
    size_t end = 0;
    if (!tt::checked_add((size_t)off, (size_t)len, &end)) return false;
    return end <= h.cbStructureLength;
}

bool ansi_bytes_to_u16(const char *src, size_t len, std::u16string &out)
{
    out.clear();
    if (!len) return true;
    typedef int (WINAPI *mb_t)(UINT, DWORD, LPCSTR, int, LPWSTR, int);
    mb_t mb = (mb_t)SCH_CACHED_BUILTIN("kernel32", "MultiByteToWideChar");
    if (!mb) return false;
    int need = mb(0 /* CP_ACP */, 0, src, (int)len, nullptr, 0);
    if (need <= 0) return false;
    out.resize((size_t)need);
    int got = mb(0 /* CP_ACP */, 0, src, (int)len, (LPWSTR)out.data(), need);
    if (got <= 0) {
        if (!out.empty()) explicit_bzero(out.data(), out.size() * sizeof(char16_t));
        out.clear();
        return false;
    }
    out.resize((size_t)got);
    return true;
}

bool decode_legacy_field(const void *ptr, ULONG count, bool unicode, std::u16string &out)
{
    if (!ptr) return count == 0;
    if (count > 32767) return false;
    if (count == 0) { out.clear(); return true; }
    size_t bytes = unicode ? (size_t)count * sizeof(WCHAR) : (size_t)count;
    if (unicode) {
        if (!tt::try_str_reserve(out, count)) return false;
        out.resize(count);
        if (!tt_peek_copy(out.data(), ptr, bytes)) { out.clear(); return false; }
        return true;
    }
    tt::guest_array<char, 256> tmp(bytes);
    if (!tmp.p) return false;
    if (!tt_peek_copy(tmp.p, ptr, bytes)) return false;
    bool ok = ansi_bytes_to_u16(tmp.p, count, out);
    explicit_bzero(tmp.p, bytes);
    return ok;
}

bool decode_auth_identity(const void *opaque, DecodedAuthId &out)
{
    ULONG ver = 0;
    if (!opaque || !tt_peek_copy(&ver, opaque, sizeof ver)) return false;
    if (ver == SSPI_ID_VER_2) {
        SspiAuthIdEx2 h = {};
        if (!tt_peek_copy(&h, opaque, sizeof h)) return false;
        if (h.cbHeaderLength < sizeof(SspiAuthIdEx2) || h.cbStructureLength < h.cbHeaderLength)
            return false;
        if (!validate_ex2_slice(h, h.UserOffset, h.UserLength) ||
            !validate_ex2_slice(h, h.DomainOffset, h.DomainLength) ||
            !validate_ex2_slice(h, h.PackedCredentialsOffset, h.PackedCredentialsLength) ||
            !validate_ex2_slice(h, h.PackageListOffset, h.PackageListLength))
            return false;
        tt::guest_array<uint8_t, 512> snap(h.cbStructureLength);
        if (!snap.p) return false;
        struct Wipe { uint8_t *p; size_t n; ~Wipe() { if (p && n) explicit_bzero(p, n); } } wipe{ snap.p, h.cbStructureLength };
        if (!tt_peek_copy(snap.p, opaque, h.cbStructureLength)) return false;
        const uint8_t *base = snap.p;
        bool uni = (h.Flags & SSPI_ID_ANSI) == 0;
        auto read_slice = [&](ULONG off, USHORT len, bool null_flag, bool &has, std::u16string &dst) -> bool {
            if (null_flag || off == 0) { has = false; dst.clear(); return true; }
            has = true;
            if (uni) {
                if ((len & 1u) != 0) return false;
                if (!tt::try_str_reserve(dst, len / 2)) return false;
                dst.resize(len / 2);
                if (len) memcpy(dst.data(), base + off, len);
                return true;
            }
            return ansi_bytes_to_u16((const char *)(base + off), len, dst);
        };
        if (!read_slice(h.UserOffset, h.UserLength, (h.Flags & SSPI_ID_NULL_USER) != 0, out.has_user, out.user)) return false;
        if (!read_slice(h.DomainOffset, h.DomainLength, (h.Flags & SSPI_ID_NULL_DOMAIN) != 0, out.has_domain, out.domain)) return false;
        if (!read_slice(h.PackedCredentialsOffset, h.PackedCredentialsLength, false, out.has_packed, out.packed)) return false;
        out.flags = h.Flags;
        return true;
    }
    if (ver == SSPI_ID_VER_1) {
        SspiAuthIdEx1 h = {};
        if (!tt_peek_copy(&h, opaque, sizeof h)) return false;
        if (h.Length < sizeof(SspiAuthIdEx1)) return false;
        bool uni = (h.Flags & SSPI_ID_UNICODE) != 0;
        if (!uni && !(h.Flags & SSPI_ID_ANSI)) return false;
        out.has_user = h.User != nullptr;
        out.has_domain = h.Domain != nullptr;
        out.has_packed = h.Password != nullptr;
        out.flags = h.Flags;
        return decode_legacy_field(h.User, h.UserLength, uni, out.user) &&
               decode_legacy_field(h.Domain, h.DomainLength, uni, out.domain) &&
               decode_legacy_field(h.Password, h.PasswordLength, uni, out.packed);
    }
    SspiAuthIdLegacy h = {};
    if (!tt_peek_copy(&h, opaque, sizeof h)) return false;
    bool uni = (h.Flags & SSPI_ID_UNICODE) != 0;
    if (!uni && !(h.Flags & SSPI_ID_ANSI)) return false;
    out.has_user = h.User != nullptr;
    out.has_domain = h.Domain != nullptr;
    out.has_packed = h.Password != nullptr;
    out.flags = h.Flags;
    return decode_legacy_field(h.User, h.UserLength, uni, out.user) &&
           decode_legacy_field(h.Domain, h.DomainLength, uni, out.domain) &&
           decode_legacy_field(h.Password, h.PasswordLength, uni, out.packed);
}

int parse_winnt_auth_id_ex2(const void *auth, std::string *out_user, bool *out_empty_user)
{
    DecodedAuthId id;
    if (!decode_auth_identity(auth, id)) return 0;
    auto to_u8_nul = [](const std::u16string &s) -> std::string {
        size_t n = 0;
        while (n < s.size() && s[n] != 0) n++;
        if (!n) return {};
        char *p = tt_w2u((const WCHAR *)s.data(), (int)n);
        if (!p) return {};
        std::string r(p);
        free(p);
        return r;
    };
    std::string u = to_u8_nul(id.user);
    std::string d = to_u8_nul(id.domain);
    if (out_empty_user) *out_empty_user = (id.has_user && id.user.empty());
    if (out_user) {
        if (!d.empty() && !u.empty()) *out_user = d + "\\" + u;
        else if (!u.empty()) *out_user = u;
        else if (id.has_user && id.user.empty()) out_user->clear();
        else *out_user = d;
    }
    return 1;
}

/* the names and NT hash (MD4 of the UTF-16 password) of explicit NTLM credentials;
 * accepts legacy, EX1, and unencrypted EX2 identities */
bool ntlm_cred_secret(const void *auth, sch_cred *c)
{
    ULONG ver = 0;
    memcpy(&ver, auth, sizeof ver);   /* parse_winnt_auth_id read it */
    DecodedAuthId id;
    if (!decode_auth_identity(auth, id)) return false;
    if (ver == SSPI_ID_VER_2 && (id.flags & 0xF0u /* PROCESS/SYSTEM/USER_ENCRYPTED */)) return false;
    EVP_MD *md4 = cr::md_fetch("MD4");
    unsigned n = 0;
    bool ok = md4 && EVP_Digest(id.packed.data(), id.packed.size() * sizeof(char16_t), c->nt_hash, &n, md4, nullptr) == 1 && n == 16;
    EVP_MD_free(md4);
    if (!ok) { explicit_bzero(c->nt_hash, sizeof c->nt_hash); return false; }
    c->nt_user = id.user;
    c->nt_domain = id.domain;
    return true;
}

WCHAR *sspi_dup_u16(const std::u16string &s)
{
    size_t bytes = 0;
    if (!tt::checked_mul(s.size() + 1, sizeof(WCHAR), &bytes)) return nullptr;
    WCHAR *p = (WCHAR *)tt_local_alloc(bytes, false);
    if (!p) return nullptr;
    if (!s.empty()) memcpy(p, s.data(), s.size() * sizeof(WCHAR));
    p[s.size()] = 0;
    return p;
}

struct SspiMarshaledEx1 {
    ULONG Version;
    ULONG Length;
    ULONG UserOffset;
    ULONG UserLength;
    ULONG DomainOffset;
    ULONG DomainLength;
    ULONG PasswordOffset;
    ULONG PasswordLength;
    ULONG Flags;
    ULONG PackageListOffset;
    ULONG PackageListLength;
};
static_assert(sizeof(SspiMarshaledEx1) == 44);

SspiAuthIdEx1 *build_ex1_u16(const std::u16string *user, const std::u16string *domain,
                             const std::u16string *password, const std::u16string *pkg, ULONG flags)
{
    size_t total = sizeof(SspiAuthIdEx1);
    auto add_field = [&](const std::u16string *s) -> bool {
        if (!s) return true;
        if (s->size() > 32766) return false;
        size_t bytes = 0;
        return tt::checked_mul(s->size() + 1, sizeof(WCHAR), &bytes) && tt::checked_add(total, bytes, &total);
    };
    if (!add_field(user) || !add_field(domain) || !add_field(password) || !add_field(pkg)) return nullptr;
    if (total > 0x7FFFFFFFu) return nullptr;
    uint8_t *blk = (uint8_t *)tt_local_alloc(total, true);
    if (!blk) return nullptr;
    SspiAuthIdEx1 *h = (SspiAuthIdEx1 *)blk;
    h->Version = SSPI_ID_VER_1;
    h->Length = sizeof(SspiAuthIdEx1);
    h->Flags = flags;
    size_t pos = sizeof(SspiAuthIdEx1);
    auto put_field = [&](const std::u16string *s, void *&ptr, ULONG &len) {
        if (!s) return;
        ptr = blk + pos;
        len = (ULONG)s->size();
        if (!s->empty()) memcpy(blk + pos, s->data(), s->size() * sizeof(WCHAR));
        pos += (s->size() + 1) * sizeof(WCHAR);
    };
    put_field(user, h->User, h->UserLength);
    put_field(domain, h->Domain, h->DomainLength);
    put_field(password, h->Password, h->PasswordLength);
    put_field(pkg, h->PackageList, h->PackageListLength);
    return h;
}

SspiAuthIdEx1 *build_ex1_raw(bool unicode, const uint8_t *u, ULONG ulen, const uint8_t *dom, ULONG dlen,
                             const uint8_t *pwd, ULONG plen, const uint8_t *pkg, ULONG pkglen, ULONG flags)
{
    size_t csz = unicode ? sizeof(WCHAR) : 1u;
    size_t total = sizeof(SspiAuthIdEx1);
    auto add_raw = [&](const uint8_t *p, ULONG n) -> bool {
        if (!p) return true;
        if (n > 32766) return false;
        size_t bytes = 0;
        return tt::checked_mul((size_t)n + 1, csz, &bytes) && tt::checked_add(total, bytes, &total);
    };
    if (!add_raw(u, ulen) || !add_raw(dom, dlen) || !add_raw(pwd, plen) || !add_raw(pkg, pkglen)) return nullptr;
    if (total > 0x7FFFFFFFu) return nullptr;
    uint8_t *blk = (uint8_t *)tt_local_alloc(total, true);
    if (!blk) return nullptr;
    SspiAuthIdEx1 *h = (SspiAuthIdEx1 *)blk;
    h->Version = SSPI_ID_VER_1;
    h->Length = sizeof(SspiAuthIdEx1);
    h->Flags = flags;
    size_t pos = sizeof(SspiAuthIdEx1);
    auto put_raw = [&](const uint8_t *p, ULONG n, void *&ptr, ULONG &len) {
        if (!p) return;
        ptr = blk + pos;
        len = n;
        if (n) memcpy(blk + pos, p, (size_t)n * csz);
        pos += ((size_t)n + 1) * csz;
    };
    put_raw(u, ulen, h->User, h->UserLength);
    put_raw(dom, dlen, h->Domain, h->DomainLength);
    put_raw(pwd, plen, h->Password, h->PasswordLength);
    put_raw(pkg, pkglen, h->PackageList, h->PackageListLength);
    return h;
}
} // namespace

static WINAPI void tt_SspiFreeAuthIdentity(void *auth_id);

static WINAPI SECURITY_STATUS tt_SspiEncodeStringsAsAuthIdentity(const WCHAR *user, const WCHAR *domain, const WCHAR *packed, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return SEC_E_INVALID_TOKEN;
    if (!user && !domain && !packed) return SEC_E_INVALID_TOKEN;
    auto read_u16 = [](const WCHAR *src, std::u16string &dst) -> SECURITY_STATUS {
        size_t n = 0;
        if (!tt_safe_wcsnlen(src, 32767, &n) || n > 32766) return SEC_E_INVALID_PARAMETER;
        if (!tt::try_str_reserve(dst, n)) return SEC_E_INSUFFICIENT_MEMORY;
        dst.resize(n);
        if (n && !tt_peek_copy(dst.data(), src, n * sizeof(WCHAR))) { dst.clear(); return SEC_E_INVALID_PARAMETER; }
        return SEC_E_OK;
    };
    std::u16string u, dom, pwd;
    if (user) { SECURITY_STATUS st = read_u16(user, u); if (st != SEC_E_OK) return st; }
    if (domain) { SECURITY_STATUS st = read_u16(domain, dom); if (st != SEC_E_OK) return st; }
    if (packed) { SECURITY_STATUS st = read_u16(packed, pwd); if (st != SEC_E_OK) return st; }
    SspiAuthIdEx1 *id = build_ex1_u16(user ? &u : nullptr, domain ? &dom : nullptr, packed ? &pwd : nullptr, nullptr,
                                      SSPI_ID_UNICODE | SSPI_ID_MARSHALLED);
    if (!pwd.empty()) explicit_bzero(&pwd[0], pwd.size() * sizeof(char16_t));
    if (!id) return SEC_E_INSUFFICIENT_MEMORY;
    void *res = id;
    if (!tt_poke_copy(out, &res, sizeof res)) {
        tt_SspiFreeAuthIdentity(id);
        return SEC_E_INVALID_TOKEN;
    }
    return SEC_E_OK;
}

static WINAPI SECURITY_STATUS tt_SspiEncodeAuthIdentityAsStrings(void *auth_id, const WCHAR **out_user, const WCHAR **out_domain, const WCHAR **out_packed)
{
    const WCHAR *nullw = nullptr;
    if (out_user && !tt_mem_writable(out_user, sizeof *out_user)) return SEC_E_INVALID_PARAMETER;
    if (out_domain && !tt_mem_writable(out_domain, sizeof *out_domain)) return SEC_E_INVALID_PARAMETER;
    if (out_packed && !tt_mem_writable(out_packed, sizeof *out_packed)) return SEC_E_INVALID_PARAMETER;
    if (out_user && !tt_poke_copy(out_user, &nullw, sizeof nullw)) return SEC_E_INVALID_PARAMETER;
    if (out_domain && !tt_poke_copy(out_domain, &nullw, sizeof nullw)) return SEC_E_INVALID_PARAMETER;
    if (out_packed && !tt_poke_copy(out_packed, &nullw, sizeof nullw)) return SEC_E_INVALID_PARAMETER;
    DecodedAuthId d;
    if (!decode_auth_identity(auth_id, d)) return SEC_E_INVALID_PARAMETER;

    WCHAR *wu = nullptr, *wd = nullptr, *wp = nullptr;
    bool ok = true;
    if (out_user && d.has_user) { wu = sspi_dup_u16(d.user); if (!wu) ok = false; }
    if (ok && out_domain && d.has_domain) { wd = sspi_dup_u16(d.domain); if (!wd) ok = false; }
    if (ok && out_packed && d.has_packed) { wp = sspi_dup_u16(d.packed); if (!wp) ok = false; }
    if (!d.packed.empty()) explicit_bzero(&d.packed[0], d.packed.size() * sizeof(char16_t));
    if (!ok) {
        if (wu) tt_heap_free(wu);
        if (wd) tt_heap_free(wd);
        if (wp) tt_heap_free(wp);
        return SEC_E_INSUFFICIENT_MEMORY;
    }
    bool poked = (!out_user || tt_poke_copy(out_user, &wu, sizeof wu)) &&
                 (!out_domain || tt_poke_copy(out_domain, &wd, sizeof wd)) &&
                 (!out_packed || tt_poke_copy(out_packed, &wp, sizeof wp));
    if (!poked) {
        if (out_user) (void)tt_poke_copy(out_user, &nullw, sizeof nullw);
        if (out_domain) (void)tt_poke_copy(out_domain, &nullw, sizeof nullw);
        if (out_packed) (void)tt_poke_copy(out_packed, &nullw, sizeof nullw);
        if (wu) tt_heap_free(wu);
        if (wd) tt_heap_free(wd);
        if (wp) tt_heap_free(wp);
        return SEC_E_INVALID_PARAMETER;
    }
    return SEC_E_OK;
}

static WINAPI void tt_SspiZeroAuthIdentity(void *auth_id)
{
    ULONG ver = 0;
    if (!auth_id || !tt_peek_copy(&ver, auth_id, sizeof ver)) return;
    if (ver == SSPI_ID_VER_2) {
        SspiAuthIdEx2 h = {};
        if (!tt_peek_copy(&h, auth_id, sizeof h)) return;
        if (h.cbHeaderLength < sizeof(SspiAuthIdEx2) || h.cbStructureLength < h.cbHeaderLength)
            return;
        size_t alloc_sz = tt_heap_size(auth_id);
        size_t wipe_end = (alloc_sz != (size_t)-1 && h.cbStructureLength > alloc_sz) ? alloc_sz : (size_t)h.cbStructureLength;
        if (wipe_end < sizeof(SspiAuthIdEx2) || !tt_mem_writable(auth_id, wipe_end)) return;
        if (h.PackedCredentialsOffset >= h.cbHeaderLength && h.PackedCredentialsLength > 0 &&
            h.PackedCredentialsOffset <= wipe_end &&
            h.PackedCredentialsLength <= wipe_end - h.PackedCredentialsOffset) {
            (void)tt_poke_zero((uint8_t *)auth_id + h.PackedCredentialsOffset, h.PackedCredentialsLength);
        }
        USHORT zero_len = 0;
        (void)tt_poke_copy(&((SspiAuthIdEx2 *)auth_id)->PackedCredentialsLength, &zero_len, sizeof zero_len);
        return;
    }
    if (ver == SSPI_ID_VER_1) {
        SspiAuthIdEx1 h = {};
        if (!tt_peek_copy(&h, auth_id, sizeof h) || !tt_mem_writable(auth_id, sizeof(SspiAuthIdEx1))) return;
        size_t unit = (h.Flags & SSPI_ID_UNICODE) ? sizeof(WCHAR) : 1u;
        size_t sz = 0;
        if (h.Password && h.PasswordLength > 0 && tt::checked_mul((size_t)h.PasswordLength, unit, &sz)) {
            (void)tt_poke_zero(h.Password, sz);
        }
        (void)tt_poke(&((SspiAuthIdEx1 *)auth_id)->PasswordLength, (ULONG)0);
        return;
    }
    SspiAuthIdLegacy h = {};
    if (tt_peek_copy(&h, auth_id, sizeof h)) {
        size_t sz = 0;
        if (h.Password && h.PasswordLength > 0 &&
            tt::checked_mul((size_t)h.PasswordLength, (h.Flags & SSPI_ID_UNICODE) ? sizeof(WCHAR) : 1u, &sz)) {
            (void)tt_poke_zero(h.Password, sz);
        }
    }
}

static WINAPI void tt_SspiFreeAuthIdentity(void *auth_id)
{
    if (!auth_id) return;
    size_t alloc_sz = tt_heap_size(auth_id);
    if (alloc_sz == (size_t)-1) return;
    tt_SspiZeroAuthIdentity(auth_id);
    if (alloc_sz) (void)tt_poke_zero(auth_id, alloc_sz);
    tt_heap_free(auth_id);
}

static WINAPI void tt_SspiLocalFree(void *buf)
{
    if (!buf || tt_heap_size(buf) == (size_t)-1) return;
    tt_heap_free(buf);
}

static WINAPI SECURITY_STATUS tt_SspiMarshalAuthIdentity(void *auth_id, ULONG *out_len, char **out_bytes)
{
    char *nullp = nullptr;
    if (!out_len || !out_bytes || !tt_mem_writable(out_len, sizeof *out_len) || !tt_mem_writable(out_bytes, sizeof *out_bytes))
        return SEC_E_INVALID_PARAMETER;
    if (!tt_poke(out_len, (ULONG)0) || !tt_poke_copy(out_bytes, &nullp, sizeof nullp))
        return SEC_E_INVALID_PARAMETER;
    ULONG ver = 0;
    if (!auth_id || !tt_peek_copy(&ver, auth_id, sizeof ver)) return SEC_E_INVALID_PARAMETER;

    if (ver == SSPI_ID_VER_2) {
        SspiAuthIdEx2 h = {};
        if (!tt_peek_copy(&h, auth_id, sizeof h)) return SEC_E_INVALID_PARAMETER;
        if (h.cbHeaderLength < sizeof(SspiAuthIdEx2) || h.cbStructureLength < h.cbHeaderLength ||
            !tt_mem_readable(auth_id, h.cbStructureLength))
            return SEC_E_INVALID_PARAMETER;
        if (!validate_ex2_slice(h, h.UserOffset, h.UserLength) ||
            !validate_ex2_slice(h, h.DomainOffset, h.DomainLength) ||
            !validate_ex2_slice(h, h.PackedCredentialsOffset, h.PackedCredentialsLength) ||
            !validate_ex2_slice(h, h.PackageListOffset, h.PackageListLength))
            return SEC_E_INVALID_PARAMETER;
        size_t total = 0;
        if (!tt::checked_add((size_t)h.cbStructureLength, 2 * sizeof(DWORD), &total) || total > UINT32_MAX)
            return SEC_E_INVALID_PARAMETER;
        uint8_t *m = (uint8_t *)tt_local_alloc(total, true);
        if (!m) return SEC_E_INSUFFICIENT_MEMORY;
        if (!tt_peek_copy(m, auth_id, h.cbStructureLength)) {
            explicit_bzero(m, total);
            tt_heap_free(m);
            return SEC_E_INVALID_PARAMETER;
        }
        char *mp = (char *)m;
        if (!tt_poke(out_len, (ULONG)total) || !tt_poke_copy(out_bytes, &mp, sizeof mp)) {
            (void)tt_poke(out_len, (ULONG)0);
            (void)tt_poke_copy(out_bytes, &nullp, sizeof nullp);
            explicit_bzero(m, total);
            tt_heap_free(m);
            return SEC_E_INVALID_PARAMETER;
        }
        return SEC_E_OK;
    }

    const void *u_ptr = nullptr, *d_ptr = nullptr, *p_ptr = nullptr, *pkg_ptr = nullptr;
    ULONG u_len = 0, d_len = 0, p_len = 0, pkg_len = 0, flags = 0;
    if (ver == SSPI_ID_VER_1) {
        SspiAuthIdEx1 h = {};
        if (!tt_peek_copy(&h, auth_id, sizeof h)) return SEC_E_INVALID_PARAMETER;
        if (h.Length < sizeof(SspiAuthIdEx1)) return SEC_E_INVALID_PARAMETER;
        u_ptr = h.User; u_len = h.UserLength;
        d_ptr = h.Domain; d_len = h.DomainLength;
        p_ptr = h.Password; p_len = h.PasswordLength;
        pkg_ptr = h.PackageList; pkg_len = h.PackageListLength;
        flags = h.Flags;
    } else {
        SspiAuthIdLegacy h = {};
        if (!tt_peek_copy(&h, auth_id, sizeof h)) return SEC_E_INVALID_PARAMETER;
        u_ptr = h.User; u_len = h.UserLength;
        d_ptr = h.Domain; d_len = h.DomainLength;
        p_ptr = h.Password; p_len = h.PasswordLength;
        flags = h.Flags;
    }
    bool uni = (flags & SSPI_ID_UNICODE) != 0;
    if (!uni && !(flags & SSPI_ID_ANSI)) return SEC_E_INVALID_PARAMETER;
    size_t csz = uni ? sizeof(WCHAR) : 1u;
    auto check_in = [&](const void *ptr, ULONG cnt) -> bool {
        if (!cnt) return true;
        if (!ptr || cnt > 32766) return false;
        size_t bytes = 0;
        return tt::checked_mul((size_t)cnt, csz, &bytes) && tt_mem_readable(ptr, bytes);
    };
    if (!check_in(u_ptr, u_len) || !check_in(d_ptr, d_len) || !check_in(p_ptr, p_len) || !check_in(pkg_ptr, pkg_len))
        return SEC_E_INVALID_PARAMETER;

    size_t total = sizeof(SspiMarshaledEx1);
    size_t u_bytes = (size_t)u_len * csz, d_bytes = (size_t)d_len * csz;
    size_t p_bytes = (size_t)p_len * csz, pkg_bytes = (size_t)pkg_len * csz;
    if (!tt::checked_add(total, u_bytes, &total) || !tt::checked_add(total, d_bytes, &total) ||
        !tt::checked_add(total, p_bytes, &total) || !tt::checked_add(total, pkg_bytes, &total) ||
        !tt::checked_add(total, sizeof(DWORD), &total) || total > 0x7FFFFFFFu)
        return SEC_E_INVALID_PARAMETER;

    uint8_t *blk = (uint8_t *)tt_local_alloc(total, true);
    if (!blk) return SEC_E_INSUFFICIENT_MEMORY;
    SspiMarshaledEx1 *m = (SspiMarshaledEx1 *)blk;
    m->Version = SSPI_ID_VER_1;
    m->Length = sizeof(SspiMarshaledEx1);
    m->Flags = flags;
    size_t pos = sizeof(SspiMarshaledEx1);
    auto emit = [&](const void *ptr, ULONG cnt, size_t bytes, ULONG &off_out, ULONG &len_out) -> bool {
        if (!ptr) return true;
        off_out = (ULONG)pos;
        len_out = cnt;
        if (bytes && !tt_peek_copy(blk + pos, ptr, bytes)) return false;
        pos += bytes;
        return true;
    };
    if (!emit(u_ptr, u_len, u_bytes, m->UserOffset, m->UserLength) ||
        !emit(d_ptr, d_len, d_bytes, m->DomainOffset, m->DomainLength) ||
        !emit(p_ptr, p_len, p_bytes, m->PasswordOffset, m->PasswordLength) ||
        !emit(pkg_ptr, pkg_len, pkg_bytes, m->PackageListOffset, m->PackageListLength)) {
        explicit_bzero(blk, total);
        tt_heap_free(blk);
        return SEC_E_INVALID_PARAMETER;
    }
    char *bp = (char *)blk;
    if (!tt_poke(out_len, (ULONG)total) || !tt_poke_copy(out_bytes, &bp, sizeof bp)) {
        (void)tt_poke(out_len, (ULONG)0);
        (void)tt_poke_copy(out_bytes, &nullp, sizeof nullp);
        explicit_bzero(blk, total);
        tt_heap_free(blk);
        return SEC_E_INVALID_PARAMETER;
    }
    return SEC_E_OK;
}

static WINAPI SECURITY_STATUS tt_SspiUnmarshalAuthIdentity(ULONG len, char *bytes, void **out_id)
{
    void *nullp = nullptr;
    if (!out_id || !tt_poke_copy(out_id, &nullp, sizeof nullp)) return SEC_E_INVALID_PARAMETER;
    if (!bytes || len < sizeof(ULONG) || !tt_mem_readable(bytes, len))
        return SEC_E_INVALID_PARAMETER;
    tt::guest_array<uint8_t, 512> snap(len);
    if (!snap.p) return SEC_E_INSUFFICIENT_MEMORY;
    struct Wipe { uint8_t *p; size_t n; ~Wipe() { if (p && n) explicit_bzero(p, n); } } wipe{ snap.p, len };
    if (!tt_peek_copy(snap.p, bytes, len)) return SEC_E_INVALID_PARAMETER;
    const uint8_t *sb = snap.p;
    ULONG ver = 0;
    memcpy(&ver, sb, sizeof ver);
    if (ver == SSPI_ID_VER_2) {
        if (len < sizeof(SspiAuthIdEx2)) return SEC_E_INVALID_PARAMETER;
        SspiAuthIdEx2 h = {};
        memcpy(&h, sb, sizeof h);
        if (h.cbHeaderLength < sizeof(SspiAuthIdEx2) ||
            h.cbStructureLength < h.cbHeaderLength ||
            h.cbStructureLength > len)
            return SEC_E_INVALID_PARAMETER;
        if (!validate_ex2_slice(h, h.UserOffset, h.UserLength) ||
            !validate_ex2_slice(h, h.DomainOffset, h.DomainLength) ||
            !validate_ex2_slice(h, h.PackedCredentialsOffset, h.PackedCredentialsLength) ||
            !validate_ex2_slice(h, h.PackageListOffset, h.PackageListLength))
            return SEC_E_INVALID_PARAMETER;
        if ((h.Flags & SSPI_ID_ANSI) == 0 &&
            ((h.UserLength & 1u) || (h.DomainLength & 1u) || (h.PackedCredentialsLength & 1u) || (h.PackageListLength & 1u)))
            return SEC_E_INVALID_PARAMETER;
        uint8_t *copy = (uint8_t *)tt_local_alloc(h.cbStructureLength, false);
        if (!copy) return SEC_E_INSUFFICIENT_MEMORY;
        memcpy(copy, sb, h.cbStructureLength);
        ((SspiAuthIdEx2 *)copy)->Flags &= ~SSPI_ID_MARSHALLED;
        void *res = copy;
        if (!tt_poke_copy(out_id, &res, sizeof res)) {
            explicit_bzero(copy, h.cbStructureLength);
            tt_heap_free(copy);
            return SEC_E_INVALID_PARAMETER;
        }
        return SEC_E_OK;
    }
    if (ver == SSPI_ID_VER_1) {
        if (len < sizeof(SspiMarshaledEx1)) return SEC_E_INVALID_PARAMETER;
        SspiMarshaledEx1 h = {};
        memcpy(&h, sb, sizeof h);
        if (h.Length != sizeof(SspiMarshaledEx1)) return SEC_E_INVALID_PARAMETER;
        bool uni = (h.Flags & SSPI_ID_UNICODE) != 0;
        if (!uni && !(h.Flags & SSPI_ID_ANSI)) return SEC_E_INVALID_PARAMETER;
        size_t csz = uni ? sizeof(WCHAR) : 1u;
        auto check_slice = [&](ULONG off, ULONG cnt, const uint8_t *&ptr_out) -> bool {
            ptr_out = nullptr;
            if (!cnt) {
                if (off == 0) return true;
                if (off < h.Length || off > len) return false;
                ptr_out = sb + off;
                return true;
            }
            if (off < h.Length || cnt > 32766) return false;
            size_t bsz = 0, end = 0;
            if (!tt::checked_mul((size_t)cnt, csz, &bsz) || !tt::checked_add((size_t)off, bsz, &end) || end > len)
                return false;
            ptr_out = sb + off;
            return true;
        };
        const uint8_t *u = nullptr, *dom = nullptr, *pwd = nullptr, *pkg = nullptr;
        if (!check_slice(h.UserOffset, h.UserLength, u) ||
            !check_slice(h.DomainOffset, h.DomainLength, dom) ||
            !check_slice(h.PasswordOffset, h.PasswordLength, pwd) ||
            !check_slice(h.PackageListOffset, h.PackageListLength, pkg))
            return SEC_E_INVALID_PARAMETER;
        SspiAuthIdEx1 *id = build_ex1_raw(uni, u, h.UserLength, dom, h.DomainLength, pwd, h.PasswordLength,
                                          pkg, h.PackageListLength, h.Flags | SSPI_ID_MARSHALLED);
        if (!id) return SEC_E_INSUFFICIENT_MEMORY;
        void *res = id;
        if (!tt_poke_copy(out_id, &res, sizeof res)) {
            tt_SspiFreeAuthIdentity(id);
            return SEC_E_INVALID_PARAMETER;
        }
        return SEC_E_OK;
    }
    return SEC_E_INVALID_PARAMETER;
}

static WINAPI SECURITY_STATUS tt_SspiPrepareForCredWrite(void *auth_id, const WCHAR *target, ULONG *cred_type,
                                                         const WCHAR **out_target, const WCHAR **out_user,
                                                         BYTE **out_blob, ULONG *out_blob_size)
{
    const WCHAR *nullw = nullptr;
    BYTE *nullb = nullptr;
    if (!cred_type || !out_target || !out_user || !out_blob || !out_blob_size ||
        !tt_mem_writable(cred_type, sizeof *cred_type) || !tt_mem_writable(out_target, sizeof *out_target) ||
        !tt_mem_writable(out_user, sizeof *out_user) || !tt_mem_writable(out_blob, sizeof *out_blob) ||
        !tt_mem_writable(out_blob_size, sizeof *out_blob_size))
        return SEC_E_INVALID_PARAMETER;
    if (!tt_poke(cred_type, (ULONG)0) || !tt_poke_copy(out_target, &nullw, sizeof nullw) ||
        !tt_poke_copy(out_user, &nullw, sizeof nullw) || !tt_poke_copy(out_blob, &nullb, sizeof nullb) ||
        !tt_poke(out_blob_size, (ULONG)0))
        return SEC_E_INVALID_PARAMETER;

    std::u16string tgt;
    if (target) {
        bool oom = false;
        if (!tt_peek_guest_wstr(target, tgt, false, &oom))
            return oom ? SEC_E_INSUFFICIENT_MEMORY : SEC_E_INVALID_PARAMETER;
    }
    DecodedAuthId d;
    if (!decode_auth_identity(auth_id, d)) return SEC_E_INVALID_PARAMETER;

    std::u16string full_user;
    if (!d.domain.empty() && !d.user.empty()) {
        size_t need = 0;
        if (!tt::checked_add(d.domain.size(), (size_t)1u, &need) ||
            !tt::checked_add(need, d.user.size(), &need) ||
            !tt::try_str_reserve(full_user, need))
            return SEC_E_INSUFFICIENT_MEMORY;
        full_user.append(d.domain);
        full_user.push_back(u'\\');
        full_user.append(d.user);
    } else if (!d.user.empty()) {
        if (!tt::try_str_reserve(full_user, d.user.size()))
            return SEC_E_INSUFFICIENT_MEMORY;
        full_user.assign(d.user);
    }
    const std::u16string &eff_target = target ? tgt : full_user;
    WCHAR *wt = sspi_dup_u16(eff_target);
    WCHAR *wu = sspi_dup_u16(full_user);
    BYTE *blob = nullptr;
    ULONG blob_sz = (ULONG)(d.packed.size() * sizeof(WCHAR));
    if (blob_sz) {
        blob = (BYTE *)tt_local_alloc(blob_sz, false);
        if (blob) memcpy(blob, d.packed.data(), blob_sz);
    }
    if (!wt || !wu || (blob_sz && !blob)) {
        if (wt) tt_heap_free(wt);
        if (wu) tt_heap_free(wu);
        if (blob) { explicit_bzero(blob, blob_sz); tt_heap_free(blob); }
        return SEC_E_INSUFFICIENT_MEMORY;
    }
    bool poked = tt_poke(cred_type, (ULONG)2 /* CRED_TYPE_DOMAIN_PASSWORD */) &&
                 tt_poke_copy(out_target, &wt, sizeof wt) &&
                 tt_poke_copy(out_user, &wu, sizeof wu) &&
                 tt_poke_copy(out_blob, &blob, sizeof blob) &&
                 tt_poke(out_blob_size, blob_sz);
    if (!poked) {
        (void)tt_poke(cred_type, (ULONG)0);
        (void)tt_poke_copy(out_target, &nullw, sizeof nullw);
        (void)tt_poke_copy(out_user, &nullw, sizeof nullw);
        (void)tt_poke_copy(out_blob, &nullb, sizeof nullb);
        (void)tt_poke(out_blob_size, (ULONG)0);
        tt_heap_free(wt);
        tt_heap_free(wu);
        if (blob) { explicit_bzero(blob, blob_sz); tt_heap_free(blob); }
        return SEC_E_INVALID_PARAMETER;
    }
    return SEC_E_OK;
}

static WINAPI SECURITY_STATUS tt_SetCredentialsAttributes(SecHandle *h, ULONG attr, void *buf, ULONG cb)
{
    cred_ref cr = get_cred(h);
    if (!cr) return SEC_E_INVALID_HANDLE;
    if (cb && (!buf || !tt_mem_readable(buf, cb))) return SEC_E_INVALID_PARAMETER;
    if (attr == 0x68 /* SECPKG_CRED_ATTR_UI_INFO */) return SEC_E_OK;
    if (attr == 3 /* SECPKG_CRED_ATTR_KDC_PROXY_SETTINGS */) {
        if (!cr->kerberos && !cr->nego) return SEC_E_UNSUPPORTED_FUNCTION;
        if (cb < 16 || !buf) return SEC_E_INVALID_PARAMETER;
        tt::guest_array<uint8_t, 256> copy(cb);
        if (!copy.p) return SEC_E_INSUFFICIENT_MEMORY;
        if (!copy.read(buf, cb)) return SEC_E_INVALID_PARAMETER;
        USHORT ps_off = rd_le16(copy.p + 8), ps_len = rd_le16(copy.p + 10);
        if ((size_t)ps_off + (size_t)ps_len > cb || (ps_len & 1u)) return SEC_E_INVALID_PARAMETER;
        std::u16string w;
        if (ps_len) {
            if (!tt::try_str_reset_resize(w, ps_len / 2u)) return SEC_E_INSUFFICIENT_MEMORY;
            memcpy(&w[0], copy.p + ps_off, ps_len);
        }
        std::string s = u8((const WCHAR *)w.c_str());
        tt::SysvScopedLock l(cred_attr_lock);
        cr->kdc_proxy_settings = std::move(s);
        return SEC_E_OK;
    }
    if (attr == 4 /* SECPKG_CRED_ATTR_CERT_CONTEXT */ || attr == 0x54) {
        if (cr->ntlm || cr->kerberos || cr->wdigest) return SEC_E_UNSUPPORTED_FUNCTION;
        if (cb < sizeof(void *) || !buf) return SEC_E_INVALID_PARAMETER;
        const void *cert_ptr = nullptr;
        if (!tt_peek_copy(&cert_ptr, buf, sizeof cert_ptr) || !cert_ptr) return SEC_E_INVALID_PARAMETER;
        X509 *xc = nullptr;
        EVP_PKEY *pk = nullptr;
        std::vector<X509 *> chain;
        SECURITY_STATUS st = validate_schannel_certs(1, &cert_ptr, &xc, &pk, &chain);
        if (st != SEC_E_OK) return st;
        X509 *old_c = nullptr;
        EVP_PKEY *old_k = nullptr;
        std::vector<X509 *> old_chain;
        {
            tt::SysvScopedLock l(cred_attr_lock);
            old_c = cr->cert; old_k = cr->pkey; old_chain = std::move(cr->cert_chain);
            cr->cert = xc; cr->pkey = pk; cr->cert_chain = std::move(chain);
        }
        if (old_c) X509_free(old_c);
        if (old_k) EVP_PKEY_free(old_k);
        for (X509 *ix : old_chain) X509_free(ix);
        return SEC_E_OK;
    }
    return SEC_E_UNSUPPORTED_FUNCTION;
}
static WINAPI SECURITY_STATUS tt_ChangeAccountPassword(const void *pkg, const void *dom, const void *user,
                                                       const void *old_pw, const void *new_pw, BOOLEAN imp,
                                                       ULONG flags, SecBufferDesc *out)
{
    (void)pkg; (void)dom; (void)user; (void)old_pw; (void)new_pw; (void)imp; (void)flags; (void)out;
    return SEC_E_UNSUPPORTED_FUNCTION;
}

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
static SecurityFunctionTable table_w = { 1,
    (void *)tt_EnumerateSecurityPackagesW, (void *)tt_QueryCredentialsAttributesW, (void *)tt_AcquireCredentialsHandleW, (void *)tt_FreeCredentialsHandle, nullptr,
    (void *)tt_InitializeSecurityContextW, (void *)tt_AcceptSecurityContext, (void *)tt_CompleteAuthToken, (void *)tt_DeleteSecurityContext, (void *)tt_ApplyControlToken,
    (void *)tt_QueryContextAttributesW, (void *)tt_ImpersonateSecurityContext, (void *)tt_RevertSecurityContext, (void *)tt_MakeSignature, (void *)tt_VerifySignature,
    (void *)tt_FreeContextBuffer, (void *)tt_QuerySecurityPackageInfoW, (void *)tt_EncryptMessage, (void *)tt_DecryptMessage, (void *)tt_ExportSecurityContext, (void *)tt_ImportSecurityContextW,
    (void *)tt_AddCredentialsW, nullptr, (void *)tt_QuerySecurityContextToken, (void *)tt_EncryptMessage, (void *)tt_DecryptMessage, (void *)tt_SetContextAttributesW,
    (void *)tt_SetCredentialsAttributes, (void *)tt_ChangeAccountPassword };
static SecurityFunctionTable table_a = { 1,
    (void *)tt_EnumerateSecurityPackagesA, (void *)tt_QueryCredentialsAttributesA, (void *)tt_AcquireCredentialsHandleA, (void *)tt_FreeCredentialsHandle, nullptr,
    (void *)tt_InitializeSecurityContextA, (void *)tt_AcceptSecurityContext, (void *)tt_CompleteAuthToken, (void *)tt_DeleteSecurityContext, (void *)tt_ApplyControlToken,
    (void *)tt_QueryContextAttributesA, (void *)tt_ImpersonateSecurityContext, (void *)tt_RevertSecurityContext, (void *)tt_MakeSignature, (void *)tt_VerifySignature,
    (void *)tt_FreeContextBuffer, (void *)tt_QuerySecurityPackageInfoA, (void *)tt_EncryptMessage, (void *)tt_DecryptMessage, (void *)tt_ExportSecurityContext, (void *)tt_ImportSecurityContextA,
    (void *)tt_AddCredentialsA, nullptr, (void *)tt_QuerySecurityContextToken, (void *)tt_EncryptMessage, (void *)tt_DecryptMessage, (void *)tt_SetContextAttributesA,
    (void *)tt_SetCredentialsAttributes, (void *)tt_ChangeAccountPassword };
static std::atomic<SecurityFunctionTable *> g_guest_table_w{nullptr};
static std::atomic<SecurityFunctionTable *> g_guest_table_a{nullptr};
static SecurityFunctionTable *guest_sec_table(std::atomic<SecurityFunctionTable *> &slot, const SecurityFunctionTable &src)
{
    SecurityFunctionTable *p = slot.load(std::memory_order_acquire);
    if (p) return p;
    p = (SecurityFunctionTable *)tt_heap_alloc(sizeof(SecurityFunctionTable), false);
    if (!p) return nullptr;
    memcpy(p, &src, sizeof(SecurityFunctionTable));
    SecurityFunctionTable *expected = nullptr;
    if (!slot.compare_exchange_strong(expected, p, std::memory_order_acq_rel, std::memory_order_acquire)) {
        tt_heap_free(p);
        return expected;
    }
    return p;
}
static WINAPI SecurityFunctionTable *tt_InitSecurityInterfaceW(void) { return guest_sec_table(g_guest_table_w, table_w); }
static WINAPI SecurityFunctionTable *tt_InitSecurityInterfaceA(void) { return guest_sec_table(g_guest_table_a, table_a); }

TT_EXPORTS("kernel32", schannel,
    TT_X(InitSecurityInterfaceW), TT_X(InitSecurityInterfaceA), TT_X(QuerySecurityPackageInfoW), TT_X(QuerySecurityPackageInfoA),
    TT_X(EnumerateSecurityPackagesW), TT_X(EnumerateSecurityPackagesA), TT_X(FreeContextBuffer),
    TT_X(AcquireCredentialsHandleW), TT_X(AcquireCredentialsHandleA), TT_X(FreeCredentialsHandle), TT_X(QueryCredentialsAttributesW),
    TT_X(QueryCredentialsAttributesA),
    TT_X(AddCredentialsW), TT_X(AddCredentialsA),
    TT_X(AddSecurityPackageW), TT_X(AddSecurityPackageA), TT_X(DeleteSecurityPackageW), TT_X(DeleteSecurityPackageA),
    TT_X(InitializeSecurityContextW), TT_X(InitializeSecurityContextA), TT_X(AcceptSecurityContext), TT_X(DeleteSecurityContext),
    TT_X(ApplyControlToken), TT_X(QueryContextAttributesW), TT_X(QueryContextAttributesA),
    TT_X(SetContextAttributesW), TT_X(SetContextAttributesA),
    TT_X(EncryptMessage), TT_X(DecryptMessage), TT_X(SealMessage), TT_X(UnsealMessage),
    TT_X(CompleteAuthToken), TT_X(MakeSignature), TT_X(VerifySignature),
    TT_X(ImpersonateSecurityContext), TT_X(RevertSecurityContext), TT_X(QuerySecurityContextToken),
    TT_X(ExportSecurityContext), TT_X(ImportSecurityContextW), TT_X(ImportSecurityContextA),
    TT_X(SslEmptyCacheW), TT_X(SslEmptyCacheA),
    TT_X(SspiEncodeStringsAsAuthIdentity), TT_X(SspiEncodeAuthIdentityAsStrings),
    TT_X(SspiFreeAuthIdentity), TT_X(SspiLocalFree), TT_X(SspiZeroAuthIdentity),
    TT_X(SspiMarshalAuthIdentity), TT_X(SspiUnmarshalAuthIdentity), TT_X(SspiPrepareForCredWrite))

/* ---- Schannel LSA & User-Mode SSP entry points (schannel.dll only) ---- */
namespace {
constexpr ULONG SCH_SECPKG_IF_V1_ = 0x00010000u;
constexpr ULONG SCH_SECPKG_IF_V8_ = 0x00800000u;
constexpr NTSTATUS SCH_ST_OK_     = 0;
constexpr NTSTATUS SCH_ST_INVAL_  = (NTSTATUS)0xC000000Du;

struct SCH_SECPKG_LSA_TABLE_  { void *fn[38]; };
struct SCH_SECPKG_USER_TABLE_ { void *fn[14]; };

static WCHAR g_sch_unified_w[] = {
    'M','i','c','r','o','s','o','f','t',' ','U','n','i','f','i','e','d',' ',
    'S','e','c','u','r','i','t','y',' ','P','r','o','t','o','c','o','l',' ',
    'P','r','o','v','i','d','e','r',0
};
static WCHAR g_sch_name_w[]    = { 'S','c','h','a','n','n','e','l',0 };
static WCHAR g_sch_comment_w[] = { 'S','c','h','a','n','n','e','l',' ','S','e','c','u','r','i','t','y',' ','P','a','c','k','a','g','e',0 };

static WINAPI NTSTATUS sch_SpInitialize(ULONG_PTR pkg_id, void *params, void *lsa_fns)
{ (void)pkg_id; (void)params; (void)lsa_fns; return SCH_ST_OK_; }
static WINAPI NTSTATUS sch_SpShutdown(void) { return SCH_ST_OK_; }
static WINAPI NTSTATUS sch_SpGetInfoUnified(SecPkgInfoW *info);
static WINAPI NTSTATUS sch_SpGetInfoSchannel(SecPkgInfoW *info);
static WINAPI NTSTATUS sch_SpInstanceInit(ULONG version, void *dll_fns, void **user_fns)
{
    (void)version; (void)dll_fns;
    void *nullp = nullptr;
    if (user_fns) (void)tt_poke_copy(user_fns, &nullp, sizeof nullp);
    return SCH_ST_OK_;
}

static const SCH_SECPKG_LSA_TABLE_ g_sch_lsa_tables[2] = {
    { { nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
        (void *)sch_SpInitialize, (void *)sch_SpShutdown, (void *)sch_SpGetInfoUnified } },
    { { nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
        (void *)sch_SpInitialize, (void *)sch_SpShutdown, (void *)sch_SpGetInfoSchannel } },
};
static const SCH_SECPKG_USER_TABLE_ g_sch_user_tables[2] = {
    { { (void *)sch_SpInstanceInit } },
    { { (void *)sch_SpInstanceInit } },
};

struct SchGuestTables {
    SCH_SECPKG_LSA_TABLE_ lsa[2];
    SCH_SECPKG_USER_TABLE_ user[2];
    WCHAR unified_w[sizeof(g_sch_unified_w) / sizeof(WCHAR)];
    WCHAR name_w[sizeof(g_sch_name_w) / sizeof(WCHAR)];
    WCHAR comment_w[sizeof(g_sch_comment_w) / sizeof(WCHAR)];
};
static std::atomic<SchGuestTables *> g_sch_guest_tables{nullptr};
static SchGuestTables *get_sch_guest_tables()
{
    SchGuestTables *p = g_sch_guest_tables.load(std::memory_order_acquire);
    if (p) return p;
    p = (SchGuestTables *)tt_heap_alloc(sizeof(SchGuestTables), false);
    if (!p) return nullptr;
    memcpy(p->lsa, g_sch_lsa_tables, sizeof(p->lsa));
    memcpy(p->user, g_sch_user_tables, sizeof(p->user));
    memcpy(p->unified_w, g_sch_unified_w, sizeof(p->unified_w));
    memcpy(p->name_w, g_sch_name_w, sizeof(p->name_w));
    memcpy(p->comment_w, g_sch_comment_w, sizeof(p->comment_w));
    SchGuestTables *expected = nullptr;
    if (!g_sch_guest_tables.compare_exchange_strong(expected, p, std::memory_order_acq_rel, std::memory_order_acquire)) {
        tt_heap_free(p);
        return expected;
    }
    return p;
}

static WINAPI NTSTATUS sch_SpGetInfoUnified(SecPkgInfoW *info)
{
    if (!info || !tt_mem_writable(info, sizeof(*info))) return SCH_ST_INVAL_;
    SchGuestTables *gt = get_sch_guest_tables();
    if (!gt) return (NTSTATUS)0xC0000017u /* STATUS_NO_MEMORY */;
    SecPkgInfoW tmp{};
    tmp.fCapabilities = 0x004107B3u;
    tmp.wVersion = 1;
    tmp.wRPCID = 14;
    tmp.cbMaxToken = 0x6000;
    tmp.Name = gt->unified_w;
    tmp.Comment = gt->comment_w;
    return tt_poke_copy(info, &tmp, sizeof tmp) ? SCH_ST_OK_ : SCH_ST_INVAL_;
}
static WINAPI NTSTATUS sch_SpGetInfoSchannel(SecPkgInfoW *info)
{
    if (!info || !tt_mem_writable(info, sizeof(*info))) return SCH_ST_INVAL_;
    SchGuestTables *gt = get_sch_guest_tables();
    if (!gt) return (NTSTATUS)0xC0000017u /* STATUS_NO_MEMORY */;
    SecPkgInfoW tmp{};
    tmp.fCapabilities = 0x004107B3u;
    tmp.wVersion = 1;
    tmp.wRPCID = 14;
    tmp.cbMaxToken = 0x6000;
    tmp.Name = gt->name_w;
    tmp.Comment = gt->comment_w;
    return tt_poke_copy(info, &tmp, sizeof tmp) ? SCH_ST_OK_ : SCH_ST_INVAL_;
}
}

static WINAPI NTSTATUS tt_SpLsaModeInitialize(ULONG lsa_version, ULONG *package_version,
                                              SCH_SECPKG_LSA_TABLE_ **tables, ULONG *table_count)
{
    (void)lsa_version;
    if (!package_version || !tables || !table_count ||
        !tt_mem_writable(package_version, sizeof(*package_version)) ||
        !tt_mem_writable(tables, sizeof(*tables)) ||
        !tt_mem_writable(table_count, sizeof(*table_count)))
        return SCH_ST_INVAL_;
    SchGuestTables *gt = get_sch_guest_tables();
    if (!gt) return (NTSTATUS)0xC0000017u /* STATUS_NO_MEMORY */;
    SCH_SECPKG_LSA_TABLE_ *tp = gt->lsa;
    if (!tt_poke(package_version, SCH_SECPKG_IF_V8_) ||
        !tt_poke_copy(tables, &tp, sizeof tp) ||
        !tt_poke(table_count, (ULONG)2))
        return SCH_ST_INVAL_;
    return SCH_ST_OK_;
}

static WINAPI NTSTATUS tt_SpUserModeInitialize(ULONG lsa_version, ULONG *package_version,
                                               SCH_SECPKG_USER_TABLE_ **tables, ULONG *table_count)
{
    if (!package_version || !tables || !table_count ||
        !tt_mem_writable(package_version, sizeof(*package_version)) ||
        !tt_mem_writable(tables, sizeof(*tables)) ||
        !tt_mem_writable(table_count, sizeof(*table_count)))
        return SCH_ST_INVAL_;
    if (lsa_version != SCH_SECPKG_IF_V1_) return SCH_ST_INVAL_;
    SchGuestTables *gt = get_sch_guest_tables();
    if (!gt) return (NTSTATUS)0xC0000017u /* STATUS_NO_MEMORY */;
    SCH_SECPKG_USER_TABLE_ *tp = gt->user;
    if (!tt_poke(package_version, SCH_SECPKG_IF_V1_) ||
        !tt_poke_copy(tables, &tp, sizeof tp) ||
        !tt_poke(table_count, (ULONG)2))
        return SCH_ST_INVAL_;
    return SCH_ST_OK_;
}

struct SCH_CERT_BLOB_ { DWORD cbData; BYTE *pbData; };
/* the first certificate of the store; it keeps the store alive */
static WINAPI SECURITY_STATUS tt_SslDeserializeCertificateStore(SCH_CERT_BLOB_ blob, const void **ppCertContext)
{
    const void *nullp = nullptr;
    if (!ppCertContext || !tt_poke_copy(ppCertContext, &nullp, sizeof nullp)) return SEC_E_INVALID_TOKEN;
    if (!blob.pbData || !blob.cbData || !tt_mem_readable(blob.pbData, blob.cbData)) return SEC_E_INVALID_TOKEN;
    auto open = TT_BUILTIN_FN("crypt32", CertOpenStore, HANDLE, const char *, DWORD, ULONG_PTR, DWORD, const void *);
    auto next = TT_BUILTIN_FN("crypt32", CertEnumCertificatesInStore, const void *, HANDLE, const void *);
    auto close = TT_BUILTIN_FN("crypt32", CertCloseStore, BOOL, HANDLE, DWORD);
    auto free_cert = TT_BUILTIN_FN("crypt32", CertFreeCertificateContext, BOOL, const void *);
    if (!open || !next || !close) return SEC_E_UNSUPPORTED_FUNCTION;
    HANDLE h = open((const char *)(uintptr_t)6 /* CERT_STORE_PROV_SERIALIZED */, 0x10001u, 0, 0, &blob);
    if (!h) return SEC_E_INVALID_TOKEN;
    const void *cert = next(h, nullptr);
    close(h, 0);
    if (!cert) return SEC_E_INVALID_TOKEN;
    if (!tt_poke_copy(ppCertContext, &cert, sizeof cert)) {
        if (free_cert) free_cert(cert);
        return SEC_E_INVALID_TOKEN;
    }
    return SEC_E_OK;
}

static WINAPI void tt_SslFreeCustomBuffer(void *pvBuffer)
{
    if (pvBuffer) ctx_buf_free(pvBuffer);
}

static WINAPI SECURITY_STATUS tt_SslGetExtensions(const BYTE *clientHello, DWORD clientHelloByteSize,
                                                  void *genericExtensions, BYTE genericExtensionsCount,
                                                  DWORD *bytesToRead, DWORD flags)
{
    (void)flags;
    if (bytesToRead && !tt_poke(bytesToRead, (DWORD)0)) return SEC_E_INVALID_TOKEN;
    if (!clientHello) return SEC_E_INVALID_TOKEN;
    if (genericExtensionsCount > 0 && (!genericExtensions || !tt_mem_readable(genericExtensions, sizeof(WORD))))
        return SEC_E_INVALID_TOKEN;
    if (clientHelloByteSize < 5u) return SEC_E_INCOMPLETE_MESSAGE;
    if (!tt_mem_readable(clientHello, clientHelloByteSize)) return SEC_E_INVALID_TOKEN;
    return SEC_E_OK;
}

static WINAPI SECURITY_STATUS tt_SslGetServerIdentity(const BYTE *ClientHello, DWORD ClientHelloSize,
                                                      BYTE **ServerIdentity, DWORD *ServerIdentitySize, DWORD Flags)
{
    (void)Flags;
    BYTE *nullp = nullptr;
    if (ServerIdentity) (void)tt_poke_copy(ServerIdentity, &nullp, sizeof nullp);
    if (ServerIdentitySize) (void)tt_poke(ServerIdentitySize, (DWORD)0);
    if (!ClientHello || !ServerIdentity || !ServerIdentitySize ||
        !tt_mem_writable(ServerIdentity, sizeof(BYTE *)) || !tt_mem_writable(ServerIdentitySize, sizeof(DWORD)))
        return SEC_E_INVALID_TOKEN;
    if (ClientHelloSize < 44u) return SEC_E_INCOMPLETE_MESSAGE;
    if (!tt_mem_readable(ClientHello, ClientHelloSize)) return SEC_E_INVALID_TOKEN;
    /* Snapshot TLS record / ClientHello into local memory so concurrent guest mutations cannot desync bounds. */
    BYTE hdr[9];
    if (!tt_peek_copy(hdr, ClientHello, sizeof hdr)) return SEC_E_INVALID_TOKEN;
    size_t snap_len = 0;
    if (hdr[0] == 0x16u) {
        size_t rec_len = ((size_t)hdr[3] << 8) | hdr[4];
        snap_len = 5u + rec_len;
    } else if (hdr[0] == 0x01u) {
        size_t hs_len = ((size_t)hdr[1] << 16) | ((size_t)hdr[2] << 8) | hdr[3];
        snap_len = 4u + hs_len;
    } else {
        return SEC_E_INVALID_TOKEN;
    }
    if (snap_len > ClientHelloSize) return SEC_E_INCOMPLETE_MESSAGE;
    BYTE stack_buf[2048];
    std::unique_ptr<BYTE[]> heap_buf;
    BYTE *buf = stack_buf;
    if (snap_len > sizeof stack_buf) {
        heap_buf.reset(new (std::nothrow) BYTE[snap_len]);
        if (!heap_buf) return SEC_E_INSUFFICIENT_MEMORY;
        buf = heap_buf.get();
    }
    if (!tt_peek_copy(buf, ClientHello, snap_len)) return SEC_E_INVALID_TOKEN;

    /* Parse TLS Handshake Record (0x16) -> ClientHello (0x01) -> SNI extension (0x0000) on immutable snapshot */
    size_t pos = 0;
    size_t limit = snap_len;
    if (buf[0] == 0x16u) {
        if (snap_len < 5u) return SEC_E_INCOMPLETE_MESSAGE;
        size_t rec_len = ((size_t)buf[3] << 8) | buf[4];
        if (5u + rec_len > snap_len) return SEC_E_INCOMPLETE_MESSAGE;
        limit = 5u + rec_len;
        pos = 5u;
    }
    if (pos + 4u > limit || buf[pos] != 0x01u) return SEC_E_INVALID_TOKEN;
    size_t hs_len = ((size_t)buf[pos + 1] << 16) | ((size_t)buf[pos + 2] << 8) | buf[pos + 3];
    size_t end = pos + 4u + hs_len;
    if (end > limit) return SEC_E_INCOMPLETE_MESSAGE;
    pos += 4u + 2u + 32u; /* handshake header + legacy_version + random */
    if (pos >= end) return SEC_E_INVALID_TOKEN;
    pos += 1u + buf[pos]; /* session_id */
    if (pos + 2u > end) return SEC_E_INVALID_TOKEN;
    pos += 2u + (((size_t)buf[pos] << 8) | buf[pos + 1]); /* cipher_suites */
    if (pos >= end) return SEC_E_INVALID_TOKEN;
    pos += 1u + buf[pos]; /* compression_methods */
    if (pos + 2u > end) return SEC_E_INVALID_TOKEN;
    size_t ext_len = ((size_t)buf[pos] << 8) | buf[pos + 1];
    pos += 2u;
    size_t ext_end = pos + ext_len;
    if (ext_end > end) return SEC_E_INVALID_TOKEN;
    while (pos + 4u <= ext_end) {
        uint16_t etype = (uint16_t)((buf[pos] << 8) | buf[pos + 1]);
        uint16_t elen  = (uint16_t)((buf[pos + 2] << 8) | buf[pos + 3]);
        pos += 4u;
        if (pos + elen > ext_end) break;
        if (etype == 0x0000u && elen >= 5u) {
            uint16_t list_len = (uint16_t)((buf[pos] << 8) | buf[pos + 1]);
            size_t sp = pos + 2u;
            size_t sp_end = sp + list_len;
            if (sp_end <= pos + elen) {
                while (sp + 3u <= sp_end) {
                    BYTE ntype = buf[sp];
                    uint16_t nlen = (uint16_t)((buf[sp + 1] << 8) | buf[sp + 2]);
                    if (sp + 3u + nlen > sp_end) break;
                    if (ntype == 0x00u) {
                        BYTE *sni_ptr = (BYTE *)(ClientHello + sp + 3u);
                        DWORD sni_sz = nlen;
                        if (!tt_poke_copy(ServerIdentity, &sni_ptr, sizeof sni_ptr) || !tt_poke(ServerIdentitySize, sni_sz)) {
                            (void)tt_poke_copy(ServerIdentity, &nullp, sizeof nullp);
                            return SEC_E_INVALID_TOKEN;
                        }
                        return SEC_E_OK;
                    }
                    sp += 3u + nlen;
                }
            }
        }
        pos += elen;
    }
    return SEC_E_TARGET_UNKNOWN;
}

TT_EXPORTS("schannel", schannel_lsa,
    TT_X(SpLsaModeInitialize),
    TT_X(SpUserModeInitialize),
    /* SSPICLI forwarders + Schannel SSL helpers (30 exports -> 100% Win26100) */
    TT_X(AcceptSecurityContext),
    TT_X(AcquireCredentialsHandleA), TT_X(AcquireCredentialsHandleW),
    TT_X(ApplyControlToken),
    TT_X(CompleteAuthToken),
    TT_X(DeleteSecurityContext),
    TT_X(EnumerateSecurityPackagesA), TT_X(EnumerateSecurityPackagesW),
    TT_X(FreeContextBuffer),
    TT_X(FreeCredentialsHandle),
    TT_X(ImpersonateSecurityContext),
    TT_X(InitSecurityInterfaceA), TT_X(InitSecurityInterfaceW),
    TT_X(InitializeSecurityContextA), TT_X(InitializeSecurityContextW),
    TT_X(MakeSignature),
    TT_X(QueryContextAttributesA), TT_X(QueryContextAttributesW),
    TT_X(QuerySecurityPackageInfoA), TT_X(QuerySecurityPackageInfoW),
    TT_X(RevertSecurityContext),
    TT_X(SealMessage),
    TT_X(SslDeserializeCertificateStore),
    TT_X(SslEmptyCacheA), TT_X(SslEmptyCacheW),
    TT_X(SslFreeCustomBuffer),
    TT_X(SslGetExtensions),
    TT_X(SslGetServerIdentity),
    TT_X(UnsealMessage),
    TT_X(VerifySignature)
)
