/*
 * HTTP(S) engine behind WinINet and WinHTTP: the host's libcurl (libcurl.so.4, loaded when the
 * first request starts, so Titania has no build or run-time dependency on it). TLS, proxies from
 * the environment, redirects, keep-alive and the system CA store come from libcurl. HTTP/1.1 is
 * used throughout: both Windows APIs expose status texts and "HTTP/1.1" version strings.
 *
 * Threads: the transfer runs on a host thread (no TEB; it touches only this file's state). The
 * API side (Windows threads) waits on the request's condition variable. The response body is
 * buffered up to BODY_MAX; beyond that the transfer pauses until the program reads.
 */
#include "http.h"
#include "util/ascii.h"
#include "util/fiber_tls.h"
#include "util/filetime.h"
#include "util/host_clock.h"
#include "util/guest_copy.h"
#include "util/io_threads.h"
#include "util/plain_lock.h"
#include "util/retire_drain.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/random.h"
#include "util/url_pct.h"
#include "util/wipe.h"
#include "util/sysv_lock.h"
unsigned tt_tls_trust_generation(void);                                                                  /* src/crypt32.cpp */
DWORD tt_tls_revocation(const std::vector<std::string> &ders);   /* src/crypt_chain.cpp */
unsigned tt_tls_get_trust_ders(std::vector<std::string> &roots, std::vector<std::string> &disallowed);   /* src/crypt32.cpp */
#include <curl/curl.h>
#include <zlib.h>
#include <arpa/inet.h>
#include <dlfcn.h>
#include <unordered_map>
#include <poll.h>
#include <linux/tcp.h>   /* glibc <= 2.41 <netinet/tcp.h> omits tcpi_bytes_acked */
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#include <time.h>
#include <algorithm>
#include <charconv>
#include <climits>
#include <atomic>
#include <memory>
#include <unordered_set>

namespace {

struct curl_api {
    CURLcode (*global_init)(long);
    CURL *(*easy_init)(void);
    void (*easy_reset)(CURL *);
    CURLcode (*easy_setopt)(CURL *, CURLoption, ...);
    CURLcode (*easy_perform)(CURL *);
    void (*easy_cleanup)(CURL *);
    CURLcode (*easy_getinfo)(CURL *, CURLINFO, ...);
    CURLcode (*easy_pause)(CURL *, int);
    const char *(*easy_strerror)(CURLcode);
    curl_slist *(*slist_append)(curl_slist *, const char *);
    void (*slist_free_all)(curl_slist *);
    CURLSH *(*share_init)(void);
    CURLSHcode (*share_setopt)(CURLSH *, CURLSHoption, ...);
    CURLSHcode (*share_cleanup)(CURLSH *);
    curl_version_info_data *(*version_info)(CURLversion);
    CURLcode (*easy_send)(CURL *, const void *, size_t, size_t *);
    CURLcode (*easy_recv)(CURL *, void *, size_t, size_t *);
    /* optional (libcurl 7.68+): a transfer on its own multi handle, so a cancel wakes it at once */
    CURLM *(*multi_init)(void);
    CURLMcode (*multi_add_handle)(CURLM *, CURL *);
    CURLMcode (*multi_remove_handle)(CURLM *, CURL *);
    CURLMcode (*multi_perform)(CURLM *, int *);
    CURLMcode (*multi_poll)(CURLM *, curl_waitfd *, unsigned, int, int *);
    CURLMcode (*multi_wakeup)(CURLM *);
    CURLMsg *(*multi_info_read)(CURLM *, int *);
    CURLMcode (*multi_cleanup)(CURLM *);
    CURLMcode (*multi_setopt)(CURLM *, CURLMoption, ...);   /* may be missing */
    /* optional (libcurl 7.62+): the host as libcurl compares it with cookies */
    CURLU *(*url)(void);
    CURLUcode (*url_set)(CURLU *, CURLUPart, const char *, unsigned);
    CURLUcode (*url_get)(CURLU *, CURLUPart, char **, unsigned);
    void (*url_cleanup)(CURLU *);
    void (*free)(void *);
    void *lib;   /* the libcurl handle: its dependencies are the TLS libraries it uses */
    bool ok;
} cu;
pthread_once_t cu_once = PTHREAD_ONCE_INIT;
unsigned cu_version;

void cu_load(void)
{
    void *h = dlopen("libcurl.so.4", RTLD_NOW | RTLD_LOCAL);
    if (!h) h = dlopen("libcurl-gnutls.so.4", RTLD_NOW | RTLD_LOCAL);
    if (!h) h = dlopen("libcurl.so", RTLD_NOW | RTLD_LOCAL);
    cu.lib = h;
    if (!h) { tt_log("HTTP: libcurl.so.4 not found; WinINet/WinHTTP requests fail (install curl%s)\n", TT_64 ? "" : " for 32-bit, e.g. lib32-curl"); return; }
#define L(f, n) *(void **)&cu.f = dlsym(h, n); if (!cu.f) { tt_log("HTTP: libcurl lacks %s\n", n); return; }
    L(global_init, "curl_global_init") L(easy_init, "curl_easy_init") L(easy_setopt, "curl_easy_setopt")
    L(easy_perform, "curl_easy_perform") L(easy_cleanup, "curl_easy_cleanup") L(easy_getinfo, "curl_easy_getinfo")
    L(easy_pause, "curl_easy_pause") L(easy_strerror, "curl_easy_strerror") L(slist_append, "curl_slist_append")
    L(slist_free_all, "curl_slist_free_all") L(share_init, "curl_share_init") L(share_setopt, "curl_share_setopt")
    L(share_cleanup, "curl_share_cleanup") L(version_info, "curl_version_info")
    L(easy_send, "curl_easy_send") L(easy_recv, "curl_easy_recv")
#undef L
    *(void **)&cu.easy_reset = dlsym(h, "curl_easy_reset");
#define O(f, n) *(void **)&cu.f = dlsym(h, n); all &= cu.f != nullptr;
    bool all = true;
    O(multi_init, "curl_multi_init") O(multi_add_handle, "curl_multi_add_handle") O(multi_remove_handle, "curl_multi_remove_handle")
    O(multi_perform, "curl_multi_perform") O(multi_poll, "curl_multi_poll") O(multi_wakeup, "curl_multi_wakeup")
    O(multi_info_read, "curl_multi_info_read") O(multi_cleanup, "curl_multi_cleanup")
    *(void **)&cu.multi_setopt = dlsym(h, "curl_multi_setopt");
    if (!all) cu.multi_init = nullptr;   /* older libcurl: curl_easy_perform, a cancel waits for its 1 s idle poll */
    all = true;
    O(url_set, "curl_url_set") O(url_get, "curl_url_get") O(url_cleanup, "curl_url_cleanup") O(free, "curl_free") O(url, "curl_url")
    if (!all) cu.url = nullptr;
#undef O
    if (cu.global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) { tt_log("HTTP: curl_global_init failed\n"); return; }
    cu_version = cu.version_info(CURLVERSION_NOW)->version_num;
    cu.ok = true;
}
bool cu_ready(void) { pthread_once(&cu_once, cu_load); return cu.ok; }

/* single certificate checks skipped (tt_http_req::ignore_cert): libcurl on OpenSSL hands us its SSL_CTX,
 * whose verify callback then accepts exactly the ignored chain errors. Another TLS backend: not skipped. */
struct {
    void (*ctx_set_verify)(void *, int, int (*)(int, void *));  /* SSL_CTX_set_verify */
    int (*get_error)(void *); void (*set_error)(void *, int);   /* X509_STORE_CTX_get_error/set_error */
    void *(*get_current_cert)(const void *);                    /* X509_STORE_CTX_get_current_cert */
    void *(*get_cert_store)(void *); void *(*d2i_x509)(void *, const unsigned char **, long);   /* SSL_CTX_get_cert_store, d2i_X509 */
    int (*store_add_cert)(void *, void *); void (*x509_free)(void *);                          /* X509_STORE_add_cert, X509_free */
    int (*check_purpose)(void *, int, int);                                                    /* X509_check_purpose */
    int (*add1_reject)(void *, const void *);                                                  /* X509_add1_reject_object */
    void *(*obj_txt2obj)(const char *, int); void (*obj_free)(void *);                         /* OBJ_txt2obj, ASN1_OBJECT_free */
    void (*err_clear_error)(void);                                                             /* ERR_clear_error */
    void *(*d2i_auto_pkey)(void *, const unsigned char **, long); void (*pkey_free)(void *);   /* d2i_AutoPrivateKey, EVP_PKEY_free */
    int (*ctx_use_cert)(void *, void *); int (*ctx_use_pkey)(void *, void *);                  /* SSL_CTX_use_certificate, SSL_CTX_use_PrivateKey */
    int (*ctx_check_pkey)(const void *);                                                       /* SSL_CTX_check_private_key */
    long (*ctx_ctrl)(void *, int, long, void *);                                               /* SSL_CTX_ctrl (SSL_CTX_add1_chain_cert) */
    bool ok;
    bool client_cert;
    /* the peer of a connection (tt_http_tls): SSL_get1_peer_certificate, SSL_get_peer_cert_chain, OPENSSL_sk_num/_value,
     * i2d_X509, SSL_version, SSL_get_current_cipher, SSL_CIPHER_get_bits; the suite id and name need 1.1.1 */
    void *(*peer_cert)(const void *); void *(*peer_chain)(const void *);
    int (*sk_num)(const void *); void *(*sk_value)(const void *, int); int (*i2d_x509)(void *, unsigned char **);
    int (*version)(const void *); const void *(*cipher)(const void *); int (*cipher_bits)(const void *, int *);
    uint16_t (*cipher_id)(const void *); const char *(*cipher_name)(const void *);
    bool peer;
    /* a WebSocket's own BIOs (tt_ws_take), all from 1.1.0 on: SSL_set0_rbio/_wbio, BIO_new, BIO_s_mem, BIO_ctrl, BIO_read, BIO_write */
    void (*set0_rbio)(void *, void *); void (*set0_wbio)(void *, void *);
    void *(*bio_new)(const void *); const void *(*bio_s_mem)(void); long (*bio_ctrl)(void *, int, long, void *);
    int (*bio_read)(void *, void *, int); int (*bio_write)(void *, const void *, int);
    bool bio;
    void *(*get_ex_data)(const void *, int); int (*set_ex_data)(void *, int, void *);   /* SSL_get_ex_data, SSL_set_ex_data */
    int revocation = -1;   /* their index: a connection's answer of tt_tls_revocation */
} ossl;
struct OsslTrust {
    unsigned gen = 0;
    std::vector<void *> roots;
    std::vector<void *> rejected_roots;   /* Disallowed certs marked with X509_add1_reject_object */
    std::unordered_set<std::string> disallowed;
    std::atomic<int> refs{ 1 };
};
pthread_mutex_t ossl_trust_mu = PTHREAD_MUTEX_INITIALIZER;
OsslTrust *ossl_trust_cur = nullptr;
std::atomic<unsigned> ossl_trust_raw_gen{ 0 };
std::atomic<unsigned> ossl_trust_eff_gen{ 0 };
std::atomic<bool> ossl_trust_has_disallowed{ false };

OsslTrust *ossl_trust_acquire()
{
    pthread_mutex_lock(&ossl_trust_mu);
    OsslTrust *t = ossl_trust_cur;
    if (t) t->refs.fetch_add(1, std::memory_order_relaxed);
    pthread_mutex_unlock(&ossl_trust_mu);
    return t;
}
void ossl_trust_release(OsslTrust *t)
{
    if (!t || t->refs.fetch_sub(1, std::memory_order_acq_rel) != 1) return;
    for (void *x : t->roots) ossl.x509_free(x);
    for (void *x : t->rejected_roots) ossl.x509_free(x);
    delete t;
}

pthread_once_t ossl_once = PTHREAD_ONCE_INIT;
void ossl_load(void)
{
    if (!cu_ready()) return;
    const char *v = cu.version_info(CURLVERSION_NOW)->ssl_version;
    if (!v || strncmp(v, "OpenSSL/", 8)) return;
    /* the libssl/libcrypto libcurl links (any soname): dlsym on libcurl's handle searches libcurl and its
     * own dependencies, never another OpenSSL that happens to be loaded */
    *(void **)&ossl.ctx_set_verify = dlsym(cu.lib, "SSL_CTX_set_verify");
    *(void **)&ossl.get_error = dlsym(cu.lib, "X509_STORE_CTX_get_error");
    *(void **)&ossl.set_error = dlsym(cu.lib, "X509_STORE_CTX_set_error");
    *(void **)&ossl.get_current_cert = dlsym(cu.lib, "X509_STORE_CTX_get_current_cert");
    *(void **)&ossl.get_cert_store = dlsym(cu.lib, "SSL_CTX_get_cert_store");
    *(void **)&ossl.d2i_x509 = dlsym(cu.lib, "d2i_X509");
    *(void **)&ossl.store_add_cert = dlsym(cu.lib, "X509_STORE_add_cert");
    *(void **)&ossl.x509_free = dlsym(cu.lib, "X509_free");
    *(void **)&ossl.check_purpose = dlsym(cu.lib, "X509_check_purpose");
    *(void **)&ossl.add1_reject = dlsym(cu.lib, "X509_add1_reject_object");
    *(void **)&ossl.obj_txt2obj = dlsym(cu.lib, "OBJ_txt2obj");
    *(void **)&ossl.obj_free = dlsym(cu.lib, "ASN1_OBJECT_free");
    *(void **)&ossl.err_clear_error = dlsym(cu.lib, "ERR_clear_error");
    *(void **)&ossl.i2d_x509 = dlsym(cu.lib, "i2d_X509");
    *(void **)&ossl.d2i_auto_pkey = dlsym(cu.lib, "d2i_AutoPrivateKey");
    *(void **)&ossl.pkey_free = dlsym(cu.lib, "EVP_PKEY_free");
    *(void **)&ossl.ctx_use_cert = dlsym(cu.lib, "SSL_CTX_use_certificate");
    *(void **)&ossl.ctx_use_pkey = dlsym(cu.lib, "SSL_CTX_use_PrivateKey");
    *(void **)&ossl.ctx_check_pkey = dlsym(cu.lib, "SSL_CTX_check_private_key");
    *(void **)&ossl.ctx_ctrl = dlsym(cu.lib, "SSL_CTX_ctrl");
    ossl.ok = ossl.ctx_set_verify && ossl.get_error && ossl.set_error && ossl.get_current_cert && ossl.i2d_x509 &&
              ossl.get_cert_store && ossl.d2i_x509 && ossl.store_add_cert && ossl.x509_free;
    ossl.client_cert = ossl.d2i_x509 && ossl.x509_free && ossl.d2i_auto_pkey && ossl.pkey_free &&
                       ossl.ctx_use_cert && ossl.ctx_use_pkey && ossl.ctx_check_pkey;
    *(void **)&ossl.peer_cert = dlsym(cu.lib, "SSL_get1_peer_certificate");   /* 3.0; before: the same under the old name */
    if (!ossl.peer_cert) *(void **)&ossl.peer_cert = dlsym(cu.lib, "SSL_get_peer_certificate");
    *(void **)&ossl.peer_chain = dlsym(cu.lib, "SSL_get_peer_cert_chain");
    *(void **)&ossl.sk_num = dlsym(cu.lib, "OPENSSL_sk_num");
    *(void **)&ossl.sk_value = dlsym(cu.lib, "OPENSSL_sk_value");
    *(void **)&ossl.version = dlsym(cu.lib, "SSL_version");
    *(void **)&ossl.cipher = dlsym(cu.lib, "SSL_get_current_cipher");
    *(void **)&ossl.cipher_bits = dlsym(cu.lib, "SSL_CIPHER_get_bits");
    *(void **)&ossl.cipher_id = dlsym(cu.lib, "SSL_CIPHER_get_protocol_id");
    *(void **)&ossl.cipher_name = dlsym(cu.lib, "SSL_CIPHER_standard_name");
    ossl.peer = ossl.x509_free && ossl.peer_cert && ossl.peer_chain && ossl.sk_num && ossl.sk_value && ossl.i2d_x509 &&
                ossl.version && ossl.cipher && ossl.cipher_bits;
    *(void **)&ossl.set0_rbio = dlsym(cu.lib, "SSL_set0_rbio");
    *(void **)&ossl.set0_wbio = dlsym(cu.lib, "SSL_set0_wbio");
    *(void **)&ossl.bio_new = dlsym(cu.lib, "BIO_new");
    *(void **)&ossl.bio_s_mem = dlsym(cu.lib, "BIO_s_mem");
    *(void **)&ossl.bio_ctrl = dlsym(cu.lib, "BIO_ctrl");
    *(void **)&ossl.bio_read = dlsym(cu.lib, "BIO_read");
    *(void **)&ossl.bio_write = dlsym(cu.lib, "BIO_write");
    ossl.bio = ossl.set0_rbio && ossl.set0_wbio && ossl.bio_new && ossl.bio_s_mem && ossl.bio_ctrl && ossl.bio_read && ossl.bio_write;
    *(void **)&ossl.get_ex_data = dlsym(cu.lib, "SSL_get_ex_data");
    *(void **)&ossl.set_ex_data = dlsym(cu.lib, "SSL_set_ex_data");
    if (auto ex = (int (*)(int, long, void *, void *, void *, void *))dlsym(cu.lib, "CRYPTO_get_ex_new_index"); ex && ossl.get_ex_data && ossl.set_ex_data)
        ossl.revocation = ex(0 /* CRYPTO_EX_INDEX_SSL */, 0, nullptr, nullptr, nullptr, nullptr);
    if (!ossl.peer) tt_log("HTTP: libcurl's OpenSSL lacks the peer certificate functions; WinHTTP certificate queries fail\n");
}
bool ossl_ready(void) { pthread_once(&ossl_once, ossl_load); return ossl.ok; }
bool ossl_ready_peer(void) { pthread_once(&ossl_once, ossl_load); return ossl.peer; }
bool ossl_cert_disallowed(void *store)
{
    if (!ossl_trust_has_disallowed.load(std::memory_order_acquire) || !ossl.get_current_cert || !ossl.i2d_x509) return false;
    void *cert = ossl.get_current_cert(store);
    if (!cert) return false;
    int n = ossl.i2d_x509(cert, nullptr);
    if (n <= 0) return false;
    std::string der((size_t)n, '\0');
    unsigned char *p = (unsigned char *)der.data();
    if (ossl.i2d_x509(cert, &p) != n) return false;
    OsslTrust *t = ossl_trust_acquire();
    bool bad = t && (t->disallowed.count(der) || t->disallowed.count(std::string()));   /* "": the list could not be read (crypt32.cpp) */
    ossl_trust_release(t);
    return bad;
}
template <unsigned F> int ossl_verify(int ok, void *store)
{
    if (!ok) {
        int e = ossl.get_error(store);
        bool skip = false;
        switch (e) {
        case 2: case 18: case 19: case 20: case 21: case 27:   /* issuer unknown, self-signed, untrusted (X509_V_ERR_*) */
            skip = F & TT_CERT_IGNORE_UNKNOWN_CA; break;
        case 9: case 10:                                       /* not yet valid, expired */
            skip = F & TT_CERT_IGNORE_DATE; break;
        case 26:                                               /* invalid purpose */
            skip = F & TT_CERT_IGNORE_WRONG_USAGE; break;
        }
        if (!skip) return 0;
        if (ossl_cert_disallowed(store)) {
            ossl.set_error(store, 28 /* X509_V_ERR_CERT_REJECTED */);
            return 0;
        }
        ossl.set_error(store, 0);   /* X509_V_OK: libcurl checks the final verify result too */
        return 1;
    }
    if (ossl_cert_disallowed(store)) {
        ossl.set_error(store, 28 /* X509_V_ERR_CERT_REJECTED */);
        return 0;
    }
    return 1;
}
struct OsslCtxParm {
    unsigned verify_chain = 0;
    tt_http_req *r = nullptr;
};
CURLcode ossl_ctx_fn(CURL *, void *ctx, void *parm)
{
    static int (*const cbs[8])(int, void *) = { ossl_verify<0>, ossl_verify<1>, ossl_verify<2>, ossl_verify<3>,
                                                ossl_verify<4>, ossl_verify<5>, ossl_verify<6>, ossl_verify<7> };
    const OsslCtxParm *op = (const OsslCtxParm *)parm;
    tt_http_req *r = op ? op->r : nullptr;
    if (!r || r->verify) {
        /* Unified Windows Root + Disallowed snapshot from crypt32 (refreshed on Windows thread in tt_http_start). */
        OsslTrust *t = ossl_trust_acquire();
        if (t) {
            if (void *st = ossl.get_cert_store(ctx)) {
                for (void *x : t->roots) ossl.store_add_cert(st, x);
                for (void *x : t->rejected_roots) ossl.store_add_cert(st, x);
                if (ossl.err_clear_error) ossl.err_clear_error();
            }
        }
        ossl.ctx_set_verify(ctx, 1 /* SSL_VERIFY_PEER */, cbs[(op ? op->verify_chain : 0u) & 7u]);
        ossl_trust_release(t);
    }
    if (r) {
        void *cert = nullptr, *pkey = nullptr;
        std::vector<void *> chain_x509;
        bool want = false, parse_ok = false;
        pthread_mutex_lock(&r->mu);
        if (!r->client_cert_der.empty()) {
            want = true;
            if (ossl.client_cert && !r->client_key_der.empty() &&
                r->client_cert_der.size() <= (size_t)LONG_MAX && r->client_key_der.size() <= (size_t)LONG_MAX) {
                const unsigned char *cp = (const unsigned char *)r->client_cert_der.data();
                cert = ossl.d2i_x509(nullptr, &cp, (long)r->client_cert_der.size());
                if (cert) {
                    const unsigned char *kp = (const unsigned char *)r->client_key_der.data();
                    pkey = ossl.d2i_auto_pkey(nullptr, &kp, (long)r->client_key_der.size());
                    if (pkey) {
                        parse_ok = true;
                        for (const auto &ic : r->client_cert_chain_der) {
                            if (ic.empty() || ic.size() > (size_t)LONG_MAX) continue;
                            const unsigned char *ip = (const unsigned char *)ic.data();
                            if (void *ix = ossl.d2i_x509(nullptr, &ip, (long)ic.size())) {
                                if (!tt::try_vec_grow(chain_x509, chain_x509.size() + 1u)) {
                                    ossl.x509_free(ix);
                                    parse_ok = false;
                                    break;
                                }
                                chain_x509.push_back(ix);
                            }
                        }
                    }
                }
            }
        }
        pthread_mutex_unlock(&r->mu);
        if (want) {
            if (!parse_ok) {
                if (cert) ossl.x509_free(cert);
                if (pkey) ossl.pkey_free(pkey);
                for (void *ix : chain_x509) ossl.x509_free(ix);
                if (ossl.err_clear_error) ossl.err_clear_error();
                return CURLE_SSL_CERTPROBLEM;
            }
            bool ok = ossl.ctx_use_cert(ctx, cert) == 1 &&
                      ossl.ctx_use_pkey(ctx, pkey) == 1 &&
                      ossl.ctx_check_pkey(ctx) == 1;
            if (ok && ossl.ctx_ctrl) {
                for (void *ix : chain_x509)
                    ossl.ctx_ctrl(ctx, 89 /* SSL_CTRL_CHAIN_CERT */, 1, ix);
            }
            ossl.x509_free(cert);
            ossl.pkey_free(pkey);
            for (void *ix : chain_x509) ossl.x509_free(ix);
            if (!ok) {
                if (ossl.err_clear_error) ossl.err_clear_error();
                return CURLE_SSL_CERTPROBLEM;
            }
        }
    }
    return CURLE_OK;
}

/* the peer of an established OpenSSL connection; a resumed session may carry the server's certificate only */
void ossl_peer(const void *ssl, tt_http_tls &t)
{
    auto der = [](void *x) {
        int n = ossl.i2d_x509(x, nullptr);
        std::string d(n > 0 ? (size_t)n : 0, '\0');
        unsigned char *p = (unsigned char *)d.data();
        if (n > 0 && ossl.i2d_x509(x, &p) != n) d.clear();
        return d;
    };
    void *leaf = ossl.peer_cert(ssl);
    if (!leaf) return;
    t.certs.push_back(der(leaf));
    ossl.x509_free(leaf);
    if (t.certs[0].empty()) { t.certs.clear(); return; }
    if (const void *sk = ossl.peer_chain(ssl))   /* a client's view: the server's certificate first, then what it sent */
        for (int i = 0, n = ossl.sk_num(sk); i < n; i++) {
            std::string d = der(ossl.sk_value(sk, i));
            if (!d.empty() && d != t.certs[0]) t.certs.push_back(std::move(d));
        }
    t.version = (unsigned)ossl.version(ssl);
    if (const void *c = ossl.cipher(ssl)) {
        t.bits = (unsigned)ossl.cipher_bits(c, nullptr);
        if (ossl.cipher_id) t.suite = ossl.cipher_id(c);
        if (ossl.cipher_name) if (const char *nm = ossl.cipher_name(c)) t.suite_name = nm;
    }
}

uint64_t now_ms(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000; }
constexpr size_t BODY_MAX = 16u << 20;

bool ieq(const std::string &a, const char *b) { return !strcasecmp(a.c_str(), b); }
std::string_view trim_view(std::string_view s)
{
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) b--;
    return s.substr(a, b - a);
}
std::string trim(const std::string &s) { return std::string(trim_view(s)); }

} // namespace

/* ---- share: cookies, DNS, TLS sessions, idle connections ---- */
/* Cookies and connections stay out of the CURLSH: libcurl does not support sharing either between concurrent threads,
 * whatever the lock callbacks do (8.11-8.15 even walks the shared cookies unlocked). */
constexpr size_t SHARE_LOCK_SLOTS = 32;
struct alignas(64) ShareLock {
    pthread_mutex_t m;
};
struct tt_http_share_box {
    std::atomic<int> refs{ 1 };
    unsigned trust_gen = 0;
    CURLSH *sh = nullptr;
    ShareLock locks[SHARE_LOCK_SLOTS];
    /* keep-alive: idle multi handles, each with its own connection cache, by the origin last used (newest at the
     * end). One transfer borrows a whole multi. */
    pthread_mutex_t idle_mu = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::pair<std::string, CURLM *>> idle;
    /* Shared multiplexing CURLM* for concurrent non-blocking strict-shared requests (HTTP/2 mux + 1 thread/box). */
    pthread_mutex_t mux_mu = PTHREAD_MUTEX_INITIALIZER;
    CURLM *mux_m = nullptr;
    std::vector<tt_http_req *> mux_q;
    bool mux_running = false;
    bool mux_stop = false;
};
struct jar_cookie { std::string domain, path, name, value; bool subdomains, secure, httponly; long long expires; unsigned long long set = 0; };
struct tt_http_share {
    std::atomic<int> refs{ 1 };
    bool is_global = false;
    pthread_mutex_t jar_mu = PTHREAD_MUTEX_INITIALIZER;
    std::vector<jar_cookie> cookies;   /* (jar_mu) oldest first, one of a name, domain and path */
    unsigned long long sets = 0;       /* (jar_mu) */
    pthread_mutex_t sh_mu = PTHREAD_MUTEX_INITIALIZER;
    tt_http_share_box *box = nullptr;
    pthread_mutex_t chain_mu = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_map<std::string, std::vector<std::string>> chains;   /* leaf DER -> full peer chain (want_tls only), see share_chain */
};
static void share_lock(CURL *, curl_lock_data d, curl_lock_access, void *p)
{
    size_t idx = (size_t)d < SHARE_LOCK_SLOTS ? (size_t)d : SHARE_LOCK_SLOTS - 1;
    pthread_mutex_lock(&((tt_http_share_box *)p)->locks[idx].m);
}
static void share_unlock(CURL *, curl_lock_data d, void *p)
{
    size_t idx = (size_t)d < SHARE_LOCK_SLOTS ? (size_t)d : SHARE_LOCK_SLOTS - 1;
    pthread_mutex_unlock(&((tt_http_share_box *)p)->locks[idx].m);
}
static tt_http_share_box *box_new(unsigned trust_gen)
{
    tt_http_share_box *b = new (std::nothrow) tt_http_share_box;
    if (!b) return nullptr;
    b->trust_gen = trust_gen;
    for (auto &s : b->locks) pthread_mutex_init(&s.m, nullptr);
    if (!cu_ready()) return b;
    b->sh = cu.share_init();
    if (!b->sh) return b;
    cu.share_setopt(b->sh, CURLSHOPT_LOCKFUNC, share_lock);
    cu.share_setopt(b->sh, CURLSHOPT_UNLOCKFUNC, share_unlock);
    cu.share_setopt(b->sh, CURLSHOPT_USERDATA, b);
    cu.share_setopt(b->sh, CURLSHOPT_SHARE, CURL_LOCK_DATA_DNS);
    cu.share_setopt(b->sh, CURLSHOPT_SHARE, CURL_LOCK_DATA_SSL_SESSION);
    return b;
}
static tt_http_share_box *box_ref(tt_http_share_box *b)
{
    if (b) b->refs.fetch_add(1, std::memory_order_relaxed);
    return b;
}
static void box_unref(tt_http_share_box *b)
{
    if (!b) return;
    if (b->refs.fetch_sub(1, std::memory_order_acq_rel) != 1) return;
    for (auto &i : b->idle) cu.multi_cleanup(i.second);
    if (b->mux_m) cu.multi_cleanup(b->mux_m);
    if (b->sh) cu.share_cleanup(b->sh);
    for (auto &s : b->locks) pthread_mutex_destroy(&s.m);
    pthread_mutex_destroy(&b->mux_mu);
    pthread_mutex_destroy(&b->idle_mu);
    delete b;
}
static void box_stop_mux(tt_http_share_box *b)
{
    if (!b) return;
    CURLM *wake = nullptr;
    {
        tt::SysvScopedLock lk(b->mux_mu);
        b->mux_stop = true;
        if (b->mux_running && b->mux_m) wake = b->mux_m;
    }
    if (wake && cu.multi_wakeup) cu.multi_wakeup(wake);
}
/* A name server that is silent holds a lookup for 10 s and more: no cleanup waits for it. The multi handle has the lookup threads from
 * libcurl 8.20 on, the easy handle before (CURLOPT_QUICK_EXIT) */
static CURLM *multi_new(void)
{
    CURLM *m = cu.multi_init();
    if (m && cu.multi_setopt && cu_version >= 0x081400) cu.multi_setopt(m, (CURLMoption)21 /* CURLMOPT_QUICK_EXIT */, 1L);
    return m;
}
static CURLM *box_take_multi(tt_http_share_box *b, const std::string &origin)
{
    CURLM *m = nullptr;
    pthread_mutex_lock(&b->idle_mu);
    for (size_t i = b->idle.size(); i-- > 0;)
        if (b->idle[i].first == origin) { m = b->idle[i].second; b->idle.erase(b->idle.begin() + (ptrdiff_t)i); break; }
    pthread_mutex_unlock(&b->idle_mu);
    return m ? m : multi_new();
}
static void box_put_multi(tt_http_share_box *b, std::string origin, CURLM *m)
{
    constexpr size_t MAX_IDLE = 16;
    CURLM *drop = nullptr;
    pthread_mutex_lock(&b->idle_mu);
    if (b->idle.size() >= MAX_IDLE) {
        drop = b->idle.front().second;
        b->idle.erase(b->idle.begin());
        b->idle.emplace_back(std::move(origin), m);
    } else if (tt::try_vec_grow(b->idle, b->idle.size() + 1u)) {
        b->idle.emplace_back(std::move(origin), m);
    } else {
        drop = m;
    }
    pthread_mutex_unlock(&b->idle_mu);
    if (drop) cu.multi_cleanup(drop);   /* closes its connections */
}
/* Return a refcounted CURLSH box matching `trust_gen`; when Windows' Root/Disallowed stores
 * actually changed, rotate to a fresh CURLSH so stale keep-alive sockets
 * and TLS sessions are dropped immediately while full pooling resumes for all future requests. */
static tt_http_share_box *share_box_for(tt_http_share *s, unsigned trust_gen)
{
    if (!s || !cu_ready()) return nullptr;
    tt_http_share_box *old = nullptr;
    pthread_mutex_lock(&s->sh_mu);
    if (!s->box || !s->box->sh || s->box->trust_gen != trust_gen) {
        tt_http_share_box *nb = box_new(trust_gen);
        if (!nb) { pthread_mutex_unlock(&s->sh_mu); return nullptr; }
        old = s->box;
        s->box = nb;
    }
    tt_http_share_box *b = box_ref(s->box);
    pthread_mutex_unlock(&s->sh_mu);
    box_stop_mux(old);
    box_unref(old);
    return b;
}

static void share_unref(tt_http_share *s);
tt_http_share *tt_http_share_new(void)
{
    tt_http_share *s = new (std::nothrow) tt_http_share;
    if (!s) return nullptr;
    unsigned gen = ossl_trust_eff_gen.load(std::memory_order_acquire);
    s->box = box_new(gen ? gen : 1);
    if (!s->box) { share_unref(s); return nullptr; }
    return s;
}
static pthread_once_t global_once = PTHREAD_ONCE_INIT;
static tt_http_share *global_share;
static void global_init(void) { global_share = tt_http_share_new(); if (global_share) global_share->is_global = true; }
tt_http_share *tt_http_share_global(void) { pthread_once(&global_once, global_init); return global_share; }
static tt_http_share *share_ref(tt_http_share *s)
{
    if (s && !s->is_global) s->refs.fetch_add(1, std::memory_order_relaxed);
    return s;
}
static void share_unref(tt_http_share *s)
{
    if (!s || s->is_global) return;
    if (s->refs.fetch_sub(1, std::memory_order_acq_rel) != 1) return;
    box_stop_mux(s->box);
    box_unref(s->box);
    pthread_mutex_destroy(&s->sh_mu);
    pthread_mutex_destroy(&s->jar_mu);
    pthread_mutex_destroy(&s->chain_mu);
    delete s;
}
void tt_http_share_free(tt_http_share *s) { share_unref(s); }

bool tt_http_set_client_cert(tt_http_req *r, const uint8_t *cert_der, size_t cert_len,
                             const uint8_t *key_der, size_t key_len,
                             const std::vector<std::string> *chain_ders)
{
    if (!r) return false;
    if ((!cert_der && cert_len) || (!key_der && key_len)) return false;
    if ((cert_len == 0) != (key_len == 0)) return false;
    if (cert_len == 0) {
        pthread_mutex_lock(&r->mu);
        std::string().swap(r->client_cert_der);
        tt_wipe(r->client_key_der);
        std::string().swap(r->client_key_der);
        std::vector<std::string>().swap(r->client_cert_chain_der);
        pthread_mutex_unlock(&r->mu);
        return true;
    }
    std::string cert_copy, key_copy;
    std::vector<std::string> chain_copy;
    if (!tt::try_str_reset_resize(cert_copy, cert_len) || !tt::try_str_reset_resize(key_copy, key_len)) {
        tt_wipe(key_copy);
        return false;
    }
    memcpy(cert_copy.data(), cert_der, cert_len);
    memcpy(key_copy.data(), key_der, key_len);
    if (chain_ders) chain_copy = *chain_ders;
    pthread_mutex_lock(&r->mu);
    r->client_cert_der.swap(cert_copy);
    tt_wipe(r->client_key_der);
    r->client_key_der.swap(key_copy);
    r->client_cert_chain_der.swap(chain_copy);
    pthread_mutex_unlock(&r->mu);
    tt_wipe(key_copy);
    return true;
}
void tt_http_apply_sec_flags(tt_http_req *r, DWORD flags)
{
    r->verify = (flags & 0x3300u) != 0x3300u;
    r->ignore_cert = ((flags & 0x100u) ? TT_CERT_IGNORE_UNKNOWN_CA : 0) |
                     ((flags & 0x200u) ? TT_CERT_IGNORE_WRONG_USAGE : 0) |
                     ((flags & 0x1000u) ? TT_CERT_IGNORE_CN : 0) |
                     ((flags & 0x2000u) ? TT_CERT_IGNORE_DATE : 0);
}
static std::string url_host(const char *url, std::string *path, bool *secure)
{
    std::string_view u = url;
    size_t p = u.find("://");
    if (secure) *secure = p != std::string::npos && (!strncasecmp(url, "https", 5) || !strncasecmp(url, "wss", 3));
    u = p == std::string::npos ? u : u.substr(p + 3);
    size_t e = u.find_first_of("/?#");
    std::string auth(u.substr(0, e));
    if (path) *path = e == std::string::npos || u[e] != '/' ? "/" : u.substr(e, u.find_first_of("?#", e) - e);
    size_t at = auth.rfind('@'); if (at != std::string::npos) auth = auth.substr(at + 1);
    if (!auth.empty() && auth[0] == '[') { size_t b = auth.find(']'); return auth.substr(1, b == std::string::npos ? std::string::npos : b - 1); }
    size_t c = auth.find(':'); if (c != std::string::npos) auth.resize(c);
    for (char &ch : auth) ch = (char)tolower((unsigned char)ch);
    return auth;
}
/* WinINet cookie rules: a cookie's default path is the directory of the URL path ("/bar/" for "/bar/x"); a URL gets
 * a cookie when the cookie path is a prefix of the URL path's directory; an explicit domain must cover the host;
 * HttpOnly cookies are set, replaced and read only by the INTERNET_COOKIE_HTTPONLY calls */
static std::string path_dir(const std::string &p) { size_t e = p.rfind('/'); return e == std::string::npos ? "/" : p.substr(0, e + 1); }
static bool parse_jar_line(const char *data, jar_cookie &c)   /* Netscape format: domain, subdomains (not read), path, secure, expiry, name, value */
{
    std::string line = data, f[7];
    c.httponly = !strncmp(line.c_str(), "#HttpOnly_", 10);
    if (c.httponly) line = line.substr(10);
    size_t pos = 0; int i = 0;
    for (; i < 7 && pos <= line.size(); i++) { size_t t = i < 6 ? line.find('\t', pos) : std::string::npos; f[i] = line.substr(pos, t == std::string::npos ? std::string::npos : t - pos); if (t == std::string::npos) { i++; break; } pos = t + 1; }
    if (i < 7) return false;
    c.domain = f[0];
    c.path = f[2]; c.secure = f[3] == "TRUE"; c.expires = atoll(f[4].c_str());
    c.name = f[5]; c.value = f[6];
    return true;
}
/* the inverse; no dot before the domain, as Windows exports it (run10/sweep137 q1440.cookie.wave_1035.*) */
static bool append_jar_line(std::string &r, const jar_cookie &c, bool with_nl)
{
    char exp[32];
    int elen = snprintf(exp, sizeof exp, "%lld", (long long)c.expires);
    size_t el = elen > 0 ? (size_t)elen : 0u;
    const char *pre = c.httponly ? "#HttpOnly_" : "";
    const char *sub = c.subdomains ? "\tTRUE\t" : "\tFALSE\t";
    const char *sec = c.secure ? "\tTRUE\t" : "\tFALSE\t";
    size_t add = strlen(pre) + c.domain.size() + strlen(sub) + c.path.size() + strlen(sec) + el + 1u + c.name.size() + 1u + c.value.size() + (with_nl ? 1u : 0u);
    size_t need = 0;
    if (__builtin_add_overflow(r.size(), add, &need) || !tt::try_str_reserve(r, need)) return false;
    r.append(pre).append(c.domain).append(sub).append(c.path).append(sec).append(exp, el).append("\t").append(c.name).append("\t").append(c.value);
    if (with_nl) r.push_back('\n');
    return true;
}
static std::string jar_line(const jar_cookie &c)
{
    std::string r;
    (void)append_jar_line(r, c, false);
    return r;
}
static bool domain_covers(const std::string &dom, const std::string &host)
{
    return host == dom || (host.size() > dom.size() && !host.compare(host.size() - dom.size(), dom.size(), dom) && host[host.size() - dom.size() - 1] == '.');
}
static std::string_view path_key(const std::string &p) { return std::string_view(p).substr(0, p.size() - (p.size() > 1 && p.back() == '/')); }   /* "/a/" is "/a" */
static bool expired(const jar_cookie &c, int64_t now) { return c.expires && c.expires < now; }
/* (jar_mu) c takes the place of the cookie of its name, domain and path; an expired one only removes it. A domain has at most
 * 180 (WinHTTP: 50), then the one that was set the longest ago goes (run8 sweep126 q1440.perhost.*, q1440.lines.*) */
static void jar_set(tt_http_share *s, jar_cookie c)
{
    auto &v = s->cookies;
    int64_t now = tt_host_clock(CLOCK_REALTIME).sec;
    const std::string name = c.name, dom = c.domain, path(path_key(c.path));
    auto o_same = [&](const jar_cookie &o) { return o.name == name && o.domain == dom && path_key(o.path) == path; };
    bool gone = expired(c, now), put = gone;
    size_t of_dom = 0;
    c.set = ++s->sets;
    for (auto it = v.begin(); it != v.end();) {
        bool same = o_same(*it);
        if (same && !gone) { *it = std::move(c); put = true; }
        if (expired(*it, now) || (same && gone)) { it = v.erase(it); continue; }
        of_dom += it->domain == dom;
        ++it;
    }
    if (put) return;
    if (of_dom >= (s->is_global ? 180 : 50)) {
        auto old = v.end();
        for (auto it = v.begin(); it != v.end(); ++it) if (it->domain == dom && (old == v.end() || it->set < old->set)) old = it;
        v.erase(old);
    }
    v.push_back(std::move(c));
}
/* without a list */
static bool short_suffix_rule(const std::string &dom)
{
    size_t dot = dom.find('.');
    if (dot == std::string::npos) return true;
    /* Reject common 2-label ccTLD public suffixes like com.pl, co.uk, org.au, net.br */
    size_t dot2 = dom.find('.', dot + 1);
    if (dot2 == std::string::npos && dom.size() - dot - 1 == 2) {
        std::string sld = dom.substr(0, dot);
        if (sld == "com" || sld == "co" || sld == "org" || sld == "net" || sld == "gov" || sld == "edu" || sld == "ac" || sld == "mil")
            return true;
    }
    return false;
}
/* the public suffix list libcurl itself uses: of the libpsl it is linked to, if any (dlsym looks through its dependencies) */
static struct {
    const void *list;
    int (*is_suffix)(const void *, const char *, int);            /* psl_is_public_suffix2 */
    int (*domain_ok)(const void *, const char *, const char *);   /* psl_is_cookie_domain_acceptable: host, cookie domain */
} psl;
static void psl_load(void)
{
    const char *hooks = getenv("TITANIA_TEST_HOOKS");
    if ((hooks && !strcmp(hooks, "1") && getenv("TITANIA_TEST_NO_PSL")) || !cu_ready()) return;
    const void *(*latest)(const char *), *(*builtin)(void);
    *(void **)&latest = dlsym(cu.lib, "psl_latest");
    *(void **)&builtin = dlsym(cu.lib, "psl_builtin");
    *(void **)&psl.is_suffix = dlsym(cu.lib, "psl_is_public_suffix2");
    *(void **)&psl.domain_ok = dlsym(cu.lib, "psl_is_cookie_domain_acceptable");
    if (!psl.is_suffix || !psl.domain_ok) return;
    psl.list = latest ? latest(nullptr) : nullptr;
    if (!psl.list && builtin) psl.list = builtin();
}
/* dom: lower case, UTF-8 or Punycode, no leading dot. WinINet goes by the whole list; WinHTTP knows no private suffixes
 * (github.io) and none of three labels (b.kawasaki.jp); a single label is one for both (run8 sweep124 q1440.suffix.*) */
bool tt_http_public_suffix(std::string dom, bool wininet)
{
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, psl_load);
    while (!dom.empty() && dom.back() == '.') dom.pop_back();   /* "co.uk." is "co.uk" */
    auto dots = std::count(dom.begin(), dom.end(), '.');
    if (!dots || !psl.list) return short_suffix_rule(dom);
    return (wininet || dots < 2) && psl.is_suffix(psl.list, dom.c_str(), wininet ? 3 /* PSL_TYPE_ANY */ : 1 /* PSL_TYPE_ICANN */);
}
static bool numeric_end(const std::string &dom) { return dom.find_first_not_of("0123456789", dom.rfind('.') + 1) == std::string::npos; }   /* as no name does */
/* May `host` set a cookie for `domain` (empty: no Domain), *alone: which stays with it as host is a public suffix or has no
 * dot. As recorded (q1440.suffix.*, run10/sweep137 q1440.cookie.localhost.*, .single_label.*): WinINet refuses a Domain that
 * is a suffix even from that very host. A server's for a host without a dot is accepted for both; only WinHTTP takes it
 * (run14/sweep149 q1440.domain.*.own_label*): left to do for WinINet. */
static bool domain_ok(const std::string &host, const std::string &domain, bool wininet, bool from_server, bool *alone)
{
    const bool v6 = host.find(':') != std::string::npos, dot = host.find('.') != std::string::npos;
    *alone = !v6 && tt_http_public_suffix(host, wininet);
    if (domain.empty() || domain == host) return domain.empty() || !*alone || !wininet || (from_server && !dot);
    if (!domain_covers(domain, host) || v6 || numeric_end(domain)) return false;   /* part of an address */
    return !tt_http_public_suffix(domain, wininet) && (!wininet || !psl.list || psl.domain_ok(psl.list, host.c_str(), domain.c_str()));
}
static const char *const mon[] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
/* an Expires date by RFC 6265 5.1.1, which reads all recorded forms; the time may be missing. 0: no date, 1: 1970 or before */
static long long cookie_date(std::string_view v)
{
    int day = 0, month = 0, year = -1, h = -1, m = 0, sec = 0;
    auto word = [](char c) { return isalnum((unsigned char)c) || c == ':'; };
    for (size_t i = 0, e; i < v.size(); i = e + 1) {
        for (e = i; e < v.size() && word(v[e]); ) e++;
        const std::string t(v.substr(i, std::min<size_t>(e - i, 16)));
        size_t digits = std::min(t.find_first_not_of("0123456789"), t.size());
        int n = digits && digits < 5 ? atoi(t.c_str()) : -1;
        if (t.find(':') != t.npos) { if (h < 0 && sscanf(t.c_str(), "%2d:%2d:%2d", &h, &m, &sec) < 2) return 0; }
        else if (!day && n > 0 && digits < 3) day = n;
        else if (year < 0 && n >= 0 && digits > 1) year = digits > 2 ? n : n < 80 ? n + 2000 : n + 1900;   /* run16/sweep163 q1440.years_*: 79 is 2079, 80 is 1980 */
        else if (!month && !digits && t.size() > 2)
            for (int k = 0; k < 12; k++) if (!strncasecmp(t.c_str(), mon[k], 3)) month = k + 1;
    }
    if (!day || day > 31 || !month || year < 1601 || h > 23 || m < 0 || m > 59 || sec < 0 || sec > 60) return 0;
    return std::max<long long>(tt_days_from_civil(year, month, day) * 86400 + std::max(h, 0) * 3600 + m * 60 + sec, 1);
}
/* a Max-Age: -1 a whole number, 0 one out of range, 1 none */
static int age_number(std::string_view v, long long *n)
{
    auto r = std::from_chars(v.data(), v.data() + v.size(), *n);
    return r.ptr != v.data() + v.size() || r.ec == std::errc::invalid_argument ? 1 : r.ec == std::errc() ? -1 : 0;
}
/* One cookie into the session, from the program or a server's Set-Cookie line. All checks come before any change.
 * Recorded on Windows 11 (win-26100-q1440 run5/sweep118 q1440.cookies.*, run8/sweep124 and sweep126 q1440.*):
 *   Domain: none is Domain=<host>, subdomains included; it must cover the host; empty is none for WinHTTP and an error for
 *   WinINet; public suffixes see domain_ok. The last answer wins.
 *   Size (length.*): name and value up to 5117 bytes; WinHTTP takes 5119 and keeps 5112. InternetSetCookie took 5000 and gave
 *   122 from 5117 on. An attribute of 4097 is fine, one of 10000 drops the cookie; here the size limit is that of an attribute too.
 *   Age (age.*): WinHTTP ignores Max-Age. A server's last whole number wins over Expires, one out of range is none; for
 *   InternetSetCookie the cookie is gone if any Max-Age is not positive or out of range, or Expires is past.
 *   Secure (secure.*): stored over plain http too, which may also replace a Secure cookie; __Host- and __Secure- mean nothing.
 *   Never sent over plain http, to localhost, *.localhost and 127.0.0.1 neither (run14/sweep149 q1440.securelo.*).
 *   Number (lines.*, perhost.*): none per answer, see jar_set; all of a domain's are sent.
 * What Curl_cookie_add (8.23) and what it calls check besides, which is not recorded:
 *   kept: no name; control bytes anywhere; one bad Domain of several; part of an address; path quotes, "/" for a path that
 *   does not start with it, the URL's directory for none; the first Expires that is a date; a replaced cookie keeps its place in the line.
 *   different by the rows above: 4096 bytes, 5000 a line, 50 an answer, 150 sent, Secure only from https, prefixes, a Secure
 *   cookie guarded from http, host-only cookies as a kind of their own, at most 400 days (q1440.cookie.wave_1035.*: 2100 stays). */
DWORD tt_http_set_cookie(tt_http_share *s, const char *url, const char *cookie, bool httponly_ok, bool from_server)
{
    if (!s || !cu_ready()) return 0;
    if (strpbrk(cookie, "\r\n")) return ERROR_INVALID_PARAMETER;   /* a long cookie goes into a header line raw */
    const bool wininet = s->is_global;
    const size_t limit = !from_server ? 5116 : wininet ? 5117 : 5119;
    std::string path, host = url_host(url, &path, nullptr), domain, cpath;
    std::string_view name, val;
    bool httponly = false, secure = false, no_dom = false, bad_dom = false, ctl = false, big = false, gone = false, aged = false;
    long long until = 0, age = 0;
    int i = 0;
    for (std::string_view rest = cookie;; i++) {   /* "name=value; attr=x; flag" */
        size_t e = rest.find(';');
        std::string_view part = rest.substr(0, e);
        size_t eq = part.find('=');
        std::string_view key = trim_view(part.substr(0, eq)), v = eq == part.npos ? part.substr(0, 0) : trim_view(part.substr(eq + 1));
        for (std::string_view t : { key, v }) ctl |= std::any_of(t.begin(), t.end(), [](unsigned char ch) { return ch < 0x20 || ch == 0x7f; });
        big |= key.size() + v.size() > limit;
        auto is = [&](std::string_view k) { return key.size() == k.size() && !strncasecmp(key.data(), k.data(), k.size()); };
        long long n = 0;
        if (!i) { if (eq != part.npos) { name = key; val = v; } }
        else if (is("httponly")) httponly = true;
        else if (is("secure")) secure = true;
        else if (is("path") && eq != part.npos) cpath = v;
        else if (is("expires")) { if (!until) until = cookie_date(v); }
        else if (is("max-age") && wininet) {
            if (!from_server && v.starts_with("+") && !v.starts_with("+-")) v.remove_prefix(1);
            int bad = age_number(v, &n);
            if (bad < 0) { aged = true; age = n; }
            gone |= !from_server && (!bad || (bad < 0 && n <= 0));
        }
        else if (is("domain") && eq != part.npos) {
            if (v.empty()) no_dom = true;
            else {
                domain = v.substr(v[0] == '.');
                for (char &ch : domain) ch = (char)tolower((unsigned char)ch);
                bad_dom |= !domain_covers(domain, host);
            }
        }
        if (e == rest.npos) break;
        rest.remove_prefix(e + 1);
    }
    if (httponly && !httponly_ok) return 4317 /* ERROR_INVALID_OPERATION */;
    if (big) return ERROR_INSUFFICIENT_BUFFER;
    bool alone;
    if ((no_dom && wininet) || bad_dom || !domain_ok(host, domain, wininet, from_server, &alone)) return ERROR_INVALID_PARAMETER;
    if (ctl || name.empty() || host.empty()) return 0;   /* dropped without a word, as by libcurl */
    if (!wininet) val = val.substr(0, 5112 - std::min<size_t>(name.size(), 5112));
    if (cpath.empty()) cpath = path_dir(path);
    else if (cpath[0] == '"') { cpath.erase(0, 1); if (!cpath.empty() && cpath.back() == '"') cpath.pop_back(); }
    if (cpath[0] != '/') cpath = "/";
    long long now = tt_host_clock(CLOCK_REALTIME).sec;
    if (gone) until = 1;
    else if (aged && (from_server || !until || until >= now)) until = age <= 0 ? 1 : now + std::min<long long>(age, LLONG_MAX - now);
    jar_cookie jc{ domain.empty() ? host : domain, cpath, std::string(name), std::string(val), !alone, secure, httponly, until };
    tt::SysvScopedLock l(s->jar_mu);
    if (!httponly_ok)
        for (const jar_cookie &o : s->cookies)
            if (o.httponly && o.name == name && domain_covers(o.domain, host) && !expired(o, now)) return 4317 /* ERROR_INVALID_OPERATION */;
    jar_set(s, std::move(jc));
    return 0;
}
void tt_http_end_session_cookies(tt_http_share *s)
{
    if (!s || !cu_ready()) return;
    pthread_mutex_lock(&s->jar_mu);
    auto &v = s->cookies;
    v.erase(std::remove_if(v.begin(), v.end(), [](const jar_cookie &c) { return !c.expires; }), v.end());
    pthread_mutex_unlock(&s->jar_mu);
}
/* the persistent, unexpired cookies as Netscape cookies.txt lines (session cookies live only in this process) */
std::string tt_http_cookies_netscape(tt_http_share *s)
{
    std::string r;
    if (!s || !cu_ready()) return r;
    int64_t now = tt_host_clock(CLOCK_REALTIME).sec;
    tt::SysvScopedLock l(s->jar_mu);
    for (const jar_cookie &c : s->cookies) if (c.expires && !expired(c, now)) { if (!append_jar_line(r, c, true)) break; }
    return r;
}
/* One cookies.txt line into the jar. False: a cookie that is not stored for its domain. As recorded (run8/sweep124
 * q1440.import.*): one with a leading dot is refused, the second column means nothing (subdomains always get it), an expired
 * one is no error. Not recorded: size and domain by the rules of InternetSetCookie without Domain; what is no cookie line
 * (comment, blank, malformed) is passed over. */
bool tt_http_cookie_import_line(tt_http_share *s, const char *line)
{
    jar_cookie c;
    if (!s || !line || strpbrk(line, "\r\n") || !parse_jar_line(line, c) || (!c.httponly && line[0] == '#') || c.domain.empty() ||
        c.path.empty() || c.path[0] != '/')
        return true;   /* a "#" line is a comment even with six tabs; only "#HttpOnly_" marks a cookie */
    const char *exp = strchr(line, '\t');
    for (int i = 0; exp && i < 3; i++) exp = strchr(exp + 1, '\t');   /* the expiry field must be a number */
    if (!exp || !isdigit((unsigned char)exp[1])) return true;
    auto ctl = [](unsigned char ch) { return ch < 0x20 || ch == 0x7f; };
    if (c.name.empty() || std::any_of(c.name.begin(), c.name.end(), ctl) || std::any_of(c.value.begin(), c.value.end(), ctl)) return true;
    if (c.domain[0] == '.') return false;
    if (c.name.size() + c.value.size() > 5117 || c.path.size() > 5117 || c.domain.size() > 255) return true;
    if (c.expires <= 0 || c.expires < tt_host_clock(CLOCK_REALTIME).sec) return true;
    for (char &ch : c.domain) ch = (char)tolower((unsigned char)ch);
    c.subdomains = !tt_http_public_suffix(c.domain, true) && !numeric_end(c.domain);
    tt::SysvScopedLock l(s->jar_mu);
    jar_set(s, std::move(c));
    return true;
}
static bool cookie_matches(const jar_cookie &c, const std::string &host, bool secure, bool httponly_ok, int64_t now)   /* all but the path */
{
    bool match = host == c.domain || (c.subdomains && domain_covers(c.domain, host));
    return match && (!c.secure || secure) && (!c.httponly || httponly_ok) && !expired(c, now);
}
/* sending, RFC 6265 5.1.4: cookie path "/a" matches "/a" and "/a/x", not "/ab" */
static bool path_matches(std::string_view cp, std::string_view p)
{
    return !p.compare(0, cp.size(), cp) && (p.size() == cp.size() || cp.empty() || cp.back() == '/' || p[cp.size()] == '/');
}
/* too long for the engine of a libcurl before 7.80 */
static bool long_cookie(const jar_cookie &c) { return c.name.size() + c.value.size() > 4096; }
/* "a=1; b=2" for `url`; for_request (libcurl before 7.80 only): by the rules of requests, and only the long ones unless `all` */
static std::string get_cookies_impl(tt_http_share *s, const char *url, bool httponly_ok, const char *name, bool for_request, bool all = true)
{
    std::string r;
    if (!s || !cu_ready()) return r;
    bool secure; std::string path, host = url_host(url, &path, &secure), dir = path_dir(path);
    int64_t now = tt_host_clock(CLOCK_REALTIME).sec;
    tt::SysvScopedLock l(s->jar_mu);
    for (const jar_cookie &c : s->cookies) {
        if ((!all && !long_cookie(c)) || (name && c.name != name) || !cookie_matches(c, host, secure, httponly_ok, now)) continue;
        if (!(for_request ? path_matches(c.path, path) : !dir.compare(0, c.path.size(), c.path))) continue;
        size_t add = (r.empty() ? 0u : 2u) + c.name.size() + 1u + c.value.size(), need = 0;
        if (__builtin_add_overflow(r.size(), add, &need) || !tt::try_str_reserve(r, need)) break;
        if (!r.empty()) r += "; ";
        r.append(c.name).append("=").append(c.value);
    }
    return r;
}
static std::string long_cookies_for(tt_http_share *s, const char *url) { return get_cookies_impl(s, url, true, nullptr, true, false); }
/* The Cookie line of a request, in libcurl's order: longest path, domain, name and then the newest first. Length by
 * run10/sweep137 q1440.total.*: WinINet sent all of 735298 bytes; WinHTTP 5098 and 5008, but no line at all from 6010 on.
 * libcurl fails a request of more than 1 MB: what goes beyond one domain's most (180 cookies of 5117 bytes) stays out */
static std::string request_cookies(tt_http_share *s, const char *url)
{
    if (!s) return {};
    bool https; std::string r, path, host = url_host(url, &path, &https);
    int64_t now = tt_host_clock(CLOCK_REALTIME).sec;
    tt::SysvScopedLock l(s->jar_mu);
    std::vector<const jar_cookie *> v;
    for (const jar_cookie &c : s->cookies) {
        if (cookie_matches(c, host, https, true, now) && path_matches(path_key(c.path), path)) {
            if (!tt::try_vec_grow(v, v.size() + 1u)) break;
            v.push_back(&c);
        }
    }
    std::reverse(v.begin(), v.end());
    std::stable_sort(v.begin(), v.end(), [](const jar_cookie *a, const jar_cookie *b) {
        size_t pa = path_key(a->path).size(), pb = path_key(b->path).size();
        if (pa != pb) return pa > pb;
        return a->domain.size() != b->domain.size() ? a->domain.size() > b->domain.size() : a->name.size() > b->name.size();
    });
    for (const jar_cookie *c : v) {
        const size_t add = (r.empty() ? 0u : 2u) + c->name.size() + 1u + c->value.size();
        if (r.size() + c->name.size() + c->value.size() + 3 > 180 * 5120 || !tt::try_str_reserve(r, r.size() + add)) break;
        r.append(r.empty() ? "" : "; ").append(c->name).append("=").append(c->value);
        if (!s->is_global && r.size() > 5120) return "";
    }
    return r;
}
std::string tt_http_get_cookies(tt_http_share *s, const char *url, bool httponly_ok, const char *name)
{
    return get_cookies_impl(s, url, httponly_ok, name, false);
}

/* ---- request ---- */
static void ws_curl_cleanup(CURL *h, CURLM *m = nullptr)
{
    cu.easy_setopt(h, CURLOPT_FORBID_REUSE, 1L);
    curl_socket_t s = CURL_SOCKET_BAD;
    if (cu.easy_getinfo(h, CURLINFO_ACTIVESOCKET, &s) == CURLE_OK && s != CURL_SOCKET_BAD)
        shutdown(s, SHUT_RDWR);
    if (m) cu.multi_remove_handle(m, h);
    cu.easy_cleanup(h);
    if (m) cu.multi_cleanup(m);
}
namespace {
struct ChunkTrack {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    struct State {
        bool chunked = false;
        std::deque<uint64_t> ends;
    };
    std::unordered_map<const tt_http_req *, State> map;

    void reset(const tt_http_req *r)
    {
        pthread_mutex_lock(&mu);
        map.erase(r);
        pthread_mutex_unlock(&mu);
    }
    void set_chunked(const tt_http_req *r)
    {
        pthread_mutex_lock(&mu);
        auto it = map.find(r);
        if (it != map.end()) {
            it->second.chunked = true;
            it->second.ends.clear();
        } else if (tt::try_hash_insert_probe(map, 1024u)) {
            auto &s = map[r];
            s.chunked = true;
            s.ends.clear();
        }
        pthread_mutex_unlock(&mu);
    }
    void record(const tt_http_req *r, uint64_t end_off)
    {
        pthread_mutex_lock(&mu);
        auto it = map.find(r);
        if (it != map.end() && it->second.chunked) {
            auto &e = it->second.ends;
            if ((e.empty() || end_off > e.back()) && tt::try_deque_push_ok(e)) e.push_back(end_off);
        }
        pthread_mutex_unlock(&mu);
    }
    size_t clamp_avail(const tt_http_req *r, uint64_t read_off, size_t avail, bool *has_boundary = nullptr)
    {
        if (has_boundary) *has_boundary = false;
        if (!avail) return 0;
        pthread_mutex_lock(&mu);
        auto it = map.find(r);
        if (it == map.end() || !it->second.chunked) {
            pthread_mutex_unlock(&mu);
            return avail;
        }
        auto &e = it->second.ends;
        while (!e.empty() && e.front() <= read_off) e.pop_front();
        size_t res = avail;
        if (!e.empty()) {
            uint64_t rem = e.front() - read_off;
            if (rem <= res) {
                res = (size_t)rem;
                if (has_boundary) *has_boundary = true;
            }
        }
        pthread_mutex_unlock(&mu);
        return res;
    }
};
template <class T>
struct HttpLazy {
    static T *ptr;
    static pthread_once_t once;
    static void init()
    {
        alignas(T) static unsigned char storage[sizeof(T)];
        __atomic_store_n(&ptr, new (storage) T, __ATOMIC_RELEASE);
    }
    [[gnu::noinline, gnu::cold]] static T *slow()
    {
        pthread_once(&once, init);
        return __atomic_load_n(&ptr, __ATOMIC_ACQUIRE);
    }
    static inline T &get()
    {
        T *p = __atomic_load_n(&ptr, __ATOMIC_ACQUIRE);
        return __builtin_expect(p != nullptr, 1) ? *p : *slow();
    }
};
template <class T> T *HttpLazy<T>::ptr = nullptr;
template <class T> pthread_once_t HttpLazy<T>::once = PTHREAD_ONCE_INIT;

ChunkTrack &chunk_track() { return HttpLazy<ChunkTrack>::get(); }
struct RespTmoMap {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_map<const tt_http_req *, long> map;
    void set(const tt_http_req *r, long ms)
    {
        pthread_mutex_lock(&mu);
        if (ms > 0) {
            auto it = map.find(r);
            if (it != map.end()) it->second = ms;
            else if (tt::try_hash_insert_probe(map)) map.emplace(r, ms);
        } else {
            map.erase(r);
        }
        pthread_mutex_unlock(&mu);
    }
    long get(const tt_http_req *r)
    {
        pthread_mutex_lock(&mu);
        auto it = map.find(r);
        long v = it == map.end() ? 0 : it->second;
        pthread_mutex_unlock(&mu);
        return v;
    }
    void erase(const tt_http_req *r)
    {
        pthread_mutex_lock(&mu);
        map.erase(r);
        pthread_mutex_unlock(&mu);
    }
};
RespTmoMap &resp_tmo() { return HttpLazy<RespTmoMap>::get(); }
struct HttpProtoMap {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    struct Entry { DWORD enabled = 0; DWORD used = 0; };
    std::unordered_map<const tt_http_req *, Entry> map;
    void set_enabled(const tt_http_req *r, DWORD flags)
    {
        pthread_mutex_lock(&mu);
        if (flags) {
            auto it = map.find(r);
            if (it != map.end()) it->second = { flags, 0 };
            else if (tt::try_hash_insert_probe(map)) map.emplace(r, Entry{ flags, 0 });
        } else {
            map.erase(r);
        }
        pthread_mutex_unlock(&mu);
    }
    DWORD get_enabled(const tt_http_req *r)
    {
        pthread_mutex_lock(&mu);
        auto it = map.find(r);
        DWORD v = it == map.end() ? 0u : it->second.enabled;
        pthread_mutex_unlock(&mu);
        return v;
    }
    void set_used(const tt_http_req *r, DWORD used)
    {
        pthread_mutex_lock(&mu);
        auto it = map.find(r);
        if (it != map.end()) it->second.used = used;
        else if (used && tt::try_hash_insert_probe(map)) map.emplace(r, Entry{ 0u, used });
        pthread_mutex_unlock(&mu);
    }
    DWORD get_used(const tt_http_req *r)
    {
        pthread_mutex_lock(&mu);
        auto it = map.find(r);
        DWORD v = it == map.end() ? 0u : it->second.used;
        pthread_mutex_unlock(&mu);
        return v;
    }
    void erase(const tt_http_req *r)
    {
        pthread_mutex_lock(&mu);
        map.erase(r);
        pthread_mutex_unlock(&mu);
    }
};
HttpProtoMap &http_proto() { return HttpLazy<HttpProtoMap>::get(); }
void record_http_proto(CURL *h, const tt_http_req *r)
{
    long hv = 0;
    cu.easy_getinfo(h, CURLINFO_HTTP_VERSION, &hv);
    DWORD used = (hv == CURL_HTTP_VERSION_2_0 ||
                  (hv == 0 && (http_proto().get_enabled(r) & 0x1u) && r->version == "HTTP/2.0"))
                     ? 0x1u : 0u;
    http_proto().set_used(r, used);
}
} // namespace

void tt_http_set_resp_timeout(tt_http_req *r, long ms)
{
    if (r) resp_tmo().set(r, ms);
}
void tt_http_set_http_protocols(tt_http_req *r, DWORD flags)
{
    if (r) http_proto().set_enabled(r, flags);
}
DWORD tt_http_protocol_used(const tt_http_req *r)
{
    return r ? http_proto().get_used(r) : 0u;
}

tt_http_req::tt_http_req() { pthread_mutex_init(&start_mu, nullptr); pthread_mutex_init(&mu, nullptr); pthread_cond_init(&cv, nullptr); }
tt_http_req::~tt_http_req()
{
    tt_http_stop(this);
    chunk_track().reset(this);
    resp_tmo().erase(this);
    http_proto().erase(this);
    if (ws_curl) { ws_curl_cleanup((CURL *)ws_curl, (CURLM *)ws_multi); cu.slist_free_all((curl_slist *)ws_hdrs); }   /* an upgrade nobody completed */
    else if (ws_multi) cu.multi_cleanup((CURLM *)ws_multi);
    ws_curl = nullptr; ws_hdrs = nullptr; ws_multi = nullptr;
    tt_wipe(client_key_der);
    tt_wipe(pass);
    tt_wipe(proxy_pass);
    box_unref(ws_box); ws_box = nullptr;
    share_unref(ws_share); ws_share = nullptr;
    share_unref(xfer_share); xfer_share = nullptr;
    pthread_mutex_destroy(&mu); pthread_cond_destroy(&cv); pthread_mutex_destroy(&start_mu);
}

bool tt_http_available(void) { return cu_ready(); }

static bool try_str_grow(std::string &s, size_t need)
{
    if (need <= s.capacity()) return true;
    const size_t max_sz = s.max_size();
    if (need > max_sz) return false;
    const size_t cap = s.capacity();
    const size_t dbl = cap <= max_sz / 2 ? cap * 2 : max_sz;
    return tt::try_str_reserve(s, std::max(need, dbl)) || tt::try_str_reserve(s, need);
}

namespace {
struct xfer {
    tt_http_req *r; CURL *h; tt_http_share *sh;
    bool full_in_mem = false, prereq_ck = false, has_app_ck = false, ck_set = false, seen_https = false, jar_enabled = true, in_head = false, hopped = false;
    bool resolved = false;
    unsigned decomp_mask = 0;
    int decomp_mode = 0;       /* 0: none, 1: gzip, 2: deflate (RFC 1950 zlib with RFC 1951 raw fallback) */
    z_stream zs{};
    bool zs_init = false, zs_raw_fallback = false, zs_done = false, zs_member_end = false, zs_any_in = false;
    uint8_t zs_hdr[2] = {};
    uint8_t zs_hdr_n = 0;
    uint64_t start_ms = 0, ul_ms = 0, ul_chk_ms = 0, resp_start_ms = 0;
    long resp_hdr_ms = 0;
    curl_off_t last_ul = 0, last_dl = 0;
    uint64_t acked = 0;   /* see quiet_ms */
    uint64_t up_acked = 0;   /* what the server had taken when a waiting writer asked last */
    size_t hdr_lines = 0;    /* total non-status header lines in current response (colon + folded/colon-less) */
    std::string ck, app_ck_val, ck_url;   /* ck_url: cookie_url of this hop */
    curl_slist *hl = nullptr, *hop_hl = nullptr;   /* the request's headers; for a hop to another origin */
    xfer(tt_http_req *r_, CURL *h_, tt_http_share *sh_) : r(r_), h(h_), sh(sh_) {}
    void reset_decomp()
    {
        if (zs_init) { inflateEnd(&zs); zs_init = false; }
        memset(&zs, 0, sizeof(zs));
        decomp_mode = 0;
        zs_raw_fallback = zs_done = zs_member_end = zs_any_in = false;
        zs_hdr_n = 0;
    }
    ~xfer() { reset_decomp(); }
};
bool ae_q_is_zero(std::string_view params)
{
    size_t i = 0, n = params.size();
    while (i < n) {
        while (i < n && (params[i] == ';' || params[i] == ' ' || params[i] == '\t')) i++;
        size_t s = i;
        while (i < n && params[i] != ';') i++;
        std::string_view kv = trim_view(params.substr(s, i - s));
        if (kv.size() >= 2 && (kv[0] == 'q' || kv[0] == 'Q')) {
            size_t eq = kv.find('=');
            if (eq != std::string_view::npos && trim_view(kv.substr(0, eq)).size() == 1) {
                std::string_view qv = trim_view(kv.substr(eq + 1));
                bool any_digit = false, nonzero = false;
                for (char c : qv) {
                    if (c >= '0' && c <= '9') { any_digit = true; if (c != '0') nonzero = true; }
                    else if (c != '.') { any_digit = false; break; }
                }
                if (any_digit && !nonzero) return true;
            }
        }
    }
    return false;
}
bool ae_has_token(std::string_view val, const char *tok, bool check_q)
{
    size_t tlen = strlen(tok);
    size_t i = 0, n = val.size();
    while (i < n) {
        size_t c = val.find(',', i);
        if (c == std::string_view::npos) c = n;
        std::string_view item = val.substr(i, c - i);
        size_t semi = item.find(';');
        std::string_view name = trim_view(semi == std::string_view::npos ? item : item.substr(0, semi));
        if (name.size() == tlen && !tt_ascii_strncasecmp(name.data(), tok, tlen)) {
            if (!check_q || semi == std::string_view::npos || !ae_q_is_zero(item.substr(semi)))
                return true;
        }
        i = c + (c < n ? 1 : 0);
    }
    return false;
}
/* Per-origin active transfer limiter for INTERNET_OPTION_MAX_CONNS_PER_SERVER (SNU-16). */
struct HostSlots {
    struct Origin;
    struct Waiter {
        tt_http_req *req;
        DWORD limit;
        pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
        Waiter *oprev = nullptr, *onext = nullptr;
        Waiter *gprev = nullptr, *gnext = nullptr;
        HostSlots *owner = nullptr;
        Origin *orig = nullptr;
        std::string origin;
        bool signaled = false;
        bool linked = false;
        Waiter *next_retired = nullptr;
    };
    struct Origin {
        DWORD active = 0;
        Waiter *head = nullptr, *tail = nullptr;
    };
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_map<std::string, Origin> origins;
    Waiter *all_head = nullptr, *all_tail = nullptr;

    void link_locked(Origin &o, Waiter *w)
    {
        w->oprev = o.tail; w->onext = nullptr;
        if (o.tail) o.tail->onext = w; else o.head = w;
        o.tail = w;
        w->gprev = all_tail; w->gnext = nullptr;
        if (all_tail) all_tail->gnext = w; else all_head = w;
        all_tail = w;
    }
    void unlink_locked(Origin &o, Waiter *w)
    {
        if (w->oprev) w->oprev->onext = w->onext; else o.head = w->onext;
        if (w->onext) w->onext->oprev = w->oprev; else o.tail = w->oprev;
        if (w->gprev) w->gprev->gnext = w->gnext; else all_head = w->gnext;
        if (w->gnext) w->gnext->gprev = w->gprev; else all_tail = w->gprev;
        w->oprev = w->onext = w->gprev = w->gnext = nullptr;
    }
    static void signal_one_locked(Origin &o)
    {
        for (Waiter *w = o.head; w; w = w->onext) {
            if (!w->signaled && o.active < w->limit) {
                w->signaled = true;
                pthread_cond_signal(&w->cv);
                break;
            }
        }
    }
    void wake_req_locked(tt_http_req *r)
    {
        for (Waiter *w = all_head; w; w = w->gnext) {
            if (!r || w->req == r) {
                pthread_cond_signal(&w->cv);
                if (r) break;
            }
        }
    }
    static void retire_waiter(Waiter *w);
    static void drain_retired_waiters();
    static void waiter_at_end(void *p)
    {
        auto *w = static_cast<Waiter *>(p);
        if (!w) return;
        HostSlots *hs = w->owner;
        if (hs) {
            tt::PlainLock lk(hs->mu);
            if (w->linked && w->orig) {
                hs->unlink_locked(*w->orig, w);
                w->linked = false;
                if (w->signaled || w->orig->active < w->limit) signal_one_locked(*w->orig);
            }
        }
        retire_waiter(w);
    }
    /* returns 1: acquired, 0: cancelled, -1: timed out */
    int acquire(const std::string &origin, DWORD limit, tt_http_req *r, long wait_ms)
    {
        drain_retired_waiters();
        /* Uncontended fast path: zero Waiter alloc, zero pthread_cond_init, zero clock_gettime, zero UnwindUndo. */
        {
            tt::SysvScopedLock lk(mu);
            bool c;
            { tt::SysvScopedLock rl(r->mu); c = r->cancel; }
            if (c || tt_process_only_exiter()) return 0;
            auto oit = origins.find(origin);
            if (oit == origins.end()) {
                size_t extra = 0;
                if (!tt::checked_add(origin.size(), (size_t)1u, &extra) ||
                    !tt::try_hash_insert_probe(origins, extra))
                    return 0;
                oit = origins.emplace(origin, Origin{}).first;
            }
            Origin &o = oit->second;
            if (o.active < limit) {
                o.active++;
                return 1;
            }
        }
        int64_t deadline_ns = -1;
        if (wait_ms > 0) {
            tt_host_time t = tt_host_clock(CLOCK_MONOTONIC);
            int64_t now_ns = t.sec * 1000000000LL + t.nsec;
            uint64_t add_ns = (uint64_t)wait_ms * 1000000ULL;
            if (now_ns >= 0 && add_ns <= (uint64_t)(INT64_MAX - now_ns))
                deadline_ns = now_ns + (int64_t)add_ns;
        }
        Waiter *w = new (std::nothrow) Waiter{ r, limit };
        if (!w) return 0;
        w->owner = this;
        if (!tt::try_str_reserve(w->origin, origin.size())) {
            pthread_cond_destroy(&w->cv);
            delete w;
            return 0;
        }
        w->origin = origin;
        tt::UnwindUndo waiter_undo(w, waiter_at_end, /*at_end=*/true);
        int rc = 0;
        {
            tt::SysvScopedLock lk(mu);
            auto oit = origins.find(origin);
            if (oit == origins.end()) {
                size_t extra = 0;
                if (!tt::checked_add(origin.size(), (size_t)1u, &extra) ||
                    !tt::try_hash_insert_probe(origins, extra)) {
                    waiter_undo.end();
                    goto oom_out;
                }
                oit = origins.emplace(origin, Origin{}).first;
            }
            Origin &o = oit->second;
            for (;;) {
                bool c;
                { tt::SysvScopedLock rl(r->mu); c = r->cancel; }
                if (c || tt_process_only_exiter()) { rc = 0; break; }
                if (o.active < limit) { o.active++; rc = 1; break; }
                if (!w->linked) {
                    w->orig = &o;
                    link_locked(o, w);
                    w->linked = true;
                    { tt::SysvScopedLock rl(r->mu); c = r->cancel; }
                    if (c || tt_process_only_exiter()) { rc = 0; break; }
                }
                bool waited = tt_cond_wait_look(&w->cv, &mu, deadline_ns);
                w->signaled = false;
                if (!waited) {
                    { tt::SysvScopedLock rl(r->mu); c = r->cancel; }
                    if (c || tt_process_only_exiter()) { rc = 0; break; }
                    if (o.active < limit) { o.active++; rc = 1; break; }
                    rc = -1;
                    break;
                }
            }
            if (w->linked) { unlink_locked(o, w); w->linked = false; }
            if (rc <= 0) signal_one_locked(o);
            if (o.active == 0 && !o.head) origins.erase(origin);
            waiter_undo.end();
        }
    oom_out:
        pthread_cond_destroy(&w->cv);
        delete w;
        if (rc < 0) {
            tt::SysvScopedLock rl(r->mu);
            r->timed_out = true;
        }
        return rc;
    }
    void release(const std::string &origin)
    {
        pthread_mutex_lock(&mu);
        auto it = origins.find(origin);
        if (it != origins.end()) {
            Origin &o = it->second;
            if (o.active > 0) o.active--;
            if (o.head) signal_one_locked(o);
            else if (o.active == 0) origins.erase(it);
        }
        pthread_mutex_unlock(&mu);
    }
    void wake(tt_http_req *r = nullptr)
    {
        pthread_mutex_lock(&mu);
        wake_req_locked(r);
        pthread_mutex_unlock(&mu);
    }
    void wake_plain(tt_http_req *r = nullptr)
    {
        tt::PlainLock l(mu);
        wake_req_locked(r);
    }
};
HostSlots *g_host_slots = nullptr;
static HostSlots::Waiter *g_retired_http_waiters = nullptr;
static void http_drain_retired_waiters();
TT_RETIRE_DRAIN_HOOK(g_http_waiter_drain_hook, http_drain_retired_waiters)
void HostSlots::retire_waiter(Waiter *w)
{
    Waiter *head = __atomic_load_n(&g_retired_http_waiters, __ATOMIC_RELAXED);
    do { w->next_retired = head; }
    while (!__atomic_compare_exchange_n(&g_retired_http_waiters, &head, w, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_http_waiter_drain_hook);
}
static void repush_retired_http_waiters(void *p)
{
    auto *list = static_cast<HostSlots::Waiter *>(p);
    if (!list) return;
    HostSlots::Waiter *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    HostSlots::Waiter *head = __atomic_load_n(&g_retired_http_waiters, __ATOMIC_RELAXED);
    do { tail->next_retired = head; }
    while (!__atomic_compare_exchange_n(&g_retired_http_waiters, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_http_waiter_drain_hook);
}
void HostSlots::drain_retired_waiters()
{
    if (__builtin_expect(!__atomic_load_n(&g_retired_http_waiters, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_http_waiter_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, repush_retired_http_waiters, /*at_end=*/true);
    Waiter *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_retired_http_waiters, (Waiter *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        Waiter *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            repush.held(list);
            cur->next_retired = nullptr;
        }
        HostSlots *hs = cur->owner;
        if (hs && !cur->origin.empty()) {
            tt::SysvScopedLock lk(hs->mu);
            auto it = hs->origins.find(cur->origin);
            if (it != hs->origins.end() && it->second.active == 0 && !it->second.head)
                hs->origins.erase(it);
        }
        pthread_cond_destroy(&cur->cv);
        delete cur;
    }
    repush.end();
}
static void http_drain_retired_waiters() { HostSlots::drain_retired_waiters(); }
static pthread_once_t g_host_slots_once = PTHREAD_ONCE_INIT;
static void host_slots_init()
{
    alignas(HostSlots) static unsigned char storage[sizeof(HostSlots)];
    __atomic_store_n(&g_host_slots, new (storage) HostSlots, __ATOMIC_RELEASE);
}
[[gnu::noinline, gnu::cold]] static HostSlots *host_slots_slow()
{
    pthread_once(&g_host_slots_once, host_slots_init);
    return __atomic_load_n(&g_host_slots, __ATOMIC_ACQUIRE);
}
HostSlots &host_slots()
{
    HostSlots *p = __atomic_load_n(&g_host_slots, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? *p : *host_slots_slow();
}
curl_socket_t on_opensocket(void *u, curlsocktype, struct curl_sockaddr *addr)
{
    xfer *x = (xfer *)u;
    __atomic_store_n(&x->resolved, true, __ATOMIC_RELEASE);
    return socket(addr->family, addr->socktype | SOCK_CLOEXEC, addr->protocol);
}
/* a name or IPv4 address that libcurl compares with cookies as it is */
bool plain_host(const std::string &host)
{
    size_t dot = host.rfind('.');
    in_addr v4;
    return !host.empty() && (isalpha((unsigned char)host[dot == std::string::npos ? 0 : dot + 1]) || inet_pton(AF_INET, host.c_str(), &v4) == 1) &&
           host.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-_.") == std::string::npos;
}
/* the current hop's URL with the host libcurl compares with cookies: the program's Host header, else as libcurl writes it
 * ("127.1" is 127.0.0.1) */
std::string cookie_url(xfer *x)
{
    char *eff = nullptr;
    cu.easy_getinfo(x->h, CURLINFO_EFFECTIVE_URL, &eff);
    std::string url = eff ? eff : x->r->url, path, name;
    bool https;
    std::string host = url_host(url.c_str(), &path, &https);
    if (host == url_host(x->r->url.c_str(), nullptr, nullptr))
        for (const auto &kv : x->r->headers) if (ieq(kv.first, "Host")) name = kv.second;
    char *n = nullptr;
    CURLU *u = name.empty() && !plain_host(host) && cu.url ? cu.url() : nullptr;
    if (u && cu.url_set(u, CURLUPART_URL, url.c_str(), CURLU_NON_SUPPORT_SCHEME) == CURLUE_OK &&
        cu.url_get(u, CURLUPART_HOST, &n, cu_version >= 0x075800 ? 1u << 12 /* CURLU_PUNYCODE */ : 0) == CURLUE_OK && n) {
        name = n;
        if (name.size() > 1 && name.back() == '.') name.pop_back();
    }
    if (n) cu.free(n);
    if (u) cu.url_cleanup(u);
    return name.empty() ? url : (https ? "https://" : "http://") + name + path;
}
/* libcurl before 7.80 has no on_prereq: the session's cookies into the transfer's own cookie engine, which picks the ones to send */
void jar_load(xfer *x)
{
    cu.easy_setopt(x->h, CURLOPT_COOKIELIST, "ALL");
    if (!x->sh) return;
    int64_t now = tt_host_clock(CLOCK_REALTIME).sec;
    tt::SysvScopedLock l(x->sh->jar_mu);
    for (const jar_cookie &c : x->sh->cookies)
        if (!long_cookie(c) && !expired(c, now)) cu.easy_setopt(x->h, CURLOPT_COOKIELIST, jar_line(c).c_str());
}
/* The Cookie line of the hop about to be sent. libcurl holds back CURLOPT_COOKIE and a Cookie header from another origin than
 * the first (they could be meant for that one; CURLOPT_UNRESTRICTED_AUTH would let the password through too), so there our
 * line, made for this very host, goes out in one string with Accept. It holds no line break: tt_http_set_cookie sees to that. */
void hop_cookies(xfer *x, bool home, std::string ck)
{
    curl_slist *n = nullptr;
    if (!home && !ck.empty()) {
        ck.insert(0, "\r\nCookie: ");
        for (curl_slist *p = x->hl; p; p = p->next) {
            std::string line = p->data;
            if (!ck.empty() && !strncasecmp(line.c_str(), "Accept", 6) && (line[6] == ':' || line[6] == ';')) { line[6] = ':'; line += ck; ck.clear(); }
            n = cu.slist_append(n, line.c_str());
        }
        if (!ck.empty()) n = cu.slist_append(n, ("Accept: */*" + ck).c_str());
        ck.clear();
    }
    if (n || x->hop_hl) cu.easy_setopt(x->h, CURLOPT_HTTPHEADER, n ? n : x->hl);
    cu.slist_free_all(x->hop_hl);
    x->hop_hl = n;
    if (x->ck_set && ck == x->ck) return;
    x->ck = std::move(ck);
    x->ck_set = true;
    cu.easy_setopt(x->h, CURLOPT_COOKIE, x->ck.empty() ? nullptr : x->ck.c_str());
}

size_t on_header(char *p, size_t sz, size_t n, void *u)
{
    tt_http_req *r = ((xfer *)u)->r;
    if (!sz || !n) return 0;
    if (n > SIZE_MAX / sz) return 0;
    size_t len = sz * n;
    pthread_mutex_lock(&r->mu);
    if (r->cancel) { pthread_mutex_unlock(&r->mu); return 0; }
    if (((xfer *)u)->resp_hdr_ms > 0 && !r->headers_done && ((xfer *)u)->resp_start_ms &&
        now_ms() - ((xfer *)u)->resp_start_ms > (uint64_t)((xfer *)u)->resp_hdr_ms) {
        r->timed_out = true;
        pthread_mutex_unlock(&r->mu);
        return 0;
    }
    const size_t cap = r->max_resp_hdr;   /* 0: unbounded */
    bool is_status = len >= 5 && !memcmp(p, "HTTP/", 5);
    bool is_blank = (len == 2 && p[0] == '\r' && p[1] == '\n') || (len == 1 && p[0] == '\n');
    size_t cur_raw = is_status ? 0 : r->raw.size();
    size_t add_len = is_blank ? 2 : len;
    if (cap && (add_len > cap || cur_raw > cap - add_len)) {
        r->err = TT_HTTP_PROTOCOL;
        r->errtext = "response headers exceed limit";
        pthread_mutex_unlock(&r->mu);
        return 0;
    }
    size_t need_raw = 0;
    if (__builtin_add_overflow(cur_raw, add_len, &need_raw) || !try_str_grow(r->raw, need_raw)) {
        r->err = TT_HTTP_OTHER;
        r->errtext = "out of memory";
        pthread_mutex_unlock(&r->mu);
        return 0;
    }
    if (is_status) { ((xfer *)u)->in_head = true; ((xfer *)u)->hdr_lines = 0; }
    else if (is_blank) ((xfer *)u)->in_head = false;
    std::string line(p, len);
    if (is_status) {   /* a new response (interim, redirect or final) */
        ((xfer *)u)->reset_decomp();
        chunk_track().reset(r);
        r->raw = line; r->resp.clear(); r->auth_wait = false; r->decompressed = false;
        size_t a = line.find(' ');
        r->version = trim(line.substr(0, a));
        if (r->version.size() > 5 && r->version.find('.') == std::string::npos) r->version += ".0";   /* "HTTP/2" */
        r->status = a == std::string::npos ? 0 : atol(line.c_str() + a + 1);
        size_t b = a == std::string::npos ? std::string::npos : line.find(' ', a + 1);
        r->status_text = b == std::string::npos ? "" : trim(line.substr(b + 1));
    } else if (is_blank) {
        r->raw += "\r\n";
        bool interim = r->status >= 100 && r->status < 200 && !(r->websocket && r->status == 101);
        bool passport_302 = false;
        if ((r->auth & 0x10000000u) && r->status == 302)
            for (auto &h : r->resp)
                if (ieq(h.first, "WWW-Authenticate") && !strncasecmp(h.second.c_str(), "Passport", 8))
                    passport_302 = true;
        if (passport_302) {
            r->status = 401;
            size_t sp = r->raw.find(" 302");
            size_t eol = r->raw.find('\n');
            if (sp != std::string::npos && (eol == std::string::npos || sp < eol))
                r->raw.replace(sp + 1, 3, "401");
            char *eff = nullptr;
            cu.easy_getinfo(((xfer *)u)->h, CURLINFO_EFFECTIVE_URL, &eff);
            if (eff) r->effective_url = eff;
            record_http_proto(((xfer *)u)->h, r);
            r->headers_done = true; r->sent = true; r->cut_short = true;
            pthread_cond_broadcast(&r->cv);
            pthread_mutex_unlock(&r->mu);
            return 0;
        }
        bool redirect = false;
        std::string loc;
        if (r->follow && (r->status == 301 || r->status == 302 || r->status == 303 || r->status == 307 || r->status == 308))
            for (auto &h : r->resp) if (ieq(h.first, "Location")) { redirect = true; loc = h.second; }
        /* with credentials libcurl may answer this 401/407 and send again (it drops the challenge's body):
         * publish it only when its body arrives (on_body) or the transfer ends, so the app sees the final response */
        bool auth_wait = (r->status == 401 && (!r->user.empty() || !r->pass.empty())) ||
                         (r->status == 407 && (!r->proxy_user.empty() || !r->proxy_pass.empty()));
        if (redirect) {
            xfer *x = (xfer *)u;
            size_t col = loc.find(':'), sep = loc.find_first_of("/?#");
            if (col != std::string::npos && (sep == std::string::npos || col < sep) &&
                strncasecmp(loc.c_str(), "http:", 5) && strncasecmp(loc.c_str(), "https:", 6)) {
                r->err = TT_HTTP_SCHEME;
                r->errtext = "unsupported redirect scheme";
                pthread_mutex_unlock(&r->mu);
                return 0;
            }
            char *eff = nullptr;
            cu.easy_getinfo(x->h, CURLINFO_EFFECTIVE_URL, &eff);
            bool from_https = eff ? !strncasecmp(eff, "https:", 6) : x->seen_https;
            if (from_https && !r->https_to_http && !strncasecmp(loc.c_str(), "http:", 5)) {
                if (r->refused_is_answer) {
                    /* shortcut: without its body, which libcurl does not hand out once it wants to follow */
                    if (eff) r->effective_url = eff;
                    record_http_proto(x->h, r);
                    r->headers_done = true; r->sent = true; r->cut_short = true;
                    pthread_cond_broadcast(&r->cv);
                } else {
                    r->err = TT_HTTP_HTTPS_TO_HTTP;
                    r->errtext = "HTTPS to HTTP redirect blocked";
                }
                pthread_mutex_unlock(&r->mu);
                return 0;
            }
            cu.easy_setopt(x->h, CURLOPT_REQUEST_TARGET, nullptr);
            if (r->status == 303)
                cu.easy_setopt(x->h, CURLOPT_CUSTOMREQUEST, nullptr);
            /* Reset DNS/start timer so a redirect to a new host enforces resolve_ms fresh */
            __atomic_store_n(&x->resolved, false, __ATOMIC_RELEASE);
            x->start_ms = now_ms();
            x->resp_start_ms = (cu_version >= 0x075000) ? 0 : x->start_ms;
        } else if (!interim) {
            xfer *x = (xfer *)u;
            bool is_chunked = false;
            std::string_view ce_tok;
            int ce_cnt = 0;
            for (const auto &h : r->resp) {
                if (ieq(h.first, "Transfer-Encoding") && strcasestr(h.second.c_str(), "chunked"))
                    is_chunked = true;
                if (ieq(h.first, "Content-Encoding")) {
                    std::string_view sv = h.second;
                    size_t i = 0, n = sv.size();
                    while (i < n) {
                        size_t c = sv.find(',', i);
                        if (c == std::string_view::npos) c = n;
                        std::string_view t = trim_view(sv.substr(i, c - i));
                        if (!t.empty() && !(t.size() == 8 && !tt_ascii_strncasecmp(t.data(), "identity", 8))) {
                            if (ce_cnt == 0) ce_tok = t;
                            ce_cnt++;
                        }
                        i = c + (c < n ? 1 : 0);
                    }
                }
            }
            int dmode = 0;
            if (ce_cnt == 1 && x->decomp_mask) {
                if (((ce_tok.size() == 4 && !tt_ascii_strncasecmp(ce_tok.data(), "gzip", 4)) ||
                     (ce_tok.size() == 6 && !tt_ascii_strncasecmp(ce_tok.data(), "x-gzip", 6))) && (x->decomp_mask & TT_HTTP_DECOMP_GZIP)) dmode = 1;
                else if (ce_tok.size() == 7 && !tt_ascii_strncasecmp(ce_tok.data(), "deflate", 7) && (x->decomp_mask & TT_HTTP_DECOMP_DEFLATE)) dmode = 2;
            }
            if (dmode) {
                x->reset_decomp();
                if (inflateInit2(&x->zs, dmode == 1 ? (16 + MAX_WBITS) : MAX_WBITS) != Z_OK) {
                    r->err = TT_HTTP_OTHER;
                    r->errtext = "zlib inflateInit2 failed";
                    pthread_mutex_unlock(&r->mu);
                    return 0;
                }
                x->zs_init = true;
                x->decomp_mode = dmode;
                x->zs_raw_fallback = (dmode == 2);
                r->decompressed = true;
            }
            if (is_chunked && !r->decompressed) chunk_track().set_chunked(r);
            char *eff = nullptr;
            cu.easy_getinfo(x->h, CURLINFO_EFFECTIVE_URL, &eff);
            if (eff) r->effective_url = eff;   /* after redirects: the URL this response came from */
            record_http_proto(x->h, r);
            r->last_data_ms = now_ms();
            if (auth_wait) r->auth_wait = true;
            else { r->headers_done = true; r->sent = true; pthread_cond_broadcast(&r->cv); }
        }
    } else {
        xfer *x = (xfer *)u;
        x->hdr_lines++;
        size_t c = line.find(':');
        std::string sc_val;
        if (c != std::string::npos) {   /* raw lines are rebuilt as "Name: value" (Windows: "A  :   b" reads "A: b") */
            std::string nm = trim(line.substr(0, c)), vl = trim(line.substr(c + 1));
            size_t norm_len = nm.size() + 2 + vl.size() + 2;
            if (cap && (norm_len > cap || r->raw.size() > cap - norm_len)) {
                r->err = TT_HTTP_PROTOCOL;
                r->errtext = "response headers exceed limit";
                pthread_mutex_unlock(&r->mu);
                return 0;
            }
            size_t next_raw = 0;
            if (__builtin_add_overflow(r->raw.size(), norm_len, &next_raw) || !try_str_grow(r->raw, next_raw)) {
                r->err = TT_HTTP_OTHER;
                r->errtext = "out of memory";
                pthread_mutex_unlock(&r->mu);
                return 0;
            }
            if (r->resp.size() == r->resp.capacity()) {
                size_t next_cap = r->resp.capacity() ? r->resp.capacity() * 2 : 16;
                size_t vbytes = 0;
                if (next_cap < r->resp.size() + 1 ||
                    __builtin_mul_overflow(next_cap, sizeof(r->resp[0]), &vbytes) ||
                    !tt::try_alloc_probe(vbytes)) {
                    r->err = TT_HTTP_OTHER;
                    r->errtext = "out of memory";
                    pthread_mutex_unlock(&r->mu);
                    return 0;
                }
                r->resp.reserve(next_cap);
            }
            r->resp.emplace_back(std::move(nm), std::move(vl));
            r->raw += r->resp.back().first;
            r->raw += ": ";
            r->raw += r->resp.back().second;
            r->raw += "\r\n";
            if (r->cookies && x->sh && x->in_head /* no trailer */ && ieq(r->resp.back().first, "Set-Cookie"))
                sc_val = r->resp.back().second;
        } else {
            if (!r->resp.empty() && (line[0] == ' ' || line[0] == '\t')) {
                std::string t = trim(line);
                if (cap && (1 + t.size() > cap || r->resp.back().second.size() > cap - (1 + t.size()))) {
                    r->err = TT_HTTP_PROTOCOL;
                    r->errtext = "response headers exceed limit";
                    pthread_mutex_unlock(&r->mu);
                    return 0;
                }
                size_t next_val = 0;
                if (__builtin_add_overflow(r->resp.back().second.size(), 1 + t.size(), &next_val) ||
                    !try_str_grow(r->resp.back().second, next_val)) {
                    r->err = TT_HTTP_OTHER;
                    r->errtext = "out of memory";
                    pthread_mutex_unlock(&r->mu);
                    return 0;
                }
                r->resp.back().second += ' ';
                r->resp.back().second += t;   /* folded */
            }
            r->raw += line;
        }
        pthread_mutex_unlock(&r->mu);
        if (!sc_val.empty()) {
            xfer *x = (xfer *)u;
            tt_http_set_cookie(x->sh, (cu_version < 0x075000 ? cookie_url(x) : x->ck_url).c_str(), sc_val.c_str(), true, true);
            if (x->jar_enabled && cu_version < 0x075000) jar_load(x);   /* no on_prereq before a redirect's next hop */
        }
        return len;
    }
    pthread_mutex_unlock(&r->mu);
    return len;
}
bool inflate_feed(xfer *x, tt_http_req *r, const uint8_t *data, size_t len)
{
    char out[2048];
    size_t off = 0;
    while (off < len && !x->zs_done) {
        if (x->zs_member_end) {
            if (x->decomp_mode == 1 && data[off] == 0x1f) {
                if (inflateReset(&x->zs) != Z_OK) {
                    pthread_mutex_lock(&r->mu);
                    if (r->err == TT_HTTP_OK) { r->err = TT_HTTP_PROTOCOL; r->errtext = "decompression reset failed"; }
                    pthread_mutex_unlock(&r->mu);
                    return false;
                }
                x->zs_member_end = false;
            } else {
                x->zs_done = true;
                break;
            }
        }
        uInt step = (uInt)std::min(len - off, (size_t)0x40000000u);
        x->zs.next_in = (Bytef *)(data + off);
        x->zs.avail_in = step;
        do {
            x->zs.next_out = (Bytef *)out;
            x->zs.avail_out = (uInt)sizeof(out);
            int rc = inflate(&x->zs, Z_NO_FLUSH);
            if (rc != Z_OK && rc != Z_STREAM_END && rc != Z_BUF_ERROR) {
                pthread_mutex_lock(&r->mu);
                if (r->err == TT_HTTP_OK) { r->err = TT_HTTP_PROTOCOL; r->errtext = "decompression failed"; }
                pthread_mutex_unlock(&r->mu);
                return false;
            }
            size_t produced = sizeof(out) - x->zs.avail_out;
            if (produced) {
                pthread_mutex_lock(&r->mu);
                while (!r->cancel && r->body.size() - r->body_pos >= BODY_MAX)
                    pthread_cond_wait(&r->cv, &r->mu);
                if (r->cancel) { pthread_mutex_unlock(&r->mu); return false; }
                if (r->body_pos > (1u << 20) && r->body_pos * 2 > r->body.size()) { r->body.erase(0, r->body_pos); r->body_pos = 0; }
                size_t need = 0;
                if (__builtin_add_overflow(r->body.size(), produced, &need) || !tt::try_str_reserve(r->body, need)) {
                    if (r->err == TT_HTTP_OK) { r->err = TT_HTTP_OTHER; r->errtext = "out of memory"; }
                    pthread_cond_broadcast(&r->cv);
                    pthread_mutex_unlock(&r->mu);
                    return false;
                }
                r->body.append(out, produced);
                r->received += produced;
                r->last_data_ms = now_ms();
                pthread_cond_broadcast(&r->cv);
                pthread_mutex_unlock(&r->mu);
            }
            if (rc == Z_STREAM_END) {
                if (x->decomp_mode == 1) {
                    if (x->zs.avail_in > 0 && x->zs.next_in[0] == 0x1f) {
                        if (inflateReset(&x->zs) != Z_OK) {
                            pthread_mutex_lock(&r->mu);
                            if (r->err == TT_HTTP_OK) { r->err = TT_HTTP_PROTOCOL; r->errtext = "decompression reset failed"; }
                            pthread_mutex_unlock(&r->mu);
                            return false;
                        }
                    } else if (x->zs.avail_in == 0) {
                        x->zs_member_end = true;
                        break;
                    } else {
                        x->zs_done = true;
                        break;
                    }
                } else {
                    x->zs_done = true;
                    break;
                }
            } else if (rc == Z_BUF_ERROR && !produced) {
                break;
            }
        } while (!x->zs_done && (x->zs.avail_in > 0 || x->zs.avail_out == 0));
        off += step;
    }
    return true;
}
size_t on_body(char *p, size_t sz, size_t n, void *u)
{
    xfer *x = (xfer *)u;
    tt_http_req *r = x->r;
    size_t len = sz * n;
    if (!x->decomp_mode) {
        pthread_mutex_lock(&r->mu);
        if (r->cancel) { pthread_mutex_unlock(&r->mu); return 0; }
        if (r->auth_wait) { r->auth_wait = false; r->headers_done = true; r->sent = true; }   /* a final 401/407 */
        if (r->body.size() - r->body_pos >= BODY_MAX) { r->paused = true; pthread_mutex_unlock(&r->mu); return CURL_WRITEFUNC_PAUSE; }
        if (r->body_pos > (1u << 20) && r->body_pos * 2 > r->body.size()) { r->body.erase(0, r->body_pos); r->body_pos = 0; }
        size_t need = 0;
        if (__builtin_add_overflow(r->body.size(), len, &need) || !tt::try_str_reserve(r->body, need)) {
            if (r->err == TT_HTTP_OK) { r->err = TT_HTTP_OTHER; r->errtext = "out of memory"; }
            pthread_cond_broadcast(&r->cv);
            pthread_mutex_unlock(&r->mu);
            return 0;
        }
        r->body.append(p, len);
        r->received += len;
        if (len) chunk_track().record(r, r->received);
        r->last_data_ms = now_ms();
        pthread_cond_broadcast(&r->cv);
        pthread_mutex_unlock(&r->mu);
        return len;
    }
    pthread_mutex_lock(&r->mu);
    if (r->cancel) { pthread_mutex_unlock(&r->mu); return 0; }
    if (r->auth_wait) { r->auth_wait = false; r->headers_done = true; r->sent = true; pthread_cond_broadcast(&r->cv); }
    if (r->body.size() - r->body_pos >= BODY_MAX) { r->paused = true; pthread_mutex_unlock(&r->mu); return CURL_WRITEFUNC_PAUSE; }
    pthread_mutex_unlock(&r->mu);
    if (!len || x->zs_done) return len;
    x->zs_any_in = true;
    const uint8_t *src = (const uint8_t *)p;
    size_t rem = len;
    if (x->zs_raw_fallback) {
        while (x->zs_hdr_n < 2 && rem > 0) {
            x->zs_hdr[x->zs_hdr_n++] = *src++;
            rem--;
        }
        if (x->zs_hdr_n < 2) return len;
        bool looks_zlib = ((x->zs_hdr[0] & 0x0Fu) == 8u) &&
                          ((x->zs_hdr[0] >> 4) <= 7u) &&
                          ((((unsigned)x->zs_hdr[0] << 8) | x->zs_hdr[1]) % 31u == 0u);
        x->zs_raw_fallback = false;
        if (!looks_zlib) {
            inflateEnd(&x->zs);
            memset(&x->zs, 0, sizeof(x->zs));
            if (inflateInit2(&x->zs, -MAX_WBITS) != Z_OK) {
                x->zs_init = false;
                pthread_mutex_lock(&r->mu);
                if (r->err == TT_HTTP_OK) { r->err = TT_HTTP_OTHER; r->errtext = "zlib raw init failed"; }
                pthread_mutex_unlock(&r->mu);
                return 0;
            }
        }
        if (!inflate_feed(x, r, x->zs_hdr, 2)) return 0;
        if (!rem || x->zs_done) return len;
    }
    return inflate_feed(x, r, src, rem) ? len : 0;
}
/* (r->mu) What went out is kept, for a 401 or a redirect that wants it again, until it is more than 4 MB and half of all: each byte
 * is then moved once at most (bug: with every piece everything that waited was moved, 96 MB took 4 s of processor time) */
void drop_sent(tt_http_req *r)
{
    constexpr size_t REPLAY_MAX = 4u << 20;
    if (r->up_pos <= REPLAY_MAX || r->up_pos < r->up.size() / 2) return;
    r->up_base += r->up_pos;
    r->up.drop_front(r->up_pos);
    r->up_pos = 0;
}
size_t on_upload(char *p, size_t sz, size_t n, void *u)
{
    tt_http_req *r = ((xfer *)u)->r;
    pthread_mutex_lock(&r->mu);
    while (!r->cancel && !r->upload_eof && r->up_pos == r->up.size() &&
           (r->chunked_upload || r->up_sent < r->upload_total))
        pthread_cond_wait(&r->cv, &r->mu);
    if (r->cancel) { pthread_mutex_unlock(&r->mu); return CURL_READFUNC_ABORT; }
    size_t k = r->up.size() - r->up_pos;
    if (!k && !r->chunked_upload && r->upload_eof && r->up_sent < r->upload_total) {
        if (r->err == TT_HTTP_OK) {
            if (r->headers_done || r->auth_wait) r->cut_short = true;
            else r->err = TT_HTTP_RESET;
        }
        pthread_mutex_unlock(&r->mu);
        return CURL_READFUNC_ABORT;
    }
    if (k > sz * n) k = sz * n;
    if (k) {
        memcpy(p, r->up.data() + r->up_pos, k);
        r->up_pos += k; r->up_sent += k;
        uint64_t tnow = now_ms();
        r->last_data_ms = tnow;
        ((xfer *)u)->resp_start_ms = tnow;
    }
    drop_sent(r);
    pthread_cond_broadcast(&r->cv);
    pthread_mutex_unlock(&r->mu);
    return k;
}
int on_seek(void *u, curl_off_t offset, int origin)
{
    if (origin != SEEK_SET || offset < 0) return CURL_SEEKFUNC_CANTSEEK;
    tt_http_req *r = ((xfer *)u)->r;
    pthread_mutex_lock(&r->mu);
    uint64_t off = (uint64_t)offset;
    if (off < r->up_base || off > r->up_base + r->up.size()) {
        pthread_mutex_unlock(&r->mu);
        return CURL_SEEKFUNC_CANTSEEK;
    }
    r->up_pos = (size_t)(off - r->up_base);
    r->up_sent = off;
    pthread_mutex_unlock(&r->mu);
    return CURL_SEEKFUNC_OK;
}
bool tcp_state(xfer *x, tcp_info &ti)
{
    curl_socket_t s = CURL_SOCKET_BAD;
    socklen_t n = sizeof ti;
    return cu.easy_getinfo(x->h, CURLINFO_ACTIVESOCKET, &s) == CURLE_OK && s != CURL_SOCKET_BAD && !getsockopt(s, IPPROTO_TCP, TCP_INFO, &ti, &n) &&
           n >= offsetof(tcp_info, tcpi_bytes_acked) + sizeof ti.tcpi_bytes_acked;
}
/* How long the connection has been without progress; ~0: unknown. Asked only when the receive limit seems up, which starts again with every
 * piece of the answer, also in the middle of a header line, which libcurl keeps to itself (run14/p2 to p4_sweep149_win26100_*.tsv, q1440.drip.*.head:
 * all 40 bytes; the rows with 12002 are Titania's own, p2_sweep149_titania-*.tsv), and does not run while the server still takes in the request. */
uint64_t quiet_ms(xfer *x)
{
    tcp_info ti{};
    if (!tcp_state(x, ti)) return ~0ull;
    if (ti.tcpi_bytes_acked == x->acked) return ti.tcpi_last_data_recv;   /* (last_ack_recv will not do: a server that takes nothing more still answers probes) */
    x->acked = ti.tcpi_bytes_acked;
    return std::min(ti.tcpi_last_data_recv, ti.tcpi_last_ack_recv);
}
/* (r->mu) libcurl asks for the next piece only when the socket has much room again: over a slow line that takes longer than the limit for
 * sending, and what it puts into a socket whose buffer is not quite full has not reached the server. A waiting writer therefore wants to
 * know whether the server has taken anything since it asked before */
void look_at_upload(xfer *x)
{
    tcp_info ti{};
    x->r->up_ask = false;
    pthread_cond_broadcast(&x->r->cv);
    if (!tcp_state(x, ti)) return;
    if (ti.tcpi_bytes_acked != x->up_acked) x->r->up_moved = now_ms();
    x->up_acked = ti.tcpi_bytes_acked;
}
/* (r->mu) Check resolve, send/data-send, and receive/data-receive deadlines; called from on_progress and perform() */
bool check_timeouts(xfer *x, uint64_t now, curl_off_t ultotal = 0, curl_off_t ulnow = 0)
{
    tt_http_req *r = x->r;
    if (r->timed_out) return true;
    if (!__atomic_load_n(&x->resolved, __ATOMIC_ACQUIRE) && r->resolve_ms > 0 && x->start_ms && now - x->start_ms >= (uint64_t)r->resolve_ms) {
        r->timed_out = true;
        return true;
    }
    long sm = (r->send_ms > 0 && r->data_send_ms > 0) ? std::min(r->send_ms, r->data_send_ms)
            : (r->data_send_ms > 0 ? r->data_send_ms : r->send_ms);
    bool uploading = x->full_in_mem && r->sent && !r->headers_done && r->upload_total > 0;
    if (sm > 0 && uploading && x->ul_ms && now - x->ul_chk_ms >= 50) {
        x->ul_chk_ms = now;
        bool still_sending = (ultotal > 0 && ulnow < ultotal) || x->last_ul < (curl_off_t)r->upload_total;
        if (!still_sending) {
            int outq = 0;
            curl_socket_t sfd = CURL_SOCKET_BAD;
            if (cu.easy_getinfo(x->h, CURLINFO_ACTIVESOCKET, &sfd) == CURLE_OK && sfd != CURL_SOCKET_BAD &&
                !ioctl((int)sfd, TIOCOUTQ, &outq) && outq > 0)
                still_sending = true;
        }
        if (still_sending) {
            tcp_info ti{};
            if (tcp_state(x, ti)) {
                if (ti.tcpi_bytes_acked != x->acked) { x->acked = ti.tcpi_bytes_acked; x->ul_ms = now; r->last_data_ms = now; }
                else if (now - x->ul_ms > (uint64_t)sm) { r->timed_out = true; return true; }
            } else if (now - x->ul_ms > (uint64_t)sm) { r->timed_out = true; return true; }
        }
    }
    bool still_up = (r->chunked_upload && !r->upload_eof) ||
                    (!x->full_in_mem && r->upload_total > 0 && r->up_sent < r->upload_total) ||
                    (uploading && ((ultotal > 0 && ulnow < ultotal) || x->last_ul < (curl_off_t)r->upload_total));
    if (still_up) x->resp_start_ms = now;
    else if (x->resp_hdr_ms > 0 && r->sent && !r->headers_done && !r->paused && x->resp_start_ms &&
             now - x->resp_start_ms > (uint64_t)x->resp_hdr_ms) {
        r->timed_out = true;
        return true;
    }
    long rm = (r->headers_done && r->data_recv_ms > 0)
            ? (r->recv_ms > 0 ? std::min(r->recv_ms, r->data_recv_ms) : r->data_recv_ms)
            : r->recv_ms;
    if (rm > 0 && r->sent && !r->paused && r->last_data_ms && now - r->last_data_ms > (uint64_t)rm) {
        if (uint64_t q = quiet_ms(x); q <= (uint64_t)rm) r->last_data_ms = now - q;
        else { r->timed_out = true; return true; }
    }
    return false;
}
int on_progress(void *u, curl_off_t, curl_off_t dlnow, curl_off_t ultotal, curl_off_t ulnow)
{
    xfer *x = (xfer *)u; tt_http_req *r = x->r;
    uint64_t now = now_ms();
    pthread_mutex_lock(&r->mu);
    if (__builtin_expect(r->up_ask, 0)) look_at_upload(x);
    bool cancel = r->cancel, resume = r->paused && r->body.size() - r->body_pos < BODY_MAX / 2;
    if (resume) { r->paused = false; r->last_data_ms = now; }
    if (ulnow > x->last_ul) x->last_ul = ulnow;   /* kernel buffer writes != peer ACK; peer progress is tracked via tcpi_bytes_acked */
    if (dlnow > x->last_dl) { x->last_dl = dlnow; r->last_data_ms = now; }
    bool stalled = check_timeouts(x, now, ultotal, ulnow);
    pthread_mutex_unlock(&r->mu);
    if (resume) cu.easy_pause(x->h, CURLPAUSE_CONT);
    return cancel || stalled;
}
/* connected (TLS handshake done, or a connection reused), the request about to be sent: libcurl's PREREQFUNCTION
 * runs in its DO state, after the connection filters (TLS included) are up. The TLS peer is published with `sent`,
 * so WinHTTP's SENDING_REQUEST callback sees the server certificate; with hold_send nothing goes out until that
 * callback returned (tt_http_send_go), so an app pinning the certificate can close the handle first. */
/* a resumed TLS session (shared session cache) carries the server's certificate only: complete it with the chain
 * the full handshake sent, as Schannel keeps the chain with its session */
void share_chain(tt_http_share *s, std::vector<std::string> &certs)
{
    if (!s || certs.empty()) return;
    pthread_mutex_lock(&s->chain_mu);
    auto &c = s->chains;
    auto it = c.find(certs[0]);
    if (certs.size() > 1) {
        if (it == c.end() || it->second != certs) {
            size_t extra = 0;
            bool ok = tt::checked_mul(certs.size(), sizeof(std::string), &extra) &&
                      tt::checked_add(extra, certs[0].size(), &extra) &&
                      tt::checked_add(extra, (size_t)64u, &extra);
            for (size_t i = 0; ok && i < certs.size(); i++)
                ok = tt::checked_add(extra, certs[i].size(), &extra) &&
                     tt::checked_add(extra, (size_t)32u, &extra);
            if (ok && (it != c.end() ? tt::try_alloc_probe(extra) : tt::try_hash_insert_probe(c, extra))) {
                if (it != c.end()) it->second = certs;
                else c.emplace(certs[0], certs);
            }
        }
    } else if (it != c.end()) {
        size_t need = 0;
        bool ok = !__builtin_mul_overflow(it->second.size(), sizeof(std::string), &need);
        for (size_t i = 0; ok && i < it->second.size(); i++)
            ok = !__builtin_add_overflow(need, it->second[i].size() + 32, &need);
        if (ok && tt::try_alloc_probe(need)) certs = it->second;
    }
    pthread_mutex_unlock(&s->chain_mu);
}
bool same_origin(const std::string &a, const std::string &b)
{
    auto origin = [](const std::string &u) {
        bool https;
        std::string host = url_host(u.c_str(), nullptr, &https);
        size_t p = u.find("://"), e = p == u.npos ? p : u.find_first_of("/?#", p + 3), c = u.find_last_of(":]@", e == u.npos ? e : e - 1);
        std::string port = p != u.npos && c != u.npos && c > p && u[c] == ':' ? u.substr(c + 1, e == u.npos ? e : e - c - 1) : "";
        return host + (https ? " s " : " p ") + (port.empty() ? https ? "443" : "80" : port);
    };
    return origin(a) == origin(b);
}
int on_prereq(void *u, char *primary_ip, char *local_ip, int primary_port, int local_port)
{
    xfer *x = (xfer *)u; tt_http_req *r = x->r;
    char *eff = nullptr;
    cu.easy_getinfo(x->h, CURLINFO_EFFECTIVE_URL, &eff);
    if (eff) {
        if (!strncasecmp(eff, "https:", 6)) x->seen_https = true;
        else if (x->seen_https && !r->https_to_http && !strncasecmp(eff, "http:", 5)) {
            pthread_mutex_lock(&r->mu);
            r->err = TT_HTTP_HTTPS_TO_HTTP;
            r->errtext = "HTTPS to HTTP redirect blocked";
            pthread_mutex_unlock(&r->mu);
            return 1 /* CURL_PREREQFUNC_ABORT */;
        }
    }
    if (r->cookies && x->sh) x->ck_url = cookie_url(x);
    if (x->prereq_ck) {   /* per hop, before libcurl builds the request: a redirect never carries cookies to another host or path */
        bool home = !x->hopped || (eff && same_origin(eff, r->url));
        std::string ck = request_cookies(x->sh, x->ck_url.c_str());
        if (x->has_app_ck && home) ck = x->app_ck_val.empty() ? ck : ck.empty() ? x->app_ck_val : x->app_ck_val + "; " + ck;
        x->hopped = true;
        hop_cookies(x, home, std::move(ck));
    }
    tt_http_conn_info ci;
    if (local_ip) ci.local_ip = local_ip;
    if (primary_ip) ci.remote_ip = primary_ip;
    ci.local_port = local_port;
    ci.remote_port = primary_port;
    tt_http_tls t;
    curl_tlssessioninfo *ti = nullptr;   /* internals: the connection's SSL, null on plain http */
    if (r->websocket)   /* for tt_ws_take: no longer to be had after the transfer */
        cu.easy_setopt(x->h, CURLOPT_PRIVATE, cu.easy_getinfo(x->h, CURLINFO_TLS_SSL_PTR, &ti) == CURLE_OK && ti && ti->backend == CURLSSLBACKEND_OPENSSL ? ti->internals : nullptr);
    if ((r->want_tls || r->check_revocation) && cu.easy_getinfo(x->h, CURLINFO_TLS_SSL_PTR, &ti) == CURLE_OK && ti && ti->internals) {
        /* shortcut: other TLS backends (GnuTLS, ...) report no peer; add theirs (gnutls_certificate_get_peers) when such a libcurl matters */
        if (ti->backend == CURLSSLBACKEND_OPENSSL && ossl_ready_peer()) ossl_peer(ti->internals, t);
        else TT_FIXME("HTTP: TLS peer certificates need libcurl on OpenSSL (backend %d)\n", (int)ti->backend);
        if (!t.certs.empty() && x->sh) share_chain(x->sh, t.certs);
    }
    if (r->check_revocation && ((ti && ti->internals) || (eff && !strncasecmp(eff, "https:", 6)))) {
        /* once per connection, as Windows asks in the handshake; its answer stays with the SSL (1: good) */
        const bool keeps = ti && ti->internals && ti->backend == CURLSSLBACKEND_OPENSSL && ossl.revocation >= 0;
        const uintptr_t known = keeps ? (uintptr_t)ossl.get_ex_data(ti->internals, ossl.revocation) : 0;
        const DWORD e = known ? known == 1 ? 0 : (DWORD)known : tt_tls_revocation(t.certs);
        if (keeps && !known) ossl.set_ex_data(ti->internals, ossl.revocation, (void *)(uintptr_t)(e ? e : 1));
        if (e && !(r->revocation_offline_ok && e == 0x80092013u /* CRYPT_E_REVOCATION_OFFLINE */)) {
            pthread_mutex_lock(&r->mu);
            r->err = e == 0x80092010u /* CRYPT_E_REVOKED */ ? TT_HTTP_CERT_REVOKED : TT_HTTP_CERT_REV_UNKNOWN;
            r->errtext = e == 0x80092010u ? "certificate revoked" : "revocation of the certificate unknown";
            pthread_mutex_unlock(&r->mu);
            return 1 /* CURL_PREREQFUNC_ABORT */;
        }
    }
    __atomic_store_n(&x->resolved, true, __ATOMIC_RELEASE);   /* reused connections skip on_opensocket */
    pthread_mutex_lock(&r->mu);
    r->conn_info = std::move(ci);
    r->tls = std::move(t);   /* per request sent: after a redirect, the final server's */
    r->sent = true;   /* connected; the request goes out now */
    if (x->full_in_mem) r->up_sent = r->upload_total;
    pthread_cond_broadcast(&r->cv);
    while (r->hold_send && !r->send_go && !r->cancel) pthread_cond_wait(&r->cv, &r->mu);
    bool cancel = r->cancel;
    uint64_t t0 = now_ms();
    r->last_data_ms = t0;   /* the stall timer starts when the request goes out, not during a slow callback */
    x->ul_ms = t0; x->ul_chk_ms = t0; x->resp_start_ms = t0;
    tcp_info ti0{};
    if (tcp_state(x, ti0)) x->acked = ti0.tcpi_bytes_acked;
    pthread_mutex_unlock(&r->mu);
    return cancel ? 1 /* CURL_PREREQFUNC_ABORT */ : 0 /* CURL_PREREQFUNC_OK */;
}
tt_http_err map_error(CURLcode c, tt_http_req *r)
{
    if (r->cancel) return TT_HTTP_CANCELLED;
    if (r->timed_out) return TT_HTTP_TIMEOUT;
    if ((c == CURLE_WRITE_ERROR || c == CURLE_ABORTED_BY_CALLBACK) && r->err == TT_HTTP_OK && r->cut_short) return TT_HTTP_OK;
    if ((c == CURLE_WRITE_ERROR || c == CURLE_ABORTED_BY_CALLBACK) && r->err != TT_HTTP_OK) return r->err;
    switch (c) {
    case CURLE_OK: return TT_HTTP_OK;
    case CURLE_UNSUPPORTED_PROTOCOL:
        if (!strncasecmp(r->url.c_str(), "http://", 7) || !strncasecmp(r->url.c_str(), "https://", 8) ||
            !strncasecmp(r->url.c_str(), "ws://", 5) || !strncasecmp(r->url.c_str(), "wss://", 6))
            return TT_HTTP_PROTOCOL;
        return TT_HTTP_SCHEME;
    case CURLE_URL_MALFORMAT: return TT_HTTP_URL;
    case CURLE_COULDNT_RESOLVE_PROXY: case CURLE_COULDNT_RESOLVE_HOST: return TT_HTTP_RESOLVE;
    case CURLE_COULDNT_CONNECT: return TT_HTTP_CONNECT;
    case CURLE_OPERATION_TIMEDOUT: return TT_HTTP_TIMEOUT;
    case CURLE_SSL_CONNECT_ERROR: case CURLE_SSL_ENGINE_NOTFOUND: case CURLE_SSL_CIPHER: return TT_HTTP_TLS;
    case CURLE_PEER_FAILED_VERIFICATION: case CURLE_SSL_CACERT_BADFILE: case CURLE_SSL_ISSUER_ERROR: case CURLE_SSL_CERTPROBLEM: return TT_HTTP_CERT;
    case CURLE_SEND_ERROR: case CURLE_RECV_ERROR: case CURLE_GOT_NOTHING: case CURLE_PARTIAL_FILE: return TT_HTTP_RESET;
    case CURLE_WEIRD_SERVER_REPLY: case CURLE_HTTP2: case CURLE_BAD_CONTENT_ENCODING: return TT_HTTP_PROTOCOL;
    case CURLE_TOO_MANY_REDIRECTS: return TT_HTTP_REDIRECT;
    case CURLE_ABORTED_BY_CALLBACK: return TT_HTTP_CANCELLED;
    default: return TT_HTTP_OTHER;
    }
}

/* Bounded pool of reset CURL easy handles for strictly verified, share-backed requests
 * (TLS sessions live in the CURLSH, connections in the share box's multi handles, cookies are cleared, so detaching
 * CURLOPT_SHARE before curl_easy_reset preserves strict per-session and verified/unverified isolation).
 * libcurl < 7.68 has no curl_multi_poll/wakeup, so perform() uses curl_easy_perform, which keeps the connection inside
 * the easy handle: those are never pooled. */
struct EasyPool {
    static constexpr size_t MAX_IDLE = 16;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::vector<CURL *> idle;
    CURL *take()
    {
        pthread_mutex_lock(&mu);
        CURL *h = nullptr;
        if (!idle.empty()) { h = idle.back(); idle.pop_back(); }
        pthread_mutex_unlock(&mu);
        return h ? h : cu.easy_init();
    }
    void put(CURL *h, bool reusable)
    {
        if (!h) return;
        if (!reusable || !cu.easy_reset || cu_version < 0x074400) { cu.easy_cleanup(h); return; }
        cu.easy_setopt(h, CURLOPT_SHARE, nullptr);
        cu.easy_reset(h);
        cu.easy_setopt(h, CURLOPT_COOKIELIST, "ALL");
        pthread_mutex_lock(&mu);
        if (idle.size() < MAX_IDLE && tt::try_vec_grow(idle, idle.size() + 1u)) { idle.push_back(h); h = nullptr; }
        pthread_mutex_unlock(&mu);
        if (h) cu.easy_cleanup(h);
    }
    void flush()
    {
        std::vector<CURL *> drop;
        pthread_mutex_lock(&mu);
        drop.swap(idle);
        pthread_mutex_unlock(&mu);
        for (CURL *h : drop) cu.easy_cleanup(h);
    }
};
EasyPool &easy_pool() { return HttpLazy<EasyPool>::get(); }

/* Must run on a Windows thread (tt_http_start): refreshes libcurl's OpenSSL root/disallowed snapshot
 * whenever crypt32's TLS trust generation advances. Returns the effective TLS trust generation. */
unsigned ossl_sync_trust()
{
    unsigned raw = tt_tls_trust_generation();
    if (!ossl_ready()) {
        /* another TLS library: it cannot be told what Windows disallows, so the transfer needs to know whether there is anything */
        static std::atomic<unsigned> seen{ ~0u };
        if (seen.load(std::memory_order_acquire) != raw) {
            tt::SysvScopedLock lk(ossl_trust_mu);
            if (seen.load(std::memory_order_relaxed) != raw) {
                std::vector<std::string> roots, disallowed;
                tt_tls_get_trust_ders(roots, disallowed);
                ossl_trust_has_disallowed.store(!disallowed.empty(), std::memory_order_release);
                seen.store(raw, std::memory_order_release);
            }
        }
        return raw;
    }
    if (ossl_trust_raw_gen.load(std::memory_order_acquire) == raw) {
        unsigned eff = ossl_trust_eff_gen.load(std::memory_order_acquire);
        if (eff) return eff;
    }
    std::vector<std::string> root_ders, dis_ders;
    unsigned eff = tt_tls_get_trust_ders(root_ders, dis_ders);
    if (ossl_trust_eff_gen.load(std::memory_order_acquire) == eff) {
        ossl_trust_raw_gen.store(raw, std::memory_order_release);
        return eff;
    }
    OsslTrust *t = new (std::nothrow) OsslTrust;
    if (!t) return ossl_trust_eff_gen.load(std::memory_order_acquire);
    t->gen = eff;
    t->roots.reserve(root_ders.size());
    for (const std::string &der : root_ders) {
        const unsigned char *p = (const unsigned char *)der.data();
        void *x = ossl.d2i_x509(nullptr, &p, (long)der.size());
        if (!x) continue;
        /* Pre-populate extension cache while single-threaded (OpenSSL 1.1.1 fills it lazily unlocked). */
        if (ossl.check_purpose) ossl.check_purpose(x, -1, 0);
        t->roots.push_back(x);
    }
    /* Parse Disallowed certs as explicitly rejected trust anchors (X509_add1_reject_object) so
     * omitted root CAs (RFC 8446 §4.4.2) still resolve to X509_V_ERR_CERT_REJECTED and cannot be
     * bypassed by SECURITY_FLAG_IGNORE_UNKNOWN_CA. */
    void *any_eku = (ossl.add1_reject && ossl.obj_txt2obj) ? ossl.obj_txt2obj("2.5.29.37.0", 1) : nullptr;
    void *srv_eku = (ossl.add1_reject && ossl.obj_txt2obj) ? ossl.obj_txt2obj("1.3.6.1.5.5.7.3.1", 1) : nullptr;
    t->rejected_roots.reserve(dis_ders.size());
    for (const std::string &der : dis_ders) {
        if (ossl.add1_reject && (any_eku || srv_eku)) {
            const unsigned char *p = (const unsigned char *)der.data();
            void *x = ossl.d2i_x509(nullptr, &p, (long)der.size());
            if (x) {
                if (any_eku) ossl.add1_reject(x, any_eku);
                if (srv_eku) ossl.add1_reject(x, srv_eku);
                if (ossl.check_purpose) ossl.check_purpose(x, -1, 0);
                t->rejected_roots.push_back(x);
            }
        }
        t->disallowed.insert(der);
    }
    if (ossl.obj_free) {
        if (any_eku) ossl.obj_free(any_eku);
        if (srv_eku) ossl.obj_free(srv_eku);
    }
    if (ossl.err_clear_error) ossl.err_clear_error();
    OsslTrust *old = nullptr;
    bool swapped = false;
    pthread_mutex_lock(&ossl_trust_mu);
    if (!ossl_trust_cur || (int32_t)(eff - ossl_trust_cur->gen) > 0) {
        old = ossl_trust_cur;
        ossl_trust_cur = t;
        ossl_trust_has_disallowed.store(!t->disallowed.empty(), std::memory_order_release);
        ossl_trust_eff_gen.store(eff, std::memory_order_release);
        t = nullptr;
        swapped = true;
    }
    ossl_trust_raw_gen.store(raw, std::memory_order_release);
    unsigned out_gen = ossl_trust_cur ? ossl_trust_cur->gen : eff;
    pthread_mutex_unlock(&ossl_trust_mu);
    if (t) ossl_trust_release(t);
    if (old) ossl_trust_release(old);
    if (swapped) easy_pool().flush();
    return out_gen;
}

/* the transfer on its own multi handle, which tt_http_cancel wakes (curl_multi_wakeup); with b, one of the box's idle
 * multis, given back before the request is marked done if it kept the connection. A WebSocket upgrade uses its own
 * dedicated multi handle so cancel wakes immediately; on 101 that multi handle is handed out via *ws_multi_out so the
 * upgraded connection stays alive until tt_ws_free / ~tt_http_req. */
CURLcode perform(tt_http_req *r, CURL *h, tt_http_share_box *b, xfer *x, CURLM **ws_multi_out)
{
    if (ws_multi_out) *ws_multi_out = nullptr;
    size_t sch = r->url.find("://");
    std::string origin = r->url.substr(0, sch == std::string::npos ? sch : r->url.find_first_of("/?#", sch + 3));
    bool slotted = r->max_conns > 0 && !origin.empty();
    if (slotted) {
        long wait_ms = (r->connect_ms > 0 && r->total_ms > 0) ? std::min(r->connect_ms, r->total_ms)
                     : (r->connect_ms > 0 ? r->connect_ms : r->total_ms);
        int aq = host_slots().acquire(origin, r->max_conns, r, wait_ms);
        if (aq <= 0) return aq < 0 ? CURLE_OPERATION_TIMEDOUT : CURLE_ABORTED_BY_CALLBACK;
    }
    x->start_ms = now_ms();
    x->resp_hdr_ms = resp_tmo().get(r);
    CURLM *m = nullptr;
    if (cu.multi_init) m = (!r->websocket && b) ? box_take_multi(b, origin) : multi_new();
    if (m && cu.multi_add_handle(m, h) != CURLM_OK) { cu.multi_cleanup(m); m = nullptr; }
    if (!m) {
        CURLcode ec = cu.easy_perform(h);
        if (slotted) host_slots().release(origin);
        return ec;
    }
    pthread_mutex_lock(&r->mu);
    r->multi = m;
    pthread_mutex_unlock(&r->mu);
    CURLcode c = CURLE_FAILED_INIT;
    for (;;) {
        int running = 0, left = 0;
        if (cu.multi_perform(m, &running) != CURLM_OK) break;
        if (CURLMsg *msg = cu.multi_info_read(m, &left); msg && msg->msg == CURLMSG_DONE) { c = msg->data.result; break; }
        if (!running) break;
        uint64_t now = now_ms();
        pthread_mutex_lock(&r->mu);
        bool cancel = r->cancel;
        bool timed_out = check_timeouts(x, now);
        bool resume = r->paused && r->body.size() - r->body_pos < BODY_MAX / 2;
        if (resume) { r->paused = false; r->last_data_ms = now; }
        pthread_mutex_unlock(&r->mu);
        if (cancel) { c = CURLE_ABORTED_BY_CALLBACK; break; }   /* removing it unfinished closes its own connection only */
        if (timed_out) { c = CURLE_OPERATION_TIMEDOUT; break; }
        if (resume) { cu.easy_pause(h, CURLPAUSE_CONT); continue; }
        int poll_ms = 1000;
        auto cap_ms = [&](long lim) { if (lim > 0) poll_ms = std::min(poll_ms, std::max(50, (int)std::min(lim / 4, 1000L))); };
        if (!__atomic_load_n(&x->resolved, __ATOMIC_ACQUIRE) && r->resolve_ms > 0) {
            int64_t rem = (int64_t)r->resolve_ms - (int64_t)(now - x->start_ms);
            poll_ms = rem <= 0 ? 1 : (int)std::min<int64_t>(poll_ms, rem);
        }
        cap_ms(r->send_ms); cap_ms(r->data_send_ms); cap_ms(r->recv_ms); cap_ms(r->data_recv_ms); cap_ms(x->resp_hdr_ms);
        if (cu.multi_poll(m, nullptr, 0, poll_ms, nullptr) != CURLM_OK) break;
    }
    pthread_mutex_lock(&r->mu);
    r->multi = nullptr;
    bool keep_ws = r->websocket && c == CURLE_OK && r->status == 101 && !r->cancel;
    pthread_mutex_unlock(&r->mu);
    if (keep_ws && ws_multi_out) {
        *ws_multi_out = m;
        if (slotted) host_slots().release(origin);
        return c;
    }
    curl_socket_t s = CURL_SOCKET_BAD;   /* stays bad when the connection was closed: nothing to keep */
    bool kept = !r->websocket && b && c == CURLE_OK && cu.easy_getinfo(h, CURLINFO_ACTIVESOCKET, &s) == CURLE_OK && s != CURL_SOCKET_BAD;
    cu.multi_remove_handle(m, h);
    if (kept) box_put_multi(b, origin, m);
    else cu.multi_cleanup(m);
    if (slotted) host_slots().release(origin);
    return c;
}
/* WINHTTP_AUTH_SCHEME_* -> CURLAUTH_*: only the scheme the app chose, never a downgrade to Basic; 0: any (WinINet) */
long curl_auth(unsigned s)
{
    s &= 0x1Fu;
    /* any but Negotiate: libcurl would prefer it and take the host's Kerberos ticket, never this name and password, so that they were
     * lost where Basic or NTLM is offered beside it. shortcut: Windows does NTLM inside Negotiate; when Titania's secur32 does it here */
    if (!s) return (long)(CURLAUTH_ANY & ~CURLAUTH_NEGOTIATE);
    return (long)(((s & 1) ? CURLAUTH_BASIC : 0) | ((s & 2) ? CURLAUTH_NTLM : 0) | ((s & 8) ? CURLAUTH_DIGEST : 0) |
                  ((s & 0x10) ? CURLAUTH_NEGOTIATE : 0));   /* Passport alone: CURLAUTH_NONE, nothing is sent */
}
struct XferJob {
    tt_http_req *r = nullptr;
    tt_http_share *sh = nullptr;
    tt_http_share_box *box = nullptr;
    CURL *h = nullptr;
    curl_slist *hl = nullptr;
    unsigned trust_gen = 0;
    bool strict_shared = false;
    bool poolable = false;
    tt_http_err early_err = TT_HTTP_OK;
    const char *early_text = nullptr;
    char errbuf[CURL_ERROR_SIZE] = "";
    OsslCtxParm ossl_parm{ 0, nullptr };
    tt::TryBuf post_buf;
    xfer x{ nullptr, nullptr, nullptr };
};
/* Prepares an easy handle and job state for r (shared by dedicated XferPool and multiplexed MultiMux).
 * Returns false if r was already finished (cancelled or curl_easy_init failed). */
bool xfer_prepare(tt_http_req *r, tt_http_share_box *fixed_box, XferJob &job)
{
    job.r = r;
    pthread_mutex_lock(&r->mu);
    tt_http_share *sh = r->xfer_share;
    unsigned trust_gen = r->trust_gen;
    bool has_client_cert = !r->client_cert_der.empty() && !r->client_key_der.empty();
    r->xfer_share = nullptr;
    if (r->cancel) {
        r->err = TT_HTTP_CANCELLED;
        r->headers_done = true; r->done = true; r->sent = true;
        pthread_cond_broadcast(&r->cv);
        pthread_mutex_unlock(&r->mu);
        box_unref(fixed_box);
        share_unref(sh);
        pthread_mutex_lock(&r->mu);
        r->joined = true;
        pthread_cond_broadcast(&r->cv);
        pthread_mutex_unlock(&r->mu);
        return false;
    }
    pthread_mutex_unlock(&r->mu);

    bool has_app_ck_hdr = false;
    for (auto &kv : r->headers) if (ieq(kv.first, "Cookie")) { has_app_ck_hdr = true; break; }
    bool lax = !r->verify || r->ignore_cert || has_client_cert;
    bool manual_ck = has_app_ck_hdr && r->cookies && sh;
    tt_http_share_box *box = fixed_box ? fixed_box : (sh ? share_box_for(sh, trust_gen) : nullptr);
    bool strict_shared = !lax && box && box->sh;
    bool poolable = strict_shared && r->cookies && !r->websocket && !manual_ck;
    CURL *h = poolable ? easy_pool().take() : cu.easy_init();
    if (!h) {
        pthread_mutex_lock(&r->mu);
        r->err = TT_HTTP_OTHER; r->errtext = "curl_easy_init failed";
        r->headers_done = true; r->done = true; r->sent = true;
        pthread_cond_broadcast(&r->cv);
        pthread_mutex_unlock(&r->mu);
        box_unref(box);
        share_unref(sh);
        pthread_mutex_lock(&r->mu);
        r->joined = true;
        pthread_cond_broadcast(&r->cv);
        pthread_mutex_unlock(&r->mu);
        return false;
    }
    job.sh = sh;
    job.box = box;
    job.h = h;
    job.trust_gen = trust_gen;
    job.strict_shared = strict_shared;
    job.poolable = poolable;
    job.x.r = r; job.x.h = h; job.x.sh = sh;
    xfer &x = job.x;
    unsigned dmask = r->decompress_mask ? r->decompress_mask : (r->decompress ? (TT_HTTP_DECOMP_GZIP | TT_HTTP_DECOMP_DEFLATE) : 0u);
    x.decomp_mask = dmask;
    x.seen_https = !strncasecmp(r->url.c_str(), "https:", 6);
    x.jar_enabled = r->cookies && !manual_ck;
    curl_slist *hl = nullptr;
    bool has_ua = false, has_ct = false, app_ck = false;
    std::string ae_val;
    bool use_prereq_ck = (x.jar_enabled || manual_ck) && sh && cu_version >= 0x075000;
    std::string lc = (x.jar_enabled && sh && !use_prereq_ck) ? long_cookies_for(sh, r->url.c_str()) : std::string();
    std::string manual_app_ck;
    for (auto &kv : r->headers) {
        if (r->chunked_upload && ieq(kv.first, "Content-Length")) continue;
        if (dmask && r->decompress_inject_ae && ieq(kv.first, "Accept-Encoding")) {
            std::string_view tv = trim_view(kv.second);
            if (!tv.empty()) {
                if (!ae_val.empty()) ae_val += ", ";
                ae_val.append(tv.data(), tv.size());
            }
            continue;
        }
        if (ieq(kv.first, "Cookie")) {
            if (use_prereq_ck) {
                x.has_app_ck = true;
                if (!kv.second.empty()) {
                    if (!x.app_ck_val.empty()) x.app_ck_val += "; ";
                    x.app_ck_val += kv.second;
                }
                continue;
            }
            if (manual_ck) {
                if (!kv.second.empty()) {
                    if (!manual_app_ck.empty()) manual_app_ck += "; ";
                    manual_app_ck += kv.second;
                }
                continue;
            }
            if (!app_ck) {
                app_ck = true;
                std::string line = (kv.second.empty() && lc.empty()) ? "Cookie;" :
                    "Cookie: " + (lc.empty() ? kv.second : kv.second.empty() ? lc : kv.second + "; " + lc);
                hl = cu.slist_append(hl, line.c_str());
                continue;
            }
        }
        std::string line = kv.first + ":" + (kv.second.empty() ? ";" : " " + kv.second);   /* "Name;" sends an empty value */
        if (kv.second.empty()) line = kv.first + ";";
        hl = cu.slist_append(hl, line.c_str());
        if (ieq(kv.first, "User-Agent")) has_ua = true;
        if (ieq(kv.first, "Content-Type")) has_ct = true;
    }
    if (use_prereq_ck) {
        x.prereq_ck = true;
    } else if (manual_ck) {
        std::string jar_ck = get_cookies_impl(sh, r->url.c_str(), true, nullptr, true);
        std::string combined = manual_app_ck;
        if (!jar_ck.empty()) combined = combined.empty() ? jar_ck : combined + "; " + jar_ck;
        hl = cu.slist_append(hl, (combined.empty() ? "Cookie;" : "Cookie: " + combined).c_str());
    } else if (x.jar_enabled && sh && !app_ck && !lc.empty()) {
        hl = cu.slist_append(hl, ("Cookie: " + lc).c_str());
    }
    if (dmask && r->decompress_inject_ae) {
        if ((dmask & TT_HTTP_DECOMP_GZIP) && !ae_has_token(ae_val, "gzip", false) && !ae_has_token(ae_val, "x-gzip", false)) {
            if (!ae_val.empty()) ae_val += ", ";
            ae_val += "gzip";
        }
        if ((dmask & TT_HTTP_DECOMP_DEFLATE) && !ae_has_token(ae_val, "deflate", false)) {
            if (!ae_val.empty()) ae_val += ", ";
            ae_val += "deflate";
        }
        if (!ae_val.empty()) hl = cu.slist_append(hl, ("Accept-Encoding: " + ae_val).c_str());
    }
    if (!has_ct) hl = cu.slist_append(hl, "Content-Type:");   /* suppress libcurl's default form-urlencoded on POST/PUT/PATCH */
    job.hl = x.hl = hl = cu.slist_append(hl, "Expect:");   /* no 100-continue round trip */
    std::string url = r->url, req_target;
    if (r->websocket) {   /* libcurl does the upgrade handshake (key, accept check) and leaves the connection to us */
        if (!strncasecmp(url.c_str(), "http", 4)) url = "ws" + url.substr(4);
        cu.easy_setopt(h, CURLOPT_CONNECT_ONLY, 2L);
        cu.easy_setopt(h, CURLOPT_FRESH_CONNECT, 1L);
    } else {
        size_t sch = url.find("://");
        size_t ppos = sch != std::string::npos ? url.find('/', sch + 3) : std::string::npos;
        if (ppos != std::string::npos) {
            bool raw_ctl = false;
            for (size_t i = ppos; i < url.size(); i++) {
                unsigned char c = (unsigned char)url[i];
                if (c < 0x20 || c == 0x7F) { raw_ctl = true; break; }
            }
            if (raw_ctl) {
                req_target = url.substr(ppos);
                url = url.substr(0, ppos) + "/";
            }
        }
    }
    cu.easy_setopt(h, CURLOPT_URL, url.c_str());
    if (!req_target.empty()) cu.easy_setopt(h, CURLOPT_REQUEST_TARGET, req_target.c_str());
    cu.easy_setopt(h, CURLOPT_ERRORBUFFER, job.errbuf);
    cu.easy_setopt(h, CURLOPT_NOSIGNAL, 1L);
    if (cu_version >= 0x075700) cu.easy_setopt(h, CURLOPT_QUICK_EXIT, 1L);   /* see multi_new */
    DWORD proto_flags = http_proto().get_enabled(r);
    http_proto().set_used(r, 0u);
    cu.easy_setopt(h, CURLOPT_HTTP_VERSION,
                   (!r->websocket && (proto_flags & 0x1u)) ? (long)CURL_HTTP_VERSION_2TLS : (long)CURL_HTTP_VERSION_1_1);
    cu.easy_setopt(h, CURLOPT_HTTPHEADER, hl);
    cu.easy_setopt(h, CURLOPT_SUPPRESS_CONNECT_HEADERS, 1L);
    cu.easy_setopt(h, CURLOPT_HEADERFUNCTION, on_header); cu.easy_setopt(h, CURLOPT_HEADERDATA, &x);
    cu.easy_setopt(h, CURLOPT_WRITEFUNCTION, on_body); cu.easy_setopt(h, CURLOPT_WRITEDATA, &x);
    cu.easy_setopt(h, CURLOPT_NOPROGRESS, 0L);
    cu.easy_setopt(h, CURLOPT_XFERINFOFUNCTION, on_progress); cu.easy_setopt(h, CURLOPT_XFERINFODATA, &x);
    cu.easy_setopt(h, CURLOPT_OPENSOCKETFUNCTION, on_opensocket); cu.easy_setopt(h, CURLOPT_OPENSOCKETDATA, &x);
    bool prereq_ok = cu_version >= 0x075000 &&
                     cu.easy_setopt(h, CURLOPT_PREREQFUNCTION, on_prereq) == CURLE_OK &&
                     cu.easy_setopt(h, CURLOPT_PREREQDATA, &x) == CURLE_OK;
    if (!prereq_ok && r->check_revocation &&
        (!strncasecmp(url.c_str(), "https:", 6) || !strncasecmp(url.c_str(), "wss:", 4) || r->follow)) {
        job.early_err = TT_HTTP_CERT_REV_UNKNOWN;
        job.early_text = "revocation check unavailable (libcurl PREREQFUNCTION missing)";
    }
    if (!has_ua && !r->agent.empty()) cu.easy_setopt(h, CURLOPT_USERAGENT, r->agent.c_str());
    cu.easy_setopt(h, CURLOPT_FOLLOWLOCATION, r->follow ? 1L : 0L);
    cu.easy_setopt(h, CURLOPT_MAXREDIRS, r->max_redirects >= 0 ? r->max_redirects : 30L);
    if (const DWORD sp = r->secure_protocols)
        cu.easy_setopt(h, CURLOPT_SSLVERSION, (long)(sp & 0x0800u ? CURL_SSLVERSION_TLSv1_2 : CURL_SSLVERSION_TLSv1_3) |
                                              (long)(sp & 0x2000u ? CURL_SSLVERSION_MAX_TLSv1_3 : CURL_SSLVERSION_MAX_TLSv1_2));
    cu.easy_setopt(h, CURLOPT_POSTREDIR, 0L);
    cu.easy_setopt(h, CURLOPT_REDIR_PROTOCOLS_STR, "http,https");
    if (job.early_err == TT_HTTP_OK && r->verify && !ossl_ready() &&
        ossl_trust_has_disallowed.load(std::memory_order_acquire)) {
        const char *allow = r->websocket ? "http,ws" : "http";
        if (cu.easy_setopt(h, CURLOPT_PROTOCOLS_STR, allow) != CURLE_OK ||
            cu.easy_setopt(h, CURLOPT_REDIR_PROTOCOLS_STR, "http") != CURLE_OK) {
            job.early_err = TT_HTTP_CERT;
            job.early_text = "disallowed certificate enforcement unavailable";
        }
    }
    if (!r->verify) { cu.easy_setopt(h, CURLOPT_SSL_VERIFYPEER, 0L); cu.easy_setopt(h, CURLOPT_SSL_VERIFYHOST, 0L); }
    else if (r->ignore_cert & TT_CERT_IGNORE_CN) cu.easy_setopt(h, CURLOPT_SSL_VERIFYHOST, 0L);
    job.ossl_parm = { r->ignore_cert & (TT_CERT_IGNORE_UNKNOWN_CA | TT_CERT_IGNORE_DATE | TT_CERT_IGNORE_WRONG_USAGE), r };
    if (r->verify || has_client_cert) {
        if (ossl_ready()) {
            cu.easy_setopt(h, CURLOPT_SSL_CTX_FUNCTION, ossl_ctx_fn);
            cu.easy_setopt(h, CURLOPT_SSL_CTX_DATA, &job.ossl_parm);
        } else if (has_client_cert && job.early_err == TT_HTTP_OK) {
            job.early_err = TT_HTTP_CERT;
            job.early_text = "client certificate requires libcurl on OpenSSL";
        }
    }
    cu.easy_setopt(h, CURLOPT_CONNECTTIMEOUT_MS, r->connect_ms > 0 ? r->connect_ms : 0L);
    if (r->total_ms > 0) cu.easy_setopt(h, CURLOPT_TIMEOUT_MS, r->total_ms);
    if (r->proxy == "-") cu.easy_setopt(h, CURLOPT_PROXY, "");
    else if (!r->proxy.empty()) cu.easy_setopt(h, CURLOPT_PROXY, r->proxy.c_str());
    if (!r->noproxy.empty()) cu.easy_setopt(h, CURLOPT_NOPROXY, r->noproxy.c_str());
    if (!r->user.empty() || !r->pass.empty()) {
        if (cu.easy_setopt(h, CURLOPT_HTTPAUTH, curl_auth(r->auth)) == CURLE_OK) {
            cu.easy_setopt(h, CURLOPT_USERNAME, r->user.c_str()); cu.easy_setopt(h, CURLOPT_PASSWORD, r->pass.c_str());
        } else TT_TRACE("HTTP: libcurl lacks auth scheme 0x%x, credentials not sent\n", r->auth);
    }
    if (!r->proxy_user.empty() || !r->proxy_pass.empty()) {
        if (cu.easy_setopt(h, CURLOPT_PROXYAUTH, curl_auth(r->proxy_auth)) == CURLE_OK) {
            cu.easy_setopt(h, CURLOPT_PROXYUSERNAME, r->proxy_user.c_str()); cu.easy_setopt(h, CURLOPT_PROXYPASSWORD, r->proxy_pass.c_str());
        } else TT_TRACE("HTTP: libcurl lacks proxy auth scheme 0x%x, credentials not sent\n", r->proxy_auth);
    }
    if (box && box->sh) cu.easy_setopt(h, CURLOPT_SHARE, box->sh);
    if (lax) {
        cu.easy_setopt(h, CURLOPT_FRESH_CONNECT, 1L);
        if (!r->websocket) cu.easy_setopt(h, CURLOPT_FORBID_REUSE, 1L);
        cu.easy_setopt(h, CURLOPT_SSL_SESSIONID_CACHE, 0L);
    }
    if (x.jar_enabled && !use_prereq_ck) {
        cu.easy_setopt(h, CURLOPT_COOKIEFILE, "");
        if (sh) jar_load(&x);
    }
    const std::string &m = r->method;
    if (m == "HEAD") cu.easy_setopt(h, CURLOPT_NOBODY, 1L);
    else if (r->chunked_upload || r->upload_total || m == "POST" || m == "PUT" || m == "PATCH") {
        pthread_mutex_lock(&r->mu);
        bool full_in_mem = !r->chunked_upload && r->upload_total > 0 && r->up_pos == 0 && r->up.size() == r->upload_total;
        if (full_in_mem) {
            job.post_buf = std::move(r->up);
            x.full_in_mem = true;
            if (cu_version < 0x075000) r->up_sent = r->upload_total;
        }
        pthread_mutex_unlock(&r->mu);
        cu.easy_setopt(h, CURLOPT_POST, 1L);
        if (!r->chunked_upload) cu.easy_setopt(h, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)r->upload_total);
        if (full_in_mem) {
            cu.easy_setopt(h, CURLOPT_POSTFIELDS, job.post_buf.data());
        } else {
            cu.easy_setopt(h, CURLOPT_READFUNCTION, on_upload); cu.easy_setopt(h, CURLOPT_READDATA, &x);
            cu.easy_setopt(h, CURLOPT_SEEKFUNCTION, on_seek); cu.easy_setopt(h, CURLOPT_SEEKDATA, &x);
        }
        if (m != "POST") cu.easy_setopt(h, CURLOPT_CUSTOMREQUEST, m.c_str());
    } else if (m != "GET") cu.easy_setopt(h, CURLOPT_CUSTOMREQUEST, m.c_str());
    return true;
}
void xfer_finish(XferJob &job, CURLcode c, CURLM *ws_m)
{
    tt_http_req *r = job.r;
    CURL *h = job.h;
    curl_slist *hl = job.hl;
    xfer &x = job.x;
    if (x.hop_hl) cu.easy_setopt(h, CURLOPT_HTTPHEADER, hl);
    cu.slist_free_all(x.hop_hl);
    char *eff = nullptr;
    if (job.early_err == TT_HTTP_OK) {
        cu.easy_getinfo(h, CURLINFO_EFFECTIVE_URL, &eff);
        long hv = 0;
        cu.easy_getinfo(h, CURLINFO_HTTP_VERSION, &hv);
        if (hv == CURL_HTTP_VERSION_2_0) http_proto().set_used(r, 0x1u);
    }
    pthread_mutex_lock(&r->mu);
    if (eff) r->effective_url = eff;
    if (r->auth_wait) { r->auth_wait = false; r->headers_done = true; }   /* a final 401/407 without a body */
    if (job.early_err != TT_HTTP_OK) {
        r->err = job.early_err;
        r->errtext = job.early_text;
        r->headers_done = true;
    } else {
        r->err = map_error(c, r);
        if (r->websocket && r->err != TT_HTTP_OK && r->status && r->status != 101 && r->headers_done) r->err = TT_HTTP_OK;
        if (r->err != TT_HTTP_OK) r->errtext = job.errbuf[0] ? job.errbuf : cu.easy_strerror(c);
        if (c == CURLE_OK && r->err == TT_HTTP_OK && x.decomp_mode && x.zs_any_in && !x.zs_done && !x.zs_member_end) {
            r->err = TT_HTTP_PROTOCOL;
            r->errtext = "truncated compressed response";
        }
        if (r->err == TT_HTTP_OK && !r->headers_done) { r->headers_done = true; }
    }
    const bool is_ws = r->websocket;
    const bool keep = is_ws && r->err == TT_HTTP_OK && r->status == 101;
    tt_http_err tr_err = TT_HTTP_OK;
    long tr_status = 0;
    uint64_t tr_received = 0;
    std::string tr_method, tr_url, tr_errtext;
    const bool do_trace = __builtin_expect(tt_debug != 0, 0);
    if (do_trace) {
        tr_err = r->err;
        tr_status = r->status;
        tr_received = r->received;
        tr_method = r->method;
        tr_url = r->url;
        tr_errtext = r->errtext;
    }
    if (keep) {
        r->ws_curl = h; r->ws_hdrs = hl; r->ws_multi = ws_m; r->ws_share = job.sh; r->ws_box = job.box;
        r->joined = true;
    }
    r->done = true; r->sent = true;
    pthread_cond_broadcast(&r->cv);
    pthread_mutex_unlock(&r->mu);
    if (do_trace) {
        if (tr_err != TT_HTTP_OK && tr_err != TT_HTTP_CANCELLED) TT_TRACE("HTTP %s %s: %s\n", tr_method.c_str(), tr_url.c_str(), tr_errtext.c_str());
        else TT_TRACE("HTTP %s %s -> %ld (%llu bytes)\n", tr_method.c_str(), tr_url.c_str(), tr_status, (unsigned long long)tr_received);
    }
    if (keep) return;
    if (is_ws) {
        ws_curl_cleanup(h, ws_m);
    } else {
        unsigned cur_eff = ossl_trust_eff_gen.load(std::memory_order_acquire);
        bool reusable = (c == CURLE_OK) && job.poolable && (!cur_eff || job.trust_gen == cur_eff);
        easy_pool().put(h, reusable);
    }
    cu.slist_free_all(hl);
    box_unref(job.box);
    share_unref(job.sh);
    pthread_mutex_lock(&r->mu);
    r->joined = true;
    pthread_cond_broadcast(&r->cv);
    pthread_mutex_unlock(&r->mu);
}
void transfer_one(tt_http_req *r)
{
    XferJob job;
    if (!xfer_prepare(r, nullptr, job)) return;
    CURLM *ws_m = nullptr;
    CURLcode c = job.early_err != TT_HTTP_OK ? CURLE_ABORTED_BY_CALLBACK : perform(r, job.h, job.strict_shared ? job.box : nullptr, &job.x, &ws_m);
    xfer_finish(job, c, ws_m);
}
/* Shared per-box CURLM event-loop thread: multiplexes concurrent non-blocking HTTP/HTTPS transfers
 * onto one CURLM* (enabling HTTP/2 connection multiplexing and avoiding 1 thread + 1 CURLM per request). */
void *mux_worker(void *arg)
{
    tt_http_share_box *box = (tt_http_share_box *)arg;
    CURLM *m = box->mux_m;
    std::unordered_map<CURL *, XferJob *> active;
    uint64_t idle_since = 0;
    constexpr uint64_t MUX_IDLE_MS = 30000;
    for (;;) {
        std::vector<tt_http_req *> incoming;
        {
            tt::SysvScopedLock lk(box->mux_mu);
            if (!box->mux_q.empty()) incoming.swap(box->mux_q);
            else if (active.empty()) {
                if (box->mux_stop) {
                    box->mux_running = false;
                    break;
                }
                uint64_t now = now_ms();
                if (!idle_since) idle_since = now ? now : 1;
                else if (now - idle_since >= MUX_IDLE_MS) {
                    box->mux_running = false;
                    break;
                }
            }
        }
        if (!incoming.empty()) idle_since = 0;
        for (tt_http_req *r : incoming) {
            XferJob *job = new (std::nothrow) XferJob();
            if (!job) {
                pthread_mutex_lock(&r->mu);
                tt_http_share *sh = r->xfer_share;
                r->xfer_share = nullptr;
                r->err = TT_HTTP_OTHER; r->errtext = "out of memory";
                r->headers_done = true; r->done = true; r->sent = true; r->joined = true;
                pthread_cond_broadcast(&r->cv);
                pthread_mutex_unlock(&r->mu);
                share_unref(sh);
                continue;
            }
            box_ref(box);
            if (!xfer_prepare(r, box, *job)) { delete job; continue; }
            if (job->early_err != TT_HTTP_OK) {
                xfer_finish(*job, CURLE_ABORTED_BY_CALLBACK, nullptr);
                delete job;
                continue;
            }
            job->x.start_ms = now_ms();
            job->x.resp_hdr_ms = resp_tmo().get(r);
            pthread_mutex_lock(&r->mu);
            bool cancelled = r->cancel;
            if (!cancelled) r->multi = m;
            pthread_mutex_unlock(&r->mu);
            if (cancelled) {
                xfer_finish(*job, CURLE_ABORTED_BY_CALLBACK, nullptr);
                delete job;
                continue;
            }
            if (cu.multi_add_handle(m, job->h) != CURLM_OK) {
                pthread_mutex_lock(&r->mu);
                r->multi = nullptr;
                pthread_mutex_unlock(&r->mu);
                xfer_finish(*job, CURLE_FAILED_INIT, nullptr);
                delete job;
                continue;
            }
            active.emplace(job->h, job);
        }
        if (active.empty()) {
            cu.multi_poll(m, nullptr, 0, 1000, nullptr);
            continue;
        }
        idle_since = 0;
        int running = 0, left = 0;
        cu.multi_perform(m, &running);
        while (CURLMsg *msg = cu.multi_info_read(m, &left)) {
            if (msg->msg != CURLMSG_DONE) continue;
            auto it = active.find(msg->easy_handle);
            if (it == active.end()) continue;
            XferJob *job = it->second;
            CURLcode rc = msg->data.result;
            active.erase(it);
            pthread_mutex_lock(&job->r->mu);
            job->r->multi = nullptr;
            pthread_mutex_unlock(&job->r->mu);
            cu.multi_remove_handle(m, job->h);
            xfer_finish(*job, rc, nullptr);
            delete job;
        }
        if (active.empty()) continue;
        uint64_t now = now_ms();
        int poll_ms = 1000;
        bool need_perform = false;
        std::vector<std::pair<XferJob *, CURLcode>> to_abort;
        for (auto &kv : active) {
            XferJob *job = kv.second;
            tt_http_req *r = job->r;
            pthread_mutex_lock(&r->mu);
            bool cancel = r->cancel;
            bool timed_out = check_timeouts(&job->x, now);
            bool resume = !cancel && !timed_out && r->paused && r->body.size() - r->body_pos < BODY_MAX / 2;
            if (resume) { r->paused = false; r->last_data_ms = now; }
            pthread_mutex_unlock(&r->mu);
            if (cancel) { to_abort.emplace_back(job, CURLE_ABORTED_BY_CALLBACK); continue; }
            if (timed_out) { to_abort.emplace_back(job, CURLE_OPERATION_TIMEDOUT); continue; }
            if (resume) { cu.easy_pause(job->h, CURLPAUSE_CONT); need_perform = true; continue; }
            auto cap_ms = [&](long lim) { if (lim > 0) poll_ms = std::min(poll_ms, std::max(50, (int)std::min(lim / 4, 1000L))); };
            if (!__atomic_load_n(&job->x.resolved, __ATOMIC_ACQUIRE) && r->resolve_ms > 0) {
                int64_t rem = (int64_t)r->resolve_ms - (int64_t)(now - job->x.start_ms);
                poll_ms = rem <= 0 ? 1 : (int)std::min<int64_t>(poll_ms, rem);
            }
            cap_ms(r->send_ms); cap_ms(r->data_send_ms); cap_ms(r->recv_ms); cap_ms(r->data_recv_ms); cap_ms(job->x.resp_hdr_ms);
        }
        for (auto &ab : to_abort) {
            XferJob *job = ab.first;
            active.erase(job->h);
            pthread_mutex_lock(&job->r->mu);
            job->r->multi = nullptr;
            pthread_mutex_unlock(&job->r->mu);
            cu.multi_remove_handle(m, job->h);
            xfer_finish(*job, ab.second, nullptr);
            delete job;
        }
        if (need_perform || active.empty()) continue;
        cu.multi_poll(m, nullptr, 0, poll_ms, nullptr);
    }
    box_unref(box);
    return nullptr;
}
static bool xfer_pool_submit(tt_http_req *r);
bool mux_try_submit(tt_http_req *r)
{
    if (!cu_ready() || !cu.multi_init || !cu.multi_wakeup) return false;
    if (r->websocket || r->check_revocation || r->hold_send || r->chunked_upload ||
        r->decompress || r->decompress_mask || !r->verify || r->ignore_cert ||
        !r->client_cert_der.empty() || !r->client_key_der.empty() || r->max_conns > 0)
        return false;
    tt_http_share *sh = nullptr;
    unsigned trust_gen = 0;
    {
        tt::SysvScopedLock lk(r->mu);
        if (r->upload_total > 0 && !(r->up_pos == 0 && r->up.size() == r->upload_total))
            return false;
        sh = r->xfer_share;
        trust_gen = r->trust_gen;
    }
    if (!sh) return false;
    tt_http_share_box *box = share_box_for(sh, trust_gen);
    if (!box || !box->sh) { box_unref(box); return false; }
    bool spawn = false, queued = false;
    CURLM *wake_m = nullptr;
    {
        tt::SysvScopedLock lk(box->mux_mu);
        if (!box->mux_stop) {
            if (!box->mux_m) {
                box->mux_m = multi_new();
                if (box->mux_m && cu.multi_setopt)
                    cu.multi_setopt(box->mux_m, CURLMOPT_PIPELINING, (long)CURLPIPE_MULTIPLEX);
            }
            if (box->mux_m && tt::try_vec_grow(box->mux_q, box->mux_q.size() + 1u)) {
                box->mux_q.push_back(r);
                queued = true;
                if (!box->mux_running) {
                    box->mux_running = true;
                    box_ref(box);
                    spawn = true;
                } else {
                    wake_m = box->mux_m;
                }
            }
        }
    }
    if (!queued) {
        box_unref(box);
        return false;
    }
    if (spawn) {
        pthread_t th;
        pthread_attr_t a; pthread_attr_init(&a);
        pthread_attr_setstacksize(&a, 512 << 10);
        pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
        int e = pthread_create(&th, &a, mux_worker, box);
        pthread_attr_destroy(&a);
        if (e) {
            bool removed = false;
            std::vector<tt_http_req *> stranded;
            {
                tt::SysvScopedLock lk(box->mux_mu);
                box->mux_running = false;
                stranded.swap(box->mux_q);
            }
            box_unref(box);   /* worker's ref */
            box_unref(box);   /* caller's ref */
            for (tt_http_req *q : stranded) {
                if (q == r && !removed) { removed = true; continue; }
                if (!xfer_pool_submit(q)) {
                    pthread_mutex_lock(&q->mu);
                    tt_http_share *qsh = q->xfer_share;
                    q->xfer_share = nullptr;
                    q->err = TT_HTTP_OTHER; q->errtext = "worker thread start failed";
                    q->headers_done = true; q->done = true; q->sent = true; q->joined = true;
                    pthread_cond_broadcast(&q->cv);
                    pthread_mutex_unlock(&q->mu);
                    share_unref(qsh);
                }
            }
            return !removed;
        }
    } else if (wake_m) {
        cu.multi_wakeup(wake_m);
    }
    box_unref(box);
    return true;
}

template <typename T>
static inline bool http_dq_empty(const std::unique_ptr<std::deque<T>> &q) noexcept
{
    return !q || q->empty();
}
template <typename T>
static inline bool http_dq_push(std::unique_ptr<std::deque<T>> &q, T v)
{
    if (!q) {
        constexpr size_t init_b = sizeof(std::deque<T>) + (sizeof(T) > 512u ? sizeof(T) : 512u) + 32u * sizeof(void *);
        if (!tt::try_alloc_probe(init_b)) return false;
        q.reset(new (std::nothrow) std::deque<T>());
        if (!q) return false;
    }
    if (!tt::try_deque_push_ok(*q)) return false;
    q->push_back(std::move(v));
    return true;
}

/* Host transfer thread pool: avoids spawning/joining a 1 MiB pthread per HTTP request. */
struct XferPool {
    static constexpr int MAX_IDLE = 16;
    static constexpr int IDLE_SEC = 30;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    std::unique_ptr<std::deque<tt_http_req *>> q;
    int idle = 0, claimed = 0, total = 0;
};
XferPool &xfer_pool() { return HttpLazy<XferPool>::get(); }

void *xfer_worker(void *)
{
    XferPool &p = xfer_pool();
    for (;;) {
        tt_http_req *r = nullptr;
        pthread_mutex_lock(&p.mu);
        struct timespec ts{};
        bool have_ts = false;
        while (http_dq_empty(p.q)) {
            if (p.idle >= XferPool::MAX_IDLE) { p.total--; pthread_mutex_unlock(&p.mu); return nullptr; }
            if (!have_ts) {
                clock_gettime(CLOCK_MONOTONIC, &ts);
                ts.tv_sec += XferPool::IDLE_SEC;
                have_ts = true;
            }
            p.idle++;
            int rc = pthread_cond_clockwait(&p.cv, &p.mu, CLOCK_MONOTONIC, &ts);
            if (p.claimed > 0) p.claimed--; else p.idle--;
            if (rc == ETIMEDOUT && http_dq_empty(p.q)) { p.total--; pthread_mutex_unlock(&p.mu); return nullptr; }
        }
        r = p.q->front();
        p.q->pop_front();
        pthread_mutex_unlock(&p.mu);
        transfer_one(r);
    }
}

static bool xfer_pool_submit(tt_http_req *r)
{
    XferPool &p = xfer_pool();
    tt::NoStop ns;
    {
        tt::SysvScopedLock lk(p.mu);
        if (!http_dq_push(p.q, r)) return false;
        if (p.idle > 0) {
            p.idle--;
            p.claimed++;
            pthread_cond_signal(&p.cv);
            return true;
        }
        p.total++;
    }

    pthread_t th;
    pthread_attr_t a; pthread_attr_init(&a);
    pthread_attr_setstacksize(&a, 512 << 10);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    int e = pthread_create(&th, &a, xfer_worker, nullptr);
    pthread_attr_destroy(&a);
    if (!e) return true;

    tt::SysvScopedLock lk(p.mu);
    p.total--;
    if (!p.q) return true;
    auto it = std::find(p.q->begin(), p.q->end(), r);
    if (it == p.q->end()) return true;
    if (p.total > 0) {
        if (p.idle > 0) { p.idle--; p.claimed++; pthread_cond_signal(&p.cv); }
        return true;
    }
    p.q->erase(it);
    return false;
}
bool xfer_submit(tt_http_req *r)
{
    return mux_try_submit(r) || xfer_pool_submit(r);
}
} // namespace

/* ---- WebSocket connection & shared RFC 6455 framing ---- */
enum { WS_OP_CONT_ = 0, WS_OP_TEXT_ = 1, WS_OP_BINARY_ = 2, WS_OP_CLOSE_ = 8, WS_OP_PING_ = 9, WS_OP_PONG_ = 10 };
enum { WS_ST_OPEN_ = 0, WS_ST_SHUTDOWN_ = 1, WS_ST_CLOSED_ = 2 };
enum { WS_BT_BINARY_MSG_ = 0, WS_BT_BINARY_FRAG_ = 1, WS_BT_UTF8_MSG_ = 2, WS_BT_UTF8_FRAG_ = 3, WS_BT_CLOSE_ = 4 };
static constexpr DWORD WS_ERR_CONN_ = 12030u;
static constexpr DWORD WS_ERR_PROTO_ = 12152u;
static constexpr DWORD WS_ERR_INVAL_OP_ = 4317u;
static constexpr DWORD WS_ERR_INVAL_BUF_ = 1784u;

struct tt_ws_conn {
    CURL *h; curl_slist *hl; CURLM *multi = nullptr; tt_http_share *share = nullptr; tt_http_share_box *box = nullptr; int fd, wake;
    pthread_mutex_t io = PTHREAD_MUTEX_INITIALIZER;   /* libcurl calls, never held while waiting */
    std::atomic<bool> cancelled{ false };
    std::atomic<int> senders{ 0 };   /* that are about to take io */
    std::atomic<int> readers{ 0 };   /* what the socket has is for them: a sender that took it would leave them in poll */
    /* TLS on OpenSSL: its records pass through memory (owned by the SSL). With a socket below it, a full one leaves it with half
     * a record, and a read that then has to answer a KeyUpdate ends the connection; and one read goes on, with io held, for as
     * long as the server sends KeyUpdates. */
    void *in = nullptr, *out = nullptr;
    bool eof = false;
    /* RFC 6455 framing state (shared by WinHTTP and WinINet WebSocket APIs) */
    std::atomic<int> state{ WS_ST_OPEN_ };
    pthread_mutex_t send_mu = PTHREAD_MUTEX_INITIALIZER;   /* guards sending_/send_cancelled/send_frag; never held across blocking send */
    pthread_cond_t send_cv = PTHREAD_COND_INITIALIZER;
    tt_io_threads sending_;
    bool send_cancelled = false;
    int send_frag = 0;                                     /* 0 none, WS_OP_BINARY_ / WS_OP_TEXT_ */
    std::string rbuf; size_t rpos = 0;
    uint64_t frame_left = 0; bool frame_fin = true; int msg_op = 0; DWORD proto_err = 0;
    pthread_mutex_t close_mu = PTHREAD_MUTEX_INITIALIZER;
    std::atomic<bool> close_received{ false }; DWORD close_err = 0; USHORT close_status = 1005; std::string close_reason;
    std::atomic<bool> recv_pending{ false }, send_pending{ false };
};
static void ws_own_bios(tt_ws_conn *c, const std::string &proxy)
{
    char *ssl = nullptr;
    if (cu.easy_getinfo(c->h, CURLINFO_PRIVATE, &ssl) != CURLE_OK || !ssl || !(ossl_ready_peer(), ossl.bio)) return;
    if (cu_version >= 0x075800 && cu_version < 0x080c00) return;   /* these can hold bytes back between the socket and OpenSSL */
    long used = 1;   /* TLS to the proxy itself: another TLS is between this one and the socket */
    if ((cu.easy_getinfo(c->h, CURLINFO_USED_PROXY, &used) != CURLE_OK || used) && (proxy.empty() || !strncasecmp(proxy.c_str(), "https", 5))) return;
    void *in = ossl.bio_new(ossl.bio_s_mem()), *out = ossl.bio_new(ossl.bio_s_mem());
    if (in) ossl.set0_rbio(ssl, c->in = in);
    if (out) ossl.set0_wbio(ssl, c->out = out);
}
/* (io) the records written so far to the socket. 1: all are out, 0: it is full, -1: the connection is gone */
static int ws_flush(tt_ws_conn *c)
{
    char *p = nullptr;
    for (long n; c->out && (n = ossl.bio_ctrl(c->out, 3 /* BIO_CTRL_INFO */, 0, &p)) > 0;) {
        ssize_t sent = send(c->fd, p, (size_t)n, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (sent < 0 && errno == EINTR) continue;
        /* a server that only asks for answers and never reads them does not get more than 1 MB of memory */
        if (sent < 0) return (errno == EAGAIN || errno == EWOULDBLOCK) && n < 1 << 20 ? 0 : -1;
        char sink[2048];
        while (sent > 0) sent -= ossl.bio_read(c->out, sink, (int)std::min<ssize_t>(sent, (ssize_t)sizeof sink));
    }
    return 1;
}
/* (io) up to 2 KB from the socket to OpenSSL, which wants more. 1: call it again, 0: nothing there, -1: it has seen the end */
static int ws_pull(tt_ws_conn *c)
{
    char b[2048];
    if (!c->in || c->eof) return -c->eof;
    ssize_t n;
    do n = recv(c->fd, b, sizeof b, MSG_DONTWAIT); while (n < 0 && errno == EINTR);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
    if (n <= 0 || ossl.bio_write(c->in, b, (int)n) != (int)n) c->eof = true, ossl.bio_ctrl(c->in, 130 /* BIO_C_SET_BUF_MEM_EOF_RETURN */, 0, nullptr);
    return 1;
}
tt_ws_conn *tt_ws_take(tt_http_req *r)
{
    if (!tt_http_is_started(r)) return nullptr;
    {
        tt::SysvScopedLock lk(r->mu);
        while (!r->done && !tt_process_only_exiter()) tt_cond_wait_look(&r->cv, &r->mu);   /* the transfer thread ends right after the handshake */
    }
    tt_http_stop(r);
    pthread_mutex_lock(&r->mu);
    CURL *h = (CURL *)r->ws_curl; curl_slist *hl = (curl_slist *)r->ws_hdrs; CURLM *wm = (CURLM *)r->ws_multi; tt_http_share *sh = r->ws_share; tt_http_share_box *bx = r->ws_box;
    r->ws_curl = r->ws_hdrs = r->ws_multi = nullptr; r->ws_share = nullptr; r->ws_box = nullptr;
    pthread_mutex_unlock(&r->mu);
    if (!h) { if (wm) cu.multi_cleanup(wm); box_unref(bx); share_unref(sh); return nullptr; }
    curl_socket_t fd = CURL_SOCKET_BAD;
    if (cu.easy_getinfo(h, CURLINFO_ACTIVESOCKET, &fd) != CURLE_OK || fd == CURL_SOCKET_BAD) { ws_curl_cleanup(h, wm); cu.slist_free_all(hl); box_unref(bx); share_unref(sh); return nullptr; }
    tt_ws_conn *c = new (std::nothrow) tt_ws_conn;
    if (!c) { ws_curl_cleanup(h, wm); cu.slist_free_all(hl); box_unref(bx); share_unref(sh); return nullptr; }
    c->h = h; c->hl = hl; c->multi = wm; c->share = sh; c->box = bx; c->fd = fd; c->wake = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    ws_own_bios(c, r->proxy);
    return c;
}
static bool ws_wait(tt_ws_conn *c, short ev)
{
    pollfd p[2] = { { c->fd, ev, 0 }, { c->wake, POLLIN, 0 } };
    for (;;) {
        if (c->cancelled) return false;
        int r = poll(p, c->wake >= 0 ? 2 : 1, c->wake >= 0 ? -1 : 100);
        if (r < 0 && errno == EINTR) continue;
        if (c->cancelled || r < 0) return false;
        if (r > 0 && p[0].revents) return true;
    }
}
bool tt_ws_send_all(tt_ws_conn *c, const void *p, size_t n)
{
    const char *b = (const char *)p;
    char small[2048];
    std::unique_ptr<char[]> big;
    size_t bcap = sizeof small;
    char *buf = small;
    if (n > sizeof small) {
        bcap = std::min<size_t>(n, 65536);
        big.reset(new (std::nothrow) char[bcap]);
        if (big) buf = big.get();
        else bcap = sizeof small;
    }
    size_t boff = 0, blen = 0;
    for (int out = 0; n || blen > boff || !out;) {
        if (c->cancelled) return false;
        if (boff == blen && n) {
            size_t take = std::min(n, bcap);
            if (!tt_peek_copy(buf, b, take)) return false;
            b += take; n -= take;
            boff = 0; blen = take;
        }
        size_t k = 0;
        tt::UnwindUndo snd_u(nullptr, [](void *x) { if (x) static_cast<tt_ws_conn *>(x)->senders--; }, /*at_end=*/true);
        {
            tt::NoStop ns;
            c->senders++;
            snd_u.held(c);
        }
        tt::SysvScopedLock iolk(c->io);
        {
            tt::NoStop ns;
            c->senders--;
            snd_u.end();
        }
        CURLcode e = CURLE_OK;
        out = ws_flush(c);
        size_t rem = blen - boff;
        if (rem && out > 0 && !(e = cu.easy_send(c->h, buf + boff, rem, &k))) out = ws_flush(c);
        bool other = e == CURLE_AGAIN && c->in && c->readers;   /* a renegotiation (TLS 1.2) that a reader goes on with */
        int again = e == CURLE_AGAIN && !other ? ws_pull(c) : 0;
        iolk.unlock();
        if (out < 0 || again < 0 || (e != CURLE_OK && e != CURLE_AGAIN)) return false;
        boff += k;
        if (other) usleep(1000);
        else if (!again && (!out || e == CURLE_AGAIN) && !ws_wait(c, out && c->in ? POLLIN : POLLOUT)) return false;
    }
    return true;
}
static long ws_recv_some(tt_ws_conn *c, void *p, size_t n)
{
    if (!n) return 0;
    if (!p) return -1;
    char small[2048];
    std::unique_ptr<char[]> big;
    size_t want = n;
    char *buf = small;
    if (want > sizeof small) {
        want = std::min<size_t>(want, 65536);
        big.reset(new (std::nothrow) char[want]);
        if (big) buf = big.get();
        else want = sizeof small;
    }
    for (;;) {
        if (c->cancelled) return -1;
        size_t k = 0;
        for (int i = 0; c->senders && i < 200; i++) usleep(50);   /* the mutex is not fair: a server that never pauses would keep them out */
        pthread_mutex_lock(&c->io);
        CURLcode e = cu.easy_recv(c->h, buf, want, &k);
        int out = ws_flush(c);   /* the answer to a KeyUpdate */
        int again = e == CURLE_AGAIN ? ws_pull(c) : 0;
        pthread_mutex_unlock(&c->io);
        if (e == CURLE_OK) {
            if (k && !tt_poke_copy(p, buf, k)) return -1;
            return (long)k;   /* 0: the peer closed the connection */
        }
        if (e != CURLE_AGAIN || out < 0 || again < 0) return -1;
        if (!again && !ws_wait(c, out ? POLLIN : POLLIN | POLLOUT)) return -1;
    }
}
long tt_ws_recv_some(tt_ws_conn *c, void *p, size_t n)
{
    tt::UnwindUndo rdr_u(nullptr, [](void *x) { if (x) static_cast<tt_ws_conn *>(x)->readers--; }, /*at_end=*/true);
    {
        tt::NoStop ns;
        c->readers++;
        rdr_u.held(c);
    }
    long r = ws_recv_some(c, p, n);
    {
        tt::NoStop ns;
        c->readers--;
        rdr_u.end();
    }
    return r;
}
void tt_ws_cancel(tt_ws_conn *c)
{
    c->cancelled = true;
    if (c->wake >= 0) { uint64_t one = 1; ssize_t w; do { w = write(c->wake, &one, sizeof one); } while (w < 0 && errno == EINTR); (void)w; }
    pthread_mutex_lock(&c->send_mu);
    c->send_cancelled = true;
    pthread_cond_broadcast(&c->send_cv);
    pthread_mutex_unlock(&c->send_mu);
}
void tt_ws_free(tt_ws_conn *c)
{
    if (!c) return;
    cu.easy_setopt(c->h, CURLOPT_FORBID_REUSE, 1L);
    shutdown(c->fd, SHUT_RDWR);   /* the connection ends with the WebSocket */
    if (c->multi) cu.multi_remove_handle(c->multi, c->h);
    cu.easy_cleanup(c->h);
    if (c->multi) cu.multi_cleanup(c->multi);
    cu.slist_free_all(c->hl);
    box_unref(c->box);
    share_unref(c->share);
    if (c->wake >= 0) close(c->wake);
    pthread_cond_destroy(&c->send_cv);
    pthread_mutex_destroy(&c->send_mu);
    pthread_mutex_destroy(&c->close_mu);
    pthread_mutex_destroy(&c->io);
    delete c;
}

static DWORD ws_read_exact(tt_ws_conn *c, void *p, size_t n)
{
    char *o = (char *)p;
    while (n) {
        if (c->rpos == c->rbuf.size()) {
            c->rbuf.clear(); c->rpos = 0;
            char tmp[8192];
            long k = tt_ws_recv_some(c, tmp, sizeof tmp);
            if (k <= 0) return WS_ERR_CONN_;
            if (!tt::try_vec_grow(c->rbuf, (size_t)k)) return ERROR_NOT_ENOUGH_MEMORY;
            c->rbuf.assign(tmp, tmp + k);
        }
        size_t k = std::min(n, c->rbuf.size() - c->rpos);
        memcpy(o, c->rbuf.data() + c->rpos, k);
        c->rpos += k; o += k; n -= k;
    }
    return 0;
}
static char *tt_ws_build_frame(int op, bool fin, const void *p, size_t n, size_t *flen)
{
    char *f = (n <= SIZE_MAX - 14) ? (char *)malloc(n + 14) : nullptr;
    if (!f) return nullptr;
    size_t at = 0;
    f[at++] = (char)((fin ? 0x80 : 0) | op);
    if (n < 126) f[at++] = (char)(0x80 | n);
    else if (n < 65536) { f[at++] = (char)(0x80 | 126); f[at++] = (char)(n >> 8); f[at++] = (char)n; }
    else { f[at++] = (char)(0x80 | 127); for (int i = 7; i >= 0; i--) f[at++] = (char)((uint64_t)n >> (8 * i)); }
    BYTE key[4];
    if (!tt_getrandom_full(key, sizeof key)) { uint64_t t = tt_qpc_100ns(); memcpy(key, &t, 4); }
    memcpy(f + at, key, 4); at += 4;
    BYTE *d = (BYTE *)f + at;
    if (n && !tt_peek_copy(d, p, n)) { free(f); return nullptr; }
    uint32_t k32; memcpy(&k32, key, 4);
    uint64_t k64 = (uint64_t)k32 << 32 | k32;
    size_t i = 0;
    for (; i + 8 <= n; i += 8) { uint64_t v; memcpy(&v, d + i, 8); v ^= k64; memcpy(d + i, &v, 8); }
    for (; i < n; i++) d[i] ^= key[i & 3];
    *flen = at + n;
    return f;
}
static bool ws_send_turn_(tt_ws_conn *c)
{
    while (!c->sending_.idle() && !c->send_cancelled) {
        c->sending_.drop_ended([c](pid_t) { c->send_cancelled = true; });
        if (!c->send_cancelled) tt_cond_wait_look(&c->send_cv, &c->send_mu);
    }
    return !c->send_cancelled;
}
bool tt_ws_send_begin(tt_ws_conn *c)
{
    pthread_mutex_lock(&c->send_mu);
    if (!ws_send_turn_(c)) { pthread_mutex_unlock(&c->send_mu); return false; }
    c->sending_.enter();
    pthread_mutex_unlock(&c->send_mu);
    return true;
}
void tt_ws_send_end(tt_ws_conn *c)
{
    pthread_mutex_lock(&c->send_mu);
    c->sending_.leave(tt_current()->tid);
    pthread_cond_broadcast(&c->send_cv);
    pthread_mutex_unlock(&c->send_mu);
}
DWORD tt_ws_send_built(tt_ws_conn *c, char *f, size_t len)
{
    bool ok = false;
    if (tt_ws_send_begin(c)) {
        ok = tt_ws_send_all(c, f, len);
        tt_ws_send_end(c);
    }
    free(f);
    return ok ? 0 : WS_ERR_CONN_;
}
static DWORD ws_send_frame_(tt_ws_conn *c, int op, bool fin, const void *p, size_t n)
{
    size_t len; char *f = tt_ws_build_frame(op, fin, p, n, &len);
    return f ? tt_ws_send_built(c, f, len) : ERROR_NOT_ENOUGH_MEMORY;
}
DWORD tt_ws_send_close(tt_ws_conn *c, USHORT status, const void *reason, DWORD len)
{
    char b[125];
    size_t n = 0;
    if (status != 1005) { b[0] = (char)(status >> 8); b[1] = (char)status; if (len) memcpy(b + 2, reason, len); n = 2 + len; }
    return ws_send_frame_(c, WS_OP_CLOSE_, true, b, n);
}
static bool ws_type_ok_(int frag, DWORD type)
{
    if (type > WS_BT_UTF8_FRAG_) return false;
    bool text = type >= WS_BT_UTF8_MSG_;
    return !frag || (frag == WS_OP_TEXT_) == text;
}
DWORD tt_ws_send_sync(tt_ws_conn *c, DWORD type, const void *snap, DWORD len)
{
    if (type > WS_BT_UTF8_FRAG_) return ERROR_INVALID_PARAMETER;
    bool text = type >= WS_BT_UTF8_MSG_, fin = type == WS_BT_BINARY_MSG_ || type == WS_BT_UTF8_MSG_;
    pthread_mutex_lock(&c->send_mu);
    if (!ws_send_turn_(c)) { pthread_mutex_unlock(&c->send_mu); return WS_ERR_CONN_; }
    if (c->state.load() != WS_ST_OPEN_ || c->close_received) { pthread_mutex_unlock(&c->send_mu); return WS_ERR_INVAL_OP_; }
    if (!ws_type_ok_(c->send_frag, type)) { pthread_mutex_unlock(&c->send_mu); return ERROR_INVALID_PARAMETER; }
    int op = c->send_frag ? WS_OP_CONT_ : text ? WS_OP_TEXT_ : WS_OP_BINARY_;
    constexpr size_t CHUNK = 64u << 10;   /* multiple of 8 so mask offset repeats at every chunk */
    char *scratch = nullptr;
    if (len > 0) {
        scratch = (char *)malloc(len < CHUNK ? len : CHUNK);
        if (!scratch) { pthread_mutex_unlock(&c->send_mu); return ERROR_NOT_ENOUGH_MEMORY; }
    }
    c->send_frag = fin ? 0 : (text ? WS_OP_TEXT_ : WS_OP_BINARY_);
    c->sending_.enter();
    pthread_mutex_unlock(&c->send_mu);
    char hdr[14];
    size_t hlen = 0;
    hdr[hlen++] = (char)((fin ? 0x80 : 0) | op);
    if (len < 126) hdr[hlen++] = (char)(0x80 | len);
    else if (len < 65536) { hdr[hlen++] = (char)(0x80 | 126); hdr[hlen++] = (char)(len >> 8); hdr[hlen++] = (char)len; }
    else { hdr[hlen++] = (char)(0x80 | 127); for (int i = 7; i >= 0; i--) hdr[hlen++] = (char)((uint64_t)len >> (8 * i)); }
    BYTE key[4];
    if (!tt_getrandom_full(key, sizeof key)) { uint64_t t = tt_qpc_100ns(); memcpy(key, &t, 4); }
    memcpy(hdr + hlen, key, 4); hlen += 4;
    uint32_t k32; memcpy(&k32, key, 4);
    uint64_t k64 = (uint64_t)k32 << 32 | k32;
    bool ok = tt_ws_send_all(c, hdr, hlen);
    for (size_t off = 0; ok && off < len; ) {
        size_t take = (len - off) < CHUNK ? (len - off) : CHUNK;
        if (!tt_peek_copy(scratch, (const BYTE *)snap + off, take)) { ok = false; break; }
        BYTE *d = (BYTE *)scratch;
        size_t i = 0;
        for (; i + 8 <= take; i += 8) { uint64_t v; memcpy(&v, d + i, 8); v ^= k64; memcpy(d + i, &v, 8); }
        for (; i < take; i++) d[i] ^= key[i & 3];
        ok = tt_ws_send_all(c, scratch, take);
        off += take;
    }
    free(scratch);
    tt_ws_send_end(c);
    return ok ? 0 : WS_ERR_CONN_;
}
static void ws_send_pending_clear(void *p)
{
    if (p) static_cast<tt_ws_conn *>(p)->send_pending = false;
}
DWORD tt_ws_send_async_begin(tt_ws_conn *c, DWORD type, const void *snap, DWORD len, char **out_f, size_t *out_flen, int *out_prev_frag,
                             tt::UnwindUndo *arm_u = nullptr, void *arm_obj = nullptr)
{
    if (type > WS_BT_UTF8_FRAG_) return ERROR_INVALID_PARAMETER;
    bool text = type >= WS_BT_UTF8_MSG_, fin = type == WS_BT_BINARY_MSG_ || type == WS_BT_UTF8_MSG_;
    if (c->state.load() != WS_ST_OPEN_ || c->close_received) return WS_ERR_INVAL_OP_;
    tt::UnwindUndo sp_u(nullptr, ws_send_pending_clear, /*at_end=*/true);
    {
        tt::NoStop ns;
        if (c->send_pending.exchange(true)) return WS_ERR_INVAL_OP_;
        sp_u.held(c);
    }
    if (!ws_type_ok_(c->send_frag, type)) {
        tt::NoStop ns;
        c->send_pending = false;
        sp_u.end();
        return ERROR_INVALID_PARAMETER;
    }
    int op = c->send_frag ? WS_OP_CONT_ : text ? WS_OP_TEXT_ : WS_OP_BINARY_;
    char *f = tt_ws_build_frame(op, fin, snap, len, out_flen);
    if (!f) {
        tt::NoStop ns;
        c->send_pending = false;
        sp_u.end();
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    {
        tt::NoStop ns;
        *out_prev_frag = c->send_frag;
        c->send_frag = fin ? 0 : (text ? WS_OP_TEXT_ : WS_OP_BINARY_);
        *out_f = f;
        if (arm_u) arm_u->held(arm_obj);
        sp_u.end();
    }
    return 0;
}
void tt_ws_send_async_abort_plain(tt_ws_conn *c, int prev_frag)
{
    c->send_frag = prev_frag;
    c->send_pending = false;
}
void tt_ws_send_async_abort(tt_ws_conn *c, char *f, int prev_frag)
{
    c->send_frag = prev_frag;
    free(f);
    c->send_pending = false;
}
void tt_ws_send_async_done(tt_ws_conn *c) { c->send_pending = false; }
DWORD tt_ws_recv_try_begin(tt_ws_conn *c)
{
    if (c->state.load() == WS_ST_CLOSED_ || c->close_received) return WS_ERR_INVAL_OP_;
    if (c->recv_pending.exchange(true)) return WS_ERR_INVAL_OP_;
    return 0;
}
void tt_ws_recv_end(tt_ws_conn *c) { c->recv_pending = false; }
DWORD tt_ws_recv_frame(tt_ws_conn *c, void *buf, DWORD len, DWORD *got, DWORD *type, bool guest)
{
    *got = 0;
    if (c->proto_err) return c->proto_err;
    auto bad = [c] { return c->proto_err = WS_ERR_PROTO_; };
    while (!c->frame_left) {
        BYTE h[2];
        if (DWORD re = ws_read_exact(c, h, 2)) return re;
        int op = h[0] & 15; bool fin = h[0] & 0x80;
        if ((h[0] & 0x70) || (h[1] & 0x80)) return bad();
        uint64_t n = h[1] & 127;
        if (n == 126) { BYTE e[2]; if (DWORD re = ws_read_exact(c, e, 2)) return re; n = (uint64_t)e[0] << 8 | e[1]; }
        else if (n == 127) { BYTE e[8]; if (DWORD re = ws_read_exact(c, e, 8)) return re; if (e[0] & 0x80) return bad(); n = 0; for (BYTE ch : e) n = n << 8 | ch; }
        if (op >= 8) {
            if (n > 125 || !fin) return bad();
            BYTE pl[125];
            if (DWORD re = ws_read_exact(c, pl, (size_t)n)) return re;
            if (op == WS_OP_PING_) { if (c->state.load() == WS_ST_OPEN_ || !c->close_received) ws_send_frame_(c, WS_OP_PONG_, true, pl, (size_t)n); continue; }
            if (op == WS_OP_PONG_) continue;
            if (op != WS_OP_CLOSE_) return bad();
            DWORD ce = 0;
            pthread_mutex_lock(&c->close_mu);
            if (!c->close_received.load(std::memory_order_relaxed)) {
                if (n == 1) c->close_err = WS_ERR_PROTO_;
                else if (n >= 2) {
                    c->close_status = (USHORT)(pl[0] << 8 | pl[1]);
                    if (tt::try_str_reserve(c->close_reason, (size_t)n - 2))
                        c->close_reason.assign((const char *)pl + 2, (size_t)n - 2);
                    else
                        c->close_err = 8 /* ERROR_NOT_ENOUGH_MEMORY */;
                }
                else c->close_status = 1005;
                c->close_received.store(true, std::memory_order_release);
            }
            ce = c->close_err;
            pthread_mutex_unlock(&c->close_mu);
            *type = WS_BT_CLOSE_;
            return ce;
        }
        if (op == WS_OP_TEXT_ || op == WS_OP_BINARY_) { if (c->msg_op) return bad(); c->msg_op = op; }
        else if (op != WS_OP_CONT_ || !c->msg_op) return bad();
        c->frame_left = n; c->frame_fin = fin;
        if (!n) break;
    }
    DWORD k = (DWORD)std::min<uint64_t>(len, c->frame_left);
    if (k) {
        if (guest) {
            BYTE chunk[2048];
            DWORD off = 0;
            while (off < k) {
                DWORD n = std::min<DWORD>(k - off, (DWORD)sizeof chunk);
                if (DWORD re = ws_read_exact(c, chunk, n)) return re;
                c->frame_left -= n;
                if (!tt_poke_copy((BYTE *)buf + off, chunk, n)) {
                    if (c->frame_fin && !c->frame_left) c->msg_op = 0;
                    return WS_ERR_INVAL_BUF_;
                }
                off += n;
            }
        } else {
            if (DWORD re = ws_read_exact(c, buf, k)) return re;
            c->frame_left -= k;
        }
    }
    bool last = c->frame_fin && !c->frame_left;
    bool text = c->msg_op == WS_OP_TEXT_;
    *got = k;
    *type = last ? (text ? WS_BT_UTF8_MSG_ : WS_BT_BINARY_MSG_) : (text ? WS_BT_UTF8_FRAG_ : WS_BT_BINARY_FRAG_);
    if (last) c->msg_op = 0;
    return 0;
}
DWORD tt_ws_close_wait(tt_ws_conn *c)
{
    char sink[2048];
    while (!c->close_received) {
        DWORD got, type;
        if (DWORD e = tt_ws_recv_frame(c, sink, sizeof sink, &got, &type, false)) return e;
    }
    pthread_mutex_lock(&c->close_mu);
    DWORD ce = c->close_err;
    pthread_mutex_unlock(&c->close_mu);
    return ce;
}
DWORD tt_ws_shutdown_try_begin(tt_ws_conn *c)
{
    int open = WS_ST_OPEN_;
    return c->state.compare_exchange_strong(open, WS_ST_SHUTDOWN_) ? 0 : WS_ERR_INVAL_OP_;
}
void tt_ws_shutdown_undo(tt_ws_conn *c)
{
    int shut = WS_ST_SHUTDOWN_;
    c->state.compare_exchange_strong(shut, WS_ST_OPEN_);
}
int tt_ws_close_exchange(tt_ws_conn *c) { return c->state.exchange(WS_ST_CLOSED_); }
DWORD tt_ws_close_sync(tt_ws_conn *c, USHORT status, const void *reason, DWORD len)
{
    if (c->recv_pending.exchange(true)) return WS_ERR_INVAL_OP_;
    int prev = c->state.exchange(WS_ST_CLOSED_);
    DWORD e = WS_ERR_INVAL_OP_;
    if (prev != WS_ST_CLOSED_) {
        e = prev == WS_ST_OPEN_ ? tt_ws_send_close(c, status, reason, len) : 0;
        if (!e) e = tt_ws_close_wait(c);
    }
    c->recv_pending = false;
    return e;
}
DWORD tt_ws_query_close(tt_ws_conn *c, USHORT *status, std::string &reason)
{
    pthread_mutex_lock(&c->close_mu);
    if (!c->close_received.load(std::memory_order_acquire)) { pthread_mutex_unlock(&c->close_mu); return WS_ERR_INVAL_OP_; }
    DWORD ce = c->close_err;
    if (!ce) { *status = c->close_status; reason = c->close_reason; }
    pthread_mutex_unlock(&c->close_mu);
    return ce;
}

void tt_http_set_upload_size(tt_http_req *r, uint64_t optlen, DWORD total, bool allow_ignore_ff)
{
    bool has_chunked = false;
    for (const auto &kv : r->headers)
        if (!tt_ascii_strcasecmp(kv.first.c_str(), "Transfer-Encoding") && strcasestr(kv.second.c_str(), "chunked"))
            has_chunked = true;
    const bool ignore_total = total == 0 || (allow_ignore_ff && total == 0xFFFFFFFFu);
    r->chunked_upload = has_chunked && ignore_total;
    if (r->chunked_upload) {
        r->upload_total = optlen;
        return;
    }
    if (ignore_total) {
        uint64_t cl = 0;
        for (const auto &kv : r->headers) {
            if (tt_ascii_strcasecmp(kv.first.c_str(), "Content-Length")) continue;
            const char *p = kv.second.c_str(), *e = p + kv.second.size();
            while (p < e && (*p == ' ' || *p == '\t')) p++;
            while (e > p && (e[-1] == ' ' || e[-1] == '\t')) e--;
            if (p == e) continue;
            uint64_t n = 0;
            bool ok = true;
            for (; p < e; p++) {
                if (*p < '0' || *p > '9') { ok = false; break; }
                uint64_t d = (uint64_t)(*p - '0');
                if (n > ((uint64_t)INT64_MAX - d) / 10) { ok = false; break; }
                n = n * 10 + d;
            }
            if (ok) cl = n;
        }
        r->upload_total = cl > optlen ? cl : optlen;
        return;
    }
    r->upload_total = (uint64_t)total < optlen ? optlen : (uint64_t)total;
}

bool tt_http_start(tt_http_req *r)
{
    tt_http_stop(r);
    if (r->ws_curl) {
        ws_curl_cleanup((CURL *)r->ws_curl, (CURLM *)r->ws_multi);
        cu.slist_free_all((curl_slist *)r->ws_hdrs);
        box_unref(r->ws_box);
        share_unref(r->ws_share);
        r->ws_curl = r->ws_hdrs = r->ws_multi = nullptr;
        r->ws_box = nullptr;
        r->ws_share = nullptr;
    } else if (r->ws_multi) {
        cu.multi_cleanup((CURLM *)r->ws_multi);
        r->ws_multi = nullptr;
    }
    bool ready = cu_ready();
    unsigned tgen = ready ? ossl_sync_trust() : 0;
    pthread_mutex_lock(&r->mu);
    r->started = false; r->joined = false;
    r->sent = r->send_go = r->headers_done = r->done = r->cancel = r->paused = r->timed_out = r->upload_eof = r->cut_short = r->decompressed = false;
    r->err = TT_HTTP_OK; r->errtext.clear(); r->status = 0; r->status_text.clear(); r->raw.clear(); r->resp.clear();
    r->body.clear(); r->body_pos = 0; r->received = 0; r->up_base = 0; r->up_sent = 0; r->last_data_ms = 0;
    chunk_track().reset(r);
    r->effective_url = r->url; r->tls = tt_http_tls(); r->conn_info = tt_http_conn_info();
    if (!ready) { r->err = TT_HTTP_NOLIB; r->errtext = "libcurl not available"; r->done = r->headers_done = true; pthread_mutex_unlock(&r->mu); return false; }
    if (!r->share) r->share = tt_http_share_global();
    bool ok = false;
    {
        tt::NoStop ns;
        r->xfer_share = share_ref(r->share);
        r->trust_gen = tgen;
        r->started = true; r->joined = false;
        pthread_mutex_unlock(&r->mu);
        ok = xfer_submit(r);
        if (!ok) {
            tt::SysvScopedLock lk(r->mu);
            share_unref(r->xfer_share); r->xfer_share = nullptr;
            r->started = false; r->joined = true;
            r->err = TT_HTTP_OTHER; r->done = r->headers_done = true;
            pthread_cond_broadcast(&r->cv);
        }
    }
    return ok;
}
/* (r->mu) */
static size_t unsent(const tt_http_req *r) { return r->up.size() - r->up_pos; }
bool tt_http_write_waits(tt_http_req *r, size_t n)
{
    pthread_mutex_lock(&r->mu);
    bool w = n > TT_HTTP_UPLOAD_WAIT || unsent(r) > TT_HTTP_UPLOAD_WAIT - n;
    pthread_mutex_unlock(&r->mu);
    return w;
}
/* (r->mu; begin: when the call began to wait, 0 at first) until c more bytes have room: 1. 0: nobody will take them, the server has answered. -1: *why */
static int wait_for_room(tt_http_req *r, size_t c, long send_ms, uint64_t &begin, tt_http_err *why)
{
    /* before SENDING_REQUEST has returned nothing goes out: a write from inside that callback must not wait for itself */
    const bool wait = send_ms >= 0 && !(r->hold_send && !r->send_go);
    uint64_t ask = 0, looked = 0;
    for (;;) {
        /* an answer that came before the body: the writer does not wait any more, but as long as the transfer goes on libcurl may still
         * send all of it before it reads the rest of the answer (HTTR-1) */
        const bool answered = r->headers_done && r->status >= 300 && !r->done;
        if (!wait || answered) return 1;
        if (c <= TT_HTTP_UPLOAD_WAIT && unsent(r) <= TT_HTTP_UPLOAD_WAIT - c) return 1;
        if (r->cancel || tt_process_only_exiter()) { *why = TT_HTTP_CANCELLED; return -1; }
        if (r->timed_out) { *why = TT_HTTP_TIMEOUT; return -1; }
        if (r->done) {
            if (r->err == TT_HTTP_OK || r->status) return 0;
            *why = r->err;
            return -1;
        }
        if (!send_ms) { tt_cond_wait_look(&r->cv, &r->mu); continue; }
        const uint64_t now = now_ms(), step = std::max(send_ms / 4, 1l);
        if (!begin) begin = now;
        const uint64_t end = std::max(begin, r->up_moved) + (uint64_t)send_ms;
        const bool over = now >= end, last = over && looked == end;   /* last: the socket was asked once more at the end */
        if (now >= ask || (last ? !r->up_ask : over)) {
            if (last) r->timed_out = true;   /* a part of the piece is gone already: the request ends here, or a second try would send it twice */
            if (over) looked = end;
            r->up_ask = true; ask = now + step;
            if (r->multi) cu.multi_wakeup((CURLM *)r->multi);
            continue;
        }
        const uint64_t until = last ? ask : std::min(ask, end);
        int64_t until_ns = until <= (uint64_t)(INT64_MAX / 1000000LL) ? (int64_t)(until * 1000000ULL) : -1;
        tt_cond_wait_look(&r->cv, &r->mu, until_ns);
    }
}
bool tt_http_write(tt_http_req *r, const void *p, size_t n, long send_ms, tt_http_err *why)
{
    tt_http_err none;
    if (!why) why = &none;
    *why = TT_HTTP_OK;
    if (!n) return true;
    if (!p) return false;
    size_t csz = n < 65536 ? n : 65536;
    std::unique_ptr<char[]> chunk(new (std::nothrow) char[csz]);
    if (!chunk) return false;
    uint64_t begin = 0;
    for (size_t off = 0, c; off < n; off += c) {
        c = std::min(n - off, csz);
        if (!tt_peek_copy(chunk.get(), (const char *)p + off, c)) return false;
        int room;
        {
            tt::SysvScopedLock lk(r->mu);
            room = wait_for_room(r, c, send_ms, begin, why);
            if (room > 0) {
                drop_sent(r);
                if (!r->up.append(chunk.get(), c)) room = -1;
                else pthread_cond_broadcast(&r->cv);
            }
        }
        if (room <= 0) return !room;
    }
    return true;
}
bool tt_http_wait_sent(tt_http_req *r, uint64_t bytes)
{
    tt::SysvScopedLock lk(r->mu);
    while (!r->done && !r->headers_done && !(bytes ? r->up_sent >= bytes : r->sent) && !tt_process_only_exiter())
        tt_cond_wait_look(&r->cv, &r->mu);
    /* a transfer that went out (on_prereq noted the peer, or a response came) and failed since: the response fails, not the send */
    bool out = !r->cancel && (r->status || !r->conn_info.remote_ip.empty()) && r->up_sent >= bytes;
    bool ok = r->err == TT_HTTP_OK || !r->done || out;
    return ok;
}
void tt_http_send_go(tt_http_req *r)
{
    pthread_mutex_lock(&r->mu);
    r->send_go = true;
    pthread_cond_broadcast(&r->cv);
    pthread_mutex_unlock(&r->mu);
}
bool tt_http_tls_peer(tt_http_req *r, tt_http_tls &out)
{
    pthread_mutex_lock(&r->mu);
    out = r->tls;
    pthread_mutex_unlock(&r->mu);
    return !out.certs.empty();
}
bool tt_http_conn_peer(tt_http_req *r, tt_http_conn_info &out)
{
    pthread_mutex_lock(&r->mu);
    out = r->conn_info;
    pthread_mutex_unlock(&r->mu);
    return !out.remote_ip.empty();
}
unsigned tt_http_ae_mask(const std::vector<std::pair<std::string, std::string>> &headers)
{
    unsigned mask = 0;
    for (const auto &kv : headers) {
        if (!ieq(kv.first, "Accept-Encoding")) continue;
        if (ae_has_token(kv.second, "gzip", true) || ae_has_token(kv.second, "x-gzip", true))
            mask |= TT_HTTP_DECOMP_GZIP;
        if (ae_has_token(kv.second, "deflate", true))
            mask |= TT_HTTP_DECOMP_DEFLATE;
    }
    return mask;
}
bool tt_http_decompressed(tt_http_req *r)
{
    if (!r) return false;
    pthread_mutex_lock(&r->mu);
    bool d = r->decompressed;
    pthread_mutex_unlock(&r->mu);
    return d;
}
bool tt_http_wait_headers(tt_http_req *r)
{
    tt::SysvScopedLock lk(r->mu);
    while (!r->headers_done && !r->done && !tt_process_only_exiter()) tt_cond_wait_look(&r->cv, &r->mu);
    bool ok = r->headers_done && (r->err == TT_HTTP_OK || !r->done || r->status);
    if (r->done && r->err != TT_HTTP_OK && !r->status) ok = false;
    return ok;
}
size_t tt_http_avail(tt_http_req *r, bool wait)
{
    tt::SysvScopedLock lk(r->mu);
    while (wait && r->body.size() == r->body_pos && !r->done && !tt_process_only_exiter()) tt_cond_wait_look(&r->cv, &r->mu);
    size_t avail = r->body.size() - r->body_pos;
    uint64_t read_off = r->received - avail;
    size_t n = chunk_track().clamp_avail(r, read_off, avail);
    return n;
}
bool tt_http_try_avail(tt_http_req *r, size_t *out, tt_http_err *err)
{
    pthread_mutex_lock(&r->mu);
    if (r->body.size() == r->body_pos && !r->done) {
        pthread_mutex_unlock(&r->mu);
        return false;
    }
    size_t avail = r->body.size() - r->body_pos;
    uint64_t read_off = r->received - avail;
    size_t n = chunk_track().clamp_avail(r, read_off, avail);
    tt_http_err e = !n ? r->err : TT_HTTP_OK;
    pthread_mutex_unlock(&r->mu);
    if (out) *out = n;
    if (err) *err = e;
    return true;
}
static long http_read_impl(tt_http_req *r, void *p, size_t n, bool fill, bool nonblock)
{
    if (!n) return 0;
    if (!p) return -1;
    char small[4096];
    std::unique_ptr<char[]> heap_chunk;
    size_t heap_cap = 0;
    size_t got = 0;
    bool failed = false;
    while (got < n) {
        size_t k = 0;
        char *dst = small;
        bool more = false;
        {
            tt::SysvScopedLock lk(r->mu);
            if (nonblock && !got && r->body.size() == r->body_pos && !r->done) return -2;
            while (r->body.size() == r->body_pos && !r->done && (fill || !got) && !tt_process_only_exiter())
                tt_cond_wait_look(&r->cv, &r->mu);
            if (r->cancel || r->err == TT_HTTP_CANCELLED || tt_process_only_exiter()) {
                if (r->cancel && r->err == TT_HTTP_OK) r->err = TT_HTTP_CANCELLED;
                return -1;
            }
            size_t avail = r->body.size() - r->body_pos;
            if (!avail) {
                failed = !got && r->done && r->err != TT_HTTP_OK;
                break;
            }
            const bool was_full = (avail >= BODY_MAX);
            uint64_t read_off = r->received - avail;
            bool has_boundary = false;
            size_t limit = fill ? avail : chunk_track().clamp_avail(r, read_off, avail, &has_boundary);
            k = limit;
            if (k > n - got) k = n - got;
            if (k > 65536) k = 65536;
            bool hit_boundary = has_boundary && (k == limit);
            if (k > sizeof(small)) {
                if (k > heap_cap) {
                    size_t alloc_sz = (n - got) < 65536 ? (n - got) : 65536;
                    if (alloc_sz < k) alloc_sz = k;
                    heap_chunk.reset(new (std::nothrow) char[alloc_sz]);
                    if (!heap_chunk) return -1;
                    heap_cap = alloc_sz;
                }
                dst = heap_chunk.get();
            }
            memcpy(dst, r->body.data() + r->body_pos, k);
            r->body_pos += k;
            if (r->paused && r->body.size() - r->body_pos < BODY_MAX / 2 && r->multi && cu.multi_wakeup)
                cu.multi_wakeup((CURLM *)r->multi);
            if (was_full) pthread_cond_broadcast(&r->cv);
            more = !hit_boundary && (r->body.size() > r->body_pos);
        }
        if (!tt_mem_writable((char *)p + got, k) || !tt_poke_copy((char *)p + got, dst, k)) return -1;
        got += k;
        if (!fill && !more) break;
    }
    return failed ? -1 : (long)got;
}
long tt_http_read(tt_http_req *r, void *p, size_t n, bool fill)
{
    return http_read_impl(r, p, n, fill, false);
}
long tt_http_try_read(tt_http_req *r, void *p, size_t n)
{
    return http_read_impl(r, p, n, false, true);
}
/* (r->mu) the transfer loop wakes at once, not after libcurl's idle poll; the request's connection is never touched
 * (bug: shutting its socket down could kill a keep-alive connection already back in the box's idle multis) */
static void cancel_locked(tt_http_req *r)
{
    r->cancel = true;
    if (r->multi) cu.multi_wakeup((CURLM *)r->multi);
}
void tt_http_cancel(tt_http_req *r)
{
    pthread_mutex_lock(&r->mu);
    if (r->started && !r->done) cancel_locked(r);
    pthread_cond_broadcast(&r->cv);
    pthread_mutex_unlock(&r->mu);
    host_slots().wake(r);
}
void tt_http_cancel_plain(tt_http_req *r)
{
    {
        tt::PlainLock l(r->mu);
        if (r->started && !r->done) cancel_locked(r);
        pthread_cond_broadcast(&r->cv);
    }
    if (HostSlots *hs = __atomic_load_n(&g_host_slots, __ATOMIC_ACQUIRE)) hs->wake_plain(r);
}
void tt_http_stop(tt_http_req *r)
{
    {
        tt::SysvScopedLock lk(r->mu);
        if (!r->started || r->joined) return;
        if (!r->done) cancel_locked(r);
        pthread_cond_broadcast(&r->cv);
    }
    host_slots().wake(r);
    tt::SysvScopedLock lk(r->mu);
    while (!r->joined && !tt_process_only_exiter()) tt_cond_wait_look(&r->cv, &r->mu);
}
uint64_t tt_http_content_length(tt_http_req *r)
{
    pthread_mutex_lock(&r->mu);
    uint64_t n = ~0ull;
    for (auto &h : r->resp) if (ieq(h.first, "Content-Length")) n = strtoull(h.second.c_str(), nullptr, 10);
    pthread_mutex_unlock(&r->mu);
    return n;
}

/* ---- header queries (HTTP_QUERY_* == WINHTTP_QUERY_*) ---- */
static const char *const query_names[96] = {
    "MIME-Version", "Content-Type", "Content-Transfer-Encoding", "Content-ID", "Content-Description", "Content-Length",
    "Content-Language", "Allow", "Public", "Date", "Expires", "Last-Modified", "Message-ID", "URI", "Derived-From", "Cost",
    "Link", "Pragma", nullptr, nullptr, nullptr, nullptr, nullptr, "Connection", "Accept", "Accept-Charset",
    "Accept-Encoding", "Accept-Language", "Authorization", "Content-Encoding", "Forwarded", "From", "If-Modified-Since",
    "Location", "Orig-URI", "Referer", "Retry-After", "Server", "Title", "User-Agent", "WWW-Authenticate",
    "Proxy-Authenticate", "Accept-Ranges", "Set-Cookie", "Cookie", nullptr, "Refresh", "Content-Disposition", "Age",
    "Cache-Control", "Content-Base", "Content-Location", "Content-MD5", "Content-Range", "ETag", "Host", "If-Match",
    "If-None-Match", "If-Range", "If-Unmodified-Since", "Max-Forwards", "Proxy-Authorization", "Range",
    "Transfer-Encoding", "Upgrade", "Vary", "Via", "Warning", "Expect", "Proxy-Connection", "Unless-Modified-Since",
    nullptr, nullptr, nullptr, nullptr, "Proxy-Support", "Authentication-Info", "PassportURLs", "PassportConfig",
    "X-Content-Type-Options", "P3P", "X-P2P-PeerDist", "Translate", "X-UA-Compatible", "Default-Style",
    "X-Frame-Options", "X-XSS-Protection", "Set-Cookie2", "DNT", "Keep-Alive", "HTTP2-Settings",
    "Strict-Transport-Security", "Sec-Token-Binding", "Include-Referred-Token-Binding-ID", "Public-Key-Pins",
    "Public-Key-Pins-Report-Only",
};
int tt_http_query(tt_http_req *r, DWORD level, const char *custom, DWORD *index, std::string &out)
{
    bool reqh = level & 0x80000000u;   /* HTTP_QUERY_FLAG_REQUEST_HEADERS */
    DWORD l = level & 0xFFFF;
    DWORD idx = index ? *index : 0;
    out.clear();
    pthread_mutex_lock(&r->mu);
    int rc = 1;
    auto &hdrs = reqh ? r->headers : r->resp;
    if (l == 45 /* REQUEST_METHOD */) {
        if (tt::try_str_reserve(out, r->method.size())) { out = r->method; rc = 0; }
    } else if (l == 22 || l == 21) {   /* RAW_HEADERS_CRLF / RAW_HEADERS (NUL-separated, double NUL at the end) */
        std::string s;
        bool ok = true;
        if (reqh) {
            std::string_view url(r->url);
            size_t p = url.find("://"); p = p == std::string_view::npos ? 0 : url.find('/', p + 3);
            std::string_view req_path = (p == std::string_view::npos) ? std::string_view("/") : url.substr(p);
            size_t total = 0;
            ok = !__builtin_add_overflow(r->method.size(), (size_t)1u, &total) &&
                 !__builtin_add_overflow(total, req_path.size(), &total) &&
                 !__builtin_add_overflow(total, (size_t)11u, &total); /* " HTTP/1.1\r\n" */
            for (const auto &h : r->headers) {
                if (!ok) break;
                ok = !__builtin_add_overflow(total, h.first.size(), &total) &&
                     !__builtin_add_overflow(total, (size_t)2u, &total) &&
                     !__builtin_add_overflow(total, h.second.size(), &total) &&
                     !__builtin_add_overflow(total, (size_t)2u, &total);
            }
            if (ok) ok = !__builtin_add_overflow(total, (size_t)2u, &total) && tt::try_str_reserve(s, total);
            if (ok) {
                s.append(r->method).append(" ").append(req_path).append(" HTTP/1.1\r\n");
                for (const auto &h : r->headers) s.append(h.first).append(": ").append(h.second).append("\r\n");
                s.append("\r\n");
            }
        } else {
            ok = tt::try_str_reserve(s, r->raw.size());
            if (ok) s = r->raw;
        }
        if (ok && l == 21) {
            std::string z;
            size_t zneed = 0;
            ok = !__builtin_add_overflow(s.size(), (size_t)1u, &zneed) && tt::try_str_reserve(z, zneed);
            if (ok) {
                size_t a = 0;
                while (a < s.size()) {
                    size_t e = s.find("\r\n", a);
                    if (e == std::string::npos) e = s.size();
                    if (e > a) { z.append(s, a, e - a); z.push_back('\0'); }
                    a = e + 2;
                }
                s = std::move(z);   /* the final NUL comes from the terminator */
            }
        }
        if (ok) { out = std::move(s); rc = 0; }
    } else if (!reqh && (l == 18 || l == 19 || l == 20)) {
        if (!r->headers_done && !r->status) rc = 1;
        else if (!idx) {
            char b[32];
            int bl = snprintf(b, sizeof b, "%ld", r->status);
            size_t blen = bl > 0 ? std::min<size_t>((size_t)bl, sizeof(b) - 1u) : 0u;
            std::string_view src = l == 18 ? std::string_view(r->version)
                                 : l == 19 ? std::string_view(b, blen)
                                           : std::string_view(r->status_text);
            if (tt::try_str_reserve(out, src.size())) { out.assign(src.data(), src.size()); rc = 0; }
        }
    } else {
        const char *name = l == 0xFFFF ? custom : l < 96 ? query_names[l] : nullptr;
        if (!name) rc = 2;
        else {
            DWORD k = 0;
            for (auto &h : hdrs) if (!strcasecmp(h.first.c_str(), name)) {
                if (k++ == idx) {
                    if (tt::try_str_reserve(out, h.second.size())) { out = h.second; rc = 0; }
                    break;
                }
            }
        }
    }
    pthread_mutex_unlock(&r->mu);
    if (!rc && index && l != 18 && l != 19 && l != 20 && l != 21 && l != 22 && l != 45) (*index)++;
    return rc;
}
static const char *const wday[] = { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
/* Windows' date parser (InternetTimeToSystemTime, WinHttpTimeToSystemTime, HTTP_QUERY_FLAG_SYSTEMTIME) is a lenient
 * tokenizer, not RFC 1123 only: any non-alphanumeric run separates fields, weekday and month may be names or numbers,
 * the order is RFC 1123/850 (wday day mon year h m s) or asctime (wday mon day h m s year), the weekday is the one
 * written, a two-digit year is 1980-2079, and anything after the seconds ("GMT", "UTC", ";") is ignored.
 * Fewer than two fields or an unknown name: false, st untouched (the callers decide about a lone word). Otherwise the
 * fields are stored first, missing ones as 0 and, with fewer than four fields, the time of day as now; a field out of
 * range then fails with st written (Win11 26100: "06 Nov 1994" is asctime with day 1994, year 2000, now's time). */
static inline constexpr bool http_ascii_alpha(uint32_t c) { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'); }
static inline constexpr bool http_ascii_digit(uint32_t c) { return c >= '0' && c <= '9'; }
static inline constexpr bool http_ascii_alnum(uint32_t c) { return http_ascii_alpha(c) || http_ascii_digit(c); }

bool tt_http_parse_date(const char *s, tt_systemtime *st)
{
    struct tok { const char *word; long num; } t[7] = {};
    int n = 0;
    for (const char *p = s; *p && n < 7;) {
        unsigned char c = (unsigned char)*p;
        if (http_ascii_alpha(c)) { t[n++] = { p, -1 }; while (http_ascii_alpha((unsigned char)*p)) p++; }
        else if (http_ascii_digit(c)) {
            long x = 0;
            for (; http_ascii_digit((unsigned char)*p); p++) if (x < 1000000) x = x * 10 + (*p - '0');
            t[n++] = { nullptr, x };
        } else p++;
    }
    if (n < 2) return false;
    auto name = [](const tok &k, const char *const *names, int count, int base) -> long {
        if (!k.word) return k.num;
        for (int i = 0; i < count; i++) if (!strncasecmp(k.word, names[i], 3)) return i + base;
        return -1;
    };
    long wd = name(t[0], wday, 7, 0), mo, d, y, h, mi, sec;
    if (t[1].word) { mo = name(t[1], mon, 12, 1); d = t[2].num; h = t[3].num; mi = t[4].num; sec = t[5].num; y = t[6].num; }
    else { d = t[1].num; mo = name(t[2], mon, 12, 1); y = t[3].num; h = t[4].num; mi = t[5].num; sec = t[6].num; }
    if (wd < 0 || mo < 0 || d < 0 || y < 0 || h < 0 || mi < 0 || sec < 0) return false;   /* a word where a number goes */
    if (y < 100) y += y < 80 ? 2000 : 1900;
    if (n < 4) {
        int64_t now = tt_host_clock(CLOCK_REALTIME).sec;
        int64_t rem = now % 86400;
        if (rem < 0) rem += 86400;
        h = (long)(rem / 3600);
        mi = (long)((rem % 3600) / 60);
        sec = (long)(rem % 60);
    }
    *st = { (WORD)y, (WORD)mo, (WORD)wd, (WORD)d, (WORD)h, (WORD)mi, (WORD)sec, 0 };
    return wd <= 6 && mo >= 1 && mo <= 12 && d >= 1 && d <= 31 && y <= 0xFFFF && h <= 23 && mi <= 59 && sec <= 59;
}
/* InternetTimeToSystemTime: start from the current UTC time (as Windows does), so a string that is not a full date
 * still succeeds with what it has (WinHttpTimeToSystemTime fails instead: Windows 26100, tests/wave_820.c) */
void tt_http_parse_time_api(const char *s, tt_systemtime *st)
{
    tt_host_time ht = tt_host_clock(CLOCK_REALTIME);
    int64_t days = ht.sec >= 0 ? ht.sec / 86400 : (ht.sec - 86399) / 86400;
    int64_t rem = ht.sec - days * 86400;
    int64_t y = 0; int mo = 0, md = 0;
    tt_civil_from_days(days, &y, &mo, &md);
    int wd = (int)((days % 7 + 11) % 7);
    *st = { (WORD)y, (WORD)mo, (WORD)wd, (WORD)md, (WORD)(rem / 3600), (WORD)((rem % 3600) / 60),
            (WORD)(rem % 60), (WORD)(ht.nsec / 1000000u) };
    tt_http_parse_date(s, st);
}
/* a lone word ("garbage", "Fr"): Windows' time parsers take it as the current time (Win11 26100) */
bool tt_http_lone_word(const char *s, size_t *len)
{
    while (*s == ' ' || *s == '\t') s++;
    const char *w = s;
    while (http_ascii_alpha((unsigned char)*s)) s++;
    size_t wl = (size_t)(s - w);
    while (*s == ' ' || *s == '\t' || *s == ',') s++;
    if (len) *len = wl;
    return wl >= 2 && !*s;
}
void tt_http_format_date(const tt_systemtime *st, char out[64])
{
    int64_t days = tt_days_from_civil(st->wYear, st->wMonth, st->wDay), y;   /* (i386: time_t ends in 2038) */
    int m, d;
    tt_civil_from_days(days, &y, &m, &d);   /* 30 February is 2 March */
    snprintf(out, 64, "%s, %02d %s %04d %02d:%02d:%02d GMT", wday[(days % 7 + 11) % 7], d, mon[m - 1], (int)y, st->wHour, st->wMinute, st->wSecond);
}
static bool try_alloc_probe_http(size_t bytes)
{
    if (!bytes) return true;
    void *p = malloc(bytes);
    asm volatile("" : "+r"(p) :: "memory");
    if (!p) return false;
    free(p);
    return true;
}
static bool try_str_from_sv(std::string &out, std::string_view sv)
{
    if (sv.size() > out.max_size()) return false;
    if (sv.size() > 15) {
        size_t need = 0;
        if (!tt::checked_add(sv.size(), (size_t)1, &need) || !try_alloc_probe_http(need)) return false;
    }
    std::string(sv.data(), sv.size()).swap(out);
    return true;
}
static bool try_str_coalesce_sv(std::string &dst, const char *sep, std::string_view sv)
{
    size_t slen = strlen(sep), total = 0;
    if (!tt::checked_add(dst.size(), slen, &total) || !tt::checked_add(total, sv.size(), &total)) return false;
    if (total > dst.max_size() || !try_str_grow(dst, total)) return false;
    if (slen) dst.append(sep, slen);
    if (!sv.empty()) dst.append(sv.data(), sv.size());
    return true;
}
static bool try_hv_room(std::vector<std::pair<std::string, std::string>> &hv)
{
    if (hv.size() < hv.capacity()) return true;
    size_t next = hv.capacity() ? hv.capacity() * 2 : 4;
    size_t need = 0;
    if (next < hv.capacity() || next > hv.max_size() || !tt::checked_mul(next, sizeof(hv[0]), &need) || !try_alloc_probe_http(need)) return false;
    return true;
}
int tt_http_add_headers_sv(std::vector<std::pair<std::string, std::string>> &hv, const char *data, size_t len, DWORD flags, bool keep_trailing)
{
    std::string_view text(data ? data : "", data ? len : 0);
    int err = 0;
    size_t a = 0;
    while (a < text.size()) {
        size_t e = text.find_first_of("\r\n", a); if (e == std::string_view::npos) e = text.size();
        std::string_view raw_line = text.substr(a, e - a);
        a = e + 1;
        if (raw_line.empty()) continue;
        size_t c = raw_line.find(':');
        if (c == std::string_view::npos || !c) { if (!err) err = 1; continue; }
        bool bad_name = false;
        for (size_t i = 0; i < c; i++) {
            unsigned char ch = (unsigned char)raw_line[i];
            if (ch <= 0x20 || ch >= 0x7F) { bad_name = true; break; }
        }
        if (bad_name) { if (!err) err = 1; continue; }
        std::string_view name_sv = raw_line.substr(0, c), val_sv = raw_line.substr(c + 1);
        if (keep_trailing) {
            size_t ws = val_sv.find_first_not_of(" \t");
            val_sv = ws == std::string_view::npos ? std::string_view() : val_sv.substr(ws);
        } else {
            val_sv = trim_view(val_sv);
        }
        auto it = hv.begin();
        for (; it != hv.end(); ++it)
            if (it->first.size() == name_sv.size() && !strncasecmp(it->first.data(), name_sv.data(), name_sv.size())) break;
        bool exists = it != hv.end();
        auto push_pair = [&]() -> bool {
            std::string name, value;
            if (!try_str_from_sv(name, name_sv) || !try_str_from_sv(value, val_sv) || !try_hv_room(hv)) return false;
            hv.emplace_back(std::move(name), std::move(value));
            return true;
        };
        if (flags & 0x10000000u) {   /* ADD_IF_NEW (takes precedence over REPLACE on Win11 26100) */
            if (exists) { if (!err) err = 2; }
            else if (!push_pair()) return -1;
        } else if (flags & 0x80000000u) {   /* REPLACE: remove; with a value, add (if ADD also set or already exists) */
            if (!exists && (!(flags & 0x20000000u) || val_sv.empty())) { if (!err) err = 3; continue; }
            if (exists) hv.erase(it);
            if (!val_sv.empty() && !push_pair()) return -1;
        } else if (flags & (0x40000000u | 0x01000000u)) {   /* COALESCE with comma / semicolon */
            if (exists) {
                if (!try_str_coalesce_sv(it->second, flags & 0x01000000u ? "; " : ", ", val_sv)) return -1;
            } else if (!push_pair()) return -1;
        } else if (exists && !(flags & 0x20000000u)) {   /* plain: replace the value */
            std::string nv;
            if (!try_str_from_sv(nv, val_sv)) return -1;
            it->second.swap(nv);
        } else if (!push_pair()) return -1;
    }
    return err;
}
int tt_http_add_headers(std::vector<std::pair<std::string, std::string>> &hv, const std::string &text, DWORD flags, bool keep_trailing)
{
    return tt_http_add_headers_sv(hv, text.data(), text.size(), flags, keep_trailing);
}
std::string tt_http_escape_path(const std::string &p)
{
    return tt_pct_encode_pred(p, [](char ch) {
        unsigned char c = (unsigned char)ch;
        return c <= 0x20 || c >= 0x7F || c == '"' || c == '<' || c == '>' || c == '\\' || c == '^' || c == '`' || c == '{' || c == '|' || c == '}';
    });
}

/* ---- URL splitting: offsets [begin, end) of each component ---- */
template <class C> bool tt_url_split(const C *u, size_t n, tt_url_parts &p)
{
    memset(&p, 0, sizeof p);
    size_t i = 0;
    while (i < n && (http_ascii_alnum((uint32_t)u[i]) || u[i] == '+' || u[i] == '-' || u[i] == '.')) i++;
    if (!i || i >= n || u[i] != ':') return false;
    p.scheme[0] = 0; p.scheme[1] = i;
    i++;
    auto none = [&](size_t *c, size_t at) { c[0] = c[1] = at; };
    if (i + 1 < n && u[i] == '/' && u[i + 1] == '/') {
        p.authority = true;
        size_t a = i + 2, e = a;
        while (e < n && u[e] != '/' && u[e] != '?' && u[e] != '#') e++;
        size_t at = e;   /* last '@' in the authority */
        for (size_t k = a; k < e; k++) if (u[k] == '@') at = k;
        size_t h = a;
        if (at != e) {
            size_t c = a; while (c < at && u[c] != ':') c++;
            p.user[0] = a; p.user[1] = c;
            if (c < at) { p.pass[0] = c + 1; p.pass[1] = at; } else none(p.pass, at);
            h = at + 1;
        } else { none(p.user, a); none(p.pass, a); }
        size_t hp = h;
        if (hp < e && u[hp] == '[') { while (hp < e && u[hp] != ']') hp++; if (hp < e) hp++; }
        else while (hp < e && u[hp] != ':') hp++;
        p.host[0] = h; p.host[1] = hp;
        if (hp < e && u[hp] == ':') { p.port[0] = hp + 1; p.port[1] = e; } else none(p.port, e);
        i = e;
    } else { none(p.user, i); none(p.pass, i); none(p.host, i); none(p.port, i); }
    size_t q = i; while (q < n && u[q] != '?' && u[q] != '#') q++;
    p.path[0] = i; p.path[1] = q;
    p.extra[0] = q; p.extra[1] = n;
    return true;
}
template bool tt_url_split<char>(const char *, size_t, tt_url_parts &);
template bool tt_url_split<WCHAR>(const WCHAR *, size_t, tt_url_parts &);

/* ---- async worker (serial strand multiplexed on a bounded Win32 callback thread pool) ---- */
namespace {
struct CbRescueNode {
    tt_http_worker *w = nullptr;
    CbRescueNode *next = nullptr;
};
struct CbWorkerState;
struct CbPool {
    static constexpr int MAX_IDLE = 16;
    static constexpr int IDLE_SEC = 30;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    std::unique_ptr<std::deque<tt_http_worker *>> q;
    CbRescueNode *rescue_head = nullptr;
    CbRescueNode *retired_nodes = nullptr;
    CbWorkerState *retired_states = nullptr;
    bool need_respawn = false;
    int idle = 0, claimed = 0, total = 0;
};
CbPool &cb_pool() { return HttpLazy<CbPool>::get(); }
static WINAPI DWORD cb_worker_main(void *);
static bool schedule_worker(tt_http_worker *w);
static void cb_drain_retired_host(void);
static void cb_drain_rescued(void);
TT_RETIRE_DRAIN_HOOK(g_cb_rescue_hook, cb_drain_retired_host)

static void cb_clear_stranded_worker(tt_http_worker *w)
{
    if (!w) return;
    tt::SysvScopedLock wlk(w->mu);
    w->running = false;
    pthread_cond_broadcast(&w->cv);
}

struct CbWorkerState {
    tt_http_worker *active_w = nullptr;
    CbRescueNode *rnode = nullptr;
    CbWorkerState *next_retired = nullptr;
    bool in_wait = false;
};

static void cb_repush_retired_nodes(void *arg)
{
    auto *list = static_cast<CbRescueNode *>(arg);
    if (!list) return;
    CbRescueNode *tail = list;
    while (tail->next) tail = tail->next;
    CbPool &p = cb_pool();
    {
        tt::PlainLock lk(p.mu);
        tail->next = p.retired_nodes;
        __atomic_store_n(&p.retired_nodes, list, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_cb_rescue_hook);
}
static void cb_repush_retired_states(void *arg)
{
    auto *list = static_cast<CbWorkerState *>(arg);
    if (!list) return;
    CbWorkerState *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    CbPool &p = cb_pool();
    {
        tt::PlainLock lk(p.mu);
        tail->next_retired = p.retired_states;
        __atomic_store_n(&p.retired_states, list, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_cb_rescue_hook);
}
static void cb_repush_rescued(void *arg)
{
    auto *list = static_cast<CbRescueNode *>(arg);
    if (!list) return;
    CbRescueNode *tail = list;
    while (tail->next) tail = tail->next;
    CbPool &p = cb_pool();
    tt::PlainLock lk(p.mu);
    tail->next = p.rescue_head;
    __atomic_store_n(&p.rescue_head, list, __ATOMIC_RELEASE);
}
static void cb_rearm_respawn(void *arg)
{
    if (!arg) return;
    CbPool &p = cb_pool();
    tt::PlainLock lk(p.mu);
    if (arg == (void *)2 && p.total > 0) p.total--;
    __atomic_store_n(&p.need_respawn, true, __ATOMIC_RELEASE);
}

/* Strictly host-only global retire hook: frees retired nodes/states only (never spawns threads). */
static void cb_drain_retired_host(void)
{
    CbPool &p = cb_pool();
    if (__builtin_expect(!__atomic_load_n(&p.retired_nodes, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&p.retired_states, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_cb_rescue_hook);
        return;
    }
    tt::UnwindUndo nodes_u(nullptr, cb_repush_retired_nodes, /*at_end=*/true);
    tt::UnwindUndo states_u(nullptr, cb_repush_retired_states, /*at_end=*/true);
    CbRescueNode *retired = nullptr;
    CbWorkerState *retired_st = nullptr;
    {
        tt::SysvScopedLock lk(p.mu);
        retired = p.retired_nodes;
        __atomic_store_n(&p.retired_nodes, (CbRescueNode *)nullptr, __ATOMIC_RELAXED);
        retired_st = p.retired_states;
        __atomic_store_n(&p.retired_states, (CbWorkerState *)nullptr, __ATOMIC_RELAXED);
        nodes_u.held(retired);
        states_u.held(retired_st);
    }
    while (retired) {
        CbRescueNode *cur = retired;
        {
            tt::NoStop ns;
            retired = cur->next;
            cur->next = nullptr;
            nodes_u.held(retired);
        }
        delete cur;
    }
    nodes_u.end();
    while (retired_st) {
        CbWorkerState *cur = retired_st;
        {
            tt::NoStop ns;
            retired_st = cur->next_retired;
            cur->next_retired = nullptr;
            states_u.held(retired_st);
        }
        delete cur;
    }
    states_u.end();
}

/* Local unlocked HTTP entry-point drain: frees retired host nodes and respawns rescued workers. */
static void cb_drain_rescued(void)
{
    cb_drain_retired_host();
    CbPool &p = cb_pool();
    if (__builtin_expect(!__atomic_load_n(&p.rescue_head, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&p.need_respawn, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) return;
    tt::UnwindUndo rescued_u(nullptr, cb_repush_rescued, /*at_end=*/true);
    tt::UnwindUndo respawn_u(nullptr, cb_rearm_respawn, /*at_end=*/true);
    CbRescueNode *rescued = nullptr;
    bool respawn = false;
    {
        tt::SysvScopedLock lk(p.mu);
        rescued = p.rescue_head;
        __atomic_store_n(&p.rescue_head, (CbRescueNode *)nullptr, __ATOMIC_RELAXED);
        respawn = p.need_respawn;
        __atomic_store_n(&p.need_respawn, false, __ATOMIC_RELAXED);
        rescued_u.held(rescued);
        if (respawn) respawn_u.held((void *)1);
    }
    if (tt_process_is_terminating()) {
        while (rescued) {
            CbRescueNode *cur = rescued;
            {
                tt::NoStop ns;
                rescued = cur->next;
                cur->next = nullptr;
                rescued_u.held(rescued);
            }
            tt_http_worker *w = cur->w;
            delete cur;
            cb_clear_stranded_worker(w);
        }
        if (respawn) {
            std::unique_ptr<std::deque<tt_http_worker *>> stranded;
            {
                tt::SysvScopedLock lk(p.mu);
                if (p.total == 0) stranded = std::move(p.q);
                respawn_u.held(nullptr);
            }
            if (stranded) for (tt_http_worker *w : *stranded) cb_clear_stranded_worker(w);
        }
        rescued_u.end();
        respawn_u.end();
        return;
    }
    while (rescued) {
        CbRescueNode *cur = rescued;
        {
            tt::NoStop ns;
            rescued = cur->next;
            cur->next = nullptr;
            rescued_u.held(rescued);
        }
        tt_http_worker *w = cur->w;
        delete cur;
        if (w && !schedule_worker(w)) cb_clear_stranded_worker(w);
    }
    if (respawn) {
        bool do_spawn = false;
        {
            tt::SysvScopedLock lk(p.mu);
            if (p.total == 0 && !http_dq_empty(p.q)) {
                p.total++;
                respawn_u.held((void *)2);
                do_spawn = true;
            } else {
                respawn_u.held(nullptr);
            }
        }
        if (do_spawn) {
            HANDLE t = nullptr;
            tt::Ref ho;
            {
                tt::NoStop ns;
                DWORD err = 0;
                t = tt_thread_create_internal(0, cb_worker_main, nullptr, 0, nullptr, &err);
                if (t) {
                    respawn_u.held(nullptr);
                    ho = tt::handle(t, TT_OBJ_THREAD);
                    if (ho) tt_handle_close_if(t, ho.get());
                }
            }
            if (!t) {
                std::unique_ptr<std::deque<tt_http_worker *>> stranded;
                {
                    tt::SysvScopedLock lk(p.mu);
                    p.total--;
                    if (p.total == 0) stranded = std::move(p.q);
                    respawn_u.held(nullptr);
                }
                if (stranded) for (tt_http_worker *w : *stranded) cb_clear_stranded_worker(w);
            }
        }
    }
    rescued_u.end();
    respawn_u.end();
}

static void cb_worker_job_undo(void *arg)
{
    auto *st = static_cast<CbWorkerState *>(arg);
    if (!st || !st->active_w) return;
    tt_http_worker *w = st->active_w;
    st->active_w = nullptr;
    bool need_rescue = false;
    {
        tt::PlainLock lk(w->mu);
        w->active = false;
        w->active_fid = 0;
        if ((!w->q.empty() || (w->quit && w->on_exit && !tt_process_is_terminating())) && st->rnode) {
            /* Keep w->running=true and hand off intrusively so queued jobs and on_exit still run */
            need_rescue = true;
        } else {
            w->running = false;
            pthread_cond_broadcast(&w->cv);
        }
    }
    if (need_rescue) {
        CbRescueNode *rn = st->rnode;
        st->rnode = nullptr;
        rn->w = w;
        CbPool &p = cb_pool();
        tt::PlainLock plk(p.mu);
        rn->next = p.rescue_head;
        __atomic_store_n(&p.rescue_head, rn, __ATOMIC_RELEASE);
        if (p.idle > 0) {
            p.idle--;
            p.claimed++;
            pthread_cond_signal(&p.cv);
        }
    }
}

static void cb_worker_pool_undo(void *arg)
{
    auto *st = static_cast<CbWorkerState *>(arg);
    if (!st) return;
    if (st->active_w) cb_worker_job_undo(st);
    CbPool &p = cb_pool();
    CbRescueNode *rn = st->rnode;
    st->rnode = nullptr;
    {
        tt::PlainLock lk(p.mu);
        if (st->in_wait) {
            if (p.claimed > 0) p.claimed--;
            else if (p.idle > 0) p.idle--;
        }
        if (p.total > 0) p.total--;
        if (p.total == 0 && (!http_dq_empty(p.q) || p.rescue_head)) {
            __atomic_store_n(&p.need_respawn, true, __ATOMIC_RELEASE);
        }
        if (rn) {
            rn->w = nullptr;
            rn->next = p.retired_nodes;
            __atomic_store_n(&p.retired_nodes, rn, __ATOMIC_RELEASE);
        }
        st->next_retired = p.retired_states;
        __atomic_store_n(&p.retired_states, st, __ATOMIC_RELEASE);
        tt_retire_drain_mark(&g_cb_rescue_hook);
    }
}

static void cb_inline_job_undo(void *arg)
{
    auto *st = static_cast<CbWorkerState *>(arg);
    if (!st) return;
    cb_worker_job_undo(st);
    CbRescueNode *rn = st->rnode;
    st->rnode = nullptr;
    CbPool &p = cb_pool();
    tt::PlainLock lk(p.mu);
    if (rn) {
        rn->w = nullptr;
        rn->next = p.retired_nodes;
        __atomic_store_n(&p.retired_nodes, rn, __ATOMIC_RELEASE);
    }
    st->next_retired = p.retired_states;
    __atomic_store_n(&p.retired_states, st, __ATOMIC_RELEASE);
    tt_retire_drain_mark(&g_cb_rescue_hook);
}

static WINAPI DWORD cb_worker_main(void *)
{
    CbPool &p = cb_pool();
    auto *st = new (std::nothrow) CbWorkerState;
    if (!st) {
        std::unique_ptr<std::deque<tt_http_worker *>> stranded;
        {
            tt::SysvScopedLock lk(p.mu);
            if (p.total > 0) p.total--;
            if (p.total == 0) stranded = std::move(p.q);
        }
        if (stranded) for (tt_http_worker *w : *stranded) cb_clear_stranded_worker(w);
        return 0;
    }
    st->rnode = new (std::nothrow) CbRescueNode;
    tt::UnwindUndo pool_undo(st, cb_worker_pool_undo, true);
    tt::UnwindUndo job_undo(nullptr, cb_worker_job_undo, true);
    for (;;) {
        tt_http_worker *w = nullptr;
        CbRescueNode *used_rn = nullptr;
        {
            tt::SysvScopedLock lk(p.mu);
            int64_t deadline_ns = -1;
            while (http_dq_empty(p.q) && !p.rescue_head) {
                if (p.idle >= CbPool::MAX_IDLE || tt_process_is_terminating()) {
                    p.total--;
                    pool_undo.held(nullptr);
                    lk.unlock();
                    job_undo.end();
                    pool_undo.end();
                    delete st->rnode;
                    delete st;
                    return 0;
                }
                if (deadline_ns < 0) {
                    tt_host_time t = tt_host_clock(CLOCK_MONOTONIC);
                    deadline_ns = (t.sec + CbPool::IDLE_SEC) * 1000000000LL + t.nsec;
                }
                p.idle++;
                st->in_wait = true;
                bool waited = tt_cond_wait_look(&p.cv, &p.mu, deadline_ns);
                st->in_wait = false;
                if (p.claimed > 0) p.claimed--; else p.idle--;
                if (!waited && http_dq_empty(p.q) && !p.rescue_head) {
                    p.total--;
                    pool_undo.held(nullptr);
                    lk.unlock();
                    job_undo.end();
                    pool_undo.end();
                    delete st->rnode;
                    delete st;
                    return 0;
                }
            }
            if (p.rescue_head) {
                used_rn = p.rescue_head;
                __atomic_store_n(&p.rescue_head, used_rn->next, __ATOMIC_RELAXED);
                w = used_rn->w;
            } else {
                w = p.q->front();
                p.q->pop_front();
            }
            st->active_w = w;
        }
        delete used_rn;

        for (;;) {
            std::function<void()> f;
            std::function<void()> last;
            bool done_worker = false;
            {
                tt::SysvScopedLock wlk(w->mu);
                if (w->q.empty()) {
                    if (w->quit) last = std::move(w->on_exit);
                    w->running = false;
                    st->active_w = nullptr;
                    pthread_cond_broadcast(&w->cv);
                    done_worker = true;
                } else {
                    f = std::move(w->q.front());
                    w->q.pop_front();
                    w->active = true;
                    w->active_fid = tt_fiber_id();
                    job_undo.held(st);
                }
            }
            if (done_worker) {
                if (last) last();   /* may free the worker */
                break;
            }
            f();
            job_undo.back();
            {
                tt::SysvScopedLock wlk(w->mu);
                w->active = false;
                w->active_fid = 0;
                job_undo.held(nullptr);
            }
        }
    }
}
static bool schedule_worker(tt_http_worker *w)
{
    CbPool &p = cb_pool();
    tt::Ref ho;
    {
        tt::NoStop ns;
        {
            tt::SysvScopedLock lk(p.mu);
            if (!http_dq_push(p.q, w)) return false;
            if (p.idle > 0) {
                p.idle--;
                p.claimed++;
                pthread_cond_signal(&p.cv);
                return true;
            }
            p.total++;
        }

        DWORD err = 0;
        HANDLE t = tt_thread_create_internal(0, cb_worker_main, nullptr, 0, nullptr, &err);
        if (t) {
            ho = tt::handle(t, TT_OBJ_THREAD);
            if (ho) tt_handle_close_if(t, ho.get());
            return true;
        }

        tt::SysvScopedLock lk(p.mu);
        p.total--;
        if (!p.q) return true;
        auto it = std::find(p.q->begin(), p.q->end(), w);
        if (it == p.q->end()) return true;
        if (p.total > 0) {
            if (p.idle > 0) { p.idle--; p.claimed++; pthread_cond_signal(&p.cv); }
            return true;
        }
        p.q->erase(it);
        return false;
    }
}
} // namespace
tt_http_worker::tt_http_worker() { pthread_mutex_init(&mu, nullptr); pthread_cond_init(&cv, nullptr); }
tt_http_worker::~tt_http_worker() { pthread_mutex_destroy(&mu); pthread_cond_destroy(&cv); }
void *tt_http_worker::inline_state_alloc()
{
    auto *st = new (std::nothrow) CbWorkerState;
    if (!st) return nullptr;
    st->rnode = new (std::nothrow) CbRescueNode;
    return st;
}
void tt_http_worker::inline_state_bind(void *st, tt_http_worker *w)
{
    if (st) static_cast<CbWorkerState *>(st)->active_w = w;
}
void tt_http_worker::inline_state_free(void *st)
{
    if (!st) return;
    auto *s = static_cast<CbWorkerState *>(st);
    delete s->rnode;
    delete s;
}
void tt_http_worker::inline_undo(void *arg)
{
    if (!arg) return;
    if ((uintptr_t)arg & 1u) {
        auto *w = reinterpret_cast<tt_http_worker *>((uintptr_t)arg & ~(uintptr_t)1u);
        tt::PlainLock lk(w->mu);
        w->active = false;
        w->active_fid = 0;
        w->running = false;
        pthread_cond_broadcast(&w->cv);
        return;
    }
    cb_inline_job_undo(arg);
}
void tt_http_worker::drain_rescued()
{
    cb_drain_rescued();
}
int tt_http_worker::try_enter_inline()
{
    cb_drain_rescued();
    uint64_t self = tt_fiber_id();
    tt::SysvScopedLock lk(mu);
    int st = 0;
    if (!quit && q.empty()) {
        if (!running) {
            running = true;
            active = true;
            active_fid = self;
            st = 2;
        } else if (active && active_fid == self) {
            st = 1;
        }
    }
    return st;
}
void tt_http_worker::leave_inline_guarded(tt::UnwindUndo *outer_u, void *st_in)
{
    auto *ist = static_cast<CbWorkerState *>(st_in);
    tt::UnwindUndo local_u(nullptr, inline_undo, /*at_end=*/true);
    tt::UnwindUndo *u = outer_u ? outer_u : &local_u;
    if (!outer_u) {
        tt::NoStop ns;
        if (ist) { ist->active_w = this; u->held(ist); }
        else u->held((void *)((uintptr_t)this | 1u));
    }
    for (;;) {
        bool has_jobs = false;
        std::function<void()> last;
        {
            tt::SysvScopedLock lk(mu);
            active = false;
            active_fid = 0;
            if (!q.empty()) {
                has_jobs = true;
            } else {
                if (quit) last = std::move(on_exit);
                running = false;
                u->end();
                pthread_cond_broadcast(&cv);
            }
        }
        if (!has_jobs) {
            inline_state_free(ist);
            if (last) last();   /* may free the worker */
            return;
        }
        /* Keep running=true so no other thread races into the strand; schedule worker pool. */
        bool scheduled = false;
        {
            tt::NoStop ns;
            scheduled = schedule_worker(this);
            if (scheduled) u->end();
        }
        if (scheduled) {
            inline_state_free(ist);
            return;
        }
        /* Thread creation failed with 0 pool threads alive: drain queued jobs here so strand never stalls. */
        if (!ist) {
            ist = static_cast<CbWorkerState *>(inline_state_alloc());
            if (ist) {
                tt::NoStop ns;
                ist->active_w = this;
                u->held(ist);
            }
        }
        std::function<void()> f;
        {
            tt::SysvScopedLock lk(mu);
            if (!q.empty()) {
                f = std::move(q.front());
                q.pop_front();
                active = true;
                active_fid = tt_fiber_id();
                if (ist) ist->active_w = this;
            }
        }
        if (!f) continue;
        f();
        u->back();
        {
            tt::SysvScopedLock lk(mu);
            active = false;
            active_fid = 0;
        }
    }
}
void tt_http_worker::leave_inline()
{
    leave_inline_guarded(nullptr, inline_state_alloc());
}
bool tt_http_worker::post(std::function<void()> f, tt::UnwindUndo *disarm_on_push)
{
    cb_drain_rescued();
    tt::UnwindUndo post_u(nullptr, inline_undo, /*at_end=*/true);
    bool need_sched = false;
    bool ok = true;
    {
        tt::NoStop ns;
        {
            tt::SysvScopedLock lk(mu);
            if (!tt::try_deque_push_ok(q)) return false;
            q.push_back(std::move(f));
            need_sched = !running;
            if (need_sched) running = true;
        }
        if (!need_sched) {
            if (disarm_on_push) disarm_on_push->end();
            return true;
        }
        ok = schedule_worker(this);
        if (ok) {
            if (disarm_on_push) disarm_on_push->end();
            return true;
        }
        tt::SysvScopedLock lk(mu);
        q.pop_front();
        post_u.held((void *)((uintptr_t)this | 1u));
    }
    /* Our job is popped; jobs other threads posted meanwhile saw running and were promised a run,
       so leave_inline_guarded hands them on like any strand owner. */
    void *st = inline_state_alloc();
    if (st) {
        tt::NoStop ns;
        inline_state_bind(st, this);
        post_u.held(st);
    }
    leave_inline_guarded(&post_u, st);
    return false;
}
void tt_http_worker::finish(std::function<void()> last)
{
    cb_drain_rescued();
    {
        tt::SysvScopedLock lk(mu);
        if (!running) { lk.unlock(); last(); return; }
        if (!active && q.empty()) {
            quit = true;
            while (running && !tt_process_only_exiter()) tt_cond_wait_look(&cv, &mu);
            lk.unlock();
            last();
            return;
        }
        on_exit = std::move(last);
        quit = true;
    }
}
