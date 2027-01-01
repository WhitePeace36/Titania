/* TLS peer & outbound certificate-chain helpers shared across schannel, winhttp, httpapi, wldap32, and webservices. */
#ifndef TT_TLS_CERTS_H
#define TT_TLS_CERTS_H

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <cstring>
#include <string>
#include <vector>
#include "guest_probe.h"
#include "try_alloc.h"

#define TT_TLS_CACHED_BUILTIN_(dll, name) ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })

static inline std::vector<std::string> tt_tls_sent_certs(const SSL *ssl)
{
    std::vector<std::string> ders;
    STACK_OF(X509) *sent = SSL_get_peer_cert_chain(ssl);
    for (int i = 0; i < sk_X509_num(sent); i++) {
        unsigned char *der = nullptr;
        if (int n = i2d_X509(sk_X509_value(sent, i), &der); n > 0) ders.emplace_back((const char *)der, (size_t)n);
        OPENSSL_free(der);
    }
    return ders;
}

/* Build a crypt32 CERT_CONTEXT for ders[0] backed by a memory store containing ders[1..N-1]
 * so CertGetCertificateChain(..., cert->hCertStore, ...) sees peer intermediate CAs. */
static inline const void *tt_tls_cert_context_from_ders(const std::vector<std::string> &ders)
{
    if (ders.empty() || ders[0].empty()) return nullptr;
    typedef void *(WINAPI *open_fn)(const char *, DWORD, ULONG_PTR, DWORD, const void *);
    typedef BOOL (WINAPI *add_fn)(void *, DWORD, const BYTE *, DWORD, DWORD, const void **);
    typedef BOOL (WINAPI *close_fn)(void *, DWORD);
    auto pOpen = (open_fn)TT_TLS_CACHED_BUILTIN_("crypt32", "CertOpenStore");
    auto pAdd = (add_fn)TT_TLS_CACHED_BUILTIN_("crypt32", "CertAddEncodedCertificateToStore");
    auto pClose = (close_fn)TT_TLS_CACHED_BUILTIN_("crypt32", "CertCloseStore");
    if (!pOpen || !pAdd) return nullptr;
    DWORD saved_err = tt_get_last_error();
    void *store = pOpen((const char *)(uintptr_t)2 /* CERT_STORE_PROV_MEMORY */, 0, 0, 0, nullptr);
    if (!store) { tt_set_last_error(saved_err); return nullptr; }
    for (size_t i = 1; i < ders.size(); i++) {
        if (!ders[i].empty() && ders[i].size() <= UINT32_MAX)
            pAdd(store, 0x10001u, (const BYTE *)ders[i].data(), (DWORD)ders[i].size(), 4 /* CERT_STORE_ADD_ALWAYS */, nullptr);
    }
    const void *ctx = nullptr;
    if (ders[0].size() <= UINT32_MAX)
        pAdd(store, 0x10001u, (const BYTE *)ders[0].data(), (DWORD)ders[0].size(), 4 /* CERT_STORE_ADD_ALWAYS */, &ctx);
    if (pClose) pClose(store, 0);   /* the returned CERT_CONTEXT keeps the memory store alive */
    tt_set_last_error(saved_err);
    return ctx;
}

/* Build a crypt32 CERT_CONTEXT for leaf backed by a memory store holding non-leaf certs from chain. */
static inline const void *tt_tls_cert_context_with_chain(X509 *leaf, STACK_OF(X509) *chain)
{
    if (!leaf) return nullptr;
    std::vector<std::string> ders;
    unsigned char *der = nullptr;
    int n = i2d_X509(leaf, &der);
    if (n <= 0 || !der) { OPENSSL_free(der); return nullptr; }
    ders.emplace_back((const char *)der, (size_t)n);
    OPENSSL_free(der);
    for (int i = 0; chain && i < sk_X509_num(chain); i++) {
        X509 *x = sk_X509_value(chain, i);
        if (!x || X509_cmp(x, leaf) == 0) continue;
        unsigned char *ider = nullptr;
        int in = i2d_X509(x, &ider);
        if (in > 0 && ider) ders.emplace_back((const char *)ider, (size_t)in);
        OPENSSL_free(ider);
    }
    return tt_tls_cert_context_from_ders(ders);
}

/* Extract ordered intermediate CA X509s for leaf from cert_ctx->hCertStore (and system CA stores if needed).
 * Caller owns returned X509* references and must X509_free each element. Stops before self-signed roots. */
static inline std::vector<X509 *> tt_cert_store_intermediates_x509(const void *cert_ctx, X509 *leaf)
{
    std::vector<X509 *> out;
    if (!cert_ctx || !leaf) return out;
    if (X509_check_issued(leaf, leaf) == X509_V_OK) return out;

    struct CertCtxView {
        DWORD dwCertEncodingType;
        const BYTE *pbCertEncoded;
        DWORD cbCertEncoded;
        void *pCertInfo;
        void *hCertStore;
    };
    CertCtxView cc{};
    if (!tt_probe_peek_copy(&cc, cert_ctx, sizeof cc)) return out;

    typedef const void *(WINAPI *enum_fn)(void *, const void *);
    typedef void *(WINAPI *open_fn)(const char *, DWORD, ULONG_PTR, DWORD, const void *);
    typedef BOOL (WINAPI *close_fn)(void *, DWORD);
    auto pEnum = (enum_fn)TT_TLS_CACHED_BUILTIN_("crypt32", "CertEnumCertificatesInStore");
    auto pOpen = (open_fn)TT_TLS_CACHED_BUILTIN_("crypt32", "CertOpenStore");
    auto pClose = (close_fn)TT_TLS_CACHED_BUILTIN_("crypt32", "CertCloseStore");
    if (!pEnum) return out;

    DWORD saved_err = tt_get_last_error();
    std::vector<X509 *> cands;
    auto collect_store = [&](void *store) {
        if (!store) return;
        const void *cur = nullptr;
        while ((cur = pEnum(store, cur)) != nullptr) {
            CertCtxView item{};
            if (!tt_probe_peek_copy(&item, cur, sizeof item)) continue;
            if (!item.pbCertEncoded || !item.cbCertEncoded ||
                (sizeof(long) < 8 && item.cbCertEncoded > (DWORD)LONG_MAX) ||
                !tt_mem_readable(item.pbCertEncoded, item.cbCertEncoded))
                continue;
            std::vector<unsigned char> der;
            if (!tt::try_vec_grow(der, item.cbCertEncoded)) continue;
            der.resize(item.cbCertEncoded);
            if (!tt_probe_peek_copy(der.data(), item.pbCertEncoded, item.cbCertEncoded)) continue;
            const unsigned char *p = der.data();
            X509 *x = d2i_X509(nullptr, &p, (long)der.size());
            if (!x) continue;
            bool dup = (X509_cmp(x, leaf) == 0);
            for (X509 *e : cands) { if (!dup && X509_cmp(x, e) == 0) { dup = true; break; } }
            if (dup || !tt::try_vec_grow(cands, cands.size() + 1)) X509_free(x);
            else cands.push_back(x);
        }
    };

    collect_store(cc.hCertStore);
    bool checked_sys_ca = false;
    X509 *cur = leaf;
    for (int hop = 0; hop < 16; hop++) {
        if (X509_check_issued(cur, cur) == X509_V_OK) break;
        auto find_issuer = [&]() -> X509 * {
            X509 *fallback = nullptr;
            for (X509 *cand : cands) {
                if (X509_cmp(cand, cur) == 0) continue;
                bool seen = false;
                for (X509 *a : out) { if (X509_cmp(a, cand) == 0) { seen = true; break; } }
                if (seen) continue;
                if (X509_check_issued(cand, cur) == X509_V_OK) return cand;
                if (!fallback &&
                    X509_NAME_cmp(X509_get_subject_name(cand), X509_get_issuer_name(cur)) == 0 &&
                    X509_NAME_cmp(X509_get_subject_name(cand), X509_get_issuer_name(cand)) != 0)
                    fallback = cand;
            }
            return fallback;
        };
        X509 *iss = find_issuer();
        if (!iss && !checked_sys_ca && pOpen && pClose) {
            checked_sys_ca = true;
            const DWORD locs[2] = { 0x00010000u /* CURRENT_USER */, 0x00020000u /* LOCAL_MACHINE */ };
            for (DWORD loc : locs) {
                void *st = pOpen((const char *)(uintptr_t)10 /* CERT_STORE_PROV_SYSTEM_W */,
                                 0, 0, loc | 0x00008000u /* READONLY */, u"CA");
                if (st) { collect_store(st); pClose(st, 0); }
            }
            iss = find_issuer();
        }
        if (!iss) break;
        if (X509_check_issued(iss, iss) == X509_V_OK) break;   /* omit self-signed root */
        if (!tt::try_vec_grow(out, out.size() + 1) || X509_up_ref(iss) != 1) break;
        out.push_back(iss);
        cur = iss;
    }

    for (X509 *x : cands) X509_free(x);
    ERR_clear_error();
    tt_set_last_error(saved_err);
    return out;
}

static inline std::vector<std::string> tt_cert_store_intermediates_der(const void *cert_ctx, X509 *leaf)
{
    std::vector<X509 *> xs = tt_cert_store_intermediates_x509(cert_ctx, leaf);
    std::vector<std::string> ders;
    bool ok = tt::try_vec_grow(ders, xs.size());
    for (X509 *x : xs) {
        if (ok) {
            unsigned char *der = nullptr;
            int n = i2d_X509(x, &der);
            if (n > 0 && der) {
                std::string s;
                if (tt::try_str_reset_resize(s, (size_t)n)) {
                    memcpy(s.data(), der, (size_t)n);
                    ders.push_back(std::move(s));
                }
            }
            OPENSSL_free(der);
        }
        X509_free(x);
    }
    return ders;
}

#undef TT_TLS_CACHED_BUILTIN_
#endif
