/* The certificates the other side of a TLS connection sent, its own first, as DER: what tt_tls_revocation (crypt_chain.cpp) takes. */
#ifndef TT_TLS_CERTS_H
#define TT_TLS_CERTS_H

#include <openssl/ssl.h>
#include <string>
#include <vector>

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

#endif
