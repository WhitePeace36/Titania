/*
 * The write side of a TLS connection that is read and written at the same time on a non-blocking socket. If OpenSSL writes to
 * the socket itself, a full socket leaves it with half a record, and an SSL_read that then has to answer a KeyUpdate cannot:
 * the connection ends. So its records go to memory, and from there to the socket.
 *
 *   tt_tls_out_init   once the handshake is done (SSL_set_fd would undo it; SSL_set_rfd does not)
 *   tt_tls_flush      after every SSL_read, SSL_write and SSL_shutdown, under the lock that guards the SSL.
 *                     1: all is out, 0: the socket is full (poll for POLLOUT), -1: the connection is gone.
 *                     The next SSL_write only after a 1, or the memory grows without end.
 *
 * SSL_read takes one record per call from here on: SSL_ERROR_WANT_READ can also mean that the record was no data (a KeyUpdate,
 * a session ticket) and more is there. A poll tells; the caller looks at its deadline and at an end before it calls again.
 */
#ifndef TT_TLS_OUT_H
#define TT_TLS_OUT_H

#include <algorithm>
#include <cerrno>
#include <openssl/ssl.h>
#include <sys/socket.h>

static inline bool tt_tls_out_init(SSL *ssl)
{
    BIO *mem = BIO_new(BIO_s_mem());
    if (mem) SSL_set0_wbio(ssl, mem);
    /* or one call goes on as long as the peer sends KeyUpdates: no flush, no deadline, and the caller's lock is held */
    SSL_clear_mode(ssl, SSL_MODE_AUTO_RETRY);
    return mem != nullptr;
}

static inline int tt_tls_flush(SSL *ssl)
{
    BIO *out = SSL_get_wbio(ssl);
    char *p = nullptr;
    for (long n; (n = BIO_get_mem_data(out, &p)) > 0;) {   /* (0 for a socket: before tt_tls_out_init) */
        ssize_t sent = send(SSL_get_rfd(ssl), p, (size_t)n, MSG_NOSIGNAL);
        if (sent < 0 && errno == EINTR) continue;
        /* (a peer that only asks for answers and never reads them does not get more than 1 MB of memory) */
        if (sent < 0) return (errno == EAGAIN || errno == EWOULDBLOCK) && n < 1 << 20 ? 0 : -1;
        char sink[16384];
        while (sent > 0) sent -= BIO_read(out, sink, (int)std::min<ssize_t>(sent, (ssize_t)sizeof sink));
    }
    return 1;
}

#endif
