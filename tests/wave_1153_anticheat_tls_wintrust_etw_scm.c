/*
 * wave_1153_anticheat_tls_wintrust_etw_scm.c — Anti-Cheat Bug-Hunt Audit 3 regression tests:
 *   1. Schannel post-handshake SECBUFFER_EXTRA trapped in c->rb (client & server).
 *   2. WinHTTP chunked streaming uploads, slow-upload timeout refresh, MAXREDIRS & SECURE_PROTOCOLS.
 *   3. CryptMsg / WinTrust malformed PKCS#7 & timestamp NULL-deref safety + RSA-PSS verification.
 *   4. Schannel TLS 1.3 SCH_CREDENTIALS v5, mTLS client certs + LOCAL_CERT_CONTEXT, DTLS 1.2 13-byte hdr.
 *   5. WinTrust WTD_CHOICE_CERT (+ pahStores + wvt_state) & PE Authenticode sorted-section hash.
 *   6. BCrypt chained AEAD AAD (GCM & CCM) + cbAAD tracking.
 *   7. ETW real-time ProcessTrace blocking/wakeup on EventWrite/StopTrace/CloseTrace + pointer probes.
 *   8. SCM ControlServiceEx 9-DWORD SERVICE_STATUS_PROCESS & StartService of a deleted service (ERROR_SERVICE_DISABLED).
 *   9. BCrypt PAD_PSS negative-sentinel salt rejection & BCryptDuplicateKey asymmetric locking.
 *  10. WinTrust CryptCATAdminAcquireContext(2) PAGE_READONLY write-probe & calc_hash bounds.
 */
#define _WIN32_WINNT 0x0A00
#define SECURITY_WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <schannel.h>
#include <security.h>
#include <sspi.h>
#include <bcrypt.h>
#include <evntprov.h>
#include <evntrace.h>
#include <evntcons.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypt32_fixtures.h"

#ifndef SP_PROT_TLS1_3_SERVER
#define SP_PROT_TLS1_3_SERVER 0x00001000
#endif
#ifndef SP_PROT_TLS1_3_CLIENT
#define SP_PROT_TLS1_3_CLIENT 0x00002000
#endif
#ifndef SP_PROT_DTLS_SERVER
#define SP_PROT_DTLS_SERVER 0x00010000
#endif
#ifndef SP_PROT_DTLS_CLIENT
#define SP_PROT_DTLS_CLIENT 0x00020000
#endif
#ifndef SP_PROT_DTLS1_2_SERVER
#define SP_PROT_DTLS1_2_SERVER 0x00040000
#endif
#ifndef SP_PROT_DTLS1_2_CLIENT
#define SP_PROT_DTLS1_2_CLIENT 0x00080000
#endif
#ifndef ASC_REQ_MUTUAL_AUTH
#define ASC_REQ_MUTUAL_AUTH 0x00000002
#endif
#ifndef BCRYPT_AUTH_MODE_IN_PROGRESS_FLAG
#define BCRYPT_AUTH_MODE_IN_PROGRESS_FLAG 0x00000002
#endif

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef struct {
    DWORD cAlpnIds;
    void *rgstrAlpnIds;
    DWORD grbitDisabledProtocols;
    DWORD cDisabledCrypto;
    void *pDisabledCrypto;
    DWORD dwFlags;
} T_TLS_PARAMETERS;

typedef struct {
    DWORD dwVersion;
    DWORD dwCredFormat;
    DWORD cCreds;
    const PCCERT_CONTEXT *paCred;
    HCERTSTORE hRootStore;
    DWORD cMappers;
    void **aphMappers;
    DWORD dwSessionLifespan;
    DWORD dwFlags;
    DWORD cTlsParameters;
    T_TLS_PARAMETERS *pTlsParameters;
} T_SCH_CREDENTIALS;

/* Import fx_leaf_pfx (leaf cert + private key) into an ephemeral memory store */
static HCERTSTORE import_test_pfx(PCCERT_CONTEXT *out_cert)
{
    *out_cert = NULL;
    CRYPT_DATA_BLOB pfx = { (DWORD)sizeof(fx_leaf_pfx), (BYTE *)fx_leaf_pfx };
    HCERTSTORE st = PFXImportCertStore(&pfx, L"titania", PKCS12_NO_PERSIST_KEY);
    if (!st) return NULL;
    PCCERT_CONTEXT c = NULL;
    while ((c = CertEnumCertificatesInStore(st, c)) != NULL) {
        HCRYPTPROV_OR_NCRYPT_KEY_HANDLE hk = 0;
        DWORD ks = 0;
        BOOL mf = FALSE;
        if (CryptAcquireCertificatePrivateKey(c, CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_SILENT_FLAG,
                                              NULL, &hk, &ks, &mf)) {
            if (mf && hk) {
                if (ks != CERT_NCRYPT_KEY_SPEC) CryptReleaseContext(hk, 0);
            }
            *out_cert = CertDuplicateCertificateContext(c);
            CertFreeCertificateContext(c);
            break;
        }
    }
    return st;
}

/* Helper: encrypt one plaintext message into `out`, returning total record length */
static int tls_encrypt_one(CtxtHandle *ctx, const void *plain, DWORD plen, BYTE *out, DWORD ocap)
{
    SecPkgContext_StreamSizes sz;
    if (QueryContextAttributesA(ctx, SECPKG_ATTR_STREAM_SIZES, &sz) != SEC_E_OK) return -1;
    if (sz.cbHeader + plen + sz.cbTrailer > ocap) return -1;
    memcpy(out + sz.cbHeader, plain, plen);
    SecBuffer b[4] = {
        { sz.cbHeader, SECBUFFER_STREAM_HEADER, out },
        { plen, SECBUFFER_DATA, out + sz.cbHeader },
        { sz.cbTrailer, SECBUFFER_STREAM_TRAILER, out + sz.cbHeader + plen },
        { 0, SECBUFFER_EMPTY, NULL }
    };
    SecBufferDesc d = { SECBUFFER_VERSION, 4, b };
    if (EncryptMessage(ctx, 0, &d, 0) != SEC_E_OK) return -1;
    return (int)(b[0].cbBuffer + b[1].cbBuffer + b[2].cbBuffer);
}

/* Drive an in-memory Schannel handshake; optionally append an encrypted post-handshake record
 * onto the final server->client or client->server handshake token to test SECBUFFER_EXTRA! */
static int run_mem_handshake(CredHandle *ccred, CredHandle *scred, CtxtHandle *cctx, CtxtHandle *sctx,
                             DWORD creq, DWORD sreq,
                             const char *srv_piggyback, BYTE *cli_extra_out, DWORD *cli_extra_len,
                             const char *cli_piggyback, BYTE *srv_extra_out, DWORD *srv_extra_len)
{
    BYTE c2s[65536], s2c[65536];
    DWORD c2s_len = 0, s2c_len = 0;
    int c_started = 0, s_started = 0, c_done = 0, s_done = 0;
    int s_piggy_sent = 0, c_piggy_sent = 0;
    if (cli_extra_len) *cli_extra_len = 0;
    if (srv_extra_len) *srv_extra_len = 0;

    for (int iter = 0; iter < 16 && !(c_done && s_done); iter++) {
        if (!c_done) {
            SecBuffer ib[2] = { { s2c_len, SECBUFFER_TOKEN, s2c }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBufferDesc id = { SECBUFFER_VERSION, 2, ib };
            SecBuffer ob = { 0, SECBUFFER_TOKEN, NULL };
            SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
            DWORD attr = 0;
            SECURITY_STATUS st = InitializeSecurityContextA(
                ccred, c_started ? cctx : NULL, (SEC_CHAR *)"localhost", creq, 0, 0,
                c_started ? &id : NULL, 0, c_started ? NULL : cctx, &od, &attr, NULL);
            c_started = 1;
            if (ob.cbBuffer && ob.pvBuffer) {
                if (c2s_len + ob.cbBuffer <= sizeof(c2s)) {
                    memcpy(c2s + c2s_len, ob.pvBuffer, ob.cbBuffer);
                    c2s_len += ob.cbBuffer;
                }
                FreeContextBuffer(ob.pvBuffer);
            }
            if (ib[1].BufferType == SECBUFFER_EXTRA && ib[1].cbBuffer <= s2c_len) {
                DWORD ex = ib[1].cbBuffer;
                memmove(s2c, s2c + s2c_len - ex, ex);
                s2c_len = ex;
            } else if (st != SEC_E_INCOMPLETE_MESSAGE) {
                s2c_len = 0;
            }
            if (st == SEC_E_OK) {
                c_done = 1;
                if (cli_extra_out && cli_extra_len && s2c_len) {
                    memcpy(cli_extra_out, s2c, s2c_len);
                    *cli_extra_len = s2c_len;
                    s2c_len = 0;
                }
                if (cli_piggyback && !c_piggy_sent) {
                    int n = tls_encrypt_one(cctx, cli_piggyback, (DWORD)strlen(cli_piggyback),
                                            c2s + c2s_len, (DWORD)(sizeof(c2s) - c2s_len));
                    if (n > 0) { c2s_len += (DWORD)n; c_piggy_sent = 1; }
                }
            } else if (st != SEC_I_CONTINUE_NEEDED && st != SEC_E_INCOMPLETE_MESSAGE) {
                return (int)st;
            }
        }
        if (!s_done && c2s_len > 0) {
            SecBuffer ib[2] = { { c2s_len, SECBUFFER_TOKEN, c2s }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBufferDesc id = { SECBUFFER_VERSION, 2, ib };
            SecBuffer ob = { 0, SECBUFFER_TOKEN, NULL };
            SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
            DWORD attr = 0;
            SECURITY_STATUS st = AcceptSecurityContext(
                scred, s_started ? sctx : NULL, &id, sreq, 0,
                s_started ? NULL : sctx, &od, &attr, NULL);
            s_started = 1;
            if (ob.cbBuffer && ob.pvBuffer) {
                if (s2c_len + ob.cbBuffer <= sizeof(s2c)) {
                    memcpy(s2c + s2c_len, ob.pvBuffer, ob.cbBuffer);
                    s2c_len += ob.cbBuffer;
                }
                FreeContextBuffer(ob.pvBuffer);
            }
            if (ib[1].BufferType == SECBUFFER_EXTRA && ib[1].cbBuffer <= c2s_len) {
                DWORD ex = ib[1].cbBuffer;
                memmove(c2s, c2s + c2s_len - ex, ex);
                c2s_len = ex;
            } else if (st != SEC_E_INCOMPLETE_MESSAGE) {
                c2s_len = 0;
            }
            if (st == SEC_E_OK) {
                s_done = 1;
                if (srv_extra_out && srv_extra_len && c2s_len) {
                    memcpy(srv_extra_out, c2s, c2s_len);
                    *srv_extra_len = c2s_len;
                    c2s_len = 0;
                }
                if (srv_piggyback && !s_piggy_sent) {
                    int n = tls_encrypt_one(sctx, srv_piggyback, (DWORD)strlen(srv_piggyback),
                                            s2c + s2c_len, (DWORD)(sizeof(s2c) - s2c_len));
                    if (n > 0) { s2c_len += (DWORD)n; s_piggy_sent = 1; }
                }
            } else if (st != SEC_I_CONTINUE_NEEDED && st != SEC_E_INCOMPLETE_MESSAGE) {
                return (int)st;
            }
        }
    }
    return (c_done && s_done) ? SEC_E_OK : -1;
}

/* ============================================================================
 * 1 & 4. Schannel: post-handshake SECBUFFER_EXTRA, TLS 1.3 v5, mTLS, DTLS 13B
 * ============================================================================ */
static void test_schannel_fixes(void)
{
    PCCERT_CONTEXT cert = NULL;
    HCERTSTORE st = import_test_pfx(&cert);
    CHECK(st && cert, "import_test_pfx failed");
    if (!st || !cert) return;

    DWORD creq = ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM | ISC_REQ_CONFIDENTIALITY | ISC_REQ_MANUAL_CRED_VALIDATION;
    DWORD sreq = ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM | ASC_REQ_CONFIDENTIALITY;

    /* 1A. Post-handshake SECBUFFER_EXTRA on client (server Finished + AppData in one buffer) */
    {
        SCHANNEL_CRED cc = { 0 }, sc = { 0 };
        cc.dwVersion = SCHANNEL_CRED_VERSION;
        cc.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_DISABLE_RECONNECTS;
        cc.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
        sc.dwVersion = SCHANNEL_CRED_VERSION;
        sc.cCreds = 1; sc.paCred = &cert;
        sc.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
        CredHandle ccred, scred; CtxtHandle cctx, sctx; TimeStamp exp;
        CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &cc, NULL, NULL, &ccred, &exp) == SEC_E_OK, "1A client cred");
        CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_INBOUND, NULL, &sc, NULL, NULL, &scred, &exp) == SEC_E_OK, "1A server cred");

        BYTE ex[1024]; DWORD exlen = 0;
        const char *msg = "POST-HANDSHAKE-FROM-SERVER";
        int hr = run_mem_handshake(&ccred, &scred, &cctx, &sctx, creq, sreq, msg, ex, &exlen, NULL, NULL, NULL);
        CHECK(hr == SEC_E_OK, "1A handshake rc=%#x", hr);
        CHECK(exlen > 0, "1A client must receive SECBUFFER_EXTRA for post-handshake record (got %lu)", exlen);
        if (hr == SEC_E_OK && exlen > 0) {
            SecBuffer db[4] = { { exlen, SECBUFFER_DATA, ex }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBufferDesc dd = { SECBUFFER_VERSION, 4, db };
            SECURITY_STATUS ds = DecryptMessage(&cctx, &dd, 0, NULL);
            CHECK(ds == SEC_E_OK && db[1].BufferType == SECBUFFER_DATA &&
                  db[1].cbBuffer == strlen(msg) && memcmp(db[1].pvBuffer, msg, strlen(msg)) == 0,
                  "1A client DecryptMessage(EXTRA) ds=%#lx len=%lu", ds, db[1].cbBuffer);
        }
        DeleteSecurityContext(&cctx); DeleteSecurityContext(&sctx);
        FreeCredentialsHandle(&ccred); FreeCredentialsHandle(&scred);
    }

    /* 1B. Post-handshake SECBUFFER_EXTRA on server (TLS 1.3 client Finished + AppData in one buffer) */
    {
        T_SCH_CREDENTIALS cc5 = { 0 }, sc5 = { 0 };
        cc5.dwVersion = 5; cc5.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_DISABLE_RECONNECTS;
        sc5.dwVersion = 5; sc5.cCreds = 1; sc5.paCred = &cert;
        CredHandle ccred, scred; CtxtHandle cctx, sctx; TimeStamp exp;
        CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &cc5, NULL, NULL, &ccred, &exp) == SEC_E_OK, "1B v5 client cred");
        CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_INBOUND, NULL, &sc5, NULL, NULL, &scred, &exp) == SEC_E_OK, "1B v5 server cred");

        BYTE ex[1024]; DWORD exlen = 0;
        const char *msg = "POST-HANDSHAKE-FROM-CLIENT-TLS13";
        int hr = run_mem_handshake(&ccred, &scred, &cctx, &sctx, creq, sreq, NULL, NULL, NULL, msg, ex, &exlen);
        CHECK(hr == SEC_E_OK, "1B TLS 1.3 handshake rc=%#x", hr);
        if (hr == SEC_E_OK) {
            SecPkgContext_ConnectionInfo ci = { 0 };
            CHECK(QueryContextAttributesA(&cctx, SECPKG_ATTR_CONNECTION_INFO, &ci) == SEC_E_OK &&
                  ci.dwProtocol == SP_PROT_TLS1_3_CLIENT,
                  "4A SCH_CREDENTIALS v5 must negotiate TLS 1.3 (got %#lx)", ci.dwProtocol);
            CHECK(exlen > 0, "1B server must receive SECBUFFER_EXTRA (got %lu)", exlen);
            if (exlen > 0) {
                SecBuffer db[4] = { { exlen, SECBUFFER_DATA, ex }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL } };
                SecBufferDesc dd = { SECBUFFER_VERSION, 4, db };
                SECURITY_STATUS ds = DecryptMessage(&sctx, &dd, 0, NULL);
                CHECK(ds == SEC_E_OK && db[1].BufferType == SECBUFFER_DATA &&
                      db[1].cbBuffer == strlen(msg) && memcmp(db[1].pvBuffer, msg, strlen(msg)) == 0,
                      "1B server DecryptMessage(EXTRA) ds=%#lx len=%lu", ds, db[1].cbBuffer);
            }
        }
        DeleteSecurityContext(&cctx); DeleteSecurityContext(&sctx);
        FreeCredentialsHandle(&ccred); FreeCredentialsHandle(&scred);
    }

    /* 4A. SCH_CREDENTIALS v5 grbitDisabledProtocols (disable TLS 1.3 -> negotiates TLS 1.2; all disabled -> ALGORITHM_MISMATCH) */
    {
        T_TLS_PARAMETERS tp = { 0 };
        tp.grbitDisabledProtocols = SP_PROT_TLS1_3_CLIENT;
        T_SCH_CREDENTIALS cc5 = { 0 }, sc5 = { 0 };
        cc5.dwVersion = 5; cc5.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_DISABLE_RECONNECTS;
        cc5.cTlsParameters = 1; cc5.pTlsParameters = &tp;
        sc5.dwVersion = 5; sc5.cCreds = 1; sc5.paCred = &cert;
        CredHandle ccred, scred; CtxtHandle cctx, sctx; TimeStamp exp;
        CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &cc5, NULL, NULL, &ccred, &exp) == SEC_E_OK, "4A disabled-1.3 client cred");
        CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_INBOUND, NULL, &sc5, NULL, NULL, &scred, &exp) == SEC_E_OK, "4A server cred");
        SecPkgCred_SupportedProtocols sp = { 0 };
        CHECK(QueryCredentialsAttributesA(&ccred, SECPKG_ATTR_SUPPORTED_PROTOCOLS, &sp) == SEC_E_OK &&
              !(sp.grbitProtocol & SP_PROT_TLS1_3_CLIENT) && (sp.grbitProtocol & SP_PROT_TLS1_2_CLIENT),
              "4A supported protocols=%#lx", sp.grbitProtocol);
        int hr = run_mem_handshake(&ccred, &scred, &cctx, &sctx, creq, sreq, NULL, NULL, NULL, NULL, NULL, NULL);
        CHECK(hr == SEC_E_OK, "4A disabled-1.3 handshake rc=%#x", hr);
        if (hr == SEC_E_OK) {
            SecPkgContext_ConnectionInfo ci = { 0 };
            CHECK(QueryContextAttributesA(&cctx, SECPKG_ATTR_CONNECTION_INFO, &ci) == SEC_E_OK &&
                  ci.dwProtocol == SP_PROT_TLS1_2_CLIENT,
                  "4A disabled-1.3 must negotiate TLS 1.2 (got %#lx)", ci.dwProtocol);
        }
        DeleteSecurityContext(&cctx); DeleteSecurityContext(&sctx);
        FreeCredentialsHandle(&ccred); FreeCredentialsHandle(&scred);

        tp.grbitDisabledProtocols = 0xFFFFFFFFu;
        CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &cc5, NULL, NULL, &ccred, &exp) == SEC_E_ALGORITHM_MISMATCH,
              "4A all-disabled must fail SEC_E_ALGORITHM_MISMATCH");
    }

    /* 4B. mTLS client certificate + SECPKG_ATTR_LOCAL_CERT_CONTEXT */
    {
        SCHANNEL_CRED cc = { 0 }, sc = { 0 };
        cc.dwVersion = SCHANNEL_CRED_VERSION;
        cc.cCreds = 1; cc.paCred = &cert;
        cc.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_DISABLE_RECONNECTS;
        cc.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
        sc.dwVersion = SCHANNEL_CRED_VERSION;
        sc.cCreds = 1; sc.paCred = &cert;
        sc.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
        CredHandle ccred, scred; CtxtHandle cctx, sctx; TimeStamp exp;
        CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &cc, NULL, NULL, &ccred, &exp) == SEC_E_OK, "4B mTLS client cred");
        CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_INBOUND, NULL, &sc, NULL, NULL, &scred, &exp) == SEC_E_OK, "4B mTLS server cred");
        int hr = run_mem_handshake(&ccred, &scred, &cctx, &sctx, creq, sreq | ASC_REQ_MUTUAL_AUTH,
                                   NULL, NULL, NULL, NULL, NULL, NULL);
        CHECK(hr == SEC_E_OK, "4B mTLS handshake rc=%#x", hr);
        if (hr == SEC_E_OK) {
            PCCERT_CONTEXT local_c = NULL, srv_peer = NULL;
            CHECK(QueryContextAttributesA(&cctx, SECPKG_ATTR_LOCAL_CERT_CONTEXT, &local_c) == SEC_E_OK && local_c != NULL,
                  "4B client LOCAL_CERT_CONTEXT");
            if (local_c) {
                CHECK(local_c->cbCertEncoded == cert->cbCertEncoded &&
                      memcmp(local_c->pbCertEncoded, cert->pbCertEncoded, cert->cbCertEncoded) == 0,
                      "4B LOCAL_CERT_CONTEXT DER matches client cert");
                CertFreeCertificateContext(local_c);
            }
            CHECK(QueryContextAttributesA(&sctx, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &srv_peer) == SEC_E_OK && srv_peer != NULL,
                  "4B server REMOTE_CERT_CONTEXT receives client cert");
            if (srv_peer) {
                CHECK(srv_peer->cbCertEncoded == cert->cbCertEncoded &&
                      memcmp(srv_peer->pbCertEncoded, cert->pbCertEncoded, cert->cbCertEncoded) == 0,
                      "4B server REMOTE_CERT_CONTEXT DER matches client cert");
                CertFreeCertificateContext(srv_peer);
            }
        }
        DeleteSecurityContext(&cctx); DeleteSecurityContext(&sctx);
        FreeCredentialsHandle(&ccred); FreeCredentialsHandle(&scred);
    }

    /* 4C. DTLS 1.2 13-byte record header in record_overhead / EncryptMessage / DecryptMessage */
    {
        SCHANNEL_CRED cc = { 0 }, sc = { 0 };
        cc.dwVersion = SCHANNEL_CRED_VERSION;
        cc.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_DISABLE_RECONNECTS;
        cc.grbitEnabledProtocols = SP_PROT_DTLS1_2_CLIENT;
        sc.dwVersion = SCHANNEL_CRED_VERSION;
        sc.cCreds = 1; sc.paCred = &cert;
        sc.grbitEnabledProtocols = SP_PROT_DTLS1_2_SERVER;
        CredHandle ccred, scred; CtxtHandle cctx, sctx; TimeStamp exp;
        CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &cc, NULL, NULL, &ccred, &exp) == SEC_E_OK, "4C DTLS client cred");
        CHECK(AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_INBOUND, NULL, &sc, NULL, NULL, &scred, &exp) == SEC_E_OK, "4C DTLS server cred");
        DWORD dcreq = ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_DATAGRAM | ISC_REQ_CONFIDENTIALITY | ISC_REQ_MANUAL_CRED_VALIDATION;
        DWORD dsreq = ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_DATAGRAM | ASC_REQ_CONFIDENTIALITY;
        int hr = run_mem_handshake(&ccred, &scred, &cctx, &sctx, dcreq, dsreq, NULL, NULL, NULL, NULL, NULL, NULL);
        CHECK(hr == SEC_E_OK, "4C DTLS 1.2 handshake rc=%#x", hr);
        if (hr == SEC_E_OK) {
            SecPkgContext_StreamSizes sz = { 0 };
            CHECK(QueryContextAttributesA(&cctx, SECPKG_ATTR_STREAM_SIZES, &sz) == SEC_E_OK && sz.cbHeader >= 13,
                  "4C DTLS cbHeader=%lu (must be >= 13)", sz.cbHeader);
            BYTE rec[512];
            const char *msg = "dtls-13byte-header-ok";
            int n = tls_encrypt_one(&cctx, msg, (DWORD)strlen(msg), rec, sizeof(rec));
            CHECK(n > 13 && rec[0] == 0x17, "4C DTLS EncryptMessage n=%d type=%#x", n, n > 0 ? rec[0] : 0);
            if (n > 13) {
                DWORD dlen = ((DWORD)rec[11] << 8) | rec[12];
                CHECK(13 + dlen == (DWORD)n, "4C DTLS record length at [11..12]=%lu vs total=%d", dlen, n);
                SecBuffer db[4] = { { (ULONG)n, SECBUFFER_DATA, rec }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL } };
                SecBufferDesc dd = { SECBUFFER_VERSION, 4, db };
                SECURITY_STATUS ds = DecryptMessage(&sctx, &dd, 0, NULL);
                CHECK(ds == SEC_E_OK && db[0].cbBuffer == 13 && db[1].BufferType == SECBUFFER_DATA &&
                      db[1].cbBuffer == strlen(msg) && memcmp(db[1].pvBuffer, msg, strlen(msg)) == 0,
                      "4C DTLS DecryptMessage ds=%#lx hdr=%lu len=%lu", ds, db[0].cbBuffer, db[1].cbBuffer);
            }
        }
        DeleteSecurityContext(&cctx); DeleteSecurityContext(&sctx);
        FreeCredentialsHandle(&ccred); FreeCredentialsHandle(&scred);
    }

    CertFreeCertificateContext(cert);
    CertCloseStore(st, 0);
}

/* ============================================================================
 * 2. WinHTTP: chunked streaming uploads, slow-upload stall refresh, MAXREDIRS
 * ============================================================================ */
typedef struct {
    SOCKET lsock;
    WORD port;
    volatile LONG stop;
    volatile LONG redir_hits;
} HttpSrv;

static int recv_until(SOCKET c, char *buf, int cap, const char *needle)
{
    int len = 0;
    while (len < cap - 1) {
        int r = recv(c, buf + len, cap - 1 - len, 0);
        if (r <= 0) break;
        len += r;
        buf[len] = 0;
        if (strstr(buf, needle)) return len;
    }
    return len;
}

static int decode_chunked_body(SOCKET c, char *buf, int have, int body_off, char *out, int ocap)
{
    int pos = body_off, olen = 0;
    char tmp[8192];
    int tlen = have - pos;
    if (tlen > (int)sizeof(tmp) - 1) tlen = (int)sizeof(tmp) - 1;
    memcpy(tmp, buf + pos, tlen);
    tmp[tlen] = 0;
    for (;;) {
        char *crlf;
        while ((crlf = strstr(tmp, "\r\n")) == NULL) {
            if (tlen >= (int)sizeof(tmp) - 1) return -1;
            int r = recv(c, tmp + tlen, (int)sizeof(tmp) - 1 - tlen, 0);
            if (r <= 0) return -1;
            tlen += r; tmp[tlen] = 0;
        }
        unsigned long csz = strtoul(tmp, NULL, 16);
        int hdr_len = (int)(crlf - tmp) + 2;
        memmove(tmp, tmp + hdr_len, tlen - hdr_len + 1);
        tlen -= hdr_len;
        if (csz == 0) {
            while (tlen < 2) {
                int r = recv(c, tmp + tlen, (int)sizeof(tmp) - 1 - tlen, 0);
                if (r <= 0) break;
                tlen += r;
            }
            return olen;
        }
        int need = (int)csz + 2;
        while (tlen < need) {
            if (tlen >= (int)sizeof(tmp) - 1) return -1;
            int r = recv(c, tmp + tlen, (int)sizeof(tmp) - 1 - tlen, 0);
            if (r <= 0) return -1;
            tlen += r; tmp[tlen] = 0;
        }
        if (olen + (int)csz <= ocap) {
            memcpy(out + olen, tmp, csz);
            olen += (int)csz;
        }
        memmove(tmp, tmp + need, tlen - need + 1);
        tlen -= need;
    }
}

static DWORD WINAPI http_srv_proc(LPVOID arg)
{
    HttpSrv *s = (HttpSrv *)arg;
    while (!s->stop) {
        fd_set rfds; FD_ZERO(&rfds); FD_SET(s->lsock, &rfds);
        struct timeval tv = { 0, 50000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        SOCKET c = accept(s->lsock, NULL, NULL);
        if (c == INVALID_SOCKET) continue;
        DWORD tmo = 5000;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tmo, sizeof tmo);
        char req[4096] = { 0 };
        int got = recv_until(c, req, sizeof(req), "\r\n\r\n");
        char *hend = strstr(req, "\r\n\r\n");
        if (got > 0 && hend) {
            int boff = (int)(hend - req) + 4;
            if (strstr(req, " /chunked ") || strstr(req, " /slow ")) {
                char body[4096] = { 0 };
                int blen = decode_chunked_body(c, req, got, boff, body, sizeof(body));
                if (blen < 0) blen = 0;
                char hdr[256];
                int hl = snprintf(hdr, sizeof(hdr),
                    "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", blen);
                send(c, hdr, hl, 0);
                if (blen > 0) send(c, body, blen, 0);
            } else if (strstr(req, " /redir ")) {
                InterlockedIncrement(&s->redir_hits);
                const char *resp = "HTTP/1.1 302 Found\r\nLocation: /redir\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                send(c, resp, (int)strlen(resp), 0);
            } else {
                const char *resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                send(c, resp, (int)strlen(resp), 0);
            }
        }
        closesocket(c);
    }
    return 0;
}

static void test_winhttp_fixes(void)
{
    HttpSrv srv = { INVALID_SOCKET, 0, 0, 0 };
    srv.lsock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(srv.lsock != INVALID_SOCKET, "http srv socket");
    if (srv.lsock == INVALID_SOCKET) return;
    struct sockaddr_in a = { 0 };
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(srv.lsock, (struct sockaddr *)&a, sizeof a) == 0 && listen(srv.lsock, 8) == 0, "http srv bind/listen");
    int alen = sizeof a; getsockname(srv.lsock, (struct sockaddr *)&a, &alen);
    srv.port = ntohs(a.sin_port);
    HANDLE th = CreateThread(NULL, 0, http_srv_proc, &srv, 0, NULL);

    HINTERNET ses = WinHttpOpen(L"Wave1153/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    CHECK(ses != NULL, "WinHttpOpen");
    HINTERNET con = WinHttpConnect(ses, L"127.0.0.1", srv.port, 0);
    CHECK(con != NULL, "WinHttpConnect");

    /* 2A. Chunked streaming upload with total == 0 + multiple WinHttpWriteData calls */
    {
        HINTERNET req = WinHttpOpenRequest(con, L"POST", L"/chunked", NULL, NULL, NULL, 0);
        CHECK(req != NULL, "2A OpenRequest");
        CHECK(WinHttpAddRequestHeaders(req, L"Transfer-Encoding: chunked", (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD), "2A add TE");
        CHECK(WinHttpSendRequest(req, NULL, 0, NULL, 0, 0, 0), "2A SendRequest total=0");
        DWORD w = 0;
        CHECK(WinHttpWriteData(req, "hello-", 6, &w) && w == 6, "2A WriteData 1");
        CHECK(WinHttpWriteData(req, "chunked-", 8, &w) && w == 8, "2A WriteData 2");
        CHECK(WinHttpWriteData(req, "stream", 6, &w) && w == 6, "2A WriteData 3");
        CHECK(WinHttpReceiveResponse(req, NULL), "2A ReceiveResponse");
        char got[64] = { 0 }; DWORD rd = 0, tot = 0;
        while (WinHttpReadData(req, got + tot, sizeof(got) - 1 - tot, &rd) && rd > 0) tot += rd;
        CHECK(tot == 20 && memcmp(got, "hello-chunked-stream", 20) == 0,
              "2A chunked echo got='%s' len=%lu", got, tot);
        WinHttpCloseHandle(req);
    }

    /* 2B. Slow streaming upload > recv_ms must NOT falsely timeout (on_upload refreshes last_data_ms) */
    {
        HINTERNET req = WinHttpOpenRequest(con, L"POST", L"/slow", NULL, NULL, NULL, 0);
        CHECK(req != NULL, "2B OpenRequest");
        CHECK(WinHttpSetTimeouts(req, 5000, 5000, 5000, 350), "2B SetTimeouts recv=350ms");
        CHECK(WinHttpAddRequestHeaders(req, L"Transfer-Encoding: chunked", (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD), "2B add TE");
        CHECK(WinHttpSendRequest(req, NULL, 0, NULL, 0, 0, 0), "2B SendRequest");
        for (int i = 0; i < 4; i++) {
            Sleep(150); /* 4 * 150 = 600ms > 350ms recv_ms, each chunk well within 350ms */
            DWORD w = 0;
            CHECK(WinHttpWriteData(req, "ABCD", 4, &w) && w == 4, "2B slow write %d", i);
        }
        CHECK(WinHttpReceiveResponse(req, NULL), "2B slow ReceiveResponse must succeed (gle=%lu)", GetLastError());
        char got[64] = { 0 }; DWORD rd = 0, tot = 0;
        while (WinHttpReadData(req, got + tot, sizeof(got) - 1 - tot, &rd) && rd > 0) tot += rd;
        CHECK(tot == 16 && memcmp(got, "ABCDABCDABCDABCD", 16) == 0, "2B slow body len=%lu", tot);
        WinHttpCloseHandle(req);
    }

    /* 2C. WINHTTP_OPTION_MAX_HTTP_AUTOMATIC_REDIRECTS forwarded to CURLOPT_MAXREDIRS */
    {
        HINTERNET req = WinHttpOpenRequest(con, L"GET", L"/redir", NULL, NULL, NULL, 0);
        DWORD maxr = 2;
        CHECK(WinHttpSetOption(req, WINHTTP_OPTION_MAX_HTTP_AUTOMATIC_REDIRECTS, &maxr, sizeof maxr), "2C set max_redirects=2");
        srv.redir_hits = 0;
        CHECK(WinHttpSendRequest(req, NULL, 0, NULL, 0, 0, 0), "2C SendRequest");
        BOOL ok = WinHttpReceiveResponse(req, NULL);
        CHECK(!ok && srv.redir_hits <= 3, "2C max_redirects=2 enforced (ok=%d hits=%ld gle=%lu)", ok, srv.redir_hits, GetLastError());
        WinHttpCloseHandle(req);
    }

    /* 2D. WINHTTP_OPTION_SECURE_PROTOCOLS is write-only on Win11 26100 (tests/winhttp.c:1722) */
    {
        DWORD sp = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
        CHECK(WinHttpSetOption(ses, WINHTTP_OPTION_SECURE_PROTOCOLS, &sp, sizeof sp), "2D set secure_protocols");
        DWORD q = 0, qlen = sizeof q;
        SetLastError(0);
        CHECK(!WinHttpQueryOption(ses, WINHTTP_OPTION_SECURE_PROTOCOLS, &q, &qlen) &&
              GetLastError() == ERROR_INVALID_PARAMETER,
              "2D query secure_protocols write-only (gle=%lu)", GetLastError());
    }

    WinHttpCloseHandle(con);
    WinHttpCloseHandle(ses);
    InterlockedExchange(&srv.stop, 1);
    WaitForSingleObject(th, 3000);
    CloseHandle(th);
    closesocket(srv.lsock);
}

/* ============================================================================
 * Helper: minimal DER encoder for synthetic PKCS#7 / RSA-PSS / PE tests
 * ============================================================================ */
typedef struct { BYTE b[16384]; DWORD n; } Buf;
static void buf_put(Buf *x, const void *p, DWORD n) { if (x->n + n <= sizeof(x->b)) { memcpy(x->b + x->n, p, n); x->n += n; } }
static void buf_wrap(Buf *dst, BYTE tag, const BYTE *v, DWORD n)
{
    dst->n = 0;
    dst->b[dst->n++] = tag;
    if (n < 128) { dst->b[dst->n++] = (BYTE)n; }
    else if (n < 256) { dst->b[dst->n++] = 0x81; dst->b[dst->n++] = (BYTE)n; }
    else { dst->b[dst->n++] = 0x82; dst->b[dst->n++] = (BYTE)(n >> 8); dst->b[dst->n++] = (BYTE)n; }
    buf_put(dst, v, n);
}

static BOOL write_file_bytes(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD w = 0;
    BOOL ok = WriteFile(h, data, len, &w, NULL) && w == len;
    CloseHandle(h);
    return ok;
}

static void wr16(BYTE *p, WORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void wr32(BYTE *p, DWORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }

/* Build a minimal valid PE32+ image (headers = 0x200) optionally with out-of-order sections & WIN_CERTIFICATE */
static DWORD build_test_pe(BYTE *out, DWORD cap, const BYTE *pkcs7, DWORD p7len, int out_of_order_gap)
{
    DWORD body_sz = out_of_order_gap ? 0x800 : 0x400;
    DWORD aligned_p7 = (p7len + 7) & ~7u;
    DWORD cert_sz = p7len ? (8 + aligned_p7) : 0;
    if (body_sz + cert_sz > cap) return 0;
    memset(out, 0, body_sz + cert_sz);
    out[0] = 'M'; out[1] = 'Z';
    wr32(out + 0x3c, 0x80);
    memcpy(out + 0x80, "PE\0\0", 4);
    wr16(out + 0x84, 0x8664); /* AMD64 */
    wr16(out + 0x86, out_of_order_gap ? 3 : 1); /* NumberOfSections */
    wr16(out + 0x94, 0xF0); /* SizeOfOptionalHeader (PE32+: 112 + 16*8 = 240) */
    wr16(out + 0x96, 0x22); /* Characteristics */
    wr16(out + 0x98, 0x20b); /* PE32+ magic */
    wr32(out + 0x98 + 60, 0x200); /* SizeOfHeaders */
    wr32(out + 0x98 + 108, 16); /* NumberOfRvaAndSizes */
    if (p7len) {
        wr32(out + 0x98 + 112 + 4 * 8, body_sz);
        wr32(out + 0x98 + 112 + 4 * 8 + 4, cert_sz);
    }
    BYTE *sec = out + 0x80 + 24 + 0xF0;
    if (out_of_order_gap) {
        /* Section 0: PointerToRawData=0x600 (out of order!), SizeOfRawData=0x200 */
        memcpy(sec, ".secB", 5); wr32(sec + 16, 0x200); wr32(sec + 20, 0x600);
        /* Section 1: BSS (SizeOfRawData=0, must be skipped) */
        memcpy(sec + 40, ".bss", 4); wr32(sec + 40 + 16, 0); wr32(sec + 40 + 20, 0);
        /* Section 2: PointerToRawData=0x400, SizeOfRawData=0x200 */
        memcpy(sec + 80, ".secA", 5); wr32(sec + 80 + 16, 0x200); wr32(sec + 80 + 20, 0x400);
        /* Fill unreferenced gap [0x200..0x400) with 0xCC, secA [0x400..0x600) with 0xBB, secB [0x600..0x800) with 0xAA */
        memset(out + 0x200, 0xCC, 0x200);
        memset(out + 0x400, 0xBB, 0x200);
        memset(out + 0x600, 0xAA, 0x200);
    } else {
        memcpy(sec, ".text", 5); wr32(sec + 16, 0x200); wr32(sec + 20, 0x200);
        memset(out + 0x200, 0x90, 0x200);
    }
    if (p7len) {
        wr32(out + body_sz, 8 + p7len);
        wr16(out + body_sz + 4, 0x0200);
        wr16(out + body_sz + 6, 2 /* WIN_CERT_TYPE_PKCS_SIGNED_DATA */);
        memcpy(out + body_sz + 8, pkcs7, p7len);
    }
    return body_sz + cert_sz;
}

static BOOL sha256_bytes(const BYTE *data, DWORD len, BYTE out[32])
{
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE hh = NULL;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0) != 0) return FALSE;
    BOOL ok = BCryptCreateHash(alg, &hh, NULL, 0, NULL, 0, 0) == 0 &&
              BCryptHashData(hh, (PUCHAR)data, len, 0) == 0 &&
              BCryptFinishHash(hh, out, 32, 0) == 0;
    if (hh) BCryptDestroyHash(hh);
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

/* ============================================================================
 * 3, 5, 10. WinTrust/CryptMsg: malformed PKCS#7, RSA-PSS, WTD_CHOICE_CERT,
 *           PE sorted-section hash, CryptCATAdminAcquireContext(2) write-probe
 * ============================================================================ */
static void test_wintrust_cryptmsg_fixes(void)
{
    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);

    /* 3A. Malformed PKCS#7 in PE (empty SignerInfo / missing auth_attr / bad timestamp) must NOT SIGSEGV */
    {
        /* Minimal DER ContentInfo(signedData) with empty signerInfos & malformed SignedData */
        static const BYTE bad_p7[] = {
            0x30, 0x26,
              0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02, /* signedData */
              0xa0, 0x19,
                0x30, 0x17,
                  0x02, 0x01, 0x01, /* version 1 */
                  0x31, 0x00,       /* digestAlgorithms {} */
                  0x30, 0x0b,       /* contentInfo (data) */
                    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01,
                  0x31, 0x03,       /* signerInfos { SEQUENCE {} } - empty/malformed */
                    0x30, 0x01, 0x00
        };
        BYTE pe[2048];
        DWORD pelen = build_test_pe(pe, sizeof(pe), bad_p7, sizeof(bad_p7), 0);
        swprintf(path, MAX_PATH, L"%lswave1153_badp7.exe", tmpdir);
        CHECK(pelen > 0 && write_file_bytes(path, pe, pelen), "3A write bad_p7 PE");
        GUID act = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        WINTRUST_FILE_INFO fi = { sizeof(fi), path, NULL, NULL };
        WINTRUST_DATA wd = { 0 };
        wd.cbStruct = sizeof(wd);
        wd.dwUIChoice = WTD_UI_NONE;
        wd.dwUnionChoice = WTD_CHOICE_FILE;
        wd.pFile = &fi;
        wd.dwStateAction = WTD_STATEACTION_IGNORE;
        LONG r = WinVerifyTrust(NULL, &act, &wd);
        CHECK(r != 0, "3A malformed PKCS#7 must fail cleanly without crashing (r=%#lx)", r);
        DeleteFileW(path);
    }

    /* 3B. RSA-PSS verification in CryptMsgControl(CMSG_CTRL_VERIFY_SIGNATURE) + WinVerifyTrust */
    {
        /* Generate an RSA-2048 key in BCrypt and self-sign a minimal cert, OR import fx_leaf_pfx
         * and sign with its RSA key via CryptSignHash/BCrypt? Simpler: build a self-signed X.509
         * cert + PKCS#7 SignedData signed with RSASSA-PSS using BCrypt (100% deterministic)!
         * Better yet: we have fx_leaf_pfx with RSA private key AND BCryptSignHash(BCRYPT_PAD_PSS)
         * — let's generate a fresh RSA-2048 key in BCrypt, export RSAPUBLICBLOB, encode SPKI &
         * minimal self-signed X.509 cert (signed with PKCS#1), and sign a PKCS#7 SignedData
         * using BCryptSignHash(BCRYPT_PAD_PSS, SHA256, salt=32)! */
        BCRYPT_ALG_HANDLE ralg = NULL;
        BCRYPT_KEY_HANDLE rkey = NULL;
        CHECK(BCryptOpenAlgorithmProvider(&ralg, BCRYPT_RSA_ALGORITHM, NULL, 0) == 0 &&
              BCryptGenerateKeyPair(ralg, &rkey, 2048, 0) == 0 &&
              BCryptFinalizeKeyPair(rkey, 0) == 0, "3B gen RSA-2048 key");
        if (rkey) {
            ULONG blen = 0;
            BCryptExportKey(rkey, NULL, BCRYPT_RSAPUBLIC_BLOB, NULL, 0, &blen, 0);
            BYTE *blob = (BYTE *)malloc(blen);
            CHECK(blob && BCryptExportKey(rkey, NULL, BCRYPT_RSAPUBLIC_BLOB, blob, blen, &blen, 0) == 0, "3B export RSA pub");
            if (blob) {
                BCRYPT_RSAKEY_BLOB *rb = (BCRYPT_RSAKEY_BLOB *)blob;
                BYTE *exp_b = blob + sizeof(BCRYPT_RSAKEY_BLOB);
                BYTE *mod_b = exp_b + rb->cbPublicExp;
                /* Encode DER RSAPublicKey ::= SEQUENCE { INTEGER n, INTEGER e } */
                Buf n_int = { 0 }, e_int = { 0 }, rsapk_in = { 0 }, rsapk = { 0 };
                BYTE n_pad[300]; DWORD n_len = rb->cbModulus;
                if (mod_b[0] & 0x80) { n_pad[0] = 0; memcpy(n_pad + 1, mod_b, n_len); n_len++; }
                else memcpy(n_pad, mod_b, n_len);
                buf_wrap(&n_int, 0x02, n_pad, n_len);
                buf_wrap(&e_int, 0x02, exp_b, rb->cbPublicExp);
                buf_put(&rsapk_in, n_int.b, n_int.n);
                buf_put(&rsapk_in, e_int.b, e_int.n);
                buf_wrap(&rsapk, 0x30, rsapk_in.b, rsapk_in.n);

                /* SubjectPublicKeyInfo ::= SEQUENCE { rsaEncryption AlgId, BIT STRING rsapk } */
                static const BYTE oid_rsa_alg[] = { 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00 };
                static const BYTE oid_sha256_alg[] = { 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00 };
                static const BYTE oid_sha256_rsa[] = { 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00 };
                static const BYTE dn_cn[] = { 0x30, 0x13, 0x31, 0x11, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x08, 'W','a','v','e','1','1','5','3' };
                static const BYTE serial_der[] = { 0x02, 0x01, 0x42 };
                static const BYTE validity[] = {
                    0x30, 0x1e,
                      0x17, 0x0d, '2','5','0','1','0','1','0','0','0','0','0','0','Z',
                      0x17, 0x0d, '3','5','0','1','0','1','0','0','0','0','0','0','Z'
                };
                Buf spki_in = { 0 }, spki_bs_v = { 0 }, spki_bs = { 0 }, spki = { 0 };
                spki_bs_v.b[0] = 0; spki_bs_v.n = 1;
                buf_put(&spki_bs_v, rsapk.b, rsapk.n);
                buf_wrap(&spki_bs, 0x03, spki_bs_v.b, spki_bs_v.n);
                buf_put(&spki_in, oid_rsa_alg, sizeof(oid_rsa_alg));
                buf_put(&spki_in, spki_bs.b, spki_bs.n);
                buf_wrap(&spki, 0x30, spki_in.b, spki_in.n);

                /* Minimal self-signed X.509 v3 cert */
                Buf tbs_in = { 0 }, tbs = { 0 }, cert_in = { 0 }, cert_der = { 0 };
                static const BYTE ver_v3[] = { 0xa0, 0x03, 0x02, 0x01, 0x02 };
                buf_put(&tbs_in, ver_v3, sizeof(ver_v3));
                buf_put(&tbs_in, serial_der, sizeof(serial_der));
                buf_put(&tbs_in, oid_sha256_rsa, sizeof(oid_sha256_rsa));
                buf_put(&tbs_in, dn_cn, sizeof(dn_cn));
                buf_put(&tbs_in, validity, sizeof(validity));
                buf_put(&tbs_in, dn_cn, sizeof(dn_cn));
                buf_put(&tbs_in, spki.b, spki.n);
                buf_wrap(&tbs, 0x30, tbs_in.b, tbs_in.n);

                BYTE tbs_h[32], csig[256]; ULONG csig_n = 0;
                sha256_bytes(tbs.b, tbs.n, tbs_h);
                BCRYPT_PKCS1_PADDING_INFO pk1 = { BCRYPT_SHA256_ALGORITHM };
                CHECK(BCryptSignHash(rkey, &pk1, tbs_h, 32, csig, sizeof(csig), &csig_n, BCRYPT_PAD_PKCS1) == 0, "3B sign cert");
                Buf csig_v = { 0 }, csig_bs = { 0 };
                csig_v.b[0] = 0; csig_v.n = 1; buf_put(&csig_v, csig, csig_n);
                buf_wrap(&csig_bs, 0x03, csig_v.b, csig_v.n);
                buf_put(&cert_in, tbs.b, tbs.n);
                buf_put(&cert_in, oid_sha256_rsa, sizeof(oid_sha256_rsa));
                buf_put(&cert_in, csig_bs.b, csig_bs.n);
                buf_wrap(&cert_der, 0x30, cert_in.b, cert_in.n);

                /* Compute Authenticode PE hash for a minimal PE32+ image */
                BYTE pe_base[2048];
                DWORD base_len = build_test_pe(pe_base, sizeof(pe_base), NULL, 0, 0);
                /* Hash [0..cks) || [cks+4..dir) || [dir+8..base_len) */
                BYTE pe_hash[32];
                {
                    BCRYPT_ALG_HANDLE ha = NULL; BCRYPT_HASH_HANDLE hh = NULL;
                    BCryptOpenAlgorithmProvider(&ha, BCRYPT_SHA256_ALGORITHM, NULL, 0);
                    BCryptCreateHash(ha, &hh, NULL, 0, NULL, 0, 0);
                    DWORD cks = 0x80 + 24 + 64, dir = 0x80 + 24 + 112 + 4 * 8;
                    BCryptHashData(hh, pe_base, cks, 0);
                    BCryptHashData(hh, pe_base + cks + 4, dir - (cks + 4), 0);
                    BCryptHashData(hh, pe_base + dir + 8, base_len - (dir + 8), 0);
                    BCryptFinishHash(hh, pe_hash, 32, 0);
                    BCryptDestroyHash(hh); BCryptCloseAlgorithmProvider(ha, 0);
                }

                /* Build SpcIndirectDataContent DER: SEQUENCE { SEQUENCE { NULL }, SEQUENCE { sha256Alg, OCTET STRING pe_hash } } */
                Buf spc_in = { 0 }, spc_d1 = { 0 }, spc_di_in = { 0 }, spc_di = { 0 }, spc_h = { 0 }, spc = { 0 };
                static const BYTE asn_null[] = { 0x05, 0x00 };
                buf_wrap(&spc_d1, 0x30, asn_null, sizeof(asn_null));
                buf_wrap(&spc_h, 0x04, pe_hash, 32);
                buf_put(&spc_di_in, oid_sha256_alg, sizeof(oid_sha256_alg));
                buf_put(&spc_di_in, spc_h.b, spc_h.n);
                buf_wrap(&spc_di, 0x30, spc_di_in.b, spc_di_in.n);
                buf_put(&spc_in, spc_d1.b, spc_d1.n);
                buf_put(&spc_in, spc_di.b, spc_di.n);
                buf_wrap(&spc, 0x30, spc_in.b, spc_in.n);

                /* messageDigest over SpcIndirectDataContent value bytes (without outer tag+len) */
                DWORD spc_hdr = (spc.b[1] < 128) ? 2 : (spc.b[1] == 0x81 ? 3 : 4);
                BYTE md_val[32];
                sha256_bytes(spc.b + spc_hdr, spc.n - spc_hdr, md_val);

                /* AuthenticatedAttributes: contentType (1.3.6.1.4.1.311.2.1.4) + messageDigest */
                static const BYTE attr_ct[] = {
                    0x30, 0x19,
                      0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03,
                      0x31, 0x0c, 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04
                };
                Buf md_os = { 0 }, md_set = { 0 }, attr_md_in = { 0 }, attr_md = { 0 }, attrs_in = { 0 };
                static const BYTE oid_md[] = { 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04 };
                buf_wrap(&md_os, 0x04, md_val, 32);
                buf_wrap(&md_set, 0x31, md_os.b, md_os.n);
                buf_put(&attr_md_in, oid_md, sizeof(oid_md));
                buf_put(&attr_md_in, md_set.b, md_set.n);
                buf_wrap(&attr_md, 0x30, attr_md_in.b, attr_md_in.n);
                /* DER SET OF order: attr_ct (len 27, 0x19) vs attr_md (len 50, 0x30) -> attr_ct first */
                buf_put(&attrs_in, attr_ct, sizeof(attr_ct));
                buf_put(&attrs_in, attr_md.b, attr_md.n);
                Buf attrs_set = { 0 }, attrs_ctx0 = { 0 };
                buf_wrap(&attrs_set, 0x31, attrs_in.b, attrs_in.n);
                buf_wrap(&attrs_ctx0, 0xA0, attrs_in.b, attrs_in.n);

                /* Sign SHA-256(SET OF attrs) using RSASSA-PSS (SHA-256, MGF1-SHA256, saltLen=32) */
                BYTE attrs_h[32], pss_sig[256]; ULONG pss_sig_n = 0;
                sha256_bytes(attrs_set.b, attrs_set.n, attrs_h);
                BCRYPT_PSS_PADDING_INFO pss_pi = { BCRYPT_SHA256_ALGORITHM, 32 };
                CHECK(BCryptSignHash(rkey, &pss_pi, attrs_h, 32, pss_sig, sizeof(pss_sig), &pss_sig_n, BCRYPT_PAD_PSS) == 0,
                      "3B BCryptSignHash(PAD_PSS)");

                /* RSASSA-PSS AlgorithmIdentifier: OID 1.2.840.113549.1.1.10 + RSASSA-PSS-params (SHA256, MGF1-SHA256, salt=32) */
                static const BYTE alg_rsassa_pss_sha256[] = {
                    0x30, 0x41,
                      0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, /* rsassaPss */
                      0x30, 0x34,
                        0xa0, 0x0f, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00,
                        0xa1, 0x1c, 0x30, 0x1a, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08,
                                    0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00,
                        0xa2, 0x03, 0x02, 0x01, 0x20 /* saltLength = 32 */
                };

                /* SignerInfo */
                Buf ias_in = { 0 }, ias = { 0 }, sig_os = { 0 }, si_in = { 0 }, si = { 0 }, sis = { 0 };
                static const BYTE int_1[] = { 0x02, 0x01, 0x01 };
                buf_put(&ias_in, dn_cn, sizeof(dn_cn));
                buf_put(&ias_in, serial_der, sizeof(serial_der));
                buf_wrap(&ias, 0x30, ias_in.b, ias_in.n);
                buf_wrap(&sig_os, 0x04, pss_sig, pss_sig_n);
                buf_put(&si_in, int_1, sizeof(int_1));
                buf_put(&si_in, ias.b, ias.n);
                buf_put(&si_in, oid_sha256_alg, sizeof(oid_sha256_alg));
                buf_put(&si_in, attrs_ctx0.b, attrs_ctx0.n);
                buf_put(&si_in, alg_rsassa_pss_sha256, sizeof(alg_rsassa_pss_sha256));
                buf_put(&si_in, sig_os.b, sig_os.n);
                buf_wrap(&si, 0x30, si_in.b, si_in.n);
                buf_wrap(&sis, 0x31, si.b, si.n);

                /* SignedData + ContentInfo */
                Buf dalgs = { 0 }, spc_ctx0 = { 0 }, eci_in = { 0 }, eci = { 0 }, certs_ctx0 = { 0 };
                Buf sd_in = { 0 }, sd = { 0 }, sd_ctx0 = { 0 }, ci_in = { 0 }, p7 = { 0 };
                static const BYTE oid_spc[] = { 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04 };
                static const BYTE oid_signed[] = { 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02 };
                buf_wrap(&dalgs, 0x31, oid_sha256_alg, sizeof(oid_sha256_alg));
                buf_wrap(&spc_ctx0, 0xA0, spc.b, spc.n);
                buf_put(&eci_in, oid_spc, sizeof(oid_spc));
                buf_put(&eci_in, spc_ctx0.b, spc_ctx0.n);
                buf_wrap(&eci, 0x30, eci_in.b, eci_in.n);
                buf_wrap(&certs_ctx0, 0xA0, cert_der.b, cert_der.n);
                buf_put(&sd_in, int_1, sizeof(int_1));
                buf_put(&sd_in, dalgs.b, dalgs.n);
                buf_put(&sd_in, eci.b, eci.n);
                buf_put(&sd_in, certs_ctx0.b, certs_ctx0.n);
                buf_put(&sd_in, sis.b, sis.n);
                buf_wrap(&sd, 0x30, sd_in.b, sd_in.n);
                buf_wrap(&sd_ctx0, 0xA0, sd.b, sd.n);
                buf_put(&ci_in, oid_signed, sizeof(oid_signed));
                buf_put(&ci_in, sd_ctx0.b, sd_ctx0.n);
                buf_wrap(&p7, 0x30, ci_in.b, ci_in.n);

                /* Verify RSA-PSS via CryptMsgControl(CMSG_CTRL_VERIFY_SIGNATURE) */
                PCCERT_CONTEXT cc = CertCreateCertificateContext(X509_ASN_ENCODING, cert_der.b, cert_der.n);
                CHECK(cc != NULL, "3B CertCreateCertificateContext");
                HCRYPTMSG hm = CryptMsgOpenToDecode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, 0, NULL, NULL);
                CHECK(hm && CryptMsgUpdate(hm, p7.b, p7.n, TRUE), "3B CryptMsgUpdate(RSA-PSS)");
                if (hm && cc) {
                    CHECK(CryptMsgControl(hm, 0, CMSG_CTRL_VERIFY_SIGNATURE, cc->pCertInfo),
                          "3B CryptMsgControl(VERIFY_SIGNATURE) RSA-PSS failed gle=%#lx", GetLastError());
                }
                if (hm) CryptMsgClose(hm);
                if (cc) CertFreeCertificateContext(cc);

                /* Verify RSA-PSS via WinVerifyTrust(WTD_HASH_ONLY_FLAG) on signed PE */
                BYTE pe_pss[16384];
                DWORD pe_pss_len = build_test_pe(pe_pss, sizeof(pe_pss), p7.b, p7.n, 0);
                swprintf(path, MAX_PATH, L"%lswave1153_pss.exe", tmpdir);
                CHECK(pe_pss_len > 0 && write_file_bytes(path, pe_pss, pe_pss_len), "3B write RSA-PSS PE");
                GUID act = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                WINTRUST_FILE_INFO fi = { sizeof(fi), path, NULL, NULL };
                WINTRUST_DATA wd = { 0 };
                wd.cbStruct = sizeof(wd);
                wd.dwUIChoice = WTD_UI_NONE;
                wd.dwUnionChoice = WTD_CHOICE_FILE;
                wd.pFile = &fi;
                wd.dwStateAction = WTD_STATEACTION_IGNORE;
                wd.dwProvFlags = WTD_HASH_ONLY_FLAG;
                LONG wr = WinVerifyTrust(NULL, &act, &wd);
                CHECK(wr == 0, "3B WinVerifyTrust(WTD_HASH_ONLY_FLAG) RSA-PSS must succeed (got %#lx)", wr);
                DeleteFileW(path);
                free(blob);
            }
            BCryptDestroyKey(rkey);
        }
        if (ralg) BCryptCloseAlgorithmProvider(ralg, 0);
    }

    /* 5A. WTD_CHOICE_CERT (WINTRUST_CERT_INFO) + pahStores + wvt_state */
    {
        PCCERT_CONTEXT leaf = CertCreateCertificateContext(X509_ASN_ENCODING, fx_leaf_der, sizeof(fx_leaf_der));
        HCERTSTORE extra = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        CHECK(leaf && extra, "5A create leaf & extra store");
        if (leaf && extra) {
            CHECK(CertAddEncodedCertificateToStore(extra, X509_ASN_ENCODING, fx_inter_der, sizeof(fx_inter_der),
                                                   CERT_STORE_ADD_ALWAYS, NULL), "5A add intermediate");
            WINTRUST_CERT_INFO wci = { 0 };
            wci.cbStruct = sizeof(wci);
            wci.pcwszDisplayName = L"Wave1153Cert";
            wci.psCertContext = (CERT_CONTEXT *)leaf;
            wci.chStores = 1;
            wci.pahStores = &extra;

            GUID act = WINTRUST_ACTION_GENERIC_CERT_VERIFY;
            WINTRUST_DATA wd = { 0 };
            wd.cbStruct = sizeof(wd);
            wd.dwUIChoice = WTD_UI_NONE;
            wd.fdwRevocationChecks = WTD_REVOKE_NONE;
            wd.dwUnionChoice = WTD_CHOICE_CERT;
            wd.pCert = &wci;
            wd.dwStateAction = WTD_STATEACTION_VERIFY;
            LONG r1 = WinVerifyTrust(NULL, &act, &wd);
            /* Only inter is in extra (root missing) -> CERT_E_CHAINING (0x800B010A), NOT TRUST_E_NOSIGNATURE! */
            CHECK(r1 == (LONG)0x800B010A, "5A WTD_CHOICE_CERT partial chain expected 0x800B010A, got %#lx", r1);
            CHECK(wd.hWVTStateData != NULL, "5A hWVTStateData populated");
            if (wd.hWVTStateData) {
                CRYPT_PROVIDER_DATA *pd = WTHelperProvDataFromStateData(wd.hWVTStateData);
                CRYPT_PROVIDER_SGNR *sg = pd ? WTHelperGetProvSignerFromChain(pd, 0, FALSE, 0) : NULL;
                CRYPT_PROVIDER_CERT *pc = sg ? WTHelperGetProvCertFromChain(sg, 0) : NULL;
                CHECK(pd && sg && pc && sg->csCertChain >= 2,
                      "5A wvt_state chain populated (csCertChain=%lu)", sg ? sg->csCertChain : 0);
            }
            wd.dwStateAction = WTD_STATEACTION_CLOSE;
            CHECK(WinVerifyTrust(NULL, &act, &wd) == 0, "5A WTD_STATEACTION_CLOSE");

            /* Add fx_root_der to extra (untrusted root present) -> CERT_E_UNTRUSTEDROOT (0x800B0109)! */
            CHECK(CertAddEncodedCertificateToStore(extra, X509_ASN_ENCODING, fx_root_der, sizeof(fx_root_der),
                                                   CERT_STORE_ADD_ALWAYS, NULL), "5A add untrusted root to extra");
            wd.dwStateAction = WTD_STATEACTION_IGNORE;
            wd.hWVTStateData = NULL;
            LONG r1b = WinVerifyTrust(NULL, &act, &wd);
            CHECK(r1b == (LONG)0x800B0109, "5A WTD_CHOICE_CERT untrusted root expected 0x800B0109, got %#lx", r1b);

            /* Temporarily trust fx_root_der in HKCU Root -> WTD_CHOICE_CERT must return 0! */
            HCERTSTORE hRoot = CertOpenSystemStoreW(0, L"Root");
            PCCERT_CONTEXT added = NULL;
            if (hRoot && CertAddEncodedCertificateToStore(hRoot, X509_ASN_ENCODING, fx_root_der, sizeof(fx_root_der),
                                                          CERT_STORE_ADD_REPLACE_EXISTING, &added)) {
                wd.dwStateAction = WTD_STATEACTION_IGNORE;
                wd.hWVTStateData = NULL;
                LONG r2 = WinVerifyTrust(NULL, &act, &wd);
                CHECK(r2 == 0, "5A WTD_CHOICE_CERT trusted root expected 0, got %#lx", r2);
                CertDeleteCertificateFromStore(added);
            }
            if (hRoot) CertCloseStore(hRoot, 0);
        }
        if (extra) CertCloseStore(extra, 0);
        if (leaf) CertFreeCertificateContext(leaf);
    }

    /* 5B. PE Authenticode sorted-section hash (out-of-order sections + gap + BSS) */
    {
        BYTE pe[4096];
        DWORD pelen = build_test_pe(pe, sizeof(pe), NULL, 0, 1);
        swprintf(path, MAX_PATH, L"%lswave1153_pehash.exe", tmpdir);
        CHECK(pelen == 0x800 && write_file_bytes(path, pe, pelen), "5B write sorted-section PE");

        /* Compute expected Authenticode SHA-256 per Microsoft spec:
         * [0, cks) || [cks+4, dir) || [dir+8, SizeOfHeaders=0x200) || secA[0x400..0x600) || secB[0x600..0x800) || tail[0x600..0x800) */
        BYTE want[32], linear[32];
        {
            DWORD cks = 0x80 + 24 + 64, dir = 0x80 + 24 + 112 + 4 * 8;
            BCRYPT_ALG_HANDLE ha = NULL; BCRYPT_HASH_HANDLE hh = NULL;
            BCryptOpenAlgorithmProvider(&ha, BCRYPT_SHA256_ALGORITHM, NULL, 0);
            BCryptCreateHash(ha, &hh, NULL, 0, NULL, 0, 0);
            BCryptHashData(hh, pe, cks, 0);
            BCryptHashData(hh, pe + cks + 4, dir - (cks + 4), 0);
            BCryptHashData(hh, pe + dir + 8, 0x200 - (dir + 8), 0);
            BCryptHashData(hh, pe + 0x400, 0x200, 0); /* secA (sorted first!) */
            BCryptHashData(hh, pe + 0x600, 0x200, 0); /* secB (sorted second!) */
            BCryptHashData(hh, pe + 0x600, 0x200, 0); /* trailing [hashed=0x600, fileSize=0x800) */
            BCryptFinishHash(hh, want, 32, 0);
            BCryptDestroyHash(hh);

            BCryptCreateHash(ha, &hh, NULL, 0, NULL, 0, 0);
            BCryptHashData(hh, pe, cks, 0);
            BCryptHashData(hh, pe + cks + 4, dir - (cks + 4), 0);
            BCryptHashData(hh, pe + dir + 8, pelen - (dir + 8), 0);
            BCryptFinishHash(hh, linear, 32, 0);
            BCryptDestroyHash(hh);
            BCryptCloseAlgorithmProvider(ha, 0);
        }
        CHECK(memcmp(want, linear, 32) != 0, "5B spec hash differs from linear hash");

        HCATADMIN cat = NULL;
        CHECK(CryptCATAdminAcquireContext2(&cat, NULL, L"SHA256", NULL, 0) && cat, "5B AcquireContext2(SHA256)");
        HANDLE hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        BYTE got[32] = { 0 }; DWORD glen = sizeof(got);
        CHECK(hf != INVALID_HANDLE_VALUE && CryptCATAdminCalcHashFromFileHandle2(cat, hf, &glen, got, 0) && glen == 32,
              "5B CalcHashFromFileHandle2");
        CHECK(memcmp(got, want, 32) == 0, "5B PE Authenticode hash matches sorted-section spec");
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        if (cat) CryptCATAdminReleaseContext(cat, 0);
        DeleteFileW(path);
    }

    /* 10. CryptCATAdminAcquireContext(2) PAGE_READONLY write-probe */
    {
        BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ro != NULL, "10 VirtualAlloc");
        if (ro) {
            DWORD old = 0;
            CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &old), "10 VirtualProtect PAGE_READONLY");
            SetLastError(0);
            CHECK(!CryptCATAdminAcquireContext((HCATADMIN *)ro, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "10 AcquireContext(PAGE_READONLY) gle=%lu", GetLastError());
            SetLastError(0);
            CHECK(!CryptCATAdminAcquireContext2((HCATADMIN *)ro, NULL, L"SHA256", NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "10 AcquireContext2(PAGE_READONLY) gle=%lu", GetLastError());
            VirtualFree(ro, 0, MEM_RELEASE);
        }
    }
}

/* ============================================================================
 * 6 & 9. BCrypt: chained AEAD AAD + cbAAD, PAD_PSS negative salt, DuplicateKey
 * ============================================================================ */
static void test_bcrypt_aead_and_pss(void)
{
    /* 6. Chained AEAD AAD (GCM & CCM) + cbAAD */
    for (int mode = 0; mode < 2; mode++) {
        BCRYPT_ALG_HANDLE alg = NULL;
        BCRYPT_KEY_HANDLE key = NULL;
        const WCHAR *cmode = mode == 0 ? BCRYPT_CHAIN_MODE_GCM : BCRYPT_CHAIN_MODE_CCM;
        CHECK(BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, NULL, 0) == 0 &&
              BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, (PUCHAR)cmode, (ULONG)((wcslen(cmode) + 1) * sizeof(WCHAR)), 0) == 0,
              "6 open AES mode %d", mode);
        BYTE kbytes[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
        CHECK(BCryptGenerateSymmetricKey(alg, &key, NULL, 0, kbytes, 16, 0) == 0, "6 gen key %d", mode);

        BYTE nonce[12] = { 0xA1,0xA2,0xA3,0xA4,0xA5,0xA6,0xA7,0xA8,0xA9,0xAA,0xAB,0xAC };
        BYTE aad[24], pt[32], ref_ct[32], ref_tag[16], ch_ct[32], ch_tag[16], dec[32], mac[16];
        for (int i = 0; i < 24; i++) aad[i] = (BYTE)(0x30 + i);
        for (int i = 0; i < 32; i++) pt[i] = (BYTE)(0x50 + i);
        ULONG n = 0;

        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai;
        BCRYPT_INIT_AUTH_MODE_INFO(ai);
        ai.pbNonce = nonce; ai.cbNonce = 12;
        ai.pbAuthData = aad; ai.cbAuthData = 24;
        ai.pbTag = ref_tag; ai.cbTag = 16;
        CHECK(BCryptEncrypt(key, pt, 32, &ai, NULL, 0, ref_ct, 32, &n, 0) == 0 && n == 32, "6 ref encrypt mode %d", mode);

        /* Chained encrypt: AAD chunk 1 (10B) -> AAD chunk 2 (14B) -> PT chunk 1 (16B) -> PT chunk 2 (16B) */
        BYTE iv[16];
        memset(mac, 0, sizeof(mac));
        memset(ch_tag, 0, sizeof(ch_tag));
        memset(iv, 0, sizeof(iv));
        BCRYPT_INIT_AUTH_MODE_INFO(ai);
        ai.pbNonce = nonce; ai.cbNonce = 12;
        ai.pbTag = ch_tag; ai.cbTag = 16;
        ai.pbMacContext = mac; ai.cbMacContext = sizeof(mac);
        ai.dwFlags = BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;

        ai.pbAuthData = aad; ai.cbAuthData = 10;
        CHECK(BCryptEncrypt(key, NULL, 0, &ai, iv, sizeof(iv), NULL, 0, &n, 0) == 0 &&
              ai.cbAAD == 10 && ai.cbData == 0 && (ai.dwFlags & BCRYPT_AUTH_MODE_IN_PROGRESS_FLAG),
              "6 mode %d AAD chunk 1 cbAAD=%lu", mode, ai.cbAAD);

        ai.pbAuthData = aad + 10; ai.cbAuthData = 14;
        CHECK(BCryptEncrypt(key, NULL, 0, &ai, iv, sizeof(iv), NULL, 0, &n, 0) == 0 &&
              ai.cbAAD == 24 && ai.cbData == 0,
              "6 mode %d AAD chunk 2 cbAAD=%lu", mode, ai.cbAAD);

        ai.pbAuthData = NULL; ai.cbAuthData = 0;
        CHECK(BCryptEncrypt(key, pt, 16, &ai, iv, sizeof(iv), ch_ct, 16, &n, 0) == 0 && n == 16 &&
              ai.cbAAD == 24 && ai.cbData == 16,
              "6 mode %d PT chunk 1 cbAAD=%lu cbData=%llu", mode, ai.cbAAD, (unsigned long long)ai.cbData);

        ai.dwFlags &= ~BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
        CHECK(BCryptEncrypt(key, pt + 16, 16, &ai, iv, sizeof(iv), ch_ct + 16, 16, &n, 0) == 0 && n == 16,
              "6 mode %d PT chunk 2 final", mode);
        CHECK(memcmp(ch_ct, ref_ct, 32) == 0 && memcmp(ch_tag, ref_tag, 16) == 0,
              "6 mode %d chained AAD+PT matches one-shot", mode);

        /* Chained decrypt with split AAD */
        memset(mac, 0, sizeof(mac));
        memset(dec, 0, sizeof(dec));
        memset(iv, 0, sizeof(iv));
        BCRYPT_INIT_AUTH_MODE_INFO(ai);
        ai.pbNonce = nonce; ai.cbNonce = 12;
        ai.pbTag = ch_tag; ai.cbTag = 16;
        ai.pbMacContext = mac; ai.cbMacContext = sizeof(mac);
        ai.dwFlags = BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
        ai.pbAuthData = aad; ai.cbAuthData = 10;
        CHECK(BCryptDecrypt(key, NULL, 0, &ai, iv, sizeof(iv), NULL, 0, &n, 0) == 0 && ai.cbAAD == 10, "6 mode %d dec AAD1", mode);
        ai.pbAuthData = aad + 10; ai.cbAuthData = 14;
        CHECK(BCryptDecrypt(key, NULL, 0, &ai, iv, sizeof(iv), NULL, 0, &n, 0) == 0 && ai.cbAAD == 24, "6 mode %d dec AAD2", mode);
        ai.pbAuthData = NULL; ai.cbAuthData = 0;
        CHECK(BCryptDecrypt(key, ch_ct, 16, &ai, iv, sizeof(iv), dec, 16, &n, 0) == 0 && n == 16, "6 mode %d dec CT1", mode);
        ai.dwFlags &= ~BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
        CHECK(BCryptDecrypt(key, ch_ct + 16, 16, &ai, iv, sizeof(iv), dec + 16, 16, &n, 0) == 0 && n == 16 &&
              memcmp(dec, pt, 32) == 0, "6 mode %d dec final matches plaintext", mode);

        BCryptDestroyKey(key);
        BCryptCloseAlgorithmProvider(alg, 0);
    }

    /* 9. PAD_PSS negative-sentinel salt rejection + BCryptDuplicateKey asymmetric */
    {
        BCRYPT_ALG_HANDLE alg = NULL;
        BCRYPT_KEY_HANDLE key = NULL, dup = NULL;
        CHECK(BCryptOpenAlgorithmProvider(&alg, BCRYPT_RSA_ALGORITHM, NULL, 0) == 0 &&
              BCryptGenerateKeyPair(alg, &key, 2048, 0) == 0 &&
              BCryptFinalizeKeyPair(key, 0) == 0, "9 gen RSA-2048");
        BYTE h[32] = { 0x11, 0x22, 0x33 }, sig[256];
        ULONG sn = 0;
        BCRYPT_PSS_PADDING_INFO ok_pi = { BCRYPT_SHA256_ALGORITHM, 32 };
        CHECK(BCryptSignHash(key, &ok_pi, h, 32, sig, sizeof(sig), &sn, BCRYPT_PAD_PSS) == 0 && sn == 256, "9 valid PSS sign");
        CHECK(BCryptVerifySignature(key, &ok_pi, h, 32, sig, sn, BCRYPT_PAD_PSS) == 0, "9 valid PSS verify");

        static const ULONG bad_salts[] = { 0xFFFFFFFFu, 0xFFFFFFFEu, 0xFFFFFFFDu, 257u, 0x80000000u };
        for (size_t i = 0; i < sizeof(bad_salts) / sizeof(bad_salts[0]); i++) {
            BCRYPT_PSS_PADDING_INFO bad_pi = { BCRYPT_SHA256_ALGORITHM, bad_salts[i] };
            BYTE tmp[256]; ULONG tn = 0;
            CHECK(BCryptSignHash(key, &bad_pi, h, 32, tmp, sizeof(tmp), &tn, BCRYPT_PAD_PSS) == (NTSTATUS)0xC000000D,
                  "9 SignHash bad salt %#lx rejected", bad_salts[i]);
            CHECK(BCryptVerifySignature(key, &bad_pi, h, 32, sig, sn, BCRYPT_PAD_PSS) == (NTSTATUS)0xC000000D,
                  "9 VerifySignature bad salt %#lx rejected", bad_salts[i]);
        }

        /* Win11 26100 BCryptDuplicateKey rejects asymmetric keys with STATUS_NOT_SUPPORTED (0xC00000BB) */
        CHECK(BCryptDuplicateKey(key, &dup, NULL, 0, 0) == (NTSTATUS)0xC00000BBu && dup == NULL, "9 BCryptDuplicateKey asym -> NOT_SUPPORTED");
        BCryptDestroyKey(key);
        BCryptCloseAlgorithmProvider(alg, 0);
    }
}

/* ============================================================================
 * 7. ETW: Real-time ProcessTrace blocking/wakeup + pointer probing
 * ============================================================================ */
static HANDLE g_etw_ev1, g_etw_ev2;
static volatile LONG g_etw_cnt;
static ULONG g_etw_vals[4];

static void WINAPI etw_rt_cb(PEVENT_RECORD rec)
{
    LONG idx = InterlockedIncrement(&g_etw_cnt) - 1;
    if (idx >= 0 && idx < 4 && rec->UserData && rec->UserDataLength == sizeof(ULONG)) {
        memcpy(&g_etw_vals[idx], rec->UserData, sizeof(ULONG));
    }
    if (idx == 0 && g_etw_ev1) SetEvent(g_etw_ev1);
    if (idx == 1 && g_etw_ev2) SetEvent(g_etw_ev2);
}

typedef struct { TRACEHANDLE ch; ULONG rc; } EtwProcArg;
static DWORD WINAPI etw_proc_thread(LPVOID p)
{
    EtwProcArg *a = (EtwProcArg *)p;
    a->rc = ProcessTrace(&a->ch, 1, NULL, NULL);
    return 0;
}

static void test_etw_realtime(void)
{
    /* 7A. Pointer probing: PAGE_NOACCESS handles/start/end must return ERROR_NOACCESS without crashing */
    {
        BYTE *noacc = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        CHECK(noacc != NULL, "7A alloc PAGE_NOACCESS");
        if (noacc) {
            TRACEHANDLE dummy = 1;
            CHECK(ProcessTrace((PTRACEHANDLE)noacc, 1, NULL, NULL) == ERROR_NOACCESS, "7A bad handles");
            CHECK(ProcessTrace(&dummy, 1, (LPFILETIME)noacc, NULL) == ERROR_NOACCESS, "7A bad start");
            CHECK(ProcessTrace(&dummy, 1, NULL, (LPFILETIME)noacc) == ERROR_NOACCESS, "7A bad end");
            VirtualFree(noacc, 0, MEM_RELEASE);
        }
    }

    /* 7B. Real-time ProcessTrace blocks while session active, wakes on EventWrite, exits on StopTrace */
    {
        struct { EVENT_TRACE_PROPERTIES p; WCHAR buf[128]; } sp = { 0 };
        sp.p.Wnode.BufferSize = sizeof(sp);
        sp.p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        sp.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        TRACEHANDLE sh = 0;
        CHECK(StartTraceW(&sh, L"Wave1153RtSess", &sp.p) == ERROR_SUCCESS && sh, "7B StartTraceW");

        static const GUID pg = { 0x11530001, 0xaaaa, 0xbbbb, { 1,2,3,4,5,6,7,8 } };
        REGHANDLE rh = 0;
        CHECK(EventRegister(&pg, NULL, NULL, &rh) == ERROR_SUCCESS, "7B EventRegister");
        CHECK(EnableTraceEx2(sh, &pg, EVENT_CONTROL_CODE_ENABLE_PROVIDER, 5, ~0ULL, 0, 0, NULL) == ERROR_SUCCESS, "7B EnableTraceEx2");

        g_etw_cnt = 0;
        g_etw_ev1 = CreateEventW(NULL, TRUE, FALSE, NULL);
        g_etw_ev2 = CreateEventW(NULL, TRUE, FALSE, NULL);
        EVENT_TRACE_LOGFILEW lf = { 0 };
        lf.LoggerName = (LPWSTR)L"Wave1153RtSess";
        lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        lf.EventRecordCallback = etw_rt_cb;
        TRACEHANDLE ch = OpenTraceW(&lf);
        CHECK(ch != INVALID_PROCESSTRACE_HANDLE, "7B OpenTraceW");

        EtwProcArg pa = { ch, 999 };
        HANDLE th = CreateThread(NULL, 0, etw_proc_thread, &pa, 0, NULL);
        CHECK(th != NULL, "7B CreateThread");
        /* Must stay blocked while session is active and no events written! */
        CHECK(WaitForSingleObject(th, 80) == WAIT_TIMEOUT, "7B ProcessTrace must block instead of returning immediately");

        EVENT_DESCRIPTOR ed; EventDescCreate(&ed, 1, 0, 0, 4, 0, 0, 1);
        ULONG v1 = 0x11223344u, v2 = 0x55667788u;
        EVENT_DATA_DESCRIPTOR d1, d2;
        EventDataDescCreate(&d1, &v1, sizeof v1);
        EventDataDescCreate(&d2, &v2, sizeof v2);

        CHECK(EventWrite(rh, &ed, 1, &d1) == ERROR_SUCCESS, "7B EventWrite 1");
        CHECK(WaitForSingleObject(g_etw_ev1, 3000) == WAIT_OBJECT_0, "7B callback received event 1");
        CHECK(WaitForSingleObject(th, 40) == WAIT_TIMEOUT, "7B ProcessTrace still running after event 1");

        CHECK(EventWrite(rh, &ed, 1, &d2) == ERROR_SUCCESS, "7B EventWrite 2");
        CHECK(WaitForSingleObject(g_etw_ev2, 3000) == WAIT_OBJECT_0, "7B callback received event 2");
        CHECK(g_etw_cnt == 2 && g_etw_vals[0] == v1 && g_etw_vals[1] == v2,
              "7B payloads match (%ld, %#lx, %#lx)", g_etw_cnt, g_etw_vals[0], g_etw_vals[1]);

        CHECK(StopTraceW(sh, NULL, &sp.p) == ERROR_SUCCESS, "7B StopTraceW");
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0 && pa.rc == ERROR_SUCCESS,
              "7B ProcessTrace exited on StopTrace (rc=%lu)", pa.rc);
        CloseHandle(th);
        CHECK(CloseTrace(ch) == ERROR_SUCCESS, "7B CloseTrace");
        CloseHandle(g_etw_ev1); CloseHandle(g_etw_ev2);
        g_etw_ev1 = g_etw_ev2 = NULL;

        /* 7C. CloseTrace from another thread wakes blocked ProcessTrace with ERROR_CANCELLED */
        CHECK(StartTraceW(&sh, L"Wave1153RtSess2", &sp.p) == ERROR_SUCCESS && sh, "7C StartTraceW");
        lf.LoggerName = (LPWSTR)L"Wave1153RtSess2";
        ch = OpenTraceW(&lf);
        CHECK(ch != INVALID_PROCESSTRACE_HANDLE, "7C OpenTraceW");
        pa.ch = ch; pa.rc = 999;
        th = CreateThread(NULL, 0, etw_proc_thread, &pa, 0, NULL);
        CHECK(WaitForSingleObject(th, 60) == WAIT_TIMEOUT, "7C ProcessTrace blocked");
        CHECK(CloseTrace(ch) == 7007 /* ERROR_CTX_CLOSE_PENDING */, "7C CloseTrace while in_process");
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0 && pa.rc == ERROR_CANCELLED,
              "7C ProcessTrace exited on CloseTrace (rc=%lu)", pa.rc);
        CloseHandle(th);
        CHECK(StopTraceW(sh, NULL, &sp.p) == ERROR_SUCCESS, "7C StopTraceW");
        CHECK(EventUnregister(rh) == ERROR_SUCCESS, "7C EventUnregister");
    }
}

/* ============================================================================
 * 8. SCM: ControlServiceEx 9-DWORD SERVICE_STATUS_PROCESS & g_marked_delete
 * ============================================================================ */
static void test_scm_fixes(void)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    CHECK(scm != NULL, "8 OpenSCManagerW");
    if (!scm) return;

    /* 8A. ControlServiceEx populates dwProcessId (st[7]) and probes full 9-DWORD ServiceStatus */
    {
        SC_HANDLE svc = OpenServiceW(scm, L"EventLog", SERVICE_INTERROGATE | SERVICE_QUERY_STATUS);
        CHECK(svc != NULL, "8A OpenServiceW(EventLog)");
        if (svc) {
            SERVICE_CONTROL_STATUS_REASON_PARAMSW p;
            memset(&p, 0xCC, sizeof(p));
            p.dwReason = 0; p.pszComment = NULL;
            CHECK(ControlServiceExW(svc, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_STATUS_REASON_INFO, &p),
                  "8A ControlServiceExW(EventLog) gle=%lu", GetLastError());
            CHECK(p.ServiceStatus.dwCurrentState == SERVICE_RUNNING &&
                  p.ServiceStatus.dwProcessId != 0 && p.ServiceStatus.dwProcessId != 0xCCCCCCCCu &&
                  p.ServiceStatus.dwServiceFlags == 0,
                  "8A ServiceStatus state=%lu pid=%lu flags=%lu",
                  p.ServiceStatus.dwCurrentState, p.ServiceStatus.dwProcessId, p.ServiceStatus.dwServiceFlags);

            /* Guard-page probe: place struct so first 7 DWORDs are writable, last 2 DWORDs cross into PAGE_NOACCESS */
            BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (pages) {
                DWORD old = 0;
                VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &old);
                size_t short_sz = 2 * sizeof(void *) + 7 * sizeof(DWORD);
                BYTE *edge = pages + 4096 - short_sz;
                memset(edge, 0, short_sz);
                SetLastError(0);
                CHECK(!ControlServiceExW(svc, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_STATUS_REASON_INFO, edge) &&
                      GetLastError() == ERROR_INVALID_ADDRESS,
                      "8A ControlServiceExW guard-page probe gle=%lu", GetLastError());
                VirtualFree(pages, 0, MEM_RELEASE);
            }
            CloseServiceHandle(svc);
        }
    }

    /* 8B. StartService on a service marked for delete returns ERROR_SERVICE_DISABLED (1058). Windows 11 26100, run 24, sweep377 (x64 and x86),
     * q1440.del.another_handle: "DeleteService=1/0 by the other handle: state=1 QueryServiceConfig=1/0 StartService=0/1058
     * ChangeServiceConfig=0/1072 ..." (1072, expected here before, is ChangeServiceConfig's) */
    {
        const WCHAR *sname = L"TitaniaWave1153DelSvc";
        SC_HANDLE old = OpenServiceW(scm, sname, DELETE);
        if (old) { DeleteService(old); CloseServiceHandle(old); }
        SC_HANDLE s1 = CreateServiceW(scm, sname, sname, SERVICE_ALL_ACCESS,
                                      SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                                      L"C:\\Windows\\System32\\cmd.exe", NULL, NULL, NULL, NULL, NULL);
        CHECK(s1 != NULL, "8B CreateServiceW gle=%lu", GetLastError());
        if (s1) {
            SC_HANDLE s2 = OpenServiceW(scm, sname, SERVICE_START | SERVICE_QUERY_STATUS);
            CHECK(s2 != NULL, "8B OpenServiceW 2nd handle");
            CHECK(DeleteService(s1), "8B DeleteService marks for delete");
            if (s2) {
                SetLastError(0);
                CHECK(!StartServiceW(s2, 0, NULL) && GetLastError() == ERROR_SERVICE_DISABLED,
                      "8B StartService on marked-for-delete expected 1058, got %lu", GetLastError());
                CloseServiceHandle(s2);
            }
            CloseServiceHandle(s1);
        }
    }
    CloseServiceHandle(scm);
}

int main(void)
{
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);

    test_schannel_fixes();
    test_winhttp_fixes();
    test_wintrust_cryptmsg_fixes();
    test_bcrypt_aead_and_pss();
    test_etw_realtime();
    test_scm_fixes();

    WSACleanup();
    if (g_fails) {
        fprintf(stderr, "WAVE_1153 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("WAVE_1153 OK\n");
    return 0;
}
