/* Regression & contract test for Schannel CredHandle-scoped TLS session cache,
 * FreeCredentialsHandle cache purge, SslEmptyCacheW/A, dwSessionLifespan (v4 & v5),
 * and SCH_CRED_DISABLE_RECONNECTS (Ubisoft Connect upc.exe download timeout & login fix).
 * Fully self-contained in-process Schannel client <-> Schannel server loopback (<= 1s). */
#define SECURITY_WIN32
#include <windows.h>
#include <wincrypt.h>
#include <security.h>
#include <schannel.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

#ifndef SCH_CRED_DISABLE_RECONNECTS
#define SCH_CRED_DISABLE_RECONNECTS 0x00000080
#endif
#ifndef SCH_SEND_AUX_RECORD
#define SCH_SEND_AUX_RECORD 0x00200000
#endif
#ifndef ISC_REQ_USE_SUPPLIED_CREDS
#define ISC_REQ_USE_SUPPLIED_CREDS 0x00000080
#endif
#ifndef SECPKG_ATTR_SESSION_INFO
#define SECPKG_ATTR_SESSION_INFO 0x5d
#endif
#ifndef SSL_SESSION_RECONNECT
#define SSL_SESSION_RECONNECT 1
#endif

typedef struct {
    DWORD dwFlags;
    DWORD cbSessionId;
    BYTE rgbSessionId[32];
} TEST_SESSION_INFO;

typedef struct {
    DWORD cAlpnIds;
    const void *rgstrAlpnIds;
    DWORD grbitDisabledProtocols;
    DWORD cDisabledCrypto;
    const void *pDisabledCrypto;
    DWORD dwFlags;
} TEST_TLS_PARAMETERS;

typedef struct {
    DWORD dwVersion;
    DWORD dwCredFormat;
    DWORD cCreds;
    const void *paCred;
    const void *hRootStore;
    DWORD cMappers;
    const void *aphMappers;
    DWORD dwSessionLifespan;
    DWORD dwFlags;
    DWORD cTlsParameters;
    const TEST_TLS_PARAMETERS *pTlsParameters;
} TEST_SCH_CREDENTIALS;

typedef BOOL (WINAPI *SslEmptyCacheW_fn)(LPWSTR, DWORD);
typedef BOOL (WINAPI *SslEmptyCacheA_fn)(LPSTR, DWORD);

static PCCERT_CONTEXT make_server_cert(void)
{
    BYTE name[64];
    DWORD n = sizeof name;
    HCRYPTPROV p = 0;
    HCRYPTKEY k = 0;
    if (!CertStrToNameA(X509_ASN_ENCODING, "CN=ubisoft-schannel-1440", CERT_X500_NAME_STR, NULL, name, &n, NULL))
        return NULL;
    CryptAcquireContextW(&p, L"ubisoft_schannel_1440", MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    if (!CryptAcquireContextW(&p, L"ubisoft_schannel_1440", MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET) ||
        !CryptGenKey(p, AT_KEYEXCHANGE, 2048u << 16, &k)) {
        if (p) CryptReleaseContext(p, 0);
        return NULL;
    }
    CRYPT_KEY_PROV_INFO kpi = {
        (LPWSTR)L"ubisoft_schannel_1440",
        (LPWSTR)MS_ENH_RSA_AES_PROV_W,
        PROV_RSA_AES, 0, 0, NULL, AT_KEYEXCHANGE
    };
    CERT_NAME_BLOB subject = { n, name };
    PCCERT_CONTEXT c = CertCreateSelfSignCertificate(p, &subject, 0, &kpi, NULL, NULL, NULL, NULL);
    CryptDestroyKey(k);
    CryptReleaseContext(p, 0);
    return c;
}

static int query_reused(CtxtHandle *ctx)
{
    TEST_SESSION_INFO si;
    memset(&si, 0, sizeof si);
    if (QueryContextAttributesA(ctx, SECPKG_ATTR_SESSION_INFO, &si) != SEC_E_OK) return -1;
    return (si.dwFlags & SSL_SESSION_RECONNECT) ? 1 : 0;
}

/* Full bidirectional encrypted HTTP-like AppData round-trip between cli and srv. */
static BOOL appdata_roundtrip(CtxtHandle *cli, CtxtHandle *srv, const char *req_msg, const char *resp_msg)
{
    static BYTE buf[4096];
    SecPkgContext_StreamSizes csz, ssz;
    if (QueryContextAttributesA(cli, SECPKG_ATTR_STREAM_SIZES, &csz) != SEC_E_OK ||
        QueryContextAttributesA(srv, SECPKG_ATTR_STREAM_SIZES, &ssz) != SEC_E_OK)
        return FALSE;

    /* Client -> Server */
    DWORD rlen = (DWORD)strlen(req_msg);
    memcpy(buf + csz.cbHeader, req_msg, rlen);
    SecBuffer eb[4] = {
        { csz.cbHeader, SECBUFFER_STREAM_HEADER, buf },
        { rlen, SECBUFFER_DATA, buf + csz.cbHeader },
        { csz.cbTrailer, SECBUFFER_STREAM_TRAILER, buf + csz.cbHeader + rlen },
        { 0, SECBUFFER_EMPTY, NULL }
    };
    SecBufferDesc ed = { SECBUFFER_VERSION, 4, eb };
    if (EncryptMessage(cli, 0, &ed, 0) != SEC_E_OK) return FALSE;
    DWORD wire = eb[0].cbBuffer + eb[1].cbBuffer + eb[2].cbBuffer;

    SecBuffer db[4] = {
        { wire, SECBUFFER_DATA, buf },
        { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL }
    };
    SecBufferDesc dd = { SECBUFFER_VERSION, 4, db };
    if (DecryptMessage(srv, &dd, 0, NULL) != SEC_E_OK) return FALSE;
    SecBuffer *plain = NULL;
    for (int i = 0; i < 4; i++) if (db[i].BufferType == SECBUFFER_DATA) { plain = &db[i]; break; }
    if (!plain || plain->cbBuffer != rlen || memcmp(plain->pvBuffer, req_msg, rlen) != 0) return FALSE;

    /* Server -> Client */
    DWORD alen = (DWORD)strlen(resp_msg);
    memcpy(buf + ssz.cbHeader, resp_msg, alen);
    SecBuffer eb2[4] = {
        { ssz.cbHeader, SECBUFFER_STREAM_HEADER, buf },
        { alen, SECBUFFER_DATA, buf + ssz.cbHeader },
        { ssz.cbTrailer, SECBUFFER_STREAM_TRAILER, buf + ssz.cbHeader + alen },
        { 0, SECBUFFER_EMPTY, NULL }
    };
    SecBufferDesc ed2 = { SECBUFFER_VERSION, 4, eb2 };
    if (EncryptMessage(srv, 0, &ed2, 0) != SEC_E_OK) return FALSE;
    wire = eb2[0].cbBuffer + eb2[1].cbBuffer + eb2[2].cbBuffer;

    SecBuffer db2[4] = {
        { wire, SECBUFFER_DATA, buf },
        { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL }
    };
    SecBufferDesc dd2 = { SECBUFFER_VERSION, 4, db2 };
    if (DecryptMessage(cli, &dd2, 0, NULL) != SEC_E_OK) return FALSE;
    plain = NULL;
    for (int i = 0; i < 4; i++) if (db2[i].BufferType == SECBUFFER_DATA) { plain = &db2[i]; break; }
    if (!plain || plain->cbBuffer != alen || memcmp(plain->pvBuffer, resp_msg, alen) != 0) return FALSE;

    return TRUE;
}

/* Handshake driver between cli_cred and srv_cred.
 * If strict_upc_loop != 0: mirrors exact upc.exe behavior — ONLY sends client output token when
 * InitializeSecurityContext returns SEC_I_CONTINUE_NEEDED (drops pOutput if returned on SEC_E_OK).
 * Records client's cbBuffer on SEC_E_OK in *out_ok_cb (if non-NULL). */
static BOOL do_handshake(CredHandle *cli_cred, CredHandle *srv_cred, const char *target,
                         DWORD extra_cli_req, int strict_upc_loop,
                         CtxtHandle *cli_ctx, CtxtHandle *srv_ctx, DWORD *out_ok_cb)
{
    static BYTE c2s[0x8000], s2c[0x8000];
    DWORD c2s_len = 0, s2c_len = 0;
    ULONG cattr = 0, sattr = 0;
    TimeStamp ts;
    DWORD creq = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY |
                 ISC_REQ_STREAM | extra_cli_req;
    memset(cli_ctx, 0, sizeof *cli_ctx);
    memset(srv_ctx, 0, sizeof *srv_ctx);
    if (out_ok_cb) *out_ok_cb = 0xFFFFFFFFu;

    /* Initial ClientHello */
    SecBuffer cob = { sizeof c2s, SECBUFFER_TOKEN, c2s };
    SecBufferDesc cod = { SECBUFFER_VERSION, 1, &cob };
    SECURITY_STATUS cst = InitializeSecurityContextA(cli_cred, NULL, (SEC_CHAR *)target, creq, 0, 0, NULL, 0, cli_ctx, &cod, &cattr, &ts);
    if (cst != SEC_I_CONTINUE_NEEDED || cob.cbBuffer == 0) return FALSE;
    c2s_len = cob.cbBuffer;

    SECURITY_STATUS sst = SEC_I_CONTINUE_NEEDED;
    int srv_first = 1;
    for (int step = 0; step < 8; step++) {
        if (c2s_len > 0) {
            SecBuffer sib[2] = { { c2s_len, SECBUFFER_TOKEN, c2s }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBufferDesc sid = { SECBUFFER_VERSION, 2, sib };
            SecBuffer sob = { sizeof s2c, SECBUFFER_TOKEN, s2c };
            SecBufferDesc sod = { SECBUFFER_VERSION, 1, &sob };
            sst = AcceptSecurityContext(srv_cred, srv_first ? NULL : srv_ctx, &sid, ASC_REQ_STREAM, 0, srv_ctx, &sod, &sattr, &ts);
            srv_first = 0;
            c2s_len = 0;
            if (sst != SEC_E_OK && sst != SEC_I_CONTINUE_NEEDED) return FALSE;
            s2c_len = sob.cbBuffer;
        }
        if (cst == SEC_E_OK && sst == SEC_E_OK) return TRUE;
        if (s2c_len == 0) return FALSE;

        SecBuffer cib[2] = { { s2c_len, SECBUFFER_TOKEN, s2c }, { 0, SECBUFFER_EMPTY, NULL } };
        SecBufferDesc cid = { SECBUFFER_VERSION, 2, cib };
        cob.cbBuffer = sizeof c2s;
        cob.BufferType = SECBUFFER_TOKEN;
        cob.pvBuffer = c2s;
        cst = InitializeSecurityContextA(cli_cred, cli_ctx, (SEC_CHAR *)target, creq, 0, 0, &cid, 0, NULL, &cod, &cattr, &ts);
        s2c_len = 0;
        if (cst == SEC_E_OK) {
            if (out_ok_cb) *out_ok_cb = cob.cbBuffer;
            /* Strict upc.exe loop: NEVER send pOutput when ISC returns SEC_E_OK! */
            c2s_len = strict_upc_loop ? 0 : cob.cbBuffer;
        } else if (cst == SEC_I_CONTINUE_NEEDED) {
            c2s_len = cob.cbBuffer;
        } else {
            return FALSE;
        }
        if (cst == SEC_E_OK && sst == SEC_E_OK && c2s_len == 0) return TRUE;
    }
    return FALSE;
}

static CredHandle acquire_cli_v4(DWORD flags, DWORD lifespan_ms)
{
    SCHANNEL_CRED sc;
    memset(&sc, 0, sizeof sc);
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
    sc.dwSessionLifespan = lifespan_ms;
    sc.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS | flags;
    CredHandle h = { 0, 0 };
    TimeStamp ts;
    SECURITY_STATUS st = AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL, &h, &ts);
    CHECK(st == SEC_E_OK, "AcquireCredentialsHandleA v4 failed %#lx", st);
    return h;
}

static CredHandle acquire_cli_v5(DWORD flags, DWORD lifespan_ms)
{
    TEST_TLS_PARAMETERS tp;
    memset(&tp, 0, sizeof tp);
    /* Disable TLS 1.3 so we deterministically exercise TLS 1.2 session cache & lifespan */
    tp.grbitDisabledProtocols = 0x2000u /* SP_PROT_TLS1_3_CLIENT */;

    TEST_SCH_CREDENTIALS sc5;
    memset(&sc5, 0, sizeof sc5);
    sc5.dwVersion = 5; /* SCH_CREDENTIALS_VERSION */
    sc5.dwSessionLifespan = lifespan_ms;
    sc5.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS | flags;
    sc5.cTlsParameters = 1;
    sc5.pTlsParameters = &tp;

    CredHandle h = { 0, 0 };
    TimeStamp ts;
    SECURITY_STATUS st = AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &sc5, NULL, NULL, &h, &ts);
    CHECK(st == SEC_E_OK, "AcquireCredentialsHandleA v5 failed %#lx", st);
    return h;
}

static CredHandle acquire_srv(PCCERT_CONTEXT cert, DWORD flags)
{
    SCHANNEL_CRED sc;
    memset(&sc, 0, sizeof sc);
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.cCreds = 1;
    sc.paCred = &cert;
    sc.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
    sc.dwFlags = flags;
    CredHandle h = { 0, 0 };
    TimeStamp ts;
    SECURITY_STATUS st = AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A, SECPKG_CRED_INBOUND, NULL, &sc, NULL, NULL, &h, &ts);
    CHECK(st == SEC_E_OK, "AcquireCredentialsHandleA server failed %#lx", st);
    return h;
}

int main(void)
{
    HMODULE hSch = LoadLibraryA("schannel.dll");
    SslEmptyCacheW_fn pSslEmptyCacheW = hSch ? (SslEmptyCacheW_fn)(void *)GetProcAddress(hSch, "SslEmptyCacheW") : NULL;
    SslEmptyCacheA_fn pSslEmptyCacheA = hSch ? (SslEmptyCacheA_fn)(void *)GetProcAddress(hSch, "SslEmptyCacheA") : NULL;
    CHECK(pSslEmptyCacheW != NULL && pSslEmptyCacheA != NULL, "resolve SslEmptyCacheW/A");

    PCCERT_CONTEXT cert = make_server_cert();
    CHECK(cert != NULL, "make_server_cert");
    if (!cert) return 1;

    CredHandle srv = acquire_srv(cert, 0);

    /* 1. Exact Ubisoft Connect trigger: c1 != c2, same target, strict SEC_I_CONTINUE_NEEDED-only loop */
    {
        CredHandle c1 = acquire_cli_v4(0, 0);
        CtxtHandle cc1, sc1;
        DWORD ok_cb1 = 0;
        CHECK(do_handshake(&c1, &srv, "public-ubiservices.ubi.com", 0, 1, &cc1, &sc1, &ok_cb1), "c1 full handshake");
        CHECK(ok_cb1 == 0, "c1 full handshake SEC_E_OK cbBuffer=%lu (expected 0)", ok_cb1);
        CHECK(query_reused(&cc1) == 0 && query_reused(&sc1) == 0, "c1 not resumed (%d/%d)", query_reused(&cc1), query_reused(&sc1));
        CHECK(appdata_roundtrip(&cc1, &sc1, "GET /v3/profiles HTTP/1.1\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\n"), "c1 appdata roundtrip");
        DeleteSecurityContext(&cc1);
        DeleteSecurityContext(&sc1);

        /* Distinct CredHandle c2 for the EXACT same target under strict upc.exe loop */
        CredHandle c2 = acquire_cli_v4(0, 0);
        CtxtHandle cc2, sc2;
        DWORD ok_cb2 = 0;
        CHECK(do_handshake(&c2, &srv, "public-ubiservices.ubi.com", 0, 1, &cc2, &sc2, &ok_cb2), "c2 strict upc.exe handshake");
        CHECK(ok_cb2 == 0, "c2 distinct CredHandle SEC_E_OK cbBuffer=%lu (expected 0)", ok_cb2);
        CHECK(query_reused(&cc2) == 0 && query_reused(&sc2) == 0, "c2 must NOT resume c1 session (%d/%d)", query_reused(&cc2), query_reused(&sc2));
        CHECK(appdata_roundtrip(&cc2, &sc2, "POST /v3/download HTTP/1.1\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nDATA"), "c2 appdata roundtrip");
        DeleteSecurityContext(&cc2);
        DeleteSecurityContext(&sc2);

        /* 2. Same-CredHandle resumption still works (c1 == c1, standard loop flushing SEC_E_OK token) */
        CtxtHandle cc1b, sc1b;
        DWORD ok_cb1b = 0;
        CHECK(do_handshake(&c1, &srv, "public-ubiservices.ubi.com", 0, 0, &cc1b, &sc1b, &ok_cb1b), "c1 resumed handshake");
        CHECK(query_reused(&cc1b) == 1 && query_reused(&sc1b) == 1, "c1 same CredHandle MUST resume (%d/%d)", query_reused(&cc1b), query_reused(&sc1b));
        CHECK(appdata_roundtrip(&cc1b, &sc1b, "GET /v3/resumed HTTP/1.1\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nRESUMED"), "c1 resumed roundtrip");
        DeleteSecurityContext(&cc1b);
        DeleteSecurityContext(&sc1b);

        FreeCredentialsHandle(&c1);
        FreeCredentialsHandle(&c2);
    }

    /* 2b. SCH_SEND_AUX_RECORD + ISC_REQ_USE_SUPPLIED_CREDS preserve same-CredHandle session reuse */
    {
        CredHandle caux = acquire_cli_v4(SCH_SEND_AUX_RECORD, 0);
        CtxtHandle cc1, sc1, cc2, sc2;
        CHECK(do_handshake(&caux, &srv, "aux.ubi.com", ISC_REQ_USE_SUPPLIED_CREDS, 0, &cc1, &sc1, NULL), "aux handshake 1");
        CHECK(appdata_roundtrip(&cc1, &sc1, "aux1", "ok1"), "aux roundtrip 1");
        DeleteSecurityContext(&cc1); DeleteSecurityContext(&sc1);

        CHECK(do_handshake(&caux, &srv, "aux.ubi.com", ISC_REQ_USE_SUPPLIED_CREDS, 0, &cc2, &sc2, NULL), "aux handshake 2");
        CHECK(query_reused(&cc2) == 1 && query_reused(&sc2) == 1, "aux same CredHandle resumes (%d/%d)", query_reused(&cc2), query_reused(&sc2));
        CHECK(appdata_roundtrip(&cc2, &sc2, "aux2", "ok2"), "aux roundtrip 2");
        DeleteSecurityContext(&cc2); DeleteSecurityContext(&sc2);
        FreeCredentialsHandle(&caux);
    }

    /* 3. FreeCredentialsHandle purges cached sessions & survives live open context without leaking/crashing */
    {
        CredHandle cf = acquire_cli_v4(0, 0);
        CtxtHandle cc1, sc1, cc_open, sc_open;
        CHECK(do_handshake(&cf, &srv, "purge.ubi.com", 0, 0, &cc1, &sc1, NULL), "purge handshake 1");
        CHECK(appdata_roundtrip(&cc1, &sc1, "p1", "ok"), "purge roundtrip 1");
        DeleteSecurityContext(&cc1); DeleteSecurityContext(&sc1);

        /* Open a second context on cf before freeing cf (manual validation not yet accepted) */
        CHECK(do_handshake(&cf, &srv, "purge-late.ubi.com", 0, 0, &cc_open, &sc_open, NULL), "purge late-open handshake");
        CredHandle cf_copy = cf;
        CHECK(FreeCredentialsHandle(&cf) == SEC_E_OK, "FreeCredentialsHandle(cf)");
        CHECK(FreeCredentialsHandle(&cf_copy) == SEC_E_INVALID_HANDLE, "double FreeCredentialsHandle fails cleanly");

        /* Freed CredHandle rejected cleanly by ISC */
        CtxtHandle bad_ctx;
        BYTE tmp[256];
        SecBuffer ob = { sizeof tmp, SECBUFFER_TOKEN, tmp };
        SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
        ULONG at = 0; TimeStamp ts;
        CHECK(InitializeSecurityContextA(&cf_copy, NULL, (SEC_CHAR *)"purge.ubi.com", ISC_REQ_STREAM, 0, 0, NULL, 0, &bad_ctx, &od, &at, &ts) == SEC_E_INVALID_HANDLE,
              "ISC on freed CredHandle -> SEC_E_INVALID_HANDLE");

        /* Existing context continues working cleanly even after CredHandle was freed (accept_peer must not leak dead entry) */
        CHECK(appdata_roundtrip(&cc_open, &sc_open, "late", "ok"), "open context after FreeCredentialsHandle");
        DeleteSecurityContext(&cc_open); DeleteSecurityContext(&sc_open);

        /* Fresh CredHandle after purge does full handshake */
        CredHandle cf2 = acquire_cli_v4(0, 0);
        CtxtHandle cc2, sc2;
        CHECK(do_handshake(&cf2, &srv, "purge.ubi.com", 0, 1, &cc2, &sc2, NULL), "post-purge handshake");
        CHECK(query_reused(&cc2) == 0 && query_reused(&sc2) == 0, "post-purge full handshake (%d/%d)", query_reused(&cc2), query_reused(&sc2));
        DeleteSecurityContext(&cc2); DeleteSecurityContext(&sc2);
        FreeCredentialsHandle(&cf2);
    }

    /* 4. SslEmptyCacheW clears target across ALL CredHandles (preserving other targets), and NULL clears all */
    if (pSslEmptyCacheW && pSslEmptyCacheA) {
        CredHandle ca1 = acquire_cli_v4(0, 0);
        CredHandle ca2 = acquire_cli_v4(0, 0);
        CtxtHandle cc, sc;

        /* Populate host-a on ca1 and ca2, plus host-b on ca1 */
        CHECK(do_handshake(&ca1, &srv, "host-a.ubi.com", 0, 0, &cc, &sc, NULL) && appdata_roundtrip(&cc, &sc, "a1", "ok"), "cache host-a ca1");
        DeleteSecurityContext(&cc); DeleteSecurityContext(&sc);
        CHECK(do_handshake(&ca2, &srv, "host-a.ubi.com", 0, 0, &cc, &sc, NULL) && appdata_roundtrip(&cc, &sc, "a2", "ok"), "cache host-a ca2");
        DeleteSecurityContext(&cc); DeleteSecurityContext(&sc);
        CHECK(do_handshake(&ca1, &srv, "host-b.ubi.com", 0, 0, &cc, &sc, NULL) && appdata_roundtrip(&cc, &sc, "b1", "ok"), "cache host-b ca1");
        DeleteSecurityContext(&cc); DeleteSecurityContext(&sc);

        /* Clear only host-a (case-insensitive) across ALL CredHandles */
        CHECK(pSslEmptyCacheW((LPWSTR)L"HOST-A.UBI.COM", 0) == TRUE, "SslEmptyCacheW(HOST-A)");

        /* host-a must NOT resume on ca1 OR ca2 */
        CHECK(do_handshake(&ca1, &srv, "host-a.ubi.com", 0, 0, &cc, &sc, NULL), "post-clear host-a ca1");
        CHECK(query_reused(&cc) == 0, "SslEmptyCacheW cleared host-a on ca1 (%d)", query_reused(&cc));
        CHECK(appdata_roundtrip(&cc, &sc, "a1b", "ok"), "post-clear host-a ca1 rt");
        DeleteSecurityContext(&cc); DeleteSecurityContext(&sc);

        CHECK(do_handshake(&ca2, &srv, "host-a.ubi.com", 0, 0, &cc, &sc, NULL), "post-clear host-a ca2");
        CHECK(query_reused(&cc) == 0, "SslEmptyCacheW cleared host-a on ca2 (%d)", query_reused(&cc));
        CHECK(appdata_roundtrip(&cc, &sc, "a2b", "ok"), "post-clear host-a ca2 rt");
        DeleteSecurityContext(&cc); DeleteSecurityContext(&sc);

        /* host-b on ca1 MUST STILL resume! */
        CHECK(do_handshake(&ca1, &srv, "host-b.ubi.com", 0, 0, &cc, &sc, NULL), "host-b ca1 still cached");
        CHECK(query_reused(&cc) == 1, "SslEmptyCacheW(host-a) preserved host-b (%d)", query_reused(&cc));
        DeleteSecurityContext(&cc); DeleteSecurityContext(&sc);

        /* SslEmptyCacheW(NULL, 0) clears ALL targets across ALL CredHandles */
        CHECK(pSslEmptyCacheW(NULL, 0) == TRUE, "SslEmptyCacheW(NULL)");
        CHECK(do_handshake(&ca1, &srv, "host-b.ubi.com", 0, 0, &cc, &sc, NULL), "post-null host-b ca1");
        CHECK(query_reused(&cc) == 0, "SslEmptyCacheW(NULL) cleared host-b (%d)", query_reused(&cc));
        DeleteSecurityContext(&cc); DeleteSecurityContext(&sc);

        CHECK(do_handshake(&ca2, &srv, "host-a.ubi.com", 0, 0, &cc, &sc, NULL), "post-null host-a ca2");
        CHECK(query_reused(&cc) == 0, "SslEmptyCacheW(NULL) cleared host-a ca2 (%d)", query_reused(&cc));
        DeleteSecurityContext(&cc); DeleteSecurityContext(&sc);

        FreeCredentialsHandle(&ca1);
        FreeCredentialsHandle(&ca2);
    }

    /* 5. dwSessionLifespan: v4 short (150ms) expires after sleep, v5 short (150ms) expires after sleep, 0 uses 10h default */
    {
        /* v4: dwSessionLifespan = 150ms */
        CredHandle cl4 = acquire_cli_v4(0, 150);
        CtxtHandle cc, sc;
        CHECK(do_handshake(&cl4, &srv, "life-v4.ubi.com", 0, 0, &cc, &sc, NULL) && appdata_roundtrip(&cc, &sc, "l1", "ok"), "life v4 #1");
        DeleteSecurityContext(&cc); DeleteSecurityContext(&sc);

        /* Immediate reconnect: before 150ms expiry -> MUST resume */
        CHECK(do_handshake(&cl4, &srv, "life-v4.ubi.com", 0, 0, &cc, &sc, NULL), "life v4 #2 immediate");
        CHECK(query_reused(&cc) == 1 && query_reused(&sc) == 1, "life v4 #2 resumed before expiry (%d/%d)", query_reused(&cc), query_reused(&sc));
        DeleteSecurityContext(&cc); DeleteSecurityContext(&sc);

        /* Wait past 150ms lifespan -> MUST evict and do full handshake */
        Sleep(220);
        CHECK(do_handshake(&cl4, &srv, "life-v4.ubi.com", 0, 1, &cc, &sc, NULL), "life v4 #3 after expiry");
        CHECK(query_reused(&cc) == 0 && query_reused(&sc) == 0, "life v4 #3 expired (%d/%d)", query_reused(&cc), query_reused(&sc));
        CHECK(appdata_roundtrip(&cc, &sc, "l3", "ok"), "life v4 #3 rt");
        DeleteSecurityContext(&cc); DeleteSecurityContext(&sc);
        FreeCredentialsHandle(&cl4);

        /* v5 (SCH_CREDENTIALS): dwSessionLifespan = 150ms */
        CredHandle cl5 = acquire_cli_v5(0, 150);
        CHECK(do_handshake(&cl5, &srv, "life-v5.ubi.com", 0, 0, &cc, &sc, NULL) && appdata_roundtrip(&cc, &sc, "v5", "ok"), "life v5 #1");
        DeleteSecurityContext(&cc); DeleteSecurityContext(&sc);

        CHECK(do_handshake(&cl5, &srv, "life-v5.ubi.com", 0, 0, &cc, &sc, NULL), "life v5 #2 immediate");
        CHECK(query_reused(&cc) == 1 && query_reused(&sc) == 1, "life v5 #2 resumed before expiry (%d/%d)", query_reused(&cc), query_reused(&sc));
        DeleteSecurityContext(&cc); DeleteSecurityContext(&sc);

        Sleep(220);
        CHECK(do_handshake(&cl5, &srv, "life-v5.ubi.com", 0, 1, &cc, &sc, NULL), "life v5 #3 after expiry");
        CHECK(query_reused(&cc) == 0 && query_reused(&sc) == 0, "life v5 #3 expired (%d/%d)", query_reused(&cc), query_reused(&sc));
        DeleteSecurityContext(&cc); DeleteSecurityContext(&sc);
        FreeCredentialsHandle(&cl5);

        /* dwSessionLifespan = 0 -> default 10 hours (NEVER 0ms / disabled!) */
        CredHandle cl0 = acquire_cli_v4(0, 0);
        CHECK(do_handshake(&cl0, &srv, "life-zero.ubi.com", 0, 0, &cc, &sc, NULL) && appdata_roundtrip(&cc, &sc, "z1", "ok"), "life=0 #1");
        DeleteSecurityContext(&cc); DeleteSecurityContext(&sc);
        Sleep(30);
        CHECK(do_handshake(&cl0, &srv, "life-zero.ubi.com", 0, 0, &cc, &sc, NULL), "life=0 #2");
        CHECK(query_reused(&cc) == 1 && query_reused(&sc) == 1, "life=0 uses 10h default and resumes (%d/%d)", query_reused(&cc), query_reused(&sc));
        DeleteSecurityContext(&cc); DeleteSecurityContext(&sc);
        FreeCredentialsHandle(&cl0);
    }

    /* 6. SCH_CRED_DISABLE_RECONNECTS prevents resumption on client AND on server */
    {
        /* Client disable reconnects */
        CredHandle cnr = acquire_cli_v4(SCH_CRED_DISABLE_RECONNECTS, 0);
        CtxtHandle cc, sc;
        CHECK(do_handshake(&cnr, &srv, "norec.ubi.com", 0, 1, &cc, &sc, NULL) && appdata_roundtrip(&cc, &sc, "nr1", "ok"), "client norec #1");
        DeleteSecurityContext(&cc); DeleteSecurityContext(&sc);
        CHECK(do_handshake(&cnr, &srv, "norec.ubi.com", 0, 1, &cc, &sc, NULL) && appdata_roundtrip(&cc, &sc, "nr2", "ok"), "client norec #2");
        CHECK(query_reused(&cc) == 0 && query_reused(&sc) == 0, "client SCH_CRED_DISABLE_RECONNECTS (%d/%d)", query_reused(&cc), query_reused(&sc));
        DeleteSecurityContext(&cc); DeleteSecurityContext(&sc);
        FreeCredentialsHandle(&cnr);

        /* Server disable reconnects */
        CredHandle srv_nr = acquire_srv(cert, SCH_CRED_DISABLE_RECONNECTS);
        CredHandle cstd = acquire_cli_v4(0, 0);
        CHECK(do_handshake(&cstd, &srv_nr, "srv-norec.ubi.com", 0, 0, &cc, &sc, NULL) && appdata_roundtrip(&cc, &sc, "sn1", "ok"), "server norec #1");
        DeleteSecurityContext(&cc); DeleteSecurityContext(&sc);
        CHECK(do_handshake(&cstd, &srv_nr, "srv-norec.ubi.com", 0, 0, &cc, &sc, NULL) && appdata_roundtrip(&cc, &sc, "sn2", "ok"), "server norec #2");
        CHECK(query_reused(&cc) == 0 && query_reused(&sc) == 0, "server SCH_CRED_DISABLE_RECONNECTS (%d/%d)", query_reused(&cc), query_reused(&sc));
        DeleteSecurityContext(&cc); DeleteSecurityContext(&sc);
        FreeCredentialsHandle(&cstd);
        FreeCredentialsHandle(&srv_nr);
    }

    FreeCredentialsHandle(&srv);
    CertFreeCertificateContext(cert);
    if (hSch) FreeLibrary(hSch);

    if (fails) { printf("FAIL (%d)\n", fails); return 1; }
    printf("TEST_UBISOFT_SCHANNEL_1440 OK\n");
    return 0;
}
