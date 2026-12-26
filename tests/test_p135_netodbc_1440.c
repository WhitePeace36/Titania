/*
 * test_p135_netodbc_1440.c — Push-135 Network & ODBC regression tests:
 *   - Golden-Red #5 (src/odbc32.cpp): SQLGetEnvAttr ignores StringLengthPtr for integer attrs
 *   - H18D-7  (src/schannel.cpp): extract_alpn_list multi-entry scan (NPN before ALPN),
 *             ext_len <= cbBuffer - 4 bounds check, >4096-byte buffer, tt_peek_copy safety
 *   - H18D-12 (src/http.cpp, src/winhttp.cpp): WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL (133)
 *             enables HTTP/2 over TLS & WINHTTP_OPTION_HTTP_PROTOCOL_USED (134) reports it
 *   - H18D-10 (src/http.cpp, src/winhttp.cpp, src/wininet.cpp, src/schannel.cpp):
 *             remove artificial caps (4096 resp headers, 65536 ext headers, 16 MiB URL/hdr,
 *             4096 per-conn opts, 65536 UrlCacheCheckEntriesExist, 8 MiB FTP/Gopher listings)
 *   - H18D-11 (src/wininet.cpp): tcp_timeout_ms honors >= 300000 ms and INFINITE timeouts
 *   - P138-DROP-NETODBC-OOM (src/wininet.cpp, src/winhttp.cpp, src/http.cpp, src/schannel.cpp):
 *             fallible TryBuf/non-elided OOM handling on huge/low-VA headers & URLs (zero bad_alloc/SIGKILL)
 *   - H19C-10 (src/wininet.cpp): InternetGetLastResponseInfoW *len > 0x10000000u & InternetCombineUrlA/W >32768 chars
 */
#define SECURITY_WIN32
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <windows.h>
#include <wincrypt.h>
#include <security.h>
#include <schannel.h>
#include <wininet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#ifndef SECBUFFER_APPLICATION_PROTOCOLS
#define SECBUFFER_APPLICATION_PROTOCOLS 18
#endif
#ifndef SECPKG_ATTR_APPLICATION_PROTOCOL
#define SECPKG_ATTR_APPLICATION_PROTOCOL 0x23
#endif
#ifndef SP_PROT_TLS1_2_CLIENT
#define SP_PROT_TLS1_2_CLIENT 0x00000800
#endif
#ifndef SP_PROT_TLS1_2_SERVER
#define SP_PROT_TLS1_2_SERVER 0x00000400
#endif
#ifndef WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL
#define WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL 133
#endif
#ifndef WINHTTP_OPTION_HTTP_PROTOCOL_USED
#define WINHTTP_OPTION_HTTP_PROTOCOL_USED 134
#endif
#ifndef WINHTTP_PROTOCOL_FLAG_HTTP2
#define WINHTTP_PROTOCOL_FLAG_HTTP2 0x1
#endif

static int g_checks = 0, g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

typedef struct {
    DWORD ProtoNegoStatus;
    DWORD ProtoNegoExt;
    BYTE  ProtocolIdSize;
    BYTE  ProtocolId[255];
} MY_SEC_APP_PROTO;

typedef struct {
    DWORD dwStructSize;
    LPWSTR lpszScheme; DWORD dwSchemeLength; int nScheme;
    LPWSTR lpszHostName; DWORD dwHostNameLength; WORD nPort;
    LPWSTR lpszUserName; DWORD dwUserNameLength;
    LPWSTR lpszPassword; DWORD dwPasswordLength;
    LPWSTR lpszUrlPath; DWORD dwUrlPathLength;
    LPWSTR lpszExtraInfo; DWORD dwExtraInfoLength;
} MY_WH_URL_COMPONENTSW;

typedef struct { const void *name; const void *value; } MY_WH_EXT_HEADER;

static int send_all_sock(SOCKET s, const void *buf, size_t n)
{
    const char *p = (const char *)buf;
    size_t sent = 0;
    while (sent < n) {
        int r = send(s, p + sent, (int)(n - sent), 0);
        if (r <= 0) return 0;
        sent += (size_t)r;
    }
    return 1;
}

static SOCKET listen_loopback(unsigned short *port_out)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(s, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(s, 8) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    int sl = sizeof sa;
    if (getsockname(s, (struct sockaddr *)&sa, &sl) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    *port_out = ntohs(sa.sin_port);
    return s;
}

static PCCERT_CONTEXT make_self_signed_cert(void)
{
    BYTE name[128];
    DWORD len = sizeof name;
    HCRYPTPROV prov = 0;
    HCRYPTKEY key = 0;
    WCHAR cont[64];
    swprintf(cont, 64, L"p135_netodbc_%lu", (unsigned long)GetCurrentProcessId());
    if (!CertStrToNameW(X509_ASN_ENCODING, L"CN=127.0.0.1", CERT_X500_NAME_STR, NULL, name, &len, NULL) ||
        !CryptAcquireContextW(&prov, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET) ||
        !CryptGenKey(prov, AT_KEYEXCHANGE, (2048u << 16) | CRYPT_EXPORTABLE, &key))
        return NULL;
    CryptDestroyKey(key);
    CERT_NAME_BLOB subj = { len, name };
    CRYPT_KEY_PROV_INFO kpi = { cont, (WCHAR *)MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, 0, 0, NULL, AT_KEYEXCHANGE };
    PCCERT_CONTEXT cc = CertCreateSelfSignCertificate(prov, &subj, 0, &kpi, NULL, NULL, NULL, NULL);
    CryptReleaseContext(prov, 0);
    return cc;
}

/* =========================================================================
 * 1. Golden-Red #5: odbc32 SQLGetEnvAttr ignores StringLength for int attrs
 * ========================================================================= */
static void test_odbc_env_attr(void)
{
    HMODULE hm = LoadLibraryA("odbc32.dll");
    CHECK(hm != NULL, "LoadLibraryA(odbc32.dll) failed");
    if (!hm) return;

    typedef short (WINAPI *fn_Alloc)(short, void *, void **);
    typedef short (WINAPI *fn_Free)(short, void *);
    typedef short (WINAPI *fn_Set)(void *, long, void *, long);
    typedef short (WINAPI *fn_Get)(void *, long, void *, long, long *);
    fn_Alloc pAlloc = (fn_Alloc)(void *)GetProcAddress(hm, "SQLAllocHandle");
    fn_Free  pFree  = (fn_Free)(void *)GetProcAddress(hm, "SQLFreeHandle");
    fn_Set   pSet   = (fn_Set)(void *)GetProcAddress(hm, "SQLSetEnvAttr");
    fn_Get   pGet   = (fn_Get)(void *)GetProcAddress(hm, "SQLGetEnvAttr");
    CHECK(pAlloc && pFree && pSet && pGet, "odbc32 exports missing");
    if (!pAlloc || !pFree || !pSet || !pGet) { FreeLibrary(hm); return; }

    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc noacc");
    void *henv = NULL;
    CHECK(pAlloc(1, NULL, &henv) == 0 && henv != NULL, "SQLAllocHandle ENV");
    if (henv && noacc) {
        CHECK(pSet(henv, 200 /* SQL_ATTR_ODBC_VERSION */, (void *)(uintptr_t)3, 0) == 0, "SQLSetEnvAttr");
        unsigned long val = 0;
        long slen = -1;
        short rc = pGet(henv, 200, &val, sizeof(val), &slen);
        CHECK(rc == 0 && val == 3 && slen == -1,
              "ODBC SQLGetEnvAttr touched StringLength: rc=%d val=%lu slen=%ld", rc, val, slen);

        val = 0;
        rc = pGet(henv, 200, &val, sizeof(val), (long *)noacc);
        CHECK(rc == 0 && val == 3,
              "ODBC SQLGetEnvAttr probed noacc StringLength: rc=%d val=%lu", rc, val);

        rc = pGet(henv, 200, noacc, sizeof(val), &slen);
        CHECK(rc == -1, "ODBC SQLGetEnvAttr noacc Value expected -1 got %d", rc);
        pFree(1, henv);
    }
    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
    FreeLibrary(hm);
}

/* =========================================================================
 * 2. H18D-7: Schannel extract_alpn_list multi-entry, bounds, >4096
 * ========================================================================= */
static void put_le32(BYTE *p, uint32_t v) { memcpy(p, &v, 4); }
static void put_le16(BYTE *p, uint16_t v) { memcpy(p, &v, 2); }

static int run_alpn_handshake(CredHandle *ccred, CredHandle *scred,
                              BYTE *c_alpn, ULONG c_alpn_len,
                              BYTE *s_alpn, ULONG s_alpn_len,
                              MY_SEC_APP_PROTO *out_ap)
{
    static BYTE c_tok[16384], s_tok[16384];
    CtxtHandle cctx = { 0, 0 }, sctx = { 0, 0 };
    ULONG cattr = 0, sattr = 0;
    TimeStamp ttl;
    int have_c = 0, have_s = 0, c_done = 0, s_done = 0;
    ULONG c_out_len = 0, s_out_len = 0;

    for (int step = 0; step < 12 && (!c_done || !s_done); step++) {
        if (!c_done) {
            SecBuffer inb[2];
            SecBufferDesc ind = { SECBUFFER_VERSION, 0, inb };
            if (!have_c) {
                inb[0].cbBuffer = c_alpn_len;
                inb[0].BufferType = SECBUFFER_APPLICATION_PROTOCOLS;
                inb[0].pvBuffer = c_alpn;
                ind.cBuffers = 1;
            } else {
                inb[0].cbBuffer = s_out_len;
                inb[0].BufferType = SECBUFFER_TOKEN;
                inb[0].pvBuffer = s_tok;
                inb[1].cbBuffer = 0;
                inb[1].BufferType = SECBUFFER_EMPTY;
                inb[1].pvBuffer = NULL;
                ind.cBuffers = 2;
            }
            SecBuffer outb = { sizeof c_tok, SECBUFFER_TOKEN, c_tok };
            SecBufferDesc outd = { SECBUFFER_VERSION, 1, &outb };
            SECURITY_STATUS st = InitializeSecurityContextW(
                ccred, have_c ? &cctx : NULL, (WCHAR *)L"127.0.0.1",
                ISC_REQ_CONFIDENTIALITY | ISC_REQ_STREAM | ISC_REQ_MANUAL_CRED_VALIDATION,
                0, SECURITY_NATIVE_DREP, &ind, 0, &cctx, &outd, &cattr, &ttl);
            if (st != SEC_E_OK && st != SEC_I_CONTINUE_NEEDED) goto fail;
            have_c = 1;
            c_out_len = outb.cbBuffer;
            if (st == SEC_E_OK) c_done = 1;
        }
        if (!s_done && c_out_len > 0) {
            SecBuffer inb[3];
            SecBufferDesc ind = { SECBUFFER_VERSION, 0, inb };
            inb[0].cbBuffer = c_out_len;
            inb[0].BufferType = SECBUFFER_TOKEN;
            inb[0].pvBuffer = c_tok;
            if (!have_s) {
                inb[1].cbBuffer = s_alpn_len;
                inb[1].BufferType = SECBUFFER_APPLICATION_PROTOCOLS;
                inb[1].pvBuffer = s_alpn;
                inb[2].cbBuffer = 0;
                inb[2].BufferType = SECBUFFER_EMPTY;
                inb[2].pvBuffer = NULL;
                ind.cBuffers = 3;
            } else {
                inb[1].cbBuffer = 0;
                inb[1].BufferType = SECBUFFER_EMPTY;
                inb[1].pvBuffer = NULL;
                ind.cBuffers = 2;
            }
            SecBuffer outb = { sizeof s_tok, SECBUFFER_TOKEN, s_tok };
            SecBufferDesc outd = { SECBUFFER_VERSION, 1, &outb };
            SECURITY_STATUS st = AcceptSecurityContext(
                scred, have_s ? &sctx : NULL, &ind,
                ASC_REQ_CONFIDENTIALITY | ASC_REQ_STREAM,
                SECURITY_NATIVE_DREP, &sctx, &outd, &sattr, &ttl);
            if (st != SEC_E_OK && st != SEC_I_CONTINUE_NEEDED) goto fail;
            have_s = 1;
            s_out_len = outb.cbBuffer;
            c_out_len = 0;
            if (st == SEC_E_OK) s_done = 1;
        }
    }
    if (!c_done || !s_done) goto fail;
    memset(out_ap, 0, sizeof *out_ap);
    SECURITY_STATUS qst = QueryContextAttributesW(&cctx, SECPKG_ATTR_APPLICATION_PROTOCOL, out_ap);
    DeleteSecurityContext(&cctx);
    DeleteSecurityContext(&sctx);
    return qst == SEC_E_OK ? 1 : 0;
fail:
    if (have_c) DeleteSecurityContext(&cctx);
    if (have_s) DeleteSecurityContext(&sctx);
    return 0;
}

static void test_schannel_alpn(PCCERT_CONTEXT cert)
{
    SCHANNEL_CRED cc_cfg, sc_cfg;
    memset(&cc_cfg, 0, sizeof cc_cfg);
    cc_cfg.dwVersion = SCHANNEL_CRED_VERSION;
    cc_cfg.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
    cc_cfg.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS;

    memset(&sc_cfg, 0, sizeof sc_cfg);
    sc_cfg.dwVersion = SCHANNEL_CRED_VERSION;
    sc_cfg.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
    sc_cfg.cCreds = 1;
    sc_cfg.paCred = &cert;

    CredHandle ccred = { 0, 0 }, scred = { 0, 0 };
    TimeStamp ttl;
    CHECK(AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &cc_cfg, NULL, NULL, &ccred, &ttl) == SEC_E_OK,
          "AcquireCredentialsHandleW client");
    CHECK(AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &sc_cfg, NULL, NULL, &scred, &ttl) == SEC_E_OK,
          "AcquireCredentialsHandleW server");

    /* 2a. Multi-entry SEC_APPLICATION_PROTOCOLS: entry 0 = NPN(1), entry 1 = ALPN(2) "h2" */
    {
        BYTE buf[64];
        memset(buf, 0, sizeof buf);
        /* Entry 0 at off=4: ext=1 (NPN), list_len=7, "\x06spdy/3" -> 13 bytes (4..17)
         * Entry 1 at off=17: ext=2 (ALPN), list_len=3, "\x02h2" -> 9 bytes (17..26)
         * ProtocolListsSize = 13 + 9 = 22; total buffer = 26 bytes */
        put_le32(buf + 0, 22);
        put_le32(buf + 4, 1); /* NPN */
        put_le16(buf + 8, 7);
        buf[10] = 6; memcpy(buf + 11, "spdy/3", 6);
        put_le32(buf + 17, 2); /* ALPN */
        put_le16(buf + 21, 3);
        buf[23] = 2; memcpy(buf + 24, "h2", 2);

        MY_SEC_APP_PROTO ap;
        int ok = run_alpn_handshake(&ccred, &scred, buf, 26, buf, 26, &ap);
        CHECK(ok && ap.ProtoNegoStatus == 1 && ap.ProtoNegoExt == 2 &&
              ap.ProtocolIdSize == 2 && memcmp(ap.ProtocolId, "h2", 2) == 0,
              "H18D-7 multi-entry ALPN failed: ok=%d st=%lu ext=%lu sz=%u",
              ok, (unsigned long)ap.ProtoNegoStatus, (unsigned long)ap.ProtoNegoExt, (unsigned)ap.ProtocolIdSize);
    }

    /* 2b. >4096-byte SEC_APPLICATION_PROTOCOLS (5000-byte entry 0 NPN + entry 1 ALPN "h2") */
    {
        ULONG npn_list_len = 5000;
        ULONG total_lists = (6u + npn_list_len) + (6u + 3u);
        ULONG total_cb = 4u + total_lists;
        BYTE *big = (BYTE *)calloc(1, total_cb);
        CHECK(big != NULL, "calloc big alpn");
        if (big) {
            put_le32(big + 0, total_lists);
            put_le32(big + 4, 1);
            put_le16(big + 8, (uint16_t)npn_list_len);
            ULONG off = 10u + npn_list_len;
            put_le32(big + off, 2);
            put_le16(big + off + 4, 3);
            big[off + 6] = 2; big[off + 7] = 'h'; big[off + 8] = '2';

            MY_SEC_APP_PROTO ap;
            int ok = run_alpn_handshake(&ccred, &scred, big, total_cb, big, total_cb, &ap);
            CHECK(ok && ap.ProtoNegoStatus == 1 && ap.ProtoNegoExt == 2 &&
                  ap.ProtocolIdSize == 2 && memcmp(ap.ProtocolId, "h2", 2) == 0,
                  "H18D-7 >4096-byte ALPN failed: ok=%d st=%lu ext=%lu sz=%u",
                  ok, (unsigned long)ap.ProtoNegoStatus, (unsigned long)ap.ProtoNegoExt, (unsigned)ap.ProtocolIdSize);
            free(big);
        }
    }

    /* 2c. ext_len == cbBuffer (4 bytes past end of cbBuffer!) right against PAGE_NOACCESS -> rejected cleanly */
    {
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pages != NULL, "VirtualAlloc alpn guard");
        if (pages) {
            DWORD oldp = 0;
            VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
            BYTE *tail = pages + 4096 - 16;
            put_le32(tail + 0, 16); /* bogus: 4 + 16 = 20 > cbBuffer(16)! */
            put_le32(tail + 4, 2);
            put_le16(tail + 8, 3);
            tail[10] = 2; tail[11] = 'h'; tail[12] = '2';

            BYTE good[13];
            put_le32(good + 0, 9);
            put_le32(good + 4, 2);
            put_le16(good + 8, 3);
            good[10] = 2; good[11] = 'h'; good[12] = '2';

            MY_SEC_APP_PROTO ap;
            int ok = run_alpn_handshake(&ccred, &scred, tail, 16, good, 13, &ap);
            CHECK(ok && ap.ProtoNegoStatus != 1,
                  "H18D-7 ext_len > cbBuffer-4 should not negotiate ALPN: ok=%d st=%lu",
                  ok, (unsigned long)ap.ProtoNegoStatus);
            VirtualFree(pages, 0, MEM_RELEASE);
        }
    }

    FreeCredentialsHandle(&ccred);
    FreeCredentialsHandle(&scred);
}

/* =========================================================================
 * 3. H18D-12: WinHTTP HTTP/2 option 133 / 134 + H18D-10 4200 resp headers
 * ========================================================================= */
struct h2_srv_ctx {
    SOCKET ls;
    PCCERT_CONTEXT cert;
    volatile LONG stop;
    volatile LONG send_302;
};

static int tls_send_plain(SOCKET cl, CtxtHandle *sctx, SecPkgContext_StreamSizes *ss, const BYTE *data, DWORD len)
{
    BYTE *buf = (BYTE *)malloc(ss->cbHeader + len + ss->cbTrailer);
    if (!buf) return 0;
    memcpy(buf + ss->cbHeader, data, len);
    SecBuffer sb[4] = {
        { ss->cbHeader, SECBUFFER_STREAM_HEADER, buf },
        { len, SECBUFFER_DATA, buf + ss->cbHeader },
        { ss->cbTrailer, SECBUFFER_STREAM_TRAILER, buf + ss->cbHeader + len },
        { 0, SECBUFFER_EMPTY, NULL }
    };
    SecBufferDesc sbd = { SECBUFFER_VERSION, 4, sb };
    SECURITY_STATUS st = EncryptMessage(sctx, 0, &sbd, 0);
    int ok = (st == SEC_E_OK) && send_all_sock(cl, buf, sb[0].cbBuffer + sb[1].cbBuffer + sb[2].cbBuffer);
    free(buf);
    return ok;
}

static DWORD WINAPI h2_srv_thread(void *arg)
{
    struct h2_srv_ctx *c = (struct h2_srv_ctx *)arg;
    SCHANNEL_CRED sc_cfg;
    memset(&sc_cfg, 0, sizeof sc_cfg);
    sc_cfg.dwVersion = SCHANNEL_CRED_VERSION;
    sc_cfg.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
    sc_cfg.cCreds = 1;
    sc_cfg.paCred = &c->cert;
    CredHandle scred = { 0, 0 };
    TimeStamp ttl;
    if (AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &sc_cfg, NULL, NULL, &scred, &ttl) != SEC_E_OK)
        return 1;

    /* Server offers ALPN ["h2", "http/1.1"] */
    BYTE alpn[22];
    put_le32(alpn + 0, 18);
    put_le32(alpn + 4, 2);
    put_le16(alpn + 8, 12);
    alpn[10] = 2; memcpy(alpn + 11, "h2", 2);
    alpn[13] = 8; memcpy(alpn + 14, "http/1.1", 8);

    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(c->ls, &rfds);
        struct timeval tv = { 0, 50000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        SOCKET cl = accept(c->ls, NULL, NULL);
        if (cl == INVALID_SOCKET) continue;
        DWORD rto = 3000;
        setsockopt(cl, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof rto);

        CtxtHandle sctx = { 0, 0 };
        int have_s = 0, done = 0;
        BYTE wire[16384], out_tok[16384], plain[16384];
        DWORD wlen = 0, plen = 0;

        while (!done && wlen < sizeof wire) {
            int r = recv(cl, (char *)wire + wlen, (int)(sizeof wire - wlen), 0);
            if (r <= 0) break;
            wlen += (DWORD)r;
            for (;;) {
                SecBuffer inb[3] = {
                    { wlen, SECBUFFER_TOKEN, wire },
                    { 0, SECBUFFER_EMPTY, NULL },
                    { 0, SECBUFFER_EMPTY, NULL }
                };
                SecBufferDesc ind = { SECBUFFER_VERSION, 2, inb };
                if (!have_s) {
                    inb[1].cbBuffer = sizeof alpn;
                    inb[1].BufferType = SECBUFFER_APPLICATION_PROTOCOLS;
                    inb[1].pvBuffer = alpn;
                    ind.cBuffers = 3;
                }
                SecBuffer outb = { sizeof out_tok, SECBUFFER_TOKEN, out_tok };
                SecBufferDesc outd = { SECBUFFER_VERSION, 1, &outb };
                ULONG sattr = 0;
                SECURITY_STATUS st = AcceptSecurityContext(
                    &scred, have_s ? &sctx : NULL, &ind,
                    ASC_REQ_CONFIDENTIALITY | ASC_REQ_STREAM,
                    SECURITY_NATIVE_DREP, &sctx, &outd, &sattr, &ttl);
                if (st == SEC_E_INCOMPLETE_MESSAGE) break;
                if (st != SEC_E_OK && st != SEC_I_CONTINUE_NEEDED) { wlen = 0; goto close_cl; }
                have_s = 1;
                if (outb.cbBuffer > 0 && !send_all_sock(cl, out_tok, outb.cbBuffer)) goto close_cl;
                DWORD extra = 0;
                for (ULONG i = 0; i < ind.cBuffers; i++)
                    if (inb[i].BufferType == SECBUFFER_EXTRA) extra = inb[i].cbBuffer;
                if (extra && extra < wlen) { memmove(wire, wire + (wlen - extra), extra); wlen = extra; }
                else wlen = 0;
                if (st == SEC_E_OK) { done = 1; break; }
                if (!wlen) break;
            }
        }
        if (!done) goto close_cl;

        MY_SEC_APP_PROTO ap;
        memset(&ap, 0, sizeof ap);
        QueryContextAttributesW(&sctx, SECPKG_ATTR_APPLICATION_PROTOCOL, &ap);
        int is_h2 = (ap.ProtoNegoStatus == 1 && ap.ProtocolIdSize == 2 && memcmp(ap.ProtocolId, "h2", 2) == 0);
        SecPkgContext_StreamSizes ss;
        if (QueryContextAttributesW(&sctx, SECPKG_ATTR_STREAM_SIZES, &ss) != SEC_E_OK) goto close_cl;

        if (is_h2) {
            /* Send empty server SETTINGS frame immediately */
            BYTE srv_settings[9] = { 0,0,0, 4, 0, 0,0,0,0 };
            tls_send_plain(cl, &sctx, &ss, srv_settings, 9);
        }

        int replied = 0;
        for (int tries = 0; tries < 20 && !replied; tries++) {
            if (wlen == 0) {
                int r = recv(cl, (char *)wire, sizeof wire, 0);
                if (r <= 0) break;
                wlen = (DWORD)r;
            }
            while (wlen > 0) {
                SecBuffer db[4] = {
                    { wlen, SECBUFFER_DATA, wire },
                    { 0, SECBUFFER_EMPTY, NULL },
                    { 0, SECBUFFER_EMPTY, NULL },
                    { 0, SECBUFFER_EMPTY, NULL }
                };
                SecBufferDesc dbd = { SECBUFFER_VERSION, 4, db };
                SECURITY_STATUS st = DecryptMessage(&sctx, &dbd, 0, NULL);
                if (st == SEC_E_INCOMPLETE_MESSAGE) {
                    int r = recv(cl, (char *)wire + wlen, (int)(sizeof wire - wlen), 0);
                    if (r <= 0) goto close_cl;
                    wlen += (DWORD)r;
                    continue;
                }
                if (st != SEC_E_OK) goto close_cl;
                DWORD extra = 0;
                for (int i = 0; i < 4; i++) {
                    if (db[i].BufferType == SECBUFFER_DATA && db[i].cbBuffer > 0) {
                        DWORD take = db[i].cbBuffer;
                        if (plen + take > sizeof plain) take = sizeof plain - plen;
                        memcpy(plain + plen, db[i].pvBuffer, take);
                        plen += take;
                    } else if (db[i].BufferType == SECBUFFER_EXTRA) {
                        extra = db[i].cbBuffer;
                    }
                }
                if (extra && extra < wlen) { memmove(wire, wire + (wlen - extra), extra); wlen = extra; }
                else wlen = 0;
            }
            if (is_h2) {
                /* Wait for 24-byte client preface + a HEADERS frame (type=1) */
                if (plen >= 24 && memcmp(plain, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24) == 0) {
                    DWORD off = 24;
                    while (off + 9 <= plen) {
                        uint32_t flen = ((uint32_t)plain[off] << 16) | ((uint32_t)plain[off + 1] << 8) | plain[off + 2];
                        BYTE ftype = plain[off + 3];
                        BYTE fflags = plain[off + 4];
                        uint32_t sid = (((uint32_t)plain[off + 5] & 0x7Fu) << 24) | ((uint32_t)plain[off + 6] << 16) |
                                       ((uint32_t)plain[off + 7] << 8) | plain[off + 8];
                        if (off + 9 + flen > plen) break;
                        if (ftype == 4 && !(fflags & 1)) {
                            BYTE ack[9] = { 0,0,0, 4, 1, 0,0,0,0 };
                            tls_send_plain(cl, &sctx, &ss, ack, 9);
                        } else if (ftype == 1 && sid != 0) {
                            if (InterlockedCompareExchange(&c->send_302, 0, 0)) {
                                /* HEADERS (:status: 302 + location: http://127.0.0.1/downgrade, END_HEADERS|END_STREAM) */
                                const char *loc = "http://127.0.0.1/downgrade";
                                BYTE hblk[64];
                                DWORD hblen = 0;
                                hblk[hblen++] = 0x08; hblk[hblen++] = 3; memcpy(hblk + hblen, "302", 3); hblen += 3;
                                hblk[hblen++] = 0x0f; hblk[hblen++] = 31; /* static table 46 = location */
                                hblk[hblen++] = (BYTE)strlen(loc);
                                memcpy(hblk + hblen, loc, strlen(loc)); hblen += (DWORD)strlen(loc);
                                BYTE frame[9 + 64];
                                frame[0] = 0; frame[1] = 0; frame[2] = (BYTE)hblen;
                                frame[3] = 1; frame[4] = 0x05; /* END_HEADERS | END_STREAM */
                                frame[5] = (BYTE)(sid >> 24); frame[6] = (BYTE)(sid >> 16);
                                frame[7] = (BYTE)(sid >> 8);  frame[8] = (BYTE)sid;
                                memcpy(frame + 9, hblk, hblen);
                                tls_send_plain(cl, &sctx, &ss, frame, 9 + hblen);
                            } else {
                                /* HEADERS (:status: 200 -> 0x88) + DATA ("h2ok", END_STREAM) */
                                BYTE resp[23] = {
                                    0,0,1, 1, 0x04, (BYTE)(sid >> 24), (BYTE)(sid >> 16), (BYTE)(sid >> 8), (BYTE)sid,
                                    0x88,
                                    0,0,4, 0, 0x01, (BYTE)(sid >> 24), (BYTE)(sid >> 16), (BYTE)(sid >> 8), (BYTE)sid,
                                    'h','2','o','k'
                                };
                                tls_send_plain(cl, &sctx, &ss, resp, sizeof resp);
                            }
                            replied = 1;
                            break;
                        }
                        off += 9 + flen;
                    }
                }
            } else {
                if (plen >= 4 && memcmp(plain + plen - 4, "\r\n\r\n", 4) == 0) {
                    const char *r11 = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nh1ok";
                    tls_send_plain(cl, &sctx, &ss, (const BYTE *)r11, (DWORD)strlen(r11));
                    replied = 1;
                }
            }
        }
        if (replied) {
            shutdown(cl, SD_SEND);
            DWORD drain_to = 500;
            setsockopt(cl, SOL_SOCKET, SO_RCVTIMEO, (const char *)&drain_to, sizeof drain_to);
            while (recv(cl, (char *)wire, sizeof wire, 0) > 0) {}
        }
close_cl:
        if (have_s) DeleteSecurityContext(&sctx);
        closesocket(cl);
    }
    FreeCredentialsHandle(&scred);
    return 0;
}

struct many_hdr_ctx { SOCKET ls; volatile LONG stop; };
static DWORD WINAPI many_hdr_srv(void *arg)
{
    struct many_hdr_ctx *c = (struct many_hdr_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        fd_set rfds; FD_ZERO(&rfds); FD_SET(c->ls, &rfds);
        struct timeval tv = { 0, 50000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        SOCKET cl = accept(c->ls, NULL, NULL);
        if (cl == INVALID_SOCKET) continue;
        char req[1024];
        int r = recv(cl, req, sizeof req - 1, 0);
        if (r > 0) {
            req[r] = 0;
            if (strstr(req, "GET /spoof ")) {
                const char *sp = "HTTP/2.0 200 OK\r\nContent-Length: 5\r\n\r\nspoof";
                send_all_sock(cl, sp, strlen(sp));
            } else {
                const char *head = "HTTP/1.1 200 OK\r\n";
                send_all_sock(cl, head, strlen(head));
                char chunk[500];
                for (int i = 0; i < 100; i++) memcpy(chunk + i * 5, "X:1\r\n", 5);
                for (int j = 0; j < 42; j++) send_all_sock(cl, chunk, sizeof chunk);
                const char *tail = "Content-Length: 2\r\n\r\nok";
                send_all_sock(cl, tail, strlen(tail));
            }
        }
        closesocket(cl);
    }
    return 0;
}

static void test_winhttp_h2_and_caps(PCCERT_CONTEXT cert)
{
    HMODULE wh = LoadLibraryA("winhttp.dll");
    CHECK(wh != NULL, "LoadLibraryA(winhttp.dll)");
    if (!wh) return;

    typedef void *(WINAPI *fn_Open)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
    typedef void *(WINAPI *fn_Conn)(void *, LPCWSTR, WORD, DWORD);
    typedef void *(WINAPI *fn_Req)(void *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
    typedef BOOL  (WINAPI *fn_AddH)(void *, LPCWSTR, DWORD, DWORD);
    typedef DWORD (WINAPI *fn_AddEx)(void *, DWORD, ULONGLONG, ULONGLONG, DWORD, const MY_WH_EXT_HEADER *);
    typedef BOOL  (WINAPI *fn_SetOpt)(void *, DWORD, void *, DWORD);
    typedef BOOL  (WINAPI *fn_QOpt)(void *, DWORD, void *, DWORD *);
    typedef BOOL  (WINAPI *fn_Send)(void *, LPCWSTR, DWORD, void *, DWORD, DWORD, DWORD_PTR);
    typedef BOOL  (WINAPI *fn_Recv)(void *, void *);
    typedef BOOL  (WINAPI *fn_Read)(void *, void *, DWORD, DWORD *);
    typedef BOOL  (WINAPI *fn_QHdr)(void *, DWORD, LPCWSTR, void *, DWORD *, DWORD *);
    typedef BOOL  (WINAPI *fn_Close)(void *);
    typedef BOOL  (WINAPI *fn_CreateUrl)(MY_WH_URL_COMPONENTSW *, DWORD, LPWSTR, DWORD *);

    fn_Open pOpen = (fn_Open)(void *)GetProcAddress(wh, "WinHttpOpen");
    fn_Conn pConn = (fn_Conn)(void *)GetProcAddress(wh, "WinHttpConnect");
    fn_Req  pReq  = (fn_Req)(void *)GetProcAddress(wh, "WinHttpOpenRequest");
    fn_AddH pAddH = (fn_AddH)(void *)GetProcAddress(wh, "WinHttpAddRequestHeaders");
    fn_AddEx pAddEx = (fn_AddEx)(void *)GetProcAddress(wh, "WinHttpAddRequestHeadersEx");
    fn_SetOpt pSetOpt = (fn_SetOpt)(void *)GetProcAddress(wh, "WinHttpSetOption");
    fn_QOpt pQOpt = (fn_QOpt)(void *)GetProcAddress(wh, "WinHttpQueryOption");
    fn_Send pSend = (fn_Send)(void *)GetProcAddress(wh, "WinHttpSendRequest");
    fn_Recv pRecv = (fn_Recv)(void *)GetProcAddress(wh, "WinHttpReceiveResponse");
    fn_Read pRead = (fn_Read)(void *)GetProcAddress(wh, "WinHttpReadData");
    fn_QHdr pQHdr = (fn_QHdr)(void *)GetProcAddress(wh, "WinHttpQueryHeaders");
    fn_Close pClose = (fn_Close)(void *)GetProcAddress(wh, "WinHttpCloseHandle");
    fn_CreateUrl pCreateUrl = (fn_CreateUrl)(void *)GetProcAddress(wh, "WinHttpCreateUrl");

    /* 3a. H18D-12: HTTP/2 over loopback TLS with option 133 -> option 134 == 1 */
    unsigned short h2port = 0;
    SOCKET h2ls = listen_loopback(&h2port);
    CHECK(h2ls != INVALID_SOCKET, "listen_loopback h2");
    if (h2ls != INVALID_SOCKET) {
        struct h2_srv_ctx h2ctx = { h2ls, cert, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, h2_srv_thread, &h2ctx, 0, NULL);

        void *ses = pOpen(L"p135/1.0", 1 /* NO_PROXY */, NULL, NULL, 0);
        DWORD proto = WINHTTP_PROTOCOL_FLAG_HTTP2;
        CHECK(pSetOpt(ses, WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL, &proto, sizeof proto),
              "H18D-12 WinHttpSetOption(133, HTTP2) gle=%lu", GetLastError());
        void *con = pConn(ses, L"127.0.0.1", h2port, 0);
        void *rq = pReq(con, L"GET", L"/h2", NULL, NULL, NULL, 0x00800000u /* WINHTTP_FLAG_SECURE */);
        DWORD sfl = 0x3300u; /* IGNORE_UNKNOWN_CA | DATE | CN | WRONG_USAGE */
        pSetOpt(rq, 31 /* SECURITY_FLAGS */, &sfl, sizeof sfl);
        BOOL ok = pSend(rq, NULL, 0, NULL, 0, 0, 0) && pRecv(rq, NULL);
        CHECK(ok, "H18D-12 HTTP/2 request failed gle=%lu", GetLastError());
        if (ok) {
            DWORD used = 99, ulen = sizeof used;
            CHECK(pQOpt(rq, WINHTTP_OPTION_HTTP_PROTOCOL_USED, &used, &ulen) && used == WINHTTP_PROTOCOL_FLAG_HTTP2,
                  "H18D-12 option 134 expected 1 (HTTP2) got %lu gle=%lu", (unsigned long)used, GetLastError());
            WCHAR ver[32] = {0}; DWORD vlen = sizeof ver;
            CHECK(pQHdr(rq, 18 /* WINHTTP_QUERY_VERSION */, NULL, ver, &vlen, NULL) && wcscmp(ver, L"HTTP/2.0") == 0,
                  "H18D-12 version expected HTTP/2.0 got '%ls'", ver);
            char body[16] = {0}; DWORD got = 0;
            CHECK(pRead(rq, body, sizeof body - 1, &got) && got == 4 && memcmp(body, "h2ok", 4) == 0,
                  "H18D-12 body mismatch got=%lu '%s'", (unsigned long)got, body);
        }
        pClose(rq);
        pClose(con);
        pClose(ses);

        /* R1 #1b: HTTP/2 refused HTTPS->HTTP 302 redirect (refused_is_answer) still publishes option 134 == 1 */
        InterlockedExchange(&h2ctx.send_302, 1);
        ses = pOpen(L"p135/1.0", 1, NULL, NULL, 0);
        pSetOpt(ses, WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL, &proto, sizeof proto);
        con = pConn(ses, L"127.0.0.1", h2port, 0);
        rq = pReq(con, L"GET", L"/h2redir", NULL, NULL, NULL, 0x00800000u);
        pSetOpt(rq, 31, &sfl, sizeof sfl);
        ok = pSend(rq, NULL, 0, NULL, 0, 0, 0) && pRecv(rq, NULL);
        CHECK(ok, "R1 #1b HTTP/2 refused 302 failed gle=%lu", GetLastError());
        if (ok) {
            DWORD used = 99, ulen = sizeof used;
            CHECK(pQOpt(rq, WINHTTP_OPTION_HTTP_PROTOCOL_USED, &used, &ulen) && used == WINHTTP_PROTOCOL_FLAG_HTTP2,
                  "R1 #1b HTTP/2 refused 302 option 134 expected 1 got %lu", (unsigned long)used);
        }
        InterlockedExchange(&h2ctx.send_302, 0);
        pClose(rq);
        pClose(con);
        pClose(ses);

        /* Default session without option 133 -> stays HTTP/1.1, option 134 == 0 */
        ses = pOpen(L"p135/1.0", 1, NULL, NULL, 0);
        con = pConn(ses, L"127.0.0.1", h2port, 0);
        rq = pReq(con, L"GET", L"/h1", NULL, NULL, NULL, 0x00800000u);
        pSetOpt(rq, 31, &sfl, sizeof sfl);
        ok = pSend(rq, NULL, 0, NULL, 0, 0, 0) && pRecv(rq, NULL);
        CHECK(ok, "H18D-12 HTTP/1.1 default request failed gle=%lu", GetLastError());
        if (ok) {
            DWORD used = 99, ulen = sizeof used;
            CHECK(pQOpt(rq, WINHTTP_OPTION_HTTP_PROTOCOL_USED, &used, &ulen) && used == 0,
                  "H18D-12 HTTP/1.1 option 134 expected 0 got %lu", (unsigned long)used);
            char body[16] = {0}; DWORD got = 0;
            CHECK(pRead(rq, body, sizeof body - 1, &got) && got == 4 && memcmp(body, "h1ok", 4) == 0,
                  "H18D-12 HTTP/1.1 body mismatch got=%lu '%s'", (unsigned long)got, body);
        }
        pClose(rq);
        pClose(con);
        pClose(ses);

        InterlockedExchange(&h2ctx.stop, 1);
        closesocket(h2ls);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }

    /* 3b. H18D-10 (http.cpp): 4200 normal response headers (<64 KiB max_resp_hdr) succeed */
    unsigned short mport = 0;
    SOCKET mls = listen_loopback(&mport);
    if (mls != INVALID_SOCKET) {
        struct many_hdr_ctx mctx = { mls, 0 };
        HANDLE th = CreateThread(NULL, 0, many_hdr_srv, &mctx, 0, NULL);
        void *ses = pOpen(L"p135/1.0", 1, NULL, NULL, 0);
        void *con = pConn(ses, L"127.0.0.1", mport, 0);
        void *rq = pReq(con, L"GET", L"/many", NULL, NULL, NULL, 0);
        BOOL ok = pSend(rq, NULL, 0, NULL, 0, 0, 0) && pRecv(rq, NULL);
        CHECK(ok, "H18D-10 4200 response headers failed gle=%lu", GetLastError());
        pClose(rq);

        /* R1 #1c: HTTP/1.1 peer spoofing "HTTP/2.0 200 OK" with option 133 off must NOT report HTTP/2 */
        rq = pReq(con, L"GET", L"/spoof", NULL, NULL, NULL, 0);
        ok = pSend(rq, NULL, 0, NULL, 0, 0, 0) && pRecv(rq, NULL);
        CHECK(ok, "R1 #1c spoof request failed gle=%lu", GetLastError());
        if (ok) {
            DWORD used = 99, ulen = sizeof used;
            CHECK(pQOpt(rq, WINHTTP_OPTION_HTTP_PROTOCOL_USED, &used, &ulen) && used == 0,
                  "R1 #1c spoofed HTTP/2.0 status line reported option 134=%lu (expected 0)", (unsigned long)used);
        }
        pClose(rq); pClose(con); pClose(ses);
        InterlockedExchange(&mctx.stop, 1);
        closesocket(mls);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }

    /* 3c. H18D-10 (winhttp.cpp): WinHttpAddRequestHeadersEx 70000 headers + 17 MiB AddRequestHeaders + 17 MiB CreateUrl */
    {
        void *ses = pOpen(L"p135/1.0", 1, NULL, NULL, 0);
        void *con = pConn(ses, L"127.0.0.1", 80, 0);
        void *rq = pReq(con, L"GET", L"/", NULL, NULL, NULL, 0);
        DWORD cnt = 70000u;
        MY_WH_EXT_HEADER *arr = (MY_WH_EXT_HEADER *)calloc(cnt, sizeof *arr);
        if (arr && rq) {
            for (DWORD i = 0; i < cnt; i++) { arr[i].name = "X-A"; arr[i].value = "1"; }
            DWORD r = pAddEx(rq, 0x20000000u, 0, 0, cnt, arr);
            CHECK(r == 0, "H18D-10 WinHttpAddRequestHeadersEx 70000 failed r=%lu", (unsigned long)r);
            free(arr);
        }
        /* 17 MiB header via WinHttpAddRequestHeaders */
        DWORD big_chars = (17u << 20);
        WCHAR *big_w = (WCHAR *)malloc((big_chars + 16) * sizeof(WCHAR));
        if (big_w && rq) {
            memcpy(big_w, L"X-Big: ", 7 * sizeof(WCHAR));
            for (DWORD i = 7; i < big_chars; i++) big_w[i] = L'a';
            big_w[big_chars] = 0;
            CHECK(pAddH(rq, big_w, big_chars, 0x20000000u),
                  "H18D-10 WinHttpAddRequestHeaders 17M chars failed gle=%lu", GetLastError());

            /* 17 MiB path component in WinHttpCreateUrl (size query) */
            big_w[0] = L'/';
            MY_WH_URL_COMPONENTSW uc;
            memset(&uc, 0, sizeof uc);
            uc.dwStructSize = sizeof uc;
            uc.nScheme = 1;
            uc.lpszHostName = (LPWSTR)L"example.com";
            uc.dwHostNameLength = 11;
            uc.nPort = 80;
            uc.lpszUrlPath = big_w;
            uc.dwUrlPathLength = big_chars;
            DWORD need = 0;
            SetLastError(0);
            BOOL cu = pCreateUrl(&uc, 0, NULL, &need);
            CHECK(!cu && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > big_chars,
                  "H18D-10 WinHttpCreateUrl 17M path failed: ok=%d gle=%lu need=%lu",
                  cu, GetLastError(), (unsigned long)need);
            free(big_w);
        }
        if (rq) pClose(rq);
        if (con) pClose(con);
        if (ses) pClose(ses);
    }
    FreeLibrary(wh);
}

/* =========================================================================
 * 4. H18D-10 + H18D-11: WinINet caps & >=300s / INFINITE timeouts
 * ========================================================================= */
struct ftp_srv_ctx { SOCKET ls; volatile LONG stop; };

static DWORD WINAPI ftp_srv_thread(void *arg)
{
    struct ftp_srv_ctx *c = (struct ftp_srv_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        fd_set rfds; FD_ZERO(&rfds); FD_SET(c->ls, &rfds);
        struct timeval tv = { 0, 50000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        SOCKET cl = accept(c->ls, NULL, NULL);
        if (cl == INVALID_SOCKET) continue;
        send_all_sock(cl, "220 p135-ftp\r\n", 14);
        SOCKET dls = INVALID_SOCKET;
        char line[512];
        for (;;) {
            int r = recv(cl, line, sizeof line - 1, 0);
            if (r <= 0) break;
            line[r] = 0;
            if (!strncmp(line, "USER", 4)) send_all_sock(cl, "331 ok\r\n", 8);
            else if (!strncmp(line, "PASS", 4)) send_all_sock(cl, "230 ok\r\n", 8);
            else if (!strncmp(line, "TYPE", 4)) send_all_sock(cl, "200 ok\r\n", 8);
            else if (!strncmp(line, "PWD", 3)) send_all_sock(cl, "257 \"/\"\r\n", 9);
            else if (!strncmp(line, "PASV", 4)) {
                if (dls != INVALID_SOCKET) closesocket(dls);
                unsigned short dp = 0;
                dls = listen_loopback(&dp);
                char pb[64];
                snprintf(pb, sizeof pb, "227 Entering Passive Mode (127,0,0,1,%u,%u)\r\n", dp >> 8, dp & 255);
                send_all_sock(cl, pb, strlen(pb));
            } else if (!strncmp(line, "LIST", 4)) {
                send_all_sock(cl, "150 list\r\n", 10);
                SOCKET dcl = (dls != INVALID_SOCKET) ? accept(dls, NULL, NULL) : INVALID_SOCKET;
                if (dcl != INVALID_SOCKET) {
                    /* Send > 8 MiB (~8.6 MiB): 38000 lines * ~235 bytes + final sentinel entry */
                    char blk[240 * 64];
                    char one[240];
                    int ol = snprintf(one, sizeof one,
                        "-rw-r--r-- 1 u g 100 Jan 01 00:00 "
                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.txt\r\n");
                    for (int k = 0; k < 64; k++) memcpy(blk + k * ol, one, (size_t)ol);
                    for (int b = 0; b < 600; b++) {
                        if (!send_all_sock(dcl, blk, (size_t)(ol * 64))) break;
                    }
                    const char *tail = "-rw-r--r-- 1 u g 42 Jan 01 00:00 z_last_9mib.bin\r\n";
                    send_all_sock(dcl, tail, strlen(tail));
                    closesocket(dcl);
                }
                send_all_sock(cl, "226 done\r\n", 10);
            } else if (!strncmp(line, "QUIT", 4)) {
                send_all_sock(cl, "221 bye\r\n", 9);
                break;
            } else {
                send_all_sock(cl, "200 ok\r\n", 8);
            }
        }
        if (dls != INVALID_SOCKET) closesocket(dls);
        closesocket(cl);
    }
    return 0;
}

static DWORD WINAPI gopher_srv_thread(void *arg)
{
    struct ftp_srv_ctx *c = (struct ftp_srv_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        fd_set rfds; FD_ZERO(&rfds); FD_SET(c->ls, &rfds);
        struct timeval tv = { 0, 50000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        SOCKET cl = accept(c->ls, NULL, NULL);
        if (cl == INVALID_SOCKET) continue;
        char req[256];
        recv(cl, req, sizeof req - 1, 0);
        /* Send > 8 MiB (~8.6 MiB) Gopher menu + final sentinel item */
        char one[920];
        one[0] = '0';
        memset(one + 1, 'd', 400);
        one[401] = '\t';
        one[402] = '/';
        memset(one + 403, 's', 400);
        int ol = 803 + snprintf(one + 803, sizeof one - 803, "\t127.0.0.1\t70\r\n");
        for (int i = 0; i < 11000; i++) {
            if (!send_all_sock(cl, one, (size_t)ol)) break;
        }
        const char *tail = "0z_last_gopher_9mib\t/sentinel\t127.0.0.1\t70\r\n.\r\n";
        send_all_sock(cl, tail, strlen(tail));
        closesocket(cl);
    }
    return 0;
}

static void test_wininet_caps_and_timeouts(void)
{
    HMODULE wi = GetModuleHandleA("wininet.dll");
    if (!wi) wi = LoadLibraryA("wininet.dll");
    typedef DWORD (WINAPI *fn_CheckExist)(const WCHAR **, DWORD, BOOL *);
    fn_CheckExist pCheckExist = wi ? (fn_CheckExist)(void *)GetProcAddress(wi, "UrlCacheCheckEntriesExist") : NULL;

    /* 4a. H18D-10: PER_CONNECTION_OPTION with 4097 options succeeds */
    HINTERNET ses = InternetOpenA("p135-inet", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    CHECK(ses != NULL, "InternetOpenA");
    if (ses) {
        const DWORD cnt = 4097;
        INTERNET_PER_CONN_OPTIONA *opts = (INTERNET_PER_CONN_OPTIONA *)calloc(cnt, sizeof *opts);
        if (opts) {
            for (DWORD i = 0; i < cnt; i++) opts[i].dwOption = INTERNET_PER_CONN_FLAGS;
            INTERNET_PER_CONN_OPTION_LISTA list;
            memset(&list, 0, sizeof list);
            list.dwSize = sizeof list;
            list.dwOptionCount = cnt;
            list.pOptions = opts;
            DWORD sz = sizeof list;
            BOOL ok = InternetQueryOptionA(ses, INTERNET_OPTION_PER_CONNECTION_OPTION, &list, &sz);
            CHECK(ok && opts[cnt - 1].Value.dwValue == PROXY_TYPE_DIRECT,
                  "H18D-10 PER_CONNECTION_OPTION 4097 failed ok=%d gle=%lu", ok, GetLastError());
            free(opts);
        }
    }

    /* 4b. H18D-10: UrlCacheCheckEntriesExist with 70000 entries succeeds */
    if (pCheckExist) {
        const DWORD cnt = 70000;
        const WCHAR **urls = (const WCHAR **)malloc(cnt * sizeof(WCHAR *));
        BOOL *exist = (BOOL *)malloc(cnt * sizeof(BOOL));
        if (urls && exist) {
            for (DWORD i = 0; i < cnt; i++) urls[i] = L"http://nonexistent-p135.invalid/x";
            DWORD r = pCheckExist(urls, cnt, exist);
            CHECK(r == 0 && exist[0] == FALSE && exist[cnt - 1] == FALSE,
                  "H18D-10 UrlCacheCheckEntriesExist 70000 failed r=%lu", (unsigned long)r);
        }
        free(urls);
        free(exist);
    }

    /* 4c. H18D-10: InternetCreateUrlA with 17 MiB path component succeeds (size query) */
    {
        DWORD big_n = (17u << 20);
        char *big_a = (char *)malloc(big_n + 1);
        if (big_a) {
            big_a[0] = '/';
            memset(big_a + 1, 'p', big_n - 1);
            big_a[big_n] = 0;
            URL_COMPONENTSA uc;
            memset(&uc, 0, sizeof uc);
            uc.dwStructSize = sizeof uc;
            uc.nScheme = INTERNET_SCHEME_HTTP;
            uc.lpszHostName = (char *)"example.com";
            uc.dwHostNameLength = 11;
            uc.nPort = 80;
            uc.lpszUrlPath = big_a;
            uc.dwUrlPathLength = big_n;
            DWORD need = 0;
            SetLastError(0);
            BOOL ok = InternetCreateUrlA(&uc, 0, NULL, &need);
            CHECK(!ok && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > big_n,
                  "H18D-10 InternetCreateUrlA 17M path failed ok=%d gle=%lu need=%lu",
                  ok, GetLastError(), (unsigned long)need);
            free(big_a);
        }

        /* R1 #3: >16-char custom scheme in InternetCreateUrlA */
        URL_COMPONENTSA uc2;
        memset(&uc2, 0, sizeof uc2);
        uc2.dwStructSize = sizeof uc2;
        uc2.lpszScheme = (char *)"abcdefghijklmnopqrstuvwx";
        uc2.dwSchemeLength = 24;
        uc2.lpszHostName = (char *)"example.com";
        uc2.dwHostNameLength = 11;
        char uout[128] = {0};
        DWORD ulen = sizeof uout;
        CHECK(InternetCreateUrlA(&uc2, 0, uout, &ulen) &&
              strcmp(uout, "abcdefghijklmnopqrstuvwx://example.com") == 0,
              "R1 #3 >16-char scheme CreateUrlA failed: '%s' gle=%lu", uout, GetLastError());

        /* R1 #2: embedded NUL before 64 KiB boundary in CommitUrlCacheEntryW/A must NOT append chunk 1 bytes */
        WCHAR cfnW[MAX_PATH] = {0};
        if (CreateUrlCacheEntryW(L"http://p135-nulw.invalid/x", 4, L"txt", cfnW, 0)) {
            WCHAR *wh = (WCHAR *)calloc(70000, sizeof(WCHAR));
            if (wh) {
                wcscpy(wh, L"X-NulW: ok");
                wcscpy(wh + 66000, L"LEAKW");
                FILETIME zft = { 0, 0 };
                CHECK(CommitUrlCacheEntryW(L"http://p135-nulw.invalid/x", cfnW, zft, zft, NORMAL_CACHE_ENTRY, wh, 70000, L"txt", NULL),
                      "R1 #2 CommitUrlCacheEntryW embedded NUL gle=%lu", GetLastError());
                BYTE ibuf[4096];
                DWORD isz = sizeof ibuf;
                CHECK(GetUrlCacheEntryInfoW(L"http://p135-nulw.invalid/x", (LPINTERNET_CACHE_ENTRY_INFOW)ibuf, &isz),
                      "R1 #2 GetUrlCacheEntryInfoW gle=%lu", GetLastError());
                LPINTERNET_CACHE_ENTRY_INFOW ei = (LPINTERNET_CACHE_ENTRY_INFOW)ibuf;
                CHECK(ei->lpHeaderInfo && wcscmp(ei->lpHeaderInfo, L"X-NulW: ok") == 0,
                      "R1 #2 W embedded NUL leaked chunk 1: '%ls'", ei->lpHeaderInfo ? ei->lpHeaderInfo : L"(null)");
                DeleteUrlCacheEntryW(L"http://p135-nulw.invalid/x");
                free(wh);
            }
        }
        char cfnA[MAX_PATH] = {0};
        if (CreateUrlCacheEntryA("http://p135-nula.invalid/x", 4, "txt", cfnA, 0)) {
            char *ah = (char *)calloc(70000, 1);
            if (ah) {
                strcpy(ah, "X-NulA: ok");
                strcpy(ah + 66000, "LEAKA");
                FILETIME zft = { 0, 0 };
                CHECK(CommitUrlCacheEntryA("http://p135-nula.invalid/x", cfnA, zft, zft, NORMAL_CACHE_ENTRY, (BYTE *)ah, 70000, "txt", NULL),
                      "R1 #2 CommitUrlCacheEntryA embedded NUL gle=%lu", GetLastError());
                BYTE ibuf[4096];
                DWORD isz = sizeof ibuf;
                CHECK(GetUrlCacheEntryInfoA("http://p135-nula.invalid/x", (LPINTERNET_CACHE_ENTRY_INFOA)ibuf, &isz),
                      "R1 #2 GetUrlCacheEntryInfoA gle=%lu", GetLastError());
                LPINTERNET_CACHE_ENTRY_INFOA ei = (LPINTERNET_CACHE_ENTRY_INFOA)ibuf;
                CHECK(ei->lpHeaderInfo && strcmp(ei->lpHeaderInfo, "X-NulA: ok") == 0,
                      "R1 #2 A embedded NUL leaked chunk 1: '%s'", ei->lpHeaderInfo ? ei->lpHeaderInfo : "(null)");
                DeleteUrlCacheEntryA("http://p135-nula.invalid/x");
                free(ah);
            }
        }
    }

    /* 4d. H18D-10 + H18D-11: FTP >8 MiB listing + >=300000ms and INFINITE timeouts */
    unsigned short fport = 0;
    SOCKET fls = listen_loopback(&fport);
    if (fls != INVALID_SOCKET && ses) {
        struct ftp_srv_ctx fctx = { fls, 0 };
        HANDLE th = CreateThread(NULL, 0, ftp_srv_thread, &fctx, 0, NULL);

        DWORD t300 = 300000u;
        DWORD tinf = 0xFFFFFFFFu;
        CHECK(InternetSetOptionA(ses, INTERNET_OPTION_CONNECT_TIMEOUT, &t300, sizeof t300), "set connect 300s");
        CHECK(InternetSetOptionA(ses, INTERNET_OPTION_RECEIVE_TIMEOUT, &tinf, sizeof tinf), "set recv INFINITE");
        CHECK(InternetSetOptionA(ses, INTERNET_OPTION_SEND_TIMEOUT, &t300, sizeof t300), "set send 300s");

        HINTERNET conn = InternetConnectA(ses, "127.0.0.1", fport, "u", "p", INTERNET_SERVICE_FTP, INTERNET_FLAG_PASSIVE, 0);
        CHECK(conn != NULL, "H18D-10/11 FTP InternetConnectA failed gle=%lu", GetLastError());
        if (conn) {
            WIN32_FIND_DATAA fd;
            HINTERNET fh = FtpFindFirstFileA(conn, NULL, &fd, 0, 0);
            CHECK(fh != NULL, "H18D-10 FtpFindFirstFileA >8MiB failed gle=%lu", GetLastError());
            int found_last = 0;
            DWORD count = 0;
            if (fh) {
                do {
                    count++;
                    if (strcmp(fd.cFileName, "z_last_9mib.bin") == 0) found_last = 1;
                } while (InternetFindNextFileA(fh, &fd));
                InternetCloseHandle(fh);
            }
            CHECK(found_last == 1 && count > 38000,
                  "H18D-10 FtpFindFirstFileA truncated at 8 MiB: count=%lu found_last=%d",
                  (unsigned long)count, found_last);
            InternetCloseHandle(conn);
        }
        InterlockedExchange(&fctx.stop, 1);
        closesocket(fls);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }

    /* 4e. H18D-10: Gopher >8 MiB menu not truncated */
    unsigned short gport = 0;
    SOCKET gls = listen_loopback(&gport);
    if (gls != INVALID_SOCKET && ses) {
        struct ftp_srv_ctx gctx = { gls, 0 };
        HANDLE th = CreateThread(NULL, 0, gopher_srv_thread, &gctx, 0, NULL);
        HINTERNET gconn = InternetConnectA(ses, "127.0.0.1", gport, NULL, NULL, INTERNET_SERVICE_GOPHER, 0, 0);
        CHECK(gconn != NULL, "H18D-10 Gopher InternetConnectA failed gle=%lu", GetLastError());
        if (gconn) {
            GOPHER_FIND_DATAA gd;
            HINTERNET gh = GopherFindFirstFileA(gconn, NULL, NULL, &gd, 0, 0);
            CHECK(gh != NULL, "H18D-10 GopherFindFirstFileA >8MiB failed gle=%lu", GetLastError());
            int found_last = 0;
            DWORD count = 0;
            if (gh) {
                do {
                    count++;
                    if (strcmp(gd.DisplayString, "z_last_gopher_9mib") == 0) found_last = 1;
                } while (InternetFindNextFileA(gh, &gd));
                InternetCloseHandle(gh);
            }
            CHECK(found_last == 1 && count > 11000,
                  "H18D-10 GopherFindFirstFileA truncated at 8 MiB: count=%lu found_last=%d",
                  (unsigned long)count, found_last);
            InternetCloseHandle(gconn);
        }
        InterlockedExchange(&gctx.stop, 1);
        closesocket(gls);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }

    if (ses) InternetCloseHandle(ses);
}

/* =========================================================================
 * 5. P138-DROP-NETODBC-OOM & H19C-10: huge-length / tight-VA OOM safety +
 *    InternetGetLastResponseInfoW *len > 0x10000000u & InternetCombineUrlA/W >32768 chars
 * ========================================================================= */
static DWORD WINAPI h19c10_last_resp_thread(LPVOID arg)
{
    DWORD *res = (DWORD *)arg;
    DWORD lerr = 0xDEADBEEFu;
    WCHAR wbuf[16];
    wbuf[0] = L'X';
    DWORD wlen = 0x20000000u;
    SetLastError(0x1234);
    BOOL ok = InternetGetLastResponseInfoW(&lerr, wbuf, &wlen);
    res[0] = (DWORD)ok;
    res[1] = wlen;
    res[2] = (DWORD)wbuf[0];
    res[3] = GetLastError();
    return 0;
}

static void test_p138_oom_and_h19c10(void)
{
    /* 5a. H19C-10: InternetGetLastResponseInfoW with *len > 0x10000000u on empty last response (fresh thread) */
    {
        DWORD res[4] = { 0, 99, 99, 99 };
        HANDLE th = CreateThread(NULL, 0, h19c10_last_resp_thread, res, 0, NULL);
        CHECK(th != NULL, "H19C-10 CreateThread");
        if (th) {
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        CHECK(res[0] == 1 && res[1] == 0 && res[2] == 0 && res[3] == 0,
              "H19C-10 InternetGetLastResponseInfoW *len=0x20000000: ok=%lu len=%lu ch=%lu gle=%lu",
              (unsigned long)res[0], (unsigned long)res[1], (unsigned long)res[2], (unsigned long)res[3]);
    }

    /* 5b. H19C-10: InternetCombineUrlA / InternetCombineUrlW >32768-char URLs */
    {
        const size_t pad = 40000;
        const char *pfx = "https://example.com/";
        const char *sfx = "/dir/page";
        size_t pfx_len = strlen(pfx), sfx_len = strlen(sfx);
        char *baseA = (char *)malloc(pfx_len + pad + sfx_len + 1);
        WCHAR *baseW = (WCHAR *)malloc((pfx_len + pad + sfx_len + 1) * sizeof(WCHAR));
        CHECK(baseA && baseW, "H19C-10 alloc >32768 base URLs");
        if (baseA && baseW) {
            memcpy(baseA, pfx, pfx_len);
            memset(baseA + pfx_len, 'a', pad);
            memcpy(baseA + pfx_len + pad, sfx, sfx_len + 1);
            for (size_t i = 0; i <= pfx_len + pad + sfx_len; i++) baseW[i] = (unsigned char)baseA[i];

            DWORD alen = 0;
            SetLastError(0);
            BOOL qA = InternetCombineUrlA(baseA, "../end.txt", NULL, &alen, 0);
            size_t want_len = pfx_len + pad + strlen("/end.txt");
            CHECK(!qA && GetLastError() == ERROR_INSUFFICIENT_BUFFER && alen == (DWORD)(want_len + 1),
                  "H19C-10 InternetCombineUrlA >32K size query: ok=%d gle=%lu len=%lu want=%lu",
                  qA, GetLastError(), (unsigned long)alen, (unsigned long)(want_len + 1));
            char *outA = (char *)malloc((size_t)alen + 16);
            if (outA && alen > 0) {
                DWORD capA = alen;
                BOOL okA = InternetCombineUrlA(baseA, "../end.txt", outA, &capA, 0);
                CHECK(okA && GetLastError() == 0 && capA == (DWORD)want_len &&
                      memcmp(outA, pfx, pfx_len) == 0 &&
                      memcmp(outA + pfx_len + pad, "/end.txt", 9) == 0,
                      "H19C-10 InternetCombineUrlA >32K combine: ok=%d gle=%lu len=%lu",
                      okA, GetLastError(), (unsigned long)capA);
            }
            free(outA);

            DWORD wlen = 0;
            SetLastError(0);
            BOOL qW = InternetCombineUrlW(baseW, L"../end.txt", NULL, &wlen, 0);
            CHECK(!qW && GetLastError() == ERROR_INSUFFICIENT_BUFFER && wlen == (DWORD)(want_len + 1),
                  "H19C-10 InternetCombineUrlW >32K size query: ok=%d gle=%lu len=%lu want=%lu",
                  qW, GetLastError(), (unsigned long)wlen, (unsigned long)(want_len + 1));
            WCHAR *outW = (WCHAR *)malloc(((size_t)wlen + 16) * sizeof(WCHAR));
            if (outW && wlen > 0) {
                DWORD capW = wlen;
                BOOL okW = InternetCombineUrlW(baseW, L"../end.txt", outW, &capW, 0);
                CHECK(okW && GetLastError() == 0 && capW == (DWORD)want_len &&
                      wcsncmp(outW, L"https://example.com/", pfx_len) == 0 &&
                      wcscmp(outW + pfx_len + pad, L"/end.txt") == 0,
                      "H19C-10 InternetCombineUrlW >32K combine: ok=%d gle=%lu len=%lu",
                      okW, GetLastError(), (unsigned long)capW);
            }
            free(outW);
        }
        free(baseA);
        free(baseW);
    }

    /* 5c. P138-DROP-NETODBC-OOM: huge unreadable header lengths (0x7FFFFFFF / 0xFFFFFFFE / 0x80000000)
     * must fail with ERROR_INVALID_PARAMETER without std::bad_alloc SIGABRT or Linux OOM SIGKILL */
    HINTERNET ses = InternetOpenA("p138-oom", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    HINTERNET conn = ses ? InternetConnectA(ses, "127.0.0.1", 1, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0) : NULL;
    HINTERNET req = conn ? HttpOpenRequestA(conn, "GET", "/", NULL, NULL, NULL, 0, 0) : NULL;
    CHECK(ses && conn && req, "P138-OOM open wininet handles");

    HMODULE wh = LoadLibraryA("winhttp.dll");
    typedef void *(WINAPI *fn_WOpen)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD);
    typedef void *(WINAPI *fn_WConn)(void *, const WCHAR *, WORD, DWORD);
    typedef void *(WINAPI *fn_WReq)(void *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR **, DWORD);
    typedef BOOL  (WINAPI *fn_WAddH)(void *, const WCHAR *, DWORD, DWORD);
    typedef BOOL  (WINAPI *fn_WSend)(void *, const WCHAR *, DWORD, void *, DWORD, DWORD, DWORD_PTR);
    typedef BOOL  (WINAPI *fn_WCreateUrl)(void *, DWORD, WCHAR *, DWORD *);
    typedef BOOL  (WINAPI *fn_WClose)(void *);
    fn_WOpen pWOpen = wh ? (fn_WOpen)(void *)GetProcAddress(wh, "WinHttpOpen") : NULL;
    fn_WConn pWConn = wh ? (fn_WConn)(void *)GetProcAddress(wh, "WinHttpConnect") : NULL;
    fn_WReq  pWReq  = wh ? (fn_WReq)(void *)GetProcAddress(wh, "WinHttpOpenRequest") : NULL;
    fn_WAddH pWAddH = wh ? (fn_WAddH)(void *)GetProcAddress(wh, "WinHttpAddRequestHeaders") : NULL;
    fn_WSend pWSend = wh ? (fn_WSend)(void *)GetProcAddress(wh, "WinHttpSendRequest") : NULL;
    fn_WCreateUrl pWCreateUrl = wh ? (fn_WCreateUrl)(void *)GetProcAddress(wh, "WinHttpCreateUrl") : NULL;
    fn_WClose pWClose = wh ? (fn_WClose)(void *)GetProcAddress(wh, "WinHttpCloseHandle") : NULL;
    void *wses = pWOpen ? pWOpen(L"p138-oom", 1, NULL, NULL, 0) : NULL;
    void *wconn = (wses && pWConn) ? pWConn(wses, L"127.0.0.1", 1, 0) : NULL;
    void *wreq = (wconn && pWReq) ? pWReq(wconn, L"GET", L"/", NULL, NULL, NULL, 0) : NULL;

    if (req) {
        const char *hdrA = "X-Test: 1\r\n";
        const WCHAR *hdrW = L"X-Test: 1\r\n";
        static const DWORD huge_lens[] = { 0x7FFFFFFFu, 0x80000000u, 0xFFFFFFFEu };
        for (size_t i = 0; i < sizeof(huge_lens) / sizeof(huge_lens[0]); i++) {
            DWORD hl = huge_lens[i];
            SetLastError(0);
            CHECK(!HttpAddRequestHeadersA(req, hdrA, hl, HTTP_ADDREQ_FLAG_ADD) &&
                  GetLastError() == ERROR_INVALID_PARAMETER,
                  "P138-OOM HttpAddRequestHeadersA(0x%lx) gle=%lu", (unsigned long)hl, GetLastError());
            SetLastError(0);
            CHECK(!HttpAddRequestHeadersW(req, hdrW, hl, HTTP_ADDREQ_FLAG_ADD) &&
                  GetLastError() == ERROR_INVALID_PARAMETER,
                  "P138-OOM HttpAddRequestHeadersW(0x%lx) gle=%lu", (unsigned long)hl, GetLastError());
            SetLastError(0);
            CHECK(!HttpSendRequestA(req, hdrA, hl, NULL, 0) &&
                  GetLastError() == ERROR_INVALID_PARAMETER,
                  "P138-OOM HttpSendRequestA(0x%lx) gle=%lu", (unsigned long)hl, GetLastError());
            SetLastError(0);
            CHECK(!HttpSendRequestW(req, hdrW, hl, NULL, 0) &&
                  GetLastError() == ERROR_INVALID_PARAMETER,
                  "P138-OOM HttpSendRequestW(0x%lx) gle=%lu", (unsigned long)hl, GetLastError());
            INTERNET_BUFFERSA iba;
            memset(&iba, 0, sizeof iba);
            iba.dwStructSize = sizeof iba;
            iba.lpcszHeader = hdrA;
            iba.dwHeadersLength = hl;
            SetLastError(0);
            CHECK(!HttpSendRequestExA(req, &iba, NULL, 0, 0) &&
                  GetLastError() == ERROR_INVALID_PARAMETER,
                  "P138-OOM HttpSendRequestExA(0x%lx) gle=%lu", (unsigned long)hl, GetLastError());
            INTERNET_BUFFERSW ibw;
            memset(&ibw, 0, sizeof ibw);
            ibw.dwStructSize = sizeof ibw;
            ibw.lpcszHeader = hdrW;
            ibw.dwHeadersLength = hl;
            SetLastError(0);
            CHECK(!HttpSendRequestExW(req, &ibw, NULL, 0, 0) &&
                  GetLastError() == ERROR_INVALID_PARAMETER,
                  "P138-OOM HttpSendRequestExW(0x%lx) gle=%lu", (unsigned long)hl, GetLastError());
            SetLastError(0);
            CHECK(!InternetOpenUrlA(ses, "http://127.0.0.1:1/", hdrA, hl, 0, 0) &&
                  GetLastError() == ERROR_INVALID_PARAMETER,
                  "P138-OOM InternetOpenUrlA(0x%lx) gle=%lu", (unsigned long)hl, GetLastError());
            SetLastError(0);
            CHECK(!InternetOpenUrlW(ses, L"http://127.0.0.1:1/", hdrW, hl, 0, 0) &&
                  GetLastError() == ERROR_INVALID_PARAMETER,
                  "P138-OOM InternetOpenUrlW(0x%lx) gle=%lu", (unsigned long)hl, GetLastError());
            if (wreq && pWAddH && pWSend) {
                SetLastError(0);
                CHECK(!pWAddH(wreq, hdrW, hl, 0x20000000u) &&
                      GetLastError() == ERROR_INVALID_PARAMETER,
                      "P138-OOM WinHttpAddRequestHeaders(0x%lx) gle=%lu", (unsigned long)hl, GetLastError());
                SetLastError(0);
                CHECK(!pWSend(wreq, hdrW, hl, NULL, 0, 0, 0) &&
                      GetLastError() == ERROR_INVALID_PARAMETER,
                      "P138-OOM WinHttpSendRequest(0x%lx) gle=%lu", (unsigned long)hl, GetLastError());
            }
        }
    }

    /* 5d. P138-DROP-NETODBC-OOM (i386 tight-VA OOM): large readable headers/URLs when VA is
     * exhausted must fail cleanly with ERROR_NOT_ENOUGH_MEMORY instead of throwing std::bad_alloc */
    if (sizeof(void *) == 4 && req && wreq) {
        const DWORD bigA_len = 64u * 1024u * 1024u;
        const DWORD bigW_chars = 32u * 1024u * 1024u;
        char *bigA = (char *)VirtualAlloc(NULL, bigA_len + 16, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        WCHAR *bigW = (WCHAR *)VirtualAlloc(NULL, ((size_t)bigW_chars + 16) * sizeof(WCHAR), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(bigA && bigW, "P138-OOM i386 alloc bigA/bigW");
        if (bigA && bigW) {
            memcpy(bigA, "X-Big: ", 7);
            memset(bigA + 7, 'A', bigA_len - 7);
            bigA[bigA_len] = '\0';
            const WCHAR *wpfx = L"X-BigW: ";
            for (DWORD i = 0; i < 8; i++) bigW[i] = wpfx[i];
            for (DWORD i = 8; i < bigW_chars; i++) bigW[i] = L'B';
            bigW[bigW_chars] = 0;

            static void *held[4096];
            int k = 0;
            for (SIZE_T sz = 512u * 1024u * 1024u; sz >= 16u * 1024u * 1024u; sz /= 2) {
                while (k < 4096 && (held[k] = VirtualAlloc(NULL, sz, MEM_RESERVE, PAGE_NOACCESS))) k++;
            }

            SetLastError(0);
            BOOL ok1 = HttpAddRequestHeadersA(req, bigA, bigA_len, HTTP_ADDREQ_FLAG_ADD);
            CHECK(!ok1 && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
                  "P138-OOM i386 HttpAddRequestHeadersA low-VA: ok=%d gle=%lu", ok1, GetLastError());

            SetLastError(0);
            BOOL ok2 = HttpAddRequestHeadersW(req, bigW, bigW_chars, HTTP_ADDREQ_FLAG_ADD);
            CHECK(!ok2 && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
                  "P138-OOM i386 HttpAddRequestHeadersW low-VA: ok=%d gle=%lu", ok2, GetLastError());

            if (pWAddH) {
                SetLastError(0);
                BOOL ok3 = pWAddH(wreq, bigW, bigW_chars, 0x20000000u);
                CHECK(!ok3 && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
                      "P138-OOM i386 WinHttpAddRequestHeaders low-VA: ok=%d gle=%lu", ok3, GetLastError());
            }

            URL_COMPONENTSA uca;
            memset(&uca, 0, sizeof uca);
            uca.dwStructSize = sizeof uca;
            uca.nScheme = INTERNET_SCHEME_HTTP;
            uca.lpszHostName = (LPSTR)"example.test";
            uca.dwHostNameLength = 12;
            uca.lpszUrlPath = bigA;
            uca.dwUrlPathLength = bigA_len;
            DWORD ulenA = 0;
            SetLastError(0);
            BOOL ok4 = InternetCreateUrlA(&uca, 0, NULL, &ulenA);
            CHECK(!ok4 && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
                  "P138-OOM i386 InternetCreateUrlA low-VA: ok=%d gle=%lu", ok4, GetLastError());

            if (pWCreateUrl) {
                URL_COMPONENTSW ucw;
                memset(&ucw, 0, sizeof ucw);
                ucw.dwStructSize = sizeof ucw;
                ucw.nScheme = 1;
                ucw.lpszHostName = (LPWSTR)L"example.test";
                ucw.dwHostNameLength = 12;
                ucw.lpszUrlPath = bigW;
                ucw.dwUrlPathLength = bigW_chars;
                DWORD ulenW = 0;
                SetLastError(0);
                BOOL ok5 = pWCreateUrl(&ucw, 0, NULL, &ulenW);
                CHECK(!ok5 && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
                      "P138-OOM i386 WinHttpCreateUrl low-VA: ok=%d gle=%lu", ok5, GetLastError());
            }

            while (k > 0) VirtualFree(held[--k], 0, MEM_RELEASE);

            /* R1 #1: try_str_coalesce_sv tight-VA case (32 MiB existing header + coalesce with ~48 MiB
             * contiguous free VA: must allocate exact total+1 rather than doubling to 64 MiB -> std::bad_alloc) */
            HINTERNET creq = HttpOpenRequestA(conn, "GET", "/coalesce", NULL, NULL, NULL, 0, 0);
            CHECK(creq != NULL, "R1 #1 open coalesce request");
            if (creq) {
                const DWORD csz = 32u * 1024u * 1024u;
                memcpy(bigA, "X-Coalesce: ", 12);
                BOOL add_ok = HttpAddRequestHeadersA(creq, bigA, csz, HTTP_ADDREQ_FLAG_ADD);
                CHECK(add_ok, "R1 #1 add 32 MiB X-Coalesce header gle=%lu", GetLastError());
                if (add_ok) {
                    /* Reserve all >= 64 MiB blocks so no 64 MiB contiguous VA exists, keeping one 48 MiB slot free */
                    void *slot48 = VirtualAlloc(NULL, 48u * 1024u * 1024u, MEM_RESERVE, PAGE_NOACCESS);
                    int ck = 0;
                    for (SIZE_T sz = 512u * 1024u * 1024u; sz >= 48u * 1024u * 1024u; sz /= 2) {
                        while (ck < 4096 && (held[ck] = VirtualAlloc(NULL, sz, MEM_RESERVE, PAGE_NOACCESS))) ck++;
                    }
                    if (slot48) VirtualFree(slot48, 0, MEM_RELEASE);
                    SetLastError(0);
                    BOOL co_ok = HttpAddRequestHeadersA(creq, "X-Coalesce: z", (DWORD)-1, HTTP_ADDREQ_FLAG_COALESCE_WITH_COMMA);
                    CHECK(co_ok, "R1 #1 coalesce 32 MiB header with 48 MiB VA free: ok=%d gle=%lu", co_ok, GetLastError());
                    /* Now exhaust remaining >= 16 MiB VA too and verify coalesce returns ERROR_NOT_ENOUGH_MEMORY cleanly */
                    for (SIZE_T sz = 48u * 1024u * 1024u; sz >= 16u * 1024u * 1024u; sz /= 2) {
                        while (ck < 4096 && (held[ck] = VirtualAlloc(NULL, sz, MEM_RESERVE, PAGE_NOACCESS))) ck++;
                    }
                    SetLastError(0);
                    BOOL co_oom = HttpAddRequestHeadersA(creq, "X-Coalesce: y", (DWORD)-1, HTTP_ADDREQ_FLAG_COALESCE_WITH_COMMA);
                    CHECK(!co_oom && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
                          "R1 #1 coalesce 32 MiB header under <16 MiB VA: ok=%d gle=%lu", co_oom, GetLastError());
                    while (ck > 0) VirtualFree(held[--ck], 0, MEM_RELEASE);
                }
                InternetCloseHandle(creq);
            }
        }
        if (bigA) VirtualFree(bigA, 0, MEM_RELEASE);
        if (bigW) VirtualFree(bigW, 0, MEM_RELEASE);
    }

    if (wreq && pWClose) pWClose(wreq);
    if (wconn && pWClose) pWClose(wconn);
    if (wses && pWClose) pWClose(wses);
    if (req) InternetCloseHandle(req);
    if (conn) InternetCloseHandle(conn);
    if (ses) InternetCloseHandle(ses);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "fifo_init") == 0) {
        char path[MAX_PATH];
        if (!CreateUrlCacheEntryA("http://fifo.test/entry", 4, "txt", path, 0)) return 2;
        FILETIME ft = { 0, 0 };
        if (!CommitUrlCacheEntryA("http://fifo.test/entry", path, ft, ft, NORMAL_CACHE_ENTRY, NULL, 0, "txt", NULL)) return 3;
        printf("FIFO_INIT OK\n");
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "fifo_lock") == 0) {
        DWORD cb = 0;
        GetUrlCacheEntryInfoA("http://fifo.test/entry", NULL, &cb);
        printf("TEST_P135_NETODBC_1440 FIFO_LOCK OK\n");
        return 0;
    }
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    test_odbc_env_attr();

    PCCERT_CONTEXT cert = make_self_signed_cert();
    CHECK(cert != NULL, "make_self_signed_cert");
    if (cert) {
        test_schannel_alpn(cert);
        test_winhttp_h2_and_caps(cert);
        CertFreeCertificateContext(cert);
    }
    test_wininet_caps_and_timeouts();
    test_p138_oom_and_h19c10();

    WSACleanup();
    printf("test_p135_netodbc_1440: %d checks, %d failures\n", g_checks, g_fails);
    if (g_fails) return 1;
    printf("TEST_P135_NETODBC_1440 OK\n");
    return 0;
}
