/* Regression test for WinINet sibling scan Wave 1 (src/winhttp.cpp + src/httpapi.cpp):
 *  1. WinHTTP max_resp_hdr == 0 unbounded response headers (> 1 MiB) + explicit cap enforcement
 *  2. WinHTTP callback nesting beyond old artificial WINHTTP_MAX_CB_DEPTH = 32
 *  3. WinHTTP artificial fixed caps removed:
 *     - WinHttpWriteProxySettings / ReadProxySettings (> 256 IPs, > 64 network keys)
 *     - WinHttpQueryHeaders custom header name (> 8192 WCHARs)
 *     - WinHttpQueryHeadersEx custom header name Unicode & wire ANSI (> 4096 chars)
 *     - WinHttpGetProxyForUrl URL (> 32768 WCHARs)
 *     - WinHttpTimeToSystemTime (> 256 WCHARs)
 *  4. WinHTTP WINHTTP_OPTION_SECURITY_INFO AEAD/TLS 1.3 aiHash/dwHashStrength/szHash/szExchange/dwExchStrength
 *  5. WinHTTP Win11 26100 parity:
 *     - WinHttpSetOption 200..215 (run18/p24_sweep261)
 *     - WINHTTP_OPTION_HANDLE_TYPE (K_RESOLVER=4, K_SOCKET=5; classified.tsv:23723)
 *  6. HTTPAPI artificial fixed caps removed + HttpFindUrlGroupId:
 *     - > 256 unknown headers (300) and > 64 KiB total headers (~76 KiB)
 *     - > 16000-byte request URL (20000) and > 2048-byte Host header (3000)
 *     - > 1024-byte chunk extension (1500) and > 256 chunk trailers (300)
 *     - HttpPrepareUrl > 32768 WCHARs (36000)
 *     - HttpAddFragmentToCache / HttpReadFragmentFromCache / HttpFlushResponseCache > 16000 WCHARs (20000)
 *     - HttpFindUrlGroupId resolves registered URL group bound to queue
 */
#define SECURITY_WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <http.h>
#include <wincrypt.h>
#include <security.h>
#include <schannel.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { \
    printf("FAIL %s:%d: ", __FILE__, __LINE__); \
    printf(__VA_ARGS__); \
    printf(" (gle=%lu)\n", (unsigned long)GetLastError()); \
    fails++; \
} } while (0)

static int send_all(SOCKET s, const char *buf, int len)
{
    int off = 0;
    while (off < len) {
        int n = send(s, buf + off, len - off, 0);
        if (n <= 0) return -1;
        off += n;
    }
    return off;
}

static int recv_until_eoh(SOCKET s, char *buf, int cap)
{
    int off = 0;
    while (off < cap - 1) {
        int n = recv(s, buf + off, cap - 1 - off, 0);
        if (n <= 0) break;
        off += n;
        buf[off] = 0;
        if (strstr(buf, "\r\n\r\n")) return off;
    }
    buf[off] = 0;
    return off;
}

/* ---- 1 & 3d & 5b: Loopback HTTP/PAC/WS server ---- */
static SOCKET g_srv_sock = INVALID_SOCKET;
static WORD g_srv_port;

static void sha1_ws(const unsigned char *m, size_t n, unsigned char out[20])
{
    unsigned h[5] = { 0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u };
    size_t total = ((n + 9 + 63) / 64) * 64;
    unsigned char *b = (unsigned char *)calloc(1, total);
    memcpy(b, m, n); b[n] = 0x80;
    unsigned long long bits = (unsigned long long)n * 8;
    for (int i = 0; i < 8; i++) b[total - 1 - i] = (unsigned char)(bits >> (8 * i));
    for (size_t off = 0; off < total; off += 64) {
        unsigned w[80];
        for (int i = 0; i < 16; i++)
            w[i] = ((unsigned)b[off + 4 * i] << 24) | ((unsigned)b[off + 4 * i + 1] << 16) |
                   ((unsigned)b[off + 4 * i + 2] << 8) | b[off + 4 * i + 3];
        for (int i = 16; i < 80; i++) {
            unsigned x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
            w[i] = (x << 1) | (x >> 31);
        }
        unsigned a = h[0], bb = h[1], c = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 80; i++) {
            unsigned f, k;
            if (i < 20) { f = (bb & c) | (~bb & d); k = 0x5A827999u; }
            else if (i < 40) { f = bb ^ c ^ d; k = 0x6ED9EBA1u; }
            else if (i < 60) { f = (bb & c) | (bb & d) | (c & d); k = 0x8F1BBCDCu; }
            else { f = bb ^ c ^ d; k = 0xCA62C1D6u; }
            unsigned t = ((a << 5) | (a >> 27)) + f + e + k + w[i];
            e = d; d = c; c = (bb << 30) | (bb >> 2); bb = a; a = t;
        }
        h[0] += a; h[1] += bb; h[2] += c; h[3] += d; h[4] += e;
    }
    for (int i = 0; i < 5; i++) for (int j = 0; j < 4; j++) out[4 * i + j] = (unsigned char)(h[i] >> (24 - 8 * j));
    free(b);
}

static void b64_ws(const unsigned char *p, size_t n, char *out)
{
    static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    for (size_t i = 0; i < n; i += 3) {
        unsigned v = ((unsigned)p[i] << 16) | (i + 1 < n ? (unsigned)p[i + 1] << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
        out[o++] = t[(v >> 18) & 63]; out[o++] = t[(v >> 12) & 63];
        out[o++] = i + 1 < n ? t[(v >> 6) & 63] : '='; out[o++] = i + 2 < n ? t[v & 63] : '=';
    }
    out[o] = 0;
}

static DWORD WINAPI http_srv_thread(void *arg)
{
    (void)arg;
    for (;;) {
        SOCKET c = accept(g_srv_sock, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        char req[4096];
        int rn = recv_until_eoh(c, req, (int)sizeof req);
        if (rn <= 0) { closesocket(c); continue; }
        if (strncmp(req, "GET /hugehdr", 12) == 0) {
            /* Send ~210 KiB of response headers (60 headers x ~3.5 KiB each):
             * exceeds WinHTTP's 64 KiB default max_resp_hdr while staying under host libcurl's 300 KiB ceiling */
            const char *st = "HTTP/1.1 200 OK\r\nX-Marker: huge-ok\r\nContent-Length: 2\r\nConnection: close\r\n";
            send_all(c, st, (int)strlen(st));
            char line[4096];
            memset(line, 'a', sizeof line);
            for (int i = 0; i < 60; i++) {
                int p = snprintf(line, 64, "X-Pad-%03d: ", i);
                memset(line + p, 'A' + (i % 26), 3500);
                memcpy(line + p + 3500, "\r\n", 2);
                if (send_all(c, line, p + 3502) < 0) break;
            }
            send_all(c, "\r\nOK", 4);
        } else if (strncmp(req, "GET /pac", 8) == 0) {
            const char *pac = "function FindProxyForURL(url, host) { return \"PROXY 127.0.0.1:8888\"; }";
            char resp[512];
            int n = snprintf(resp, sizeof resp,
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: %u\r\nConnection: close\r\n\r\n%s",
                (unsigned)strlen(pac), pac);
            send_all(c, resp, n);
        } else if (strncmp(req, "GET /ws", 7) == 0) {
            const char *kp = strstr(req, "Sec-WebSocket-Key:");
            if (!kp) kp = strstr(req, "sec-websocket-key:");
            char key[128] = "";
            if (kp) {
                kp += 18;
                while (*kp == ' ' || *kp == '\t') kp++;
                size_t kl = 0;
                while (kp[kl] && kp[kl] != '\r' && kp[kl] != '\n' && kl < sizeof key - 1) kl++;
                memcpy(key, kp, kl); key[kl] = 0;
            }
            char comb[256];
            snprintf(comb, sizeof comb, "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key);
            unsigned char dig[20];
            char acc[64];
            sha1_ws((const unsigned char *)comb, strlen(comb), dig);
            b64_ws(dig, 20, acc);
            char resp[512];
            int n = snprintf(resp, sizeof resp,
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", acc);
            send_all(c, resp, n);
            char tmp[16];
            recv(c, tmp, sizeof tmp, 0);
        } else {
            const char *resp = "HTTP/1.1 200 OK\r\nLast-Modified: Sun, 06 Nov 1994 08:49:37 GMT\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
            send_all(c, resp, (int)strlen(resp));
        }
        closesocket(c);
    }
    return 0;
}

/* ---- 4: Minimal self-signed Schannel TLS loopback server for WINHTTP_OPTION_SECURITY_INFO ---- */
static SOCKET g_tls_sock = INVALID_SOCKET;
static WORD g_tls_port;
static PCCERT_CONTEXT g_tls_cert;

static PCCERT_CONTEXT make_self_signed(HCRYPTPROV *out_prov)
{
    *out_prov = 0;
    HCRYPTPROV prov = 0;
    WCHAR cname[64];
    swprintf(cname, 64, L"sib1440_tls_%lu", (unsigned long)GetCurrentProcessId());
    CryptAcquireContextW(&prov, cname, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    if (!CryptAcquireContextW(&prov, cname, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET))
        return NULL;
    HCRYPTKEY key = 0;
    if (!CryptGenKey(prov, AT_KEYEXCHANGE, (2048u << 16) | CRYPT_EXPORTABLE, &key)) {
        CryptReleaseContext(prov, 0);
        return NULL;
    }
    CryptDestroyKey(key);
    BYTE name_blob[128];
    DWORD nlen = sizeof name_blob;
    if (!CertStrToNameW(X509_ASN_ENCODING, L"CN=127.0.0.1", CERT_X500_NAME_STR, NULL, name_blob, &nlen, NULL)) {
        CryptReleaseContext(prov, 0);
        return NULL;
    }
    CERT_NAME_BLOB subj = { nlen, name_blob };
    CRYPT_KEY_PROV_INFO kpi = { 0 };
    kpi.pwszContainerName = cname;
    kpi.pwszProvName = (LPWSTR)MS_ENH_RSA_AES_PROV_W;
    kpi.dwProvType = PROV_RSA_AES;
    kpi.dwKeySpec = AT_KEYEXCHANGE;
    CRYPT_ALGORITHM_IDENTIFIER sig_alg = { (LPSTR)szOID_RSA_SHA256RSA, { 0, NULL } };
    PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(prov, &subj, 0, &kpi, &sig_alg, NULL, NULL, NULL);
    if (!cert) { CryptReleaseContext(prov, 0); return NULL; }
    *out_prov = prov;
    return cert;
}

static DWORD WINAPI tls_srv_thread(void *arg)
{
    (void)arg;
    SCHANNEL_CRED sc = { 0 };
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.cCreds = 1;
    sc.paCred = &g_tls_cert;
    sc.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER | SP_PROT_TLS1_3_SERVER;
    CredHandle cred;
    TimeStamp ts;
    if (AcquireCredentialsHandleW(NULL, (LPWSTR)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &sc, NULL, NULL, &cred, &ts) != SEC_E_OK)
        return 1;
    SOCKET c = accept(g_tls_sock, NULL, NULL);
    if (c != INVALID_SOCKET) {
        BYTE inbuf[32768];
        int inlen = 0;
        CtxtHandle ctx;
        int has_ctx = 0;
        ULONG attr = 0;
        SECURITY_STATUS st = SEC_I_CONTINUE_NEEDED;
        while (st == SEC_I_CONTINUE_NEEDED || st == SEC_E_INCOMPLETE_MESSAGE) {
            if (inlen == 0 || st == SEC_E_INCOMPLETE_MESSAGE) {
                int r = recv(c, (char *)inbuf + inlen, (int)sizeof inbuf - inlen, 0);
                if (r <= 0) { st = -1; break; }
                inlen += r;
            }
            SecBuffer ib[2] = { { (ULONG)inlen, SECBUFFER_TOKEN, inbuf }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBuffer ob = { 0, SECBUFFER_TOKEN, NULL };
            SecBufferDesc id = { SECBUFFER_VERSION, 2, ib };
            SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
            st = AcceptSecurityContext(&cred, has_ctx ? &ctx : NULL, &id,
                                       ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM, 0,
                                       &ctx, &od, &attr, &ts);
            has_ctx = 1;
            if (ob.cbBuffer && ob.pvBuffer) {
                send_all(c, (const char *)ob.pvBuffer, (int)ob.cbBuffer);
                FreeContextBuffer(ob.pvBuffer);
            }
            if (ib[1].BufferType == SECBUFFER_EXTRA) {
                memmove(inbuf, inbuf + inlen - ib[1].cbBuffer, ib[1].cbBuffer);
                inlen = (int)ib[1].cbBuffer;
            } else if (st != SEC_E_INCOMPLETE_MESSAGE) {
                inlen = 0;
            }
        }
        if (st == SEC_E_OK) {
            /* Read encrypted HTTP request (at least one DecryptMessage) then reply 200 OK */
            SecPkgContext_StreamSizes sz;
            if (QueryContextAttributesW(&ctx, SECPKG_ATTR_STREAM_SIZES, &sz) == SEC_E_OK) {
                int got_req = 0;
                for (int tries = 0; !got_req && tries < 16; tries++) {
                    if (inlen == 0) {
                        int r = recv(c, (char *)inbuf + inlen, (int)sizeof inbuf - inlen, 0);
                        if (r <= 0) break;
                        inlen += r;
                    }
                    SecBuffer db[4] = { { (ULONG)inlen, SECBUFFER_DATA, inbuf },
                                        { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL } };
                    SecBufferDesc dd = { SECBUFFER_VERSION, 4, db };
                    SECURITY_STATUS ds = DecryptMessage(&ctx, &dd, 0, NULL);
                    if (ds == SEC_E_INCOMPLETE_MESSAGE) {
                        int r = recv(c, (char *)inbuf + inlen, (int)sizeof inbuf - inlen, 0);
                        if (r <= 0) break;
                        inlen += r;
                        continue;
                    }
                    if (ds != SEC_E_OK) break;
                    int extra = 0;
                    for (int k = 0; k < 4; k++) {
                        if (db[k].BufferType == SECBUFFER_DATA && db[k].cbBuffer > 0) got_req = 1;
                        if (db[k].BufferType == SECBUFFER_EXTRA && db[k].cbBuffer > 0) {
                            memmove(inbuf, db[k].pvBuffer, db[k].cbBuffer);
                            extra = (int)db[k].cbBuffer;
                        }
                    }
                    inlen = extra;
                }
                const char *http_resp = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\ntls";
                size_t rlen = strlen(http_resp);
                BYTE enc[1024];
                memcpy(enc + sz.cbHeader, http_resp, rlen);
                SecBuffer eb[4] = { { sz.cbHeader, SECBUFFER_STREAM_HEADER, enc },
                                    { (ULONG)rlen, SECBUFFER_DATA, enc + sz.cbHeader },
                                    { sz.cbTrailer, SECBUFFER_STREAM_TRAILER, enc + sz.cbHeader + rlen },
                                    { 0, SECBUFFER_EMPTY, NULL } };
                SecBufferDesc ed = { SECBUFFER_VERSION, 4, eb };
                if (EncryptMessage(&ctx, 0, &ed, 0) == SEC_E_OK)
                    send_all(c, (const char *)enc, (int)(eb[0].cbBuffer + eb[1].cbBuffer + eb[2].cbBuffer));
            }
        }
        if (has_ctx) DeleteSecurityContext(&ctx);
        closesocket(c);
    }
    FreeCredentialsHandle(&cred);
    return 0;
}

/* ---- 2: Deep callback nesting (> 32) ---- */
struct deep_cb_ctx {
    HINTERNET ses;
    int depth;
    int max_depth;
    int target;
};
static void CALLBACK deep_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    (void)h; (void)info; (void)len;
    if (status != WINHTTP_CALLBACK_STATUS_HANDLE_CREATED) return;
    struct deep_cb_ctx *d = (struct deep_cb_ctx *)ctx;
    d->depth++;
    if (d->depth > d->max_depth) d->max_depth = d->depth;
    if (d->depth < d->target) {
        HINTERNET c = WinHttpConnect(d->ses, L"127.0.0.1", g_srv_port, 0);
        if (c) WinHttpCloseHandle(c);
    }
    d->depth--;
}

static DWORD WINAPI stack_stop_thread(void *arg)
{
    struct deep_cb_ctx *ctx = (struct deep_cb_ctx *)arg;
    HINTERNET c = WinHttpConnect(ctx->ses, L"127.0.0.1", g_srv_port, 0);
    if (c) WinHttpCloseHandle(c);
    return 0;
}

/* ---- WinHTTP tests ---- */
typedef struct { BYTE pbBuffer[128]; } T_PROXY_NETWORKING_KEY;
typedef struct {
    DWORD dwStructSize;
    DWORD dwFlags;
    DWORD dwCurrentSettingsVersion;
    WCHAR *pwszConnectionName;
    WCHAR *pwszProxy;
    WCHAR *pwszProxyBypass;
    WCHAR *pwszAutoconfigUrl;
    WCHAR *pwszAutoconfigSecondaryUrl;
    DWORD dwAutoDiscoveryFlags;
    WCHAR *pwszLastKnownGoodAutoConfigUrl;
    DWORD dwAutoconfigReloadDelayMins;
    FILETIME ftLastKnownDetectTime;
    DWORD dwDetectedInterfaceIpCount;
    DWORD *pdwDetectedInterfaceIp;
    DWORD cNetworkKeys;
    T_PROXY_NETWORKING_KEY *pNetworkKeys;
} T_PROXY_SETTINGS;

typedef struct {
    SecPkgContext_ConnectionInfo ConnectionInfo;
    SecPkgContext_CipherInfo CipherInfo;
} T_WINHTTP_SECURITY_INFO;

static void test_winhttp_fixes(void)
{
    HMODULE hwh = GetModuleHandleW(L"winhttp.dll");
    if (!hwh) hwh = LoadLibraryW(L"winhttp.dll");
    CHECK(hwh != NULL, "winhttp.dll loaded");
    if (!hwh) return;

    /* 1. max_resp_hdr == 0 removes WinHTTP's header cap (accepts > 64 KiB default); default 64 KiB & small explicit cap still reject */
    {
        HINTERNET s = WinHttpOpen(L"sib1440", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
        HINTERNET c = WinHttpConnect(s, L"127.0.0.1", g_srv_port, 0);
        HINTERNET r = WinHttpOpenRequest(c, L"GET", L"/hugehdr", NULL, NULL, NULL, 0);
        DWORD zero = 0;
        CHECK(WinHttpSetOption(r, WINHTTP_OPTION_MAX_RESPONSE_HEADER_SIZE, &zero, sizeof zero), "set max_resp_hdr=0");
        CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0), "send /hugehdr");
        BOOL ok = WinHttpReceiveResponse(r, NULL);
        CHECK(ok, "WinHttpReceiveResponse ~210KiB headers with max_resp_hdr=0");
        if (ok) {
            WCHAR mark[32] = { 0 };
            DWORD ml = sizeof mark;
            CHECK(WinHttpQueryHeaders(r, WINHTTP_QUERY_CUSTOM, L"X-Marker", mark, &ml, NULL) && !wcscmp(mark, L"huge-ok"),
                  "X-Marker='%ls'", mark);
        }
        WinHttpCloseHandle(r);

        /* Default 64 KiB cap still rejects ~210 KiB headers */
        r = WinHttpOpenRequest(c, L"GET", L"/hugehdr", NULL, NULL, NULL, 0);
        CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0), "send /hugehdr default cap");
        CHECK(!WinHttpReceiveResponse(r, NULL) && GetLastError() == ERROR_WINHTTP_INVALID_SERVER_RESPONSE,
              "default 64KiB cap rejects ~210KiB headers");
        WinHttpCloseHandle(r);

        /* Explicit small cap still rejects */
        r = WinHttpOpenRequest(c, L"GET", L"/hugehdr", NULL, NULL, NULL, 0);
        DWORD small_cap = 4096;
        CHECK(WinHttpSetOption(r, WINHTTP_OPTION_MAX_RESPONSE_HEADER_SIZE, &small_cap, sizeof small_cap), "set max_resp_hdr=4096");
        CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0), "send /hugehdr small cap");
        CHECK(!WinHttpReceiveResponse(r, NULL) && GetLastError() == ERROR_WINHTTP_INVALID_SERVER_RESPONSE,
              "small cap rejects >4KiB headers");
        WinHttpCloseHandle(r);
        WinHttpCloseHandle(c);
        WinHttpCloseHandle(s);
    }

    /* 2. Callback nesting depth > 32 (WINHTTP_MAX_CB_DEPTH removed, stack guard retained) */
    {
        HINTERNET s = WinHttpOpen(L"sib1440-cb", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
        struct deep_cb_ctx ctx = { s, 0, 0, 40 };
        DWORD_PTR cv = (DWORD_PTR)&ctx;
        CHECK(WinHttpSetOption(s, WINHTTP_OPTION_CONTEXT_VALUE, &cv, sizeof cv), "set ctx");
        WinHttpSetStatusCallback(s, deep_cb, WINHTTP_CALLBACK_STATUS_HANDLE_CREATED, 0);
        HINTERNET c = WinHttpConnect(s, L"127.0.0.1", g_srv_port, 0);
        if (c) WinHttpCloseHandle(c);
        CHECK(ctx.max_depth == 40, "callback nesting reached %d (expected 40)", ctx.max_depth);

        /* Unbounded recursion on a 256 KiB stack thread must still stop cleanly via tt_stack_ends(64 KiB) */
        struct deep_cb_ctx uctx = { s, 0, 0, 100000 };
        cv = (DWORD_PTR)&uctx;
        CHECK(WinHttpSetOption(s, WINHTTP_OPTION_CONTEXT_VALUE, &cv, sizeof cv), "set uctx");
        HANDLE th = CreateThread(NULL, 256 * 1024, stack_stop_thread, &uctx, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        CHECK(th != NULL && WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "unbounded callback thread stopped cleanly");
        if (th) CloseHandle(th);
        CHECK(uctx.max_depth > 0 && uctx.max_depth < 100000 && uctx.depth == 0,
              "stack guard stopped recursion cleanly at depth=%d (cur=%d)", uctx.max_depth, uctx.depth);
        WinHttpCloseHandle(s);
    }

    /* 3a. WinHttpWriteProxySettings / ReadProxySettings with 300 IPs (>256) and 80 network keys (>64) */
    {
        typedef DWORD (WINAPI *fn_Write)(HINTERNET, BOOL, T_PROXY_SETTINGS *);
        typedef DWORD (WINAPI *fn_Read)(HINTERNET, const WCHAR *, BOOL, BOOL, DWORD *, BOOL *, T_PROXY_SETTINGS *);
        typedef void  (WINAPI *fn_Free)(T_PROXY_SETTINGS *);
        fn_Write pWrite = (fn_Write)(void *)GetProcAddress(hwh, "WinHttpWriteProxySettings");
        fn_Read  pRead  = (fn_Read)(void *)GetProcAddress(hwh, "WinHttpReadProxySettings");
        fn_Free  pFree  = (fn_Free)(void *)GetProcAddress(hwh, "WinHttpFreeProxySettings");
        CHECK(pWrite && pRead && pFree, "proxy settings exports");
        if (pWrite && pRead && pFree) {
            HINTERNET s = WinHttpOpen(L"sib1440-ps", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
            DWORD ips[300];
            for (int i = 0; i < 300; i++) ips[i] = 0x0A000001u + (DWORD)i;
            T_PROXY_NETWORKING_KEY *keys = (T_PROXY_NETWORKING_KEY *)calloc(80, sizeof *keys);
            for (int i = 0; i < 80; i++) keys[i].pbBuffer[0] = (BYTE)(0x40 + i);
            T_PROXY_SETTINGS ps = { 0 };
            ps.dwStructSize = sizeof ps;
            ps.dwFlags = 1;
            ps.pwszConnectionName = (WCHAR *)L"sib1440-conn";
            ps.dwDetectedInterfaceIpCount = 300;
            ps.pdwDetectedInterfaceIp = ips;
            ps.cNetworkKeys = 80;
            ps.pNetworkKeys = keys;
            DWORD wr = pWrite(s, TRUE, &ps);
            CHECK(wr == 0, "WinHttpWriteProxySettings 300 IPs / 80 keys -> %lu", (unsigned long)wr);
            T_PROXY_SETTINGS out = { 0 };
            DWORD ver = 0; BOOL def = TRUE;
            DWORD rr = pRead(s, L"sib1440-conn", FALSE, FALSE, &ver, &def, &out);
            CHECK(rr == 0 && out.dwDetectedInterfaceIpCount == 300 && out.cNetworkKeys == 80 &&
                  out.pdwDetectedInterfaceIp[299] == 0x0A000001u + 299 &&
                  out.pNetworkKeys[79].pbBuffer[0] == (BYTE)(0x40 + 79),
                  "WinHttpReadProxySettings round-trip rr=%lu ips=%lu keys=%lu",
                  (unsigned long)rr, (unsigned long)out.dwDetectedInterfaceIpCount, (unsigned long)out.cNetworkKeys);
            pFree(&out);
            free(keys);
            WinHttpCloseHandle(s);
        }
    }

    /* 3b & 3c. WinHttpQueryHeaders (>8192 WCHARs) & WinHttpQueryHeadersEx (>4096 WCHARs Unicode & ANSI) */
    {
        typedef DWORD (WINAPI *fn_QHE)(HINTERNET, DWORD, uint64_t, UINT, DWORD *, const void *, void *, DWORD *, void **, DWORD *);
        fn_QHE pQHE = (fn_QHE)(void *)GetProcAddress(hwh, "WinHttpQueryHeadersEx");
        CHECK(pQHE != NULL, "WinHttpQueryHeadersEx export");
        HINTERNET s = WinHttpOpen(L"sib1440-hdr", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
        HINTERNET c = WinHttpConnect(s, L"127.0.0.1", g_srv_port, 0);
        HINTERNET r = WinHttpOpenRequest(c, L"GET", L"/", NULL, NULL, NULL, 0);

        size_t nlen = 9000;
        WCHAR *long_name = (WCHAR *)malloc((nlen + 1) * sizeof(WCHAR));
        char  *long_name_a = (char *)malloc(nlen + 1);
        WCHAR *hdr_line = (WCHAR *)malloc((nlen + 16) * sizeof(WCHAR));
        long_name[0] = L'X'; long_name[1] = L'-';
        long_name_a[0] = 'X'; long_name_a[1] = '-';
        for (size_t i = 2; i < nlen; i++) { long_name[i] = L'h'; long_name_a[i] = 'h'; }
        long_name[nlen] = 0; long_name_a[nlen] = 0;
        memcpy(hdr_line, long_name, nlen * sizeof(WCHAR));
        wcscpy(hdr_line + nlen, L": val9k\r\n");

        CHECK(WinHttpAddRequestHeaders(r, hdr_line, (DWORD)-1L, WINHTTP_ADDREQ_FLAG_ADD), "add 9000-char header");
        WCHAR val[32] = { 0 };
        DWORD vlen = sizeof val;
        CHECK(WinHttpQueryHeaders(r, WINHTTP_QUERY_CUSTOM | WINHTTP_QUERY_FLAG_REQUEST_HEADERS, long_name, val, &vlen, NULL) &&
              !wcscmp(val, L"val9k"), "WinHttpQueryHeaders 9000-char custom name val='%ls'", val);
        if (pQHE) {
            memset(val, 0, sizeof val); vlen = sizeof val;
            const void *pnm = long_name;
            DWORD rc = pQHE(r, WINHTTP_QUERY_CUSTOM | WINHTTP_QUERY_FLAG_REQUEST_HEADERS, 0, 0, NULL, &pnm, val, &vlen, NULL, NULL);
            CHECK(rc == 0 && !wcscmp(val, L"val9k"), "WinHttpQueryHeadersEx W 9000-char rc=%lu val='%ls'", (unsigned long)rc, val);
            memset(val, 0, sizeof val); vlen = sizeof val;
            const void *pnma = long_name_a;
            rc = pQHE(r, WINHTTP_QUERY_CUSTOM | WINHTTP_QUERY_FLAG_REQUEST_HEADERS | 0x01000000u /* WIRE_ENCODING */,
                      0, 0, NULL, &pnma, val, &vlen, NULL, NULL);
            CHECK(rc == 0 && !wcscmp(val, L"val9k"), "WinHttpQueryHeadersEx A 9000-char rc=%lu val='%ls'", (unsigned long)rc, val);
        }
        free(long_name); free(long_name_a); free(hdr_line);
        WinHttpCloseHandle(r); WinHttpCloseHandle(c); WinHttpCloseHandle(s);
    }

    /* 3d. WinHttpGetProxyForUrl with > 32768-char URL (34000 WCHARs) */
    {
        HINTERNET s = WinHttpOpen(L"sib1440-pac", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
        WCHAR pac_url[64];
        swprintf(pac_url, 64, L"http://127.0.0.1:%u/pac", (unsigned)g_srv_port);
        size_t ulen = 34000;
        WCHAR *big_url = (WCHAR *)malloc((ulen + 1) * sizeof(WCHAR));
        const WCHAR *pfx = L"http://example.test/";
        size_t plen = wcslen(pfx);
        memcpy(big_url, pfx, plen * sizeof(WCHAR));
        for (size_t i = plen; i < ulen; i++) big_url[i] = L'x';
        big_url[ulen] = 0;

        WINHTTP_AUTOPROXY_OPTIONS opts = { 0 };
        opts.dwFlags = WINHTTP_AUTOPROXY_CONFIG_URL;
        opts.lpszAutoConfigUrl = pac_url;
        WINHTTP_PROXY_INFO pi = { 0 };
        BOOL ok = WinHttpGetProxyForUrl(s, big_url, &opts, &pi);
        CHECK(ok && pi.dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY && pi.lpszProxy && !wcscmp(pi.lpszProxy, L"127.0.0.1:8888"),
              "WinHttpGetProxyForUrl 34000-char URL ok=%d proxy='%ls'", ok, pi.lpszProxy ? pi.lpszProxy : L"(null)");
        if (pi.lpszProxy) GlobalFree(pi.lpszProxy);
        if (pi.lpszProxyBypass) GlobalFree(pi.lpszProxyBypass);
        free(big_url);
        WinHttpCloseHandle(s);
    }

    /* 3e. WinHttpTimeToSystemTime with > 256-char input */
    {
        WCHAR long_time[320];
        for (int i = 0; i < 270; i++) long_time[i] = L' ';
        wcscpy(long_time + 270, L"Sun, 06 Nov 1994 08:49:37 GMT");
        SYSTEMTIME st = { 0 };
        CHECK(WinHttpTimeToSystemTime(long_time, &st) && st.wYear == 1994 && st.wMonth == 11 && st.wDay == 6,
              "WinHttpTimeToSystemTime >256 chars year=%u", (unsigned)st.wYear);
    }

    /* 4. WINHTTP_OPTION_SECURITY_INFO AEAD/TLS 1.3 aiHash/dwHashStrength/szHash/szExchange/dwExchStrength */
    {
        HINTERNET s = WinHttpOpen(L"sib1440-tls", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
        HINTERNET c = WinHttpConnect(s, L"127.0.0.1", g_tls_port, 0);
        HINTERNET r = WinHttpOpenRequest(c, L"GET", L"/", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
        DWORD sf = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
        CHECK(WinHttpSetOption(r, WINHTTP_OPTION_SECURITY_FLAGS, &sf, sizeof sf), "set sec flags");
        CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL), "TLS request");
        T_WINHTTP_SECURITY_INFO si;
        memset(&si, 0xcc, sizeof si);
        DWORD slen = sizeof si;
        CHECK(WinHttpQueryOption(r, 151 /* WINHTTP_OPTION_SECURITY_INFO */, &si, &slen) && slen == sizeof si,
              "query WINHTTP_OPTION_SECURITY_INFO");
        /* TLS 1.2 GCM or TLS 1.3 AEAD: aiHash==0, dwHashStrength==0, szHash=="" , dwHashLen==0, szExchange=="ECDH", dwExchStrength>0 */
        CHECK(si.ConnectionInfo.aiHash == 0 && si.ConnectionInfo.dwHashStrength == 0 &&
              si.CipherInfo.dwHashLen == 0 && si.CipherInfo.szHash[0] == 0,
              "AEAD hash fields: aiHash=%#lx hashStr=%lu hashLen=%lu szHash='%ls' suite='%ls'",
              (unsigned long)si.ConnectionInfo.aiHash, (unsigned long)si.ConnectionInfo.dwHashStrength,
              (unsigned long)si.CipherInfo.dwHashLen, si.CipherInfo.szHash, si.CipherInfo.szCipherSuite);
        CHECK(si.ConnectionInfo.aiExch == 0xae06u && si.ConnectionInfo.dwExchStrength >= 256 &&
              !wcscmp(si.CipherInfo.szExchange, L"ECDH"),
              "TLS exch fields: aiExch=%#lx exchStr=%lu szExchange='%ls'",
              (unsigned long)si.ConnectionInfo.aiExch, (unsigned long)si.ConnectionInfo.dwExchStrength,
              si.CipherInfo.szExchange);
        WinHttpCloseHandle(r); WinHttpCloseHandle(c); WinHttpCloseHandle(s);
    }

    /* 5a. WinHttpSetOption 200..215 parity (Win11 26100 run18/p24_sweep261) */
    {
        HINTERNET s = WinHttpOpen(L"sib1440-opt", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
        HINTERNET c = WinHttpConnect(s, L"127.0.0.1", g_srv_port, 0);
        HINTERNET r = WinHttpOpenRequest(c, L"GET", L"/", NULL, NULL, NULL, 0);
        DWORD dw = 0; BYTE b = 0;
        static const DWORD invalid_opts[] = { 200, 202, 206, 208, 209, 212, 215 };
        for (size_t i = 0; i < sizeof invalid_opts / sizeof invalid_opts[0]; i++) {
            DWORD o = invalid_opts[i];
            CHECK(!WinHttpSetOption(s, o, &dw, 4) && GetLastError() == ERROR_WINHTTP_INVALID_OPTION,
                  "SetOption(s, %lu) expected 12009", (unsigned long)o);
            CHECK(!WinHttpSetOption(r, o, &dw, 4) && GetLastError() == ERROR_WINHTTP_INVALID_OPTION,
                  "SetOption(r, %lu) expected 12009", (unsigned long)o);
        }
        CHECK(!WinHttpSetOption(s, 201, &dw, 4) && GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_STATE, "opt 201 s 4B");
        CHECK(!WinHttpSetOption(s, 201, &b, 1) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "opt 201 s 1B");
        CHECK(!WinHttpSetOption(c, 201, &dw, 4) && GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_TYPE, "opt 201 c");
        CHECK(!WinHttpSetOption(s, 204, &dw, 4) && GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_TYPE, "opt 204 s");
        CHECK(!WinHttpSetOption(r, 204, &dw, 4) && GetLastError() == ERROR_INVALID_PARAMETER, "opt 204 r");
        CHECK(WinHttpSetOption(s, 205, &dw, 4), "opt 205 s 4B");
        CHECK(!WinHttpSetOption(s, 205, &b, 1) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "opt 205 s 1B");
        CHECK(WinHttpSetOption(s, 210, &b, 1), "opt 210 s 1B");
        CHECK(!WinHttpSetOption(s, 210, &dw, 4) && GetLastError() == ERROR_INVALID_PARAMETER, "opt 210 s 4B");
        CHECK(WinHttpSetOption(s, 211, &dw, 4), "opt 211 s 4B");
        CHECK(!WinHttpSetOption(s, 211, &b, 1) && GetLastError() == ERROR_INVALID_PARAMETER, "opt 211 s 1B");
        WinHttpCloseHandle(r); WinHttpCloseHandle(c); WinHttpCloseHandle(s);
    }

    /* 5b. WINHTTP_OPTION_HANDLE_TYPE for K_RESOLVER (=4) and K_SOCKET (=5, classified.tsv:23723) */
    {
        typedef DWORD (WINAPI *fn_CreateRes)(HINTERNET, HINTERNET *);
        fn_CreateRes pCreateRes = (fn_CreateRes)(void *)GetProcAddress(hwh, "WinHttpCreateProxyResolver");
        HINTERNET sa = WinHttpOpen(L"sib1440-ht", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC);
        HINTERNET res = NULL;
        CHECK(pCreateRes && pCreateRes(sa, &res) == 0 && res != NULL, "create proxy resolver");
        if (res) {
            DWORD ht = 0, hl = sizeof ht;
            CHECK(WinHttpQueryOption(res, WINHTTP_OPTION_HANDLE_TYPE, &ht, &hl) && ht == 4,
                  "resolver handle type=%lu (expected 4)", (unsigned long)ht);
            WinHttpCloseHandle(res);
        }
        WinHttpCloseHandle(sa);

        HINTERNET s = WinHttpOpen(L"sib1440-ws", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
        HINTERNET c = WinHttpConnect(s, L"127.0.0.1", g_srv_port, 0);
        HINTERNET r = WinHttpOpenRequest(c, L"GET", L"/ws", NULL, NULL, NULL, 0);
        CHECK(WinHttpSetOption(r, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, NULL, 0), "ws opt");
        CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL), "ws upgrade");
        HINTERNET ws = WinHttpWebSocketCompleteUpgrade(r, 0);
        CHECK(ws != NULL, "WinHttpWebSocketCompleteUpgrade");
        if (ws) {
            DWORD ht = 0, hl = sizeof ht;
            CHECK(WinHttpQueryOption(ws, WINHTTP_OPTION_HANDLE_TYPE, &ht, &hl) && ht == 5,
                  "websocket handle type=%lu (expected 5)", (unsigned long)ht);
            WinHttpCloseHandle(ws);
        }
        WinHttpCloseHandle(r); WinHttpCloseHandle(c); WinHttpCloseHandle(s);
    }

    /* 5c. S134-OPEN-2 (S134-RP-02): WinHttpQueryHeaders clears LastError=0 on success
     * and rejects RAW_HEADERS(_CRLF) | FLAG_(SYSTEMTIME|NUMBER|NUMBER64) with 12154 before send */
    {
        HINTERNET s = WinHttpOpen(L"sib1440-s134", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
        HINTERNET c = WinHttpConnect(s, L"127.0.0.1", g_srv_port, 0);
        HINTERNET r = WinHttpOpenRequest(c, L"GET", L"/s134", NULL, NULL, NULL, 0);
        CHECK(WinHttpAddRequestHeaders(r, L"X-S134: alpha\r\n", (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD),
              "s134 add req hdr 1");
        CHECK(WinHttpAddRequestHeaders(r, L"X-S134: beta\r\n", (DWORD)-1, WINHTTP_ADDREQ_FLAG_COALESCE_WITH_COMMA),
              "s134 add req hdr 2");

        WCHAR wbuf[128];
        DWORD len = sizeof wbuf;
        SetLastError(ERROR_FILE_NOT_FOUND);
        CHECK(WinHttpQueryHeaders(r, WINHTTP_QUERY_CUSTOM | WINHTTP_QUERY_FLAG_REQUEST_HEADERS,
                                  L"X-S134", wbuf, &len, WINHTTP_NO_HEADER_INDEX) &&
              GetLastError() == 0 && !wcscmp(wbuf, L"alpha, beta"),
              "s134 QueryHeaders request custom clears LastError=0 (gle=%lu val='%ls')",
              (unsigned long)GetLastError(), wbuf);

        len = sizeof wbuf;
        SetLastError(ERROR_FILE_NOT_FOUND);
        CHECK(WinHttpQueryHeaders(r, WINHTTP_QUERY_REQUEST_METHOD,
                                  WINHTTP_HEADER_NAME_BY_INDEX, wbuf, &len, WINHTTP_NO_HEADER_INDEX) &&
              GetLastError() == 0 && !wcscmp(wbuf, L"GET"),
              "s134 QueryHeaders REQUEST_METHOD clears LastError=0 (gle=%lu)", (unsigned long)GetLastError());

        /* Invalid modifier combos on RAW_HEADERS / RAW_HEADERS_CRLF must return 12154 BEFORE send (not 12019) */
        static const DWORD bad_combos[] = {
            WINHTTP_QUERY_RAW_HEADERS      | WINHTTP_QUERY_FLAG_SYSTEMTIME,
            WINHTTP_QUERY_RAW_HEADERS_CRLF | WINHTTP_QUERY_FLAG_SYSTEMTIME,
            WINHTTP_QUERY_RAW_HEADERS      | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_QUERY_RAW_HEADERS_CRLF | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_QUERY_RAW_HEADERS      | 0x08000000u /* WINHTTP_QUERY_FLAG_NUMBER64 */,
            WINHTTP_QUERY_RAW_HEADERS_CRLF | 0x08000000u /* WINHTTP_QUERY_FLAG_NUMBER64 */,
            WINHTTP_QUERY_RAW_HEADERS_CRLF | WINHTTP_QUERY_FLAG_REQUEST_HEADERS | WINHTTP_QUERY_FLAG_SYSTEMTIME,
        };
        for (size_t i = 0; i < sizeof bad_combos / sizeof bad_combos[0]; i++) {
            BYTE tmp[64];
            DWORD tlen = sizeof tmp;
            SetLastError(0);
            BOOL ok = WinHttpQueryHeaders(r, bad_combos[i], WINHTTP_HEADER_NAME_BY_INDEX,
                                          tmp, &tlen, WINHTTP_NO_HEADER_INDEX);
            CHECK(!ok && GetLastError() == ERROR_WINHTTP_INVALID_QUERY_REQUEST,
                  "s134 bad_combos[%zu] level=%#lx expected 12154 (ok=%d gle=%lu)",
                  i, (unsigned long)bad_combos[i], ok, (unsigned long)GetLastError());
        }

        /* Valid response-only query before send must still return ERROR_WINHTTP_INCORRECT_HANDLE_STATE (12019) */
        DWORD sc = 0, scl = sizeof sc;
        SetLastError(0);
        CHECK(!WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                   WINHTTP_HEADER_NAME_BY_INDEX, &sc, &scl, WINHTTP_NO_HEADER_INDEX) &&
              GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_STATE,
              "s134 pre-send STATUS_CODE still 12019 (gle=%lu)", (unsigned long)GetLastError());

        /* Post-response FLAG_NUMBER / FLAG_NUMBER64 / FLAG_SYSTEMTIME QueryHeaders must also clear LastError to 0 */
        CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL), "s134 send/recv");
        sc = 0; scl = sizeof sc;
        SetLastError(ERROR_FILE_NOT_FOUND);
        CHECK(WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                  WINHTTP_HEADER_NAME_BY_INDEX, &sc, &scl, WINHTTP_NO_HEADER_INDEX) &&
              sc == 200 && GetLastError() == 0,
              "s134 post-response STATUS_CODE|NUMBER clears LastError=0 (sc=%lu gle=%lu)",
              (unsigned long)sc, (unsigned long)GetLastError());

        uint64_t cl64 = 0; DWORD cl64_len = sizeof cl64;
        SetLastError(ERROR_FILE_NOT_FOUND);
        CHECK(WinHttpQueryHeaders(r, WINHTTP_QUERY_CONTENT_LENGTH | 0x08000000u /* WINHTTP_QUERY_FLAG_NUMBER64 */,
                                  WINHTTP_HEADER_NAME_BY_INDEX, &cl64, &cl64_len, WINHTTP_NO_HEADER_INDEX) &&
              cl64 == 2 && GetLastError() == 0,
              "s134 post-response CONTENT_LENGTH|NUMBER64 clears LastError=0 (cl64=%llu gle=%lu)",
              (unsigned long long)cl64, (unsigned long)GetLastError());

        SYSTEMTIME lm = { 0 }; DWORD lml = sizeof lm;
        SetLastError(ERROR_FILE_NOT_FOUND);
        CHECK(WinHttpQueryHeaders(r, WINHTTP_QUERY_LAST_MODIFIED | WINHTTP_QUERY_FLAG_SYSTEMTIME,
                                  WINHTTP_HEADER_NAME_BY_INDEX, &lm, &lml, WINHTTP_NO_HEADER_INDEX) &&
              lm.wYear == 1994 && GetLastError() == 0,
              "s134 post-response LAST_MODIFIED|SYSTEMTIME clears LastError=0 (yr=%u gle=%lu)",
              (unsigned)lm.wYear, (unsigned long)GetLastError());

        WinHttpCloseHandle(r); WinHttpCloseHandle(c); WinHttpCloseHandle(s);
    }
}

/* ---- HTTPAPI tests ---- */
static SOCKET connect_loopback(WORD port)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
    DWORD tmo = 4000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tmo, sizeof tmo);
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tmo, sizeof tmo);
    struct sockaddr_in a = { 0 };
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    if (connect(s, (struct sockaddr *)&a, sizeof a) != 0) { closesocket(s); return INVALID_SOCKET; }
    return s;
}

static ULONG recv_http_req_timeout(HANDLE q, PHTTP_REQUEST buf, ULONG buf_sz, ULONG *got_out, DWORD timeout_ms)
{
    OVERLAPPED ov = { 0 };
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ov.hEvent) return ERROR_OUTOFMEMORY;
    ULONG rc = HttpReceiveHttpRequest(q, HTTP_NULL_ID, 0, buf, buf_sz, NULL, &ov);
    if (rc == ERROR_IO_PENDING) {
        if (WaitForSingleObject(ov.hEvent, timeout_ms) != WAIT_OBJECT_0) {
            CancelIoEx(q, &ov);
            DWORD dummy = 0;
            GetOverlappedResult(q, &ov, &dummy, TRUE);
            CloseHandle(ov.hEvent);
            return ERROR_TIMEOUT;
        }
        DWORD bytes = 0;
        if (!GetOverlappedResult(q, &ov, &bytes, FALSE)) {
            DWORD err = GetLastError();
            CloseHandle(ov.hEvent);
            return err;
        }
        if (got_out) *got_out = bytes;
        CloseHandle(ov.hEvent);
        return NO_ERROR;
    }
    CloseHandle(ov.hEvent);
    return rc;
}

static void test_httpapi_fixes(void)
{
    HMODULE hh = LoadLibraryW(L"httpapi.dll");
    CHECK(hh != NULL, "httpapi.dll loaded");
    if (!hh) return;

    typedef ULONG (WINAPI *fn_PrepareUrl)(void *, ULONG, const WCHAR *, WCHAR **);
    typedef ULONG (WINAPI *fn_FindGroup)(const WCHAR *, HANDLE, HTTP_URL_GROUP_ID *);
    fn_PrepareUrl pPrep = (fn_PrepareUrl)(void *)GetProcAddress(hh, "HttpPrepareUrl");
    fn_FindGroup  pFind = (fn_FindGroup)(void *)GetProcAddress(hh, "HttpFindUrlGroupId");
    CHECK(pPrep && pFind, "HttpPrepareUrl/HttpFindUrlGroupId exports");

    /* 6a. HttpPrepareUrl > 32768 WCHARs (36000) */
    if (pPrep) {
        size_t ulen = 36000;
        WCHAR *big = (WCHAR *)malloc((ulen + 1) * sizeof(WCHAR));
        const WCHAR *pfx = L"http://127.0.0.1:8080/";
        size_t plen = wcslen(pfx);
        memcpy(big, pfx, plen * sizeof(WCHAR));
        for (size_t i = plen; i < ulen; i++) big[i] = L'z';
        big[ulen] = 0;
        WCHAR *prep = NULL;
        ULONG rc = pPrep(NULL, 0, big, &prep);
        CHECK(rc == NO_ERROR && prep != NULL && wcslen(prep) == ulen && memcmp(prep, big, ulen * sizeof(WCHAR)) == 0,
              "HttpPrepareUrl 36000 chars rc=%lu", (unsigned long)rc);
        if (prep) HeapFree(GetProcessHeap(), 0, prep);
        free(big);
    }

    HTTPAPI_VERSION v2 = HTTPAPI_VERSION_2;
    CHECK(HttpInitialize(v2, HTTP_INITIALIZE_SERVER, NULL) == NO_ERROR, "HttpInitialize v2");

    HTTP_SERVER_SESSION_ID sid = 0;
    HTTP_URL_GROUP_ID gid = 0;
    HANDLE q = NULL;
    CHECK(HttpCreateServerSession(v2, &sid, 0) == NO_ERROR, "HttpCreateServerSession");
    CHECK(HttpCreateUrlGroup(sid, &gid, 0) == NO_ERROR, "HttpCreateUrlGroup");
    CHECK(HttpCreateRequestQueue(v2, NULL, NULL, 0, &q) == NO_ERROR, "HttpCreateRequestQueue");

    HTTP_BINDING_INFO bi = { 0 };
    bi.Flags.Present = 1;
    bi.RequestQueueHandle = q;
    CHECK(HttpSetUrlGroupProperty(gid, HttpServerBindingProperty, &bi, sizeof bi) == NO_ERROR, "bind queue");

    /* Find an available port with weak wildcard so arbitrary Host headers route cleanly */
    WORD port = 0;
    WCHAR url_w[128];
    for (WORD p = 43210; p < 43310; p++) {
        swprintf(url_w, 128, L"http://*:%u/", (unsigned)p);
        if (HttpAddUrlToUrlGroup(gid, url_w, 0x1440ULL, 0) == NO_ERROR) { port = p; break; }
    }
    CHECK(port != 0, "HttpAddUrlToUrlGroup ephemeral port");
    if (!port) goto done;

    /* 6b. HttpFindUrlGroupId resolves our registered group + rejects bad pointer / empty URL cleanly */
    if (pFind) {
        HTTP_URL_GROUP_ID found_gid = 0;
        ULONG rc = pFind(url_w, q, &found_gid);
        CHECK(rc == NO_ERROR && found_gid == gid, "HttpFindUrlGroupId rc=%lu gid=%llu (want %llu)",
              (unsigned long)rc, (unsigned long long)found_gid, (unsigned long long)gid);
        CHECK(pFind(L"", q, &found_gid) == ERROR_INVALID_PARAMETER, "HttpFindUrlGroupId empty URL -> 87");
        void *noacc = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
        if (noacc) {
            CHECK(pFind((const WCHAR *)noacc, q, &found_gid) == ERROR_NOACCESS,
                  "HttpFindUrlGroupId PAGE_NOACCESS URL -> 998");
            VirtualFree(noacc, 0, MEM_RELEASE);
        }
    }

    /* 6c. > 256 unknown headers (300) AND > 64 KiB total headers (~76 KiB) */
    {
        SOCKET cli = connect_loopback(port);
        CHECK(cli != INVALID_SOCKET, "connect 300 hdrs");
        size_t cap = 128 * 1024;
        char *wire = (char *)malloc(cap);
        int off = snprintf(wire, cap, "GET /hdrs HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n", (unsigned)port);
        for (int i = 0; i < 300; i++) {
            off += snprintf(wire + off, cap - (size_t)off, "X-H-%03d: ", i);
            memset(wire + off, 'a' + (i % 26), 240);
            off += 240;
            memcpy(wire + off, "\r\n", 2);
            off += 2;
        }
        memcpy(wire + off, "\r\n", 2);
        off += 2;
        CHECK(off > 70000, "wire header block >70 KiB (%d)", off);
        CHECK(send_all(cli, wire, off) == off, "send 300 hdrs");
        free(wire);

        ULONG buf_sz = 196 * 1024;
        BYTE *rbuf = (BYTE *)malloc(buf_sz);
        ULONG got = 0;
        ULONG rc = recv_http_req_timeout(q, (PHTTP_REQUEST)rbuf, buf_sz, &got, 800);
        HTTP_REQUEST_V2 *req = (HTTP_REQUEST_V2 *)rbuf;
        CHECK(rc == NO_ERROR && req->Headers.UnknownHeaderCount == 300,
              "300 hdrs (>64KiB) rc=%lu unk=%u", (unsigned long)rc, (unsigned)req->Headers.UnknownHeaderCount);
        if (rc == NO_ERROR) {
            HTTP_RESPONSE resp = { 0 };
            resp.StatusCode = 200; resp.pReason = "OK"; resp.ReasonLength = 2;
            HttpSendHttpResponse(q, req->RequestId, HTTP_SEND_RESPONSE_FLAG_DISCONNECT, &resp, NULL, NULL, NULL, 0, NULL, NULL);
        }
        free(rbuf);
        closesocket(cli);
    }

    /* 6d. > 16000-byte URL (20000) AND > 2048-byte Host (3000) */
    {
        SOCKET cli = connect_loopback(port);
        CHECK(cli != INVALID_SOCKET, "connect long url+host");
        size_t ulen = 20000, hlen = 3000;
        char *wire = (char *)malloc(ulen + hlen + 256);
        int off = 0;
        memcpy(wire + off, "GET /", 5); off += 5;
        memset(wire + off, 'u', ulen - 1); off += (int)(ulen - 1);
        memcpy(wire + off, " HTTP/1.1\r\nHost: ", 17); off += 17;
        memset(wire + off, 'h', hlen); off += (int)hlen;
        off += snprintf(wire + off, 64, ":%u\r\n\r\n", (unsigned)port);
        CHECK(send_all(cli, wire, off) == off, "send long url+host");
        free(wire);

        ULONG buf_sz = 128 * 1024;
        BYTE *rbuf = (BYTE *)malloc(buf_sz);
        ULONG got = 0;
        ULONG rc = recv_http_req_timeout(q, (PHTTP_REQUEST)rbuf, buf_sz, &got, 800);
        HTTP_REQUEST_V2 *req = (HTTP_REQUEST_V2 *)rbuf;
        CHECK(rc == NO_ERROR && req->RawUrlLength == (USHORT)ulen,
              "20000B URL + 3000B Host rc=%lu rawlen=%u", (unsigned long)rc, (unsigned)req->RawUrlLength);
        if (rc == NO_ERROR) {
            HTTP_RESPONSE resp = { 0 };
            resp.StatusCode = 200; resp.pReason = "OK"; resp.ReasonLength = 2;
            HttpSendHttpResponse(q, req->RequestId, HTTP_SEND_RESPONSE_FLAG_DISCONNECT, &resp, NULL, NULL, NULL, 0, NULL, NULL);
        }
        free(rbuf);
        closesocket(cli);
    }

    /* 6e. Chunked POST with >256 KiB chunk extension (300 KiB) AND >256 KiB trailer line + 300 trailers (R1 #1) */
    {
        SOCKET cli = connect_loopback(port);
        CHECK(cli != INVALID_SOCKET, "connect chunked ext+trailers");
        size_t ext_len = 300 * 1024;
        size_t tr_big_len = 280 * 1024;
        size_t cap = ext_len + tr_big_len + 32 * 1024;
        char *wire = (char *)malloc(cap);
        int off = snprintf(wire, cap,
            "POST /chunked HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=", (unsigned)port);
        memset(wire + off, 'e', ext_len); off += (int)ext_len;
        memcpy(wire + off, "\r\nhello\r\n0\r\nX-BigTr: ", 21); off += 21;
        memset(wire + off, 't', tr_big_len); off += (int)tr_big_len;
        memcpy(wire + off, "\r\n", 2); off += 2;
        for (int i = 0; i < 300; i++)
            off += snprintf(wire + off, cap - (size_t)off, "X-Tr-%03d: tval\r\n", i);
        memcpy(wire + off, "\r\n", 2); off += 2;
        CHECK(send_all(cli, wire, off) == off, "send chunked 300KiB ext + 280KiB/300 trailers");
        free(wire);

        BYTE rbuf[4096];
        ULONG got = 0;
        ULONG rc = recv_http_req_timeout(q, (PHTTP_REQUEST)rbuf, sizeof rbuf, &got, 2000);
        HTTP_REQUEST_V2 *req = (HTTP_REQUEST_V2 *)rbuf;
        CHECK(rc == NO_ERROR, "recv chunked request rc=%lu", (unsigned long)rc);
        if (rc == NO_ERROR) {
            char body[64] = { 0 };
            ULONG bgot = 0;
            ULONG brc = HttpReceiveRequestEntityBody(q, req->RequestId, 0, body, sizeof body, &bgot, NULL);
            ULONG eof_got = 0;
            ULONG eof_rc = HttpReceiveRequestEntityBody(q, req->RequestId, 0, body + bgot, sizeof body - bgot, &eof_got, NULL);
            CHECK(brc == NO_ERROR && bgot == 5 && !memcmp(body, "hello", 5) && eof_rc == ERROR_HANDLE_EOF,
                  "chunked 300KiB ext+trailers brc=%lu bgot=%lu eof_rc=%lu", (unsigned long)brc, (unsigned long)bgot, (unsigned long)eof_rc);
            HTTP_RESPONSE resp = { 0 };
            resp.StatusCode = 200; resp.pReason = "OK"; resp.ReasonLength = 2;
            HttpSendHttpResponse(q, req->RequestId, HTTP_SEND_RESPONSE_FLAG_DISCONNECT, &resp, NULL, NULL, NULL, 0, NULL, NULL);
        }
        closesocket(cli);
    }

    /* 6e2. URL exceeding HTTP_COOKED_URL USHORT ABI limit (>32767 chars) returns clean HTTP 400 without hang/orphan (R1 #2) */
    {
        SOCKET cli = connect_loopback(port);
        CHECK(cli != INVALID_SOCKET, "connect >32767 URL");
        size_t ulen = 34000;
        char *wire = (char *)malloc(ulen + 256);
        int off = 0;
        memcpy(wire + off, "GET /", 5); off += 5;
        memset(wire + off, 'w', ulen - 1); off += (int)(ulen - 1);
        off += snprintf(wire + off, 128, " HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n\r\n", (unsigned)port);
        CHECK(send_all(cli, wire, off) == off, "send >32767 URL");
        free(wire);
        char resp[256] = { 0 };
        int rn = recv(cli, resp, (int)sizeof resp - 1, 0);
        CHECK(rn > 0 && strncmp(resp, "HTTP/1.1 400 ", 13) == 0,
              ">32767 URL clean 400 rn=%d resp='%.32s'", rn, resp);
        closesocket(cli);
    }

    /* 6f. Fragment cache with > 16000-char URL (20000 WCHARs) */
    {
        size_t ulen = 20000;
        WCHAR *furl = (WCHAR *)malloc((ulen + 1) * sizeof(WCHAR));
        const WCHAR *pfx = L"http://127.0.0.1:8080/frag/";
        size_t plen = wcslen(pfx);
        memcpy(furl, pfx, plen * sizeof(WCHAR));
        for (size_t i = plen; i < ulen; i++) furl[i] = L'f';
        furl[ulen] = 0;

        const char payload[] = "frag20k";
        HTTP_DATA_CHUNK ch = { 0 };
        ch.DataChunkType = HttpDataChunkFromMemory;
        ch.FromMemory.pBuffer = (void *)payload;
        ch.FromMemory.BufferLength = (ULONG)strlen(payload);
        HTTP_CACHE_POLICY cp = { HttpCachePolicyUserInvalidates, 0 };
        CHECK(HttpAddFragmentToCache(q, furl, &ch, &cp, NULL) == NO_ERROR, "HttpAddFragmentToCache 20000 chars");
        char out[32] = { 0 };
        ULONG br = 0;
        CHECK(HttpReadFragmentFromCache(q, furl, NULL, out, sizeof out, &br, NULL) == NO_ERROR &&
              br == strlen(payload) && !memcmp(out, payload, br),
              "HttpReadFragmentFromCache 20000 chars br=%lu", (unsigned long)br);
        CHECK(HttpFlushResponseCache(q, furl, 0, NULL) == NO_ERROR, "HttpFlushResponseCache 20000 chars");
        free(furl);
    }

done:
    HttpCloseRequestQueue(q);
    if (pFind && port) {
        HTTP_URL_GROUP_ID closed_gid = 0;
        CHECK(pFind(url_w, q, &closed_gid) == ERROR_INVALID_HANDLE, "HttpFindUrlGroupId closed queue -> 6");
    }
    HttpCloseUrlGroup(gid);
    HttpCloseServerSession(sid);
    HttpTerminate(HTTP_INITIALIZE_SERVER, NULL);
}

int main(void)
{
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);

    /* Start loopback HTTP/PAC/WS server */
    g_srv_sock = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { 0 };
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int al = sizeof a;
    CHECK(bind(g_srv_sock, (struct sockaddr *)&a, al) == 0 && listen(g_srv_sock, 8) == 0 &&
          getsockname(g_srv_sock, (struct sockaddr *)&a, &al) == 0, "bind http srv");
    g_srv_port = ntohs(a.sin_port);
    HANDLE h_http = CreateThread(NULL, 0, http_srv_thread, NULL, 0, NULL);

    /* Start loopback Schannel TLS server */
    HCRYPTPROV tls_prov = 0;
    g_tls_cert = make_self_signed(&tls_prov);
    CHECK(g_tls_cert != NULL, "self-signed TLS cert");
    g_tls_sock = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in ta = { 0 };
    ta.sin_family = AF_INET;
    ta.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int tal = sizeof ta;
    CHECK(bind(g_tls_sock, (struct sockaddr *)&ta, tal) == 0 && listen(g_tls_sock, 4) == 0 &&
          getsockname(g_tls_sock, (struct sockaddr *)&ta, &tal) == 0, "bind tls srv");
    g_tls_port = ntohs(ta.sin_port);
    HANDLE h_tls = CreateThread(NULL, 0, tls_srv_thread, NULL, 0, NULL);

    test_winhttp_fixes();
    test_httpapi_fixes();

    closesocket(g_srv_sock);
    closesocket(g_tls_sock);
    if (h_http) { WaitForSingleObject(h_http, 3000); CloseHandle(h_http); }
    if (h_tls) { WaitForSingleObject(h_tls, 3000); CloseHandle(h_tls); }
    if (g_tls_cert) CertFreeCertificateContext(g_tls_cert);
    if (tls_prov) CryptReleaseContext(tls_prov, 0);
    WSACleanup();

    if (fails) { printf("TEST_SIB_WINHTTP_HTTPAPI_1440 FAILED (%d)\n", fails); return 1; }
    printf("TEST_SIB_WINHTTP_HTTPAPI_1440 OK\n");
    return 0;
}
