/*
 * Wave 1363 regression test: Network, HTTP, TLS, Crypto, Registry & Winsock Wave 1-3 Sibling Closure.
 * Covers: W3D-1, W3D-9, W3D-10, W2C-2, W2C-4, W2C-16/21, SIB-SD-10, W3D-6/7/8/14,
 *         W3D-11, W2C-10/11/12, W2B-6, W3D-12, W2D-1, webservices_xml GUID braces.
 */
#define COBJMACROS
#define SECURITY_WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <wininet.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <security.h>
#include <schannel.h>
#include <windns.h>
#include <urlmon.h>
#include <sddl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* WinHTTP prototypes (winhttp.h clashes with wininet.h in MinGW) */
#define WINHTTP_ACCESS_TYPE_NO_PROXY 1
#define WINHTTP_OPTION_SECURITY_FLAGS 31
#define WINHTTP_OPTION_REDIRECT_POLICY 88
#define WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS 2
HINTERNET WINAPI WinHttpOpen(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
HINTERNET WINAPI WinHttpConnect(HINTERNET, LPCWSTR, INTERNET_PORT, DWORD);
HINTERNET WINAPI WinHttpOpenRequest(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
BOOL WINAPI WinHttpSetOption(HINTERNET, DWORD, LPVOID, DWORD);
BOOL WINAPI WinHttpSendRequest(HINTERNET, LPCWSTR, DWORD, LPVOID, DWORD, DWORD, DWORD_PTR);
BOOL WINAPI WinHttpWriteData(HINTERNET, LPCVOID, DWORD, LPDWORD);
BOOL WINAPI WinHttpReceiveResponse(HINTERNET, LPVOID);
BOOL WINAPI WinHttpQueryHeaders(HINTERNET, DWORD, LPCWSTR, LPVOID, LPDWORD, LPDWORD);
BOOL WINAPI WinHttpQueryDataAvailable(HINTERNET, LPDWORD);
BOOL WINAPI WinHttpReadData(HINTERNET, LPVOID, DWORD, LPDWORD);
BOOL WINAPI WinHttpCloseHandle(HINTERNET);

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

#ifndef ERROR_INTERNET_HTTPS_TO_HTTP_ON_REDIR
#define ERROR_INTERNET_HTTPS_TO_HTTP_ON_REDIR 12040
#endif
#ifndef ERROR_WINHTTP_REDIRECT_FAILED
#define ERROR_WINHTTP_REDIRECT_FAILED 12156
#endif
#ifndef AI_FQDN
#define AI_FQDN 0x00020000
#endif
#ifndef REG_NOTIFY_THREAD_AGNOSTIC
#define REG_NOTIFY_THREAD_AGNOSTIC 0x10000000
#endif
#ifndef INET_E_REDIRECT_FAILED
#define INET_E_REDIRECT_FAILED ((HRESULT)0x800C0014)
#endif
#ifndef BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION
#define BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION 1
#endif
#ifndef SP_PROT_DTLS1_2_CLIENT
#define SP_PROT_DTLS1_2_CLIENT 0x00080000
#endif
#ifndef SP_PROT_DTLS1_2_SERVER
#define SP_PROT_DTLS1_2_SERVER 0x00040000
#endif

typedef LONG NTSTATUS_;
typedef struct {
    union { NTSTATUS_ Status; void *Pointer; };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_;

/* =========================================================================
 * Helper: self-signed certificate creation with optional SAN extension
 * ========================================================================= */
static PCCERT_CONTEXT make_self_signed_cert(const WCHAR *subject_x500, const WCHAR *san_dns)
{
    BYTE subj_buf[512];
    DWORD subj_len = sizeof(subj_buf);
    if (!CertStrToNameW(X509_ASN_ENCODING, subject_x500, CERT_X500_NAME_STR, NULL, subj_buf, &subj_len, NULL))
        return NULL;
    CERT_NAME_BLOB subj = { subj_len, subj_buf };

    CERT_EXTENSIONS exts = { 0, NULL };
    CERT_EXTENSION ext = { 0 };
    BYTE san_der[512];
    DWORD san_len = sizeof(san_der);
    if (san_dns) {
        CERT_ALT_NAME_ENTRY entry = { 0 };
        entry.dwAltNameChoice = CERT_ALT_NAME_DNS_NAME;
        entry.pwszDNSName = (LPWSTR)san_dns;
        CERT_ALT_NAME_INFO ani = { 1, &entry };
        if (!CryptEncodeObject(X509_ASN_ENCODING, X509_ALTERNATE_NAME, &ani, san_der, &san_len))
            return NULL;
        ext.pszObjId = (LPSTR)"2.5.29.17";
        ext.fCritical = FALSE;
        ext.Value.cbData = san_len;
        ext.Value.pbData = san_der;
        exts.cExtension = 1;
        exts.rgExtension = &ext;
    }

    HCRYPTPROV prov = 0;
    WCHAR cname[64];
    static LONG seq = 0;
    swprintf(cname, 64, L"w1363_cert_%lu_%ld", GetCurrentProcessId(), InterlockedIncrement(&seq));
    if (!CryptAcquireContextW(&prov, cname, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET))
        return NULL;
    HCRYPTKEY key = 0;
    if (!CryptGenKey(prov, AT_KEYEXCHANGE, (2048u << 16) | CRYPT_EXPORTABLE, &key)) {
        CryptReleaseContext(prov, 0);
        return NULL;
    }
    CryptDestroyKey(key);
    CRYPT_KEY_PROV_INFO kpi = { 0 };
    kpi.pwszContainerName = cname;
    kpi.pwszProvName = (LPWSTR)MS_ENH_RSA_AES_PROV_W;
    kpi.dwProvType = PROV_RSA_AES;
    kpi.dwKeySpec = AT_KEYEXCHANGE;
    PCCERT_CONTEXT cc = CertCreateSelfSignCertificate(prov, &subj, 0, &kpi, NULL, NULL, NULL, san_dns ? &exts : NULL);
    CryptReleaseContext(prov, 0);
    return cc;
}

/* =========================================================================
 * 1 & 2. W3D-1 (HTTPS->HTTP downgrade) + W3D-9 (303, 307/308 rewind, long cookie)
 * ========================================================================= */
static volatile LONG g_srv_stop = 0;
static WORD g_http_port = 0;
static WORD g_tls_port = 0;
static PCCERT_CONTEXT g_srv_cert = NULL;

static int recv_http_req(SOCKET s, char *buf, int cap, char *method, char *path,
                         char *cookie_out, int cookie_cap, char *body_out, int body_cap, int *body_len_out)
{
    int total = 0;
    char *hdr_end = NULL;
    while (total < cap - 1) {
        int r = recv(s, buf + total, cap - 1 - total, 0);
        if (r <= 0) break;
        total += r;
        buf[total] = 0;
        hdr_end = strstr(buf, "\r\n\r\n");
        if (hdr_end) break;
    }
    if (!hdr_end) return 0;
    method[0] = path[0] = cookie_out[0] = 0;
    sscanf(buf, "%15s %255s", method, path);
    int cl = 0;
    const char *p = buf;
    while (p < hdr_end) {
        const char *eol = strstr(p, "\r\n");
        if (!eol || eol > hdr_end) break;
        if (_strnicmp(p, "Content-Length:", 15) == 0) {
            cl = atoi(p + 15);
        } else if (_strnicmp(p, "Cookie:", 7) == 0) {
            const char *v = p + 7;
            while (v < eol && (*v == ' ' || *v == '\t')) v++;
            int n = (int)(eol - v);
            if (n >= cookie_cap) n = cookie_cap - 1;
            memcpy(cookie_out, v, n);
            cookie_out[n] = 0;
        }
        p = eol + 2;
    }
    int have = total - (int)((hdr_end + 4) - buf);
    int copy_n = have < body_cap - 1 ? have : body_cap - 1;
    if (copy_n > 0) memcpy(body_out, hdr_end + 4, copy_n);
    while (have < cl && have < body_cap - 1) {
        int r = recv(s, body_out + have, (cl - have < body_cap - 1 - have) ? (cl - have) : (body_cap - 1 - have), 0);
        if (r <= 0) break;
        have += r;
    }
    body_out[have < body_cap ? have : body_cap - 1] = 0;
    *body_len_out = have;
    return 1;
}

static volatile LONG g_downgraded;   /* requests that came in clear text after an https one */
static DWORD WINAPI http_server_thread(void *arg)
{
    SOCKET ls = (SOCKET)(ULONG_PTR)arg;
    while (!InterlockedCompareExchange(&g_srv_stop, 0, 0)) {
        fd_set fds; FD_ZERO(&fds); FD_SET(ls, &fds);
        struct timeval tv = { 0, 50000 };
        if (select(0, &fds, NULL, NULL, &tv) <= 0) continue;
        SOCKET c = accept(ls, NULL, NULL);
        if (c == INVALID_SOCKET) continue;
        DWORD rto = 2000;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof(rto));
        char buf[16384], method[16], path[256], cookie[8192], body[1024];
        int blen = 0;
        if (recv_http_req(c, buf, sizeof(buf), method, path, cookie, sizeof(cookie), body, sizeof(body), &blen)) {
            char resp[16384];
            int rlen = 0;
            if (strcmp(path, "/to-https") == 0) {
                rlen = snprintf(resp, sizeof(resp),
                    "HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1:%u/downgrade\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    (unsigned)g_tls_port);
            } else if (strcmp(path, "/downgraded") == 0) {
                InterlockedIncrement(&g_downgraded);
                rlen = snprintf(resp, sizeof(resp),
                    "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nDOWNGRADED");
            } else if (strcmp(path, "/redir303") == 0) {
                rlen = snprintf(resp, sizeof(resp),
                    "HTTP/1.1 303 See Other\r\nLocation: /echo-method\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            } else if (strcmp(path, "/echo-method") == 0) {
                rlen = snprintf(resp, sizeof(resp),
                    "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                    strlen(method), method);
            } else if (strcmp(path, "/redir307") == 0) {
                rlen = snprintf(resp, sizeof(resp),
                    "HTTP/1.1 307 Temporary Redirect\r\nLocation: /echo-body\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            } else if (strcmp(path, "/redir308") == 0) {
                rlen = snprintf(resp, sizeof(resp),
                    "HTTP/1.1 308 Permanent Redirect\r\nLocation: /echo-body\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            } else if (strcmp(path, "/echo-body") == 0) {
                char out[1100];
                int olen = snprintf(out, sizeof(out), "%s:%s", method, body);
                rlen = snprintf(resp, sizeof(resp),
                    "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", olen, out);
            } else if (strcmp(path, "/secret/redir") == 0) {
                rlen = snprintf(resp, sizeof(resp),
                    "HTTP/1.1 302 Found\r\nLocation: /public/cookies\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            } else if (strcmp(path, "/public/cookies") == 0) {
                rlen = snprintf(resp, sizeof(resp),
                    "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                    strlen(cookie), cookie);
            } else {
                rlen = snprintf(resp, sizeof(resp),
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            }
            send(c, resp, rlen, 0);
        }
        closesocket(c);
    }
    return 0;
}

static DWORD WINAPI tls_server_thread(void *arg)
{
    SOCKET ls = (SOCKET)(ULONG_PTR)arg;
    SCHANNEL_CRED sc = { 0 };
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.cCreds = 1;
    sc.paCred = &g_srv_cert;
    sc.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
    CredHandle cred;
    TimeStamp ts;
    if (AcquireCredentialsHandleW(NULL, (LPWSTR)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &sc, NULL, NULL, &cred, &ts) != SEC_E_OK)
        return 1;

    while (!InterlockedCompareExchange(&g_srv_stop, 0, 0)) {
        fd_set fds; FD_ZERO(&fds); FD_SET(ls, &fds);
        struct timeval tv = { 0, 50000 };
        if (select(0, &fds, NULL, NULL, &tv) <= 0) continue;
        SOCKET c = accept(ls, NULL, NULL);
        if (c == INVALID_SOCKET) continue;
        DWORD rto = 3000;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof(rto));

        CtxtHandle ctx;
        int have_ctx = 0;
        BYTE inbuf[16384];
        DWORD inlen = 0;
        SECURITY_STATUS st = SEC_I_CONTINUE_NEEDED;
        while (st == SEC_I_CONTINUE_NEEDED || st == SEC_E_INCOMPLETE_MESSAGE) {
            if (inlen == 0 || st == SEC_E_INCOMPLETE_MESSAGE) {
                int r = recv(c, (char *)inbuf + inlen, (int)(sizeof(inbuf) - inlen), 0);
                if (r <= 0) { st = SEC_E_INTERNAL_ERROR; break; }
                inlen += (DWORD)r;
            }
            SecBuffer ib[2] = { { inlen, SECBUFFER_TOKEN, inbuf }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBufferDesc ibd = { SECBUFFER_VERSION, 2, ib };
            BYTE obuf[16384];
            SecBuffer ob[1] = { { sizeof(obuf), SECBUFFER_TOKEN, obuf } };
            SecBufferDesc obd = { SECBUFFER_VERSION, 1, ob };
            ULONG attr = 0;
            st = AcceptSecurityContext(&cred, have_ctx ? &ctx : NULL, &ibd, 0, SECURITY_NATIVE_DREP, &ctx, &obd, &attr, &ts);
            if (st == SEC_E_INCOMPLETE_MESSAGE) continue;
            have_ctx = 1;
            if (ob[0].cbBuffer > 0) send(c, (const char *)ob[0].pvBuffer, (int)ob[0].cbBuffer, 0);
            if (ib[1].BufferType == SECBUFFER_EXTRA && ib[1].cbBuffer > 0) {
                memmove(inbuf, inbuf + (inlen - ib[1].cbBuffer), ib[1].cbBuffer);
                inlen = ib[1].cbBuffer;
            } else inlen = 0;
        }
        if (st == SEC_E_OK) {
            /* Read encrypted HTTP request (enough to see headers) */
            SecPkgContext_StreamSizes sz = { 0 };
            QueryContextAttributes(&ctx, SECPKG_ATTR_STREAM_SIZES, &sz);
            int got_req = 0;
            while (!got_req) {
                if (inlen == 0) {
                    int r = recv(c, (char *)inbuf, sizeof(inbuf), 0);
                    if (r <= 0) break;
                    inlen = (DWORD)r;
                }
                SecBuffer db[4] = {
                    { inlen, SECBUFFER_DATA, inbuf },
                    { 0, SECBUFFER_EMPTY, NULL },
                    { 0, SECBUFFER_EMPTY, NULL },
                    { 0, SECBUFFER_EMPTY, NULL }
                };
                SecBufferDesc dbd = { SECBUFFER_VERSION, 4, db };
                SECURITY_STATUS ds = DecryptMessage(&ctx, &dbd, 0, NULL);
                if (ds == SEC_E_INCOMPLETE_MESSAGE) {
                    int r = recv(c, (char *)inbuf + inlen, (int)(sizeof(inbuf) - inlen), 0);
                    if (r <= 0) break;
                    inlen += (DWORD)r;
                    continue;
                }
                if (ds != SEC_E_OK) break;
                got_req = 1;
            }
            if (got_req) {
                char msg[512];
                int mlen = snprintf(msg, sizeof(msg),
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:%u/downgraded\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    (unsigned)g_http_port);
                BYTE enc[2048];
                memcpy(enc + sz.cbHeader, msg, mlen);
                SecBuffer eb[4] = {
                    { sz.cbHeader, SECBUFFER_STREAM_HEADER, enc },
                    { (DWORD)mlen, SECBUFFER_DATA, enc + sz.cbHeader },
                    { sz.cbTrailer, SECBUFFER_STREAM_TRAILER, enc + sz.cbHeader + mlen },
                    { 0, SECBUFFER_EMPTY, NULL }
                };
                SecBufferDesc ebd = { SECBUFFER_VERSION, 4, eb };
                if (EncryptMessage(&ctx, 0, &ebd, 0) == SEC_E_OK) {
                    send(c, (const char *)enc, (int)(eb[0].cbBuffer + eb[1].cbBuffer + eb[2].cbBuffer), 0);
                }
            }
        }
        if (have_ctx) DeleteSecurityContext(&ctx);
        closesocket(c);
    }
    FreeCredentialsHandle(&cred);
    return 0;
}

static SOCKET make_listener(WORD *port_out)
{
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa = { 0 };
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(ls, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(ls, 16) != 0) {
        closesocket(ls); return INVALID_SOCKET;
    }
    int sl = sizeof(sa);
    getsockname(ls, (struct sockaddr *)&sa, &sl);
    *port_out = ntohs(sa.sin_port);
    return ls;
}

static int winhttp_read_body(HINTERNET req, char *out, int cap)
{
    int tot = 0;
    for (;;) {
        DWORD avail = 0, got = 0;
        if (!WinHttpQueryDataAvailable(req, &avail) || !avail) break;
        if (tot + (int)avail >= cap) avail = (DWORD)(cap - 1 - tot);
        if (!avail) break;
        if (!WinHttpReadData(req, out + tot, avail, &got) || !got) break;
        tot += (int)got;
    }
    out[tot] = 0;
    return tot;
}

static int wininet_read_body(HINTERNET req, char *out, int cap)
{
    int tot = 0;
    for (;;) {
        DWORD got = 0;
        if (tot >= cap - 1) break;
        if (!InternetReadFile(req, out + tot, (DWORD)(cap - 1 - tot), &got) || !got) break;
        tot += (int)got;
    }
    out[tot] = 0;
    return tot;
}

static void test_http_redirects_and_cookies(void)
{
    g_srv_cert = make_self_signed_cert(L"CN=127.0.0.1", L"127.0.0.1");
    CHECK(g_srv_cert != NULL, "make_self_signed_cert for local TLS server");
    SOCKET hls = make_listener(&g_http_port);
    SOCKET tls = make_listener(&g_tls_port);
    CHECK(hls != INVALID_SOCKET && tls != INVALID_SOCKET, "listeners created");
    if (hls == INVALID_SOCKET || tls == INVALID_SOCKET || !g_srv_cert) return;

    InterlockedExchange(&g_srv_stop, 0);
    HANDLE ht = CreateThread(NULL, 0, http_server_thread, (void *)(ULONG_PTR)hls, 0, NULL);
    HANDLE tt = CreateThread(NULL, 0, tls_server_thread, (void *)(ULONG_PTR)tls, 0, NULL);

    /* --- W3D-1: WinINet follows an HTTPS->HTTP redirect, with and without 0x8000 (WinHTTP does not) --- */
    HINTERNET hi = InternetOpenA("w1363", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    CHECK(hi != NULL, "InternetOpenA");
    if (hi) {
        HINTERNET hc = InternetConnectA(hi, "127.0.0.1", g_tls_port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
        HINTERNET hr = HttpOpenRequestA(hc, "GET", "/downgrade", NULL, NULL, NULL, INTERNET_FLAG_SECURE, 0);
        DWORD sf = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
        InternetSetOptionA(hr, INTERNET_OPTION_SECURITY_FLAGS, &sf, sizeof(sf));
        SetLastError(0);
        BOOL ok = HttpSendRequestA(hr, NULL, 0, NULL, 0);
        DWORD err = GetLastError();
        /* Windows 11 26100: q1440.wininet.HttpSendRequest.https_to_http.flags_0 */
        DWORD status = 0, cb = sizeof status;
        HttpQueryInfoA(hr, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &status, &cb, NULL);
        CHECK(ok && err == 0 && status == 200 && g_downgraded == 1,
              "WinINet default follows the HTTPS->HTTP redirect (ok=%d err=%lu status=%lu, %ld requests in clear text)", ok, err, status, g_downgraded);
        InternetCloseHandle(hr);

        /* With INTERNET_FLAG_IGNORE_REDIRECT_TO_HTTP (0x8000) it succeeds */
        hr = HttpOpenRequestA(hc, "GET", "/downgrade", NULL, NULL, NULL,
                              INTERNET_FLAG_SECURE | INTERNET_FLAG_IGNORE_REDIRECT_TO_HTTP, 0);
        InternetSetOptionA(hr, INTERNET_OPTION_SECURITY_FLAGS, &sf, sizeof(sf));
        ok = HttpSendRequestA(hr, NULL, 0, NULL, 0);
        char body[256] = {0};
        if (ok) wininet_read_body(hr, body, sizeof(body));
        CHECK(ok && strcmp(body, "DOWNGRADED") == 0,
              "WinINet with IGNORE_REDIRECT_TO_HTTP allows downgrade (ok=%d err=%lu body='%s')", ok, GetLastError(), body);
        InternetCloseHandle(hr);
        InternetCloseHandle(hc);

        /* W3D-9c: path-scoped long cookie (>4500B) must NOT leak from /secret/redir to /public/cookies when app_ck == true */
        char base_secret[128];
        snprintf(base_secret, sizeof(base_secret), "http://127.0.0.1:%u/secret/redir", (unsigned)g_http_port);
        char long_val[4600];
        memcpy(long_val, "secbig=", 7);
        memset(long_val + 7, 'Z', 4500);
        strcpy(long_val + 4507, "; path=/secret");
        CHECK(InternetSetCookieA(base_secret, NULL, long_val), "InternetSetCookieA long path-scoped cookie");

        HINTERNET hcp = InternetConnectA(hi, "127.0.0.1", g_http_port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
        HINTERNET hrp = HttpOpenRequestA(hcp, "GET", "/secret/redir", NULL, NULL, NULL, 0, 0);
        ok = HttpSendRequestA(hrp, "Cookie: appck=1\r\n", (DWORD)-1, NULL, 0);
        char cbody[8192] = {0};
        if (ok) wininet_read_body(hrp, cbody, sizeof(cbody));
        CHECK(ok && strstr(cbody, "appck=1") != NULL && strstr(cbody, "secbig=") == NULL,
              "W3D-9 long cookie scoped to /secret must not leak to /public/cookies (ok=%d body_len=%zu has_app=%d has_sec=%d)",
              ok, strlen(cbody), strstr(cbody, "appck=1") != NULL, strstr(cbody, "secbig=") != NULL);
        InternetCloseHandle(hrp);
        InternetCloseHandle(hcp);
        InternetCloseHandle(hi);
    }

    /* --- W3D-1 & W3D-9: WinHTTP http->https->http downgrade block, 303 method reset, 307/308 streaming rewind --- */
    HINTERNET ws = WinHttpOpen(L"w1363", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    CHECK(ws != NULL, "WinHttpOpen");
    if (ws) {
        HINTERNET wc = WinHttpConnect(ws, L"127.0.0.1", g_http_port, 0);
        /* http -> https -> http downgrade must be blocked by DISALLOW_HTTPS_TO_HTTP (default) */
        HINTERNET wr = WinHttpOpenRequest(wc, L"GET", L"/to-https", NULL, NULL, NULL, 0);
        DWORD sf = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
        WinHttpSetOption(wr, WINHTTP_OPTION_SECURITY_FLAGS, &sf, sizeof(sf));
        InterlockedExchange(&g_downgraded, 0);
        SetLastError(0);
        BOOL ok = WinHttpSendRequest(wr, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(wr, NULL);
        DWORD err = GetLastError();
        /* Windows 11 26100: ok=1 err=0 (own-tests/classified.tsv:20851); the status and that nothing goes out are inferred */
        DWORD status = 0, cb = sizeof status;
        WinHttpQueryHeaders(wr, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, NULL, &status, &cb, NULL);
        CHECK(ok && err == 0 && status == 302 && g_downgraded == 0,
              "WinHTTP DISALLOW_HTTPS_TO_HTTP stops the http->https->http chain (ok=%d err=%lu status=%lu, %ld requests in clear text)", ok, err, status, g_downgraded);
        WinHttpCloseHandle(wr);

        /* With REDIRECT_POLICY_ALWAYS (2), http -> https -> http succeeds */
        wr = WinHttpOpenRequest(wc, L"GET", L"/to-https", NULL, NULL, NULL, 0);
        DWORD pol = WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS;
        WinHttpSetOption(wr, WINHTTP_OPTION_REDIRECT_POLICY, &pol, sizeof(pol));
        WinHttpSetOption(wr, WINHTTP_OPTION_SECURITY_FLAGS, &sf, sizeof(sf));
        ok = WinHttpSendRequest(wr, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(wr, NULL);
        char body[256] = {0};
        if (ok) winhttp_read_body(wr, body, sizeof(body));
        CHECK(ok && strcmp(body, "DOWNGRADED") == 0,
              "WinHTTP REDIRECT_POLICY_ALWAYS allows http->https->http (ok=%d err=%lu body='%s')", ok, GetLastError(), body);
        WinHttpCloseHandle(wr);

        /* W3D-9a: 303 See Other must switch PUT / PATCH / DELETE to GET */
        const WCHAR *verbs[3] = { L"PUT", L"PATCH", L"DELETE" };
        for (int i = 0; i < 3; i++) {
            wr = WinHttpOpenRequest(wc, verbs[i], L"/redir303", NULL, NULL, NULL, 0);
            const char *payload = (i < 2) ? "abc" : NULL;
            DWORD plen = payload ? 3 : 0;
            ok = WinHttpSendRequest(wr, NULL, 0, (void *)payload, plen, plen, 0) && WinHttpReceiveResponse(wr, NULL);
            body[0] = 0;
            if (ok) winhttp_read_body(wr, body, sizeof(body));
            CHECK(ok && strcmp(body, "GET") == 0,
                  "W3D-9 303 See Other resets %ls to GET (ok=%d body='%s')", verbs[i], ok, body);
            WinHttpCloseHandle(wr);
        }

        /* W3D-9b: 307/308 rewindable streaming upload via WinHttpWriteData */
        const struct { const WCHAR *verb; const WCHAR *path; const char *want; } rw[2] = {
            { L"POST", L"/redir307", "POST:hello_world!" },
            { L"PUT",  L"/redir308", "PUT:hello_world!"  }
        };
        for (int i = 0; i < 2; i++) {
            wr = WinHttpOpenRequest(wc, rw[i].verb, rw[i].path, NULL, NULL, NULL, 0);
            DWORD w1 = 0, w2 = 0;
            ok = WinHttpSendRequest(wr, NULL, 0, NULL, 0, 12, 0) &&
                 WinHttpWriteData(wr, "hello_", 6, &w1) && w1 == 6 &&
                 WinHttpWriteData(wr, "world!", 6, &w2) && w2 == 6 &&
                 WinHttpReceiveResponse(wr, NULL);
            body[0] = 0;
            if (ok) winhttp_read_body(wr, body, sizeof(body));
            CHECK(ok && strcmp(body, rw[i].want) == 0,
                  "W3D-9 %ls %ls streaming rewind (ok=%d err=%lu body='%s' want='%s')",
                  rw[i].verb, rw[i].path, ok, GetLastError(), body, rw[i].want);
            WinHttpCloseHandle(wr);
        }

        WinHttpCloseHandle(wc);
        WinHttpCloseHandle(ws);
    }

    InterlockedExchange(&g_srv_stop, 1);
    closesocket(hls);
    closesocket(tls);
    WaitForSingleObject(ht, 5000); CloseHandle(ht);
    WaitForSingleObject(tt, 5000); CloseHandle(tt);
    CertFreeCertificateContext(g_srv_cert);
    g_srv_cert = NULL;
}

/* =========================================================================
 * 3. W3D-10: TLS wildcard, punycode, IPv6 CN canonical, IDN, DTLS SECPKG_CRED_BOTH
 * ========================================================================= */
static DWORD check_ssl_name(PCCERT_CONTEXT cc, const WCHAR *host)
{
    CERT_CHAIN_PARA cp = { sizeof(cp) };
    PCCERT_CHAIN_CONTEXT chain = NULL;
    if (!CertGetCertificateChain(NULL, cc, NULL, NULL, &cp, 0, NULL, &chain) || !chain)
        return (DWORD)-1;
    SSL_EXTRA_CERT_CHAIN_POLICY_PARA ep = { 0 };
    ep.cbSize = sizeof(ep);
    ep.dwAuthType = AUTHTYPE_SERVER;
    ep.fdwChecks = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
    ep.pwszServerName = (WCHAR *)host;
    CERT_CHAIN_POLICY_PARA pp = { sizeof(pp), 0, &ep };
    CERT_CHAIN_POLICY_STATUS ps = { sizeof(ps) };
    BOOL ok = CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain, &pp, &ps);
    CertFreeCertificateChain(chain);
    return ok ? ps.dwError : (DWORD)-1;
}

static void test_tls_matching_and_dtls(void)
{
    /* Partial wildcard in <3 labels: f*.com MUST NOT match foo.com */
    PCCERT_CONTEXT c1 = make_self_signed_cert(L"CN=f*.com", L"f*.com");
    CHECK(c1 != NULL, "cert f*.com");
    if (c1) {
        CHECK(check_ssl_name(c1, L"foo.com") == (DWORD)CERT_E_CN_NO_MATCH,
              "W3D-10 f*.com must not match foo.com");
        CertFreeCertificateContext(c1);
    }

    /* Wildcard inside xn-- punycode label MUST NOT match */
    PCCERT_CONTEXT c2 = make_self_signed_cert(L"CN=xn--*.example.com", L"xn--*.example.com");
    CHECK(c2 != NULL, "cert xn--*.example.com");
    if (c2) {
        CHECK(check_ssl_name(c2, L"xn--mnchen-3ya.example.com") == (DWORD)CERT_E_CN_NO_MATCH,
              "W3D-10 xn--*.example.com must not match");
        CertFreeCertificateContext(c2);
    }

    /* IPv6 CN fallback canonical comparison (::1 vs 0:0:0:0:0:0:0:1 and [::1]) */
    PCCERT_CONTEXT c3 = make_self_signed_cert(L"CN=::1", NULL);
    CHECK(c3 != NULL, "cert CN=::1");
    if (c3) {
        CHECK(check_ssl_name(c3, L"0:0:0:0:0:0:0:1") == 0,
              "W3D-10 IPv6 CN ::1 matches non-canonical 0:0:0:0:0:0:0:1");
        CHECK(check_ssl_name(c3, L"[0:0:0:0:0:0:0:1]") == 0,
              "W3D-10 IPv6 CN ::1 matches bracketed [0:0:0:0:0:0:0:1]");
        CHECK(check_ssl_name(c3, L"::2") == (DWORD)CERT_E_CN_NO_MATCH,
              "W3D-10 IPv6 CN ::1 rejects ::2");
        CertFreeCertificateContext(c3);
    }

    /* IDN Unicode hostname -> IdnToAscii before SAN matching */
    PCCERT_CONTEXT c4 = make_self_signed_cert(L"CN=xn--mnchen-3ya.de", L"xn--mnchen-3ya.de");
    CHECK(c4 != NULL, "cert IDN xn--mnchen-3ya.de");
    if (c4) {
        static const WCHAR w_munchen[] = { 'm', 0x00FC, 'n', 'c', 'h', 'e', 'n', '.', 'd', 'e', 0 };
        CHECK(check_ssl_name(c4, w_munchen) == 0,
              "W3D-10 Unicode hostname münchen.de matches SAN xn--mnchen-3ya.de");
        CertFreeCertificateContext(c4);
    }

    /* SECPKG_CRED_BOTH DTLS credential attaches trust store */
    SCHANNEL_CRED sc = { 0 };
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.grbitEnabledProtocols = SP_PROT_DTLS1_2_CLIENT | SP_PROT_DTLS1_2_SERVER;
    CredHandle hcred;
    TimeStamp ts;
    SECURITY_STATUS st = AcquireCredentialsHandleW(NULL, (LPWSTR)UNISP_NAME_W, SECPKG_CRED_BOTH, NULL, &sc, NULL, NULL, &hcred, &ts);
    CHECK(st == SEC_E_OK, "W3D-10 SECPKG_CRED_BOTH DTLS AcquireCredentialsHandleW st=0x%08lx", (unsigned long)st);
    if (st == SEC_E_OK) FreeCredentialsHandle(&hcred);
}

/* =========================================================================
 * 4, 5, 6. W2C-2 (CNG auth_info), W2C-4 (CryptRegisterOIDInfo), W2C-16/21 (crypt probes/caps)
 * ========================================================================= */
static void test_crypto_safety(void)
{
    /* W2C-2: AES-GCM & AES-CCM round-trip + invalid auth_info handling */
    BCRYPT_ALG_HANDLE alg = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, NULL, 0) == 0, "BCryptOpenAlgorithmProvider AES");
    if (alg) {
        const WCHAR *modes[2] = { BCRYPT_CHAIN_MODE_GCM, BCRYPT_CHAIN_MODE_CCM };
        for (int mi = 0; mi < 2; mi++) {
            CHECK(BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, (PUCHAR)modes[mi], (ULONG)((wcslen(modes[mi]) + 1) * 2), 0) == 0,
                  "set mode %d", mi);
            BYTE key_bytes[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
            BCRYPT_KEY_HANDLE hk = NULL;
            CHECK(BCryptGenerateSymmetricKey(alg, &hk, NULL, 0, key_bytes, sizeof(key_bytes), 0) == 0, "gen key %d", mi);
            if (hk) {
                BYTE nonce[12] = { 1,2,3,4,5,6,7,8,9,10,11,12 };
                BYTE aad[5] = { 'a','a','d','0','1' };
                BYTE pt[16] = "hello_aead_test";
                BYTE ct[16] = {0}, dec[16] = {0}, tag[16] = {0};
                BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai;
                BCRYPT_INIT_AUTH_MODE_INFO(ai);
                ai.pbNonce = nonce; ai.cbNonce = sizeof(nonce);
                ai.pbAuthData = aad; ai.cbAuthData = sizeof(aad);
                ai.pbTag = tag; ai.cbTag = sizeof(tag);
                ULONG outlen = 0;
                CHECK(BCryptEncrypt(hk, pt, sizeof(pt), &ai, NULL, 0, ct, sizeof(ct), &outlen, 0) == 0 && outlen == sizeof(pt),
                      "W2C-2 AEAD encrypt mode %d", mi);
                CHECK(BCryptDecrypt(hk, ct, sizeof(ct), &ai, NULL, 0, dec, sizeof(dec), &outlen, 0) == 0 &&
                      outlen == sizeof(pt) && memcmp(dec, pt, sizeof(pt)) == 0,
                      "W2C-2 AEAD decrypt mode %d", mi);
                /* Invalid tag length & unmapped tag pointer must return STATUS_INVALID_PARAMETER */
                ai.cbTag = 99;
                CHECK(BCryptEncrypt(hk, pt, sizeof(pt), &ai, NULL, 0, ct, sizeof(ct), &outlen, 0) == (NTSTATUS)0xC000000DL,
                      "W2C-2 bad cbTag rejected");
                ai.cbTag = 16; ai.pbTag = (PUCHAR)(ULONG_PTR)0x1000;
                CHECK(BCryptEncrypt(hk, pt, sizeof(pt), &ai, NULL, 0, ct, sizeof(ct), &outlen, 0) == (NTSTATUS)0xC000000DL,
                      "W2C-2 unmapped pbTag rejected");
                BCryptDestroyKey(hk);
            }
        }
        BCryptCloseAlgorithmProvider(alg, 0);
    }

    /* W2C-4: CryptRegisterOIDInfo / CryptUnregisterOIDInfo cbSize validation */
    CRYPT_OID_INFO oi = { 0 };
    oi.cbSize = 12;
    oi.pszOID = "1.2.3.4.5.6.1363";
    oi.dwGroupId = 1;
    CHECK(!CryptRegisterOIDInfo(&oi, 0), "W2C-4 CryptRegisterOIDInfo bad cbSize rejected");
    CHECK(!CryptUnregisterOIDInfo(&oi), "W2C-4 CryptUnregisterOIDInfo bad cbSize rejected");
    oi.cbSize = sizeof(oi);
    oi.pwszName = L"W1363TestOID";
    CHECK(CryptRegisterOIDInfo(&oi, 0), "W2C-4 CryptRegisterOIDInfo valid");
    CHECK(CryptUnregisterOIDInfo(&oi), "W2C-4 CryptUnregisterOIDInfo valid");

    /* W2C-16 & W2C-21: Crypt*Message* count caps, NULL element checks, bad pointer probes */
    CRYPT_SIGN_MESSAGE_PARA smp = { 0 };
    smp.cbSize = sizeof(smp);
    smp.dwMsgEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    smp.cMsgCert = 70000;
    const CERT_CONTEXT *null_cert = NULL;
    smp.rgpMsgCert = &null_cert;
    DWORD out_len = 0;
    CHECK(!CryptSignMessage(&smp, FALSE, 0, NULL, NULL, NULL, &out_len),
          "W2C-16 CryptSignMessage cMsgCert > 65536 rejected");
    smp.cMsgCert = 1;
    CHECK(!CryptSignMessage(&smp, FALSE, 0, NULL, NULL, NULL, &out_len),
          "W2C-16 CryptSignMessage NULL rgpMsgCert[0] rejected");

    CRYPT_ENCRYPT_MESSAGE_PARA emp = { 0 };
    emp.cbSize = sizeof(emp);
    emp.dwMsgEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    CHECK(!CryptEncryptMessage(&emp, 70000, &null_cert, (const BYTE *)"a", 1, NULL, &out_len),
          "W2C-16 CryptEncryptMessage count > 65536 rejected");
    CHECK(!CryptEncryptMessage(&emp, 1, &null_cert, (const BYTE *)"a", 1, NULL, &out_len),
          "W2C-16 CryptEncryptMessage NULL cert rejected");
    CHECK(!CryptEncryptMessage((CRYPT_ENCRYPT_MESSAGE_PARA *)(ULONG_PTR)0x1000, 0, NULL, NULL, 0, NULL, &out_len),
          "W2C-16 CryptEncryptMessage unmapped para rejected");

    CRYPT_HASH_MESSAGE_PARA hmp = { 0 };
    hmp.cbSize = sizeof(hmp);
    hmp.dwMsgEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    CHECK(!CryptHashMessage(&hmp, TRUE, 70000, (const BYTE **)(ULONG_PTR)0x1000, (DWORD *)(ULONG_PTR)0x1000, NULL, &out_len, NULL, NULL),
          "W2C-16 CryptHashMessage count > 65536 rejected");

    CRYPT_VERIFY_MESSAGE_PARA vmp = { 0 };
    vmp.cbSize = sizeof(vmp);
    vmp.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    CHECK(!CryptVerifyMessageSignature(&vmp, 0, (const BYTE *)(ULONG_PTR)0x1000, 16, NULL, &out_len, NULL),
          "W2C-16 CryptVerifyMessageSignature unmapped blob rejected");

    /* W2C-21: CertVerifyCTLUsage & CryptSetKeyIdentifierProperty bad args */
    CTL_USAGE cu = { 1, (LPSTR *)(ULONG_PTR)0x1000 };
    CTL_VERIFY_USAGE_STATUS st = { sizeof(st) };
    CHECK(!CertVerifyCTLUsage(X509_ASN_ENCODING, CTL_ANY_SUBJECT_TYPE, (void *)(ULONG_PTR)0x1000, &cu, 0, NULL, &st),
          "W2C-21 CertVerifyCTLUsage bad pointers rejected");
    CRYPT_HASH_BLOB bad_kid = { 16, (BYTE *)(ULONG_PTR)0x1000 };
    CHECK(!CryptSetKeyIdentifierProperty(&bad_kid, 1, 0, NULL, NULL, NULL),
          "W2C-21 CryptSetKeyIdentifierProperty unmapped pbData rejected");
}

/* =========================================================================
 * 7 & 8. SIB-SD-10 + W3D-6/7/8/14 (Registry)
 * ========================================================================= */
typedef NTSTATUS_ (WINAPI *pNtNotifyChangeKey)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK_ *, ULONG, BOOLEAN, void *, ULONG, BOOLEAN);

struct SyncNotifyArg {
    HKEY hk;
    IO_STATUS_BLOCK_ iosb;
    NTSTATUS_ ret;
    HANDLE ready_ev;
};

static DWORD WINAPI sync_notify_thread(void *p)
{
    struct SyncNotifyArg *a = (struct SyncNotifyArg *)p;
    pNtNotifyChangeKey fn = (pNtNotifyChangeKey)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtNotifyChangeKey");
    SetEvent(a->ready_ev);
    a->ret = fn(a->hk, NULL, NULL, NULL, &a->iosb, REG_NOTIFY_CHANGE_LAST_SET, FALSE, NULL, 0, FALSE);
    return 0;
}

static void test_registry(void)
{
    WCHAR base[128];
    swprintf(base, 128, L"Software\\TitaniaW1363_%lu", GetCurrentProcessId());
    HKEY hbase = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, base, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hbase, NULL) == 0,
          "create base reg key");
    if (!hbase) return;

    /* --- SIB-SD-10: tt_key_dup_access --- */
    {
        HKEY hk = NULL;
        CHECK(RegCreateKeyExW(hbase, L"SDTest", 0, NULL, 0, KEY_ALL_ACCESS | WRITE_DAC, NULL, &hk, NULL) == 0, "create SDTest");
        if (hk) {
            /* DACL: Deny KEY_SET_VALUE to Everyone, Allow KEY_READ | READ_CONTROL to Everyone */
            PSECURITY_DESCRIPTOR sd = NULL;
            CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(D;;0x0002;;;WD)(A;;KR;;;WD)", SDDL_REVISION_1, &sd, NULL),
                  "SDDL parse");
            if (sd) {
                CHECK(RegSetKeySecurity(hk, DACL_SECURITY_INFORMATION, sd) == 0, "RegSetKeySecurity");
                LocalFree(sd);
            }
            HKEY hro = NULL;
            CHECK(RegOpenKeyExW(hbase, L"SDTest", 0, KEY_READ, &hro) == 0, "open SDTest KEY_READ");
            if (hro) {
                HANDLE dup = NULL;
                /* Invalid specific bit 0x00000040 and 0x00000100 (KEY_WOW64_64KEY) must be rejected */
                CHECK(!DuplicateHandle(GetCurrentProcess(), hro, GetCurrentProcess(), &dup, KEY_READ | 0x00000040, FALSE, 0),
                      "SIB-SD-10 invalid specific bit 0x40 rejected");
                CHECK(!DuplicateHandle(GetCurrentProcess(), hro, GetCurrentProcess(), &dup, KEY_READ | KEY_WOW64_64KEY, FALSE, 0),
                      "SIB-SD-10 invalid specific bit 0x100 rejected");
                /* ACCESS_SYSTEM_SECURITY without SeSecurityPrivilege must be rejected */
                CHECK(!DuplicateHandle(GetCurrentProcess(), hro, GetCurrentProcess(), &dup, KEY_READ | ACCESS_SYSTEM_SECURITY, FALSE, 0),
                      "SIB-SD-10 ACCESS_SYSTEM_SECURITY rejected without privilege");
                /* MAXIMUM_ALLOWED | KEY_SET_VALUE must fail against DACL denying KEY_SET_VALUE */
                CHECK(!DuplicateHandle(GetCurrentProcess(), hro, GetCurrentProcess(), &dup, MAXIMUM_ALLOWED | KEY_SET_VALUE, FALSE, 0),
                      "SIB-SD-10 MAXIMUM_ALLOWED|KEY_SET_VALUE rejected by DACL");
                /* MAXIMUM_ALLOWED alone succeeds with read-only rights */
                CHECK(DuplicateHandle(GetCurrentProcess(), hro, GetCurrentProcess(), &dup, MAXIMUM_ALLOWED, FALSE, 0) && dup,
                      "SIB-SD-10 MAXIMUM_ALLOWED succeeds");
                if (dup) {
                    DWORD v = 1;
                    CHECK(RegSetValueExW((HKEY)dup, L"x", 0, REG_DWORD, (const BYTE *)&v, 4) == ERROR_ACCESS_DENIED,
                          "SIB-SD-10 MAXIMUM_ALLOWED dup denies write");
                    RegCloseKey((HKEY)dup);
                }
                RegCloseKey(hro);
            }
            /* Restore permissive DACL so cleanup can delete SDTest */
            PSECURITY_DESCRIPTOR sd_all = NULL;
            if (ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;KA;;;WD)", SDDL_REVISION_1, &sd_all, NULL)) {
                RegSetKeySecurity(hk, DACL_SECURITY_INFORMATION, sd_all);
                LocalFree(sd_all);
            }
            RegCloseKey(hk);
        }
        /* Downgrade of KEY_ALL_ACCESS handle via DuplicateHandle(..., KEY_READ) must enforce KEY_READ */
        HKEY hfull = NULL;
        if (RegCreateKeyExW(hbase, L"Downgrade", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hfull, NULL) == 0) {
            HANDLE hlow = NULL;
            CHECK(DuplicateHandle(GetCurrentProcess(), hfull, GetCurrentProcess(), &hlow, KEY_READ, FALSE, 0) && hlow,
                  "SIB-SD-10 downgrade dup succeeds");
            if (hlow) {
                DWORD v = 7;
                CHECK(RegSetValueExW((HKEY)hlow, L"x", 0, REG_DWORD, (const BYTE *)&v, 4) == ERROR_ACCESS_DENIED,
                      "SIB-SD-10 downgraded handle rejects write");
                RegCloseKey((HKEY)hlow);
            }
            RegCloseKey(hfull);
        }
    }

    /* --- W3D-6: REG_LINK relative open, reopen, and type=6 check --- */
    {
        HKEY htgt = NULL, hsub = NULL;
        CHECK(RegCreateKeyExW(hbase, L"LinkTarget\\Sub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hsub, NULL) == 0, "create LinkTarget\\Sub");
        DWORD val = 42;
        if (hsub) {
            CHECK(RegSetValueExW(hsub, L"V", 0, REG_DWORD, (const BYTE *)&val, 4) == 0, "set target value");
            RegCloseKey(hsub);
        }
        if (RegOpenKeyExW(hbase, L"LinkTarget", 0, KEY_ALL_ACCESS, &htgt) == 0) {
            DWORD v2 = 99;
            RegSetValueExW(htgt, L"RootV", 0, REG_DWORD, (const BYTE *)&v2, 4);
            RegCloseKey(htgt);
        }

        /* Build canonical 64-bit HKLM\Software\TitaniaW1363Link_<pid> target (NH-52: REG_LINK does not WOW64-redirect) */
        WCHAR ml_base[128], target_nt[256];
        swprintf(ml_base, 128, L"Software\\TitaniaW1363Link_%lu", GetCurrentProcessId());
        HKEY hml = NULL, hml_sub = NULL;
        CHECK(RegCreateKeyExW(HKEY_LOCAL_MACHINE, ml_base, 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS | KEY_WOW64_64KEY, NULL, &hml, NULL) == 0,
              "create HKLM volatile link target");
        if (hml) {
            DWORD rv = 99;
            RegSetValueExW(hml, L"RootV", 0, REG_DWORD, (const BYTE *)&rv, 4);
            if (RegCreateKeyExW(hml, L"Sub", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hml_sub, NULL) == 0) {
                RegSetValueExW(hml_sub, L"V", 0, REG_DWORD, (const BYTE *)&val, 4);
                RegCloseKey(hml_sub);
            }
            swprintf(target_nt, 256, L"\\REGISTRY\\MACHINE\\%ls", ml_base);

            HKEY hlnk = NULL;
            CHECK(RegCreateKeyExW(hbase, L"MyLink", 0, NULL, REG_OPTION_VOLATILE | REG_OPTION_CREATE_LINK,
                                  KEY_ALL_ACCESS, NULL, &hlnk, NULL) == 0, "create REG_LINK");
            if (hlnk) {
                CHECK(RegSetValueExW(hlnk, L"SymbolicLinkValue", 0, REG_LINK,
                                     (const BYTE *)target_nt, (DWORD)(wcslen(target_nt) * 2)) == 0, "set SymbolicLinkValue");
                RegCloseKey(hlnk);

                /* Open with REG_OPTION_OPEN_LINK, then open relative subkey "Sub" AND reopen "" */
                HKEY hol = NULL;
                CHECK(RegOpenKeyExW(hbase, L"MyLink", REG_OPTION_OPEN_LINK, KEY_READ, &hol) == 0, "open link with OPEN_LINK");
                if (hol) {
                    HKEY hrel = NULL;
                    CHECK(RegOpenKeyExW(hol, L"Sub", 0, KEY_READ, &hrel) == 0 && hrel != NULL,
                          "W3D-6 relative open from OPEN_LINK handle follows REG_LINK");
                    if (hrel) {
                        DWORD got = 0, sz = 4;
                        CHECK(RegQueryValueExW(hrel, L"V", NULL, NULL, (BYTE *)&got, &sz) == 0 && got == 42,
                              "W3D-6 relative subkey value == 42 (got %lu)", got);
                        RegCloseKey(hrel);
                    }
                    HKEY hre = NULL;
                    CHECK(RegOpenKeyExW(hol, L"", 0, KEY_READ, &hre) == 0 && hre != NULL,
                          "W3D-6 reopen ('') from OPEN_LINK handle follows REG_LINK");
                    if (hre) {
                        DWORD got = 0, sz = 4;
                        CHECK(RegQueryValueExW(hre, L"RootV", NULL, NULL, (BYTE *)&got, &sz) == 0 && got == 99,
                              "W3D-6 reopened target value == 99 (got %lu)", got);
                        RegCloseKey(hre);
                    }
                    RegCloseKey(hol);
                }
            }

            /* Wrong type (REG_SZ instead of REG_LINK) must NOT be followed */
            HKEY hbad = NULL;
            if (RegCreateKeyExW(hbase, L"BadLink", 0, NULL, REG_OPTION_VOLATILE | REG_OPTION_CREATE_LINK,
                                KEY_ALL_ACCESS, NULL, &hbad, NULL) == 0) {
                RegSetValueExW(hbad, L"SymbolicLinkValue", 0, REG_SZ,
                               (const BYTE *)target_nt, (DWORD)((wcslen(target_nt) + 1) * 2));
                RegCloseKey(hbad);
                HKEY ht = NULL;
                LONG r = RegOpenKeyExW(hbase, L"BadLink", 0, KEY_READ, &ht);
                CHECK(r == ERROR_FILE_NOT_FOUND, "W3D-6 REG_SZ SymbolicLinkValue must not follow (r=%ld)", r);
                if (ht) RegCloseKey(ht);
            }

            RegDeleteTreeW(hml, NULL);
            RegCloseKey(hml);
            RegDeleteKeyExW(HKEY_LOCAL_MACHINE, ml_base, KEY_WOW64_64KEY, 0);
        }
    }

    /* --- W3D-7: RegLoadAppKeyW auto-unload on last close + samDesired enforcement --- */
    {
        WCHAR tmpdir[MAX_PATH], hivefile[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        swprintf(hivefile, MAX_PATH, L"%lsw1363_apphive_%lu.dat", tmpdir, GetCurrentProcessId());
        DeleteFileW(hivefile);

        HKEY happ = NULL;
        LONG r = RegLoadAppKeyW(hivefile, &happ, KEY_ALL_ACCESS, 0, 0);
        CHECK(r == 0 && happ != NULL, "W3D-7 RegLoadAppKeyW create r=%ld", r);
        if (happ) {
            DWORD v = 0x1363;
            CHECK(RegSetValueExW(happ, L"AppVal", 0, REG_DWORD, (const BYTE *)&v, 4) == 0, "W3D-7 write to app hive");
            CHECK(RegCloseKey(happ) == 0, "W3D-7 close last handle auto-unloads");
        }
        /* Re-open read-only: verify persisted value AND samDesired=KEY_READ enforced */
        HKEY hro = NULL;
        r = RegLoadAppKeyW(hivefile, &hro, KEY_READ, 0, 0);
        CHECK(r == 0 && hro != NULL, "W3D-7 RegLoadAppKeyW reload KEY_READ r=%ld", r);
        if (hro) {
            DWORD got = 0, sz = 4;
            CHECK(RegQueryValueExW(hro, L"AppVal", NULL, NULL, (BYTE *)&got, &sz) == 0 && got == 0x1363,
                  "W3D-7 reloaded app hive persisted value (got 0x%lx)", got);
            DWORD v2 = 9;
            CHECK(RegSetValueExW(hro, L"Blocked", 0, REG_DWORD, (const BYTE *)&v2, 4) == ERROR_ACCESS_DENIED,
                  "W3D-7 RegLoadAppKeyW(KEY_READ) denies write");
            RegCloseKey(hro);
        }
        /* Verify RegLoadAppKeyW rejects samDesired == 0 */
        HKEY hzero = NULL;
        CHECK(RegLoadAppKeyW(hivefile, &hzero, 0, 0, 0) == ERROR_ACCESS_DENIED, "W3D-7 samDesired=0 denied");
        DeleteFileW(hivefile);
    }

    /* --- W3D-8: RegRestoreKey flags validation & SD preservation --- */
    {
        WCHAR tmpdir[MAX_PATH], savefile[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        swprintf(savefile, MAX_PATH, L"%lsw1363_save_%lu.hiv", tmpdir, GetCurrentProcessId());
        DeleteFileW(savefile);

        HKEY hsrc = NULL, hdst = NULL;
        CHECK(RegCreateKeyExW(hbase, L"SaveSrc", 0, NULL, 0, KEY_ALL_ACCESS | WRITE_DAC, NULL, &hsrc, NULL) == 0, "create SaveSrc");
        CHECK(RegCreateKeyExW(hbase, L"SaveDst", 0, NULL, 0, KEY_ALL_ACCESS | WRITE_DAC, NULL, &hdst, NULL) == 0, "create SaveDst");
        if (hsrc && hdst) {
            PSECURITY_DESCRIPTOR sd = NULL;
            CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(D;;0x0002;;;WD)(A;;KR;;;WD)", SDDL_REVISION_1, &sd, NULL),
                  "W3D-8 SDDL");
            if (sd) {
                CHECK(RegSetKeySecurity(hsrc, DACL_SECURITY_INFORMATION, sd) == 0, "W3D-8 set SD on src");
                LocalFree(sd);
            }
            CHECK(RegSaveKeyExW(hsrc, savefile, NULL, REG_LATEST_FORMAT) == 0, "W3D-8 RegSaveKeyExW");
            /* Unknown RegRestoreKey flags must fail with ERROR_INVALID_PARAMETER */
            CHECK(RegRestoreKeyW(hdst, savefile, 0x100) == ERROR_INVALID_PARAMETER,
                  "W3D-8 RegRestoreKeyW unknown flags -> ERROR_INVALID_PARAMETER");
            CHECK(RegRestoreKeyW(hdst, savefile, 0) == 0, "W3D-8 RegRestoreKeyW valid");
            /* Verify restored key enforces preserved SD (denies KEY_SET_VALUE) */
            HKEY hchk = NULL;
            LONG or = RegOpenKeyExW(hbase, L"SaveDst", 0, KEY_SET_VALUE, &hchk);
            CHECK(or == ERROR_ACCESS_DENIED, "W3D-8 restored key preserves restrictive SD (r=%ld)", or);
            if (hchk) RegCloseKey(hchk);

            /* Restore permissive DACL for cleanup */
            PSECURITY_DESCRIPTOR sd_all = NULL;
            if (ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;KA;;;WD)", SDDL_REVISION_1, &sd_all, NULL)) {
                RegSetKeySecurity(hsrc, DACL_SECURITY_INFORMATION, sd_all);
                RegSetKeySecurity(hdst, DACL_SECURITY_INFORMATION, sd_all);
                LocalFree(sd_all);
            }
        }
        if (hsrc) RegCloseKey(hsrc);
        if (hdst) RegCloseKey(hdst);
        DeleteFileW(savefile);
    }

    /* --- W3D-14: RegNotifyChangeKeyValue sync+THREAD_AGNOSTIC & sync NtNotifyChangeKey STATUS_NOTIFY_CLEANUP --- */
    {
        HKEY hnot = NULL;
        CHECK(RegCreateKeyExW(hbase, L"Notify", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hnot, NULL) == 0, "create Notify");
        if (hnot) {
            CHECK(RegNotifyChangeKeyValue(hnot, FALSE, REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_THREAD_AGNOSTIC, NULL, FALSE) == ERROR_INVALID_PARAMETER,
                  "W3D-14 sync REG_NOTIFY_THREAD_AGNOSTIC rejected");

            struct SyncNotifyArg arg = { 0 };
            arg.hk = hnot;
            arg.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            HANDLE th = CreateThread(NULL, 0, sync_notify_thread, &arg, 0, NULL);
            WaitForSingleObject(arg.ready_ev, 5000);
            Sleep(50);
            RegCloseKey(hnot);
            hnot = NULL;
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "W3D-14 sync NtNotifyChangeKey woke on close");
            CHECK(arg.iosb.Status == 0x0000010B,
                  "W3D-14 sync NtNotifyChangeKey iosb.Status == STATUS_NOTIFY_CLEANUP (0x10B), got 0x%08lx",
                  (unsigned long)arg.iosb.Status);
            CloseHandle(th);
            CloseHandle(arg.ready_ev);
        }
    }

    RegCloseKey(hbase);
    RegDeleteTreeW(HKEY_CURRENT_USER, base);
}

/* =========================================================================
 * 9, 10, 11. W3D-11, W2C-10/11/12, W2B-6 (Winsock, DNS, AFD, cross-process adopt)
 * ========================================================================= */
static void test_winsock_dns_afd(const char *exe_path)
{
    /* W3D-11a: AI_FQDN populates ai_canonname */
    {
        struct addrinfo hints = { 0 }, *res = NULL;
        hints.ai_family = AF_INET;
        hints.ai_flags = AI_FQDN;
        int r = getaddrinfo("localhost", NULL, &hints, &res);
        CHECK(r == 0 && res != NULL && res->ai_canonname != NULL && res->ai_canonname[0] != 0,
              "W3D-11 AI_FQDN populates ai_canonname (r=%d canon='%s')", r, (res && res->ai_canonname) ? res->ai_canonname : "(null)");
        if (res) freeaddrinfo(res);
    }

    /* W3D-11b: Async GetAddrInfoExW IDN on native TEB-less thread */
    {
        typedef int (WINAPI *pGaiExW)(PCWSTR, PCWSTR, DWORD, LPGUID, const ADDRINFOEXW *, PADDRINFOEXW *, struct timeval *, LPOVERLAPPED, LPLOOKUPSERVICE_COMPLETION_ROUTINE, LPHANDLE);
        typedef void (WINAPI *pFreeExW)(PADDRINFOEXW);
        pGaiExW fn = (pGaiExW)GetProcAddress(GetModuleHandleA("ws2_32.dll"), "GetAddrInfoExW");
        pFreeExW fn_free = (pFreeExW)GetProcAddress(GetModuleHandleA("ws2_32.dll"), "FreeAddrInfoExW");
        CHECK(fn != NULL && fn_free != NULL, "GetAddrInfoExW exports");
        if (fn && fn_free) {
            /* 65-char non-ASCII label -> must fail IDN encoding with WSAHOST_NOT_FOUND even on async TEB-less thread */
            WCHAR bad_idn[80];
            for (int i = 0; i < 65; i++) bad_idn[i] = 0x00FC;
            wcscpy(bad_idn + 65, L".invalid");
            OVERLAPPED ov = { 0 };
            ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            PADDRINFOEXW res = NULL;
            int r = fn(bad_idn, NULL, NS_DNS, NULL, NULL, &res, NULL, &ov, NULL, NULL);
            if (r == WSA_IO_PENDING) {
                CHECK(WaitForSingleObject(ov.hEvent, 5000) == WAIT_OBJECT_0, "W3D-11 async IDN completed");
                r = (int)ov.Internal;
            }
            CHECK(r == WSAHOST_NOT_FOUND, "W3D-11 async GetAddrInfoExW invalid IDN -> WSAHOST_NOT_FOUND (got %d)", r);
            if (res) fn_free(res);
            CloseHandle(ov.hEvent);
        }
    }

    /* W3D-11c: DnsQuery_W IDN Punycode encoding */
    {
        typedef DNS_STATUS (WINAPI *pDnsQueryW)(PCWSTR, WORD, DWORD, PVOID, PDNS_RECORD *, PVOID *);
        HMODULE hdns = LoadLibraryA("dnsapi.dll");
        pDnsQueryW dq = hdns ? (pDnsQueryW)GetProcAddress(hdns, "DnsQuery_W") : NULL;
        CHECK(dq != NULL, "DnsQuery_W loaded");
        if (dq) {
            static const WCHAR w_idn[] = { 'm', 0x00FC, 'n', 'c', 'h', 'e', 'n', '.', 'i', 'n', 'v', 'a', 'l', 'i', 'd', 0 };
            PDNS_RECORD rec = NULL;
            DNS_STATUS ds = dq(w_idn, DNS_TYPE_A, DNS_QUERY_NO_WIRE_QUERY, NULL, &rec, NULL);
            CHECK(ds == 9701 /* DNS_ERROR_RECORD_DOES_NOT_EXIST */,
                  "W3D-11 DnsQuery_W valid IDN passes Punycode validation (got %ld)", (long)ds);
            /* Overlong non-ASCII label (>63 after punycode) fails with DNS_ERROR_INVALID_NAME */
            WCHAR bad_idn[80];
            for (int i = 0; i < 60; i++) bad_idn[i] = 0x00FC;
            wcscpy(bad_idn + 60, L".test");
            ds = dq(bad_idn, DNS_TYPE_A, DNS_QUERY_NO_WIRE_QUERY, NULL, &rec, NULL);
            CHECK(ds == 123 /* ERROR_INVALID_NAME */,
                  "W3D-11 DnsQuery_W overlong Punycode IDN -> ERROR_INVALID_NAME (got %ld)", (long)ds);
        }
        if (hdns) FreeLibrary(hdns);
    }

    /* W3D-11d: TF_REUSE_SOCKET preserves IPV6_V6ONLY = 0 */
    {
        SOCKET ls = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
        if (ls != INVALID_SOCKET) {
            int off = 0;
            setsockopt(ls, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&off, sizeof(off));
            struct sockaddr_in6 sa6 = { 0 };
            sa6.sin6_family = AF_INET6;
            sa6.sin6_addr = in6addr_loopback;
            if (bind(ls, (struct sockaddr *)&sa6, sizeof(sa6)) == 0 && listen(ls, 4) == 0) {
                int sl = sizeof(sa6);
                getsockname(ls, (struct sockaddr *)&sa6, &sl);
                SOCKET c = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
                setsockopt(c, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&off, sizeof(off));
                if (connect(c, (struct sockaddr *)&sa6, sizeof(sa6)) == 0) {
                    SOCKET a = accept(ls, NULL, NULL);
                    GUID g_disc = WSAID_DISCONNECTEX;
                    LPFN_DISCONNECTEX pDisc = NULL;
                    DWORD br = 0;
                    WSAIoctl(c, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_disc, sizeof(g_disc), &pDisc, sizeof(pDisc), &br, NULL, NULL);
                    if (pDisc) {
                        CHECK(pDisc(c, NULL, TF_REUSE_SOCKET, 0), "DisconnectEx(TF_REUSE_SOCKET)");
                        int v6o = 1, vl = sizeof(v6o);
                        CHECK(getsockopt(c, IPPROTO_IPV6, IPV6_V6ONLY, (char *)&v6o, &vl) == 0 && v6o == 0,
                              "W3D-11 TF_REUSE_SOCKET preserves IPV6_V6ONLY=0 (got %d)", v6o);
                    }
                    if (a != INVALID_SOCKET) closesocket(a);
                }
                closesocket(c);
            }
            closesocket(ls);
        }
    }

    /* W2C-10/11/12: AFD_RECV unmapped x.bufs -> STATUS_ACCESS_VIOLATION, TransmitFile/Packets & WSARecvMsg/SendMsg */
    {
        WORD port = 0;
        SOCKET ls = make_listener(&port);
        struct sockaddr_in sa = { 0 };
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = htons(port);
        SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(connect(c, (struct sockaddr *)&sa, sizeof(sa)) == 0, "connect for W2C-10/11");
        SOCKET a = accept(ls, NULL, NULL);

        /* W2C-10: IOCTL_AFD_RECV (0x00012017) with unmapped x.bufs -> STATUS_ACCESS_VIOLATION */
        typedef NTSTATUS_ (WINAPI *pNtDevIoctl)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK_ *, ULONG, void *, ULONG, void *, ULONG);
        pNtDevIoctl fn_ioctl = (pNtDevIoctl)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtDeviceIoControlFile");
        if (fn_ioctl) {
            struct { WSABUF *bufs; ULONG n; ULONG afd; ULONG tdi; } rp = { (WSABUF *)(ULONG_PTR)0x1000, 1, 0, 0x20 /* TDI_RECEIVE_NORMAL */ };
            IO_STATUS_BLOCK_ iosb = { 0 };
            NTSTATUS_ st = fn_ioctl((HANDLE)c, NULL, NULL, NULL, &iosb, 0x00012017u, &rp, sizeof(rp), NULL, 0);
            CHECK(st == (NTSTATUS_)0xC0000005u, "W2C-10 IOCTL_AFD_RECV unmapped bufs -> STATUS_ACCESS_VIOLATION (got 0x%08lx)", (unsigned long)st);
        }

        /* W2C-11: TransmitFile unmapped Head -> WSAEFAULT; TransmitPackets unmapped buffer -> WSAEFAULT */
        GUID g_tf = WSAID_TRANSMITFILE, g_tp = WSAID_TRANSMITPACKETS;
        LPFN_TRANSMITFILE pTF = NULL;
        LPFN_TRANSMITPACKETS pTP = NULL;
        DWORD br = 0;
        WSAIoctl(c, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_tf, sizeof(g_tf), &pTF, sizeof(pTF), &br, NULL, NULL);
        WSAIoctl(c, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_tp, sizeof(g_tp), &pTP, sizeof(pTP), &br, NULL, NULL);
        if (pTF) {
            TRANSMIT_FILE_BUFFERS tb = { (void *)(ULONG_PTR)0x1000, 16, NULL, 0 };
            CHECK(!pTF(c, NULL, 0, 0, NULL, &tb, 0) && WSAGetLastError() == WSAEFAULT,
                  "W2C-11 TransmitFile unmapped Head -> WSAEFAULT (got %d)", WSAGetLastError());
        }
        if (pTP) {
            TRANSMIT_PACKETS_ELEMENT el = { 0 };
            el.dwElFlags = TP_ELEMENT_MEMORY;
            el.cLength = 16;
            el.pBuffer = (void *)(ULONG_PTR)0x1000;
            CHECK(!pTP(c, &el, 1, 0, NULL, 0) && WSAGetLastError() == WSAEFAULT,
                  "W2C-11 TransmitPackets unmapped pBuffer -> WSAEFAULT (got %d)", WSAGetLastError());
        }
        closesocket(a);
        closesocket(c);
        closesocket(ls);

        /* W2C-12: WSARecvMsg / WSASendMsg with unmapped Control.buf -> WSAEFAULT */
        SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in usa = { 0 };
        usa.sin_family = AF_INET;
        usa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(u, (struct sockaddr *)&usa, sizeof(usa));
        int usl = sizeof(usa);
        getsockname(u, (struct sockaddr *)&usa, &usl);
        GUID g_rm = WSAID_WSARECVMSG, g_sm = WSAID_WSASENDMSG;
        LPFN_WSARECVMSG pRM = NULL;
        LPFN_WSASENDMSG pSM = NULL;
        WSAIoctl(u, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_rm, sizeof(g_rm), &pRM, sizeof(pRM), &br, NULL, NULL);
        WSAIoctl(u, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_sm, sizeof(g_sm), &pSM, sizeof(pSM), &br, NULL, NULL);
        if (pSM && pRM) {
            char d[8] = "hi";
            WSABUF wb = { 2, d };
            WSAMSG wm = { 0 };
            wm.name = (LPSOCKADDR)&usa;
            wm.namelen = sizeof(usa);
            wm.lpBuffers = &wb;
            wm.dwBufferCount = 1;
            wm.Control.buf = (char *)(ULONG_PTR)0x1000;
            wm.Control.len = 16;
            DWORD n = 0;
            CHECK(pSM(u, &wm, 0, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
                  "W2C-12 WSASendMsg unmapped Control -> WSAEFAULT");
            wm.Control.buf = NULL; wm.Control.len = 0;
            CHECK(pSM(u, &wm, 0, &n, NULL, NULL) == 0 && n == 2, "W2C-12 WSASendMsg valid");
            wm.Control.buf = (char *)(ULONG_PTR)0x1000; wm.Control.len = 16;
            CHECK(pRM(u, &wm, &n, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
                  "W2C-12 WSARecvMsg unmapped Control -> WSAEFAULT");
            wm.Control.buf = NULL; wm.Control.len = 0;
            CHECK(pRM(u, &wm, &n, NULL, NULL) == 0 && n == 2, "W2C-12 WSARecvMsg valid");
        }
        closesocket(u);
    }

    /* W2B-6: Cross-process inherited socket & WSADuplicateSocketW preserve timeouts, options, sync_io, nonblock, shutdown */
    {
        WORD port = 0;
        SOCKET ls = make_listener(&port);
        struct sockaddr_in sa = { 0 };
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = htons(port);

        /* Part A: Inherited non-overlapped socket with timeouts & SO_OOBINLINE */
        SOCKET s1 = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, 0); /* sync_io = true! */
        SetHandleInformation((HANDLE)s1, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
        DWORD rto = 1234, sto = 2345;
        int oob = 1;
        setsockopt(s1, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof(rto));
        setsockopt(s1, SOL_SOCKET, SO_SNDTIMEO, (const char *)&sto, sizeof(sto));
        setsockopt(s1, SOL_SOCKET, SO_OOBINLINE, (const char *)&oob, sizeof(oob));
        CHECK(connect(s1, (struct sockaddr *)&sa, sizeof(sa)) == 0, "W2B-6 connect s1");
        SOCKET a1 = accept(ls, NULL, NULL);

        char cmd[512];
        snprintf(cmd, sizeof(cmd), "\"%s\" --child-inherit %llu", exe_path, (unsigned long long)(uintptr_t)s1);
        STARTUPINFOA si = { sizeof(si) };
        PROCESS_INFORMATION pi = { 0 };
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "W2B-6 spawn child-inherit");
        if (pi.hProcess) {
            WaitForSingleObject(pi.hProcess, 10000);
            DWORD ec = 99;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(ec == 0, "W2B-6 child-inherit verified preserved options/timeouts/sync_io (ec=%lu)", ec);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
        closesocket(a1);
        closesocket(s1);

        /* Part B: WSADuplicateSocketW cross-process preserves nonblock, wr_shut, timeouts */
        SOCKET s2 = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
        CHECK(connect(s2, (struct sockaddr *)&sa, sizeof(sa)) == 0, "W2B-6 connect s2");
        SOCKET a2 = accept(ls, NULL, NULL);
        DWORD rto2 = 777;
        setsockopt(s2, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto2, sizeof(rto2));
        u_long nb = 1;
        ioctlsocket(s2, FIONBIO, &nb);
        shutdown(s2, SD_SEND);

        HANDLE hpr = NULL, hpw = NULL;
        SECURITY_ATTRIBUTES psa = { sizeof(psa), NULL, TRUE };
        CreatePipe(&hpr, &hpw, &psa, 0);
        SetHandleInformation(hpw, HANDLE_FLAG_INHERIT, 0);
        snprintf(cmd, sizeof(cmd), "\"%s\" --child-dup %llu", exe_path, (unsigned long long)(uintptr_t)hpr);
        memset(&pi, 0, sizeof(pi));
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "W2B-6 spawn child-dup");
        CloseHandle(hpr);
        if (pi.hProcess) {
            WSAPROTOCOL_INFOW pinfo = { 0 };
            CHECK(WSADuplicateSocketW(s2, pi.dwProcessId, &pinfo) == 0, "W2B-6 WSADuplicateSocketW err=%d", WSAGetLastError());
            DWORD wr = 0;
            WriteFile(hpw, &pinfo, sizeof(pinfo), &wr, NULL);
            CloseHandle(hpw);
            WaitForSingleObject(pi.hProcess, 10000);
            DWORD ec = 99;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(ec == 0, "W2B-6 child-dup verified preserved nonblock/wr_shut/timeouts (ec=%lu)", ec);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        } else {
            CloseHandle(hpw);
        }
        closesocket(a2);
        closesocket(s2);
        closesocket(ls);
    }
}

/* =========================================================================
 * 12. W3D-12: urlmon BindProtocol blocks http(s)->file/javascript/res redirects
 * ========================================================================= */
static HRESULT g_um_final_hr = S_OK;
static int g_um_redir_progress = 0;
static const WCHAR *g_um_redir_target = NULL;

static HRESULT WINAPI UmSink_QI(IInternetProtocolSink *i, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IInternetProtocolSink)) { *p = i; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI Um_AddRef(void *i) { (void)i; return 1; }
static ULONG WINAPI Um_Release(void *i) { (void)i; return 1; }
static HRESULT WINAPI UmSink_Switch(IInternetProtocolSink *i, PROTOCOLDATA *d) { (void)i;(void)d; return S_OK; }
static HRESULT WINAPI UmSink_ReportProgress(IInternetProtocolSink *i, ULONG st, LPCWSTR txt)
{ (void)i;(void)txt; if (st == BINDSTATUS_REDIRECTING) g_um_redir_progress++; return S_OK; }
static HRESULT WINAPI UmSink_ReportData(IInternetProtocolSink *i, DWORD f, ULONG p, ULONG m) { (void)i;(void)f;(void)p;(void)m; return S_OK; }
static HRESULT WINAPI UmSink_ReportResult(IInternetProtocolSink *i, HRESULT hr, DWORD err, LPCWSTR r)
{ (void)i;(void)err;(void)r; g_um_final_hr = hr; return S_OK; }

static const IInternetProtocolSinkVtbl g_umsink_vtbl = {
    UmSink_QI, (ULONG (WINAPI *)(IInternetProtocolSink *))Um_AddRef, (ULONG (WINAPI *)(IInternetProtocolSink *))Um_Release,
    UmSink_Switch, UmSink_ReportProgress, UmSink_ReportData, UmSink_ReportResult
};
static IInternetProtocolSink g_umsink = { (IInternetProtocolSinkVtbl *)&g_umsink_vtbl };

static HRESULT WINAPI UmBI_QI(IInternetBindInfo *i, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IInternetBindInfo)) { *p = i; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI UmBI_GetBindInfo(IInternetBindInfo *i, DWORD *f, BINDINFO *bi) { (void)i; *f = 0; (void)bi; return S_OK; }
static HRESULT WINAPI UmBI_GetBindString(IInternetBindInfo *i, ULONG t, LPOLESTR *s, ULONG c, ULONG *f)
{ (void)i;(void)t;(void)s;(void)c; *f = 0; return INET_E_USE_DEFAULT_SETTING; }
static const IInternetBindInfoVtbl g_umbi_vtbl = {
    UmBI_QI, (ULONG (WINAPI *)(IInternetBindInfo *))Um_AddRef, (ULONG (WINAPI *)(IInternetBindInfo *))Um_Release,
    UmBI_GetBindInfo, UmBI_GetBindString
};
static IInternetBindInfo g_umbi = { (IInternetBindInfoVtbl *)&g_umbi_vtbl };

static HRESULT WINAPI UmProt_QI(IInternetProtocol *i, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IInternetProtocol)) { *p = i; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI UmProt_Start(IInternetProtocol *i, LPCWSTR url, IInternetProtocolSink *s, IInternetBindInfo *bi, DWORD pi, HANDLE_PTR rsv)
{
    (void)i;(void)url;(void)bi;(void)pi;(void)rsv;
    return IInternetProtocolSink_ReportResult(s, INET_E_REDIRECT_FAILED, 0, g_um_redir_target);
}
static HRESULT WINAPI UmProt_Continue(IInternetProtocol *i, PROTOCOLDATA *d) { (void)i;(void)d; return S_OK; }
static HRESULT WINAPI UmProt_Abort(IInternetProtocol *i, HRESULT hr, DWORD o) { (void)i;(void)hr;(void)o; return S_OK; }
static HRESULT WINAPI UmProt_Terminate(IInternetProtocol *i, DWORD o) { (void)i;(void)o; return S_OK; }
static HRESULT WINAPI UmProt_Suspend(IInternetProtocol *i) { (void)i; return S_OK; }
static HRESULT WINAPI UmProt_Resume(IInternetProtocol *i) { (void)i; return S_OK; }
static HRESULT WINAPI UmProt_Read(IInternetProtocol *i, void *b, ULONG c, ULONG *r) { (void)i;(void)b;(void)c; *r = 0; return S_FALSE; }
static HRESULT WINAPI UmProt_Seek(IInternetProtocol *i, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *n) { (void)i;(void)m;(void)o;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI UmProt_Lock(IInternetProtocol *i, DWORD o) { (void)i;(void)o; return S_OK; }
static HRESULT WINAPI UmProt_Unlock(IInternetProtocol *i) { (void)i; return S_OK; }
static const IInternetProtocolVtbl g_umprot_vtbl = {
    UmProt_QI, (ULONG (WINAPI *)(IInternetProtocol *))Um_AddRef, (ULONG (WINAPI *)(IInternetProtocol *))Um_Release,
    UmProt_Start, UmProt_Continue, UmProt_Abort, UmProt_Terminate, UmProt_Suspend, UmProt_Resume,
    UmProt_Read, UmProt_Seek, UmProt_Lock, UmProt_Unlock
};
static IInternetProtocol g_umprot = { (IInternetProtocolVtbl *)&g_umprot_vtbl };

static HRESULT WINAPI UmCF_QI(IClassFactory *i, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassFactory)) { *p = i; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI UmCF_Create(IClassFactory *i, IUnknown *outer, REFIID r, void **p)
{
    (void)i;
    if (outer) return CLASS_E_NOAGGREGATION;
    if (IsEqualIID(r, &IID_IInternetProtocol)) { *p = &g_umprot; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI UmCF_Lock(IClassFactory *i, BOOL f) { (void)i;(void)f; return S_OK; }
static const IClassFactoryVtbl g_umcf_vtbl = {
    UmCF_QI, (ULONG (WINAPI *)(IClassFactory *))Um_AddRef, (ULONG (WINAPI *)(IClassFactory *))Um_Release,
    UmCF_Create, UmCF_Lock
};
static IClassFactory g_umcf = { (IClassFactoryVtbl *)&g_umcf_vtbl };

static void test_urlmon_cross_scheme(void)
{
    IInternetSession *sess = NULL;
    CHECK(CoInternetGetSession(0, &sess, 0) == S_OK && sess != NULL, "CoInternetGetSession");
    if (!sess) return;
    CHECK(IInternetSession_RegisterNameSpace(sess, &g_umcf, &IID_NULL, L"http", 0, NULL, 0) == S_OK, "RegisterNameSpace http");
    const WCHAR *unsafe_targets[3] = { L"file:///etc/passwd", L"javascript:alert(1)", L"res://mshtml.dll/blank.htm" };
    for (int i = 0; i < 3; i++) {
        IInternetProtocol *bp = NULL;
        if (IInternetSession_CreateBinding(sess, NULL, L"http://example.invalid/start", NULL, NULL, &bp, 0) == S_OK && bp) {
            g_um_final_hr = S_OK;
            g_um_redir_progress = 0;
            g_um_redir_target = unsafe_targets[i];
            IInternetProtocol_Start(bp, L"http://example.invalid/start", &g_umsink, &g_umbi, 0, 0);
            CHECK(g_um_redir_progress == 0 && g_um_final_hr == INET_E_REDIRECT_FAILED,
                  "W3D-12 urlmon blocks http->%ls (progress=%d hr=0x%08lx)",
                  unsafe_targets[i], g_um_redir_progress, (unsigned long)g_um_final_hr);
            IInternetProtocol_Terminate(bp, 0);
            IInternetProtocol_Release(bp);
        }
    }
    IInternetSession_UnregisterNameSpace(sess, &g_umcf, L"http");
    IInternetSession_Release(sess);
}

/* =========================================================================
 * Child helpers for W2B-6
 * ========================================================================= */
static int run_child_inherit(SOCKET s)
{
    DWORD rto = 0, sto = 0;
    int oob = 0, l = sizeof(rto);
    int fail = 0;
    if (getsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&rto, &l) != 0 || rto != 1234) {
        fprintf(stderr, "child-inherit: SO_RCVTIMEO=%lu want 1234\n", rto); fail++;
    }
    l = sizeof(sto);
    if (getsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (char *)&sto, &l) != 0 || sto != 2345) {
        fprintf(stderr, "child-inherit: SO_SNDTIMEO=%lu want 2345\n", sto); fail++;
    }
    l = sizeof(oob);
    if (getsockopt(s, SOL_SOCKET, SO_OOBINLINE, (char *)&oob, &l) != 0 || !oob) {
        fprintf(stderr, "child-inherit: SO_OOBINLINE=%d want 1\n", oob); fail++;
    }
    /* Non-overlapped socket must stay synchronous: passing OVERLAPPED with hEvent to WSARecv on
     * a sync_io socket with short timeout must NOT pend with WSA_IO_PENDING on empty socket! */
    DWORD rto_short = 80;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto_short, sizeof(rto_short));
    char b[4]; WSABUF wb = { 4, b }; DWORD got = 0, fl = 0;
    OVERLAPPED ov = { 0 }; ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    int r = WSARecv(s, &wb, 1, &got, &fl, &ov, NULL);
    int err = WSAGetLastError();
    if (r != SOCKET_ERROR || err != WSAETIMEDOUT) {
        fprintf(stderr, "child-inherit: sync_io WSARecv r=%d err=%d want WSAETIMEDOUT\n", r, err); fail++;
    }
    CloseHandle(ov.hEvent);
    closesocket(s);
    return fail;
}

static int run_child_dup(HANDLE hpipe)
{
    WSAPROTOCOL_INFOW pinfo = { 0 };
    DWORD rd = 0;
    if (!ReadFile(hpipe, &pinfo, sizeof(pinfo), &rd, NULL) || rd != sizeof(pinfo)) return 10;
    CloseHandle(hpipe);
    SOCKET s = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &pinfo, 0, WSA_FLAG_OVERLAPPED);
    if (s == INVALID_SOCKET) { fprintf(stderr, "child-dup: WSASocketW failed %d\n", WSAGetLastError()); return 11; }
    int fail = 0;
    DWORD rto = 0; int l = sizeof(rto);
    if (getsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&rto, &l) != 0 || rto != 777) {
        fprintf(stderr, "child-dup: SO_RCVTIMEO=%lu want 777\n", rto); fail++;
    }
    /* wr_shut preserved -> send returns WSAESHUTDOWN */
    if (send(s, "x", 1, 0) != SOCKET_ERROR || WSAGetLastError() != WSAESHUTDOWN) {
        fprintf(stderr, "child-dup: send err=%d want WSAESHUTDOWN\n", WSAGetLastError()); fail++;
    }
    /* nonblock preserved -> recv on empty socket returns WSAEWOULDBLOCK immediately */
    char b[4];
    if (recv(s, b, sizeof(b), 0) != SOCKET_ERROR || WSAGetLastError() != WSAEWOULDBLOCK) {
        fprintf(stderr, "child-dup: recv err=%d want WSAEWOULDBLOCK\n", WSAGetLastError()); fail++;
    }
    closesocket(s);
    return fail;
}

int main(int argc, char **argv)
{
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);

    if (argc >= 3 && strcmp(argv[1], "--child-inherit") == 0) {
        SOCKET s = (SOCKET)(uintptr_t)_strtoui64(argv[2], NULL, 10);
        int rc = run_child_inherit(s);
        WSACleanup();
        return rc;
    }
    if (argc >= 3 && strcmp(argv[1], "--child-dup") == 0) {
        HANDLE hp = (HANDLE)(uintptr_t)_strtoui64(argv[2], NULL, 10);
        int rc = run_child_dup(hp);
        WSACleanup();
        return rc;
    }

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_http_redirects_and_cookies();
    test_tls_matching_and_dtls();
    test_crypto_safety();
    test_registry();
    test_winsock_dns_afd(argv[0]);
    test_urlmon_cross_scheme();

    CoUninitialize();
    WSACleanup();

    if (g_fail) {
        fprintf(stderr, "WAVE_1363_NET_HTTP_TLS_REG_SIBS FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1363_NET_HTTP_TLS_REG_SIBS OK\n");
    return 0;
}
