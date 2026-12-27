/*
 * Regression test for Sweep 137 (OPEN-1,4,5), Sweep 138 (OPEN-8,9,10),
 * Sweep 139 (OPEN-3,4,5,14,16), and WinINet/WinHTTP mTLS + PAC/WPAD
 * (sib-wininet-shortcuts.md P1 #7/#8).
 */
#define SECURITY_WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wininet.h>
#include <wincrypt.h>
#include <security.h>
#include <schannel.h>
#include <shlwapi.h>
#include <sddl.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* WinHTTP declarations (avoid winhttp.h / wininet.h macro collisions) */
typedef LPVOID HWH;
#define WH_ACCESS_TYPE_NO_PROXY          1
#define WH_ACCESS_TYPE_NAMED_PROXY       3
#define WH_FLAG_SECURE                   0x00800000u
#define WH_OPTION_SECURITY_FLAGS         31
#define WH_OPTION_CLIENT_CERT_CONTEXT    47
#define WH_ADDREQ_FLAG_ADD_IF_NEW        0x10000000u
#define WH_ADDREQ_FLAG_ADD               0x20000000u
#define WH_ADDREQ_FLAG_REPLACE           0x80000000u
#define WH_QUERY_CUSTOM                  65535
#define WH_QUERY_FLAG_REQUEST_HEADERS    0x80000000u
#define WH_AUTO_DETECT_TYPE_DHCP         0x00000001u
#define WH_AUTO_DETECT_TYPE_DNS_A        0x00000002u
#define WH_AUTOPROXY_AUTO_DETECT         0x00000001u
#define WH_AUTOPROXY_CONFIG_URL          0x00000002u
#define WH_ERR_HEADER_NOT_FOUND          12150u
#define WH_ERR_HEADER_ALREADY_EXISTS     12155u
#define WH_ERR_INCORRECT_HANDLE_STATE    12019u
#define WH_ERR_AUTODETECTION_FAILED      12180u

typedef struct {
    DWORD   dwFlags;
    DWORD   dwAutoDetectFlags;
    LPCWSTR lpszAutoConfigUrl;
    LPVOID  lpvReserved;
    DWORD   dwReserved;
    BOOL    fAutoLogonIfChallenged;
} WH_AUTOPROXY_OPTIONS;

typedef struct {
    DWORD  dwAccessType;
    LPWSTR lpszProxy;
    LPWSTR lpszProxyBypass;
} WH_PROXY_INFO;

typedef HWH  (WINAPI *fn_WhOpen)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
typedef HWH  (WINAPI *fn_WhConnect)(HWH, LPCWSTR, WORD, DWORD);
typedef HWH  (WINAPI *fn_WhOpenReq)(HWH, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
typedef BOOL (WINAPI *fn_WhAddHdr)(HWH, LPCWSTR, DWORD, DWORD);
typedef BOOL (WINAPI *fn_WhQueryHdr)(HWH, DWORD, LPCWSTR, LPVOID, LPDWORD, LPDWORD);
typedef BOOL (WINAPI *fn_WhSetOpt)(HWH, DWORD, LPVOID, DWORD);
typedef BOOL (WINAPI *fn_WhSend)(HWH, LPCWSTR, DWORD, LPVOID, DWORD, DWORD, DWORD_PTR);
typedef BOOL (WINAPI *fn_WhRecv)(HWH, LPVOID);
typedef BOOL (WINAPI *fn_WhRead)(HWH, LPVOID, DWORD, LPDWORD);
typedef BOOL (WINAPI *fn_WhClose)(HWH);
typedef BOOL (WINAPI *fn_WhDetectWpad)(DWORD, LPWSTR *);
typedef BOOL (WINAPI *fn_WhGetProxy)(HWH, LPCWSTR, WH_AUTOPROXY_OPTIONS *, WH_PROXY_INFO *);

static fn_WhOpen       pWhOpen;
static fn_WhConnect    pWhConnect;
static fn_WhOpenReq    pWhOpenReq;
static fn_WhAddHdr     pWhAddHdr;
static fn_WhQueryHdr   pWhQueryHdr;
static fn_WhSetOpt     pWhSetOpt;
static fn_WhSend       pWhSend;
static fn_WhRecv       pWhRecv;
static fn_WhRead       pWhRead;
static fn_WhClose      pWhClose;
static fn_WhDetectWpad pWhDetectWpad;
static fn_WhGetProxy   pWhGetProxy;

static void load_winhttp(void)
{
    HMODULE m = LoadLibraryA("winhttp.dll");
    CHECK(m != NULL, "LoadLibrary(winhttp.dll)");
    if (!m) return;
    pWhOpen       = (fn_WhOpen)(void *)GetProcAddress(m, "WinHttpOpen");
    pWhConnect    = (fn_WhConnect)(void *)GetProcAddress(m, "WinHttpConnect");
    pWhOpenReq    = (fn_WhOpenReq)(void *)GetProcAddress(m, "WinHttpOpenRequest");
    pWhAddHdr     = (fn_WhAddHdr)(void *)GetProcAddress(m, "WinHttpAddRequestHeaders");
    pWhQueryHdr   = (fn_WhQueryHdr)(void *)GetProcAddress(m, "WinHttpQueryHeaders");
    pWhSetOpt     = (fn_WhSetOpt)(void *)GetProcAddress(m, "WinHttpSetOption");
    pWhSend       = (fn_WhSend)(void *)GetProcAddress(m, "WinHttpSendRequest");
    pWhRecv       = (fn_WhRecv)(void *)GetProcAddress(m, "WinHttpReceiveResponse");
    pWhRead       = (fn_WhRead)(void *)GetProcAddress(m, "WinHttpReadData");
    pWhClose      = (fn_WhClose)(void *)GetProcAddress(m, "WinHttpCloseHandle");
    pWhDetectWpad = (fn_WhDetectWpad)(void *)GetProcAddress(m, "WinHttpDetectAutoProxyConfigUrl");
    pWhGetProxy   = (fn_WhGetProxy)(void *)GetProcAddress(m, "WinHttpGetProxyForUrl");
    CHECK(pWhOpen && pWhConnect && pWhOpenReq && pWhAddHdr && pWhQueryHdr &&
          pWhSetOpt && pWhSend && pWhRecv && pWhRead && pWhClose &&
          pWhDetectWpad && pWhGetProxy, "winhttp exports");
}

/* ---- 1. S137-OPEN-1: WinINet vs WinHTTP REPLACE & ADD_IF_NEW|REPLACE ---- */
static void test_http_headers(void)
{
    HINTERNET is = InternetOpenW(L"t", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    HINTERNET ic = is ? InternetConnectW(is, L"127.0.0.1", 80, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0) : NULL;
    HINTERNET ir = ic ? HttpOpenRequestW(ic, L"GET", L"/", NULL, NULL, NULL, 0, 0) : NULL;
    CHECK(ir != NULL, "S137-OPEN-1 wininet open");
    if (ir) {
        WCHAR buf[128];
        DWORD bl;
        /* REPLACE-only on missing with non-empty value: WinINet inserts & clears GLE */
        SetLastError(0x1234);
        BOOL ok = HttpAddRequestHeadersW(ir, L"X-Rm: val\r\n", (DWORD)-1, HTTP_ADDREQ_FLAG_REPLACE);
        CHECK(ok && GetLastError() == 0, "WI REPLACE missing non-empty ok=%d gle=%lu", ok, GetLastError());
        wcscpy(buf, L"X-Rm"); bl = sizeof(buf);
        ok = HttpQueryInfoW(ir, HTTP_QUERY_CUSTOM | HTTP_QUERY_FLAG_REQUEST_HEADERS, buf, &bl, NULL);
        CHECK(ok && wcscmp(buf, L"val") == 0, "WI REPLACE query ok=%d val='%ls'", ok, buf);

        /* REPLACE-only on missing with empty value -> 12150 */
        SetLastError(0x1234);
        ok = HttpAddRequestHeadersW(ir, L"X-Re:\r\n", (DWORD)-1, HTTP_ADDREQ_FLAG_REPLACE);
        CHECK(!ok && GetLastError() == 12150, "WI REPLACE missing empty ok=%d gle=%lu", ok, GetLastError());

        /* ADD_IF_NEW | REPLACE: inserts when missing, 12155 when present */
        SetLastError(0x1234);
        ok = HttpAddRequestHeadersW(ir, L"X-Anr: a\r\n", (DWORD)-1, HTTP_ADDREQ_FLAG_ADD_IF_NEW | HTTP_ADDREQ_FLAG_REPLACE);
        CHECK(ok && GetLastError() == 0, "WI ADD_IF_NEW|REPLACE 1st ok=%d gle=%lu", ok, GetLastError());
        SetLastError(0x1234);
        ok = HttpAddRequestHeadersW(ir, L"X-Anr: b\r\n", (DWORD)-1, HTTP_ADDREQ_FLAG_ADD_IF_NEW | HTTP_ADDREQ_FLAG_REPLACE);
        CHECK(!ok && GetLastError() == 12155, "WI ADD_IF_NEW|REPLACE 2nd ok=%d gle=%lu", ok, GetLastError());
        wcscpy(buf, L"X-Anr"); bl = sizeof(buf);
        CHECK(HttpQueryInfoW(ir, HTTP_QUERY_CUSTOM | HTTP_QUERY_FLAG_REQUEST_HEADERS, buf, &bl, NULL) &&
              wcscmp(buf, L"a") == 0, "WI ADD_IF_NEW|REPLACE kept 'a'");

        /* ADD | REPLACE clears GLE and updates */
        SetLastError(0x1234);
        ok = HttpAddRequestHeadersW(ir, L"X-Ar: a\r\n", (DWORD)-1, HTTP_ADDREQ_FLAG_ADD | HTTP_ADDREQ_FLAG_REPLACE);
        CHECK(ok && GetLastError() == 0, "WI ADD|REPLACE 1st ok=%d gle=%lu", ok, GetLastError());
        SetLastError(0x1234);
        ok = HttpAddRequestHeadersW(ir, L"X-Ar: b\r\n", (DWORD)-1, HTTP_ADDREQ_FLAG_ADD | HTTP_ADDREQ_FLAG_REPLACE);
        CHECK(ok && GetLastError() == 0, "WI ADD|REPLACE 2nd ok=%d gle=%lu", ok, GetLastError());

        /* Delete existing via REPLACE empty clears GLE */
        SetLastError(0x1234);
        ok = HttpAddRequestHeadersW(ir, L"X-Rm:\r\n", (DWORD)-1, HTTP_ADDREQ_FLAG_REPLACE);
        CHECK(ok && GetLastError() == 0, "WI REPLACE delete ok=%d gle=%lu", ok, GetLastError());
        wcscpy(buf, L"X-Rm"); bl = sizeof(buf);
        CHECK(!HttpQueryInfoW(ir, HTTP_QUERY_CUSTOM | HTTP_QUERY_FLAG_REQUEST_HEADERS, buf, &bl, NULL) &&
              GetLastError() == 12150, "WI REPLACE deleted");

        InternetCloseHandle(ir);
    }
    if (ic) InternetCloseHandle(ic);
    if (is) InternetCloseHandle(is);

    HWH ws = pWhOpen ? pWhOpen(L"t", WH_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0) : NULL;
    HWH wc = ws ? pWhConnect(ws, L"127.0.0.1", 80, 0) : NULL;
    HWH wr = wc ? pWhOpenReq(wc, L"GET", L"/", NULL, NULL, NULL, 0) : NULL;
    CHECK(wr != NULL, "S137-OPEN-1 winhttp open");
    if (wr) {
        WCHAR buf[128];
        DWORD bl;
        /* WinHTTP REPLACE-only on missing fails 12150 even with non-empty value */
        SetLastError(0x1234);
        BOOL ok = pWhAddHdr(wr, L"X-Rm: val\r\n", (DWORD)-1, WH_ADDREQ_FLAG_REPLACE);
        CHECK(!ok && GetLastError() == WH_ERR_HEADER_NOT_FOUND, "WH REPLACE missing ok=%d gle=%lu", ok, GetLastError());

        /* WinHTTP ADD_IF_NEW | REPLACE inserts when missing, 12155 when present */
        SetLastError(0x1234);
        ok = pWhAddHdr(wr, L"X-Anr: a\r\n", (DWORD)-1, WH_ADDREQ_FLAG_ADD_IF_NEW | WH_ADDREQ_FLAG_REPLACE);
        CHECK(ok && GetLastError() == 0, "WH ADD_IF_NEW|REPLACE 1st ok=%d gle=%lu", ok, GetLastError());
        SetLastError(0x1234);
        ok = pWhAddHdr(wr, L"X-Anr: b\r\n", (DWORD)-1, WH_ADDREQ_FLAG_ADD_IF_NEW | WH_ADDREQ_FLAG_REPLACE);
        CHECK(!ok && GetLastError() == WH_ERR_HEADER_ALREADY_EXISTS, "WH ADD_IF_NEW|REPLACE 2nd ok=%d gle=%lu", ok, GetLastError());
        bl = sizeof(buf);
        CHECK(pWhQueryHdr(wr, WH_QUERY_CUSTOM | WH_QUERY_FLAG_REQUEST_HEADERS, L"X-Anr", buf, &bl, NULL) &&
              wcscmp(buf, L"a") == 0, "WH ADD_IF_NEW|REPLACE kept 'a'");

        pWhClose(wr);
    }
    if (wc) pWhClose(wc);
    if (ws) pWhClose(ws);
}

/* ---- 2. mTLS (P1 #7): WinHTTP & WinINet CLIENT_CERT_CONTEXT ---- */
struct mtls_srv {
    SOCKET ls;
    PCCERT_CONTEXT srv_cert;
    PCCERT_CONTEXT want_cli_cert;
    volatile LONG stop;
    int port;
};

static int send_all(SOCKET s, const char *p, int n)
{
    for (int k = 0; k < n; ) {
        int r = send(s, p + k, n - k, 0);
        if (r <= 0) return 0;
        k += r;
    }
    return 1;
}

static DWORD WINAPI mtls_server_thread(LPVOID arg)
{
    struct mtls_srv *st = (struct mtls_srv *)arg;
    SCHANNEL_CRED sc;
    memset(&sc, 0, sizeof sc);
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.cCreds = 1;
    sc.paCred = &st->srv_cert;
    sc.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
    CredHandle cred;
    TimeStamp ts;
    if (AcquireCredentialsHandleA(NULL, UNISP_NAME_A, SECPKG_CRED_INBOUND, NULL, &sc, NULL, NULL, &cred, &ts) != SEC_E_OK)
        return 1;

    while (!InterlockedCompareExchange(&st->stop, 0, 0)) {
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(st->ls, &rf);
        struct timeval tv = { 0, 100000 };
        if (select(0, &rf, NULL, NULL, &tv) <= 0) continue;
        SOCKET c = accept(st->ls, NULL, NULL);
        if (c == INVALID_SOCKET) continue;
        DWORD rto = 4000;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof rto);
        setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, (const char *)&rto, sizeof rto);

        CtxtHandle ctx;
        BOOL have_ctx = FALSE;
        BYTE inbuf[32768];
        DWORD inlen = 0;
        SECURITY_STATUS ss = SEC_I_CONTINUE_NEEDED;

        while (ss == SEC_I_CONTINUE_NEEDED || ss == SEC_E_INCOMPLETE_MESSAGE) {
            if (inlen == 0 || ss == SEC_E_INCOMPLETE_MESSAGE) {
                int r = recv(c, (char *)inbuf + inlen, (int)(sizeof(inbuf) - inlen), 0);
                if (r <= 0) { ss = SEC_E_INTERNAL_ERROR; break; }
                inlen += (DWORD)r;
            }
            SecBuffer ib[2] = { { inlen, SECBUFFER_TOKEN, inbuf }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBufferDesc ibd = { SECBUFFER_VERSION, 2, ib };
            SecBuffer ob[1] = { { 0, SECBUFFER_TOKEN, NULL } };
            SecBufferDesc obd = { SECBUFFER_VERSION, 1, ob };
            ULONG attr = 0;
            ss = AcceptSecurityContext(
                &cred, have_ctx ? &ctx : NULL, &ibd,
                ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM | ASC_REQ_MUTUAL_AUTH,
                0, &ctx, &obd, &attr, &ts);
            if (ss == SEC_E_OK || ss == SEC_I_CONTINUE_NEEDED) {
                have_ctx = TRUE;
                if (ob[0].cbBuffer && ob[0].pvBuffer) {
                    send_all(c, (const char *)ob[0].pvBuffer, (int)ob[0].cbBuffer);
                    FreeContextBuffer(ob[0].pvBuffer);
                }
                if (ib[1].BufferType == SECBUFFER_EXTRA && ib[1].cbBuffer) {
                    memmove(inbuf, inbuf + (inlen - ib[1].cbBuffer), ib[1].cbBuffer);
                    inlen = ib[1].cbBuffer;
                } else {
                    inlen = 0;
                }
            } else if (ss != SEC_E_INCOMPLETE_MESSAGE) {
                if (ob[0].pvBuffer) FreeContextBuffer(ob[0].pvBuffer);
                break;
            }
        }

        if (ss == SEC_E_OK && have_ctx) {
            const char *body = "NO_CLIENT_CERT";
            PCCERT_CONTEXT rcert = NULL;
            if (QueryContextAttributesA(&ctx, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &rcert) == SEC_E_OK && rcert) {
                if (rcert->cbCertEncoded == st->want_cli_cert->cbCertEncoded &&
                    memcmp(rcert->pbCertEncoded, st->want_cli_cert->pbCertEncoded, rcert->cbCertEncoded) == 0)
                    body = "MTLS_OK";
                else
                    body = "WRONG_CERT";
                CertFreeCertificateContext(rcert);
            }
            /* Read encrypted HTTP request */
            SecPkgContext_StreamSizes sz;
            memset(&sz, 0, sizeof sz);
            QueryContextAttributesA(&ctx, SECPKG_ATTR_STREAM_SIZES, &sz);
            for (int iter = 0; iter < 8; iter++) {
                if (inlen == 0) {
                    int r = recv(c, (char *)inbuf, (int)sizeof(inbuf), 0);
                    if (r <= 0) break;
                    inlen = (DWORD)r;
                }
                SecBuffer db[4] = {
                    { inlen, SECBUFFER_DATA, inbuf },
                    { 0, SECBUFFER_EMPTY, NULL },
                    { 0, SECBUFFER_EMPTY, NULL },
                    { 0, SECBUFFER_EMPTY, NULL },
                };
                SecBufferDesc dbd = { SECBUFFER_VERSION, 4, db };
                SECURITY_STATUS ds = DecryptMessage(&ctx, &dbd, 0, NULL);
                if (ds == SEC_E_INCOMPLETE_MESSAGE) {
                    int r = recv(c, (char *)inbuf + inlen, (int)(sizeof(inbuf) - inlen), 0);
                    if (r <= 0) break;
                    inlen += (DWORD)r;
                    continue;
                }
                if (ds == SEC_E_OK) break;
                break;
            }
            char resp[256];
            int rlen = sprintf(resp, "HTTP/1.1 200 OK\r\nContent-Length: %u\r\nConnection: close\r\n\r\n%s",
                               (unsigned)strlen(body), body);
            BYTE outb[1024];
            if (sz.cbHeader + (DWORD)rlen + sz.cbTrailer <= sizeof(outb)) {
                memcpy(outb + sz.cbHeader, resp, rlen);
                SecBuffer eb[4] = {
                    { sz.cbHeader, SECBUFFER_STREAM_HEADER, outb },
                    { (DWORD)rlen, SECBUFFER_DATA, outb + sz.cbHeader },
                    { sz.cbTrailer, SECBUFFER_STREAM_TRAILER, outb + sz.cbHeader + rlen },
                    { 0, SECBUFFER_EMPTY, NULL },
                };
                SecBufferDesc ebd = { SECBUFFER_VERSION, 4, eb };
                if (EncryptMessage(&ctx, 0, &ebd, 0) == SEC_E_OK) {
                    send_all(c, (const char *)outb, (int)(eb[0].cbBuffer + eb[1].cbBuffer + eb[2].cbBuffer));
                }
            }
        }
        if (have_ctx) DeleteSecurityContext(&ctx);
        closesocket(c);
    }
    FreeCredentialsHandle(&cred);
    return 0;
}

static PCCERT_CONTEXT make_self_signed(const WCHAR *cn)
{
    BYTE nb[256];
    DWORD nl = sizeof(nb);
    if (!CertStrToNameW(X509_ASN_ENCODING, cn, CERT_X500_NAME_STR, NULL, nb, &nl, NULL)) return NULL;
    CERT_NAME_BLOB subj = { nl, nb };
    return CertCreateSelfSignCertificate(0, &subj, 0, NULL, NULL, NULL, NULL, NULL);
}

static void delete_cert_key_container(PCCERT_CONTEXT c)
{
    DWORD kl = 0;
    if (!c || !CertGetCertificateContextProperty(c, CERT_KEY_PROV_INFO_PROP_ID, NULL, &kl) || !kl) return;
    CRYPT_KEY_PROV_INFO *kpi = (CRYPT_KEY_PROV_INFO *)malloc(kl);
    if (!kpi) return;
    if (CertGetCertificateContextProperty(c, CERT_KEY_PROV_INFO_PROP_ID, kpi, &kl)) {
        HCRYPTPROV del = 0;
        CryptAcquireContextW(&del, kpi->pwszContainerName, kpi->pwszProvName, kpi->dwProvType, CRYPT_DELETEKEYSET);
    }
    free(kpi);
}

static int wh_fetch_body(int port, PCCERT_CONTEXT cert, int set_mode, char *out, size_t cap)
{
    /* set_mode: 0=none, 1=set cert, 2=set cert then clear with NULL/0 */
    out[0] = 0;
    HWH s = pWhOpen(L"mtls", WH_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    HWH c = s ? pWhConnect(s, L"127.0.0.1", (WORD)port, 0) : NULL;
    HWH r = c ? pWhOpenReq(c, L"GET", L"/mtls", NULL, NULL, NULL, WH_FLAG_SECURE) : NULL;
    if (!r) { if (c) pWhClose(c); if (s) pWhClose(s); return 0; }
    DWORD sf = 0x3300u; /* ignore CA/CN/DATE/USAGE */
    pWhSetOpt(r, WH_OPTION_SECURITY_FLAGS, &sf, sizeof sf);
    if (set_mode >= 1) {
        BOOL ok = pWhSetOpt(r, WH_OPTION_CLIENT_CERT_CONTEXT, (void *)cert, sizeof(*cert));
        CHECK(ok && GetLastError() == 0, "WH set CLIENT_CERT_CONTEXT ok=%d gle=%lu", ok, GetLastError());
    }
    if (set_mode == 2) {
        BOOL ok = pWhSetOpt(r, WH_OPTION_CLIENT_CERT_CONTEXT, NULL, 0);
        CHECK(ok && GetLastError() == 0, "WH clear CLIENT_CERT_CONTEXT ok=%d gle=%lu", ok, GetLastError());
    }
    int ok = 0;
    if (pWhSend(r, NULL, 0, NULL, 0, 0, 0) && pWhRecv(r, NULL)) {
        DWORD got = 0;
        if (pWhRead(r, out, (DWORD)(cap - 1), &got)) {
            out[got] = 0;
            ok = 1;
        }
    }
    pWhClose(r); pWhClose(c); pWhClose(s);
    return ok;
}

static int wi_fetch_body(int port, PCCERT_CONTEXT cert, int set_mode, char *out, size_t cap)
{
    out[0] = 0;
    HINTERNET s = InternetOpenW(L"mtls", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    HINTERNET c = s ? InternetConnectW(s, L"127.0.0.1", (INTERNET_PORT)port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0) : NULL;
    HINTERNET r = c ? HttpOpenRequestW(c, L"GET", L"/mtls", NULL, NULL, NULL,
                                       INTERNET_FLAG_SECURE | INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE, 0) : NULL;
    if (!r) { if (c) InternetCloseHandle(c); if (s) InternetCloseHandle(s); return 0; }
    DWORD sf = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_CN_INVALID |
               SECURITY_FLAG_IGNORE_CERT_DATE_INVALID | SECURITY_FLAG_IGNORE_WRONG_USAGE;
    InternetSetOptionW(r, INTERNET_OPTION_SECURITY_FLAGS, &sf, sizeof sf);
    if (set_mode >= 1) {
        BOOL ok = InternetSetOptionW(r, INTERNET_OPTION_CLIENT_CERT_CONTEXT, (void *)cert, sizeof(*cert));
        CHECK(ok && GetLastError() == 0, "WI set CLIENT_CERT_CONTEXT ok=%d gle=%lu", ok, GetLastError());
    }
    if (set_mode == 2) {
        BOOL ok = InternetSetOptionW(r, INTERNET_OPTION_CLIENT_CERT_CONTEXT, NULL, 0);
        CHECK(ok && GetLastError() == 0, "WI clear CLIENT_CERT_CONTEXT ok=%d gle=%lu", ok, GetLastError());
    }
    int ok = 0;
    if (HttpSendRequestW(r, NULL, 0, NULL, 0)) {
        DWORD got = 0;
        if (InternetReadFile(r, out, (DWORD)(cap - 1), &got)) {
            out[got] = 0;
            ok = 1;
        }
    }
    InternetCloseHandle(r); InternetCloseHandle(c); InternetCloseHandle(s);
    return ok;
}

static void test_mtls(void)
{
    PCCERT_CONTEXT srv_cert = make_self_signed(L"CN=127.0.0.1");
    PCCERT_CONTEXT cli_cert = make_self_signed(L"CN=TitaniaClient1440");
    CHECK(srv_cert && cli_cert, "make_self_signed certs");
    if (!srv_cert || !cli_cert) return;

    /* Create a keyless copy of cli_cert for error-path validation */
    PCCERT_CONTEXT keyless = CertCreateCertificateContext(X509_ASN_ENCODING, cli_cert->pbCertEncoded, cli_cert->cbCertEncoded);
    CHECK(keyless != NULL, "keyless cert copy");

    /* Validation checks */
    {
        HWH s = pWhOpen(L"mtls-v", WH_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
        HWH c = s ? pWhConnect(s, L"127.0.0.1", 80, 0) : NULL;
        HWH r_plain = c ? pWhOpenReq(c, L"GET", L"/", NULL, NULL, NULL, 0) : NULL;
        HWH r_tls   = c ? pWhOpenReq(c, L"GET", L"/", NULL, NULL, NULL, WH_FLAG_SECURE) : NULL;
        CHECK(r_plain && r_tls, "WH validation handles");
        if (r_plain && r_tls) {
            CHECK(!pWhSetOpt(r_plain, WH_OPTION_CLIENT_CERT_CONTEXT, (void *)cli_cert, sizeof(*cli_cert)) &&
                  GetLastError() == WH_ERR_INCORRECT_HANDLE_STATE, "WH non-secure cert -> 12019 gle=%lu", GetLastError());
            DWORD tiny = 0;
            CHECK(!pWhSetOpt(r_tls, WH_OPTION_CLIENT_CERT_CONTEXT, &tiny, sizeof(tiny)) &&
                  GetLastError() == ERROR_INVALID_PARAMETER, "WH bad len -> 87 gle=%lu", GetLastError());
            CHECK(!pWhSetOpt(r_tls, WH_OPTION_CLIENT_CERT_CONTEXT, (void *)keyless, sizeof(*keyless)),
                  "WH keyless cert rejected");
        }
        if (r_plain) pWhClose(r_plain);
        if (r_tls) pWhClose(r_tls);
        if (c) pWhClose(c);
        if (s) pWhClose(s);

        HINTERNET is = InternetOpenW(L"mtls-v", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
        HINTERNET ic = is ? InternetConnectW(is, L"127.0.0.1", 443, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0) : NULL;
        HINTERNET ir = ic ? HttpOpenRequestW(ic, L"GET", L"/", NULL, NULL, NULL, INTERNET_FLAG_SECURE, 0) : NULL;
        if (is && ir) {
            CHECK(!InternetSetOptionW(NULL, INTERNET_OPTION_CLIENT_CERT_CONTEXT, (void *)cli_cert, sizeof(*cli_cert)) &&
                  GetLastError() == ERROR_INTERNET_INCORRECT_HANDLE_TYPE, "WI NULL handle (W) -> 12018 gle=%lu", GetLastError());
            CHECK(!InternetSetOptionA(NULL, INTERNET_OPTION_CLIENT_CERT_CONTEXT, (void *)cli_cert, sizeof(*cli_cert)) &&
                  GetLastError() == ERROR_INTERNET_INCORRECT_HANDLE_TYPE, "WI NULL handle (A) -> 12018 gle=%lu", GetLastError());
            CHECK(!InternetSetOptionW(is, INTERNET_OPTION_CLIENT_CERT_CONTEXT, (void *)cli_cert, sizeof(*cli_cert)) &&
                  GetLastError() == ERROR_INTERNET_INCORRECT_HANDLE_TYPE, "WI non-req handle -> 12018 gle=%lu", GetLastError());
            DWORD tiny = 0;
            CHECK(!InternetSetOptionW(ir, INTERNET_OPTION_CLIENT_CERT_CONTEXT, &tiny, sizeof(tiny)) &&
                  GetLastError() == ERROR_INVALID_PARAMETER, "WI bad len -> 87 gle=%lu", GetLastError());
            CHECK(!InternetSetOptionW(ir, INTERNET_OPTION_CLIENT_CERT_CONTEXT, (void *)keyless, sizeof(*keyless)),
                  "WI keyless cert rejected");
        }
        if (ir) InternetCloseHandle(ir);
        if (ic) InternetCloseHandle(ic);
        if (is) InternetCloseHandle(is);
    }

    /* Live loopback mTLS server */
    SOCKET ls = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(ls, 8) == 0, "mtls listen");
    int salen = sizeof sa;
    getsockname(ls, (struct sockaddr *)&sa, &salen);

    struct mtls_srv srv = { ls, srv_cert, cli_cert, 0, ntohs(sa.sin_port) };
    HANDLE th = CreateThread(NULL, 0, mtls_server_thread, &srv, 0, NULL);
    CHECK(th != NULL, "mtls thread");
    if (th) {
        char body[64];
        CHECK(wh_fetch_body(srv.port, cli_cert, 0, body, sizeof body) && strcmp(body, "NO_CLIENT_CERT") == 0,
              "WH no cert -> NO_CLIENT_CERT got '%s'", body);
        CHECK(wh_fetch_body(srv.port, cli_cert, 1, body, sizeof body) && strcmp(body, "MTLS_OK") == 0,
              "WH with cert -> MTLS_OK got '%s'", body);
        CHECK(wh_fetch_body(srv.port, cli_cert, 2, body, sizeof body) && strcmp(body, "NO_CLIENT_CERT") == 0,
              "WH cleared cert -> NO_CLIENT_CERT got '%s'", body);

        CHECK(wi_fetch_body(srv.port, cli_cert, 0, body, sizeof body) && strcmp(body, "NO_CLIENT_CERT") == 0,
              "WI no cert -> NO_CLIENT_CERT got '%s'", body);
        CHECK(wi_fetch_body(srv.port, cli_cert, 1, body, sizeof body) && strcmp(body, "MTLS_OK") == 0,
              "WI with cert -> MTLS_OK got '%s'", body);
        CHECK(wi_fetch_body(srv.port, cli_cert, 2, body, sizeof body) && strcmp(body, "NO_CLIENT_CERT") == 0,
              "WI cleared cert -> NO_CLIENT_CERT got '%s'", body);

        InterlockedExchange(&srv.stop, 1);
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
    }
    closesocket(ls);
    if (keyless) CertFreeCertificateContext(keyless);
    delete_cert_key_container(srv_cert);
    delete_cert_key_container(cli_cert);
    CertFreeCertificateContext(srv_cert);
    CertFreeCertificateContext(cli_cert);
}

/* ---- 3. PAC & WPAD (P1 #8): WinINet PROXY_TYPE_AUTO_PROXY_URL + WinHttpDetectAutoProxyConfigUrl ---- */
struct pac_srv {
    SOCKET pac_ls;
    SOCKET proxy_ls;
    int pac_port;
    int proxy_port;
    volatile LONG stop;
    volatile LONG proxy_hits;
    volatile LONG direct_hits;
    volatile LONG wpad_hits;
};

static DWORD WINAPI pac_http_thread(LPVOID arg)
{
    struct pac_srv *st = (struct pac_srv *)arg;
    while (!InterlockedCompareExchange(&st->stop, 0, 0)) {
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(st->pac_ls, &rf);
        FD_SET(st->proxy_ls, &rf);
        struct timeval tv = { 0, 100000 };
        if (select(0, &rf, NULL, NULL, &tv) <= 0) continue;

        if (FD_ISSET(st->pac_ls, &rf)) {
            SOCKET c = accept(st->pac_ls, NULL, NULL);
            if (c != INVALID_SOCKET) {
                char req[2048] = {0};
                int n = recv(c, req, sizeof(req) - 1, 0);
                if (n > 0) {
                    char resp[512];
                    char body[256];
                    if (strstr(req, "GET /proxy.pac") || strstr(req, "GET /wpad.dat")) {
                        if (strstr(req, "GET /wpad.dat")) InterlockedIncrement(&st->wpad_hits);
                        sprintf(body, "function FindProxyForURL(url, host) { return \"PROXY 127.0.0.1:%d\"; }\n", st->proxy_port);
                        sprintf(resp, "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: %u\r\nConnection: close\r\n\r\n%s",
                                (unsigned)strlen(body), body);
                    } else if (strstr(req, "GET /https.pac")) {
                        strcpy(body, "function FindProxyForURL(url, host) { return \"HTTPS 127.0.0.1:8443\"; }\n");
                        sprintf(resp, "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: %u\r\nConnection: close\r\n\r\n%s",
                                (unsigned)strlen(body), body);
                    } else if (strstr(req, "GET /direct.pac")) {
                        strcpy(body, "function FindProxyForURL(url, host) { return \"DIRECT\"; }\n");
                        sprintf(resp, "HTTP/1.1 200 OK\r\nContent-Length: %u\r\nConnection: close\r\n\r\n%s",
                                (unsigned)strlen(body), body);
                    } else if (strstr(req, "GET /direct-target")) {
                        InterlockedIncrement(&st->direct_hits);
                        strcpy(body, "DIRECT_OK");
                        sprintf(resp, "HTTP/1.1 200 OK\r\nContent-Length: %u\r\nConnection: close\r\n\r\n%s",
                                (unsigned)strlen(body), body);
                    } else {
                        strcpy(resp, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    }
                    send_all(c, resp, (int)strlen(resp));
                }
                closesocket(c);
            }
        }
        if (FD_ISSET(st->proxy_ls, &rf)) {
            SOCKET c = accept(st->proxy_ls, NULL, NULL);
            if (c != INVALID_SOCKET) {
                char req[2048] = {0};
                int n = recv(c, req, sizeof(req) - 1, 0);
                if (n > 0) {
                    InterlockedIncrement(&st->proxy_hits);
                    const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nVIA_PAC_PROXY";
                    send_all(c, resp, (int)strlen(resp));
                }
                closesocket(c);
            }
        }
    }
    return 0;
}

static void test_pac_wpad(void)
{
    SOCKET pls = socket(AF_INET, SOCK_STREAM, 0);
    SOCKET xls = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in psa, xsa;
    memset(&psa, 0, sizeof psa); psa.sin_family = AF_INET; psa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    memset(&xsa, 0, sizeof xsa); xsa.sin_family = AF_INET; xsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(pls, (struct sockaddr *)&psa, sizeof psa) == 0 && listen(pls, 8) == 0, "pac listen");
    CHECK(bind(xls, (struct sockaddr *)&xsa, sizeof xsa) == 0 && listen(xls, 8) == 0, "proxy listen");
    int sl = sizeof psa;
    getsockname(pls, (struct sockaddr *)&psa, &sl);
    sl = sizeof xsa;
    getsockname(xls, (struct sockaddr *)&xsa, &sl);

    struct pac_srv srv = { pls, xls, ntohs(psa.sin_port), ntohs(xsa.sin_port), 0, 0, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, pac_http_thread, &srv, 0, NULL);
    CHECK(th != NULL, "pac thread");

    /* (a) WinINet PROXY_TYPE_AUTO_PROXY_URL returning PROXY routes through proxy_port */
    {
        HINTERNET s = InternetOpenW(L"pac", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
        WCHAR pac_url[128];
        swprintf(pac_url, 128, L"http://127.0.0.1:%d/proxy.pac", srv.pac_port);
        INTERNET_PER_CONN_OPTIONW opts[2];
        opts[0].dwOption = INTERNET_PER_CONN_FLAGS;
        opts[0].Value.dwValue = PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL;
        opts[1].dwOption = INTERNET_PER_CONN_AUTOCONFIG_URL;
        opts[1].Value.pszValue = pac_url;
        INTERNET_PER_CONN_OPTION_LISTW lst = { sizeof(lst), NULL, 2, 0, opts };
        CHECK(InternetSetOptionW(s, INTERNET_OPTION_PER_CONNECTION_OPTION, &lst, sizeof(lst)),
              "WI set AUTO_PROXY_URL gle=%lu", GetLastError());

        HINTERNET u = InternetOpenUrlW(s, L"http://titania.invalid/pac-test", NULL, 0,
                                       INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE, 0);
        char body[64] = {0};
        DWORD got = 0;
        if (u) { InternetReadFile(u, body, sizeof(body) - 1, &got); InternetCloseHandle(u); }
        CHECK(u != NULL && strcmp(body, "VIA_PAC_PROXY") == 0 && srv.proxy_hits >= 1,
              "WI PAC proxy route u=%p body='%s' hits=%ld gle=%lu", u, body, srv.proxy_hits, GetLastError());

        /* (b) WinINet PROXY_TYPE_AUTO_PROXY_URL returning DIRECT bypasses proxy */
        swprintf(pac_url, 128, L"http://127.0.0.1:%d/direct.pac", srv.pac_port);
        CHECK(InternetSetOptionW(s, INTERNET_OPTION_PER_CONNECTION_OPTION, &lst, sizeof(lst)), "WI set DIRECT PAC");
        WCHAR tgt[128];
        swprintf(tgt, 128, L"http://127.0.0.1:%d/direct-target", srv.pac_port);
        LONG prev_px = srv.proxy_hits;
        u = InternetOpenUrlW(s, tgt, NULL, 0, INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE, 0);
        body[0] = 0; got = 0;
        if (u) { InternetReadFile(u, body, sizeof(body) - 1, &got); body[got] = 0; InternetCloseHandle(u); }
        CHECK(u != NULL && strcmp(body, "DIRECT_OK") == 0 && srv.proxy_hits == prev_px && srv.direct_hits >= 1,
              "WI PAC DIRECT route u=%p body='%s' px=%ld dir=%ld", u, body, srv.proxy_hits, srv.direct_hits);

        /* (c) WinINet PROXY_TYPE_AUTO_PROXY_URL 404 falls back cleanly to DIRECT */
        swprintf(pac_url, 128, L"http://127.0.0.1:%d/missing.pac", srv.pac_port);
        CHECK(InternetSetOptionW(s, INTERNET_OPTION_PER_CONNECTION_OPTION, &lst, sizeof(lst)), "WI set 404 PAC");
        u = InternetOpenUrlW(s, tgt, NULL, 0, INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE, 0);
        body[0] = 0; got = 0;
        if (u) { InternetReadFile(u, body, sizeof(body) - 1, &got); body[got] = 0; InternetCloseHandle(u); }
        CHECK(u != NULL && strcmp(body, "DIRECT_OK") == 0, "WI PAC 404 fallback body='%s'", body);

        InternetCloseHandle(s);
    }

    /* (d) WinHttpDetectAutoProxyConfigUrl DNS_A probe */
    {
        /* Default (no wpad host): fails cleanly with ERROR_WINHTTP_AUTODETECTION_FAILED */
        SetEnvironmentVariableW(L"TITANIA_TEST_WPAD_PORT", NULL);
        LPWSTR detected = (LPWSTR)(uintptr_t)1;
        SetLastError(0xdead);
        CHECK(!pWhDetectWpad(WH_AUTO_DETECT_TYPE_DNS_A, &detected) &&
              GetLastError() == WH_ERR_AUTODETECTION_FAILED && detected == NULL,
              "WPAD default fail gle=%lu url=%p", GetLastError(), detected);

        /* With TITANIA_TEST_WPAD_PORT (under TITANIA_TEST_HOOKS=1): exercises real DNS_A + HTTP /wpad.dat probe */
        WCHAR pstr[32];
        swprintf(pstr, 32, L"%d", srv.pac_port);
        SetEnvironmentVariableW(L"TITANIA_TEST_WPAD_PORT", pstr);
        detected = NULL;
        SetLastError(0xdead);
        BOOL ok = pWhDetectWpad(WH_AUTO_DETECT_TYPE_DNS_A, &detected);
        CHECK(ok && GetLastError() == 0 && detected != NULL && wcsstr(detected, L"/wpad.dat") != NULL,
              "WPAD DNS_A detect ok=%d gle=%lu url='%ls'", ok, GetLastError(), detected ? detected : L"(null)");
        if (detected) GlobalFree(detected);

        /* WinHttpGetProxyForUrl with F_AUTODETECT | DNS_A uses detected WPAD script with single HTTP fetch */
        HWH ws = pWhOpen(L"wpad", WH_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
        WH_AUTOPROXY_OPTIONS ao;
        memset(&ao, 0, sizeof ao);
        ao.dwFlags = WH_AUTOPROXY_AUTO_DETECT;
        ao.dwAutoDetectFlags = WH_AUTO_DETECT_TYPE_DNS_A;
        WH_PROXY_INFO pi;
        memset(&pi, 0, sizeof pi);
        LONG wpad_before = srv.wpad_hits;
        ok = pWhGetProxy(ws, L"http://titania.invalid/x", &ao, &pi);
        WCHAR want_px[64];
        swprintf(want_px, 64, L"127.0.0.1:%d", srv.proxy_port);
        CHECK(ok && pi.dwAccessType == WH_ACCESS_TYPE_NAMED_PROXY &&
              pi.lpszProxy && wcscmp(pi.lpszProxy, want_px) == 0 &&
              (srv.wpad_hits - wpad_before) == 1,
              "WinHttpGetProxyForUrl AUTODETECT ok=%d type=%lu px='%ls' wpad_fetches=%ld",
              ok, pi.dwAccessType, pi.lpszProxy ? pi.lpszProxy : L"(null)", srv.wpad_hits - wpad_before);
        if (pi.lpszProxy) GlobalFree(pi.lpszProxy);
        if (pi.lpszProxyBypass) GlobalFree(pi.lpszProxyBypass);

        /* PAC "HTTPS host:port" preserves https:// scheme (no plaintext downgrade) */
        WCHAR https_pac[128];
        swprintf(https_pac, 128, L"http://127.0.0.1:%d/https.pac", srv.pac_port);
        memset(&ao, 0, sizeof ao);
        ao.dwFlags = WH_AUTOPROXY_CONFIG_URL;
        ao.lpszAutoConfigUrl = https_pac;
        memset(&pi, 0, sizeof pi);
        ok = pWhGetProxy(ws, L"https://titania.invalid/x", &ao, &pi);
        CHECK(ok && pi.dwAccessType == WH_ACCESS_TYPE_NAMED_PROXY &&
              pi.lpszProxy && wcscmp(pi.lpszProxy, L"https://127.0.0.1:8443") == 0,
              "PAC HTTPS directive ok=%d px='%ls'", ok, pi.lpszProxy ? pi.lpszProxy : L"(null)");
        if (pi.lpszProxy) GlobalFree(pi.lpszProxy);
        if (pi.lpszProxyBypass) GlobalFree(pi.lpszProxyBypass);
        pWhClose(ws);

        SetEnvironmentVariableW(L"TITANIA_TEST_WPAD_PORT", NULL);
    }

    InterlockedExchange(&srv.stop, 1);
    if (th) { WaitForSingleObject(th, 3000); CloseHandle(th); }
    closesocket(pls);
    closesocket(xls);
}

/* ---- 4. S137-OPEN-4: EnumDateFormatsExEx multiple short-date formats & early stop ---- */
static int g_df_cnt;
static WCHAR g_df_first[64];
static WCHAR g_df_second[64];
static LPARAM g_df_lp;
static BOOL CALLBACK df_exex_cb(LPWSTR fmt, CALID cal, LPARAM lp)
{
    (void)cal;
    g_df_lp = lp;
    if (g_df_cnt == 0) lstrcpynW(g_df_first, fmt, 64);
    else if (g_df_cnt == 1) lstrcpynW(g_df_second, fmt, 64);
    g_df_cnt++;
    return g_df_cnt < 2; /* stop after 2nd format */
}
static int g_dfw_cnt;
static BOOL CALLBACK df_w_cb(LPWSTR fmt)
{
    (void)fmt;
    g_dfw_cnt++;
    return g_dfw_cnt < 2;
}
static void test_enum_date_formats(void)
{
    WCHAR primary[64] = {0};
    GetLocaleInfoEx(L"en-US", LOCALE_SSHORTDATE, primary, 64);
    g_df_cnt = 0; g_df_first[0] = 0; g_df_second[0] = 0; g_df_lp = 0;
    BOOL ok = EnumDateFormatsExEx(df_exex_cb, L"en-US", DATE_SHORTDATE, (LPARAM)0x5137);
    CHECK(ok && g_df_cnt == 2 && g_df_lp == (LPARAM)0x5137 &&
          wcscmp(g_df_first, primary) == 0 && g_df_second[0] != 0 &&
          wcscmp(g_df_first, g_df_second) != 0,
          "EnumDateFormatsExEx ok=%d cnt=%d first='%ls' second='%ls'",
          ok, g_df_cnt, g_df_first, g_df_second);

    g_dfw_cnt = 0;
    ok = EnumDateFormatsW(df_w_cb, 0x0409, DATE_SHORTDATE);
    CHECK(ok && g_dfw_cnt == 2, "EnumDateFormatsW early stop ok=%d cnt=%d", ok, g_dfw_cnt);

    /* S140-OPEN-12: invalid lang-script-variant without region fails 0/87 */
    WCHAR loc_buf[64] = {0};
    SetLastError(0xdead);
    CHECK(GetLocaleInfoEx(L"zz-ZZZZ-invalid", LOCALE_SDECIMAL, loc_buf, 64) == 0 &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "GetLocaleInfoEx(zz-ZZZZ-invalid) gle=%lu", GetLastError());
}

/* ---- 5. S137-OPEN-5: EnumPropsExW/A global string atom resolution ---- */
struct prop_counts { int str_cnt, int_cnt, saw_str, saw_atom_str, saw_int; };
static BOOL CALLBACK prop_ex_w_cb(HWND hw, LPWSTR s, HANDLE d, ULONG_PTR lp)
{
    (void)hw;
    struct prop_counts *pc = (struct prop_counts *)lp;
    if (IS_INTRESOURCE(s)) {
        pc->int_cnt++;
        if ((uintptr_t)s == 77 && d == (HANDLE)222) pc->saw_int = 1;
    } else {
        pc->str_cnt++;
        if (wcscmp(s, L"S137_StrProp") == 0 && d == (HANDLE)111) pc->saw_str = 1;
        if (wcscmp(s, L"S137_AtomProp") == 0 && d == (HANDLE)333) pc->saw_atom_str = 1;
    }
    return TRUE;
}
static BOOL CALLBACK prop_ex_a_cb(HWND hw, LPSTR s, HANDLE d, ULONG_PTR lp)
{
    (void)hw;
    struct prop_counts *pc = (struct prop_counts *)lp;
    if (IS_INTRESOURCE(s)) {
        pc->int_cnt++;
        if ((uintptr_t)s == 77 && d == (HANDLE)222) pc->saw_int = 1;
    } else {
        pc->str_cnt++;
        if (strcmp(s, "S137_StrProp") == 0 && d == (HANDLE)111) pc->saw_str = 1;
        if (strcmp(s, "S137_AtomProp") == 0 && d == (HANDLE)333) pc->saw_atom_str = 1;
    }
    return TRUE;
}
static void test_enum_props_atoms(void)
{
    HWND hw = CreateWindowExW(0, L"STATIC", L"s137", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindowExW");
    if (!hw) return;
    ATOM ga = GlobalAddAtomW(L"S137_AtomProp");
    CHECK(ga >= 0xC000, "GlobalAddAtomW ga=%u", ga);
    CHECK(SetPropW(hw, L"S137_StrProp", (HANDLE)111), "SetPropW str");
    CHECK(SetPropW(hw, (LPCWSTR)(uintptr_t)ga, (HANDLE)333), "SetPropW global atom");
    CHECK(SetPropW(hw, (LPCWSTR)(uintptr_t)77, (HANDLE)222), "SetPropW int atom");

    struct prop_counts pw = {0}, pa = {0};
    SetLastError(0x7777);
    int rw = EnumPropsExW(hw, prop_ex_w_cb, (LPARAM)&pw);
    CHECK(rw == 1 && pw.str_cnt == 2 && pw.int_cnt == 1 && pw.saw_str && pw.saw_atom_str && pw.saw_int,
          "EnumPropsExW rw=%d s=%d a=%d flags=%d,%d,%d", rw, pw.str_cnt, pw.int_cnt, pw.saw_str, pw.saw_atom_str, pw.saw_int);
    CHECK(GetLastError() == 0x7777, "EnumPropsExW preserves GLE=%lu", GetLastError());

    int ra = EnumPropsExA(hw, prop_ex_a_cb, (LPARAM)&pa);
    CHECK(ra == 1 && pa.str_cnt == 2 && pa.int_cnt == 1 && pa.saw_str && pa.saw_atom_str && pa.saw_int,
          "EnumPropsExA ra=%d s=%d a=%d flags=%d,%d,%d", ra, pa.str_cnt, pa.int_cnt, pa.saw_str, pa.saw_atom_str, pa.saw_int);

    DestroyWindow(hw);
    GlobalDeleteAtom(ga);
}

/* ---- 6. S138-OPEN-8 / S139-OPEN-5: UrlIsW/A(URLIS_DIRECTORY) ---- */
static void test_urlis_directory(void)
{
    CHECK(UrlIsW(L"http://user:pw@example.com:8080/a/b/?q=1", URLIS_DIRECTORY) == TRUE, "UrlIsW /?q=1");
    CHECK(UrlIsW(L"http://example.com/a/b/#frag", URLIS_DIRECTORY) == TRUE, "UrlIsW /#frag");
    CHECK(UrlIsW(L"http://example.com/a/b?q=1/", URLIS_DIRECTORY) == FALSE, "UrlIsW ?q=1/");
    CHECK(UrlIsW(L"http://example.com/a/b#f/", URLIS_DIRECTORY) == FALSE, "UrlIsW #f/");
    CHECK(UrlIsW(L"file:///C:/dir/?x=1", URLIS_DIRECTORY) == TRUE, "UrlIsW file /?x=1");
    CHECK(UrlIsW(L"http://example.com", URLIS_DIRECTORY) == TRUE, "UrlIsW host");
    CHECK(UrlIsW(L"http://example.com/a.txt", URLIS_DIRECTORY) == FALSE, "UrlIsW file");

    CHECK(UrlIsA("http://example.com/a/b/?q=1", URLIS_DIRECTORY) == TRUE, "UrlIsA /?q=1");
    CHECK(UrlIsA("http://example.com/a/b/#frag", URLIS_DIRECTORY) == TRUE, "UrlIsA /#frag");
    CHECK(UrlIsA("http://example.com/a/b?q=1/", URLIS_DIRECTORY) == FALSE, "UrlIsA ?q=1/");
    CHECK(UrlIsA("file:///C:/dir/?x=1", URLIS_DIRECTORY) == TRUE, "UrlIsA file /?x=1");
}

/* ---- 7. S138-OPEN-9 / S139-OPEN-4: PathBuildRootW/A OOB NUL-termination ---- */
static void test_path_build_root(void)
{
    char a[16];
    WCHAR w[16];
    strcpy(a, "ZZZZ"); CHECK(PathBuildRootA(a, 0) == a && strcmp(a, "A:\\") == 0, "PathBuildRootA(0)");
    strcpy(a, "ZZZZ"); CHECK(PathBuildRootA(a, 25) == a && strcmp(a, "Z:\\") == 0, "PathBuildRootA(25)");
    strcpy(a, "ZZZZ"); CHECK(PathBuildRootA(a, 26) == a && a[0] == 0, "PathBuildRootA(26) got '%s'", a);
    strcpy(a, "ZZZZ"); CHECK(PathBuildRootA(a, -1) == a && a[0] == 0, "PathBuildRootA(-1) got '%s'", a);
    strcpy(a, "ZZZZ"); CHECK(PathBuildRootA(a, 100) == a && a[0] == 0, "PathBuildRootA(100) got '%s'", a);
    CHECK(PathBuildRootA(NULL, 26) == NULL, "PathBuildRootA(NULL)");

    wcscpy(w, L"ZZZZ"); CHECK(PathBuildRootW(w, 0) == w && wcscmp(w, L"A:\\") == 0, "PathBuildRootW(0)");
    wcscpy(w, L"ZZZZ"); CHECK(PathBuildRootW(w, 25) == w && wcscmp(w, L"Z:\\") == 0, "PathBuildRootW(25)");
    wcscpy(w, L"ZZZZ"); CHECK(PathBuildRootW(w, 26) == w && w[0] == 0, "PathBuildRootW(26) got '%ls'", w);
    wcscpy(w, L"ZZZZ"); CHECK(PathBuildRootW(w, -1) == w && w[0] == 0, "PathBuildRootW(-1) got '%ls'", w);
    wcscpy(w, L"ZZZZ"); CHECK(PathBuildRootW(w, 100) == w && w[0] == 0, "PathBuildRootW(100) got '%ls'", w);
    CHECK(PathBuildRootW(NULL, 26) == NULL, "PathBuildRootW(NULL)");
}

/* ---- 8. S138-OPEN-10 / S139-OPEN-3: RtlStringFromGUID & RtlStringFromGUIDEx lowercase ---- */
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } T_USTR;
typedef LONG (WINAPI *fn_RtlStrGuid)(const GUID *, T_USTR *);
typedef LONG (WINAPI *fn_RtlStrGuidEx)(const GUID *, T_USTR *, BOOLEAN);
typedef void (WINAPI *fn_RtlFreeUS)(T_USTR *);
static void test_rtl_guid_case(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_RtlStrGuid   pStr   = (fn_RtlStrGuid)(void *)GetProcAddress(nt, "RtlStringFromGUID");
    fn_RtlStrGuidEx pStrEx = (fn_RtlStrGuidEx)(void *)GetProcAddress(nt, "RtlStringFromGUIDEx");
    fn_RtlFreeUS    pFree  = (fn_RtlFreeUS)(void *)GetProcAddress(nt, "RtlFreeUnicodeString");
    CHECK(pStr && pStrEx && pFree, "ntdll RtlStringFromGUID* exports");
    if (!pStr || !pStrEx || !pFree) return;

    const GUID g = { 0x12345678, 0x9ABC, 0xDEF0, { 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0 } };
    const WCHAR *want_low = L"{12345678-9abc-def0-1234-56789abcdef0}";
    const WCHAR *want_up  = L"{12345678-9ABC-DEF0-1234-56789ABCDEF0}";

    T_USTR u = {0};
    CHECK(pStr(&g, &u) == 0 && u.Length == 76 && wcscmp(u.Buffer, want_low) == 0,
          "RtlStringFromGUID got '%ls'", u.Buffer ? u.Buffer : L"(null)");
    pFree(&u);

    memset(&u, 0, sizeof u);
    CHECK(pStrEx(&g, &u, TRUE) == 0 && u.Length == 76 && wcscmp(u.Buffer, want_low) == 0,
          "RtlStringFromGUIDEx(TRUE) got '%ls'", u.Buffer ? u.Buffer : L"(null)");
    pFree(&u);

    WCHAR fixed[64] = {0};
    u.Buffer = fixed; u.Length = 0; u.MaximumLength = sizeof(fixed);
    CHECK(pStrEx(&g, &u, FALSE) == 0 && u.Length == 76 && wcscmp(u.Buffer, want_low) == 0,
          "RtlStringFromGUIDEx(FALSE) got '%ls'", fixed);

    /* S140-OPEN-2: alloc=FALSE with Buffer==NULL & MaxLen>=78 returns STATUS_SUCCESS + Length=76 */
    u.Buffer = NULL; u.Length = 0; u.MaximumLength = 128;
    CHECK(pStrEx(&g, &u, FALSE) == 0 && u.Length == 76,
          "RtlStringFromGUIDEx(FALSE, NULL, 128) len=%u", u.Length);
    u.Buffer = NULL; u.Length = 0; u.MaximumLength = 76;
    CHECK(pStrEx(&g, &u, FALSE) == (LONG)0xC0000023 && u.Length == 0,
          "RtlStringFromGUIDEx(FALSE, NULL, 76) -> BUFFER_TOO_SMALL");

    /* ole32!StringFromGUID2 stays uppercase */
    WCHAR oleb[64] = {0};
    CHECK(StringFromGUID2(&g, oleb, 64) == 39 && wcscmp(oleb, want_up) == 0,
          "StringFromGUID2 uppercase got '%ls'", oleb);
}

/* ---- 9. S139-OPEN-14: CompareStringOrdinal rejects non-0/1 bIgnoreCase ---- */
static void test_compare_string_ordinal(void)
{
    static const int bad_ci[] = { 2, 3, -1, 0x100, (int)0x80000000u };
    for (int i = 0; i < (int)(sizeof(bad_ci) / sizeof(bad_ci[0])); i++) {
        SetLastError(0xdead);
        CHECK(CompareStringOrdinal(L"a", 1, L"A", 1, bad_ci[i]) == 0 &&
              GetLastError() == ERROR_INVALID_PARAMETER,
              "CompareStringOrdinal(ci=%d) gle=%lu", bad_ci[i], GetLastError());
        SetLastError(0xdead);
        CHECK(CompareStringOrdinal(L"a", 1, L"a", 1, bad_ci[i]) == 0 &&
              GetLastError() == ERROR_INVALID_PARAMETER,
              "CompareStringOrdinal identical(ci=%d) gle=%lu", bad_ci[i], GetLastError());
    }
    CHECK(CompareStringOrdinal(L"a", 1, L"A", 1, 0) == CSTR_GREATER_THAN, "CompareStringOrdinal(ci=0)");
    CHECK(CompareStringOrdinal(L"a", 1, L"A", 1, 1) == CSTR_EQUAL, "CompareStringOrdinal(ci=1)");
}

/* ---- 10. S139-OPEN-16: ConvertStringSecurityDescriptorToSecurityDescriptorW("D:INVALID_SDDL") -> 87 ---- */
static void test_sddl_invalid(void)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    SetLastError(0xdead);
    CHECK(!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:INVALID_SDDL", SDDL_REVISION_1, &sd, NULL) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "SDDL D:INVALID_SDDL (W) gle=%lu", GetLastError());
    SetLastError(0xdead);
    CHECK(!ConvertStringSecurityDescriptorToSecurityDescriptorA("D:INVALID_SDDL", SDDL_REVISION_1, &sd, NULL) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "SDDL D:INVALID_SDDL (A) gle=%lu", GetLastError());
    /* Preserves existing Win11/tests/security.c:624 D:Q(...) -> ERROR_INVALID_ACL */
    SetLastError(0xdead);
    CHECK(!ConvertStringSecurityDescriptorToSecurityDescriptorA("D:Q(A;;GA;;;WD)", SDDL_REVISION_1, &sd, NULL) &&
          GetLastError() == ERROR_INVALID_ACL,
          "SDDL D:Q(...) gle=%lu", GetLastError());
    /* Valid SDDL still succeeds */
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:SYG:BAD:(A;;GA;;;WD)", SDDL_REVISION_1, &sd, NULL) && sd != NULL,
          "SDDL valid");
    if (sd) LocalFree(sd);
}

int main(void)
{
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    load_winhttp();
    test_http_headers();
    test_mtls();
    test_pac_wpad();
    test_enum_date_formats();
    test_enum_props_atoms();
    test_urlis_directory();
    test_path_build_root();
    test_rtl_guid_case();
    test_compare_string_ordinal();
    test_sddl_invalid();
    WSACleanup();
    if (g_fails) {
        printf("TEST_S137_S139_NET_1440 FAILED (%d fails)\n", g_fails);
        return 1;
    }
    printf("TEST_S137_S139_NET_1440 OK\n");
    return 0;
}
