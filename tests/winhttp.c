/* WinHTTP requests (sync and async callbacks), headers, options, cookies, URL helpers against
 * tests/http_server.py; the TLS options against its --tls instance.  usage: winhttp.exe PORT [TLSPORT] */
#include <winsock2.h>
#include <windows.h>
#include <schannel.h>
#include <winhttp.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf(" (error %lu)\n", GetLastError()); fails++; } } while (0)

static INTERNET_PORT port;

static DWORD status_of(HINTERNET r)
{
    DWORD code = 0, len = sizeof code;
    WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &code, &len, WINHTTP_NO_HEADER_INDEX);
    return code;
}
static DWORD read_body(HINTERNET r, char *buf, DWORD cap)
{
    DWORD total = 0, avail, got;
    while (WinHttpQueryDataAvailable(r, &avail) && avail) {
        if (avail > cap - 1 - total) avail = cap - 1 - total;
        if (!avail || !WinHttpReadData(r, buf + total, avail, &got) || !got) break;
        total += got;
    }
    buf[total] = 0;
    return total;
}
static HINTERNET get(HINTERNET c, const WCHAR *verb, const WCHAR *path)
{
    HINTERNET r = WinHttpOpenRequest(c, verb, path, NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    CHECK(r, "WinHttpOpenRequest");
    return r;
}

static void sync_tests(void)
{
    HINTERNET s = WinHttpOpen(L"TitaniaTest/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    CHECK(s, "WinHttpOpen");
    CHECK(WinHttpSetTimeouts(s, 5000, 5000, 5000, 5000), "timeouts");
    HINTERNET c = WinHttpConnect(s, L"127.0.0.1", port, 0);
    CHECK(c, "WinHttpConnect");
    char buf[512];
    WCHAR wbuf[128];

    HINTERNET r = get(c, L"GET", L"/hello");
    CHECK(!WinHttpReceiveResponse(r, NULL) && GetLastError() == ERROR_WINHTTP_CANNOT_CALL_BEFORE_SEND, "receive before send");
    CHECK(WinHttpAddRequestHeaders(r, L"X-One: 1\r\nX-Two: 2", (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD), "add headers");
    CHECK(WinHttpSendRequest(r, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0), "send");
    CHECK(WinHttpReceiveResponse(r, NULL), "receive");
    CHECK(status_of(r) == 200, "status %lu", status_of(r));
    DWORD len = 0;
    CHECK(!WinHttpQueryHeaders(r, WINHTTP_QUERY_CUSTOM, L"X-Test", WINHTTP_NO_OUTPUT_BUFFER, &len, WINHTTP_NO_HEADER_INDEX) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len == 8, "size query %lu", len);
    len = sizeof wbuf;
    CHECK(WinHttpQueryHeaders(r, WINHTTP_QUERY_CUSTOM, L"X-Test", wbuf, &len, WINHTTP_NO_HEADER_INDEX) && !wcscmp(wbuf, L"abc") && len == 6, "custom header len %lu", len);
    len = sizeof wbuf;
    CHECK(WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_TEXT, WINHTTP_HEADER_NAME_BY_INDEX, wbuf, &len, WINHTTP_NO_HEADER_INDEX) && !wcscmp(wbuf, L"OK"), "status text");
    len = sizeof wbuf;
    CHECK(WinHttpQueryHeaders(r, WINHTTP_QUERY_VERSION, WINHTTP_HEADER_NAME_BY_INDEX, wbuf, &len, WINHTTP_NO_HEADER_INDEX) && !wcscmp(wbuf, L"HTTP/1.1"), "version");
    SYSTEMTIME st; len = sizeof st;
    CHECK(WinHttpQueryHeaders(r, WINHTTP_QUERY_LAST_MODIFIED | WINHTTP_QUERY_FLAG_SYSTEMTIME, WINHTTP_HEADER_NAME_BY_INDEX, &st, &len, WINHTTP_NO_HEADER_INDEX) && st.wYear == 2015 && st.wDay == 21, "systemtime");
    len = sizeof wbuf;
    CHECK(!WinHttpQueryHeaders(r, WINHTTP_QUERY_CUSTOM, L"X-Missing", wbuf, &len, WINHTTP_NO_HEADER_INDEX) && GetLastError() == ERROR_WINHTTP_HEADER_NOT_FOUND, "missing header");
    len = sizeof wbuf;
    CHECK(WinHttpQueryHeaders(r, WINHTTP_QUERY_CUSTOM | WINHTTP_QUERY_FLAG_REQUEST_HEADERS, L"X-Two", wbuf, &len, WINHTTP_NO_HEADER_INDEX) && !wcscmp(wbuf, L"2"), "request header");
    CHECK(read_body(r, buf, sizeof buf) == 11 && !strcmp(buf, "hello world"), "body '%s'", buf);
    DWORD type = 0; len = sizeof type;
    CHECK(WinHttpQueryOption(r, WINHTTP_OPTION_HANDLE_TYPE, &type, &len) && type == WINHTTP_HANDLE_TYPE_REQUEST, "handle type");
    WinHttpCloseHandle(r);

    /* POST: optional data plus WinHttpWriteData */
    r = get(c, L"POST", L"/echo");
    CHECK(WinHttpSendRequest(r, L"Content-Type: text/plain", (DWORD)-1, "first-", 6, 12, 0), "POST send");
    DWORD w = 0;
    CHECK(WinHttpWriteData(r, "second", 6, &w) && w == 6, "write data");
    CHECK(WinHttpReceiveResponse(r, NULL) && status_of(r) == 200, "POST response");
    CHECK(read_body(r, buf, sizeof buf) == 12 && !strcmp(buf, "first-second"), "POST echo '%s'", buf);
    WinHttpCloseHandle(r);

    /* redirects: followed by default, or not with WINHTTP_DISABLE_REDIRECTS */
    r = get(c, L"GET", L"/redirect");
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL) && status_of(r) == 200, "redirect followed");
    len = sizeof wbuf;
    CHECK(WinHttpQueryOption(r, WINHTTP_OPTION_URL, wbuf, &len) && wcsstr(wbuf, L"/hello"), "final url");
    WinHttpCloseHandle(r);
    r = get(c, L"GET", L"/redirect");
    DWORD opt = WINHTTP_DISABLE_REDIRECTS;
    CHECK(WinHttpSetOption(r, WINHTTP_OPTION_DISABLE_FEATURE, &opt, sizeof opt), "disable redirects");
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL) && status_of(r) == 302, "redirect not followed %lu", status_of(r));
    WinHttpCloseHandle(r);

    /* a large body */
    r = get(c, L"GET", L"/big?n=2000000");
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL), "big");
    static unsigned char big[65536];
    DWORD total = 0, got, bad = 0;
    while (WinHttpReadData(r, big, sizeof big, &got) && got) {
        for (DWORD i = 0; i < got; i++) if (big[i] != (unsigned char)(((total + i) * 7 + 3) & 255)) bad++;
        total += got;
    }
    CHECK(total == 2000000 && !bad, "big %lu bytes, %lu wrong", total, bad);
    WinHttpCloseHandle(r);

    /* decompression on request */
    r = get(c, L"GET", L"/gzip");
    opt = WINHTTP_DECOMPRESSION_FLAG_ALL;
    CHECK(WinHttpSetOption(r, WINHTTP_OPTION_DECOMPRESSION, &opt, sizeof opt), "decompression option");
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL), "gzip");
    CHECK(read_body(r, buf, sizeof buf) == 16 && !strcmp(buf, "compressed hello"), "gunzipped '%s'", buf);
    WinHttpCloseHandle(r);

    /* cookies stay within the session */
    r = get(c, L"GET", L"/setcookie");
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL), "setcookie");
    WinHttpCloseHandle(r);
    r = get(c, L"GET", L"/getcookie");
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL), "getcookie");
    CHECK(read_body(r, buf, sizeof buf) && strstr(buf, "tc=42"), "cookie sent back '%s'", buf);
    WinHttpCloseHandle(r);
    /* Review 378 H1: WINHTTP_DISABLE_COOKIES after a pooled cookie-enabled request must NOT send cookies */
    r = get(c, L"GET", L"/getcookie");
    opt = WINHTTP_DISABLE_COOKIES;
    CHECK(WinHttpSetOption(r, WINHTTP_OPTION_DISABLE_FEATURE, &opt, sizeof opt), "disable cookies");
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL), "getcookie disabled");
    read_body(r, buf, sizeof buf);
    CHECK(!strstr(buf, "tc=42"), "WINHTTP_DISABLE_COOKIES leaked pooled cookie '%s'", buf);
    WinHttpCloseHandle(r);
    /* Session cookie jar remains intact for subsequent cookie-enabled requests */
    r = get(c, L"GET", L"/getcookie");
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL), "getcookie again");
    CHECK(read_body(r, buf, sizeof buf) && strstr(buf, "tc=42"), "cookie still present '%s'", buf);
    WinHttpCloseHandle(r);
    WinHttpCloseHandle(c);

    /* connection refused */
    /* Pooled transfer/easy-handle burst: 20 sequential GET/POST requests on one session */
    {
        HINTERNET cp = WinHttpConnect(s, L"127.0.0.1", port, 0);
        CHECK(cp != NULL, "pool burst connect");
        for (int i = 0; i < 20; i++) {
            HINTERNET rp = get(cp, (i & 1) ? L"POST" : L"GET", (i & 1) ? L"/echo" : L"/hello");
            if (i & 1) {
                char msg[32]; int n = sprintf(msg, "pool-%d", i);
                CHECK(WinHttpSendRequest(rp, L"Content-Type: text/plain", (DWORD)-1, msg, (DWORD)n, (DWORD)n, 0) &&
                      WinHttpReceiveResponse(rp, NULL) && status_of(rp) == 200, "pool POST %d", i);
                CHECK(read_body(rp, buf, sizeof buf) == (DWORD)n && !strcmp(buf, msg), "pool POST body %d '%s'", i, buf);
            } else {
                CHECK(WinHttpSendRequest(rp, NULL, 0, NULL, 0, 0, 0) &&
                      WinHttpReceiveResponse(rp, NULL) && status_of(rp) == 200, "pool GET %d", i);
                CHECK(read_body(rp, buf, sizeof buf) == 11 && !strcmp(buf, "hello world"), "pool GET body %d '%s'", i, buf);
            }
            WinHttpCloseHandle(rp);
        }
        /* Review 378 C1: overlapping request while another holds an XferPool thread in on_upload must not deadlock */
        {
            HINTERNET r1 = get(cp, L"POST", L"/echo");
            HINTERNET r2 = get(cp, L"GET", L"/hello");
            CHECK(WinHttpSendRequest(r1, L"Content-Type: text/plain", (DWORD)-1, "first-", 6, 12, 0), "C1 streaming POST start");
            /* r1 is now waiting in on_upload for 6 more bytes; r2 must run concurrently on another worker */
            CHECK(WinHttpSendRequest(r2, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r2, NULL) && status_of(r2) == 200,
                  "C1 concurrent GET while POST blocked");
            CHECK(read_body(r2, buf, sizeof buf) == 11 && !strcmp(buf, "hello world"), "C1 concurrent GET body '%s'", buf);
            WinHttpCloseHandle(r2);
            DWORD w2 = 0;
            CHECK(WinHttpWriteData(r1, "second", 6, &w2) && w2 == 6, "C1 streaming POST finish write");
            CHECK(WinHttpReceiveResponse(r1, NULL) && status_of(r1) == 200, "C1 streaming POST response");
            CHECK(read_body(r1, buf, sizeof buf) == 12 && !strcmp(buf, "first-second"), "C1 streaming POST body '%s'", buf);
            WinHttpCloseHandle(r1);
        }
        WinHttpCloseHandle(cp);
    }

    c = WinHttpConnect(s, L"127.0.0.1", 1, 0);
    r = get(c, L"GET", L"/");
    BOOL ok = WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL);
    CHECK(!ok && GetLastError() == ERROR_WINHTTP_CANNOT_CONNECT, "refused");
    WinHttpCloseHandle(r);
    WinHttpCloseHandle(c);
    WinHttpCloseHandle(s);
}

/* async: a state machine driven by callbacks, the way Chromium-less HTTP clients use WinHTTP */
static HANDLE done_ev, closed_ev;
static unsigned char abuf[16384];
static DWORD atotal, abad, astatus, aerror;
static volatile LONG closings;
static void CALLBACK cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    if (ctx != 7) return;
    switch (status) {
    case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE:
        if (!WinHttpReceiveResponse(h, NULL)) { aerror = GetLastError(); SetEvent(done_ev); }
        break;
    case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE:
        astatus = status_of(h);
        WinHttpQueryDataAvailable(h, NULL);
        break;
    case WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE: {
        DWORD n = *(DWORD *)info;
        if (!n) { SetEvent(done_ev); break; }
        WinHttpReadData(h, abuf, n < sizeof abuf ? n : sizeof abuf, NULL);
        break;
    }
    case WINHTTP_CALLBACK_STATUS_READ_COMPLETE:
        for (DWORD i = 0; i < len; i++) if (abuf[i] != (unsigned char)(((atotal + i) * 7 + 3) & 255)) abad++;
        atotal += len;
        if (!len) SetEvent(done_ev); else WinHttpQueryDataAvailable(h, NULL);
        break;
    case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR:
        aerror = ((WINHTTP_ASYNC_RESULT *)info)->dwError;
        SetEvent(done_ev);
        break;
    case WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING:
        InterlockedIncrement(&closings);
        SetEvent(closed_ev);
        break;
    }
}
struct BurstCtx { HANDLE done; HANDLE closed; DWORD status; DWORD bytes; DWORD err; char buf[256]; };
static void CALLBACK burst_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    struct BurstCtx *b = (struct BurstCtx *)ctx;
    if (!b) return;
    switch (status) {
    case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE:
        if (!WinHttpReceiveResponse(h, NULL)) { b->err = GetLastError(); SetEvent(b->done); }
        break;
    case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE:
        b->status = status_of(h);
        WinHttpQueryDataAvailable(h, NULL);
        break;
    case WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE: {
        DWORD n = *(DWORD *)info;
        if (!n) { SetEvent(b->done); break; }
        DWORD cap = sizeof b->buf - b->bytes;
        WinHttpReadData(h, b->buf + b->bytes, n < cap ? n : cap, NULL);
        break;
    }
    case WINHTTP_CALLBACK_STATUS_READ_COMPLETE:
        b->bytes += len;
        if (!len) SetEvent(b->done); else WinHttpQueryDataAvailable(h, NULL);
        break;
    case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR:
        b->err = ((WINHTTP_ASYNC_RESULT *)info)->dwError;
        SetEvent(b->done);
        break;
    case WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING:
        SetEvent(b->closed);
        break;
    }
}

static void async_tests(void)
{
    done_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    closed_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    HINTERNET s = WinHttpOpen(L"TitaniaTest/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC);
    HINTERNET c = WinHttpConnect(s, L"127.0.0.1", port, 0);
    HINTERNET r = get(c, L"GET", L"/big?n=700000");
    CHECK(WinHttpSetStatusCallback(r, cb, WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS | WINHTTP_CALLBACK_FLAG_HANDLES, 0) == NULL, "set callback");
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 7), "async send");
    CHECK(WaitForSingleObject(done_ev, 15000) == WAIT_OBJECT_0, "async request timed out");
    CHECK(!aerror && astatus == 200 && atotal == 700000 && !abad, "async: error %lu status %lu, %lu bytes, %lu wrong", aerror, astatus, atotal, abad);
    WinHttpCloseHandle(r);
    CHECK(WaitForSingleObject(closed_ev, 5000) == WAIT_OBJECT_0 && closings == 1, "HANDLE_CLOSING %ld", closings);

    /* an async error arrives as REQUEST_ERROR */
    HINTERNET c2 = WinHttpConnect(s, L"127.0.0.1", 1, 0);
    r = get(c2, L"GET", L"/");
    aerror = 0;
    WinHttpSetStatusCallback(r, cb, WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS, 0);
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 7), "async send (refused)");
    CHECK(WaitForSingleObject(done_ev, 15000) == WAIT_OBJECT_0 && aerror == ERROR_WINHTTP_CANNOT_CONNECT, "async refused: %lu", aerror);
    WinHttpCloseHandle(r);
    WinHttpCloseHandle(c2);
    WinHttpCloseHandle(c);
    WinHttpCloseHandle(s);

    /* Concurrent async burst: 8 parallel requests exercising XferPool + CbPool strand multiplexing */
    {
        static struct BurstCtx bc[8];
        HINTERNET sb = WinHttpOpen(L"TitaniaTest/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC);
        HINTERNET cb_conn = WinHttpConnect(sb, L"127.0.0.1", port, 0);
        HINTERNET reqs[8];
        HANDLE devs[8], cevs[8];
        for (int i = 0; i < 8; i++) {
            memset(&bc[i], 0, sizeof bc[i]);
            devs[i] = bc[i].done = CreateEventA(NULL, FALSE, FALSE, NULL);
            cevs[i] = bc[i].closed = CreateEventA(NULL, FALSE, FALSE, NULL);
            reqs[i] = get(cb_conn, L"GET", L"/hello");
            WinHttpSetStatusCallback(reqs[i], burst_cb, WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS | WINHTTP_CALLBACK_FLAG_HANDLES, 0);
            CHECK(WinHttpSendRequest(reqs[i], NULL, 0, NULL, 0, 0, (DWORD_PTR)&bc[i]), "burst send %d", i);
        }
        CHECK(WaitForMultipleObjects(8, devs, TRUE, 15000) == WAIT_OBJECT_0, "burst async requests timed out");
        for (int i = 0; i < 8; i++) {
            CHECK(!bc[i].err && bc[i].status == 200 && bc[i].bytes == 11 && !memcmp(bc[i].buf, "hello world", 11),
                  "burst %d: err %lu status %lu bytes %lu", i, bc[i].err, bc[i].status, bc[i].bytes);
            WinHttpCloseHandle(reqs[i]);
        }
        CHECK(WaitForMultipleObjects(8, cevs, TRUE, 10000) == WAIT_OBJECT_0, "burst HANDLE_CLOSING timed out");
        for (int i = 0; i < 8; i++) { CloseHandle(devs[i]); CloseHandle(cevs[i]); }
        WinHttpCloseHandle(cb_conn);
        WinHttpCloseHandle(sb);
    }

    /* Audit High #9: closing a session handle while an async request is in flight must not UAF tt_http_share */
    {
        HINTERNET s2 = WinHttpOpen(L"TitaniaTest/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC);
        HINTERNET c3 = WinHttpConnect(s2, L"127.0.0.1", port, 0);
        HINTERNET r3 = get(c3, L"GET", L"/big?n=500000");
        ResetEvent(done_ev); aerror = 0; atotal = 0; abad = 0; astatus = 0;
        WinHttpSetStatusCallback(r3, cb, WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS, 0);
        CHECK(WinHttpSendRequest(r3, NULL, 0, NULL, 0, 0, 7), "share-uaf async send");
        WinHttpCloseHandle(s2);   /* close session while transfer is running! */
        CHECK(WaitForSingleObject(done_ev, 15000) == WAIT_OBJECT_0 && !aerror && atotal == 500000,
              "transfer survived session close (err %lu, bytes %lu)", aerror, atotal);
        WinHttpCloseHandle(r3);
        WinHttpCloseHandle(c3);
        /* Stale closed handles must cleanly fail with ERROR_INVALID_HANDLE */
        SetLastError(0);
        CHECK(!WinHttpCloseHandle(r3) && GetLastError() == ERROR_INVALID_HANDLE, "double close stale handle");
    }
}

/* ---- TLS: the server certificate (SERVER_CERT_CONTEXT, _CHAIN_CONTEXT, SECURITY_CERTIFICATE_STRUCT, _KEY_BITNESS,
 * SECURITY_INFO), after the response and inside SENDING_REQUEST, the way certificate pinning checks it ---- */
static INTERNET_PORT tls_port;
static BOOL name_has(const CERT_CONTEXT *c, BOOL issuer, const WCHAR *want)
{
    WCHAR n[256];
    CertGetNameStringW(c, CERT_NAME_SIMPLE_DISPLAY_TYPE, issuer ? CERT_NAME_ISSUER_FLAG : 0, NULL, n, 256);
    return !wcscmp(n, want);
}
/* every TLS option on a request whose handshake is done; *der/*derlen: the server certificate */
static void check_tls_options(HINTERNET r, const char *where, BYTE *der, DWORD *derlen)
{
    const CERT_CONTEXT *cert = NULL; DWORD len = sizeof cert;
    CHECK(WinHttpQueryOption(r, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &cert, &len) && cert && len == sizeof cert, "%s: cert context", where);
    if (cert) {
        CHECK(name_has(cert, FALSE, L"titania-test") && name_has(cert, TRUE, L"Titania Test CA"), "%s: cert names", where);
        if (der && cert->cbCertEncoded <= 4096) { memcpy(der, cert->pbCertEncoded, cert->cbCertEncoded); *derlen = cert->cbCertEncoded; }
        CertFreeCertificateContext(cert);
    }
    const CERT_CHAIN_CONTEXT *chain = NULL; len = sizeof chain;
    CHECK(WinHttpQueryOption(r, WINHTTP_OPTION_SERVER_CERT_CHAIN_CONTEXT, &chain, &len) && chain && len == sizeof chain, "%s: chain context", where);
    if (chain) {   /* the CA comes from what the server sent: it is in no store */
        CHECK(chain->cChain == 1 && chain->rgpChain[0]->cElement == 2, "%s: chain %lu x %lu", where, chain->cChain, chain->cChain ? chain->rgpChain[0]->cElement : 0);
        if (chain->cChain == 1 && chain->rgpChain[0]->cElement == 2)
            CHECK(name_has(chain->rgpChain[0]->rgpElement[1]->pCertContext, FALSE, L"Titania Test CA"), "%s: chain CA", where);
        CHECK(chain->TrustStatus.dwErrorStatus & CERT_TRUST_IS_UNTRUSTED_ROOT, "%s: untrusted root %#lx", where, chain->TrustStatus.dwErrorStatus);
        CertFreeCertificateChain(chain);
    }
    DWORD bits = 0; len = sizeof bits;
    CHECK(WinHttpQueryOption(r, WINHTTP_OPTION_SECURITY_KEY_BITNESS, &bits, &len) && len == 4 && bits >= 128, "%s: key bits %lu", where, bits);
    WINHTTP_CERTIFICATE_INFO ci; memset(&ci, 0xcc, sizeof ci); len = sizeof ci;
    CHECK(WinHttpQueryOption(r, WINHTTP_OPTION_SECURITY_CERTIFICATE_STRUCT, &ci, &len) && len == sizeof ci, "%s: certificate struct", where);
    CHECK(ci.lpszSubjectInfo && !wcscmp(ci.lpszSubjectInfo, L"titania-test") && ci.lpszIssuerInfo && !wcscmp(ci.lpszIssuerInfo, L"Titania Test CA"),
          "%s: subject '%ls' issuer '%ls'", where, ci.lpszSubjectInfo, ci.lpszIssuerInfo);
    CHECK(!ci.lpszProtocolName && !ci.lpszSignatureAlgName && !ci.lpszEncryptionAlgName && ci.dwKeySize == bits, "%s: struct rest", where);
    CHECK(CompareFileTime(&ci.ftStart, &ci.ftExpiry) < 0, "%s: validity", where);
    LocalFree(ci.lpszSubjectInfo); LocalFree(ci.lpszIssuerInfo);
    WINHTTP_SECURITY_INFO si; memset(&si, 0xcc, sizeof si); len = sizeof si;
    CHECK(WinHttpQueryOption(r, WINHTTP_OPTION_SECURITY_INFO, &si, &len) && len == sizeof si, "%s: security info", where);
    CHECK((si.ConnectionInfo.dwProtocol == SP_PROT_TLS1_2_CLIENT || si.ConnectionInfo.dwProtocol == SP_PROT_TLS1_3_CLIENT) &&
          si.ConnectionInfo.dwCipherStrength == bits && si.CipherInfo.dwCipherSuite && si.CipherInfo.szCipherSuite[0], "%s: protocol %#lx strength %lu suite %#lx",
          where, si.ConnectionInfo.dwProtocol, si.ConnectionInfo.dwCipherStrength, si.CipherInfo.dwCipherSuite);
}
static HINTERNET tls_open(HINTERNET c, const WCHAR *verb, const WCHAR *path)
{
    HINTERNET r = WinHttpOpenRequest(c, verb, path, NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    DWORD f = SECURITY_FLAG_IGNORE_UNKNOWN_CA;   /* the test CA is in no store */
    CHECK(r && WinHttpSetOption(r, WINHTTP_OPTION_SECURITY_FLAGS, &f, sizeof f), "TLS request");
    return r;
}
/* how many requests for `path` the TLS server received (http_server.py /count) */
static int tls_hits(const WCHAR *path)
{
    WCHAR q[128]; char buf[32] = "";
    swprintf(q, 128, L"/count?p=%ls", path);
    HINTERNET s = WinHttpOpen(L"TitaniaTest/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    HINTERNET c = WinHttpConnect(s, L"127.0.0.1", tls_port, 0);
    HINTERNET r = tls_open(c, L"GET", q);
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL) && read_body(r, buf, sizeof buf), "hit count %ls", path);
    WinHttpCloseHandle(r); WinHttpCloseHandle(c); WinHttpCloseHandle(s);
    return atoi(buf);
}
/* sync with a status callback: SENDING_REQUEST before anything is sent (pinning), REQUEST_SENT after */
static DWORD sync_seen;
static BOOL sync_close;
static void CALLBACK tls_sync_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    (void)ctx; (void)info; (void)len;
    sync_seen |= status;
    if (status == WINHTTP_CALLBACK_STATUS_SENDING_REQUEST) {
        check_tls_options(h, "sync SENDING_REQUEST", NULL, NULL);
        if (sync_close) WinHttpCloseHandle(h);
    }
}
static void tls_sync_callback_tests(HINTERNET c)
{
    DWORD mask = WINHTTP_CALLBACK_FLAG_SEND_REQUEST | WINHTTP_CALLBACK_FLAG_HANDLES;
    HINTERNET r = tls_open(c, L"GET", L"/sync-pinned");
    sync_seen = 0; sync_close = FALSE;
    WinHttpSetStatusCallback(r, tls_sync_cb, mask, 0);
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL) && status_of(r) == 200, "sync callback GET");
    CHECK((sync_seen & WINHTTP_CALLBACK_STATUS_SENDING_REQUEST) && (sync_seen & WINHTTP_CALLBACK_STATUS_REQUEST_SENT), "sync callbacks %#lx", sync_seen);
    WinHttpCloseHandle(r);

    /* pinning failed: closed inside SENDING_REQUEST, nothing reaches the server */
    r = tls_open(c, L"GET", L"/sync-pinned");
    sync_seen = 0; sync_close = TRUE;
    WinHttpSetStatusCallback(r, tls_sync_cb, mask, 0);
    SetLastError(0xdead);
    CHECK(!WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && GetLastError() == ERROR_WINHTTP_OPERATION_CANCELLED, "sync pinned: error %lu", GetLastError());
    CHECK((sync_seen & WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING) && !(sync_seen & WINHTTP_CALLBACK_STATUS_REQUEST_SENT), "sync pinned: seen %#lx", sync_seen);
    CHECK(tls_hits(L"/sync-pinned") == 1, "sync pinned: the server got the closed request");
}
static void tls_sync_tests(void)
{
    HINTERNET s = WinHttpOpen(L"TitaniaTest/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    HINTERNET c = WinHttpConnect(s, L"127.0.0.1", tls_port, 0);
    HINTERNET r = tls_open(c, L"GET", L"/hello");
    char buf[64];
    BYTE der1[4096], der2[4096]; DWORD n1 = 0, n2 = 0;

    /* before the request: no certificate yet; misuse */
    const CERT_CONTEXT *cert = (void *)1; DWORD len = sizeof cert;
    SetLastError(0xdead);
    CHECK(!WinHttpQueryOption(r, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &cert, &len) && GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_STATE && !cert, "cert before send");
    len = 0;
    CHECK(!WinHttpQueryOption(r, WINHTTP_OPTION_SERVER_CERT_CONTEXT, NULL, &len) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len == sizeof(void *), "cert size %lu", len);
    len = sizeof(WINHTTP_CERTIFICATE_INFO) - 1;
    CHECK(!WinHttpQueryOption(r, WINHTTP_OPTION_SECURITY_CERTIFICATE_STRUCT, buf, &len) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len == sizeof(WINHTTP_CERTIFICATE_INFO), "struct size %lu", len);
    len = 2;
    CHECK(!WinHttpQueryOption(r, WINHTTP_OPTION_SECURITY_KEY_BITNESS, buf, &len) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len == 4, "bitness size %lu", len);
    len = sizeof(WINHTTP_SECURITY_INFO) - 1;
    CHECK(!WinHttpQueryOption(r, WINHTTP_OPTION_SECURITY_INFO, NULL, &len) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len == sizeof(WINHTTP_SECURITY_INFO), "security info size %lu", len);
    CHECK(!WinHttpQueryOption(r, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &cert, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "NULL length");
    len = sizeof cert;
    CHECK(!WinHttpQueryOption(c, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &cert, &len) && GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_TYPE, "cert on a connection handle");
    cert = (void *)0xdeadbeef; len = sizeof cert;
    CHECK(!WinHttpQueryOption(s, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &cert, &len) && GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_TYPE &&
          cert == (void *)0xdeadbeef, "cert on a session handle: %p", (void *)cert);
    len = 0;
    CHECK(!WinHttpQueryOption(r, WINHTTP_OPTION_SERVER_CERT_CHAIN_CONTEXT, NULL, &len) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && len == sizeof(void *), "chain size %lu", len);
    const CERT_CHAIN_CONTEXT *chain0 = (void *)0xdeadbeef; len = sizeof chain0 - 1;
    CHECK(!WinHttpQueryOption(r, WINHTTP_OPTION_SERVER_CERT_CHAIN_CONTEXT, &chain0, &len) && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
          len == sizeof(void *) && chain0 == (void *)0xdeadbeef, "chain short buffer %lu", len);
    DWORD bits = 7; len = sizeof bits;
    CHECK(WinHttpQueryOption(r, WINHTTP_OPTION_SECURITY_KEY_BITNESS, &bits, &len) && !bits, "bitness before send %lu", bits);

    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL) && status_of(r) == 200, "TLS GET");
    check_tls_options(r, "sync", der1, &n1);
    CHECK(read_body(r, buf, sizeof buf) == 11, "TLS body '%s'", buf);
    check_tls_options(r, "after the body", NULL, NULL);
    WinHttpCloseHandle(r);

    /* the next request reuses the kept-alive connection: the certificate is still known */
    r = tls_open(c, L"POST", L"/echo");
    CHECK(WinHttpSendRequest(r, NULL, 0, "abc", 3, 3, 0) && WinHttpReceiveResponse(r, NULL) && status_of(r) == 200, "TLS POST (reused)");
    check_tls_options(r, "reused", der2, &n2);
    CHECK(n1 && n1 == n2 && !memcmp(der1, der2, n1), "same certificate %lu/%lu", n1, n2);
    WinHttpCloseHandle(r);
    tls_sync_callback_tests(c);
    WinHttpCloseHandle(c);

    /* plain http: no certificate, zero key bits */
    c = WinHttpConnect(s, L"127.0.0.1", port, 0);
    r = get(c, L"GET", L"/hello");
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL), "plain GET");
    len = sizeof cert;
    CHECK(!WinHttpQueryOption(r, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &cert, &len) && GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_STATE, "plain: no cert");
    const CERT_CHAIN_CONTEXT *chain = (void *)1; len = sizeof chain;
    CHECK(!WinHttpQueryOption(r, WINHTTP_OPTION_SERVER_CERT_CHAIN_CONTEXT, &chain, &len) && GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_STATE && !chain, "plain: no chain");
    WINHTTP_CERTIFICATE_INFO ci; len = sizeof ci;
    CHECK(!WinHttpQueryOption(r, WINHTTP_OPTION_SECURITY_CERTIFICATE_STRUCT, &ci, &len) && GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_STATE, "plain: no struct");
    bits = 7; len = sizeof bits;
    CHECK(WinHttpQueryOption(r, WINHTTP_OPTION_SECURITY_KEY_BITNESS, &bits, &len) && !bits, "plain: bitness %lu", bits);
    WINHTTP_SECURITY_INFO si; memset(&si, 0xcc, sizeof si); len = sizeof si;
    CHECK(WinHttpQueryOption(r, WINHTTP_OPTION_SECURITY_INFO, &si, &len) && !si.ConnectionInfo.dwProtocol && !si.CipherInfo.dwCipherSuite, "plain: security info");
    len = sizeof bits;
    SetLastError(0xdead);
    CHECK(!WinHttpQueryOption(r, 9999, &bits, &len) && GetLastError() == ERROR_WINHTTP_INVALID_OPTION, "unknown option");
    WinHttpCloseHandle(r);
    WinHttpCloseHandle(c);
    WinHttpCloseHandle(s);
}

/* async: the options inside SENDING_REQUEST; a callback that closes the request there (failed pinning) */
static HANDLE tls_done;
static DWORD tls_seen, tls_err, tls_status;
static BOOL tls_close_in_sending;
static HINTERNET tls_req;   /* the request under test: a late HANDLE_CLOSING of the one before is not its */
static void CALLBACK tls_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    (void)ctx; (void)len;
    if (h != tls_req) return;
    tls_seen |= status;
    switch (status) {
    case WINHTTP_CALLBACK_STATUS_SENDING_REQUEST:
        check_tls_options(h, "SENDING_REQUEST", NULL, NULL);
        if (tls_close_in_sending) WinHttpCloseHandle(h);
        break;
    case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE:
        if (!WinHttpWriteData(h, "hello", 5, NULL)) { tls_err = GetLastError(); SetEvent(tls_done); }   /* the body only now */
        break;
    case WINHTTP_CALLBACK_STATUS_WRITE_COMPLETE:
        if (!WinHttpReceiveResponse(h, NULL)) { tls_err = GetLastError(); SetEvent(tls_done); }
        break;
    case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE:
        tls_status = status_of(h);
        SetEvent(tls_done);
        break;
    case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR:
        tls_err = ((WINHTTP_ASYNC_RESULT *)info)->dwError;
        SetEvent(tls_done);
        break;
    case WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING:
        if (tls_close_in_sending) SetEvent(tls_done);
        break;
    }
}
static void tls_async_tests(void)
{
    tls_done = CreateEventA(NULL, FALSE, FALSE, NULL);
    HINTERNET s = WinHttpOpen(L"TitaniaTest/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC);
    HINTERNET c = WinHttpConnect(s, L"127.0.0.1", tls_port, 0);
    DWORD mask = WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS | WINHTTP_CALLBACK_FLAG_SEND_REQUEST | WINHTTP_CALLBACK_FLAG_HANDLES;
    for (int i = 0; i < 2; i++) {   /* a new connection, then the kept-alive one; the body comes after SENDREQUEST_COMPLETE */
        HINTERNET r = tls_req = tls_open(c, L"POST", L"/echo");
        tls_seen = tls_err = tls_status = 0; tls_close_in_sending = FALSE;
        WinHttpSetStatusCallback(r, tls_cb, mask, 0);
        CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 5, 1), "async TLS send %d", i);
        CHECK(WaitForSingleObject(tls_done, 15000) == WAIT_OBJECT_0, "async TLS %d timed out", i);
        CHECK(!tls_err && tls_status == 200 && (tls_seen & WINHTTP_CALLBACK_STATUS_SENDING_REQUEST), "async TLS %d: error %lu status %lu seen %#lx", i, tls_err, tls_status, tls_seen);
        WinHttpCloseHandle(r);
    }

    /* pinning failed: the request closed inside SENDING_REQUEST ends there, its handle closes */
    HINTERNET r = tls_req = tls_open(c, L"GET", L"/pinned");
    tls_seen = tls_err = tls_status = 0; tls_close_in_sending = TRUE;
    WinHttpSetStatusCallback(r, tls_cb, mask, 0);
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 1), "async pinned send");
    CHECK(WaitForSingleObject(tls_done, 15000) == WAIT_OBJECT_0, "pinned close timed out");
    CHECK((tls_seen & WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING) && !(tls_seen & (WINHTTP_CALLBACK_STATUS_REQUEST_SENT | WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE)),
          "closed in SENDING_REQUEST: seen %#lx", tls_seen);
    CHECK(tls_hits(L"/pinned") == 0, "closed in SENDING_REQUEST: the request reached the server");
    WinHttpCloseHandle(c);

    /* a failed handshake (TLS to the plain server) fails before SENDING_REQUEST */
    c = WinHttpConnect(s, L"127.0.0.1", port, 0);
    r = tls_req = tls_open(c, L"GET", L"/hello");
    tls_seen = tls_err = 0; tls_close_in_sending = FALSE;
    WinHttpSetStatusCallback(r, tls_cb, mask, 0);
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 1), "async handshake failure send");
    CHECK(WaitForSingleObject(tls_done, 15000) == WAIT_OBJECT_0, "handshake failure timed out");
    CHECK((tls_err == ERROR_WINHTTP_SECURE_FAILURE || tls_err == ERROR_WINHTTP_CONNECTION_ERROR) && !(tls_seen & WINHTTP_CALLBACK_STATUS_SENDING_REQUEST),
          "handshake failure: error %lu seen %#lx", tls_err, tls_seen);
    WinHttpCloseHandle(r);
    WinHttpCloseHandle(c);
    WinHttpCloseHandle(s);
}

static void url_tests(void)
{
    URL_COMPONENTS uc = { sizeof uc };
    uc.dwSchemeLength = uc.dwHostNameLength = uc.dwUrlPathLength = uc.dwExtraInfoLength = (DWORD)-1;
    CHECK(WinHttpCrackUrl(L"https://example.com/a/b?c=d", 0, 0, &uc), "crack");
    CHECK(uc.nScheme == INTERNET_SCHEME_HTTPS && uc.nPort == 443 && uc.dwHostNameLength == 11 && uc.dwUrlPathLength == 4 && uc.dwExtraInfoLength == 4, "components");
    CHECK(!WinHttpCrackUrl(L"gopher://x/", 0, 0, &uc) && GetLastError() == ERROR_WINHTTP_UNRECOGNIZED_SCHEME, "unknown scheme");
    /* the extra info not asked for: the path carries it (bug: it was dropped, EdgeUpdate's requests lost their query) */
    URL_COMPONENTS up = { sizeof up };
    WCHAR pbuf[64];
    up.lpszUrlPath = pbuf; up.dwUrlPathLength = 64;
    CHECK(WinHttpCrackUrl(L"https://example.com/a/b?c=d", 0, 0, &up) && !wcscmp(pbuf, L"/a/b?c=d") && up.dwUrlPathLength == 8, "path with query '%ls'", pbuf);
    URL_COMPONENTS upp = { sizeof upp };
    upp.dwUrlPathLength = (DWORD)-1;
    CHECK(WinHttpCrackUrl(L"https://example.com/a/b?c=d", 0, 0, &upp) && upp.dwUrlPathLength == 8 && !wcsncmp(upp.lpszUrlPath, L"/a/b?c=d", 8), "path pointer with query");
    up.lpszUrlPath = pbuf; up.dwUrlPathLength = 64; up.dwExtraInfoLength = (DWORD)-1;   /* asked for: apart */
    CHECK(WinHttpCrackUrl(L"https://example.com/a/b?c=d", 0, 0, &up) && !wcscmp(pbuf, L"/a/b") && up.dwExtraInfoLength == 4, "path apart from query");
    URL_COMPONENTS us = { sizeof us };
    us.lpszUrlPath = pbuf; us.dwUrlPathLength = 5;   /* too small for path and query */
    CHECK(!WinHttpCrackUrl(L"https://example.com/a/b?c=d", 0, 0, &us) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && us.dwUrlPathLength == 9, "short path buffer %lu", us.dwUrlPathLength);
    URL_COMPONENTS mk = { sizeof mk };
    mk.nScheme = INTERNET_SCHEME_HTTP; mk.lpszHostName = L"h.example"; mk.nPort = 8080; mk.lpszUrlPath = L"/x";
    WCHAR out[64]; DWORD n = 64;
    CHECK(WinHttpCreateUrl(&mk, 0, out, &n) && !wcscmp(out, L"http://h.example:8080/x"), "create url");
    SYSTEMTIME st = { 2024, 2, 4, 29, 13, 5, 9, 0 }, back;
    WCHAR t[WINHTTP_TIME_FORMAT_BUFSIZE / sizeof(WCHAR)];
    CHECK(WinHttpTimeFromSystemTime(&st, t) && !wcscmp(t, L"Thu, 29 Feb 2024 13:05:09 GMT"), "time format");
    CHECK(WinHttpTimeToSystemTime(t, &back) && back.wYear == 2024 && back.wMonth == 2 && back.wDay == 29 && back.wSecond == 9, "time parse");
    WINHTTP_CURRENT_USER_IE_PROXY_CONFIG ie;
    CHECK(WinHttpGetIEProxyConfigForCurrentUser(&ie), "ie proxy config");
}

/* a request on a DEFAULT_PROXY session to the test server: does it get through? */
static BOOL default_session_reaches_server(void)
{
    HINTERNET s = WinHttpOpen(L"titania-test", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, NULL, NULL, 0);
    HINTERNET c = s ? WinHttpConnect(s, L"127.0.0.1", port, 0) : NULL;
    HINTERNET r = c ? get(c, L"GET", L"/hello") : NULL;
    BOOL ok = r && WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL) && status_of(r) == 200;
    if (r) WinHttpCloseHandle(r);
    if (c) WinHttpCloseHandle(c);
    if (s) WinHttpCloseHandle(s);
    return ok;
}
/* the default proxy configuration (HKLM's WinHttpSettings), the proxy resolver's result, WPAD */
static void proxy_tests(void)
{
    WINHTTP_PROXY_INFO pi = { 0 };
    SetLastError(0xdead);
    CHECK(!WinHttpSetDefaultProxyConfiguration(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "set NULL");
    pi.dwAccessType = WINHTTP_ACCESS_TYPE_DEFAULT_PROXY;
    SetLastError(0xdead);
    CHECK(!WinHttpSetDefaultProxyConfiguration(&pi) && GetLastError() == ERROR_INVALID_PARAMETER, "set DEFAULT_PROXY");
    pi.dwAccessType = WINHTTP_ACCESS_TYPE_NAMED_PROXY;
    SetLastError(0xdead);
    CHECK(!WinHttpSetDefaultProxyConfiguration(&pi) && GetLastError() == ERROR_INVALID_PARAMETER, "set NAMED without proxy");
    pi.lpszProxy = (WCHAR *)L"127.0.0.1:1\x01";
    CHECK(!WinHttpSetDefaultProxyConfiguration(&pi) && GetLastError() == ERROR_INVALID_PARAMETER, "set control character");
    /* a named proxy nothing listens on: DEFAULT_PROXY sessions go through it and fail */
    pi.lpszProxy = (WCHAR *)L"127.0.0.1:1"; pi.lpszProxyBypass = (WCHAR *)L"bypass.example;*.local";
    CHECK(WinHttpSetDefaultProxyConfiguration(&pi), "set NAMED");
    WINHTTP_PROXY_INFO got = { 0 };
    CHECK(WinHttpGetDefaultProxyConfiguration(&got) && got.dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY && got.lpszProxy && !wcscmp(got.lpszProxy, L"127.0.0.1:1")
          && got.lpszProxyBypass && !wcscmp(got.lpszProxyBypass, L"bypass.example;*.local"), "get NAMED");
    GlobalFree(got.lpszProxy); GlobalFree(got.lpszProxyBypass);
    {   /* a stored value over 4 KiB (a long corporate bypass list) still reads back */
        static WCHAR big[6001];
        for (int i = 0; i < 6000; i++) big[i] = i % 10 == 9 ? L';' : L'a' + i % 9;
        pi.lpszProxyBypass = big;
        CHECK(WinHttpSetDefaultProxyConfiguration(&pi), "set long bypass");
        memset(&got, 0, sizeof got);
        CHECK(WinHttpGetDefaultProxyConfiguration(&got) && got.lpszProxyBypass && !wcscmp(got.lpszProxyBypass, big), "get long bypass");
        GlobalFree(got.lpszProxy); GlobalFree(got.lpszProxyBypass);
        pi.lpszProxyBypass = (WCHAR *)L"bypass.example;*.local";
        CHECK(WinHttpSetDefaultProxyConfiguration(&pi), "set NAMED again");
    }
    CHECK(!default_session_reaches_server(), "request through the dead default proxy");
    /* named proxy with NULL or empty bypass list (Topic 381: &b[20 + pl] OOB under -D_GLIBCXX_ASSERTIONS) */
    pi.dwAccessType = WINHTTP_ACCESS_TYPE_NAMED_PROXY; pi.lpszProxy = (WCHAR *)L"127.0.0.1:1"; pi.lpszProxyBypass = NULL;
    CHECK(WinHttpSetDefaultProxyConfiguration(&pi), "set NAMED NULL bypass");
    memset(&got, 0xcc, sizeof got);
    CHECK(WinHttpGetDefaultProxyConfiguration(&got) && got.dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY && got.lpszProxy && !wcscmp(got.lpszProxy, L"127.0.0.1:1") && !got.lpszProxyBypass, "get NAMED NULL bypass");
    GlobalFree(got.lpszProxy);
    pi.lpszProxyBypass = (WCHAR *)L"";
    CHECK(WinHttpSetDefaultProxyConfiguration(&pi), "set NAMED empty bypass");
    memset(&got, 0xcc, sizeof got);
    CHECK(WinHttpGetDefaultProxyConfiguration(&got) && got.dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY && got.lpszProxy && !wcscmp(got.lpszProxy, L"127.0.0.1:1") && !got.lpszProxyBypass, "get NAMED empty bypass");
    GlobalFree(got.lpszProxy);
    /* direct: the request gets through */
    pi.dwAccessType = WINHTTP_ACCESS_TYPE_NO_PROXY; pi.lpszProxy = NULL; pi.lpszProxyBypass = NULL;
    CHECK(WinHttpSetDefaultProxyConfiguration(&pi), "set NO_PROXY");
    memset(&got, 0xcc, sizeof got);
    CHECK(WinHttpGetDefaultProxyConfiguration(&got) && got.dwAccessType == WINHTTP_ACCESS_TYPE_NO_PROXY && !got.lpszProxy && !got.lpszProxyBypass, "get NO_PROXY");
    CHECK(default_session_reaches_server(), "request with no default proxy");
    HKEY k;   /* back to no stored configuration */
    if (!RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Connections", 0, KEY_SET_VALUE, &k)) {
        CHECK(!RegDeleteValueW(k, L"WinHttpSettings"), "delete WinHttpSettings");
        RegCloseKey(k);
    } else CHECK(0, "Connections key");

    /* the resolver's result: none before a completed WinHttpGetProxyForUrlEx */
    HINTERNET s = WinHttpOpen(L"titania-test", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, WINHTTP_FLAG_ASYNC), res = NULL;
    CHECK(s && WinHttpCreateProxyResolver(s, &res) == ERROR_SUCCESS && res, "resolver");
    WINHTTP_PROXY_RESULT pr = { 0 };
    CHECK(WinHttpGetProxyResult(res, &pr) == ERROR_WINHTTP_INCORRECT_HANDLE_STATE && !pr.cEntries && !pr.pEntries, "result before completion");
    CHECK(WinHttpGetProxyResult(res, NULL) == ERROR_INVALID_PARAMETER, "result NULL");
    CHECK(WinHttpGetProxyResult(s, &pr) == ERROR_WINHTTP_INCORRECT_HANDLE_TYPE, "result on a session");
    CHECK(WinHttpGetProxyResult(NULL, &pr) == ERROR_INVALID_HANDLE, "result on NULL");
    WinHttpFreeProxyResult(&pr);
    CHECK(!pr.cEntries && !pr.pEntries, "free empty");
    pr.cEntries = 1; pr.pEntries = LocalAlloc(LPTR, sizeof *pr.pEntries);
    pr.pEntries[0].pwszProxy = LocalAlloc(LPTR, 16);
    WinHttpFreeProxyResult(&pr);
    CHECK(!pr.cEntries && !pr.pEntries, "free entries");
    WinHttpFreeProxyResult(NULL);
    WinHttpCloseHandle(res); WinHttpCloseHandle(s);
    /* WPAD: no DHCP option or wpad host on the test network */
    WCHAR *url = (WCHAR *)1;
    SetLastError(0xdead);
    CHECK(!WinHttpDetectAutoProxyConfigUrl(WINHTTP_AUTO_DETECT_TYPE_DHCP | WINHTTP_AUTO_DETECT_TYPE_DNS_A, &url) && GetLastError() == ERROR_WINHTTP_AUTODETECTION_FAILED && !url, "WPAD");
    SetLastError(0xdead);
    CHECK(!WinHttpDetectAutoProxyConfigUrl(0, &url) && GetLastError() == ERROR_INVALID_PARAMETER, "WPAD no flags");
    CHECK(!WinHttpDetectAutoProxyConfigUrl(WINHTTP_AUTO_DETECT_TYPE_DNS_A, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "WPAD NULL");
}

/* Review 385 H1: minimal TLS 1.2 probe server sending ONLY [leaf] (omitting root CA on the wire
 * per RFC 8446 §4.4.2) followed by a 0-byte ServerKeyExchange. OpenSSL validates [leaf] during
 * tls_process_server_certificate before reading SKE: rejecting [leaf] sends a cert alert (42/46/48),
 * whereas accepting [leaf] advances to SKE and sends decode_error (50). */
struct leaf_only_srv {
    SOCKET ls;
    const BYTE *leaf_der;
    DWORD leaf_len;
    int alerts[4];
    int count;
};
static int send_all_sock(SOCKET s, const void *p, int n)
{
    for (int k = 0; k < n; ) { int r = send(s, (const char *)p + k, n - k, 0); if (r <= 0) return 0; k += r; }
    return 1;
}
static int recv_exact_sock(SOCKET s, BYTE *p, int n)
{
    for (int k = 0; k < n; ) { int r = recv(s, (char *)p + k, n - k, 0); if (r <= 0) return 0; k += r; }
    return 1;
}
static DWORD WINAPI leaf_only_thread(void *arg)
{
    struct leaf_only_srv *st = (struct leaf_only_srv *)arg;
    for (int i = 0; i < st->count; i++) {
        st->alerts[i] = -1;
        SOCKET c = accept(st->ls, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        DWORD tv = 5000;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof tv);
        BYTE hdr[5];
        if (recv_exact_sock(c, hdr, 5)) {
            int clen = ((int)hdr[3] << 8) | hdr[4];
            if (clen > 0 && clen <= 16384) {
                BYTE *ch = (BYTE *)malloc((size_t)clen);
                if (ch && recv_exact_sock(c, ch, clen)) {
                    /* ServerHello (TLS 1.2 0x0303, ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 0xc02b + RFC 5746 renegotiation_info) */
                    BYTE sh[4 + 45];
                    memset(sh, 0, sizeof sh);
                    sh[0] = 2; sh[3] = 45;
                    sh[4] = 0x03; sh[5] = 0x03;
                    for (int k = 0; k < 32; k++) sh[6 + k] = (BYTE)(0x11 + k + i);
                    sh[38] = 0;                    /* session_id len */
                    sh[39] = 0xc0; sh[40] = 0x2b;  /* TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 */
                    sh[41] = 0;                    /* compression null */
                    sh[42] = 0x00; sh[43] = 0x05;  /* extensions length = 5 */
                    sh[44] = 0xff; sh[45] = 0x01;  /* renegotiation_info */
                    sh[46] = 0x00; sh[47] = 0x01;  /* ext data len = 1 */
                    sh[48] = 0x00;                 /* renegotiated_connection len = 0 */
                    /* Certificate handshake message containing ONLY [leaf] (no root CA on wire!) */
                    DWORD c1 = st->leaf_len;
                    DWORD clist = 3 + c1;
                    DWORD cbody = 3 + clist;
                    /* 4-byte truncated ServerKeyExchange to trigger decode_error (50) iff cert accepted */
                    BYTE ske[4] = { 0x0c, 0x00, 0x00, 0x00 };
                    DWORD total = (DWORD)sizeof sh + 4 + cbody + (DWORD)sizeof ske;
                    BYTE *rec = (BYTE *)malloc(5 + total);
                    if (rec) {
                        rec[0] = 0x16; rec[1] = 0x03; rec[2] = 0x03;
                        rec[3] = (BYTE)(total >> 8); rec[4] = (BYTE)(total & 0xFF);
                        BYTE *q = rec + 5;
                        memcpy(q, sh, sizeof sh); q += sizeof sh;
                        *q++ = 0x0b; *q++ = (BYTE)(cbody >> 16); *q++ = (BYTE)(cbody >> 8); *q++ = (BYTE)cbody;
                        *q++ = (BYTE)(clist >> 16); *q++ = (BYTE)(clist >> 8); *q++ = (BYTE)clist;
                        *q++ = (BYTE)(c1 >> 16); *q++ = (BYTE)(c1 >> 8); *q++ = (BYTE)c1;
                        memcpy(q, st->leaf_der, c1); q += c1;
                        memcpy(q, ske, sizeof ske);
                        if (send_all_sock(c, rec, (int)(5 + total))) {
                            BYTE rh[5];
                            if (recv_exact_sock(c, rh, 5)) {
                                int rlen = ((int)rh[3] << 8) | rh[4];
                                if (rh[0] == 0x15 && rlen >= 2 && rlen <= 64) {
                                    BYTE ab[64];
                                    if (recv_exact_sock(c, ab, rlen)) st->alerts[i] = ab[1];
                                } else {
                                    st->alerts[i] = 0x100 | rh[0];
                                }
                            }
                        }
                        free(rec);
                    }
                }
                free(ch);
            }
        }
        closesocket(c);
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) { printf("usage: winhttp PORT\n"); return 2; }
    port = (INTERNET_PORT)atoi(argv[1]);
    sync_tests();
    async_tests();
    url_tests();
    proxy_tests();
    if (argc > 2) {
        tls_port = (INTERNET_PORT)atoi(argv[2]);
        tls_sync_tests();
        tls_async_tests();
        /* Audit High #7: narrow SECURITY_FLAG_IGNORE_CERT_DATE_INVALID must NOT disable unknown-CA
         * verification, and unverified TLS sessions must NOT pollute the session's shared CURLSH. */
        {
            HINTERNET s = WinHttpOpen(L"TitaniaTest/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
            HINTERNET c = WinHttpConnect(s, L"127.0.0.1", tls_port, 0);
            /* 1. Only IGNORE_CERT_DATE_INVALID set on self-signed server: MUST still fail (unknown CA) */
            HINTERNET r1 = WinHttpOpenRequest(c, L"GET", L"/hello", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
            DWORD f_date = SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
            CHECK(r1 && WinHttpSetOption(r1, WINHTTP_OPTION_SECURITY_FLAGS, &f_date, sizeof f_date), "set date-only ignore");
            SetLastError(0);
            CHECK(!WinHttpSendRequest(r1, NULL, 0, NULL, 0, 0, 0) && GetLastError() == ERROR_WINHTTP_SECURE_FAILURE,
                  "date-only ignore must still reject untrusted CA (err %lu)", GetLastError());
            WinHttpCloseHandle(r1);
            /* 2. Full ignore succeeds on this session */
            HINTERNET r2 = WinHttpOpenRequest(c, L"GET", L"/hello", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
            DWORD f_all = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE |
                          SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
            CHECK(r2 && WinHttpSetOption(r2, WINHTTP_OPTION_SECURITY_FLAGS, &f_all, sizeof f_all), "set all ignore");
            CHECK(WinHttpSendRequest(r2, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r2, NULL) && status_of(r2) == 200,
                  "all-ignore TLS request succeeds");
            WinHttpCloseHandle(r2);
            /* 3. Strict request on the SAME session MUST still fail (no CURLSH session reuse from r2!) */
            HINTERNET r3 = WinHttpOpenRequest(c, L"GET", L"/hello", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
            SetLastError(0);
            CHECK(!WinHttpSendRequest(r3, NULL, 0, NULL, 0, 0, 0) && GetLastError() == ERROR_WINHTTP_SECURE_FAILURE,
                  "strict request on same session must not reuse unverified TLS session (err %lu)", GetLastError());
            WinHttpCloseHandle(r3);
            /* 4. Narrow CN-only and WRONG_USAGE-only flags must still reject untrusted CA */
            DWORD f_cn = SECURITY_FLAG_IGNORE_CERT_CN_INVALID;
            HINTERNET r4 = WinHttpOpenRequest(c, L"GET", L"/hello", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
            CHECK(r4 && WinHttpSetOption(r4, WINHTTP_OPTION_SECURITY_FLAGS, &f_cn, sizeof f_cn), "set cn-only ignore");
            SetLastError(0);
            CHECK(!WinHttpSendRequest(r4, NULL, 0, NULL, 0, 0, 0) && GetLastError() == ERROR_WINHTTP_SECURE_FAILURE,
                  "cn-only ignore must still reject untrusted CA (err %lu)", GetLastError());
            WinHttpCloseHandle(r4);
            DWORD f_usage = SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
            HINTERNET r5 = WinHttpOpenRequest(c, L"GET", L"/hello", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
            CHECK(r5 && WinHttpSetOption(r5, WINHTTP_OPTION_SECURITY_FLAGS, &f_usage, sizeof f_usage), "set usage-only ignore");
            SetLastError(0);
            CHECK(!WinHttpSendRequest(r5, NULL, 0, NULL, 0, 0, 0) && GetLastError() == ERROR_WINHTTP_SECURE_FAILURE,
                  "usage-only ignore must still reject untrusted CA (err %lu)", GetLastError());
            WinHttpCloseHandle(r5);
            WinHttpCloseHandle(c);
            WinHttpCloseHandle(s);
        }
        /* Topic 385: Unified TLS trust-store in WinHTTP (custom Root CA + Disallowed root/leaf
         * override + live generation refresh bypassing stale CURLSH keep-alive connections). */
        {
            HINTERNET s = WinHttpOpen(L"TitaniaTest/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
            HINTERNET c = WinHttpConnect(s, L"127.0.0.1", tls_port, 0);
            /* Fetch server's leaf + custom Root CA chain using all-ignore once. */
            HINTERNET r0 = tls_open(c, L"GET", L"/hello");
            CHECK(WinHttpSendRequest(r0, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r0, NULL) && status_of(r0) == 200, "trust fetch");
            const CERT_CHAIN_CONTEXT *ch = NULL; DWORD clen = sizeof ch;
            CHECK(WinHttpQueryOption(r0, WINHTTP_OPTION_SERVER_CERT_CHAIN_CONTEXT, &ch, &clen) && ch && ch->cChain > 0 && ch->rgpChain[0]->cElement >= 2,
                  "trust chain has leaf + CA");
            PCCERT_CONTEXT leaf = NULL, ca = NULL;
            if (ch && ch->cChain > 0 && ch->rgpChain[0]->cElement >= 2) {
                leaf = CertDuplicateCertificateContext(ch->rgpChain[0]->rgpElement[0]->pCertContext);
                ca   = CertDuplicateCertificateContext(ch->rgpChain[0]->rgpElement[1]->pCertContext);
            }
            if (ch) CertFreeCertificateChain(ch);
            WinHttpCloseHandle(r0);

            if (leaf && ca) {
                HCERTSTORE hRoot = CertOpenSystemStoreW(0, L"Root");
                HCERTSTORE hDis  = CertOpenSystemStoreW(0, L"Disallowed");
                CHECK(hRoot && hDis, "winhttp open Root/Disallowed");
                PCCERT_CONTEXT added_ca = NULL, added_dis = NULL;
                if (hRoot && hDis) {
                    /* 1. Review 385 M1: set a session cookie on plain HTTP before Root mutation,
                     * then verify cookie survives CURLSH rotation and keep-alive works afterward. */
                    {
                        HINTERNET cp = WinHttpConnect(s, L"127.0.0.1", port, 0);
                        HINTERNET rc = get(cp, L"GET", L"/setcookie");
                        CHECK(rc && WinHttpSendRequest(rc, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(rc, NULL), "m1 setcookie before rotation");
                        WinHttpCloseHandle(rc);
                        WinHttpCloseHandle(cp);
                    }
                    /* 1b. Add custom CA to Root -> strict HTTPS request on SAME session succeeds! */
                    CHECK(CertAddCertificateContextToStore(hRoot, ca, CERT_STORE_ADD_REPLACE_EXISTING, &added_ca) && added_ca, "winhttp add CA to Root");
                    /* Non-trust store (MY) mutation must not break TLS trust or session cookies. */
                    {
                        HCERTSTORE hMy = CertOpenSystemStoreW(0, L"MY");
                        if (hMy) {
                            PCCERT_CONTEXT my_added = NULL;
                            if (CertAddCertificateContextToStore(hMy, leaf, CERT_STORE_ADD_REPLACE_EXISTING, &my_added) && my_added)
                                CertDeleteCertificateFromStore(my_added);
                            CertCloseStore(hMy, 0);
                        }
                    }
                    for (int k = 0; k < 2; k++) {
                        HINTERNET rk = WinHttpOpenRequest(c, L"GET", L"/hello", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
                        CHECK(rk && WinHttpSendRequest(rk, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(rk, NULL) && status_of(rk) == 200,
                              "winhttp strict TLS after Root add (%d)", k);
                        WinHttpCloseHandle(rk);
                    }
                    /* Verify session cookie survived CURLSH rotation across the Root store mutation. */
                    {
                        char cbuf[256];
                        HINTERNET cp = WinHttpConnect(s, L"127.0.0.1", port, 0);
                        HINTERNET rc = get(cp, L"GET", L"/getcookie");
                        CHECK(rc && WinHttpSendRequest(rc, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(rc, NULL), "m1 getcookie after rotation");
                        CHECK(read_body(rc, cbuf, sizeof cbuf) && strstr(cbuf, "tc=42"), "m1 cookie lost across CURLSH rotation '%s'", cbuf);
                        WinHttpCloseHandle(rc);
                        WinHttpCloseHandle(cp);
                    }
                    /* 2. Add CA to Disallowed -> strict request on SAME session immediately fails! */
                    CHECK(CertAddCertificateContextToStore(hDis, ca, CERT_STORE_ADD_REPLACE_EXISTING, &added_dis) && added_dis, "winhttp add CA to Disallowed");
                    {
                        HINTERNET rd = WinHttpOpenRequest(c, L"GET", L"/hello", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
                        SetLastError(0);
                        CHECK(!WinHttpSendRequest(rd, NULL, 0, NULL, 0, 0, 0) && GetLastError() == ERROR_WINHTTP_SECURE_FAILURE,
                              "winhttp strict TLS must reject Disallowed CA (err %lu)", GetLastError());
                        WinHttpCloseHandle(rd);
                    }
                    /* 3. Narrow IGNORE_UNKNOWN_CA must NOT bypass explicit Disallowed distrust! */
                    {
                        HINTERNET ri = WinHttpOpenRequest(c, L"GET", L"/hello", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
                        DWORD f_ca = SECURITY_FLAG_IGNORE_UNKNOWN_CA;
                        CHECK(ri && WinHttpSetOption(ri, WINHTTP_OPTION_SECURITY_FLAGS, &f_ca, sizeof f_ca), "winhttp set IGNORE_UNKNOWN_CA");
                        SetLastError(0);
                        CHECK(!WinHttpSendRequest(ri, NULL, 0, NULL, 0, 0, 0) && GetLastError() == ERROR_WINHTTP_SECURE_FAILURE,
                              "winhttp IGNORE_UNKNOWN_CA must not bypass Disallowed CA (err %lu)", GetLastError());
                        WinHttpCloseHandle(ri);
                    }
                    /* 4. Remove CA from Disallowed -> strict request immediately succeeds again. */
                    CHECK(CertDeleteCertificateFromStore(added_dis), "winhttp remove CA from Disallowed");
                    added_dis = NULL;
                    {
                        HINTERNET rok = WinHttpOpenRequest(c, L"GET", L"/hello", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
                        CHECK(rok && WinHttpSendRequest(rok, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(rok, NULL) && status_of(rok) == 200,
                              "winhttp strict TLS after Disallowed CA removed");
                        WinHttpCloseHandle(rok);
                    }
                    /* 5. Disallow the leaf cert specifically -> strict request immediately fails! */
                    CHECK(CertAddCertificateContextToStore(hDis, leaf, CERT_STORE_ADD_REPLACE_EXISTING, &added_dis) && added_dis, "winhttp add leaf to Disallowed");
                    {
                        HINTERNET rl = WinHttpOpenRequest(c, L"GET", L"/hello", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
                        SetLastError(0);
                        CHECK(!WinHttpSendRequest(rl, NULL, 0, NULL, 0, 0, 0) && GetLastError() == ERROR_WINHTTP_SECURE_FAILURE,
                              "winhttp strict TLS must reject Disallowed leaf (err %lu)", GetLastError());
                        WinHttpCloseHandle(rl);
                    }
                    CHECK(CertDeleteCertificateFromStore(added_dis), "winhttp remove leaf from Disallowed");
                    added_dis = NULL;
                    /* 6. Remove CA from Root -> strict request immediately fails again! */
                    CHECK(CertDeleteCertificateFromStore(added_ca), "winhttp remove CA from Root");
                    added_ca = NULL;
                    {
                        HINTERNET rfail = WinHttpOpenRequest(c, L"GET", L"/hello", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
                        SetLastError(0);
                        CHECK(!WinHttpSendRequest(rfail, NULL, 0, NULL, 0, 0, 0) && GetLastError() == ERROR_WINHTTP_SECURE_FAILURE,
                              "winhttp strict TLS must reject after Root CA removed (err %lu)", GetLastError());
                        WinHttpCloseHandle(rfail);
                    }
                    /* 7. Review 385 H1: Leaf-only wire chain ([leaf] WITHOUT [ca] on wire).
                     * SECURITY_FLAG_IGNORE_UNKNOWN_CA accepts [leaf] when ca is merely unknown,
                     * but MUST STILL REJECT [leaf] when ca is in Windows Disallowed! */
                    {
                        WSADATA wsa;
                        if (!WSAStartup(MAKEWORD(2, 2), &wsa)) {
                            SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                            struct sockaddr_in sa = { 0 };
                            int salen = sizeof sa;
                            sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                            if (ls != INVALID_SOCKET && !bind(ls, (struct sockaddr *)&sa, sizeof sa) &&
                                !listen(ls, 4) && !getsockname(ls, (struct sockaddr *)&sa, &salen)) {
                                INTERNET_PORT lport = ntohs(sa.sin_port);
                                struct leaf_only_srv srv = { ls, leaf->pbCertEncoded, leaf->cbCertEncoded, { -1, -1, -1, -1 }, 4 };
                                HANDLE th = CreateThread(NULL, 0, leaf_only_thread, &srv, 0, NULL);
                                HINTERNET lc = WinHttpConnect(s, L"127.0.0.1", lport, 0);
                                DWORD f_ca = SECURITY_FLAG_IGNORE_UNKNOWN_CA;
                                /* 7a. Unknown omitted CA + IGNORE_UNKNOWN_CA -> cert accepted, reaches SKE -> alert 50 (decode_error) */
                                HINTERNET lr0 = WinHttpOpenRequest(lc, L"GET", L"/", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
                                WinHttpSetOption(lr0, WINHTTP_OPTION_SECURITY_FLAGS, &f_ca, sizeof f_ca);
                                WinHttpSendRequest(lr0, NULL, 0, NULL, 0, 0, 0);
                                WinHttpCloseHandle(lr0);
                                /* 7b. Omitted CA in Disallowed + IGNORE_UNKNOWN_CA -> MUST reject cert BEFORE SKE (alert != 50)! */
                                CHECK(CertAddCertificateContextToStore(hDis, ca, CERT_STORE_ADD_REPLACE_EXISTING, &added_dis) && added_dis, "h1 add omitted CA to Disallowed");
                                HINTERNET lr1 = WinHttpOpenRequest(lc, L"GET", L"/", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
                                WinHttpSetOption(lr1, WINHTTP_OPTION_SECURITY_FLAGS, &f_ca, sizeof f_ca);
                                WinHttpSendRequest(lr1, NULL, 0, NULL, 0, 0, 0);
                                WinHttpCloseHandle(lr1);
                                CHECK(CertDeleteCertificateFromStore(added_dis), "h1 delete omitted CA from Disallowed");
                                added_dis = NULL;
                                /* 7c. Omitted CA in Root + strict (sec_flags == 0) -> cert accepted, reaches SKE -> alert 50 */
                                CHECK(CertAddCertificateContextToStore(hRoot, ca, CERT_STORE_ADD_REPLACE_EXISTING, &added_ca) && added_ca, "h1 add omitted CA to Root");
                                HINTERNET lr2 = WinHttpOpenRequest(lc, L"GET", L"/", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
                                WinHttpSendRequest(lr2, NULL, 0, NULL, 0, 0, 0);
                                WinHttpCloseHandle(lr2);
                                CHECK(CertDeleteCertificateFromStore(added_ca), "h1 delete omitted CA from Root");
                                added_ca = NULL;
                                /* 7d. Omitted CA unknown + strict (sec_flags == 0) -> cert rejected BEFORE SKE (alert != 50) */
                                HINTERNET lr3 = WinHttpOpenRequest(lc, L"GET", L"/", NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
                                WinHttpSendRequest(lr3, NULL, 0, NULL, 0, 0, 0);
                                WinHttpCloseHandle(lr3);
                                WinHttpCloseHandle(lc);
                                if (th) { WaitForSingleObject(th, 10000); CloseHandle(th); }
                                CHECK(srv.alerts[0] == 50, "h1 unknown omitted CA + IGNORE_UNKNOWN_CA should pass cert check (alert %d)", srv.alerts[0]);
                                CHECK(srv.alerts[1] == 42 || srv.alerts[1] == 46 || srv.alerts[1] == 48, "h1 Disallowed omitted CA + IGNORE_UNKNOWN_CA must reject cert (alert %d)", srv.alerts[1]);
                                CHECK(srv.alerts[2] == 50, "h1 trusted Root omitted CA + strict should pass cert check (alert %d)", srv.alerts[2]);
                                CHECK(srv.alerts[3] == 42 || srv.alerts[3] == 46 || srv.alerts[3] == 48, "h1 untrusted omitted CA + strict must reject cert (alert %d)", srv.alerts[3]);
                            }
                            if (ls != INVALID_SOCKET) closesocket(ls);
                            WSACleanup();
                        }
                    }
                }
                if (added_dis) CertDeleteCertificateFromStore(added_dis);
                if (added_ca) CertDeleteCertificateFromStore(added_ca);
                if (hDis) CertCloseStore(hDis, 0);
                if (hRoot) CertCloseStore(hRoot, 0);
            }
            if (leaf) CertFreeCertificateContext(leaf);
            if (ca) CertFreeCertificateContext(ca);
            WinHttpCloseHandle(c);
            WinHttpCloseHandle(s);
        }
    } else printf("winhttp: no TLS server, TLS option tests skipped\n");
    if (!fails) printf("WINHTTP OK\n");
    return fails != 0;
}
