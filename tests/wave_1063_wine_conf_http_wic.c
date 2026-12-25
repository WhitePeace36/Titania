/*
 * wave_1063_wine_conf_http_wic: what Wine's winhttp, wininet and windowscodecs conformance units found against
 * Windows 11 26100.
 *   1. WIC colour -> 8bppGray uses Y = 0.2125 R + 0.7154 G + 0.0721 B: cyan 230 (0.2126/0.7152/0.0722 gave 229).
 *   2. WIC decoder frames: CopyPixels with a negative rect is E_INVALIDARG (IWICBitmap keeps the intsafe overflow).
 *   3. IsDomainLegalCookieDomainW (#117): a public suffix ("co.uk") is no cookie domain.
 *   4. WinHTTP: a request takes the session's current timeouts and WebSocket buffer sizes, also when they changed
 *      after WinHttpConnect; RECEIVE_RESPONSE_TIMEOUT has its own value (90000 until set), not the receive timeout.
 *   5. WinHTTP: WINHTTP_OPTION_(PROXY_)USERNAME/PASSWORD query on every handle (empty: TRUE, size 0); credentials
 *      from WinHttpSetCredentials do not show there.
 *   6. WinHTTP: WINHTTP_QUERY_REQUEST_METHOD answers before WinHttpSendRequest.
 *   7. WinHttpGetProxyForUrl: WINHTTP_AUTOPROXY_HOST_LOWERCASE is 0x8 (KEEPCASE 0x4): the PAC sees the host lowered.
 *   8. WinHTTP raw response headers are "Name: value" ("A  :   b" reads "A: b").
 *   9. Credential options and WinHttpSetCredentials from another thread never tear a concurrent query.
 */
#define COBJMACROS
#include <winsock2.h>
#include <windows.h>
#include <winhttp.h>
#include <objbase.h>
#include <initguid.h>
#include <wincodec.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fflush(stdout); fails++; } } while (0)

/* ---- WIC ---- */
static void test_wic(void)
{
    IWICImagingFactory *f = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&f);
    CHECK(hr == S_OK && f);
    if (!f) return;

    /* 1. BGR: blue, green, red, black, yellow, magenta, cyan, white */
    static BYTE bgr[] = { 255,0,0, 0,255,0, 0,0,255, 0,0,0, 0,255,255, 255,0,255, 255,255,0, 255,255,255 };
    static const BYTE want[8] = { 76, 220, 127, 0, 247, 145, 230, 255 };
    IWICBitmap *b = NULL;
    IWICFormatConverter *c = NULL;
    BYTE out[8];
    CHECK(IWICImagingFactory_CreateBitmapFromMemory(f, 8, 1, &GUID_WICPixelFormat24bppBGR, 24, 24, bgr, &b) == S_OK);
    CHECK(IWICImagingFactory_CreateFormatConverter(f, &c) == S_OK);
    if (b && c) {
        CHECK(IWICFormatConverter_Initialize(c, (IWICBitmapSource *)b, &GUID_WICPixelFormat8bppGray, WICBitmapDitherTypeNone,
                                             NULL, 0.0, WICBitmapPaletteTypeCustom) == S_OK);
        memset(out, 0xaa, sizeof out);
        CHECK(IWICFormatConverter_CopyPixels(c, NULL, 8, 8, out) == S_OK);
        CHECK(!memcmp(out, want, 8));
        if (memcmp(out, want, 8)) printf("  gray %u %u %u %u %u %u %u %u\n", out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7]);
    }
    /* 2. IWICBitmap: a negative rect stays INTSAFE_E_ARITHMETIC_OVERFLOW */
    WICRect neg = { -1, 0, 2, 1 };
    if (b) CHECK(IWICBitmap_CopyPixels(b, &neg, 24, 24, out) == (HRESULT)0x80070216u);
    if (c) IWICFormatConverter_Release(c);
    if (b) IWICBitmap_Release(b);

    /* 2. a 3x3 24 bpp BMP: its decoder frame says E_INVALIDARG */
    static BYTE bmp[14 + 40 + 36] = { 'B', 'M', sizeof bmp, 0, 0, 0, 0, 0, 0, 0, 54, 0, 0, 0,
                                      40, 0, 0, 0, 3, 0, 0, 0, 3, 0, 0, 0, 1, 0, 24, 0 };
    IWICStream *s = NULL;
    IWICBitmapDecoder *d = NULL;
    IWICBitmapFrameDecode *fr = NULL;
    BYTE px[36];
    CHECK(IWICImagingFactory_CreateStream(f, &s) == S_OK);
    if (s) CHECK(IWICStream_InitializeFromMemory(s, bmp, sizeof bmp) == S_OK);
    if (s) CHECK(IWICImagingFactory_CreateDecoderFromStream(f, (IStream *)s, NULL, WICDecodeMetadataCacheOnDemand, &d) == S_OK);
    if (d) CHECK(IWICBitmapDecoder_GetFrame(d, 0, &fr) == S_OK);
    if (fr) {
        WICRect r = { -1, 0, 2, 3 };
        CHECK(IWICBitmapFrameDecode_CopyPixels(fr, &r, 9, sizeof px, px) == E_INVALIDARG);
        r.X = 0; r.Y = -1;
        CHECK(IWICBitmapFrameDecode_CopyPixels(fr, &r, 9, sizeof px, px) == E_INVALIDARG);
        r.Y = 0; r.Width = -1;
        CHECK(IWICBitmapFrameDecode_CopyPixels(fr, &r, 9, sizeof px, px) == E_INVALIDARG);
        r.Width = 3; r.Height = 3;
        CHECK(IWICBitmapFrameDecode_CopyPixels(fr, &r, 12, sizeof px, px) == S_OK);
        r.Width = 4;   /* past the edge */
        CHECK(IWICBitmapFrameDecode_CopyPixels(fr, &r, 12, sizeof px, px) == E_INVALIDARG);
        IWICBitmapFrameDecode_Release(fr);
    }
    if (d) IWICBitmapDecoder_Release(d);
    if (s) IWICStream_Release(s);
    IWICImagingFactory_Release(f);
}

/* ---- wininet ---- */
static void test_cookie_domain(void)
{
    BOOL (WINAPI *legal)(const WCHAR *, const WCHAR *) =
        (void *)GetProcAddress(LoadLibraryA("wininet.dll"), (const char *)(ULONG_PTR)117);
    CHECK(legal != NULL);
    if (!legal) return;
    CHECK(!legal(L"co.uk", L"gmail.co.uk"));
    CHECK(!legal(L"CO.UK", L"www.gmail.co.uk"));
    CHECK(!legal(L"com", L"gmail.com"));
    CHECK(legal(L"gmail.co.uk", L"gmail.co.uk"));
    CHECK(legal(L"gmail.co.uk", L"www.gmail.co.uk"));
    CHECK(legal(L"gmail.com", L"mail.gmail.com"));
    SetLastError(0xdeadbeef);
    CHECK(!legal(L"gmail.com", L"gmail.co.uk") && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!legal(L".gmail.com", L"mail.gmail.com") && GetLastError() == ERROR_INVALID_NAME);
}

/* ---- WinHTTP: a loopback server ---- */
static SOCKET lsock = INVALID_SOCKET;
static INTERNET_PORT port;
static const char pac[] =
    "function FindProxyForURL(url, host) {\r\n"
    "    url = url.replace(/[:/]/g, '_');\r\n"
    "    return 'PROXY ' + url + '_' + host + ':8080';\r\n"
    "}\r\n";
static DWORD WINAPI server(void *arg)
{
    (void)arg;
    for (;;) {
        SOCKET c = accept(lsock, NULL, NULL);
        if (c == INVALID_SOCKET) return 0;
        char req[4096];
        int n = 0, r;
        while (n < (int)sizeof req - 1 && (r = recv(c, req + n, sizeof req - 1 - n, 0)) > 0) {
            n += r; req[n] = 0;
            if (strstr(req, "\r\n\r\n")) break;
        }
        req[n] = 0;
        char resp[1024];
        if (strstr(req, "GET /proxy.pac"))
            snprintf(resp, sizeof resp, "HTTP/1.1 200 OK\r\nContent-Length: %u\r\nConnection: close\r\n\r\n%s", (unsigned)strlen(pac), pac);
        else
            snprintf(resp, sizeof resp, "HTTP/1.1 200 OK\r\nServer: t\r\nSpaceAfterHdr  :   bad\r\nTight:x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        send(c, resp, (int)strlen(resp), 0);
        shutdown(c, SD_SEND);
        closesocket(c);
    }
}
static BOOL start_server(void)
{
    WSADATA wd;
    struct sockaddr_in sa = { 0 };
    int len = sizeof sa;
    if (WSAStartup(MAKEWORD(2, 2), &wd)) return FALSE;
    lsock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (lsock == INVALID_SOCKET || bind(lsock, (struct sockaddr *)&sa, sizeof sa) || listen(lsock, 8) ||
        getsockname(lsock, (struct sockaddr *)&sa, &len))
        return FALSE;
    port = ntohs(sa.sin_port);
    HANDLE t = CreateThread(NULL, 0, server, NULL, 0, NULL);
    if (!t) return FALSE;
    CloseHandle(t);
    return TRUE;
}

static DWORD qdw(HINTERNET h, DWORD opt)
{
    DWORD v = 0xdeadbeef, sz = sizeof v;
    if (!WinHttpQueryOption(h, opt, &v, &sz)) return 0xfeedf00d;
    return v;
}
static BOOL sdw(HINTERNET h, DWORD opt, DWORD v) { return WinHttpSetOption(h, opt, &v, sizeof v); }

static void test_inherit(void)
{
    HINTERNET ses = WinHttpOpen(L"wave1063", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    CHECK(ses != NULL);
    HINTERNET con = WinHttpConnect(ses, L"localhost", 80, 0);
    CHECK(con != NULL);
    /* 4. changed after WinHttpConnect: the request sees the session's values */
    CHECK(sdw(ses, WINHTTP_OPTION_RESOLVE_TIMEOUT, 0xdead));
    CHECK(sdw(ses, WINHTTP_OPTION_SEND_TIMEOUT, 0xdead));
    CHECK(sdw(ses, WINHTTP_OPTION_RECEIVE_TIMEOUT, 0xdead));
    CHECK(sdw(ses, WINHTTP_OPTION_WEB_SOCKET_RECEIVE_BUFFER_SIZE, 65535));
    CHECK(qdw(con, WINHTTP_OPTION_RESOLVE_TIMEOUT) == 0xdead);
    HINTERNET req = WinHttpOpenRequest(con, NULL, NULL, NULL, NULL, NULL, 0);
    CHECK(req != NULL);
    CHECK(qdw(req, WINHTTP_OPTION_RESOLVE_TIMEOUT) == 0xdead);
    CHECK(qdw(req, WINHTTP_OPTION_SEND_TIMEOUT) == 0xdead);
    CHECK(qdw(req, WINHTTP_OPTION_RECEIVE_TIMEOUT) == 0xdead);
    CHECK(qdw(req, WINHTTP_OPTION_WEB_SOCKET_RECEIVE_BUFFER_SIZE) == 65535);
    /* RECEIVE_RESPONSE_TIMEOUT: 90000 on every handle until set, settable on session and request only
     * (win-26100-q1440 run1/sweep111 q1440.winhttp.2set_on_session.query.{request,connect,session}.response) */
    CHECK(qdw(req, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT) == 90000);
    CHECK(qdw(con, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT) == 90000);
    CHECK(qdw(ses, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT) == 90000);
    SetLastError(0xdeadbeef);
    CHECK(!sdw(con, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT, 30000) && GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_TYPE);
    CHECK(sdw(req, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT, 30000));
    CHECK(qdw(con, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT) == 90000);   /* 3response_on_request.query.connect.response */
    CHECK(sdw(ses, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT, 48880));
    /* recorded on 10.0.26100: sweep111 q1440.winhttp.4response_on_session and .6value0-3, receive timeout 0xdead */
    CHECK(qdw(ses, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT) == 0xdead);
    static const DWORD set_got[][2] = { { 0, 0xdead }, { ~0u, ~0u }, { 90000, 90000 }, { 100000, 100000 } };
    for (int i = 0; i < 4; i++)
        CHECK(sdw(ses, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT, set_got[i][0]) && qdw(ses, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT) == set_got[i][1]);
    CHECK(qdw(ses, WINHTTP_OPTION_RECEIVE_TIMEOUT) == 0xdead);
    WinHttpCloseHandle(req);
    WinHttpCloseHandle(con);
    WinHttpCloseHandle(ses);
}

/* RECEIVE_RESPONSE_TIMEOUT reads the larger of it and the receive timeout, ~0 if either is infinite: win-26100-q1440
 * run1/sweep111 q1440.winhttp.{1fresh,3response_on_request,5new_request,6value0-3}, run5/sweep118 q1440.timeouts.{a0,a3,a4} */
static void test_response_timeout(void)
{
    HINTERNET ses = WinHttpOpen(L"wave1063", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    HINTERNET con = WinHttpConnect(ses, L"localhost", 80, 0);
    HINTERNET req = WinHttpOpenRequest(con, NULL, NULL, NULL, NULL, NULL, 0), req2;
    CHECK(ses && con && req);
    CHECK(qdw(ses, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT) == 90000);
    CHECK(qdw(con, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT) == 90000);
    CHECK(qdw(req, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT) == 90000);
    CHECK(sdw(req, WINHTTP_OPTION_RECEIVE_TIMEOUT, 57005) && sdw(req, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT, 30000));
    CHECK(qdw(req, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT) == 57005);
    CHECK(sdw(ses, WINHTTP_OPTION_RECEIVE_TIMEOUT, 57005));
    static const DWORD v[][2] = { { 48880, 57005 }, { 0, 57005 }, { ~0u, ~0u }, { 90000, 90000 }, { 100000, 100000 } };
    for (int i = 0; i < 5; i++) {
        CHECK(sdw(ses, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT, v[i][0]));
        CHECK(qdw(ses, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT) == v[i][1] && qdw(ses, WINHTTP_OPTION_RECEIVE_TIMEOUT) == 57005);
        if (i) continue;
        CHECK(qdw(con, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT) == 57005);
        CHECK((req2 = WinHttpOpenRequest(con, NULL, NULL, NULL, NULL, NULL, 0)) && qdw(req2, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT) == 57005);
        WinHttpCloseHandle(req2);
    }
    WinHttpCloseHandle(req); WinHttpCloseHandle(con); WinHttpCloseHandle(ses);
    for (int t = 0; t >= -1; t--) {
        ses = WinHttpOpen(L"wave1063", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
        CHECK(ses && WinHttpSetTimeouts(ses, t, t, t, t));
        con = WinHttpConnect(ses, L"localhost", 80, 0);
        req = WinHttpOpenRequest(con, NULL, NULL, NULL, NULL, NULL, 0);
        CHECK(qdw(ses, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT) == ~0u);
        CHECK(qdw(con, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT) == ~0u);
        CHECK(qdw(req, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT) == ~0u);
        WinHttpCloseHandle(req); WinHttpCloseHandle(con); WinHttpCloseHandle(ses);
    }
}

static void test_cred_options(void)
{
    HINTERNET ses = WinHttpOpen(L"wave1063", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    HINTERNET con = ses ? WinHttpConnect(ses, L"localhost", 80, 0) : NULL;
    HINTERNET req = con ? WinHttpOpenRequest(con, L"POST", L"/x", NULL, NULL, NULL, 0) : NULL;
    CHECK(req != NULL);
    if (!req) return;
    static const DWORD opts[4] = { WINHTTP_OPTION_USERNAME, WINHTTP_OPTION_PASSWORD, WINHTTP_OPTION_PROXY_USERNAME, WINHTTP_OPTION_PROXY_PASSWORD };
    WCHAR buf[32];
    DWORD sz;
    for (int i = 0; i < 4; i++) {
        sz = sizeof buf; buf[0] = 1;
        CHECK(WinHttpQueryOption(req, opts[i], buf, &sz) && !sz && !buf[0]);
        sz = 4; SetLastError(0xdeadbeef);
        CHECK(!WinHttpQueryOption(req, opts[i], NULL, &sz) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && sz == 2);
        CHECK(WinHttpSetOption(req, opts[i], (void *)L"value", 5));
        sz = sizeof buf;
        CHECK(WinHttpQueryOption(req, opts[i], buf, &sz) && sz == 10 && !wcscmp(buf, L"value"));
        sz = 10; buf[0] = 1; SetLastError(0xdeadbeef);   /* no room for the NUL */
        CHECK(!WinHttpQueryOption(req, opts[i], buf, &sz) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && sz == 12 && buf[0] == 1);
    }
    /* 6. the method before WinHttpSendRequest */
    sz = sizeof buf; buf[0] = 0;
    CHECK(WinHttpQueryHeaders(req, WINHTTP_QUERY_REQUEST_METHOD, NULL, buf, &sz, NULL) && sz == 8 && !wcscmp(buf, L"POST"));
    SetLastError(0xdeadbeef); sz = sizeof buf;
    CHECK(!WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE, NULL, buf, &sz, NULL) && GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_STATE);
    WinHttpCloseHandle(req);
    /* SetCredentials does not show in the options */
    req = WinHttpOpenRequest(con, NULL, NULL, NULL, NULL, NULL, 0);
    CHECK(req && WinHttpSetCredentials(req, WINHTTP_AUTH_TARGET_SERVER, WINHTTP_AUTH_SCHEME_BASIC, L"user", L"pass", NULL));
    sz = sizeof buf; buf[0] = 1;
    CHECK(WinHttpQueryOption(req, WINHTTP_OPTION_USERNAME, buf, &sz) && !sz && !buf[0]);
    sz = sizeof buf; buf[0] = 1;
    CHECK(WinHttpQueryOption(req, WINHTTP_OPTION_PASSWORD, buf, &sz) && !sz && !buf[0]);
    WinHttpCloseHandle(req);
    WinHttpCloseHandle(con);
    WinHttpCloseHandle(ses);
}

/* 9. heap-sized strings (no small-string buffer) so a torn copy reads freed memory or mixes the two values */
static const WCHAR cred_a[] = L"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
static const WCHAR cred_b[] = L"bb";
static volatile LONG cred_stop;
static DWORD WINAPI cred_writer(void *req)
{
    for (unsigned i = 0; !cred_stop; i++) {
        const WCHAR *v = (i & 1) ? cred_b : cred_a;
        WinHttpSetOption(req, WINHTTP_OPTION_USERNAME, (void *)v, (DWORD)wcslen(v));
        WinHttpSetCredentials(req, WINHTTP_AUTH_TARGET_SERVER, WINHTTP_AUTH_SCHEME_BASIC, v, v, NULL);
    }
    return 0;
}

static void test_cred_race(void)
{
    HINTERNET ses = WinHttpOpen(L"wave1063", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    HINTERNET con = ses ? WinHttpConnect(ses, L"localhost", 80, 0) : NULL;
    HINTERNET req = con ? WinHttpOpenRequest(con, NULL, NULL, NULL, NULL, NULL, 0) : NULL;
    CHECK(req != NULL);
    if (req) {
        CHECK(WinHttpSetOption(req, WINHTTP_OPTION_USERNAME, (void *)cred_b, 2));
        HANDLE th = CreateThread(NULL, 0, cred_writer, req, 0, NULL);
        CHECK(th != NULL);
        int bad = 0;
        for (int i = 0; th && i < 20000 && !bad; i++) {
            WCHAR buf[80];
            DWORD sz = sizeof buf;
            if (!WinHttpQueryOption(req, WINHTTP_OPTION_USERNAME, buf, &sz) || (wcscmp(buf, cred_a) && wcscmp(buf, cred_b))) bad = 1;
        }
        CHECK(!bad);
        cred_stop = 1;
        if (th) { WaitForSingleObject(th, INFINITE); CloseHandle(th); }
        WinHttpCloseHandle(req);
    }
    WinHttpCloseHandle(con);
    WinHttpCloseHandle(ses);
}

static void test_pac_case(void)
{
    HINTERNET ses = WinHttpOpen(L"wave1063", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    WCHAR url[64];
    swprintf(url, 64, L"http://localhost:%u/proxy.pac", port);
    WINHTTP_AUTOPROXY_OPTIONS o = { 0 };
    WINHTTP_PROXY_INFO pi = { 0 };
    o.dwFlags = WINHTTP_AUTOPROXY_CONFIG_URL | WINHTTP_AUTOPROXY_NO_CACHE_SVC;
    o.lpszAutoConfigUrl = url;
    CHECK(WinHttpGetProxyForUrl(ses, L"HTTP://WINEHQ.ORG/Test.html", &o, &pi) && pi.lpszProxy &&
          !wcscmp(pi.lpszProxy, L"http___WINEHQ.ORG_Test.html_WINEHQ.ORG:8080"));
    GlobalFree(pi.lpszProxy); GlobalFree(pi.lpszProxyBypass); memset(&pi, 0, sizeof pi);
    o.dwFlags |= WINHTTP_AUTOPROXY_HOST_LOWERCASE;
    CHECK(WinHttpGetProxyForUrl(ses, L"HTTP://WINEHQ.ORG/Test.html", &o, &pi) && pi.lpszProxy &&
          !wcscmp(pi.lpszProxy, L"http___winehq.org_Test.html_winehq.org:8080"));
    GlobalFree(pi.lpszProxy); GlobalFree(pi.lpszProxyBypass); memset(&pi, 0, sizeof pi);
    o.dwFlags = (o.dwFlags & ~WINHTTP_AUTOPROXY_HOST_LOWERCASE) | WINHTTP_AUTOPROXY_HOST_KEEPCASE;
    CHECK(WinHttpGetProxyForUrl(ses, L"HTTP://WINEHQ.ORG/Test.html", &o, &pi) && pi.lpszProxy &&
          !wcscmp(pi.lpszProxy, L"http___WINEHQ.ORG_Test.html_WINEHQ.ORG:8080"));
    GlobalFree(pi.lpszProxy); GlobalFree(pi.lpszProxyBypass);
    WinHttpCloseHandle(ses);
}

static void test_raw_headers(void)
{
    HINTERNET ses = WinHttpOpen(L"wave1063", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    HINTERNET con = ses ? WinHttpConnect(ses, L"localhost", port, 0) : NULL;
    HINTERNET req = con ? WinHttpOpenRequest(con, NULL, L"/hdr", NULL, NULL, NULL, 0) : NULL;
    CHECK(req && WinHttpSendRequest(req, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(req, NULL));
    WCHAR buf[512];
    DWORD sz = sizeof buf;
    /* Win11 26100: RAW_HEADERS_CRLF orders known headers (Connection, Content-Length, Server) before unknown ones (wave_1063:308) */
    CHECK(WinHttpQueryHeaders(req, WINHTTP_QUERY_RAW_HEADERS_CRLF, NULL, buf, &sz, NULL) &&
          !wcscmp(buf, L"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\nServer: t\r\nSpaceAfterHdr: bad\r\nTight: x\r\n\r\n"));
    sz = sizeof buf;
    CHECK(WinHttpQueryHeaders(req, WINHTTP_QUERY_CUSTOM, L"SpaceAfterHdr", buf, &sz, NULL) && !wcscmp(buf, L"bad"));
    WinHttpCloseHandle(req);
    WinHttpCloseHandle(con);
    WinHttpCloseHandle(ses);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_wic();
    test_cookie_domain();
    test_inherit();
    test_response_timeout();
    test_cred_options();
    test_cred_race();
    if (start_server()) {
        test_pac_case();
        test_raw_headers();
        closesocket(lsock);
    } else { printf("FAIL: loopback server\n"); fails++; }
    CoUninitialize();
    if (fails) { printf("WAVE_1063 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_1063 OK\n");
    return 0;
}
