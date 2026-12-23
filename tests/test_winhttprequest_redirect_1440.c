/*
 * Wave 1440, CLR-14: WinHttp.WinHttpRequest.5.1 followed a redirect from https to http and sent the request, its headers
 * included, in clear text, although Option(EnableHttpsToHttpRedirects) is FALSE by default ("all redirects are followed,
 * except those that transfer from a secure URL to a non-secure URL").
 * usage: test_winhttprequest_redirect_1440 HTTPSPORT   (tests/http_server.py --tls)
 * On Windows 11 26100 a refused one is no error, the redirect itself is the answer (q1440.whr.redirect.https_to_http.*).
 */
#define COBJMACROS
#include <winsock2.h>
#include <windows.h>
#include <httprequest.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); fails++; } } while (0)
static const GUID clsid = { 0x2087C2F4, 0x2CEF, 0x4953, { 0xA8, 0xAB, 0x66, 0x77, 0x9B, 0x67, 0x04, 0x95 } };
static const GUID iid = { 0x016FE2EC, 0xB2C8, 0x45F8, { 0xB2, 0x3B, 0x39, 0xE5, 0x3A, 0x75, 0x39, 0x6B } };

static volatile LONG requests, secrets;
static DWORD WINAPI plain_server(void *p)
{
    SOCKET c;
    while ((c = accept((SOCKET)p, NULL, NULL)) != INVALID_SOCKET) {
        char buf[4097];
        int n = 0, r;
        while (n < 4096 && (r = recv(c, buf + n, 4096 - n, 0)) > 0) { n += r; buf[n] = 0; if (strstr(buf, "\r\n\r\n")) break; }
        if (n > 0) {
            static const char again[] = "HTTP/1.1 302 Found\r\nLocation: /plain\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                              ok[] = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nplain";
            BOOL more = !strncmp(buf, "GET /again", 10);
            buf[n] = 0;
            InterlockedIncrement(&requests);
            if (strstr(buf, "hunter2")) InterlockedIncrement(&secrets);
            send(c, more ? again : ok, (more ? sizeof again : sizeof ok) - 1, 0);
        }
        closesocket(c);
    }
    return 0;
}

/* -1: the option stays as it is */
static HRESULT get(const WCHAR *url, int redirects, int to_http, LONG *status)
{
    IWinHttpRequest *r = NULL;
    VARIANT v = { .vt = VT_BOOL }, none = { .vt = VT_ERROR, .scode = DISP_E_PARAMNOTFOUND }, ign = { .vt = VT_I4, .lVal = 0x3300 }, async = { .vt = VT_BOOL };
    BSTR verb = SysAllocString(L"GET"), u = SysAllocString(url), name = SysAllocString(L"X-Password"), value = SysAllocString(L"hunter2");
    *status = 0;
    requests = secrets = 0;
    HRESULT hr = CoCreateInstance(&clsid, NULL, CLSCTX_INPROC_SERVER, &iid, (void **)&r);
    CHECK(hr == S_OK, "create %#lx", hr);
    if (hr != S_OK) return hr;
    VARIANT was;
    VariantInit(&was);
    CHECK(IWinHttpRequest_get_Option(r, WinHttpRequestOption_EnableHttpsToHttpRedirects, &was) == S_OK && was.vt == VT_BOOL && was.boolVal == VARIANT_FALSE, "https to http is allowed by default");
    CHECK(IWinHttpRequest_Open(r, verb, u, async) == S_OK, "open");
    CHECK(IWinHttpRequest_put_Option(r, WinHttpRequestOption_SslErrorIgnoreFlags, ign) == S_OK, "ignore the certificate");
    CHECK(IWinHttpRequest_SetRequestHeader(r, name, value) == S_OK, "header");
    if (redirects >= 0) { v.boolVal = redirects ? VARIANT_TRUE : VARIANT_FALSE; CHECK(IWinHttpRequest_put_Option(r, WinHttpRequestOption_EnableRedirects, v) == S_OK, "option 6"); }
    if (to_http >= 0) { v.boolVal = to_http ? VARIANT_TRUE : VARIANT_FALSE; CHECK(IWinHttpRequest_put_Option(r, WinHttpRequestOption_EnableHttpsToHttpRedirects, v) == S_OK, "option 12"); }
    hr = IWinHttpRequest_Send(r, none);
    if (hr == S_OK) IWinHttpRequest_get_Status(r, status);
    IWinHttpRequest_Release(r);
    SysFreeString(verb); SysFreeString(u); SysFreeString(name); SysFreeString(value);
    return hr;
}

/* CLR-29: SetCredentials sent the password as Basic with the first request, to a server that never asked for it. It goes out after a
 * 401 (407 for a proxy), by the best scheme that the server offers (q1440.cred.SetCredentials.*). Negotiate, which Windows prefers, is
 * passed over: libcurl would not use the given password for it. NTLM where libcurl has it, else Basic. */
static const char *offer;       /* the server's header, NULL: it never asks */
static char authorizations[4][400];
static volatile LONG asked;
static DWORD WINAPI guarded_server(void *p)
{
    SOCKET c;
    while ((c = accept((SOCKET)p, NULL, NULL)) != INVALID_SOCKET) {
        char buf[4097] = "", out[400];
        int n = 0, r;
        while (n < 4096 && (r = recv(c, buf + n, 4096 - n, 0)) > 0) { n += r; buf[n] = 0; if (strstr(buf, "\r\n\r\n")) break; }
        const BOOL proxy = offer && !strncmp(offer, "Proxy", 5);
        char *a = strstr(buf, proxy ? "\r\nProxy-Authorization: " : "\r\nAuthorization: "), *seen = authorizations[asked & 3];
        *seen = 0;
        if (a) { a = strchr(a, ':') + 2; sprintf(seen, "%.*s", (int)min(strcspn(a, "\r"), 399), a); }
        InterlockedIncrement(&asked);
        if (offer && !a) sprintf(out, "HTTP/1.1 %s\r\n%s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", proxy ? "407 Proxy Authentication Required" : "401 Unauthorized", offer);
        else strcpy(out, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nin");
        send(c, out, (int)strlen(out), 0);
        closesocket(c);
    }
    return 0;
}
static void credentials(void)
{
#define DIGEST "Digest realm=\"r\", nonce=\"0123456789abcdef\", qop=\"auth\", algorithm=MD5"
    static const struct { const char *offer; LONG flag; const char *second; LONG status; } t[] = {   /* flag 1: HTTPREQUEST_SETCREDENTIALS_FOR_PROXY */
        { NULL, 0, NULL, 200 }, { NULL, 1, NULL, 200 }, { "WWW-Authenticate: Basic realm=\"r\"", 0, "Basic dXNlcjpodW50ZXIy", 200 }, { "WWW-Authenticate: " DIGEST, 0, "Digest username=\"user\"", 200 },
        { "WWW-Authenticate: Basic realm=\"r\"\r\nWWW-Authenticate: " DIGEST, 0, "Digest username=\"user\"", 200 }, { "WWW-Authenticate: Basic realm=\"r\"", 1, NULL, 401 },
        { "Proxy-Authenticate: Basic realm=\"r\"", 1, "Basic dXNlcjpodW50ZXIy", 200 }, { "Proxy-Authenticate: Basic realm=\"r\"", 0, NULL, 407 },
        { "WWW-Authenticate: Negotiate\r\nWWW-Authenticate: Basic realm=\"r\"", 0, "Basic dXNlcjpodW50ZXIy", 200 },
        { "WWW-Authenticate: Negotiate\r\nWWW-Authenticate: NTLM\r\nWWW-Authenticate: Basic realm=\"r\"", 0, "Basic dXNlcjpodW50ZXIy", 200 },
        { "Proxy-Authenticate: Negotiate\r\nProxy-Authenticate: Basic realm=\"r\"", 1, "Basic dXNlcjpodW50ZXIy", 200 } };
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int al = sizeof a;
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!bind(s, (struct sockaddr *)&a, sizeof a) && !listen(s, 8) && !getsockname(s, (struct sockaddr *)&a, &al), "listen");
    CloseHandle(CreateThread(NULL, 0, guarded_server, (void *)s, 0, NULL));
    WCHAR url[64], server[64];
    swprintf(server, 64, L"127.0.0.1:%u", ntohs(a.sin_port));
    for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
        const BOOL proxy = t[i].offer && !strncmp(t[i].offer, "Proxy", 5);
        IWinHttpRequest *r = NULL;
        VARIANT none = { .vt = VT_ERROR, .scode = DISP_E_PARAMNOTFOUND }, async = { .vt = VT_BOOL }, via = { .vt = VT_BSTR };
        LONG status = 0;
        swprintf(url, 64, proxy ? L"http://titania.invalid/" : L"http://%ls/", server);
        BSTR verb = SysAllocString(L"GET"), u = SysAllocString(url), user = SysAllocString(L"user"), password = SysAllocString(L"hunter2");
        via.bstrVal = SysAllocString(server);
        offer = t[i].offer;
        asked = 0;
        HRESULT hr = CoCreateInstance(&clsid, NULL, CLSCTX_INPROC_SERVER, &iid, (void **)&r);
        CHECK(hr == S_OK, "create %#lx", hr);
        if (hr != S_OK) return;
        CHECK(IWinHttpRequest_Open(r, verb, u, async) == S_OK && IWinHttpRequest_SetProxy(r, proxy ? 2 : 1, via, none) == S_OK && IWinHttpRequest_SetCredentials(r, user, password, t[i].flag) == S_OK, "open");
        hr = IWinHttpRequest_Send(r, none);
        if (hr == S_OK) IWinHttpRequest_get_Status(r, &status);
        IWinHttpRequest_Release(r);
        CHECK(hr == S_OK && status == t[i].status && asked == (t[i].second ? 2 : 1) && !*authorizations[0] && (!t[i].second || !strncmp(authorizations[1], t[i].second, strlen(t[i].second)) || (strstr(offer, "NTLM") && !strncmp(authorizations[1], "NTLM TlRMTVNTUAAB", 17))),
              "credentials, row %u: %#lx, status %ld, %ld requests with '%s', then '%s'", i, hr, status, asked, authorizations[0], asked > 1 ? authorizations[1] : "");
        SysFreeString(verb); SysFreeString(u); SysFreeString(user); SysFreeString(password); SysFreeString(via.bstrVal);
    }
}

int main(int argc, char **argv)
{
    static const struct { int redirects, to_http; HRESULT hr; LONG status, requests; } t[] = {
        { -1, -1, S_OK, 302, 0 }, { -1, 0, S_OK, 302, 0 }, { 1, -1, S_OK, 302, 0 },
        { -1, 1, S_OK, 200, 1 }, { 1, 1, S_OK, 200, 1 }, { 0, -1, S_OK, 302, 0 }, { 0, 1, S_OK, 302, 0 } };
    if (argc < 2) return 2;
    WSADATA wd;
    WSAStartup(0x202, &wd);
    CoInitialize(NULL);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int al = sizeof a;
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!bind(s, (struct sockaddr *)&a, sizeof a) && !listen(s, 8) && !getsockname(s, (struct sockaddr *)&a, &al), "listen");
    CloseHandle(CreateThread(NULL, 0, plain_server, (void *)s, 0, NULL));
    WCHAR url[128];
    LONG status;
    HRESULT hr;
    swprintf(url, 128, L"https://127.0.0.1:%hs/to-http/%u/plain", argv[1], ntohs(a.sin_port));
    for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
        hr = get(url, t[i].redirects, t[i].to_http, &status);
        CHECK(hr == t[i].hr && status == t[i].status && requests == t[i].requests && secrets == t[i].requests,
              "https to http, options 6 = %d, 12 = %d: %#lx, status %ld, %ld requests in clear text, %ld with the password", t[i].redirects, t[i].to_http, hr, status, requests, secrets);
    }
    /* WinINet follows it whatever the flags say (q1440.wininet.InternetOpenUrl.https_to_http.*) */
    {
        HMODULE wi = LoadLibraryA("wininet.dll");
        HANDLE (WINAPI *open_session)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD) = (void *)GetProcAddress(wi, "InternetOpenW");
        HANDLE (WINAPI *open_url)(HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD_PTR) = (void *)GetProcAddress(wi, "InternetOpenUrlW");
        BOOL (WINAPI *set)(HANDLE, DWORD, void *, DWORD) = (void *)GetProcAddress(wi, "InternetSetOptionW"), (WINAPI *shut)(HANDLE) = (void *)GetProcAddress(wi, "InternetCloseHandle");
        static const struct { DWORD flags, error; LONG requests; } o[] = { { 0, 0, 1 }, { 0x8000 /* IGNORE_REDIRECT_TO_HTTP */, 0, 1 } };
        for (unsigned i = 0; i < sizeof o / sizeof *o; i++) {
            DWORD ignore = 0x3300;
            HANDLE s1 = open_session(L"clr14", 1 /* DIRECT */, NULL, NULL, 0);
            CHECK(s1 && set(s1, 31 /* INTERNET_OPTION_SECURITY_FLAGS */, &ignore, sizeof ignore), "session: error %lu", GetLastError());
            requests = 0;
            SetLastError(0);
            HANDLE u = open_url(s1, url, NULL, 0, 0x80000000 /* RELOAD */ | o[i].flags, 0);
            DWORD error = u ? 0 : GetLastError();
            CHECK(!u == !!o[i].error && error == o[i].error && requests == o[i].requests, "InternetOpenUrl, flags %#lx: %p, error %lu, %ld requests in clear text", o[i].flags, u, error, requests);
            if (u) shut(u);
            shut(s1);
        }
    }
    /* the others are followed as before */
    swprintf(url, 128, L"https://127.0.0.1:%hs/redirect", argv[1]);
    CHECK((hr = get(url, -1, -1, &status)) == S_OK && status == 200, "https to https: %#lx, status %ld", hr, status);
    swprintf(url, 128, L"http://127.0.0.1:%u/again", ntohs(a.sin_port));
    CHECK((hr = get(url, -1, -1, &status)) == S_OK && status == 200 && requests == 2, "http to http: %#lx, status %ld, %ld requests", hr, status, requests);
    credentials();
    if (!fails) printf("TEST_WINHTTPREQUEST_REDIRECT_1440 OK\n");
    fflush(stdout);
    return fails != 0;
}
