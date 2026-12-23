/*
 * Wave 1440, CLR-15: WinHttp.WinHttpRequest.5.1 stored Option(SecureProtocols) and gave it back, but WinHTTP never heard of
 * it: a program that forbids TLS 1.2 got TLS 1.2, one that asks for TLS 1.2 alone got TLS 1.3.
 * usage: test_winhttprequest_protocols_1440 TLS13PORT TLS12PORT CERT.pem   (tests/tls_duplex.py: each port speaks one version)
 */
#define COBJMACROS
#include <windows.h>
#include <httprequest.h>
#include <stdio.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); fails++; } } while (0)
static const GUID clsid = { 0x2087C2F4, 0x2CEF, 0x4953, { 0xA8, 0xAB, 0x66, 0x77, 0x9B, 0x67, 0x04, 0x95 } };
static const GUID iid = { 0x016FE2EC, 0xB2C8, 0x45F8, { 0xB2, 0x3B, 0x39, 0xE5, 0x3A, 0x75, 0x39, 0x6B } };
enum { TLS10 = 0x80, TLS11 = 0x200, TLS12 = 0x800, TLS13 = 0x2000 };

/* protocols 0: the option stays as it is */
static HRESULT post(const char *port, LONG protocols, LONG *status)
{
    IWinHttpRequest *r = NULL;
    VARIANT ign = { .vt = VT_I4, .lVal = 0x3300 }, v = { .vt = VT_I4, .lVal = protocols }, async = { .vt = VT_BOOL }, body = { .vt = VT_BSTR };
    WCHAR url[64];
    swprintf(url, 64, L"https://127.0.0.1:%hs/duplex/1/0", port);
    BSTR verb = SysAllocString(L"POST"), u = SysAllocString(url);
    body.bstrVal = SysAllocString(L"<Req>ssss</Req>");
    *status = 0;
    HRESULT hr = CoCreateInstance(&clsid, NULL, CLSCTX_INPROC_SERVER, &iid, (void **)&r);
    CHECK(hr == S_OK, "create %#lx", hr);
    if (hr == S_OK) {
        CHECK(IWinHttpRequest_Open(r, verb, u, async) == S_OK && IWinHttpRequest_put_Option(r, WinHttpRequestOption_SslErrorIgnoreFlags, ign) == S_OK, "open");
        if (protocols) {
            CHECK(IWinHttpRequest_put_Option(r, WinHttpRequestOption_SecureProtocols, v) == S_OK, "protocols %#lx", protocols);
            v.lVal = 0;
            CHECK(IWinHttpRequest_get_Option(r, WinHttpRequestOption_SecureProtocols, &v) == S_OK && v.vt == VT_I4 && v.lVal == protocols, "protocols come back as %#lx", v.lVal);
        }
        hr = IWinHttpRequest_Send(r, body);
        if (hr == S_OK) IWinHttpRequest_get_Status(r, status);
        IWinHttpRequest_Release(r);
    }
    SysFreeString(verb); SysFreeString(u); SysFreeString(body.bstrVal);
    return hr;
}

int main(int argc, char **argv)
{
    static const struct { int server; LONG protocols; BOOL works; } t[] = {
        { 13, 0, TRUE }, { 12, 0, TRUE }, { 13, TLS13, TRUE }, { 12, TLS12, TRUE }, { 13, TLS12 | TLS13, TRUE }, { 12, TLS10 | TLS11 | TLS12, TRUE },
        { 12, TLS13, FALSE }, { 13, TLS12, FALSE }, { 13, TLS10 | TLS11 | TLS12, FALSE }, { 12, TLS10 | TLS11, FALSE } };
    if (argc < 3) return 2;
    CoInitialize(NULL);
    for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
        LONG status;
        HRESULT hr = post(argv[t[i].server == 13 ? 1 : 2], t[i].protocols, &status);
        CHECK(t[i].works ? hr == S_OK && status == 200 : FAILED(hr), "protocols %#lx, a server with TLS 1.%d: %#lx, status %ld", t[i].protocols, t[i].server - 10, hr, status);
    }
    if (!fails) printf("TEST_WINHTTPREQUEST_PROTOCOLS_1440 OK\n");
    fflush(stdout);
    return fails != 0;
}
