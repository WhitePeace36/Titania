/*
 * Wave 1440, CLR-16: WinHTTP's WINHTTP_ENABLE_SSL_REVOCATION and WinHttpRequest's EnableCertificateRevocationCheck gave success,
 * and no request ever asked: a server with a revoked certificate got it, headers and password included.
 * usage: test_tls_revocation_1440 CA.der PLAIN GOOD REVOKED NONE OFFLINE CHAIN   (tests/revocation_server.py)
 * Recorded on Windows 11 26100 (q1440.revoke.*): a certificate that names no list, and a list that cannot be had.
 * INFERRED (question 286): the codes for a revoked certificate; CHAIN, whose own certificate names no list but whose CA's does.
 */
#define COBJMACROS
#include <windows.h>
#include <wincrypt.h>
#include <winhttp.h>
#include <webservices.h>
#include <httprequest.h>
#include <stdio.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); fails++; } } while (0)
enum { GOOD, REVOKED, NONE, OFFLINE, CHAIN, SERVERS };
static const char *const names[] = { "good", "revoked", "names no list", "offline list", "offline list of the intermediate CA" };
static int plain, port[SERVERS];

/* requests that the https servers received so far */
static void counts(LONG c[SERVERS])
{
    HINTERNET s = WinHttpOpen(L"count", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0), h = WinHttpConnect(s, L"127.0.0.1", plain, 0), r = WinHttpOpenRequest(h, L"GET", L"/count", NULL, NULL, NULL, 0);
    char text[64] = "";
    DWORD n = 0;
    CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL) && WinHttpReadData(r, text, sizeof text - 1, &n) &&
          sscanf(text, "%ld %ld %ld %ld %ld", &c[0], &c[1], &c[2], &c[3], &c[4]) == 5, "count: %lu '%s'", GetLastError(), text);
    WinHttpCloseHandle(r); WinHttpCloseHandle(h); WinHttpCloseHandle(s);
}

typedef struct { HANDLE done; DWORD error, api, flags; } STATE;
static void CALLBACK callback(HINTERNET h, DWORD_PTR ctx, DWORD status, void *info, DWORD len)
{
    STATE *st = (STATE *)ctx;
    if (!st) return;
    if (status == WINHTTP_CALLBACK_STATUS_SECURE_FAILURE) st->flags = *(DWORD *)info;
    if (status == WINHTTP_CALLBACK_STATUS_REQUEST_ERROR) { st->error = ((WINHTTP_ASYNC_RESULT *)info)->dwError; st->api = ((WINHTTP_ASYNC_RESULT *)info)->dwResult; }
    if (status == WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE) WinHttpReceiveResponse(h, NULL);   /* (then the server has counted it) */
    if (status == WINHTTP_CALLBACK_STATUS_REQUEST_ERROR || status == WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE || status == WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING) SetEvent(st->done);
}
/* the error of the request, 0: answered */
static DWORD get(int server, const WCHAR *path, BOOL check, BOOL offline_ok, BOOL async, STATE *st)
{
    HINTERNET s = WinHttpOpen(L"test", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, async ? WINHTTP_FLAG_ASYNC : 0), c = WinHttpConnect(s, L"127.0.0.1", port[server], 0);
    HINTERNET r = WinHttpOpenRequest(c, L"GET", path, NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
    DWORD on = WINHTTP_ENABLE_SSL_REVOCATION, status = 0, n = sizeof status, e = 0;
    BOOL yes = TRUE;
    memset(st, 0, sizeof *st);
    if (check) CHECK(WinHttpSetOption(r, WINHTTP_OPTION_ENABLE_FEATURE, &on, sizeof on), "ENABLE_FEATURE: %lu", GetLastError());
    if (offline_ok) CHECK(WinHttpSetOption(r, WINHTTP_OPTION_IGNORE_CERT_REVOCATION_OFFLINE, &yes, sizeof yes), "IGNORE_CERT_REVOCATION_OFFLINE: %lu", GetLastError());
    if (async) {
        st->done = CreateEventW(NULL, FALSE, FALSE, NULL);
        WinHttpSetStatusCallback(r, callback, WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, 0);
        CHECK(WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, (DWORD_PTR)st) && WaitForSingleObject(st->done, 20000) == WAIT_OBJECT_0, "async send: %lu", GetLastError());
        e = st->error;
        WinHttpCloseHandle(r);
        WaitForSingleObject(st->done, 20000);
        CloseHandle(st->done);
    } else {
        if (!WinHttpSendRequest(r, L"X-Secret: 1", -1, NULL, 0, 0, 0) || !WinHttpReceiveResponse(r, NULL)) e = GetLastError();
        else CHECK(WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &status, &n, NULL) && status == 200, "status %lu", status);
        WinHttpCloseHandle(r);
    }
    WinHttpCloseHandle(c); WinHttpCloseHandle(s);
    return e;
}

static void winhttp(void)
{
    LONG a[SERVERS], b[SERVERS];
    STATE st;
    DWORD e;
    for (int i = 0; i < SERVERS; i++) CHECK(!(e = get(i, L"/a", FALSE, FALSE, FALSE, &st)), "%s, not checked: %lu", names[i], e);
    for (int i = 0; i < SERVERS; i++) for (int async = 0; async < 2; async++) {
        static const DWORD flags[] = { 0, WINHTTP_CALLBACK_STATUS_FLAG_CERT_REVOKED, 0, WINHTTP_CALLBACK_STATUS_FLAG_CERT_REV_FAILED, WINHTTP_CALLBACK_STATUS_FLAG_CERT_REV_FAILED };
        const BOOL answered = i == GOOD || i == NONE;
        counts(a);
        e = get(i, L"/b", TRUE, FALSE, async, &st);
        counts(b);
        CHECK(e == (answered ? 0 : ERROR_WINHTTP_SECURE_FAILURE) && b[i] - a[i] == answered, "%s, checked, async %d: %lu, %ld requests", names[i], async, e, b[i] - a[i]);
        if (async) CHECK(st.flags == flags[i] && st.api == (answered ? 0 : API_SEND_REQUEST), "%s: SECURE_FAILURE flags %#lx, api %lu", names[i], st.flags, st.api);
    }
    /* the program may let a list pass that cannot be had, never a revoked certificate */
    CHECK(!(e = get(OFFLINE, L"/c", TRUE, TRUE, FALSE, &st)), "offline list, ignored: %lu", e);
    CHECK((e = get(REVOKED, L"/c", TRUE, TRUE, FALSE, &st)) == ERROR_WINHTTP_SECURE_FAILURE, "revoked, offline lists ignored: %lu", e);
    /* a redirect to a server with a revoked certificate */
    WCHAR path[64];
    swprintf(path, 64, L"/to/%d/d", port[REVOKED]);
    CHECK(!(e = get(GOOD, path, FALSE, FALSE, FALSE, &st)), "redirect, not checked: %lu", e);
    counts(a);
    e = get(GOOD, path, TRUE, FALSE, FALSE, &st);
    counts(b);
    CHECK(e == ERROR_WINHTTP_SECURE_FAILURE && b[REVOKED] == a[REVOKED], "redirect to the revoked server: %lu, %ld requests", e, b[REVOKED] - a[REVOKED]);
}

static void winhttprequest(void)
{
    static const GUID clsid = { 0x2087C2F4, 0x2CEF, 0x4953, { 0xA8, 0xAB, 0x66, 0x77, 0x9B, 0x67, 0x04, 0x95 } };
    static const GUID iid = { 0x016FE2EC, 0xB2C8, 0x45F8, { 0xB2, 0x3B, 0x39, 0xE5, 0x3A, 0x75, 0x39, 0x6B } };
    for (int k = 0; k < 5; k++) {
        static const struct { int server; BOOL check; HRESULT hr; } t[] = { { REVOKED, FALSE, S_OK }, { REVOKED, TRUE, HRESULT_FROM_WIN32(12170) /* ERROR_WINHTTP_SECURE_CERT_REVOKED */ },
            { GOOD, TRUE, S_OK }, { NONE, TRUE, S_OK }, { OFFLINE, TRUE, HRESULT_FROM_WIN32(12057) /* ERROR_WINHTTP_SECURE_CERT_REV_FAILED */ } };
        IWinHttpRequest *r = NULL;
        VARIANT on = { .vt = VT_BOOL, .boolVal = t[k].check ? VARIANT_TRUE : VARIANT_FALSE }, async = { .vt = VT_BOOL }, none = { .vt = VT_ERROR, .scode = DISP_E_PARAMNOTFOUND };
        WCHAR url[64];
        LONG a[SERVERS], b[SERVERS];
        const int server = t[k].server;
        swprintf(url, 64, L"https://127.0.0.1:%d/e", port[server]);
        BSTR verb = SysAllocString(L"GET"), u = SysAllocString(url);
        HRESULT hr = CoCreateInstance(&clsid, NULL, CLSCTX_INPROC_SERVER, &iid, (void **)&r);
        CHECK(hr == S_OK, "create %#lx", hr);
        if (hr == S_OK) {
            CHECK(IWinHttpRequest_Open(r, verb, u, async) == S_OK && IWinHttpRequest_put_Option(r, WinHttpRequestOption_EnableCertificateRevocationCheck, on) == S_OK, "open");
            counts(a);
            hr = IWinHttpRequest_Send(r, none);
            counts(b);
            CHECK(hr == t[k].hr && b[server] - a[server] == (t[k].hr == S_OK), "WinHttpRequest, %s, checked %d: %#lx, %ld requests", names[server], t[k].check, hr, b[server] - a[server]);
            IWinHttpRequest_Release(r);
        }
        SysFreeString(verb); SysFreeString(u);
    }
}

/* CLR-11: a webservices https channel asks unless WS_SECURITY_BINDING_PROPERTY_DISABLE_CERT_REVOCATION_CHECK is TRUE. A list that cannot
 * be had is no failure (q1440.revoke.*.webservices.nothing_set), unless the program itself says what to ignore and leaves it out (.ignore_8) */
static void channels(void)
{
    enum { FAILURES_TO_IGNORE = 20, NO_CHECK = 21, WRONG_USAGE_OK = 8, OFFLINE_OK = 16, NOT_SET = 99 };   /* (not in the MinGW header) */
#define FAILURE ((HRESULT)0x803D000A) /* WS_E_SECURITY_VERIFICATION_FAILURE */
    static const struct { int server; ULONG no_check, ignore; HRESULT hr; } t[] = {
        { GOOD, 0, 0, S_OK }, { REVOKED, 0, 0, FAILURE }, { REVOKED, 0, OFFLINE_OK, FAILURE }, { REVOKED, 1, 0, S_OK }, { NONE, 0, 0, S_OK },
        { OFFLINE, 0, 0, CRYPT_E_REVOCATION_OFFLINE } /* INFERRED (question 322) */, { OFFLINE, 0, OFFLINE_OK, S_OK }, { OFFLINE, 1, 0, S_OK },
        { GOOD, 0, NOT_SET, S_OK }, { REVOKED, 0, NOT_SET, FAILURE }, { NONE, 0, NOT_SET, S_OK }, { OFFLINE, 0, NOT_SET, S_OK }, { OFFLINE, 0, WRONG_USAGE_OK, CRYPT_E_REVOCATION_OFFLINE },
        { NONE, 0, WRONG_USAGE_OK, S_OK }, { CHAIN, 0, WRONG_USAGE_OK, CRYPT_E_REVOCATION_OFFLINE } };
    static WS_XML_STRING action = WS_XML_STRING_VALUE("urn:titania:Req"), name = WS_XML_STRING_VALUE("Req"), ns = WS_XML_STRING_VALUE("urn:titania:tls");
    static WS_ELEMENT_DESCRIPTION body = { &name, &ns, WS_INT32_TYPE, NULL };
    static WS_MESSAGE_DESCRIPTION d = { &action, &body };
    for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
        ULONG ignore = t[i].ignore, no_check = t[i].no_check;
        WS_SECURITY_BINDING_PROPERTY pr[2] = { { NO_CHECK, &no_check, sizeof no_check }, { FAILURES_TO_IGNORE, &ignore, sizeof ignore } };
        struct { WS_SECURITY_BINDING binding; void *credential; } ssl = { { 1 /* SSL; MinGW's names count from 0 */, pr, ignore == NOT_SET ? 1 : 2 }, NULL };
        WS_SECURITY_BINDING *list[1] = { &ssl.binding };
        WS_SECURITY_DESCRIPTION sd = { list, 1, NULL, 0 };
        WS_CHANNEL *ch = NULL;
        WS_MESSAGE *m = NULL;
        LONG a[SERVERS], b[SERVERS];
        WCHAR url[64];
        int v = 5;
        WS_ENDPOINT_ADDRESS ep = { { (ULONG)swprintf(url, 64, L"https://127.0.0.1:%d/ws", port[t[i].server]), url }, NULL, NULL, NULL };
        counts(a);
        HRESULT hr = WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, 0, &sd, &ch, NULL);
        if (hr == S_OK) hr = WsOpenChannel(ch, &ep, NULL, NULL);
        if (hr == S_OK) hr = WsCreateMessageForChannel(ch, NULL, 0, &m, NULL);
        if (hr == S_OK) hr = WsSendMessage(ch, m, &d, WS_WRITE_REQUIRED_VALUE, &v, sizeof v, NULL, NULL);
        for (int k = 0; hr == S_OK && k < 200; k++) { counts(b); if (b[t[i].server] != a[t[i].server]) break; Sleep(10); }
        if (hr != S_OK) counts(b);
        CHECK(hr == t[i].hr && b[t[i].server] - a[t[i].server] == (t[i].hr == S_OK), "webservices, %s, check off %lu, ignored %lu: %#lx, %ld requests",
              names[t[i].server], t[i].no_check, t[i].ignore, hr, b[t[i].server] - a[t[i].server]);
        if (m) WsFreeMessage(m);
        if (ch) { WsCloseChannel(ch, NULL, NULL); WsFreeChannel(ch); }
    }
}

/* CLR-55: every request on a kept connection built the chain and read the list again; Windows asks in the handshake only. After the first
 * request the CA revokes the good server: the connection that is there stays good, a new one is turned away */
static void kept(void)
{
    HINTERNET s = WinHttpOpen(L"test", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0), c = WinHttpConnect(s, L"127.0.0.1", port[GOOD], 0), p = WinHttpConnect(s, L"127.0.0.1", plain, 0);
    for (int k = 0; k < 3; k++) {
        DWORD on = WINHTTP_ENABLE_SSL_REVOCATION, n, e = 0;
        char b[64];
        HINTERNET r = WinHttpOpenRequest(k == 1 ? p : c, L"GET", k == 1 ? L"/revoke" : L"/f", NULL, NULL, NULL, k == 1 ? 0 : WINHTTP_FLAG_SECURE);
        if (k != 1) CHECK(WinHttpSetOption(r, WINHTTP_OPTION_ENABLE_FEATURE, &on, sizeof on), "ENABLE_FEATURE: %lu", GetLastError());
        if (!WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) || !WinHttpReceiveResponse(r, NULL)) e = GetLastError();
        else while (WinHttpReadData(r, b, sizeof b, &n) && n) ;
        WinHttpCloseHandle(r);
        CHECK(!e, "%s: %lu", k == 0 ? "first request" : k == 1 ? "/revoke" : "second request on the connection", e);
        if (k == 1) {   /* the new list into the cache, in place of the old one */
            sprintf(b, "http://127.0.0.1:%d/ca.crl", plain);
            const CRL_CONTEXT *crl = NULL;
            CHECK(CryptRetrieveObjectByUrlA(b, CONTEXT_OID_CRL, CRYPT_WIRE_ONLY_RETRIEVAL, 5000, (void **)&crl, NULL, NULL, NULL, NULL) && crl->pCrlInfo->cCRLEntry == 2, "the new list: %lu", GetLastError());
            if (crl) CertFreeCRLContext(crl);
        }
    }
    WinHttpCloseHandle(c); WinHttpCloseHandle(p); WinHttpCloseHandle(s);
    STATE st;
    const DWORD e = get(GOOD, L"/g", TRUE, FALSE, FALSE, &st);
    CHECK(e == ERROR_WINHTTP_SECURE_FAILURE, "revoked meanwhile, a new connection: %lu", e);
}

int main(int argc, char **argv)
{
    if (argc < 3 + SERVERS) return 2;
    static BYTE ca[4096];
    DWORD n = 0;
    HANDLE f = CreateFileA(argv[1], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    ReadFile(f, ca, sizeof ca, &n, NULL);
    CloseHandle(f);
    HCERTSTORE root = CertOpenSystemStoreW(0, L"Root");
    PCCERT_CONTEXT added = NULL;
    CHECK(n && root && CertAddEncodedCertificateToStore(root, X509_ASN_ENCODING, ca, n, CERT_STORE_ADD_REPLACE_EXISTING, &added), "the CA: %lu bytes, %#lx", n, GetLastError());
    plain = atoi(argv[2]);
    for (int i = 0; i < SERVERS; i++) port[i] = atoi(argv[3 + i]);
    CoInitialize(NULL);
    winhttp();
    winhttprequest();
    channels();
    kept();
    if (added) CHECK(CertDeleteCertificateFromStore(added), "remove CA: %lu", GetLastError());
    if (root) CertCloseStore(root, 0);
    if (!fails) printf("TEST_TLS_REVOCATION_1440 OK\n");
    fflush(stdout);
    return fails != 0;
}
