/*
 * Wave 1440, CLR-2: webservices.dll and the WS_SECURITY_DESCRIPTION. Channels, service proxies, listeners and the binding
 * templates did not read it: they came up, sent the message in clear text and reported success. A protection that was asked
 * for is there, or a call fails. (The error codes are inferred: win-26100-q1440 question 268.)
 * usage: test_ws_security_1440 TLS13PORT TLS12PORT CERT.pem   (tests/tls_duplex.py)
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <wincrypt.h>
#include <webservices.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); fails++; } } while (0)

/* (not in the MinGW header) */
enum { LEVEL_NONE = 1, LEVEL_SIGN, LEVEL_ENCRYPT };
enum { CERT_WRONG_NAME = 1, CERT_WRONG_DATE = 2, CERT_UNKNOWN_ROOT = 4 };
enum { NO_TLS_1_2 = 16 };
typedef struct { ULONG type; } CREDENTIAL;
typedef struct { ULONG type; WS_STRING user, password, domain; } WINDOWS_CREDENTIAL;
typedef struct { ULONG type; WS_STRING user, password; } USER_CREDENTIAL;
typedef struct { WS_SECURITY_BINDING binding; void *credential; } TRANSPORT_BINDING;       /* SSL, TCP_SSPI, NAMEDPIPE_SSPI, HTTP_HEADER_AUTH */
typedef struct { WS_SECURITY_BINDING binding; ULONG usage; void *credential, *validator, *state; } MESSAGE_BINDING;   /* USERNAME; begins like the others */

static WS_XML_STRING act_req = WS_XML_STRING_VALUE("urn:titania:Req"), act_rep = WS_XML_STRING_VALUE("urn:titania:Rep");
static WS_XML_STRING loc_req = WS_XML_STRING_VALUE("Req"), loc_rep = WS_XML_STRING_VALUE("Rep"), ns_t = WS_XML_STRING_VALUE("urn:titania:tls");
static WS_ELEMENT_DESCRIPTION body_req = { &loc_req, &ns_t, WS_WSZ_TYPE, NULL }, body_rep = { &loc_rep, &ns_t, WS_INT32_TYPE, NULL };
static WS_MESSAGE_DESCRIPTION d_req = { &act_req, &body_req }, d_rep = { &act_rep, &body_rep };
#define SECRET "sssssssssssssssssssssssss"
static WCHAR secret[] = L"sssssssssssssssssssssssss";

static HRESULT send_secret(WS_CHANNEL *ch)
{
    WCHAR *p = secret;
    WS_MESSAGE *m = NULL;
    HRESULT hr = WsCreateMessageForChannel(ch, NULL, 0, &m, NULL);
    if (hr == S_OK) hr = WsSendMessage(ch, m, &d_req, WS_WRITE_REQUIRED_POINTER, &p, sizeof p, NULL, NULL);
    if (m) WsFreeMessage(m);
    return hr;
}

/* a server without any protection that writes down what it gets: HTTP, and net.tcp once it has read a whole preamble */
static char wire[65536];
static volatile LONG wired;
static USHORT plain_port;
static DWORD WINAPI plain_client(void *p)
{
    SOCKET c = (SOCKET)p;
    char buf[8192];
    int n;
    while ((n = recv(c, buf, sizeof buf, 0)) > 0) {
        LONG at = InterlockedExchangeAdd(&wired, n);
        if (at + n < (LONG)sizeof wire) memcpy(wire + at, buf, n);
        if (buf[0] == 0 && buf[n - 1] == 0x0C) send(c, "\x0B", 1, 0);
    }
    closesocket(c);
    return 0;
}
static DWORD WINAPI plain_server(void *p)
{
    SOCKET c;
    while ((c = accept((SOCKET)p, NULL, NULL)) != INVALID_SOCKET) CloseHandle(CreateThread(NULL, 0, plain_client, (void *)c, 0, NULL));
    return 0;
}
static BOOL on_wire(const char *what)
{
    size_t n = strlen(what);
    for (LONG i = 0; i + (LONG)n <= wired; i++) if (!memcmp(wire + i, what, n)) return TRUE;
    return FALSE;
}

static WS_CHANNEL_TYPE type_of(WS_CHANNEL_BINDING b) { return b == WS_TCP_CHANNEL_BINDING ? WS_CHANNEL_TYPE_DUPLEX_SESSION : WS_CHANNEL_TYPE_REQUEST; }
static HRESULT open_url(WS_CHANNEL *ch, const char *scheme, const char *host, int port, const char *path)
{
    WCHAR url[128];
    int n = swprintf(url, 128, L"%hs://%hs:%d%hs", scheme, host, port, path);
    WS_ENDPOINT_ADDRESS ep = { { (ULONG)n, url }, NULL, NULL, NULL };
    return WsOpenChannel(ch, &ep, NULL, NULL);
}
/* sends the secret to the plain server; S_OK: every call was a success */
static HRESULT tell_plain(WS_CHANNEL_BINDING b, const WS_SECURITY_DESCRIPTION *sd)
{
    WS_CHANNEL *ch = NULL;
    wired = 0;
    memset(wire, 0, sizeof wire);
    HRESULT hr = WsCreateChannel(type_of(b), b, NULL, 0, sd, &ch, NULL);
    CHECK((hr == S_OK) == (ch != NULL), "WsCreateChannel %#lx, channel %p", (unsigned long)hr, ch);
    if (hr == S_OK) hr = open_url(ch, b == WS_TCP_CHANNEL_BINDING ? "net.tcp" : "http", "127.0.0.1", plain_port, "/");
    if (hr == S_OK) hr = send_secret(ch);
    if (hr == S_OK) for (int i = 0; i < 100 && !on_wire(SECRET); i++) Sleep(10);
    if (ch) { WsCloseChannel(ch, NULL, NULL); WsFreeChannel(ch); }
    return hr;
}
static void refused(const char *what, WS_CHANNEL_BINDING b, WS_SECURITY_BINDING *b1, WS_SECURITY_BINDING *b2, WS_SECURITY_PROPERTY *pr, ULONG npr)
{
    WS_SECURITY_BINDING *list[2] = { b1, b2 };
    WS_SECURITY_DESCRIPTION sd = { list, (b1 != NULL) + (b2 != NULL), pr, npr };
    HRESULT hr = tell_plain(b, &sd);
    CHECK(FAILED(hr) && !on_wire(SECRET) && !on_wire("hunter2"), "%s: %#lx, the message %s", what, (unsigned long)hr,
          on_wire(SECRET) ? "went out in clear text" : "did not go out");
    WS_SERVICE_PROXY *px = NULL;
    HRESULT hp = WsCreateServiceProxy(type_of(b), b, &sd, NULL, 0, NULL, 0, &px, NULL);
    if (hp == S_OK) {
        WCHAR url[64];
        int n = swprintf(url, 64, L"%hs://127.0.0.1:%u/", b == WS_TCP_CHANNEL_BINDING ? "net.tcp" : "http", plain_port);
        WS_ENDPOINT_ADDRESS ep = { { (ULONG)n, url }, NULL, NULL, NULL };
        hp = WsOpenServiceProxy(px, &ep, NULL, NULL);
    }
    CHECK(FAILED(hp), "%s: a service proxy opens without the protection (%#lx)", what, (unsigned long)hp);
    if (px) { WsCloseServiceProxy(px, NULL, NULL); WsFreeServiceProxy(px); }
}

static void clear_text(void)
{
    WINDOWS_CREDENTIAL win = { 1, WS_STRING_VALUE(L"user"), WS_STRING_VALUE(L"hunter2"), WS_STRING_VALUE(L"") };
    USER_CREDENTIAL user = { 1, WS_STRING_VALUE(L"user"), WS_STRING_VALUE(L"hunter2") };
    TRANSPORT_BINDING ssl = { { WS_SSL_TRANSPORT_SECURITY_BINDING_TYPE, NULL, 0 }, NULL };
    TRANSPORT_BINDING sspi = { { WS_TCP_SSPI_TRANSPORT_SECURITY_BINDING_TYPE, NULL, 0 }, NULL }, sspi_user = { sspi.binding, &win };
    ULONG level = LEVEL_ENCRYPT, sign = LEVEL_SIGN;
    WS_SECURITY_PROPERTY encrypt = { WS_SECURITY_PROPERTY_TRANSPORT_PROTECTION_LEVEL, &level, sizeof level };
    WS_SECURITY_PROPERTY only_sign = { WS_SECURITY_PROPERTY_TRANSPORT_PROTECTION_LEVEL, &sign, sizeof sign };

    /* the plain server hears what is not protected */
    CHECK(tell_plain(WS_HTTP_CHANNEL_BINDING, NULL) == S_OK && on_wire(SECRET), "http without security");
    CHECK(tell_plain(WS_TCP_CHANNEL_BINDING, NULL) == S_OK && on_wire(SECRET), "net.tcp without security");
    WS_SECURITY_DESCRIPTION none = { NULL, 0, NULL, 0 };
    CHECK(tell_plain(WS_HTTP_CHANNEL_BINDING, &none) == S_OK && on_wire(SECRET), "http with an empty description");

    refused("net.tcp with SSPI", WS_TCP_CHANNEL_BINDING, &sspi.binding, NULL, NULL, 0);
    refused("net.tcp with SSPI and a user", WS_TCP_CHANNEL_BINDING, &sspi_user.binding, NULL, &encrypt, 1);
    refused("net.tcp with SSPI, signed", WS_TCP_CHANNEL_BINDING, &sspi_user.binding, NULL, &only_sign, 1);
    refused("http with SSL", WS_HTTP_CHANNEL_BINDING, &ssl.binding, NULL, NULL, 0);
    refused("http with a protection level alone", WS_HTTP_CHANNEL_BINDING, NULL, NULL, &encrypt, 1);
    refused("net.tcp with a protection level alone", WS_TCP_CHANNEL_BINDING, NULL, NULL, &only_sign, 1);
    refused("net.tcp with SSL", WS_TCP_CHANNEL_BINDING, &ssl.binding, NULL, NULL, 0);
    refused("http with SSPI", WS_HTTP_CHANNEL_BINDING, &sspi.binding, NULL, NULL, 0);
    for (ULONG t = WS_USERNAME_MESSAGE_SECURITY_BINDING_TYPE; t <= WS_NAMEDPIPE_SSPI_TRANSPORT_SECURITY_BINDING_TYPE; t++) {
        MESSAGE_BINDING m = { { t, NULL, 0 }, 1 /* WS_SUPPORTING_MESSAGE_SECURITY_USAGE */, t == WS_USERNAME_MESSAGE_SECURITY_BINDING_TYPE ? (void *)&user : NULL, NULL, NULL };
        char what[64];
        sprintf(what, "http with message binding %lu", t);
        refused(what, WS_HTTP_CHANNEL_BINDING, &m.binding, NULL, NULL, 0);
        sprintf(what, "net.tcp with message binding %lu", t);
        refused(what, WS_TCP_CHANNEL_BINDING, &m.binding, NULL, NULL, 0);
    }
    refused("an unknown binding", WS_HTTP_CHANNEL_BINDING, &(TRANSPORT_BINDING){ { 77, NULL, 0 }, NULL }.binding, NULL, NULL, 0);
}

/* the templates that wsutil writes: { channel, security, { properties, credential }... } */
static void templates(void)
{
    struct part { void *properties; ULONG count; void *credential[3]; };
    struct { WS_CHANNEL_PROPERTIES channel; WS_SECURITY_PROPERTIES security; struct part b[3]; } t, d;
    WS_SERVICE_PROXY *px;
    for (int type = 0; type < 14; type++) {
        memset(&t, 0, sizeof t);
        memset(&d, 0, sizeof d);
        px = NULL;
        HRESULT hr = WsCreateServiceProxyFromTemplate(type >= WS_TCP_BINDING_TEMPLATE_TYPE && type != 10 && type != 11 ? WS_CHANNEL_TYPE_DUPLEX_SESSION : WS_CHANNEL_TYPE_REQUEST,
                                                      NULL, 0, type, &t, sizeof t, &d, sizeof d, &px, NULL);
        BOOL is_tcp = type >= WS_TCP_BINDING_TEMPLATE_TYPE && type != 10 && type != 11, is_plain = type == WS_HTTP_BINDING_TEMPLATE_TYPE || type == WS_TCP_BINDING_TEMPLATE_TYPE;
        if (hr == S_OK) {
            WCHAR url[64];
            int n = swprintf(url, 64, L"%hs://127.0.0.1:%u/", is_tcp ? "net.tcp" : "http", plain_port);
            WS_ENDPOINT_ADDRESS ep = { { (ULONG)n, url }, NULL, NULL, NULL };
            hr = WsOpenServiceProxy(px, &ep, NULL, NULL);
        }
        CHECK(is_plain ? hr == S_OK : FAILED(hr), "template %d to a server without protection: %#lx", type, (unsigned long)hr);
        if (px) { WsCloseServiceProxy(px, NULL, NULL); WsFreeServiceProxy(px); }
    }
}

/* one message to the TLS server with the binding's properties; S_OK: it arrived whole and was answered */
static HRESULT tell_tls(int port, const char *host, WS_SECURITY_BINDING_PROPERTY *pr, ULONG npr, ULONG *level)
{
    TRANSPORT_BINDING ssl = { { WS_SSL_TRANSPORT_SECURITY_BINDING_TYPE, pr, npr }, NULL };
    WS_SECURITY_BINDING *list[1] = { &ssl.binding };
    WS_SECURITY_DESCRIPTION sd = { list, 1, NULL, 0 };
    const WS_MESSAGE_DESCRIPTION *d[1] = { &d_rep };
    WS_CHANNEL *ch = NULL;
    WS_MESSAGE *m = NULL;
    int v = -1;
    HRESULT hr = WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, 0, &sd, &ch, NULL);
    CHECK(hr == S_OK, "WsCreateChannel with SSL %#lx", (unsigned long)hr);
    if (hr != S_OK) return hr;
    memset(&ssl, 0xCC, sizeof ssl);   /* (the program may free its description now) */
    if (level) CHECK(WsGetChannelProperty(ch, WS_CHANNEL_PROPERTY_PROTECTION_LEVEL, level, sizeof *level, NULL) == S_OK, "protection level");
    hr = open_url(ch, "https", host, port, "/duplex/1/0");
    if (hr == S_OK) hr = send_secret(ch);
    if (hr == S_OK) hr = WsCreateMessageForChannel(ch, NULL, 0, &m, NULL);
    if (hr == S_OK) hr = WsReceiveMessage(ch, m, d, 1, WS_RECEIVE_REQUIRED_MESSAGE, WS_READ_REQUIRED_VALUE, NULL, &v, sizeof v, NULL, NULL, NULL);
    CHECK(hr != S_OK || v == 1, "%d messages arrived whole", v);
    if (m) WsFreeMessage(m);
    WsCloseChannel(ch, NULL, NULL);
    WsFreeChannel(ch);
    return hr;
}
#define UNVERIFIED ((HRESULT)0x803D000A)   /* WS_E_SECURITY_VERIFICATION_FAILURE */
static void tls(int p13, int p12, const char *pem_file)
{
    ULONG v = 0, level = 0;
    WS_SECURITY_BINDING_PROPERTY ignore = { WS_SECURITY_BINDING_PROPERTY_CERT_FAILURES_TO_IGNORE, &v, sizeof v };
    WS_SECURITY_BINDING_PROPERTY off = { WS_SECURITY_BINDING_PROPERTY_DISALLOWED_SECURE_PROTOCOLS, &v, sizeof v };
    HRESULT hr;
    CHECK((hr = tell_tls(p13, "127.0.0.1", NULL, 0, &level)) == UNVERIFIED && level == LEVEL_ENCRYPT, "unknown root: %#lx, level %lu", (unsigned long)hr, level);
    v = CERT_UNKNOWN_ROOT;
    CHECK((hr = tell_tls(p13, "127.0.0.1", &ignore, 1, NULL)) == S_OK, "unknown root, ignored: %#lx", (unsigned long)hr);
    CHECK((hr = tell_tls(p13, "localhost", &ignore, 1, NULL)) == UNVERIFIED, "unknown root, ignored, but a wrong name: %#lx", (unsigned long)hr);
    v = CERT_UNKNOWN_ROOT | CERT_WRONG_NAME;
    CHECK((hr = tell_tls(p13, "localhost", &ignore, 1, NULL)) == S_OK, "unknown root and wrong name, both ignored: %#lx", (unsigned long)hr);
    v = CERT_WRONG_NAME | CERT_WRONG_DATE;
    CHECK((hr = tell_tls(p13, "127.0.0.1", &ignore, 1, NULL)) == UNVERIFIED, "unknown root, others ignored: %#lx", (unsigned long)hr);

    char pem[4096]; BYTE der[4096]; DWORD got = 0, len = sizeof der;
    HANDLE f = CreateFileA(pem_file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(ReadFile(f, pem, sizeof pem - 1, &got, NULL) && got, "%s: error %lu", pem_file, GetLastError());
    CloseHandle(f);
    HCERTSTORE root = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER, L"ROOT");
    PCCERT_CONTEXT added = NULL;
    CHECK(CryptStringToBinaryA(pem, got, CRYPT_STRING_BASE64HEADER, der, &len, NULL, NULL) &&
          CertAddEncodedCertificateToStore(root, X509_ASN_ENCODING, der, len, CERT_STORE_ADD_REPLACE_EXISTING, &added), "trust the server");
    CHECK((hr = tell_tls(p13, "127.0.0.1", NULL, 0, NULL)) == S_OK, "trusted: %#lx", (unsigned long)hr);
    CHECK((hr = tell_tls(p12, "127.0.0.1", NULL, 0, NULL)) == S_OK, "trusted, TLS 1.2: %#lx", (unsigned long)hr);
    CHECK((hr = tell_tls(p13, "localhost", NULL, 0, NULL)) == UNVERIFIED, "trusted, wrong name: %#lx", (unsigned long)hr);
    v = NO_TLS_1_2;
    CHECK(FAILED(hr = tell_tls(p12, "127.0.0.1", &off, 1, NULL)), "TLS 1.2 although it is not allowed: %#lx", (unsigned long)hr);
    CHECK((hr = tell_tls(p13, "127.0.0.1", &off, 1, NULL)) == S_OK, "TLS 1.3 without TLS 1.2: %#lx", (unsigned long)hr);
    if (added) CertDeleteCertificateFromStore(added);
    CertCloseStore(root, 0);
}

/* a listener: S_OK if a client without any protection got a message through */
static WS_STRING url_of(WCHAR *text, const char *scheme, int port)
{
    WS_STRING u = { (ULONG)swprintf(text, 64, L"%hs://127.0.0.1:%d/", scheme, port), text };
    return u;
}
static DWORD WINAPI plain_sender(void *p)
{
    WS_CHANNEL *ch = NULL;
    ULONG ms = 2000;
    WS_CHANNEL_PROPERTY pr = { WS_CHANNEL_PROPERTY_CONNECT_TIMEOUT, &ms, sizeof ms };
    if (WsCreateChannel(WS_CHANNEL_TYPE_DUPLEX_SESSION, WS_TCP_CHANNEL_BINDING, &pr, 1, NULL, &ch, NULL) == S_OK &&
        open_url(ch, "net.tcp", "127.0.0.1", (int)(INT_PTR)p, "/") == S_OK) send_secret(ch);
    if (ch) { WsCloseChannel(ch, NULL, NULL); WsFreeChannel(ch); }
    return 0;
}
static HRESULT serves_plain(const WS_SECURITY_DESCRIPTION *sd)
{
    WS_LISTENER *l = NULL;
    WS_CHANNEL *ch = NULL;
    WS_MESSAGE *m = NULL;
    WCHAR text[64], *got = NULL;
    WS_HEAP *heap = NULL;
    const WS_MESSAGE_DESCRIPTION *d[1] = { &d_req };
    int port;
    HRESULT hr = WsCreateListener(WS_CHANNEL_TYPE_DUPLEX_SESSION, WS_TCP_CHANNEL_BINDING, NULL, 0, sd, &l, NULL);
    if (hr != S_OK) return hr;
    for (port = 24460; port < 24490; port++) {
        WS_STRING u = url_of(text, "net.tcp", port);
        if ((hr = WsOpenListener(l, &u, NULL, NULL)) == S_OK) break;
        WsResetListener(l, NULL);
    }
    CHECK(hr == S_OK, "WsOpenListener %#lx", (unsigned long)hr);
    HANDLE t = CreateThread(NULL, 0, plain_sender, (void *)(INT_PTR)port, 0, NULL);
    hr = WsCreateChannelForListener(l, NULL, 0, &ch, NULL);
    if (hr == S_OK) hr = WsAcceptChannel(l, ch, NULL, NULL);
    if (hr == S_OK) hr = WsCreateMessageForChannel(ch, NULL, 0, &m, NULL);
    if (hr == S_OK) hr = WsCreateHeap(65536, 0, NULL, 0, &heap, NULL);
    if (hr == S_OK) hr = WsReceiveMessage(ch, m, d, 1, WS_RECEIVE_REQUIRED_MESSAGE, WS_READ_REQUIRED_POINTER, heap, &got, sizeof got, NULL, NULL, NULL);
    if (hr == S_OK) CHECK(got && !wcscmp(got, secret), "another message arrived");
    if (m) WsFreeMessage(m);
    if (ch) { WsCloseChannel(ch, NULL, NULL); WsFreeChannel(ch); }
    WaitForSingleObject(t, 10000);
    CloseHandle(t);
    WsCloseListener(l, NULL, NULL);
    WsFreeListener(l);
    if (heap) WsFreeHeap(heap);
    return hr;
}
static void listeners(void)
{
    TRANSPORT_BINDING ssl = { { WS_SSL_TRANSPORT_SECURITY_BINDING_TYPE, NULL, 0 }, NULL }, sspi = { { WS_TCP_SSPI_TRANSPORT_SECURITY_BINDING_TYPE, NULL, 0 }, NULL };
    WS_SECURITY_BINDING *l_ssl[1] = { &ssl.binding }, *l_sspi[1] = { &sspi.binding };
    WS_SECURITY_DESCRIPTION sd_ssl = { l_ssl, 1, NULL, 0 }, sd_sspi = { l_sspi, 1, NULL, 0 };
    WS_LISTENER *l = NULL;
    WCHAR text[64];
    HRESULT hr = serves_plain(NULL);
    CHECK(hr == S_OK, "a listener without security: %#lx", (unsigned long)hr);
    CHECK(FAILED(hr = serves_plain(&sd_sspi)), "a listener with SSPI serves a client without: %#lx", (unsigned long)hr);

    hr = WsCreateListener(WS_CHANNEL_TYPE_REPLY, WS_HTTP_CHANNEL_BINDING, NULL, 0, &sd_ssl, &l, NULL);
    CHECK(FAILED(hr) && !l, "a listener with SSL: %#lx", (unsigned long)hr);
    if (l) { WsFreeListener(l); l = NULL; }
    /* an https address: it served plain HTTP there */
    hr = WsCreateListener(WS_CHANNEL_TYPE_REPLY, WS_HTTP_CHANNEL_BINDING, NULL, 0, NULL, &l, NULL);
    WS_STRING u = url_of(text, "https", 24491);
    if (hr == S_OK) hr = WsOpenListener(l, &u, NULL, NULL);
    CHECK(FAILED(hr), "a plain listener at an https address: %#lx", (unsigned long)hr);
    if (l) { WsCloseListener(l, NULL, NULL); WsFreeListener(l); }
}

int main(int argc, char **argv)
{
    if (argc < 4) return 2;
    WSADATA wd;
    WSAStartup(0x202, &wd);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int al = sizeof a;
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!bind(s, (struct sockaddr *)&a, sizeof a) && !listen(s, 8) && !getsockname(s, (struct sockaddr *)&a, &al), "listen");
    plain_port = ntohs(a.sin_port);
    CloseHandle(CreateThread(NULL, 0, plain_server, (void *)s, 0, NULL));
    clear_text();
    templates();
    tls(atoi(argv[1]), atoi(argv[2]), argv[3]);
    listeners();
    if (!fails) printf("TEST_WS_SECURITY_1440 OK\n");
    fflush(stdout);
    return fails != 0;
}
