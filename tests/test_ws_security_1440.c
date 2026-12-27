/*
 * Wave 1440, CLR-2: webservices.dll and the WS_SECURITY_DESCRIPTION. Channels, service proxies, listeners and the binding
 * templates did not read it: they came up, sent the message in clear text and reported success. A protection that was asked
 * for is there, or a call fails. What Windows 11 26100 says to a description is recorded (win-26100-q1440, RUN18-ANSWERS.md part
 * AC, sweep230 and sweep231); what is inferred is marked so. WS_E_NOT_SUPPORTED marks what Titania cannot do yet.
 * usage: test_ws_security_1440                                 all that needs no TLS server
 *        test_ws_security_1440 TLS13PORT TLS12PORT CERT.pem   SSL over https (tests/tls_duplex.py)
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <wincrypt.h>
#include <webservices.h>
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); fails++; } } while (0)

#define UNVERIFIED ((HRESULT)0x803D000A)      /* WS_E_SECURITY_VERIFICATION_FAILURE */
#define UNKNOWN_ROOT ((HRESULT)0x800B0109)    /* CERT_E_UNTRUSTEDROOT */
#define WRONG_NAME ((HRESULT)0x800B010F)      /* CERT_E_CN_NO_MATCH (documented, not recorded) */
#define NOT_SUPPORTED ((HRESULT)0x803D0017)   /* WS_E_NOT_SUPPORTED */
#define BAD_URL ((HRESULT)0x803D0020)         /* WS_E_INVALID_ENDPOINT_URL */
/* WS_SECURITY_BINDING_TYPE as Microsoft's header has it: MinGW's counts from 0, so its names must not be used */
enum { SSL_BINDING = 1, SSPI_BINDING = 2, HEADER_BINDING = 3, USERNAME_BINDING = 4, PIPE_BINDING = 9 };
/* (not in the MinGW header) */
enum { LEVEL_NONE = 1, LEVEL_SIGN, LEVEL_ENCRYPT };
enum { CERT_WRONG_NAME = 1, CERT_WRONG_DATE = 2, CERT_UNKNOWN_ROOT = 4 };
enum { NO_TLS_1_2 = 16 };
typedef struct { ULONG type; } CREDENTIAL;
typedef struct { ULONG type; WS_STRING user, password, domain; } WINDOWS_CREDENTIAL;
typedef struct { ULONG type; WS_STRING user, password; } USER_CREDENTIAL;
typedef struct { WS_SECURITY_BINDING binding; void *credential; } TRANSPORT_BINDING;       /* SSL, TCP_SSPI, NAMEDPIPE_SSPI, HTTP_HEADER_AUTH */
typedef struct { WS_ENDPOINT_ADDRESS address; ULONG channelBinding, channelType; const WS_SECURITY_DESCRIPTION *securityDescription; const void *contract; void *authorizationCallback;
                 const void *properties; ULONG propertyCount; WS_CHANNEL_PROPERTIES channelProperties; } SERVICE_ENDPOINT;
typedef struct { WS_SECURITY_BINDING binding; ULONG usage; void *credential, *validator, *state; } MESSAGE_BINDING;   /* USERNAME; begins like the others */

static ULONG level_none = LEVEL_NONE;
static WS_SECURITY_PROPERTY unprotected = { WS_SECURITY_PROPERTY_TRANSPORT_PROTECTION_LEVEL, &level_none, sizeof level_none };
static WINDOWS_CREDENTIAL some_user = { 1, WS_STRING_VALUE(L"user"), WS_STRING_VALUE(L"hunter2"), WS_STRING_VALUE(L"") };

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

typedef struct { WCHAR *text; } REQ;
typedef struct { INT32 n; } REP;
static HRESULT call_secret(WS_SERVICE_PROXY *px, INT32 *got)
{
    static WS_FIELD_DESCRIPTION f_in = { WS_TEXT_FIELD_MAPPING, NULL, NULL, WS_WSZ_TYPE }, f_out = { WS_TEXT_FIELD_MAPPING, NULL, NULL, WS_INT32_TYPE };
    static WS_FIELD_DESCRIPTION *l_in[] = { &f_in }, *l_out[] = { &f_out };
    static WS_STRUCT_DESCRIPTION s_in = { sizeof(REQ), TYPE_ALIGNMENT(REQ), l_in, 1, &loc_req, &ns_t }, s_out = { sizeof(REP), TYPE_ALIGNMENT(REP), l_out, 1, &loc_rep, &ns_t };
    static WS_ELEMENT_DESCRIPTION e_in = { &loc_req, &ns_t, WS_STRUCT_TYPE, &s_in }, e_out = { &loc_rep, &ns_t, WS_STRUCT_TYPE, &s_out };
    static WS_MESSAGE_DESCRIPTION m_in = { &act_req, &e_in }, m_out = { &act_rep, &e_out };
    static WS_PARAMETER_DESCRIPTION params[] = { { WS_PARAMETER_TYPE_NORMAL, 0, 0xffff }, { WS_PARAMETER_TYPE_NORMAL, 0xffff, 0 } };
    static const WS_OPERATION_DESCRIPTION op = { 1, &m_in, &m_out, 0, 0, 2, params };
    WCHAR *text = secret;
    const void *args[2] = { &text, &got };
    WS_HEAP *heap = NULL;
    WsCreateHeap(65536, 0, NULL, 0, &heap, NULL);
    HRESULT hr = WsCall(px, &op, args, heap, NULL, 0, NULL, NULL);
    WsFreeHeap(heap);
    return hr;
}

static USHORT listen_on(SOCKET s)   /* any free port */
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int al = sizeof a;
    CHECK(!bind(s, (struct sockaddr *)&a, sizeof a) && !listen(s, 8) && !getsockname(s, (struct sockaddr *)&a, &al), "listen: %d", WSAGetLastError());
    return ntohs(a.sin_port);
}
static int free_port(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    int port = listen_on(s);
    closesocket(s);
    return port;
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
        static const char no[] = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"r\"\r\nContent-Length: 0\r\n\r\n";
        if (n > 9 && !memcmp(buf, "POST /401", 9)) send(c, no, sizeof no - 1, 0);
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
static void refused(HRESULT want, const char *what, WS_CHANNEL_BINDING b, WS_SECURITY_BINDING *b1, WS_SECURITY_BINDING *b2, WS_SECURITY_PROPERTY *pr, ULONG npr)
{
    WS_SECURITY_BINDING *list[2] = { b1, b2 };
    WS_SECURITY_DESCRIPTION sd = { list, (b1 != NULL) + (b2 != NULL), pr, npr };
    HRESULT hr = tell_plain(b, &sd);
    CHECK(hr == want && !on_wire(SECRET) && !on_wire("hunter2"), "%s: %#lx, the message %s", what, (unsigned long)hr,
          on_wire(SECRET) ? "went out in clear text" : "did not go out");
    WS_SERVICE_PROXY *px = NULL;
    HRESULT hp = WsCreateServiceProxy(type_of(b), b, &sd, NULL, 0, NULL, 0, &px, NULL);
    if (hp == S_OK) {
        WCHAR url[64];
        int n = swprintf(url, 64, L"%hs://127.0.0.1:%u/", b == WS_TCP_CHANNEL_BINDING ? "net.tcp" : "http", plain_port);
        WS_ENDPOINT_ADDRESS ep = { { (ULONG)n, url }, NULL, NULL, NULL };
        INT32 got = 0;
        hp = WsOpenServiceProxy(px, &ep, NULL, NULL);
        if (hp == S_OK) hp = call_secret(px, &got);
    }
    CHECK(hp == want && !on_wire(SECRET) && !on_wire("hunter2"), "%s: a service proxy works without the protection (%#lx)", what, (unsigned long)hp);
    if (px) { WsCloseServiceProxy(px, NULL, NULL); WsFreeServiceProxy(px); }
}

static void clear_text(void)
{
    WINDOWS_CREDENTIAL win = { 1, WS_STRING_VALUE(L"user"), WS_STRING_VALUE(L"hunter2"), WS_STRING_VALUE(L"") };
    USER_CREDENTIAL user = { 1, WS_STRING_VALUE(L"user"), WS_STRING_VALUE(L"hunter2") };
    TRANSPORT_BINDING ssl = { { SSL_BINDING, NULL, 0 }, NULL };
    TRANSPORT_BINDING sspi = { { SSPI_BINDING, NULL, 0 }, NULL }, sspi_user = { sspi.binding, &win };
    ULONG level = LEVEL_ENCRYPT, sign = LEVEL_SIGN;
    WS_SECURITY_PROPERTY encrypt = { WS_SECURITY_PROPERTY_TRANSPORT_PROTECTION_LEVEL, &level, sizeof level };
    WS_SECURITY_PROPERTY only_sign = { WS_SECURITY_PROPERTY_TRANSPORT_PROTECTION_LEVEL, &sign, sizeof sign };

    /* the plain server hears what is not protected */
    CHECK(tell_plain(WS_HTTP_CHANNEL_BINDING, NULL) == S_OK && on_wire(SECRET), "http without security");
    CHECK(tell_plain(WS_TCP_CHANNEL_BINDING, NULL) == S_OK && on_wire(SECRET), "net.tcp without security");
    WS_SECURITY_DESCRIPTION none = { NULL, 0, NULL, 0 };
    CHECK(tell_plain(WS_HTTP_CHANNEL_BINDING, &none) == E_INVALIDARG && !wired, "http with an empty description");
    CHECK(tell_plain(WS_TCP_CHANNEL_BINDING, &none) == E_INVALIDARG && !wired, "net.tcp with an empty description");

    refused(E_INVALIDARG, "net.tcp with SSPI", WS_TCP_CHANNEL_BINDING, &sspi.binding, NULL, NULL, 0);
    refused(E_INVALIDARG, "net.tcp with SSPI and a user", WS_TCP_CHANNEL_BINDING, &sspi_user.binding, NULL, &encrypt, 1);
    refused(E_INVALIDARG, "net.tcp with SSPI, signed", WS_TCP_CHANNEL_BINDING, &sspi_user.binding, NULL, &only_sign, 1);
    refused(BAD_URL, "http with SSL", WS_HTTP_CHANNEL_BINDING, &ssl.binding, NULL, NULL, 0);
    refused(E_INVALIDARG, "http with a protection level alone", WS_HTTP_CHANNEL_BINDING, NULL, NULL, &encrypt, 1);
    refused(E_INVALIDARG, "net.tcp with a protection level alone", WS_TCP_CHANNEL_BINDING, NULL, NULL, &only_sign, 1);
    refused(E_INVALIDARG, "net.tcp with SSL", WS_TCP_CHANNEL_BINDING, &ssl.binding, NULL, NULL, 0);
    refused(E_INVALIDARG, "http with SSPI", WS_HTTP_CHANNEL_BINDING, &sspi.binding, NULL, NULL, 0);
    for (ULONG t = USERNAME_BINDING; t <= PIPE_BINDING; t++) {
        MESSAGE_BINDING m = { { t, NULL, 0 }, 1 /* WS_SUPPORTING_MESSAGE_SECURITY_USAGE */, t == USERNAME_BINDING ? (void *)&user : NULL, NULL, NULL };
        char what[64];
        sprintf(what, "http with message binding %lu", t);
        refused(t == PIPE_BINDING || t == USERNAME_BINDING ? E_INVALIDARG : NOT_SUPPORTED, what, WS_HTTP_CHANNEL_BINDING, &m.binding, NULL, NULL, 0);
        sprintf(what, "net.tcp with message binding %lu", t);
        refused(E_INVALIDARG, what, WS_TCP_CHANNEL_BINDING, &m.binding, NULL, NULL, 0);
    }
    WS_SECURITY_PROPERTY unknown = { 99, &level, sizeof level };
    refused(E_INVALIDARG, "an unknown security property", WS_HTTP_CHANNEL_BINDING, NULL, NULL, &unknown, 1);
    TRANSPORT_BINDING auth = { { HEADER_BINDING, NULL, 0 }, &win };
    refused(BAD_URL, "http with SSL and header authentication", WS_HTTP_CHANNEL_BINDING, &ssl.binding, &auth.binding, NULL, 0);
    refused(E_INVALIDARG, "the same binding twice", WS_HTTP_CHANNEL_BINDING, &auth.binding, &auth.binding, &unprotected, 1);
    refused(E_INVALIDARG, "header authentication, nothing said about protection", WS_HTTP_CHANNEL_BINDING, &auth.binding, NULL, NULL, 0);
    refused(E_INVALIDARG, "binding type 0", WS_HTTP_CHANNEL_BINDING, &(TRANSPORT_BINDING){ { 0, NULL, 0 }, NULL }.binding, NULL, NULL, 0);
    refused(E_INVALIDARG, "header authentication and a protection level", WS_HTTP_CHANNEL_BINDING, &auth.binding, NULL, &encrypt, 1);
    refused(E_INVALIDARG, "an unknown binding", WS_HTTP_CHANNEL_BINDING, &(TRANSPORT_BINDING){ { 77, NULL, 0 }, NULL }.binding, NULL, NULL, 0);
}

/* what the SSL binding's properties may say */
static void values(void)
{
    static const struct { ULONG id, v; HRESULT hr; } t[] = {
        { WS_SECURITY_BINDING_PROPERTY_CERT_FAILURES_TO_IGNORE, 31, S_OK }, { WS_SECURITY_BINDING_PROPERTY_CERT_FAILURES_TO_IGNORE, 32, E_INVALIDARG },
        { WS_SECURITY_BINDING_PROPERTY_DISALLOWED_SECURE_PROTOCOLS, 31, S_OK }, { WS_SECURITY_BINDING_PROPERTY_DISALLOWED_SECURE_PROTOCOLS, 64, S_OK },
        { WS_SECURITY_BINDING_PROPERTY_DISALLOWED_SECURE_PROTOCOLS, 0xFFFFFFFF, S_OK },
        { WS_SECURITY_BINDING_PROPERTY_REQUIRE_SSL_CLIENT_CERT, FALSE, E_INVALIDARG }, { WS_SECURITY_BINDING_PROPERTY_REQUIRE_SSL_CLIENT_CERT, TRUE, E_INVALIDARG },
        { WS_SECURITY_BINDING_PROPERTY_CERTIFICATE_VALIDATION_CALLBACK_CONTEXT, 0, E_INVALIDARG }, { 99, 0, E_INVALIDARG },
        { 0, 0, E_INVALIDARG }, { 24, 0, E_INVALIDARG }, { WS_SECURITY_BINDING_PROPERTY_HTTP_HEADER_AUTH_SCHEME, 2, E_INVALIDARG } };
    for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
        WS_SECURITY_BINDING_PROPERTY pr = { t[i].id, (void *)&t[i].v, sizeof(ULONG) };
        TRANSPORT_BINDING ssl = { { SSL_BINDING, &pr, 1 }, NULL };
        WS_SECURITY_BINDING *list[1] = { &ssl.binding };
        WS_SECURITY_DESCRIPTION sd = { list, 1, NULL, 0 };
        WS_CHANNEL *ch = NULL;
        HRESULT hr = WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, 0, &sd, &ch, NULL);
        CHECK(hr == (t[i].hr == NOT_SUPPORTED ? S_OK : t[i].hr), "SSL with property %lu = %#lx: %#lx", t[i].id, t[i].v, (unsigned long)hr);
        if (ch) CHECK((hr = open_url(ch, "https", "127.0.0.1", plain_port, "/")) == t[i].hr, "SSL with property %lu = %#lx opens: %#lx", t[i].id, t[i].v, (unsigned long)hr);
        if (ch) WsFreeChannel(ch);
    }
}

/* a channel that was closed and reset still has its security */
static void reopened(void)
{
    TRANSPORT_BINDING ssl = { { SSL_BINDING, NULL, 0 }, NULL };
    WS_SECURITY_BINDING *list[1] = { &ssl.binding };
    WS_SECURITY_DESCRIPTION sd = { list, 1, NULL, 0 };
    WS_CHANNEL *ch = NULL;
    HRESULT hr = WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, 0, &sd, &ch, NULL);
    CHECK(hr == S_OK, "WsCreateChannel with SSL %#lx", (unsigned long)hr);
    if (!ch) return;
    for (int i = 0; i < 2; i++) {
        CHECK((hr = open_url(ch, "http", "127.0.0.1", plain_port, "/")) == BAD_URL, "round %d, SSL at an http address: %#lx", i, (unsigned long)hr);
        CHECK((hr = open_url(ch, "https", "127.0.0.1", plain_port, "/")) == S_OK, "round %d, SSL at an https address: %#lx", i, (unsigned long)hr);
        CHECK(WsCloseChannel(ch, NULL, NULL) == S_OK && WsResetChannel(ch, NULL) == S_OK, "close and reset");
    }
    WsFreeChannel(ch);
}

/* header authentication protects no message: the client's channel works, and the server's 401 is an error */
static void header_authentication(void)
{
    enum { SCHEME = WS_SECURITY_BINDING_PROPERTY_HTTP_HEADER_AUTH_SCHEME, TARGET = WS_SECURITY_BINDING_PROPERTY_HTTP_HEADER_AUTH_TARGET };
    /* target: also this HTTP_HEADER_AUTH_TARGET (1 the service, 2 the proxy) */
    static const struct { ULONG id, v, size; BOOL no_user, no_level; HRESULT hr; ULONG target; } props[] = {
        { SCHEME, 2 /* BASIC */, 4, .hr = S_OK }, { 99, 0, 4, .hr = E_INVALIDARG }, { SCHEME, 2, 4, .no_user = TRUE, .hr = E_INVALIDARG },
        { SCHEME, 2, 4, .no_level = TRUE, .hr = E_INVALIDARG }, { SCHEME, 0, 4, .hr = E_INVALIDARG }, { SCHEME, 2 | 4, 4, .hr = S_OK },
        { SCHEME, 0xDEAD0000, 4, .hr = E_INVALIDARG }, { SCHEME, 2, 0, .hr = E_INVALIDARG }, { TARGET, 1 /* SERVICE */, 4, .hr = S_OK }, { TARGET, 4, 4, .hr = E_INVALIDARG },
        { 0, 0, 4, .hr = E_INVALIDARG }, { 24, 0, 4, .hr = E_INVALIDARG }, { WS_SECURITY_BINDING_PROPERTY_WINDOWS_INTEGRATED_AUTH_PACKAGE, 1, 4, .hr = E_INVALIDARG },
        { WS_SECURITY_BINDING_PROPERTY_ALLOWED_IMPERSONATION_LEVEL, 1, 4, .hr = E_INVALIDARG }, { WS_SECURITY_BINDING_PROPERTY_HTTP_HEADER_AUTH_BASIC_REALM, 1, 4, .hr = E_INVALIDARG },
        /* any of NONE 1, BASIC 2, DIGEST 4, NTLM 8, NEGOTIATE 16 together, PASSPORT 32 alone; a proxy gets one scheme and never NONE */
        { SCHEME, 1, 4, .hr = S_OK }, { SCHEME, 8 | 16, 4, .hr = S_OK }, { SCHEME, 1 | 8 | 16, 4, .hr = S_OK }, { SCHEME, 31, 4, .hr = S_OK }, { SCHEME, 32, 4, .hr = S_OK },
        { SCHEME, 32 | 2, 4, .hr = E_INVALIDARG }, { SCHEME, 64, 4, .hr = E_INVALIDARG }, { SCHEME, 2 | 4, 4, .hr = S_OK, .target = 1 },
        { TARGET, 2, 4, .hr = S_OK }, { SCHEME, 2, 4, .hr = S_OK, .target = 2 }, { SCHEME, 16, 4, .hr = S_OK, .target = 2 }, { SCHEME, 1, 4, .hr = E_INVALIDARG, .target = 2 },
        { SCHEME, 2 | 4, 4, .hr = E_INVALIDARG, .target = 2 }, { SCHEME, 1 | 2, 4, .hr = E_INVALIDARG, .target = 2 }, { SCHEME, 32, 4, .hr = E_INVALIDARG, .target = 2 } };
    for (unsigned i = 0; i < sizeof props / sizeof *props; i++) {
        WS_SECURITY_BINDING_PROPERTY pr[2] = { { props[i].id, props[i].size ? (void *)&props[i].v : NULL, props[i].size }, { TARGET, (void *)&props[i].target, sizeof(ULONG) } };
        TRANSPORT_BINDING auth = { { HEADER_BINDING, pr, props[i].target ? 2 : 1 }, props[i].no_user ? NULL : &some_user };
        WS_SECURITY_BINDING *list[1] = { &auth.binding };
        WS_SECURITY_DESCRIPTION sd = { list, 1, &unprotected, !props[i].no_level };
        const WS_MESSAGE_DESCRIPTION *d[1] = { &d_rep };
        WS_CHANNEL *ch = NULL;
        WS_MESSAGE *m = NULL;
        ULONG level = 0;
        int v = 0;
        HRESULT hr = WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, 0, &sd, &ch, NULL);
        CHECK(hr == props[i].hr, "header authentication, row %u, property %lu = %#lx, target %lu: %#lx", i, props[i].id, props[i].v, props[i].target, (unsigned long)hr);
        if (!ch) continue;
        CHECK(WsGetChannelProperty(ch, WS_CHANNEL_PROPERTY_PROTECTION_LEVEL, &level, sizeof level, NULL) == S_OK && level == LEVEL_NONE, "its protection level is %lu", level);
        wired = 0;
        CHECK((hr = open_url(ch, "http", "127.0.0.1", plain_port, "/401")) == S_OK && (hr = send_secret(ch)) == S_OK, "send with header authentication %#lx", (unsigned long)hr);
        WsCreateMessageForChannel(ch, NULL, 0, &m, NULL);
        hr = WsReceiveMessage(ch, m, d, 1, WS_RECEIVE_REQUIRED_MESSAGE, WS_READ_REQUIRED_VALUE, NULL, &v, sizeof v, NULL, NULL, NULL);
        CHECK(hr == (HRESULT)0x803D001C /* WS_E_SERVER_REQUIRES_BASIC_AUTH */, "the server's 401: %#lx", (unsigned long)hr);
        WsFreeMessage(m);
        WsCloseChannel(ch, NULL, NULL);
        WsFreeChannel(ch);
    }
}

/* one header authentication for the service and one for the proxy; the channel's settings that a client may give */
static void descriptions(void)
{
    ULONG proxy = 2, v = 1;
    WS_SECURITY_BINDING_PROPERTY to_proxy = { WS_SECURITY_BINDING_PROPERTY_HTTP_HEADER_AUTH_TARGET, &proxy, sizeof proxy };
    TRANSPORT_BINDING ssl = { { SSL_BINDING, NULL, 0 }, NULL }, service = { { HEADER_BINDING, NULL, 0 }, &some_user }, at_proxy = { { HEADER_BINDING, &to_proxy, 1 }, &some_user };
    WS_SECURITY_BINDING *s = &ssl.binding, *a = &service.binding, *p = &at_proxy.binding;
    WS_SECURITY_PROPERTY one = { 0, &v, sizeof v };
    const struct { WS_SECURITY_BINDING *list[3]; ULONG id, v; HRESULT hr; ULONG level; } t[] = {
        { { s, a, p }, 0, 0, S_OK, LEVEL_ENCRYPT }, { { s, p, a }, 0, 0, S_OK, LEVEL_ENCRYPT }, { { a, p }, 1, LEVEL_NONE, S_OK, LEVEL_NONE },
        { { s, p, p }, 0, 0, E_INVALIDARG }, { { s, a, a }, 0, 0, E_INVALIDARG }, { { p }, 0, 0, E_INVALIDARG },
        /* SSL has one level */
        { { s }, 1, LEVEL_NONE, E_INVALIDARG }, { { s }, 1, LEVEL_SIGN, E_INVALIDARG }, { { s }, 1, LEVEL_ENCRYPT, S_OK, LEVEL_ENCRYPT },
        { { s }, 1, 0, E_INVALIDARG }, { { s }, 1, 4, E_INVALIDARG }, { { s, a }, 1, LEVEL_NONE, E_INVALIDARG }, { { s, a }, 1, LEVEL_ENCRYPT, S_OK, LEVEL_ENCRYPT },
        /* the level is a client's only security property (sweep242, q1440.prop.SSL.security_property_*) */
        { { s }, 2, 1, E_INVALIDARG }, { { s }, 3, 1, E_INVALIDARG }, { { s }, 4, 1, E_INVALIDARG }, { { s }, 5, 1, E_INVALIDARG }, { { s }, 6, 1, E_INVALIDARG },
        { { s }, 7 /* TIMESTAMP_USAGE */, 1, E_INVALIDARG }, { { s }, 8, 1, E_INVALIDARG }, { { s }, 9 /* SECURITY_HEADER_VERSION */, 1, E_INVALIDARG },
        /* extended protection is a server's */
        { { s, a }, 10, 1, E_INVALIDARG }, { { s, a }, 11, 1, E_INVALIDARG }, { { s, a }, 12, 1, E_INVALIDARG }, { { s }, 13, 1, E_INVALIDARG } };
    for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
        WS_SECURITY_DESCRIPTION sd = { (WS_SECURITY_BINDING **)t[i].list, 1 + (t[i].list[1] != NULL) + (t[i].list[2] != NULL), &one, t[i].id != 0 };
        WS_CHANNEL *ch = NULL;
        ULONG level = 0;
        one.id = t[i].id;
        v = t[i].v;
        HRESULT hr = WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, 0, &sd, &ch, NULL);
        if (ch) WsGetChannelProperty(ch, WS_CHANNEL_PROPERTY_PROTECTION_LEVEL, &level, sizeof level, NULL);
        CHECK(hr == t[i].hr && level == t[i].level, "description %u: %#lx, protection level %lu", i, (unsigned long)hr, level);
        if (ch) WsFreeChannel(ch);
    }
}

/* what Windows says to each description, sweep230: of WsCreateChannel, or then of WsOpenChannel; and which ones a service proxy
 * refuses at once. The rest WsCall refuses for http: before it Windows has made no channel */
static void recorded(void)
{
    enum { U = 0x100, SSL = SSL_BINDING, SSPI = SSPI_BINDING, HEAD = HEADER_BINDING | U, NAME = USERNAME_BINDING | U };
    enum { E = 1, B };   /* E_INVALIDARG of WsCreateChannel, WS_E_INVALID_ENDPOINT_URL of WsOpenChannel */
    static const struct { const char *what; ULONG b1, b2, level_id, level, id, v; BOOL at_once; char http, https, tcp; } t[] = {
        { "empty", .at_once = TRUE, .http = E, .https = E, .tcp = E },
        { "SSPI", SSPI, .http = E, .https = E, .tcp = E }, { "SSPI, level 1", SSPI, 0, 1, 1, .http = E, .https = E, .tcp = E },
        { "SSPI, level 2", SSPI, 0, 1, 2, .http = E, .https = E, .tcp = E }, { "SSPI, level 3", SSPI, 0, 1, 3, .http = E, .https = E, .tcp = E },
        { "SSPI, a user", SSPI | U, .http = E, .https = E }, { "NAMEDPIPE_SSPI", PIPE_BINDING, .at_once = TRUE, .http = E, .https = E, .tcp = E },
        { "level 1 alone", 0, 0, 1, 1, .at_once = TRUE, .http = E, .https = E, .tcp = E }, { "level 2 alone", 0, 0, 1, 2, .at_once = TRUE, .http = E, .https = E, .tcp = E },
        { "level 3 alone", 0, 0, 1, 3, .at_once = TRUE, .http = E, .https = E, .tcp = E }, { "security property 0", 0, 0, 0, 1, .at_once = TRUE, .http = E, .https = E, .tcp = E },
        { "security property 13", 0, 0, 13, 1, .at_once = TRUE, .http = E, .https = E, .tcp = E }, { "security property 99", 0, 0, 99, 1, .at_once = TRUE, .http = E, .https = E, .tcp = E },
        { "USERNAME", NAME, .http = E, .https = E, .tcp = E }, { "HEADER_AUTH", HEAD, .http = E, .https = E, .tcp = E }, { "SSL", SSL, .http = B, .tcp = E },
        { "type 0", 0x200, .at_once = TRUE, .http = E, .https = E, .tcp = E }, { "type 10", 10, .at_once = TRUE, .http = E, .https = E, .tcp = E },
        { "HEADER_AUTH, Basic", HEAD, 0, 0, 0, 6, 2, .http = E, .https = E, .tcp = E }, { "SSL, level 1", SSL, 0, 1, 1, .http = E, .https = E, .tcp = E },
        { "SSL, level 2", SSL, 0, 1, 2, .http = E, .https = E, .tcp = E }, { "SSL, level 3", SSL, 0, 1, 3, .http = B, .tcp = E }, { "SSL, property 2", SSL, 0, 0, 0, 2, 1, .http = E, .https = E, .tcp = E },
        { "SSL, property 24", SSL, 0, 0, 0, 24, 1, .at_once = TRUE, .http = E, .https = E, .tcp = E }, { "SSL, property 99", SSL, 0, 0, 0, 99, 1, .at_once = TRUE, .http = E, .https = E, .tcp = E },
        { "SSL, ignore 32", SSL, 0, 0, 0, 20, 32, .http = E, .https = E, .tcp = E }, { "SSL, ignore all bits", SSL, 0, 0, 0, 20, 0xFFFFFFFF, .http = E, .https = E, .tcp = E },
        { "SSL, ignore 31", SSL, 0, 0, 0, 20, 31, .http = B, .tcp = E }, { "SSL, disallow 31", SSL, 0, 0, 0, 22, 31, .http = B, .tcp = E }, { "SSL, disallow 32", SSL, 0, 0, 0, 22, 32, .http = B, .tcp = E },
        { "SSL, disallow 64", SSL, 0, 0, 0, 22, 64, .http = B, .tcp = E }, { "SSL, disallow all bits", SSL, 0, 0, 0, 22, 0xFFFFFFFF, .http = B, .tcp = E },
        { "SSL twice", SSL, SSL, .http = E, .https = E, .tcp = E }, { "HEADER_AUTH twice", HEAD, HEAD, .http = E, .https = E, .tcp = E }, { "SSL and HEADER_AUTH", SSL, HEAD, .http = B, .tcp = E },
        { "SSL and HEADER_AUTH, level 3", SSL, HEAD, 1, 3, .http = B, .tcp = E }, { "HEADER_AUTH, level 1", HEAD, 0, 1, 1, .https = B, .tcp = E },
        { "HEADER_AUTH, level 2", HEAD, 0, 1, 2, .http = E, .https = E, .tcp = E }, { "HEADER_AUTH, level 3", HEAD, 0, 1, 3, .http = E, .https = E, .tcp = E },
        { "HEADER_AUTH, no credential", HEADER_BINDING, .http = E, .https = E, .tcp = E }, { "HEADER_AUTH, property 2", HEAD, 0, 0, 0, 2, 1, .http = E, .https = E, .tcp = E },
        { "HEADER_AUTH, property 5", HEAD, 0, 0, 0, 5, 3, .http = E, .https = E, .tcp = E }, { "SSL and USERNAME", SSL, NAME, .http = B, .https = 'T' /* works on Windows */, .tcp = E },
        { "none" /* (last: no description at all) */, .https = B } };
    static const char *const schemes[] = { "http", "https", "net.tcp" };
    wired = 0;
    for (unsigned i = 0; i < sizeof t / sizeof *t; i++) for (int at = 0; at < 3; at++) {
        WS_SECURITY_BINDING_PROPERTY pr = { t[i].id, (void *)&t[i].v, sizeof(ULONG) };
        WS_SECURITY_PROPERTY lv = { t[i].level_id, (void *)&t[i].level, sizeof(ULONG) };
        USER_CREDENTIAL user = { 1, WS_STRING_VALUE(L"user"), WS_STRING_VALUE(L"hunter2") };
        TRANSPORT_BINDING b[2] = { { { t[i].b1 & 0xFF, &pr, t[i].id != 0 }, t[i].b1 & U ? &some_user : NULL }, { { t[i].b2 & 0xFF, NULL, 0 }, t[i].b2 & U ? &some_user : NULL } };
        MESSAGE_BINDING m = { { USERNAME_BINDING, NULL, 0 }, 1, &user, NULL, NULL };
        WS_SECURITY_BINDING *list[2] = { t[i].b1 == NAME ? &m.binding : &b[0].binding, t[i].b2 == NAME ? &m.binding : &b[1].binding };
        WS_SECURITY_DESCRIPTION sd = { list, (t[i].b1 != 0) + (t[i].b2 != 0), &lv, t[i].level != 0 }, *psd = i + 1 < sizeof t / sizeof *t ? &sd : NULL;
        WS_CHANNEL_BINDING cb = at == 2 ? WS_TCP_CHANNEL_BINDING : WS_HTTP_CHANNEL_BINDING;
        const char want = at == 0 ? t[i].http : at == 1 ? t[i].https : t[i].tcp;
        const BOOL sspi_user = at == 2 && t[i].b1 == (SSPI | U);
        const HRESULT create = want == E ? E_INVALIDARG : S_OK, open = sspi_user ? E_INVALIDARG : want == B ? BAD_URL : want == 'T' ? NOT_SUPPORTED : S_OK;
        WS_CHANNEL *ch = NULL;
        WS_SERVICE_PROXY *px = NULL;
        ULONG level = 0;
        HRESULT hr = WsCreateChannel(type_of(cb), cb, NULL, 0, psd, &ch, NULL);
        CHECK(hr == create, "%s, %s: WsCreateChannel %#lx", schemes[at], t[i].what, (unsigned long)hr);
        if (ch) {
            CHECK(WsGetChannelProperty(ch, WS_CHANNEL_PROPERTY_PROTECTION_LEVEL, &level, sizeof level, NULL) == S_OK && level == (t[i].b1 == SSL || sspi_user ? LEVEL_ENCRYPT : LEVEL_NONE),
                  "%s, %s: protection level %lu", schemes[at], t[i].what, level);
            hr = open_url(ch, schemes[at], "127.0.0.1", plain_port, "/");
            CHECK(hr == open, "%s, %s: WsOpenChannel %#lx", schemes[at], t[i].what, (unsigned long)hr);
            WsCloseChannel(ch, NULL, NULL);
            WsFreeChannel(ch);
        }
        const BOOL later = at < 2 && !t[i].at_once;   /* WsCall is the first to refuse */
        hr = WsCreateServiceProxy(type_of(cb), cb, psd, NULL, 0, NULL, 0, &px, NULL);
        CHECK(hr == (later ? S_OK : create), "%s, %s: WsCreateServiceProxy %#lx", schemes[at], t[i].what, (unsigned long)hr);
        if (!px) continue;
        WCHAR url[64];
        int n = swprintf(url, 64, L"%hs://127.0.0.1:%u/", schemes[at], plain_port);
        WS_ENDPOINT_ADDRESS ep = { { (ULONG)n, url }, NULL, NULL, NULL };
        INT32 got = 0;
        hr = WsOpenServiceProxy(px, &ep, NULL, NULL);
        CHECK(hr == (want == 'T' || !later ? open : S_OK), "%s, %s: WsOpenServiceProxy %#lx", schemes[at], t[i].what, (unsigned long)hr);
        if (later && (want == E || want == B)) CHECK((hr = call_secret(px, &got)) == (want == E ? create : open), "%s, %s: WsCall %#lx", schemes[at], t[i].what, (unsigned long)hr);
        WsCloseServiceProxy(px, NULL, NULL);
        WsFreeServiceProxy(px);
    }
    CHECK(!on_wire(SECRET) && !on_wire("hunter2"), "something went out in clear text");

    /* an address with an identity: SSPI now runs the MC-NMF Negotiate upgrade and fails against a non-SSPI server */
    TRANSPORT_BINDING sspi = { { SSPI_BINDING, NULL, 0 }, &some_user };
    WS_SECURITY_BINDING *list[1] = { &sspi.binding };
    WS_SECURITY_DESCRIPTION sd = { list, 1, NULL, 0 };
    WS_CHANNEL *ch = NULL;
    WCHAR url[64];
    ULONG to_ms = 500;
    WS_CHANNEL_PROPERTY cto = { WS_CHANNEL_PROPERTY_CONNECT_TIMEOUT, &to_ms, sizeof to_ms };
    struct { WS_ENDPOINT_IDENTITY identity; WS_STRING spn; } spn = { { WS_SPN_ENDPOINT_IDENTITY_TYPE }, WS_STRING_VALUE(L"host/server") };
    WS_ENDPOINT_ADDRESS ep = { { (ULONG)swprintf(url, 64, L"net.tcp://127.0.0.1:%u/", plain_port), url }, NULL, NULL, &spn.identity };
    HRESULT hr = WsCreateChannel(WS_CHANNEL_TYPE_DUPLEX_SESSION, WS_TCP_CHANNEL_BINDING, &cto, 1, &sd, &ch, NULL);
    if (hr == S_OK) hr = WsOpenChannel(ch, &ep, NULL, NULL);
    CHECK(ch && FAILED(hr) && hr != NOT_SUPPORTED, "SSPI to a non-SSPI server with an SPN: %#lx", (unsigned long)hr);
    if (ch) WsFreeChannel(ch);
}

/* the sizes of the templates and descriptions that wsutil writes, in pointers: Windows takes no others (2601 pairs tried) */
static const BYTE templ_size[] = { 2, 7, 7, 10, 12, 10, 2, 7, 12, 10, 16, 14, 16, 14 }, policy_size[] = { 2, 6, 6, 8, 9, 9, 2, 6, 9, 9, 14, 14, 14, 14 };
static BOOL is_tcp(int type) { return type >= WS_TCP_BINDING_TEMPLATE_TYPE && type != 10 && type != 11; }

/* { channel, security, { properties, credential }... } */
static void templates(void)
{
    struct part { void *properties; ULONG count; void *credential[3]; };
    struct { WS_CHANNEL_PROPERTIES channel; WS_SECURITY_PROPERTIES security; struct part b[3]; } t, d;
    WS_SERVICE_PROXY *px;
    for (int type = 0; type < 15; type++) for (int with_user = 0; with_user < 2; with_user++) {
        memset(&t, 0, sizeof t);
        memset(&d, 0, sizeof d);
        px = NULL;
        const WS_CHANNEL_TYPE ct = is_tcp(type) ? WS_CHANNEL_TYPE_DUPLEX_SESSION : WS_CHANNEL_TYPE_REQUEST;
        struct { WS_SECURITY_BINDING_PROPERTIES p; void *credential; } *b = (void *)t.b;
        if (with_user) {
            if (type == 2 || type == 7) b[0].credential = &some_user;
            if (type == 3) b[1].credential = &some_user;
            if (type == 2) t.security = (WS_SECURITY_PROPERTIES){ &unprotected, 1 };
        }
        const ULONG sz = type < 14 ? templ_size[type] * sizeof(void *) : 16, dsz = type < 14 ? policy_size[type] * sizeof(void *) : 16;
        if (!with_user) for (int k = 0; k < 6; k++) {
            static const int off[][2] = { { 4, 0 }, { -4, 0 }, { 0, 4 }, { 0, -4 }, { 4, 4 }, { 0, 0 } };
            HRESULT hr = WsCreateServiceProxyFromTemplate(ct, NULL, 0, type, &t, k == 5 ? 0 : sz + off[k][0], &d, k == 5 ? 0 : dsz + off[k][1], &px, NULL);
            CHECK(hr == E_INVALIDARG && !px, "template %d with sizes %+d %+d, row %d: %#lx", type, off[k][0], off[k][1], k, (unsigned long)hr);
        }
        HRESULT hr = WsCreateServiceProxyFromTemplate(ct, NULL, 0, type, &t, sz, &d, dsz, &px, NULL);
        if (hr == S_OK) {
            WCHAR url[64];
            int n = swprintf(url, 64, L"%hs://127.0.0.1:%u/", is_tcp(type) ? "net.tcp" : "http", plain_port);
            WS_ENDPOINT_ADDRESS ep = { { (ULONG)n, url }, NULL, NULL, NULL };
            hr = WsOpenServiceProxy(px, &ep, NULL, NULL);
        }
        INT32 got = 0;
        const BOOL plain = type == 0 || type == 6 || (type == 2 && with_user);
        if (hr == S_OK && !plain) hr = call_secret(px, &got);
        /* (what has a binding for messages is refused at once, Windows would take it with a credential) */
        CHECK(hr == (plain ? S_OK : type == 1 || (type == 3 && with_user) ? BAD_URL : type == 2 || type == 3 || type == 7 || type == 14 ? E_INVALIDARG : NOT_SUPPORTED),
              "template %d, credentials %d, to a server without protection: %#lx", type, with_user, (unsigned long)hr);
        if (px) { WsCloseServiceProxy(px, NULL, NULL); WsFreeServiceProxy(px); }
    }
}

/* one message to the TLS server with the binding's properties; S_OK: it arrived whole and was answered */
static BOOL with_auth;   /* header authentication beside SSL: Basic or Negotiate */
static HRESULT tell_tls(int port, const char *host, WS_SECURITY_BINDING_PROPERTY *pr, ULONG npr, ULONG *level)
{
    ULONG schemes = 2 | 16;
    WS_SECURITY_BINDING_PROPERTY scheme = { WS_SECURITY_BINDING_PROPERTY_HTTP_HEADER_AUTH_SCHEME, &schemes, sizeof schemes };
    TRANSPORT_BINDING ssl = { { SSL_BINDING, pr, npr }, NULL }, auth = { { HEADER_BINDING, &scheme, 1 }, &some_user };
    WS_SECURITY_BINDING *list[2] = { &ssl.binding, &auth.binding };
    WS_SECURITY_DESCRIPTION sd = { list, with_auth ? 2 : 1, NULL, 0 };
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
    CHECK(hr == S_OK, "WsOpenChannel with SSL %#lx", (unsigned long)hr);   /* (it connects in WsSendMessage) */
    if (hr == S_OK) hr = send_secret(ch);
    if (hr == S_OK) hr = WsCreateMessageForChannel(ch, NULL, 0, &m, NULL);
    if (hr == S_OK) hr = WsReceiveMessage(ch, m, d, 1, WS_RECEIVE_REQUIRED_MESSAGE, WS_READ_REQUIRED_VALUE, NULL, &v, sizeof v, NULL, NULL, NULL);
    CHECK(hr != S_OK || v == 1, "%d messages arrived whole", v);
    if (hr == S_OK) {   /* the answer came encrypted; the emptied message says nothing about it any more */
        ULONG of_message[2] = { 0 };
        WsGetMessageProperty(m, WS_MESSAGE_PROPERTY_PROTECTION_LEVEL, &of_message[0], sizeof(ULONG), NULL);
        WsResetMessage(m, NULL);
        WsGetMessageProperty(m, WS_MESSAGE_PROPERTY_PROTECTION_LEVEL, &of_message[1], sizeof(ULONG), NULL);
        CHECK(of_message[0] == LEVEL_ENCRYPT && of_message[1] == LEVEL_NONE, "protection levels of the answer: %lu, then %lu", of_message[0], of_message[1]);
    }
    if (m) WsFreeMessage(m);
    WsCloseChannel(ch, NULL, NULL);
    WsFreeChannel(ch);
    return hr;
}
/* one call through a proxy from the templates for SSL (1) and SSL with header authentication (3) */
static HRESULT call_tls(int type, int port, WS_SECURITY_BINDING_PROPERTY *pr, BOOL in_policy)
{
    struct { WS_CHANNEL_PROPERTIES channel; WS_SECURITY_PROPERTIES security; struct { WS_SECURITY_BINDING_PROPERTIES p; void *credential; } b[2]; } t = { 0 };
    struct { WS_CHANNEL_PROPERTIES channel; WS_SECURITY_PROPERTIES security; WS_SECURITY_BINDING_PROPERTIES b[2]; } d = { 0 };
    if (type == 3) t.b[1].credential = &some_user;
    if (pr && in_policy) { d.b[0].properties = pr; d.b[0].propertyCount = 1; }
    if (pr && !in_policy) { t.b[0].p.properties = pr; t.b[0].p.propertyCount = 1; }
    WS_SERVICE_PROXY *px = NULL;
    HRESULT hr = WsCreateServiceProxyFromTemplate(WS_CHANNEL_TYPE_REQUEST, NULL, 0, type, &t, type == 1 ? offsetof(__typeof__(t), b[1]) : sizeof t,
                                                  &d, type == 1 ? offsetof(__typeof__(d), b[1]) : sizeof d, &px, NULL);
    CHECK(hr == S_OK, "a proxy from template %d: %#lx", type, (unsigned long)hr);
    if (hr != S_OK) return hr;
    WCHAR url[64];
    int n = swprintf(url, 64, L"https://127.0.0.1:%d/duplex/1/0", port);
    WS_ENDPOINT_ADDRESS ep = { { (ULONG)n, url }, NULL, NULL, NULL };
    CHECK((hr = WsOpenServiceProxy(px, &ep, NULL, NULL)) == S_OK, "open the proxy of template %d: %#lx", type, (unsigned long)hr);
    INT32 got = -1;
    hr = call_secret(px, &got);
    CHECK(hr != S_OK || got == 1, "template %d: %d messages arrived whole", type, got);
    WsCloseServiceProxy(px, NULL, NULL);
    WsFreeServiceProxy(px);
    return hr;
}

static void tls(int p13, int p12, const char *pem_file)
{
    ULONG v = 0, level = 0;
    WS_SECURITY_BINDING_PROPERTY ignore = { WS_SECURITY_BINDING_PROPERTY_CERT_FAILURES_TO_IGNORE, &v, sizeof v };
    WS_SECURITY_BINDING_PROPERTY off = { WS_SECURITY_BINDING_PROPERTY_DISALLOWED_SECURE_PROTOCOLS, &v, sizeof v };
    HRESULT hr;
    CHECK((hr = tell_tls(p13, "127.0.0.1", NULL, 0, &level)) == UNKNOWN_ROOT && level == LEVEL_ENCRYPT, "unknown root: %#lx, level %lu", (unsigned long)hr, level);
    v = CERT_UNKNOWN_ROOT;
    CHECK((hr = tell_tls(p13, "127.0.0.1", &ignore, 1, NULL)) == S_OK, "unknown root, ignored: %#lx", (unsigned long)hr);
    CHECK((hr = tell_tls(p13, "localhost", &ignore, 1, NULL)) == WRONG_NAME, "unknown root, ignored, but a wrong name: %#lx", (unsigned long)hr);
    v = CERT_UNKNOWN_ROOT | CERT_WRONG_NAME;
    CHECK((hr = tell_tls(p13, "localhost", &ignore, 1, NULL)) == S_OK, "unknown root and wrong name, both ignored: %#lx", (unsigned long)hr);
    for (int type = 1; type <= 3; type += 2) {
        v = CERT_UNKNOWN_ROOT;
        CHECK((hr = call_tls(type, p13, NULL, FALSE)) == UNKNOWN_ROOT, "template %d, unknown root: %#lx", type, (unsigned long)hr);
        CHECK((hr = call_tls(type, p13, &ignore, FALSE)) == S_OK, "template %d, unknown root, ignored: %#lx", type, (unsigned long)hr);
        CHECK((hr = call_tls(type, p13, &ignore, TRUE)) == S_OK, "template %d, unknown root, ignored in the policy: %#lx", type, (unsigned long)hr);
    }
    with_auth = TRUE;
    CHECK((hr = tell_tls(p13, "127.0.0.1", NULL, 0, NULL)) == UNKNOWN_ROOT, "SSL and header authentication, unknown root: %#lx", (unsigned long)hr);
    CHECK((hr = tell_tls(p13, "127.0.0.1", &ignore, 1, &level)) == S_OK && level == LEVEL_ENCRYPT, "SSL and header authentication: %#lx, level %lu", (unsigned long)hr, level);
    with_auth = FALSE;
    v = CERT_WRONG_NAME | CERT_WRONG_DATE;
    CHECK((hr = tell_tls(p13, "127.0.0.1", &ignore, 1, NULL)) == UNKNOWN_ROOT, "unknown root, others ignored: %#lx", (unsigned long)hr);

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
    CHECK((hr = tell_tls(p13, "localhost", NULL, 0, NULL)) == WRONG_NAME, "trusted, wrong name: %#lx", (unsigned long)hr);
    v = NO_TLS_1_2;
    CHECK((hr = tell_tls(p12, "127.0.0.1", &off, 1, NULL)) == UNVERIFIED, "TLS 1.2 although it is not allowed: %#lx", (unsigned long)hr);
    CHECK((hr = tell_tls(p13, "127.0.0.1", &off, 1, NULL)) == S_OK, "TLS 1.3 without TLS 1.2: %#lx", (unsigned long)hr);
    for (int i = 0; i < 2; i++) {   /* with every version disallowed Windows connects as if none were */
        v = i ? 0xFFFFFFFF : 31;
        CHECK((hr = tell_tls(p12, "127.0.0.1", &off, 1, NULL)) == S_OK, "TLS 1.2, %#lx not allowed: %#lx", v, (unsigned long)hr);
    }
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
    int port = free_port();
    HRESULT hr = WsCreateListener(WS_CHANNEL_TYPE_DUPLEX_SESSION, WS_TCP_CHANNEL_BINDING, NULL, 0, sd, &l, NULL);
    if (hr != S_OK) return hr;
    WS_STRING u = url_of(text, "net.tcp", port);
    if ((hr = WsOpenListener(l, &u, NULL, NULL)) != S_OK) { WsFreeListener(l); return hr; }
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
/* sweep231: of WsCreateListener or WsCreateServiceHost, or then of WsOpenListener or WsOpenServiceHost */
static struct { HRESULT (WINAPI *create)(void **, USHORT, const void *, ULONG, void **, WS_ERROR *), (WINAPI *open)(void *, const void *, WS_ERROR *),
                        (WINAPI *close)(void *, const void *, WS_ERROR *); void (WINAPI *release)(void *); } host;
static void listeners(void)
{
    HRESULT hr = serves_plain(NULL);
    CHECK(hr == S_OK, "a listener without security: %#lx", (unsigned long)hr);

    enum { NONE, SSL, SSPI, HEAD, NAME, SSL_HEAD, SSL_NAME, LEVEL, PIPE, SSPI_LEVEL, EMPTY };
    static const char *const names[] = { "NULL", "SSL", "SSPI", "HEADER_AUTH", "USERNAME", "SSL and HEADER_AUTH", "SSL and USERNAME", "level 3 alone", "NAMEDPIPE_SSPI", "SSPI, level 3", "empty" };
    static const struct { const char *scheme; WS_CHANNEL_BINDING cb; int d; HRESULT create, open; } t[] = {
        { "http", WS_HTTP_CHANNEL_BINDING, NONE, S_OK, S_OK }, { "https", WS_HTTP_CHANNEL_BINDING, NONE, S_OK, E_INVALIDARG }, { "http", WS_HTTP_CHANNEL_BINDING, SSL, S_OK, E_INVALIDARG },
        { "https", WS_HTTP_CHANNEL_BINDING, SSL, S_OK, NOT_SUPPORTED /* works on Windows */ }, { "http", WS_HTTP_CHANNEL_BINDING, HEAD, E_INVALIDARG }, { "https", WS_HTTP_CHANNEL_BINDING, HEAD, E_INVALIDARG },
        { "https", WS_HTTP_CHANNEL_BINDING, SSL_HEAD, E_INVALIDARG }, { "http", WS_HTTP_CHANNEL_BINDING, NAME, E_INVALIDARG }, { "https", WS_HTTP_CHANNEL_BINDING, SSL_NAME, E_INVALIDARG },
        { "http", WS_HTTP_CHANNEL_BINDING, LEVEL, E_INVALIDARG }, { "http", WS_HTTP_CHANNEL_BINDING, SSPI, E_INVALIDARG }, { "net.tcp", WS_TCP_CHANNEL_BINDING, NONE, S_OK, S_OK },
        { "net.tcp", WS_TCP_CHANNEL_BINDING, SSPI, S_OK, S_OK }, { "net.tcp", WS_TCP_CHANNEL_BINDING, SSPI_LEVEL, S_OK, S_OK },
        { "net.tcp", WS_TCP_CHANNEL_BINDING, LEVEL, E_INVALIDARG }, { "net.tcp", WS_TCP_CHANNEL_BINDING, SSL, E_INVALIDARG }, { "net.tcp", WS_TCP_CHANNEL_BINDING, PIPE, E_INVALIDARG },
        { "http", WS_TCP_CHANNEL_BINDING, NONE, S_OK, BAD_URL }, { "net.tcp", WS_HTTP_CHANNEL_BINDING, NONE, S_OK, E_INVALIDARG }, { "net.pipe", WS_TCP_CHANNEL_BINDING, NONE, S_OK, BAD_URL },
        { "http", WS_HTTP_CHANNEL_BINDING, EMPTY, E_INVALIDARG } /* (inferred: the client's) */ };
    for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
        ULONG three = LEVEL_ENCRYPT;
        const int d = t[i].d;
        WS_SECURITY_PROPERTY lv = { WS_SECURITY_PROPERTY_TRANSPORT_PROTECTION_LEVEL, &three, sizeof three };
        USER_CREDENTIAL user = { 1, WS_STRING_VALUE(L"user"), WS_STRING_VALUE(L"hunter2") };
        MESSAGE_BINDING name = { { USERNAME_BINDING, NULL, 0 }, 1, &user, NULL, NULL };
        TRANSPORT_BINDING one = { { d == SSL || d == SSL_HEAD || d == SSL_NAME ? SSL_BINDING : d == HEAD ? HEADER_BINDING : d == PIPE ? PIPE_BINDING : SSPI_BINDING, NULL, 0 }, d == HEAD ? &some_user : NULL };
        TRANSPORT_BINDING head = { { HEADER_BINDING, NULL, 0 }, &some_user };
        WS_SECURITY_BINDING *list[2] = { d == NAME ? &name.binding : &one.binding, d == SSL_NAME ? &name.binding : &head.binding };
        WS_SECURITY_DESCRIPTION sd = { list, d == LEVEL || d == EMPTY ? 0 : d == SSL_HEAD || d == SSL_NAME ? 2 : 1, &lv, d == LEVEL || d == SSPI_LEVEL };
        const WS_CHANNEL_TYPE ct = t[i].cb == WS_HTTP_CHANNEL_BINDING ? WS_CHANNEL_TYPE_REPLY : WS_CHANNEL_TYPE_DUPLEX_SESSION;
        WCHAR text[64];
        WS_LISTENER *l = NULL;
        hr = WsCreateListener(ct, t[i].cb, NULL, 0, d ? &sd : NULL, &l, NULL);
        CHECK(hr == t[i].create, "a listener with %s at %s: WsCreateListener %#lx", names[d], t[i].scheme, (unsigned long)hr);
        if (l) {
            WS_STRING u = url_of(text, t[i].scheme, free_port());
            CHECK((hr = WsOpenListener(l, &u, NULL, NULL)) == t[i].open, "a listener with %s at %s: WsOpenListener %#lx", names[d], t[i].scheme, (unsigned long)hr);
            if (hr == S_OK) WsCloseListener(l, NULL, NULL);
            WsFreeListener(l);
        }
        SERVICE_ENDPOINT ep = { .address.url = url_of(text, t[i].scheme, free_port()), .channelBinding = t[i].cb, .channelType = ct, .securityDescription = d ? &sd : NULL };
        void *pep = &ep, *h = NULL;
        hr = host.create(&pep, 1, NULL, 0, &h, NULL);
        CHECK(hr == t[i].create, "a host with %s at %s: WsCreateServiceHost %#lx", names[d], t[i].scheme, (unsigned long)hr);
        if (!h) continue;
        CHECK((hr = host.open(h, NULL, NULL)) == t[i].open, "a host with %s at %s: WsOpenServiceHost %#lx", names[d], t[i].scheme, (unsigned long)hr);
        if (hr == S_OK) host.close(h, NULL, NULL);
        host.release(h);
    }
}

/* the server's channels come only from WsCreateChannelForListener; and a client's channel with a binding takes no client of a
 * listener without one (inferred) */
static void accepted(void)
{
    static const ULONG types[] = { 0, SSL_BINDING, HEADER_BINDING };
    WS_LISTENER *l = NULL;
    WCHAR text[64];
    WS_STRING u = url_of(text, "http", free_port());
    HRESULT hr = WsCreateListener(WS_CHANNEL_TYPE_REPLY, WS_HTTP_CHANNEL_BINDING, NULL, 0, NULL, &l, NULL);
    CHECK(hr == S_OK && (hr = WsOpenListener(l, &u, NULL, NULL)) == S_OK, "an http listener: %#lx", (unsigned long)hr);
    for (int i = 0; i < 3; i++) {
        TRANSPORT_BINDING b = { { types[i], NULL, 0 }, i == 2 ? &some_user : NULL };
        WS_SECURITY_BINDING *list[1] = { &b.binding };
        WS_SECURITY_DESCRIPTION sd = { list, 1, &unprotected, i == 2 };
        WS_CHANNEL *ch = NULL;
        hr = WsCreateChannel(WS_CHANNEL_TYPE_REPLY, WS_HTTP_CHANNEL_BINDING, NULL, 0, i ? &sd : NULL, &ch, NULL);
        CHECK(hr == E_INVALIDARG && !ch, "WsCreateChannel for a server, binding %lu: %#lx", types[i], (unsigned long)hr);
        if (!i) continue;
        hr = WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, 0, &sd, &ch, NULL);
        CHECK(hr == S_OK, "a client's channel with binding %lu: %#lx", types[i], (unsigned long)hr);
        for (int k = 0; ch && k < 2; k++) {   /* also after a reset */
            CHECK((hr = WsAcceptChannel(l, ch, NULL, NULL)) == E_INVALIDARG, "round %d, a channel with binding %lu takes a plain client: %#lx", k, types[i], (unsigned long)hr);
            CHECK((hr = WsResetChannel(ch, NULL)) == S_OK, "reset: %#lx", (unsigned long)hr);
        }
        if (ch) WsFreeChannel(ch);
    }
    WsCloseListener(l, NULL, NULL);
    WsFreeListener(l);
}

/* an endpoint from a binding template keeps the template's security, and the host refuses it */
static void endpoints(void)
{
    HMODULE m = GetModuleHandleA("webservices");
    HRESULT (WINAPI *endpoint)(WS_CHANNEL_TYPE, const void *, ULONG, const WS_STRING *, const void *, void *, WS_HEAP *, ULONG, void *, ULONG, const void *, ULONG, void **,
                               WS_ERROR *) = (void *)GetProcAddress(m, "WsCreateServiceEndpointFromTemplate");
    void *room[16] = { 0 };
    WCHAR text[64];
    WS_HEAP *heap = NULL;
    WsCreateHeap(65536, 0, NULL, 0, &heap, NULL);
    for (int type = 0; type < 15; type++) for (int other = 0; other < 2; other++) {   /* other: the other binding's channel type */
        void *ep = NULL, *h = NULL;
        const char *scheme = is_tcp(type) ? "net.tcp" : type == 1 || type == 3 ? "https" : "http";
        const WS_CHANNEL_TYPE ct = is_tcp(type) != other ? WS_CHANNEL_TYPE_DUPLEX_SESSION : WS_CHANNEL_TYPE_REPLY;
        const ULONG sz = type < 14 ? templ_size[type] * sizeof(void *) : 16, dsz = type < 14 ? policy_size[type] * sizeof(void *) : 16;
        WS_STRING u = url_of(text, scheme, free_port());
        HRESULT hr = endpoint(ct, NULL, 0, &u, NULL, NULL, heap, type, room, sz + 4, room, dsz, &ep, NULL);
        CHECK(hr == E_INVALIDARG, "an endpoint of template %d with a wrong size: %#lx", type, (unsigned long)hr);
        hr = endpoint(ct, NULL, 0, &u, NULL, NULL, heap, type, room, sz, room, dsz, &ep, NULL);
        const BOOL messages = type == 4 || type == 5 || (type > 7 && type < 14);   /* refused at once; Windows says E_INVALIDARG in WsCreateServiceHost: no validator */
        CHECK(hr == (messages ? NOT_SUPPORTED : type == 14 ? E_INVALIDARG : S_OK), "an endpoint of template %d: %#lx", type, (unsigned long)hr);
        if (hr != S_OK) continue;
        hr = host.create(&ep, 1, NULL, 0, &h, NULL);
        CHECK(hr == (other || type == 2 ? E_INVALIDARG : S_OK), "a host with an endpoint of template %d, channel type %u: %#lx", type, (unsigned)ct, (unsigned long)hr);
        if (!h) continue;
        CHECK((hr = host.open(h, NULL, NULL)) == (type == 0 || type == 6 || type == 7 ? S_OK : NOT_SUPPORTED /* works on Windows */), "it opens: template %d, %#lx", type, (unsigned long)hr);
        if (hr == S_OK) host.close(h, NULL, NULL);
        host.release(h);
    }
    WsFreeHeap(heap);
}

/* CLR-9: a listener on a named pipe must never open TCP port 65535; valid net.pipe URLs open a real named pipe */
static void pipes(void)
{
    static const struct { const char *url; HRESULT hr; } t[] = { { "net.pipe://+/clr9", S_OK }, { "net.pipe://127.0.0.1/clr9", S_OK }, { "http://+:65535/", BAD_URL } };
    for (int i = 0; i < 3; i++) {
        WS_LISTENER *l = NULL;
        WCHAR text[64];
        WS_STRING u = { (ULONG)swprintf(text, 64, L"%hs", t[i].url), text };
        struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons(65535) };
        SOCKET c = socket(AF_INET, SOCK_STREAM, 0);
        HRESULT hr = WsCreateListener(WS_CHANNEL_TYPE_DUPLEX_SESSION, WS_NAMEDPIPE_CHANNEL_BINDING, NULL, 0, NULL, &l, NULL);
        CHECK(hr == S_OK, "WsCreateListener %#lx", (unsigned long)hr);
        if (!l) continue;
        hr = WsOpenListener(l, &u, NULL, NULL);
        BOOL open = !connect(c, (struct sockaddr *)&a, sizeof a);
        CHECK(hr == t[i].hr && !open, "%s: %#lx, TCP port 65535 is %s", t[i].url, (unsigned long)hr, open ? "open" : "closed");
        closesocket(c);
        WsCloseListener(l, NULL, NULL);
        WsFreeListener(l);
    }
}

/* a program that asks for a policy with security never gets the plain one of the WSDL */
static void policy(void)
{
    static const char wsdl[] = "<definitions xmlns=\"http://schemas.xmlsoap.org/wsdl/\" xmlns:soap=\"http://schemas.xmlsoap.org/wsdl/soap/\"><service name=\"S\">"
                               "<port name=\"P\" binding=\"B\"><soap:address location=\"http://127.0.0.1/s\"/></port></service></definitions>";
    HMODULE m = GetModuleHandleA("webservices");
    HRESULT (WINAPI *create)(const void *, ULONG, void **, WS_ERROR *) = (void *)GetProcAddress(m, "WsCreateMetadata");
    HRESULT (WINAPI *read)(void *, WS_XML_READER *, const WS_STRING *, WS_ERROR *) = (void *)GetProcAddress(m, "WsReadMetadata");
    HRESULT (WINAPI *endpoints)(void *, void *, WS_ERROR *) = (void *)GetProcAddress(m, "WsGetMetadataEndpoints");
    HRESULT (WINAPI *match)(void *, ULONG, void *, BOOL, WS_HEAP *, WS_ERROR *) = (void *)GetProcAddress(m, "WsMatchPolicyAlternative");
    void (WINAPI *release)(void *) = (void *)GetProcAddress(m, "WsFreeMetadata");
    struct { ULONG type; void *properties; ULONG count; } ssl = { SSL_BINDING, NULL, 0 };
    void *bindings[1] = { &ssl };
    struct { void *properties; ULONG count; void **bindings; ULONG binding_count; } security = { NULL, 0, bindings, 1 };
    struct { WS_CHANNEL_BINDING binding; void *p; ULONG np; void *security; void *x; ULONG nx; } want = { WS_HTTP_CHANNEL_BINDING, NULL, 0, NULL, NULL, 0 };
    struct { struct { WS_ENDPOINT_ADDRESS address; void *policy; } *e; ULONG n; } ep = { NULL, 0 };
    WS_XML_READER_TEXT_ENCODING enc = { { WS_XML_READER_ENCODING_TYPE_TEXT }, WS_CHARSET_UTF8 };
    WS_XML_READER_BUFFER_INPUT in = { { WS_XML_READER_INPUT_TYPE_BUFFER }, (void *)wsdl, sizeof wsdl - 1 };
    WS_XML_READER *r = NULL;
    WS_HEAP *heap = NULL;
    void *meta = NULL;
    HRESULT hr;
    WsCreateHeap(65536, 0, NULL, 0, &heap, NULL);
    CHECK(WsCreateReader(NULL, 0, &r, NULL) == S_OK && WsSetInput(r, &enc.encoding, &in.input, NULL, 0, NULL) == S_OK && create(NULL, 0, &meta, NULL) == S_OK &&
          read(meta, r, NULL, NULL) == S_OK && endpoints(meta, &ep, NULL) == S_OK && ep.n == 1, "read the WSDL");
    if (ep.n != 1) return;
    CHECK((hr = match(ep.e[0].policy, 0, &want, FALSE, heap, NULL)) == S_OK, "no security wanted: %#lx", (unsigned long)hr);
    want.security = &security;
    CHECK((hr = match(ep.e[0].policy, 0, &want, FALSE, heap, NULL)) == S_FALSE, "SSL wanted, the WSDL has none: %#lx", (unsigned long)hr);
    CHECK(FAILED(hr = match(ep.e[0].policy, 0, &want, TRUE, heap, NULL)), "SSL required, the WSDL has none: %#lx", (unsigned long)hr);
    security.binding_count = 0;
    CHECK((hr = match(ep.e[0].policy, 0, &want, FALSE, heap, NULL)) == S_OK, "constraints without a binding: %#lx", (unsigned long)hr);
    release(meta);
    WsFreeReader(r);
    WsFreeHeap(heap);
}

/* CLR-21: a security token that no service has issued is no token */
static void token(void)
{
    HRESULT (WINAPI *ask)(WS_CHANNEL *, const void *, ULONG, void **, const WS_ASYNC_CONTEXT *, WS_ERROR *) = (void *)GetProcAddress(GetModuleHandleA("webservices"), "WsRequestSecurityToken");
    WS_CHANNEL *ch = NULL;
    void *t = &ch;
    HRESULT hr;
    ULONG to_ms = 500;
    WS_CHANNEL_PROPERTY rto[2] = {
        { WS_CHANNEL_PROPERTY_RECEIVE_TIMEOUT, &to_ms, sizeof to_ms },
        { WS_CHANNEL_PROPERTY_RECEIVE_RESPONSE_TIMEOUT, &to_ms, sizeof to_ms }
    };
    CHECK(WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, rto, 2, NULL, &ch, NULL) == S_OK, "WsCreateChannel");
    if (!ch) return;
    wired = 0;
    CHECK((hr = open_url(ch, "http", "127.0.0.1", plain_port, "/")) == S_OK, "WsOpenChannel %#lx", (unsigned long)hr);
    hr = ask(ch, NULL, 0, &t, NULL, NULL);
    CHECK(FAILED(hr) && hr != NOT_SUPPORTED && !t && wired > 0, "WsRequestSecurityToken %#lx, token %p, %ld bytes sent", (unsigned long)hr, t, wired);
    WsCloseChannel(ch, NULL, NULL);
    WsFreeChannel(ch);
}
/* CLR-8: a service host never asked its authorizationCallback. Windows asks for every message, before the method, and only S_OK with TRUE
 * lets it through; the others get a fault, over SOAP 1.1 exactly this one (sweep242: q1440.raw_http.S_OK_and_FALSE, .E_FAIL) */
#define NS11 "http://schemas.xmlsoap.org/soap/envelope/"
#define INTERNAL_ERROR "The server was unable to process the request due to an internal error."
static void refusal(int port, BOOL soap11)
{
    static const char want[] = "<s:Envelope xmlns:s=\"" NS11 "\"><s:Body><s:Fault><faultcode>s:Server</faultcode><faultstring xml:lang=\"en-US\">" INTERNAL_ERROR "</faultstring></s:Fault></s:Body></s:Envelope>";
    const char *body = soap11 ? "<s:Envelope xmlns:s=\"" NS11 "\"><s:Body><Req xmlns=\"urn:titania\"/></s:Body></s:Envelope>" :
        "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Header/><s:Body/></s:Envelope>";
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    DWORD wait = 5000;
    char text[4097] = "", *at = text, *start;
    int r;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&wait, sizeof wait);
    CHECK(!connect(s, (struct sockaddr *)&a, sizeof a), "connect: %d", WSAGetLastError());
    sprintf(text, "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: %s; charset=utf-8\r\nSOAPAction: \"\"\r\nContent-Length: %d\r\n\r\n%s", soap11 ? "text/xml" : "application/soap+xml", (int)strlen(body), body);
    send(s, text, (int)strlen(text), 0);
    *text = 0;
    while (at < text + 4096 && (r = recv(s, at, (int)(text + 4096 - at), 0)) > 0) { at += r; *at = 0; if (strstr(text, "Envelope>")) break; }
    closesocket(s);
    start = strstr(text, "\r\n\r\n");
    CHECK(!strncmp(text, "HTTP/1.1 500 Internal Server Error\r\n", 36) && start && !strstr(text, "80070005"), "refused, SOAP 1.%d: '%s'", soap11 ? 1 : 2, text);
    if (soap11) CHECK(start && !strcmp(start + 4, want) && strstr(text, "\r\nContent-Type: text/xml; charset=utf-8\r\n") && strstr(text, "\r\nContent-Length: 258\r\n"), "the fault is '%s'", text);
    else CHECK(strstr(text, "s:Receiver<") && strstr(text, ">" INTERNAL_ERROR "<"), "the fault is '%s'", text);
}
static volatile LONG served, asked;
static HRESULT answer_hr;
static BOOL answer;
static HRESULT CALLBACK serve(const WS_OPERATION_CONTEXT *context, const WS_ASYNC_CONTEXT *async, WS_ERROR *error)
{
    HRESULT (WINAPI *of)(const WS_OPERATION_CONTEXT *, ULONG, void *, ULONG, WS_ERROR *) = (void *)GetProcAddress(GetModuleHandleA("webservices"), "WsGetOperationContextProperty");
    enum { CHANNEL = 0, INPUT_MESSAGE = 4, OUTPUT_MESSAGE = 5 };   /* (not in the MinGW header) */
    WS_CHANNEL *ch = NULL;
    WS_MESSAGE *in = NULL, *out = NULL;
    INT32 v = 7;
    InterlockedIncrement(&served);
    of(context, CHANNEL, &ch, sizeof ch, NULL);
    of(context, INPUT_MESSAGE, &in, sizeof in, NULL);
    of(context, OUTPUT_MESSAGE, &out, sizeof out, NULL);
    return WsSendReplyMessage(ch, out, &d_rep, WS_WRITE_REQUIRED_VALUE, &v, sizeof v, in, NULL, NULL);
}
static HRESULT CALLBACK authorize(const WS_OPERATION_CONTEXT *context, BOOL *ok, WS_ERROR *error)
{
    if (answer != 7) *ok = answer;
    if (!served) InterlockedIncrement(&asked);
    return answer_hr;
}
static void authorization(void)
{
    static const struct { const void *description; void *handler; const void *methods; } contract = { NULL, serve, NULL };
    static const struct { HRESULT hr; BOOL ok; } t[] = { { S_OK, TRUE }, { S_OK, FALSE }, { S_OK, 7 /* untouched */ }, { S_FALSE, FALSE }, { E_FAIL, FALSE }, { E_FAIL, TRUE } };
    WCHAR text[64];
    WS_ENVELOPE_VERSION envelope = WS_ENVELOPE_VERSION_SOAP_1_1;
    WS_ADDRESSING_VERSION addressing = WS_ADDRESSING_VERSION_TRANSPORT;
    WS_CHANNEL_PROPERTY old[2] = { { WS_CHANNEL_PROPERTY_ENVELOPE_VERSION, &envelope, sizeof envelope }, { WS_CHANNEL_PROPERTY_ADDRESSING_VERSION, &addressing, sizeof addressing } };
    for (int soap11 = 0; soap11 < 2; soap11++) for (int i = 0; i < 7; i++) {   /* 6: no callback */
        const BOOL lets = i == 0 || i == 6;
        const int port = free_port();
        SERVICE_ENDPOINT e = { .address.url = url_of(text, "http", port), .channelProperties = { old, soap11 ? 2 : 0 }, .channelBinding = WS_HTTP_CHANNEL_BINDING, .channelType = WS_CHANNEL_TYPE_REPLY,
                               .contract = &contract, .authorizationCallback = i < 6 ? authorize : NULL };
        void *list[1] = { &e }, *h = NULL;
        WS_SERVICE_PROXY *px = NULL;
        HRESULT hr;
        INT32 got = 0;
        served = asked = 0;
        if (i < 6) { answer_hr = t[i].hr; answer = t[i].ok; }
        CHECK((hr = host.create(list, 1, NULL, 0, &h, NULL)) == S_OK && (hr = host.open(h, NULL, NULL)) == S_OK, "service host %#lx", (unsigned long)hr);
        if (!h) continue;
        CHECK(WsCreateServiceProxy(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, NULL, 0, old, soap11 ? 2 : 0, &px, NULL) == S_OK && WsOpenServiceProxy(px, &e.address, NULL, NULL) == S_OK, "proxy");
        hr = call_secret(px, &got);
        CHECK(hr == (lets ? S_OK : (HRESULT)0x803D0013 /* WS_E_ENDPOINT_FAULT_RECEIVED */) && served == lets && asked == (i < 6) && got == (lets ? 7 : 0),
              "authorization, SOAP 1.%d, row %d: WsCall %#lx, answer %d, asked %ld times before the method, served %ld", soap11 ? 1 : 2, i, (unsigned long)hr, got, asked, served);
        WsCloseServiceProxy(px, NULL, NULL);
        WsFreeServiceProxy(px);
        if (i == 1 || i == 4) refusal(port, soap11);
        host.close(h, NULL, NULL);
        host.release(h);
    }
}

int main(int argc, char **argv)
{
    WSADATA wd;
    WSAStartup(0x202, &wd);
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    plain_port = listen_on(s);
    CloseHandle(CreateThread(NULL, 0, plain_server, (void *)s, 0, NULL));
    if (argc > 3) {
        tls(atoi(argv[1]), atoi(argv[2]), argv[3]);
    } else {
        HMODULE m = GetModuleHandleA("webservices");
        host.create = (void *)GetProcAddress(m, "WsCreateServiceHost");
        host.open = (void *)GetProcAddress(m, "WsOpenServiceHost");
        host.close = (void *)GetProcAddress(m, "WsCloseServiceHost");
        host.release = (void *)GetProcAddress(m, "WsFreeServiceHost");
        clear_text();
        recorded();
        values();
        header_authentication();
        descriptions();
        reopened();
        templates();
        endpoints();
        listeners();
        accepted();
        authorization();
        token();
        pipes();
        policy();
    }
    if (!fails) printf("TEST_WS_SECURITY_1440 OK\n");
    fflush(stdout);
    return fails != 0;
}
