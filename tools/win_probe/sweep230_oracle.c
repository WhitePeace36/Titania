/*
 * sweep230_oracle.c - suite "q1440wssec": question 268, webservices.dll and the WS_SECURITY_DESCRIPTION, the client's side.
 *   enums    the values of the header's names, as this compiler has them
 *   client   a channel (create, open, send, receive) and a service proxy (create, open, WsCall) with one description each at net.tcp, http
 *            and https; the server is a socket of this process: it takes TLS when a hello comes, answers a net.tcp preamble with 0B and every
 *            HTTP request with 200, or with 401 first (".401"). A row lists every call's result and the bytes the server got
 * Addresses are 127.0.0.1; the port, ids and times are left out of the bytes. Helpers: sweep177_oracle.c. Frame and output: see q1440.h.
 */
#define Q177_PART
#include "sweep177_oracle.c"

static char x_o[5600]; static volatile LONG x_waits;
#define SAY(...) snprintf(x_o + strlen(x_o), sizeof x_o - strlen(x_o), __VA_ARGS__)
#define ST(what, expr) do { SAY("%s=", what); CALL(expr); SAY("%s%08lX ", g_exc ? "raised_" : "", (unsigned long)(g_exc ? g_exc : (DWORD)g_ret)); } while (0)
#define BAD (g_exc || (HRESULT)g_ret < 0)
static void in_thread(LPTHREAD_START_ROUTINE f, DWORD ms) { HANDLE t = CreateThread(NULL, 0, f, NULL, 0, NULL); x_waits = WaitForSingleObject(t, ms) != 0; if (x_waits) SAY("WAITS "); CloseHandle(t); }
static WS_STRING wstr(const WCHAR *t) { WS_STRING s; s.chars = (WCHAR *)t; s.length = (ULONG)wcslen(t); return s; }

/* ==== the server ==== */
static BYTE x_wire[6000]; static volatile LONG x_n, x_conns, x_auth401, x_proxy; static int x_port; static char x_how[200];
static void x_put(const BYTE *b, int n) { LONG at = InterlockedExchangeAdd(&x_n, n); if (at + n < (LONG)sizeof x_wire) memcpy(x_wire + at, b, (size_t)n); }
/* bytes as text: \xx for what cannot be printed; the port, ids and times are left out */
static void x_show(const BYTE *b, LONG n, LONG most)
{
    char port[8]; LONG i, k; int z = 0; sprintf(port, "%d", x_port); SAY("[");
    for (i = 0; i < n && z < most; i++, z++) {
        if (i + 5 <= n && x_port && !memcmp(b + i, port, strlen(port))) { SAY("PORT"); i += (LONG)strlen(port) - 1; continue; }
        if (i + 9 < n && !memcmp(b + i, "urn:uuid:", 9)) { SAY("urn:uuid:ID"); i += 8 + 36; continue; }
        if (i > 8 && (!memcmp(b + i - 8, "Created>", 8) || !memcmp(b + i - 8, "Expires>", 8))) { SAY("TIME"); while (i < n && b[i] != '<') i++; i--; continue; }
        if (i > 6 && !memcmp(b + i - 6, "Date: ", 6)) { SAY("DATE"); while (i < n && b[i] != '\r') i++; i--; continue; }
        if (b[i] == 0xAC || b[i] == 0xAD) { SAY("\\%02x(ID)", b[i]); i += 16; continue; }
        if (b[i] == '\r' && i + 1 < n && b[i + 1] == '\n') { SAY("|"); i++; continue; }
        if (b[i] >= 32 && b[i] < 127 && b[i] != '\\') SAY("%c", b[i]); else { k = 0; while (i + k < n && !b[i + k]) k++; if (k > 4) { SAY("\\00x%ld", k); i += k - 1; } else SAY("\\%02x", b[i]); }
    }
    SAY("%s] ", i < n ? "..." : "");
}
static DWORD WINAPI xconn(void *p)
{
    Conn c; char f; BYTE b[5000]; int n = 0, r, told = 0; memset(&c, 0, sizeof c); c.s = (SOCKET)(ULONG_PTR)p; InterlockedIncrement(&x_conns);
    r = recv(c.s, &f, 1, MSG_PEEK); if (r <= 0) { strcat(x_how, "connected_and_gone "); closesocket(c.s); return 0; }
    if (f == 0x16) { int e = tls_on(&c); strcat(x_how, e ? "tls " : "tls_fails "); if (!e) { closesocket(c.s); return 0; } }
    if (f == 0) { while ((r = recv(c.s, (char *)b, sizeof b, 0)) > 0) { x_put(b, r); if (!told && x_n < (LONG)sizeof x_wire && (x_wire[x_n - 1] == 0x0C || has_text(x_wire, (DWORD)x_n, "application/"))) { told = 1; send(c.s, "\x0B", 1, 0); } } closesocket(c.s); return 0; }
    for (;;) {
        static const char b1[] = "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><resp xmlns=\"urn:q\"><val>7</val></resp></s:Body></s:Envelope>", b2[] = "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:a=\"http://www.w3.org/2005/08/addressing\"><s:Header><a:Action s:mustUnderstand=\"1\">urn:q:a</a:Action></s:Header><s:Body><R xmlns=\"urn:q\">7</R></s:Body></s:Envelope>";
        const char *body = x_proxy ? b1 : b2; char *l; int len = 0, chunked = 0; n = 0;
        do { if (n > 4000 || rd(&c, b + n, 1) != 1) goto out; n++; b[n] = 0; } while (n < 4 || memcmp(b + n - 4, "\r\n\r\n", 4));
        for (l = (char *)b; *l; l++) { if (!_strnicmp(l, "content-length:", 15)) len = atoi(l + 15); if (!_strnicmp(l, "transfer-encoding: chunked", 26)) chunked = 1; }
        if (strstr((char *)b, "100-continue")) wr(&c, (const BYTE *)"HTTP/1.1 100 Continue\r\n\r\n", 25);
        r = n; if (chunked) do { if (n > 4900 || rd(&c, b + n, 1) != 1) break; n++; b[n] = 0; } while (n < r + 5 || memcmp(b + n - 5, "0\r\n\r\n", 5)); else while (n < r + len && n < 4900 && rd(&c, b + n, 1) == 1) n++;
        x_put(b, n);
        if (x_auth401 && !strstr((char *)b, "Authorization:")) { static const char no[] = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"r\"\r\nContent-Length: 0\r\n\r\n"; wr(&c, (const BYTE *)no, sizeof no - 1); continue; }
        n = sprintf((char *)b, "HTTP/1.1 200 OK\r\nContent-Type: %s; charset=utf-8\r\nContent-Length: %d\r\n\r\n%s", x_proxy ? "text/xml" : "application/soap+xml", (int)strlen(body), body); wr(&c, b, (DWORD)n);
    }
out:
    closesocket(c.s); return 0;
}
static DWORD WINAPI xsrv(void *p) { SOCKET s, l = (SOCKET)(ULONG_PTR)p; while ((s = accept(l, NULL, NULL)) != INVALID_SOCKET) CloseHandle(CreateThread(NULL, 0, xconn, (void *)(ULONG_PTR)s, 0, NULL)); return 0; }
static SOCKET any_port(int *port) { struct sockaddr_in a; int al = sizeof a; SOCKET l = socket(AF_INET, SOCK_STREAM, 0); memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); bind(l, (struct sockaddr *)&a, sizeof a); getsockname(l, (struct sockaddr *)&a, &al); *port = ntohs(a.sin_port); return l; }
static void x_start(void) { static int up, own; SOCKET l; if (up) { x_port = own; return; } up = 1; start(); if (!y_cert()) SAY("no_certificate_for_the_server "); l = any_port(&x_port); own = x_port; listen(l, 20); CloseHandle(CreateThread(NULL, 0, xsrv, (void *)(ULONG_PTR)l, 0, NULL)); }

/* ==== the descriptions ==== */
/* the binding types as numbers: the header of MinGW counts from 0, Windows from 1 */
enum { T_SSL = 1, T_SSPI, T_HEAD, T_USER, T_PIPE = 9 };
typedef struct { WS_SECURITY_BINDING binding; void *cred; void *more[6]; } QBind;       /* SSL, SSPI, header authentication */
typedef struct { WS_SECURITY_BINDING binding; ULONG usage; void *cred; void *more[6]; } QMsg;     /* user name */
typedef struct { ULONG type; WS_STRING a, b, c; } QCred;          /* user, password and domain */
typedef struct { ULONG type; ULONG store; WS_STRING name, subject; } QCert;
enum { D_NONE, D_EMPTY, D_SSPI, D_SSPI1, D_SSPI2, D_SSPI3, D_SSPI_USER, D_PIPE, D_L1, D_L2, D_L3, D_P0, D_P13, D_P99, D_USER, D_HEAD, D_SSL, D_TCP_LAST = D_SSL,
    D_HEAD_BASIC, D_USER_SSL, D_SSL1, D_SSL2, D_SSL3, D_B2, D_B24, D_B99, D_IG32, D_IGF, D_IG31, D_DIS31, D_DIS32, D_DIS64, D_DISF, D_TWICE, D_HEAD_TWICE, D_SSL_HEAD, D_SSL_HEAD_L3, D_CERT, D_NOCERT, D_H1, D_H2, D_H3, D_H_NOCRED, D_T0, D_T10, D_HP2, D_HP5, D_LAST };
static const char *const dn[] = { "NULL_description", "empty_description", "SSPI", "SSPI.level_NONE", "SSPI.level_SIGN", "SSPI.level_ENCRYPT", "SSPI.user_and_password", "NAMEDPIPE_SSPI", "level_NONE_alone", "level_SIGN_alone", "level_ENCRYPT_alone", "security_property_0", "security_property_13", "security_property_99", "USERNAME", "HEADER_AUTH", "SSL",
    "HEADER_AUTH.scheme_BASIC", "SSL_and_USERNAME", "SSL.level_NONE", "SSL.level_SIGN", "SSL.level_ENCRYPT", "SSL.property_2", "SSL.property_24", "SSL.property_99", "SSL.ignore_32", "SSL.ignore_FFFFFFFF", "SSL.ignore_31", "SSL.disallow_31", "SSL.disallow_32", "SSL.disallow_64", "SSL.disallow_FFFFFFFF", "SSL_twice", "HEADER_AUTH_twice", "SSL_and_HEADER_AUTH", "SSL_and_HEADER_AUTH.level_ENCRYPT", "SSL.ignore_31.client_certificate", "SSL.ignore_31.unknown_client_certificate", "HEADER_AUTH.level_NONE", "HEADER_AUTH.level_SIGN", "HEADER_AUTH.level_ENCRYPT", "HEADER_AUTH.no_credential", "binding_type_0", "binding_type_10", "HEADER_AUTH.property_2", "HEADER_AUTH.property_5" };
static WS_SECURITY_DESCRIPTION *desc(int k)
{
    static WS_SECURITY_DESCRIPTION sd; static QBind b[2]; static QMsg m; static QCred user, win; static QCert cert; static WS_SECURITY_BINDING *l[2]; static WS_SECURITY_PROPERTY pr; static WS_SECURITY_BINDING_PROPERTY bp[2]; static ULONG level, v, all = 31;
#define B(i, t, c_) (b[i].binding.bindingType = (WS_SECURITY_BINDING_TYPE)(t), b[i].cred = (c_), l[i] = &b[i].binding, sd.securityBindingCount = (ULONG)(i) + 1)
#define SP(i_, v_) (pr.id = (WS_SECURITY_PROPERTY_ID)(i_), level = (ULONG)(v_), pr.value = &level, pr.valueSize = sizeof level, sd.properties = &pr, sd.propertyCount = 1)
#define BP(b_, i_, v_) (bp[0].id = (WS_SECURITY_BINDING_PROPERTY_ID)(i_), v = (ULONG)(v_), bp[0].value = &v, bp[0].valueSize = sizeof v, (b_).properties = bp, (b_).propertyCount = 1)
    memset(&sd, 0, sizeof sd); memset(b, 0, sizeof b); memset(&m, 0, sizeof m); memset(bp, 0, sizeof bp); sd.securityBindings = l;
    user.type = win.type = 1; user.a = win.a = wstr(L"user1"); user.b = win.b = wstr(L"hunter2"); win.c = wstr(L""); cert.type = 1; cert.store = CERT_SYSTEM_STORE_CURRENT_USER; cert.name = wstr(L"MY"); cert.subject = wstr(k == D_CERT ? L"q1440client" : L"q1440nobody");
    m.binding.bindingType = (WS_SECURITY_BINDING_TYPE)T_USER; m.usage = 1; m.cred = &user;
    if (k == D_NONE) return NULL; if (k == D_EMPTY) return &sd;
    if (k >= D_SSPI && k <= D_SSPI_USER) { B(0, T_SSPI, k == D_SSPI_USER ? &win : NULL); if (k >= D_SSPI1 && k <= D_SSPI3) SP(1, k - D_SSPI1 + 1); return &sd; }
    if (k >= D_L1 && k <= D_L3) { SP(1, k - D_L1 + 1); return &sd; } if (k == D_P0) { SP(0, 1); return &sd; } if (k == D_P13) { SP(13, 1); return &sd; } if (k == D_P99) { SP(99, 1); return &sd; }
    if (k == D_PIPE) { B(0, T_PIPE, NULL); return &sd; } if (k == D_USER) { l[0] = &m.binding; sd.securityBindingCount = 1; return &sd; }
    if (k == D_HEAD || k == D_HEAD_BASIC || k == D_HEAD_TWICE) { B(0, T_HEAD, &win); if (k == D_HEAD_BASIC) BP(b[0].binding, WS_SECURITY_BINDING_PROPERTY_HTTP_HEADER_AUTH_SCHEME, 2); if (k == D_HEAD_TWICE) { l[1] = l[0]; sd.securityBindingCount = 2; } return &sd; }
    if (k >= D_H1 && k <= D_H3) { B(0, T_HEAD, &win); SP(1, k - D_H1 + 1); return &sd; } if (k == D_H_NOCRED) { B(0, T_HEAD, NULL); return &sd; } if (k == D_T0 || k == D_T10) { B(0, k == D_T0 ? 0 : 10, NULL); return &sd; } if (k == D_HP2 || k == D_HP5) { B(0, T_HEAD, &win); BP(b[0].binding, k == D_HP2 ? 2 : 5, k == D_HP2 ? 1 : 3); return &sd; }
    B(0, T_SSL, NULL);
    switch (k) {
    case D_USER_SSL: l[1] = &m.binding; sd.securityBindingCount = 2; BP(b[0].binding, WS_SECURITY_BINDING_PROPERTY_CERT_FAILURES_TO_IGNORE, all); break;
    case D_SSL1: case D_SSL2: case D_SSL3: SP(1, k - D_SSL1 + 1); break; case D_B2: BP(b[0].binding, 2, 1); break; case D_B24: BP(b[0].binding, 24, 1); break; case D_B99: BP(b[0].binding, 99, 1); break;
    case D_IG32: BP(b[0].binding, WS_SECURITY_BINDING_PROPERTY_CERT_FAILURES_TO_IGNORE, 32); break; case D_IGF: BP(b[0].binding, WS_SECURITY_BINDING_PROPERTY_CERT_FAILURES_TO_IGNORE, 0xFFFFFFFF); break; case D_IG31: BP(b[0].binding, WS_SECURITY_BINDING_PROPERTY_CERT_FAILURES_TO_IGNORE, all); break;
    case D_DIS31: BP(b[0].binding, 22, 31); break; case D_DIS32: BP(b[0].binding, 22, 32); break; case D_DIS64: BP(b[0].binding, 22, 64); break; case D_DISF: BP(b[0].binding, 22, 0xFFFFFFFF); break; case D_TWICE: l[1] = l[0]; sd.securityBindingCount = 2; break;
    case D_SSL_HEAD: case D_SSL_HEAD_L3: B(1, T_HEAD, &win); BP(b[0].binding, WS_SECURITY_BINDING_PROPERTY_CERT_FAILURES_TO_IGNORE, all); if (k == D_SSL_HEAD_L3) SP(1, 3); break;
    case D_CERT: case D_NOCERT: b[0].cred = &cert; BP(b[0].binding, WS_SECURITY_BINDING_PROPERTY_CERT_FAILURES_TO_IGNORE, all); break;
    }
    if (k >= D_DIS31 && k <= D_DISF) { bp[1].id = WS_SECURITY_BINDING_PROPERTY_CERT_FAILURES_TO_IGNORE; bp[1].value = &all; bp[1].valueSize = sizeof all; b[0].binding.propertyCount = 2; }
    return &sd;
}
/* a certificate of our own with its key in the user's store; 0: take it away again */
static void client_cert(int on)
{
    static PCCERT_CONTEXT in; HCERTSTORE st; BYTE nm[128]; CERT_NAME_BLOB sub; CRYPT_KEY_PROV_INFO kpi; HCRYPTPROV cp; HCRYPTKEY k; PCCERT_CONTEXT cc; WCHAR cont[60]; _snwprintf(cont, 60, L"q1440cc_%lu", GetCurrentProcessId());
    if (!on) { if (in) CertDeleteCertificateFromStore(in); in = NULL; CryptAcquireContextW(&cp, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET); return; }
    sub.cbData = sizeof nm; sub.pbData = nm; CertStrToNameW(X509_ASN_ENCODING, L"CN=q1440client", CERT_X500_NAME_STR, NULL, nm, &sub.cbData, NULL); if (!CryptAcquireContextW(&cp, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET)) return; CryptGenKey(cp, AT_KEYEXCHANGE, (2048u << 16) | CRYPT_EXPORTABLE, &k); CryptDestroyKey(k);
    memset(&kpi, 0, sizeof kpi); kpi.pwszContainerName = cont; kpi.pwszProvName = (WCHAR *)MS_ENH_RSA_AES_PROV_W; kpi.dwProvType = PROV_RSA_AES; kpi.dwKeySpec = AT_KEYEXCHANGE; cc = CertCreateSelfSignCertificate(cp, &sub, 0, &kpi, NULL, NULL, NULL, NULL);
    st = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER, L"MY"); if (cc && st) CertAddCertificateContextToStore(st, cc, CERT_STORE_ADD_REPLACE_EXISTING, &in); if (!in) SAY("no_client_certificate(%08lX) ", GetLastError());
}

/* ==== the client ==== */
static int x_d, x_at; static const char *const places[] = { "net.tcp", "http", "https" };
static DWORD WINAPI use_channel(void *p)
{
    WS_CHANNEL *c = NULL; WS_ENDPOINT_ADDRESS ep; WS_MESSAGE *m; ULONG lv = 0x1440; int v = 7, got = 0; const WS_MESSAGE_DESCRIPTION *d[1]; (void)p; d[0] = &w_desc; memset(&ep, 0, sizeof ep); ep.url = wstr(w_url);
    ST("WsCreateChannel", WsCreateChannel(x_at ? WS_CHANNEL_TYPE_REQUEST : WS_CHANNEL_TYPE_DUPLEX_SESSION, x_at ? WS_HTTP_CHANNEL_BINDING : WS_TCP_CHANNEL_BINDING, NULL, 0, desc(x_d), &c, NULL)); if (BAD) { if (c) SAY("channel_set "); return 0; }
    CALL(WsGetChannelProperty(c, WS_CHANNEL_PROPERTY_PROTECTION_LEVEL, &lv, sizeof lv, NULL)); if (BAD) SAY("its_level=%08lX ", (DWORD)g_ret); else SAY("its_level=%lu ", lv);
    ST("WsOpenChannel", WsOpenChannel(c, &ep, NULL, NULL)); if (BAD) return 0; m = msg(c); ST("WsSendMessage", WsSendMessage(c, m, &w_desc, WS_WRITE_REQUIRED_VALUE, &v, sizeof v, NULL, NULL)); if (BAD) return 0;
    if (x_at) { m = msg(c); ST("WsReceiveMessage", WsReceiveMessage(c, m, d, 1, WS_RECEIVE_REQUIRED_MESSAGE, WS_READ_REQUIRED_VALUE, NULL, &got, sizeof got, NULL, NULL, NULL)); if (!BAD) { SAY("value=%d ", got); lv = 0x1440; CALL(WsGetMessageProperty(m, WS_MESSAGE_PROPERTY_PROTECTION_LEVEL, &lv, sizeof lv, NULL)); if (BAD) SAY("the_answer's_level=%08lX ", (DWORD)g_ret); else SAY("the_answer's_level=%lu ", lv); } }
    ST("WsCloseChannel", WsCloseChannel(c, NULL, NULL)); return 0;
}
static WS_ENVELOPE_VERSION ev11 = WS_ENVELOPE_VERSION_SOAP_1_1; static WS_ADDRESSING_VERSION avt = WS_ADDRESSING_VERSION_TRANSPORT; static WS_CHANNEL_PROPERTY soap11[2];
static WS_CHANNEL_PROPERTY *props11(void) { soap11[0].id = WS_CHANNEL_PROPERTY_ENVELOPE_VERSION; soap11[0].value = &ev11; soap11[0].valueSize = sizeof ev11; soap11[1].id = WS_CHANNEL_PROPERTY_ADDRESSING_VERSION; soap11[1].value = &avt; soap11[1].valueSize = sizeof avt; return soap11; }
static void one_call(WS_SERVICE_PROXY *px) { WS_HEAP *h = NULL; int in = 5, out = 0, *po = &out; const void *args[2]; args[0] = &in; args[1] = &po; WsCreateHeap(1 << 16, 0, NULL, 0, &h, NULL); ST("WsCall", WsCall(px, &q_op, args, h, NULL, 0, NULL, NULL)); if (!BAD) SAY("out=%d ", out); }
static DWORD WINAPI use_proxy(void *p)
{
    WS_SERVICE_PROXY *px = NULL; WS_ENDPOINT_ADDRESS ep; (void)p; memset(&ep, 0, sizeof ep); ep.url = wstr(w_url);
    ST("WsCreateServiceProxy", WsCreateServiceProxy(x_at ? WS_CHANNEL_TYPE_REQUEST : WS_CHANNEL_TYPE_DUPLEX_SESSION, x_at ? WS_HTTP_CHANNEL_BINDING : WS_TCP_CHANNEL_BINDING, desc(x_d), NULL, 0, x_at ? props11() : NULL, x_at ? 2 : 0, &px, NULL)); if (BAD) return 0;
    ST("WsOpenServiceProxy", WsOpenServiceProxy(px, &ep, NULL, NULL)); if (BAD) return 0; one_call(px); return 0;
}
static void x_reset(void) { x_o[0] = x_how[0] = 0; x_n = x_conns = 0; memset(x_wire, 0, sizeof x_wire); }
static void x_row(void) { BOOL again = x_waits || strstr(x_o, "raised_"); g_exc = 0; g_ret = 0; ROWST("%s", x_o); if (again) NEXT_PROCESS(); }
static void grp_enums(int arg)
{
    (void)arg;
    INFO("binding_types", "SSL=%d TCP_SSPI=%d HTTP_HEADER_AUTH=%d USERNAME=%d KERBEROS_APREQ=%d XML_TOKEN=%d SAML=%d SECURITY_CONTEXT=%d NAMEDPIPE_SSPI=%d", WS_SSL_TRANSPORT_SECURITY_BINDING_TYPE, WS_TCP_SSPI_TRANSPORT_SECURITY_BINDING_TYPE, WS_HTTP_HEADER_AUTH_SECURITY_BINDING_TYPE, WS_USERNAME_MESSAGE_SECURITY_BINDING_TYPE, WS_KERBEROS_APREQ_MESSAGE_SECURITY_BINDING_TYPE, WS_XML_TOKEN_MESSAGE_SECURITY_BINDING_TYPE, WS_SAML_MESSAGE_SECURITY_BINDING_TYPE, WS_SECURITY_CONTEXT_MESSAGE_SECURITY_BINDING_TYPE, WS_NAMEDPIPE_SSPI_TRANSPORT_SECURITY_BINDING_TYPE);
    INFO("channel_bindings", "HTTP=%d TCP=%d UDP=%d CUSTOM=%d NAMEDPIPE=%d", WS_HTTP_CHANNEL_BINDING, WS_TCP_CHANNEL_BINDING, WS_UDP_CHANNEL_BINDING, WS_CUSTOM_CHANNEL_BINDING, WS_NAMEDPIPE_CHANNEL_BINDING);
    INFO("templates", "HTTP=%d HTTP_SSL=%d HTTP_HEADER_AUTH=%d HTTP_SSL_HEADER_AUTH=%d HTTP_SSL_USERNAME=%d TCP=%d TCP_SSPI=%d TCP_SSPI_USERNAME=%d", WS_HTTP_BINDING_TEMPLATE_TYPE, WS_HTTP_SSL_BINDING_TEMPLATE_TYPE, WS_HTTP_HEADER_AUTH_BINDING_TEMPLATE_TYPE, WS_HTTP_SSL_HEADER_AUTH_BINDING_TEMPLATE_TYPE, WS_HTTP_SSL_USERNAME_BINDING_TEMPLATE_TYPE, WS_TCP_BINDING_TEMPLATE_TYPE, WS_TCP_SSPI_BINDING_TEMPLATE_TYPE, WS_TCP_SSPI_USERNAME_BINDING_TEMPLATE_TYPE);
    INFO("others", "level_property=%d level_NONE=%d SIGN=%d ENCRYPT=%d CERT_FAILURES_TO_IGNORE=%d DISALLOWED_SECURE_PROTOCOLS=%d AUTH_SCHEME=%d channel_level=%d message_level=%d", WS_SECURITY_PROPERTY_TRANSPORT_PROTECTION_LEVEL, WS_PROTECTION_LEVEL_NONE, WS_PROTECTION_LEVEL_SIGN, WS_PROTECTION_LEVEL_SIGN_AND_ENCRYPT, WS_SECURITY_BINDING_PROPERTY_CERT_FAILURES_TO_IGNORE, WS_SECURITY_BINDING_PROPERTY_DISALLOWED_SECURE_PROTOCOLS, WS_SECURITY_BINDING_PROPERTY_HTTP_HEADER_AUTH_SCHEME, WS_CHANNEL_PROPERTY_PROTECTION_LEVEL, WS_MESSAGE_PROPERTY_PROTECTION_LEVEL);
}
static void grp_client(int proxy)
{
    int a401;
    for (x_at = 0; x_at < 3; x_at++) for (x_d = 0; x_d < D_LAST; x_d++) for (a401 = 0; a401 < 2; a401++) {
        if (!x_at && x_d > D_TCP_LAST && x_d != D_T0 && x_d != D_T10) continue; if (a401 && (!x_at || (x_d != D_HEAD && x_d != D_HEAD_BASIC && x_d != D_SSL_HEAD && x_d != D_NONE && x_d != D_H1 && x_d != D_H_NOCRED))) continue;
        if (!CASE("%s.%s.%s%s", proxy ? "proxy" : "channel", places[x_at], dn[x_d], a401 ? ".401" : "")) continue;
        x_reset(); x_start(); x_proxy = proxy; x_auth401 = a401; if (x_d == D_CERT) client_cert(1); _snwprintf(w_url, 80, L"%hs://127.0.0.1:%d/q", places[x_at], x_port);
        in_thread(proxy ? use_proxy : use_channel, proxy && !x_at ? 900 : 4000);     /* (nobody answers a call at net.tcp) */ Sleep(x_conns ? 60 : 10); if (x_d == D_CERT) client_cert(0); SAY("the_server:connections=%ld %s", x_conns, x_how); x_show(x_wire, x_n < (LONG)sizeof x_wire ? x_n : (LONG)sizeof x_wire, x_at ? 900 : 420); x_row();
    }
}
#ifndef Q230_PART
static const Group groups[] = { { "wssec", grp_enums, 0, 0, 3000 }, { "client", grp_client, 0, 0, 38000 }, { "client2", grp_client, 1, 0, 38000 } };
int main(int argc, char **argv) { (void)main_150; (void)grp_ldap; (void)grp_ws2; (void)one_case; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440wssec"); }
#endif
