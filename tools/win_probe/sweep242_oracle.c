/*
 * sweep242_oracle.c - suite "q1440ws3": question 268, additions 1 and 3, and what run 19 did not reach. Every constant is a number, as Windows counts.
 *   ids       the names of the SDK behind those numbers
 *   scheme    header authentication: every scheme with every target, two bindings; client channel and listener
 *   prop      one binding property at a time on SSL and on header authentication, one security property at a time
 *   cert      SSL with a client certificate: which form does WsCreateChannel take, the text of its error, what the server sees
 *   ask_tcp, raw_http, raw_tcp   authorizationCallback over net.tcp, and the bytes of the answers
 * Helpers: sweep230_oracle.c, sweep231_oracle.c. Frame and output: see q1440.h.
 */
#define Q231_PART
#include "sweep231_oracle.c"
#ifndef WS_HTTP_HEADER_AUTH_SCHEME_NONE     /* (the SDK defines them; the header of MinGW does not) */
#define WS_HTTP_HEADER_AUTH_SCHEME_NONE 0
#define WS_HTTP_HEADER_AUTH_SCHEME_BASIC 0
#define WS_HTTP_HEADER_AUTH_SCHEME_DIGEST 0
#define WS_HTTP_HEADER_AUTH_SCHEME_NTLM 0
#define WS_HTTP_HEADER_AUTH_SCHEME_NEGOTIATE 0
#define WS_HTTP_HEADER_AUTH_TARGET_SERVICE 0
#define WS_HTTP_HEADER_AUTH_TARGET_PROXY 0
#endif
enum { SCHEME = 6, TARGET = 7, IGNORE_FAILURES = 20 };
typedef struct { int id; ULONG v; int size; } QP;
static WS_SECURITY_DESCRIPTION t_sd; static QBind t_b[2]; static WS_SECURITY_BINDING *t_l[2]; static WS_SECURITY_BINDING_PROPERTY t_p[2][4]; static ULONG t_v[2][4], t_sv[8]; static WS_SECURITY_PROPERTY t_sp[2]; static QCred t_win;
static void t_new(void) { memset(&t_sd, 0, sizeof t_sd); memset(t_b, 0, sizeof t_b); memset(t_p, 0, sizeof t_p); memset(t_sv, 0, sizeof t_sv); t_sd.securityBindings = t_l; t_sd.properties = t_sp; t_win.type = 1; t_win.a = wstr(L"user1"); t_win.b = wstr(L"hunter2"); t_win.c = wstr(L""); }
static void t_bind(int type, void *cred) { int i = (int)t_sd.securityBindingCount++; t_b[i].binding.bindingType = (WS_SECURITY_BINDING_TYPE)type; t_b[i].cred = cred; t_l[i] = &t_b[i].binding; t_b[i].binding.properties = t_p[i]; }
static void t_prop(int id, ULONG v) { int i = (int)t_sd.securityBindingCount - 1, k = (int)t_b[i].binding.propertyCount++; t_v[i][k] = v; t_p[i][k].id = (WS_SECURITY_BINDING_PROPERTY_ID)id; t_p[i][k].value = &t_v[i][k]; t_p[i][k].valueSize = 4; }
static void t_sec(int id, ULONG v, int size) { int k = (int)t_sd.propertyCount++; t_sv[4 * k] = v; t_sp[k].id = (WS_SECURITY_PROPERTY_ID)id; t_sp[k].value = &t_sv[4 * k]; t_sp[k].valueSize = (ULONG)size; }
static int t_text;      /* 1: the error's text too */
static void t_err(WS_ERROR *e) { ULONG n = 0, i; if (!e || !t_text) return; WsGetErrorProperty(e, (WS_ERROR_PROPERTY_ID)0, &n, sizeof n); for (i = 0; i < n && i < 4; i++) { WS_STRING s; ULONG k; char c[300]; memset(&s, 0, sizeof s); if (WsGetErrorString(e, i, &s) < 0) break; for (k = 0; k < s.length && k < 260; k++) c[k] = s.chars[k] > 31 && s.chars[k] < 127 ? (char)s.chars[k] : '#'; c[k] = 0; SAY("{%s} ", c); } }
static DWORD WINAPI t_use(void *p)
{
    WS_CHANNEL *c = NULL; WS_ENDPOINT_ADDRESS ep; WS_MESSAGE *m; WS_ERROR *e = NULL; int v = 7, got = 0; ULONG lv = 0x1440; const WS_MESSAGE_DESCRIPTION *d[1]; (void)p; d[0] = &w_desc; memset(&ep, 0, sizeof ep); ep.url = wstr(w_url); WsCreateError(NULL, 0, &e);
    ST("WsCreateChannel", WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, 0, &t_sd, &c, e)); if (BAD) { t_err(e); return 0; } CALL(WsGetChannelProperty(c, WS_CHANNEL_PROPERTY_PROTECTION_LEVEL, &lv, sizeof lv, NULL)); SAY("level=%lu ", lv);
    ST("WsOpenChannel", WsOpenChannel(c, &ep, NULL, e)); if (BAD) { t_err(e); return 0; } m = msg(c); ST("WsSendMessage", WsSendMessage(c, m, &w_desc, WS_WRITE_REQUIRED_VALUE, &v, sizeof v, NULL, e)); if (BAD) { t_err(e); return 0; }
    m = msg(c); ST("WsReceiveMessage", WsReceiveMessage(c, m, d, 1, WS_RECEIVE_REQUIRED_MESSAGE, WS_READ_REQUIRED_VALUE, NULL, &got, sizeof got, NULL, NULL, e)); if (BAD) t_err(e); return 0;
}
/* one row: what goes out is shown as the Authorization headers only */
static void t_go(int https, int limit)
{
    int i, k, n; x_start(); x_reset(); x_proxy = 0; _snwprintf(w_url, 80, L"%hs://127.0.0.1:%d/q", places[1 + https], x_port); in_thread(t_use, (DWORD)limit); Sleep(x_conns ? 30 : 5); SAY("the_server:connections=%ld %s", x_conns, x_how); n = x_n < (LONG)sizeof x_wire ? (int)x_n : (int)sizeof x_wire;
    for (i = k = 0; i + 15 < n; i++) { if (!memcmp(x_wire + i, "POST ", 5)) SAY("request%d ", ++k); if (!memcmp(x_wire + i, "uthorization: ", 14)) { char a[40]; int j; for (j = 0; j < 39 && i + 14 + j < n && x_wire[i + 14 + j] > 31; j++) a[j] = (char)x_wire[i + 14 + j]; a[j] = 0; SAY("%s:%s ", i > 7 && !memcmp(x_wire + i - 7, "Proxy-A", 7) ? "proxy" : "service", a); } } x_row();
}
static void t_listen(void) { WS_LISTENER *l = NULL; WS_STRING u; WCHAR w[80]; int port; ST("WsCreateListener", WsCreateListener(WS_CHANNEL_TYPE_REPLY, WS_HTTP_CHANNEL_BINDING, NULL, 0, &t_sd, &l, NULL)); if (BAD) return; closesocket(any_port(&port)); _snwprintf(w, 80, L"http://127.0.0.1:%d/q", port); u = wstr(w); ST("WsOpenListener", WsOpenListener(l, &u, NULL, NULL)); if (!BAD) WsCloseListener(l, NULL, NULL); WsFreeListener(l); }
static void grp_ids(int arg)
{
    (void)arg;
    INFO("binding_properties", "REQUIRE_SSL_CLIENT_CERT=%d REQUIRE_SERVER_AUTH=%d ALLOW_ANONYMOUS_CLIENTS=%d HTTP_HEADER_AUTH_SCHEME=%d TARGET=%d BASIC_REALM=%d CERT_FAILURES_TO_IGNORE=%d DISALLOWED_SECURE_PROTOCOLS=%d", WS_SECURITY_BINDING_PROPERTY_REQUIRE_SSL_CLIENT_CERT, WS_SECURITY_BINDING_PROPERTY_REQUIRE_SERVER_AUTH, WS_SECURITY_BINDING_PROPERTY_ALLOW_ANONYMOUS_CLIENTS, WS_SECURITY_BINDING_PROPERTY_HTTP_HEADER_AUTH_SCHEME, WS_SECURITY_BINDING_PROPERTY_HTTP_HEADER_AUTH_TARGET, WS_SECURITY_BINDING_PROPERTY_HTTP_HEADER_AUTH_BASIC_REALM, WS_SECURITY_BINDING_PROPERTY_CERT_FAILURES_TO_IGNORE, WS_SECURITY_BINDING_PROPERTY_DISALLOWED_SECURE_PROTOCOLS);
    INFO("others", "scheme_NONE=%d BASIC=%d DIGEST=%d NTLM=%d NEGOTIATE=%d target_SERVICE=%d PROXY=%d extended_protection_policy=%d scenario=%d identities=%d subject_name_credential=%d thumbprint=%d custom=%d error_property_string_count=%d", WS_HTTP_HEADER_AUTH_SCHEME_NONE, WS_HTTP_HEADER_AUTH_SCHEME_BASIC, WS_HTTP_HEADER_AUTH_SCHEME_DIGEST, WS_HTTP_HEADER_AUTH_SCHEME_NTLM, WS_HTTP_HEADER_AUTH_SCHEME_NEGOTIATE, WS_HTTP_HEADER_AUTH_TARGET_SERVICE, WS_HTTP_HEADER_AUTH_TARGET_PROXY, WS_SECURITY_PROPERTY_EXTENDED_PROTECTION_POLICY, WS_SECURITY_PROPERTY_EXTENDED_PROTECTION_SCENARIO, WS_SECURITY_PROPERTY_SERVICE_IDENTITIES, WS_SUBJECT_NAME_CERT_CREDENTIAL_TYPE, WS_THUMBPRINT_CERT_CREDENTIAL_TYPE, WS_CUSTOM_CERT_CREDENTIAL_TYPE, WS_ERROR_PROPERTY_STRING_COUNT);
}
static void grp_scheme(int arg)
{
    static const int sc[] = { 0, 1, 2, 4, 6, 8, 16, 24, 25, 31, 32, 34, 64 }, tg[] = { 0, 1, 2, 3 }; static const int two[][4] = { { 1, 2, 2, 2 }, { 1, 16, 2, 16 }, { 1, 2, 2, 16 }, { 1, 2, 1, 2 }, { 1, 2, 1, 16 }, { 2, 2, 2, 2 }, { 2, 2, 1, 2 }, { 1, 1, 2, 1 }, { 1, 2, 0, 2 } }; int s, t, k, l; (void)arg;
    for (t = 0; t < 4; t++) for (s = 0; s < 13; s++) if (CASE("client.target_%s.scheme_%d", t ? t == 1 ? "1(service)" : t == 2 ? "2(proxy)" : "3" : "not_given", sc[s])) { t_new(); t_bind(3, &t_win); t_prop(SCHEME, (ULONG)sc[s]); if (tg[t]) t_prop(TARGET, (ULONG)tg[t]); t_sec(1, 1, 4); t_go(0, 3000); }
    for (k = 0; k < 9; k++) if (CASE("client.two_bindings.target_%d_scheme_%d.target_%d_scheme_%d", two[k][0], two[k][1], two[k][2], two[k][3])) { t_new(); for (l = 0; l < 2; l++) { t_bind(3, &t_win); t_prop(SCHEME, (ULONG)two[k][2 * l + 1]); if (two[k][2 * l]) t_prop(TARGET, (ULONG)two[k][2 * l]); } t_sec(1, 1, 4); t_go(0, 3000); }
    for (t = 0; t < 3; t++) for (s = 0; s < 13; s++) if (CASE("listener.target_%s.scheme_%d", t ? t == 1 ? "1(service)" : "2(proxy)" : "not_given", sc[s])) { t_new(); t_bind(3, NULL); t_prop(SCHEME, (ULONG)sc[s]); if (tg[t]) t_prop(TARGET, (ULONG)tg[t]); t_sec(1, 1, 4); x_reset(); t_listen(); x_row(); }
}
static void grp_prop(int arg)
{
    int i, v, z; static const int zs[] = { 4, 8, 16 }; (void)arg;
    for (i = 1; i <= 23; i++) for (v = 0; v < 2; v++) if (CASE("SSL.property_%d.value_%d", i, v)) { t_new(); t_bind(1, NULL); if (i != IGNORE_FAILURES) t_prop(IGNORE_FAILURES, 31); t_prop(i, (ULONG)v); t_go(1, 3000); }
    for (i = 1; i <= 23; i++) for (v = 0; v < 2; v++) if (CASE("HEADER_AUTH.property_%d.value_%d", i, v)) { t_new(); t_bind(3, &t_win); t_prop(i, (ULONG)v); t_sec(1, 1, 4); t_go(0, 3000); }
    for (z = 0; z < 3; z++) for (i = 2; i <= 13; i++) for (v = 0; v < 3; v++) if (CASE("SSL.security_property_%d.value_%d.size_%d", i, v, zs[z])) { t_new(); t_bind(1, NULL); t_prop(IGNORE_FAILURES, 31); t_sec(i, (ULONG)v, zs[z]); t_go(1, 3000); }
    for (i = 10; i <= 12; i++) for (z = 0; z < 2; z++) if (CASE("no_binding.security_property_%d.size_%d", i, zs[z])) { t_new(); t_sec(i, 1, zs[z]); t_go(0, 3000); }
}
typedef struct { ULONG type, store; WS_STRING name, what; } QCertCred; typedef struct { ULONG type; void *cb, *state, *issuers, *issuers_state; } QCustom;
static PCCERT_CONTEXT t_cc; static volatile LONG t_asked;
static HRESULT CALLBACK t_give(void *st, const WS_ENDPOINT_ADDRESS *a, const WS_STRING *via, const CERT_CONTEXT **c, WS_ERROR *e) { (void)st; (void)a; (void)via; (void)e; InterlockedIncrement(&t_asked); *c = t_cc ? CertDuplicateCertificateContext(t_cc) : NULL; return S_OK; }
static void grp_cert(int arg)
{
    static const struct { const char *n; int type; ULONG store; const WCHAR *st, *what; } c[] = { { "subject_name.CURRENT_USER", 1, 0x10000, L"MY", L"q1440client" }, { "subject_name.CN=.CURRENT_USER", 1, 0x10000, L"MY", L"CN=q1440client" }, { "subject_name.location_1", 1, 1, L"MY", L"q1440client" }, { "subject_name.LOCAL_MACHINE", 1, 0x20000, L"MY", L"q1440client" }, { "subject_name.location_0", 1, 0, L"MY", L"q1440client" }, { "subject_name.nobody", 1, 0x10000, L"MY", L"q1440nobody" }, { "subject_name.no_such_store", 1, 0x10000, L"q1440nostore", L"q1440client" }, { "thumbprint", 2, 0x10000, L"MY", NULL }, { "thumbprint.wrong", 2, 0x10000, L"MY", L"0123456789012345678901234567890123456789" }, { "callback", 3, 0, NULL, NULL }, { "callback.gives_NULL", 3, 0, NULL, L"" }, { "type_0", 0, 0x10000, L"MY", L"q1440client" } };
    int k; (void)arg; for (k = 0; k < 12; k++) if (CASE("%s", c[k].n)) {
        static QCertCred q; static QCustom u; static WCHAR th[50]; HCERTSTORE st; x_start(); x_reset(); client_cert(1); t_asked = 0; t_cc = NULL; st = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, 0x10000 | CERT_STORE_READONLY_FLAG, L"MY"); if (st) t_cc = CertFindCertificateInStore(st, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_STR_W, L"q1440client", NULL); if (!t_cc) { SKIPROW("no_client_certificate"); client_cert(0); continue; }
        { BYTE h[20]; DWORD n = 20; int i; CertGetCertificateContextProperty(t_cc, CERT_HASH_PROP_ID, h, &n); for (i = 0; i < 20; i++) _snwprintf(th + 2 * i, 3, L"%02X", h[i]); } if (k == 10) t_cc = NULL;
        q.type = (ULONG)c[k].type; q.store = c[k].store; if (c[k].st) q.name = wstr(c[k].st); q.what = wstr(c[k].what ? c[k].what : th); memset(&u, 0, sizeof u); u.type = 3; *(void **)&u.cb = (void *)(ULONG_PTR)t_give;
        t_new(); t_bind(1, c[k].type == 3 ? (void *)&u : (void *)&q); t_prop(IGNORE_FAILURES, 31); t_text = 1; x_proxy = 0; t_go(1, 5000); client_cert(0); }
}
static void grp_ask(int k) { static const char *const an[] = { "S_OK_and_FALSE", "S_OK_and_TRUE", "E_FAIL", "E_FAIL_and_TRUE", "S_FALSE_and_FALSE", "no_callback", "S_OK_untouched" }; static const int md[] = { 1, 0, 2, 5, 3, 4, 6 }; int i; start(); f_tcp = k != 1; f_how = k > 0; for (i = 0; i < (k ? 4 : 7); i++) if (CASE("%s", an[md[i]])) { a_mode = md[i]; x_reset(); in_thread(use_auth, 5000); x_row(); NEXT_PROCESS(); } }
static const Group groups[] = { { "ids", grp_ids, 0, 0, 3000 }, { "ask_tcp", grp_ask, 0, 0, 20000 }, { "raw_http", grp_ask, 1, 0, 22000 }, { "raw_tcp", grp_ask, 2, 0, 22000 }, { "scheme", grp_scheme, 0, 0, 25000 }, { "cert", grp_cert, 0, 0, 20000 }, { "prop", grp_prop, 0, 0, 25000 } };
int main(int argc, char **argv) { (void)main_150; (void)grp_ldap; (void)grp_ws2; (void)one_case; (void)grp_client; (void)grp_enums; (void)grp_listen; (void)grp_tmpl; (void)grp_accept; (void)grp_auth; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440ws3"); }
