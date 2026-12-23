/*
 * sweep243_oracle.c - suite "q1440redir": question 268, addition 4.
 *   winhttp   WinHTTP itself: a 302 from https to http and back, with every redirect policy; a user and password in the new address (option 100)
 *   wininet   the same with WinINet and its flags
 *   cred      WinHttpRequest.SetCredentials and WinHttpSetCredentials: what goes out with the first request, and at servers that ask with
 *             Basic, Digest, NTLM; a user and password in the address (Option 19)
 * Servers and the object: sweep236_oracle.c. Frame and output: see q1440.h.
 */
#define Q236_PART
#include "sweep236_oracle.c"
static const char *a_head(const char *b, const char *name) { static char o[2][300]; static int k; char *r = o[k++ & 1]; const char *p; size_t n = strlen(name); r[0] = 0; for (p = b; *p; p++) if ((p == b || p[-1] == '\n') && !_strnicmp(p, name, n)) { size_t i = 0; for (p += n; *p == ' '; p++) ; while (*p && *p != '\r' && i < 290) r[i++] = *p++; r[i] = 0; break; } return r; }
/* the header without what changes from run to run */
static void a_note(const char *kind, const char *v)
{
    if (!*v) return; if (!_strnicmp(v, "Digest", 6)) { const char *p = v + 6; rnote("[%s: Digest", kind); while (*p) { char key[30]; int i = 0; while (*p == ' ' || *p == ',') p++; while (*p && *p != '=' && i < 28) key[i++] = *p++; key[i] = 0; rnote(" %s", key); if (*p == '=') p++; if (*p == '"') { for (p++; *p && *p != '"'; p++) ; if (*p) p++; } else while (*p && *p != ',') p++; } rnote("]"); return; }
    if (!_strnicmp(v, "NTLM ", 5) || !_strnicmp(v, "Negotiate ", 10)) { const char *t = strchr(v, ' ') + 1; rnote("[%s: %.*s %s]", kind, (int)(t - v - 1), v, !strncmp(t, "TlRMTVNTUAAB", 12) ? "NTLM_type_1" : !strncmp(t, "TlRMTVNTUAAD", 12) ? "NTLM_type_3" : "other_token"); return; } rnote("[%s: %s]", kind, v);
}
static DWORD WINAPI aconn(void *p)
{
    Conn c; BYTE b[8000]; char f; int n; memset(&c, 0, sizeof c); c.s = (SOCKET)(ULONG_PTR)p; if (recv(c.s, &f, 1, MSG_PEEK) <= 0) goto out; if (f == 0x16 && !tls_on(&c)) { rnote(" handshake_fails"); goto out; }
    for (;;) {
        char h[700], path[40] = "", verb[12] = ""; const char *au, *ask = NULL; n = 0; do { if (n > 7900 || rd(&c, b + n, 1) != 1) goto out; n++; b[n] = 0; } while (n < 4 || memcmp(b + n - 4, "\r\n\r\n", 4)); sscanf((char *)b, "%11s %39s", verb, path); rnote(" %s:%s", c.tls ? "https" : "http", path); au = a_head((char *)b, "Authorization:"); a_note("Authorization", au); a_note("Cookie", a_head((char *)b, "Cookie:"));
        if (!*au) ask = !strcmp(path, "/basic") ? "WWW-Authenticate: Basic realm=\"r\"\r\n" : !strcmp(path, "/digest") ? "WWW-Authenticate: Digest realm=\"r\", qop=\"auth\", algorithm=MD5, nonce=\"abcdef0123456789\"\r\n" : !strcmp(path, "/ntlm") ? "WWW-Authenticate: NTLM\r\n" : !strcmp(path, "/negotiate") ? "WWW-Authenticate: Negotiate\r\n" : !strcmp(path, "/all") ? "WWW-Authenticate: Negotiate\r\nWWW-Authenticate: NTLM\r\nWWW-Authenticate: Digest realm=\"r\", qop=\"auth\", algorithm=MD5, nonce=\"abcdef0123456789\"\r\nWWW-Authenticate: Basic realm=\"r\"\r\n" : !strcmp(path, "/digest_basic") ? "WWW-Authenticate: Digest realm=\"r\", qop=\"auth\", algorithm=MD5, nonce=\"abcdef0123456789\"\r\nWWW-Authenticate: Basic realm=\"r\"\r\n" : NULL;
        if (ask) n = sprintf(h, "HTTP/1.1 401 Unauthorized\r\n%sContent-Length: 2\r\n\r\nno", ask);
        else if (!strncmp(path, "/to_", 4)) { int sec = !strncmp(path + 4, "https", 5); n = sprintf(h, "HTTP/1.1 302 Found\r\nLocation: %s://%s127.0.0.1:%d/%s\r\nX-Mine: yes\r\nSet-Cookie: q=1\r\nContent-Length: 5\r\n\r\nmoved", sec ? "https" : "http", strstr(path, "_user") ? "user1:hunter2@" : "", m_ports[sec], strstr(path, "_user") ? "basic" : "target"); }
        else n = sprintf(h, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\ndone");
        wr(&c, (BYTE *)h, (DWORD)n);
    }
out:
    closesocket(c.s); return 0;
}
static DWORD WINAPI asrv(void *p) { SOCKET s, l = (SOCKET)(ULONG_PTR)p; while ((s = accept(l, NULL, NULL)) != INVALID_SOCKET) CloseHandle(CreateThread(NULL, 0, aconn, (void *)(ULONG_PTR)s, 0, NULL)); return 0; }
static int a_up(void)
{
    QSchCred sc; CredHandle c; int i; if (m_ports[0]) return 1; OleInitialize(NULL); start(); if (!m_make_cert()) return 0; memset(&sc, 0, sizeof sc); sc.ver = 5; sc.ncred = 1; sc.cred = &m_cert; if (!AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &sc, NULL, NULL, &c, NULL)) y_cred = c;
    for (i = 0; i < 2; i++) { SOCKET l; struct sockaddr_in a; int al = sizeof a; l = socket(AF_INET, SOCK_STREAM, 0); memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); bind(l, (struct sockaddr *)&a, sizeof a); listen(l, 20); getsockname(l, (struct sockaddr *)&a, &al); m_ports[i] = ntohs(a.sin_port); CloseHandle(CreateThread(NULL, 0, asrv, (void *)(ULONG_PTR)l, 0, NULL)); } return 1;
}
static int throwaway(void) { char v[8] = ""; if (GetEnvironmentVariableA("GITHUB_ACTIONS", v, 8) && !strcmp(v, "true")) return 1; return GetEnvironmentVariableA("Q1440_THROWAWAY", v, 8) && !strcmp(v, "1"); }
/* our certificate in the machine's Root store, or away again: InternetOpenUrl cannot be told to ignore an unknown root */
static void a_trust(int on) { static PCCERT_CONTEXT in; HCERTSTORE st; if (!on) { if (in) CertDeleteCertificateFromStore(in); in = NULL; return; } if (in || !throwaway()) return; st = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE, L"ROOT"); if (!st || !CertAddCertificateContextToStore(st, m_cert, CERT_STORE_ADD_REPLACE_EXISTING, &in)) SAY("the_certificate_does_not_go_into_Root(%lu) ", GetLastError()); }
/* a call that gives TRUE or an error */
#define TF(what, expr) do { CALL(expr); if (g_exc) SAY("%s=raised_%08lX ", what, g_exc); else if (g_ret) SAY("%s=1 ", what); else SAY("%s=0/%lu ", what, g_err); } while (0)
static void a_wide(const char *what, const WCHAR *w) { char port[2][8], b[300]; int i, k; char *p; sprintf(port[0], ":%d", m_ports[0]); sprintf(port[1], ":%d", m_ports[1]); for (i = 0; w[i] && i < 290; i++) b[i] = w[i] > 31 && w[i] < 127 ? (char)w[i] : '|'; b[i] = 0; for (k = 0; k < 2; k++) while ((p = strstr(b, port[k]))) { size_t n = strlen(port[k]), m = k ? 6 : 5; if (n < m) break; memcpy(p, k ? ":HTTPS" : ":HTTP", m); memmove(p + m, p + n, strlen(p + n) + 1); } SAY("%s=%s ", what, b); }

/* ==== WinHTTP; its header and that of WinINet do not go together ==== */
typedef void *HI; static HMODULE wh; static volatile LONG h_redirects, h_secure;
#define WH(t, n) ((t)GET(wh, n))
typedef HI (WINAPI *who_t)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD); typedef HI (WINAPI *whc_t)(HI, const WCHAR *, WORD, DWORD); typedef HI (WINAPI *whr_t)(HI, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR **, DWORD); typedef BOOL (WINAPI *whso_t)(HI, DWORD, void *, DWORD); typedef BOOL (WINAPI *whs_t)(HI, const WCHAR *, DWORD, void *, DWORD, DWORD, DWORD_PTR); typedef BOOL (WINAPI *whrr_t)(HI, void *); typedef BOOL (WINAPI *whq_t)(HI, DWORD, const WCHAR *, void *, DWORD *, DWORD *); typedef BOOL (WINAPI *whrd_t)(HI, void *, DWORD, DWORD *); typedef BOOL (WINAPI *whcr_t)(HI, DWORD, DWORD, const WCHAR *, const WCHAR *, void *); typedef BOOL (WINAPI *whcl_t)(HI); typedef void *(WINAPI *whcb_t)(HI, void *, DWORD, DWORD_PTR);
static void CALLBACK h_told(HI h, DWORD_PTR c, DWORD st, void *info, DWORD n) { (void)h; (void)c; (void)info; (void)n; if (st == 0x4000) InterlockedIncrement(&h_redirects); if (st == 0x10000) InterlockedIncrement(&h_secure); }
static void h_status(HI r) { DWORD st = 0, n = sizeof st, got = 0; WCHAR w[300]; char b[20] = ""; TF("status_query", WH(whq_t, "WinHttpQueryHeaders")(r, 19 | 0x20000000, NULL, &st, &n, NULL)); if (g_ret) SAY("status=%lu ", st); n = sizeof w; if (WH(whq_t, "WinHttpQueryHeaders")(r, 33, NULL, w, &n, NULL)) a_wide("Location", w); n = sizeof w; if (WH(whq_t, "WinHttpQueryHeaders")(r, 65535, L"X-Mine", w, &n, NULL)) a_wide("X-Mine", w); n = sizeof w; if (WH(whso_t, "WinHttpQueryOption") && ((BOOL(WINAPI *)(HI, DWORD, void *, DWORD *))GET(wh, "WinHttpQueryOption"))(r, 34, w, &n)) a_wide("url_now", w); if (WH(whrd_t, "WinHttpReadData")(r, b, 15, &got) && got) { b[got] = 0; SAY("body=%s ", b); } }
/* policy: -1 not set; reject: -1, 0, 1 option 100; auth: 0, or the scheme for WinHttpSetCredentials */
static void h_get(int https, const char *path, int policy, int reject, DWORD auth)
{
    HI s, c, r; DWORD v; WCHAR w[60]; h_redirects = h_secure = 0; s = WH(who_t, "WinHttpOpen")(L"q", 1, NULL, NULL, 0); if (policy >= 0) { v = (DWORD)policy; TF("option_88", WH(whso_t, "WinHttpSetOption")(s, 88, &v, 4)); } if (reject >= 0) { v = (DWORD)reject; TF("option_100", WH(whso_t, "WinHttpSetOption")(s, 100, &v, 4)); }
    c = WH(whc_t, "WinHttpConnect")(s, L"127.0.0.1", (WORD)m_ports[https], 0); _snwprintf(w, 60, L"%hs", path); r = WH(whr_t, "WinHttpOpenRequest")(c, L"GET", w, NULL, NULL, NULL, https ? 0x800000 : 0); WH(whcb_t, "WinHttpSetStatusCallback")(r, (void *)(ULONG_PTR)h_told, 0xFFFFFFFF, 0); v = 0x3300; if (https || strstr(path, "https")) TF("option_31", WH(whso_t, "WinHttpSetOption")(r, 31, &v, 4));
    if (auth) TF("WinHttpSetCredentials", WH(whcr_t, "WinHttpSetCredentials")(r, 0, auth, L"user1", L"hunter2", NULL)); TF("send", WH(whs_t, "WinHttpSendRequest")(r, NULL, 0, NULL, 0, 0, 0)); if (g_ret) { TF("receive", WH(whrr_t, "WinHttpReceiveResponse")(r, NULL)); h_status(r); } SAY("redirect_notices=%ld secure_failures=%ld ", h_redirects, h_secure); WH(whcl_t, "WinHttpCloseHandle")(r); WH(whcl_t, "WinHttpCloseHandle")(c); WH(whcl_t, "WinHttpCloseHandle")(s);
}
static const char *const dirs[] = { "https_to_http", "http_to_https", "http_to_http", "https_to_https" };
#define FRESH() do { if (!a_up()) { SKIPROW("no_certificate"); return; } m_o[0] = r_log[0] = 0; } while (0)
static void grp_winhttp(int arg)
{
    static const char *const pn[] = { "default", "0(NEVER)", "1(DISALLOW_HTTPS_TO_HTTP)", "2(ALWAYS)", "3" }, *const paths[] = { "/to_http", "/to_https", "/to_http", "/to_https" }; int d, k; (void)arg; wh = LoadLibraryW(L"winhttp.dll");
    for (d = 0; d < 4; d++) for (k = 0; k < 5; k++) if (CASE("%s.policy_%s", dirs[d], pn[k])) { FRESH(); h_get(d == 0 || d == 3, paths[d], k - 1, -1, 0); r_row(); }
    for (k = 0; k < 3; k++) if (CASE("user_and_password_in_the_new_address.option_100_%s", k ? k == 1 ? "FALSE" : "TRUE" : "not_set")) { FRESH(); h_get(0, "/to_http_user", -1, k - 1, 0); r_row(); }
    for (k = 0; k < 3; k++) if (CASE("WinHttpCrackUrl.user_and_password.option_100_%s", k ? k == 1 ? "FALSE" : "TRUE" : "not_set")) { struct { DWORD cb; WCHAR *sch; DWORD ns; int sc; WCHAR *h; DWORD nh; WORD port; WCHAR *u; DWORD nu; WCHAR *p; DWORD np; WCHAR *path; DWORD npa; WCHAR *x; DWORD nx; } u; m_o[0] = 0; memset(&u, 0, sizeof u); u.cb = sizeof u; u.nh = u.nu = u.np = u.npa = (DWORD)-1; CALL(((BOOL(WINAPI *)(const WCHAR *, DWORD, DWORD, void *))GET(wh, "WinHttpCrackUrl"))(L"http://user1:hunter2@127.0.0.1/x", 0, k == 2 ? 0x4000 : 0, &u)); ROW("host_chars=%lu user_chars=%lu password_chars=%lu%s", u.nh, u.nu, u.np, k == 2 ? " (flags 4000)" : ""); }
}

/* ==== WinINet ==== */
typedef HI (WINAPI *wio_t)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD); typedef HI (WINAPI *wic_t)(HI, const WCHAR *, WORD, const WCHAR *, const WCHAR *, DWORD, DWORD, DWORD_PTR); typedef HI (WINAPI *wir_t)(HI, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR **, DWORD, DWORD_PTR); typedef BOOL (WINAPI *wis_t)(HI, const WCHAR *, DWORD, void *, DWORD); typedef HI (WINAPI *wiu_t)(HI, const WCHAR *, const WCHAR *, DWORD, DWORD, DWORD_PTR);
static HMODULE wi; static int i_mode, i_dir, i_url; static HI i_s;
static void i_status(HI r) { DWORD st = 0, n = sizeof st, got = 0; WCHAR w[300]; char b[20] = ""; TF("status_query", ((BOOL(WINAPI *)(HI, DWORD, void *, DWORD *, DWORD *))GET(wi, "HttpQueryInfoW"))(r, 19 | 0x20000000, &st, &n, NULL)); if (g_ret) SAY("status=%lu ", st); n = sizeof w; if (((BOOL(WINAPI *)(HI, DWORD, void *, DWORD *, DWORD *))GET(wi, "HttpQueryInfoW"))(r, 33, w, &n, NULL)) a_wide("Location", w); n = sizeof w; if (((BOOL(WINAPI *)(HI, DWORD, void *, DWORD *))GET(wi, "InternetQueryOptionW"))(r, 34, w, &n)) a_wide("url_now", w); if (((BOOL(WINAPI *)(HI, void *, DWORD, DWORD *))GET(wi, "InternetReadFile"))(r, b, 15, &got) && got) { b[got] = 0; SAY("body=%s ", b); } }
static DWORD WINAPI i_run(void *p)
{
    static const DWORD fl[] = { 0, 0x8000, 0x4000, 0xC000, 0x200000 }; int https = i_dir == 0 || i_dir == 3, to_s = i_dir == 1 || i_dir == 3; WCHAR w[80]; HI c, r; DWORD v = 0x3380, f = fl[i_mode] | 0x80000000 | 0x04000000 | (https ? 0x800000 : 0); (void)p;
    _snwprintf(w, 80, L"/to_%s", to_s ? L"https" : L"http"); if (i_url) { WCHAR u[120]; _snwprintf(u, 120, L"%s://127.0.0.1:%d%s", https ? L"https" : L"http", m_ports[https], w); CALL((r = ((wiu_t)GET(wi, "InternetOpenUrlW"))(i_s, u, NULL, 0, f | 0x3000, 0)) != NULL); SAY("InternetOpenUrl=%s/%lu ", g_ret ? "handle" : "NULL", g_err == SEED ? 0 : g_err); if (r) i_status(r); return 0; }
    c = ((wic_t)GET(wi, "InternetConnectW"))(i_s, L"127.0.0.1", (WORD)m_ports[https], NULL, NULL, 3, 0, 0); r = ((wir_t)GET(wi, "HttpOpenRequestW"))(c, L"GET", w, NULL, NULL, NULL, f, 0); TF("option_31", ((BOOL(WINAPI *)(HI, DWORD, void *, DWORD))GET(wi, "InternetSetOptionW"))(r, 31, &v, 4)); TF("send", ((wis_t)GET(wi, "HttpSendRequestW"))(r, NULL, 0, NULL, 0)); if (!g_ret && g_err != 12038 && g_err != 12045) { i_status(r); SAY("servers_so_far:%s | ", r_log); TF("send_again", ((wis_t)GET(wi, "HttpSendRequestW"))(r, NULL, 0, NULL, 0)); } i_status(r); return 0;
}
static void grp_wininet(int arg)
{
    static const char *const fn[] = { "flags_0", "IGNORE_REDIRECT_TO_HTTP", "IGNORE_REDIRECT_TO_HTTPS", "IGNORE_BOTH", "NO_AUTO_REDIRECT" }; (void)arg; wi = LoadLibraryW(L"wininet.dll");
    for (i_url = 0; i_url < 2; i_url++) for (i_dir = 0; i_dir < 4; i_dir++) for (i_mode = 0; i_mode < 5; i_mode++) { if (i_url && i_mode != 0 && i_mode != 3) continue; if (!CASE("%s.%s.%s", i_url ? "InternetOpenUrl" : "HttpSendRequest", dirs[i_dir], fn[i_mode])) continue; FRESH(); a_trust(i_url); if (!i_s) i_s = ((wio_t)GET(wi, "InternetOpenW"))(L"q", 1, NULL, NULL, 0); { HANDLE t = CreateThread(NULL, 0, i_run, NULL, 0, NULL); BOOL w = WaitForSingleObject(t, 5000) != 0; if (w) SAY("WAITS "); a_trust(0); r_row(); if (w) NEXT_PROCESS(); } }
}

/* ==== credentials that are set before the first request ==== */
static void grp_cred(int arg)
{
    static const char *const path[] = { "plain", "basic", "digest", "ntlm", "negotiate", "all", "digest_basic" }; static const DWORD sch[] = { 1, 8, 2, 0x10 }; static const char *const sn[] = { "BASIC", "DIGEST", "NTLM", "NEGOTIATE" }; int s, k, t; IDispatch *d; (void)arg; wh = LoadLibraryW(L"winhttp.dll");
    for (s = 0; s < 2; s++) for (k = 0; k < 7; k++) for (t = 0; t < 2; t++) if (CASE("SetCredentials%s.%s.%s", t ? "_FOR_PROXY" : "", s ? "https" : "http", path[k])) { VARIANT a[3]; if (t && k > 1) { m_o[0] = 0; SKIPROW("not_asked"); continue; } FRESH(); if (!(d = request())) { SKIPROW("no_object"); continue; } put_opt(d, 4, vi(0x3300)); { VARIANT o[3]; WCHAR u[80]; _snwprintf(u, 80, L"%hs://127.0.0.1:%d/%hs", s ? "https" : "http", m_ports[s], path[k]); o[0] = vs(L"GET"); o[1] = vs(u); o[2] = vb(0); DOES("Open", inv(d, L"Open", DISPATCH_METHOD, NULL, 3, o)); }
        a[0] = vs(L"user1"); a[1] = vs(L"hunter2"); a[2] = vi(t); DOES("SetCredentials", inv(d, L"SetCredentials", DISPATCH_METHOD, NULL, 3, a)); { HRESULT h; VARIANT r; DOES("Send", h = inv(d, L"Send", DISPATCH_METHOD, NULL, 0, NULL)); if (!h) { VariantInit(&r); inv(d, L"Status", DISPATCH_PROPERTYGET, &r, 0, NULL); SAY("Status=%ld ", r.lVal); } } rnote(" |second_request|"); { VARIANT o[3]; WCHAR u[80]; HRESULT h; VARIANT r; _snwprintf(u, 80, L"%hs://127.0.0.1:%d/plain", s ? "https" : "http", m_ports[s]); o[0] = vs(L"GET"); o[1] = vs(u); o[2] = vb(0); DOES("Open", inv(d, L"Open", DISPATCH_METHOD, NULL, 3, o)); DOES("Send", h = inv(d, L"Send", DISPATCH_METHOD, NULL, 0, NULL)); if (!h) { VariantInit(&r); inv(d, L"Status", DISPATCH_PROPERTYGET, &r, 0, NULL); SAY("Status=%ld ", r.lVal); } } IDispatch_Release(d); r_row(); }
    if (CASE("SetCredentials.before_Open")) { VARIANT a[3]; FRESH(); d = request(); if (d) { a[0] = vs(L"user1"); a[1] = vs(L"hunter2"); a[2] = vi(0); DOES("SetCredentials", inv(d, L"SetCredentials", DISPATCH_METHOD, NULL, 3, a)); send_it(d, "http", m_ports[0], "basic"); IDispatch_Release(d); } r_row(); }
    for (k = 0; k < 4; k++) for (s = 0; s < 2; s++) if (CASE("WinHttpSetCredentials.%s.%s", sn[k], s ? "basic" : "plain")) { FRESH(); h_get(0, s ? "/basic" : "/plain", -1, -1, sch[k]); r_row(); }
    for (k = 0; k < 3; k++) for (s = 0; s < 2; s++) if (CASE("address_with_user_and_password.Option19_%s.%s", k ? k == 1 ? "FALSE" : "TRUE" : "not_set", s ? "basic" : "plain")) { VARIANT o[3]; WCHAR u[100]; HRESULT h; VARIANT r; FRESH(); d = request(); if (!d) { SKIPROW("no_object"); continue; } if (k) DOES("Option19", put_opt(d, 19, vb(k == 2))); _snwprintf(u, 100, L"http://user1:hunter2@127.0.0.1:%d/%hs", m_ports[0], s ? "basic" : "plain"); o[0] = vs(L"GET"); o[1] = vs(u); o[2] = vb(0); DOES("Open", h = inv(d, L"Open", DISPATCH_METHOD, NULL, 3, o)); if (!h) { DOES("Send", h = inv(d, L"Send", DISPATCH_METHOD, NULL, 0, NULL)); if (!h) { VariantInit(&r); inv(d, L"Status", DISPATCH_PROPERTYGET, &r, 0, NULL); SAY("Status=%ld ", r.lVal); } } IDispatch_Release(d); r_row(); }
}
#ifndef Q243_PART
static const Group groups[] = { { "winhttp", grp_winhttp, 0, 0, 25000 }, { "wininet", grp_wininet, 0, 0, 40000 }, { "cred", grp_cred, 0, 0, 25000 } };
int main(int argc, char **argv) { (void)main_150; (void)grp_ldap; (void)grp_ws2; (void)one_case; (void)y_cert; (void)grp_doc; (void)grp_whr; (void)get_opt; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440redir"); }
#endif
