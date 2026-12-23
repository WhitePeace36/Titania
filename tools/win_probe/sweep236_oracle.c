/*
 * sweep236_oracle.c - suite "q1440whr": question 268, addition 2: the object WinHttp.WinHttpRequest.5.1 against an http and an https server of this process.
 *   redirect  302 from https to http and back, with Option(12) and Option(6)
 *   protocols Option(9): values that are taken, what the ClientHello then offers, the version that comes about
 * The https server has a self-signed certificate, Option(4) = 0x3300 takes it. Helpers: sweep233_oracle.c. Frame and output: see q1440.h.
 */
#define Q233_PART
#include "sweep233_oracle.c"
typedef struct { DWORD ver, format, ncred; PCCERT_CONTEXT *cred; HCERTSTORE root; DWORD nmap; void **map; DWORD life, flags, npar; void *par; } QSchCred;
static volatile LONG r_to; static char r_log[1500];
static void rnote(const char *f, ...) { va_list a; size_t n; while (InterlockedExchange(&m_lk, 1)) Sleep(1); n = strlen(r_log); va_start(a, f); vsnprintf(r_log + n, sizeof r_log - n, f, a); va_end(a); InterlockedExchange(&m_lk, 0); }
/* the versions a ClientHello offers: the old field and the extension supported_versions */
static void hello(SOCKET s)
{
    BYTE b[4000]; int n = 0, i, k, len, end, any = 0; for (i = 0; i < 40; i++) { n = recv(s, (char *)b, sizeof b, MSG_PEEK); if (n >= 5 && n >= 5 + (b[3] << 8 | b[4])) break; Sleep(10); } if (n < 50) { rnote(" short_hello(%d)", n); return; }
    rnote(" hello(record=%02X%02X version=%02X%02X", b[1], b[2], b[9], b[10]); i = 43; i += 1 + b[i]; if (i + 2 >= n) goto out; i += 2 + (b[i] << 8 | b[i + 1]); if (i >= n) goto out; i += 1 + b[i]; if (i + 2 > n) goto out; len = b[i] << 8 | b[i + 1]; i += 2; end = i + len; if (end > n) end = n;
    while (i + 4 <= end) { int t = b[i] << 8 | b[i + 1], l = b[i + 2] << 8 | b[i + 3]; i += 4; if (t == 43 && i + l <= end) { rnote(" supported_versions="); for (k = 1; k + 1 < l; k += 2) if ((b[i + k] & 15) != 10) rnote("%s%02X%02X", any++ ? "," : "", b[i + k], b[i + k + 1]); } i += l; }
out:
    rnote(")");
}
static DWORD WINAPI rconn(void *p)
{
    Conn c; BYTE b[4000]; char f; int n; memset(&c, 0, sizeof c); c.s = (SOCKET)(ULONG_PTR)p; if (recv(c.s, &f, 1, MSG_PEEK) <= 0) goto out;
    if (f == 0x16) { SecPkgContext_ConnectionInfo ci; hello(c.s); if (!tls_on(&c)) { rnote(" handshake_fails"); goto out; } memset(&ci, 0, sizeof ci); QueryContextAttributesW(&c.x, SECPKG_ATTR_CONNECTION_INFO, &ci); rnote(" protocol=%lX", ci.dwProtocol); }
    for (;;) {
        char h[300], path[40] = ""; n = 0; do { if (n > 3900 || rd(&c, b + n, 1) != 1) goto out; n++; b[n] = 0; } while (n < 4 || memcmp(b + n - 4, "\r\n\r\n", 4)); sscanf((char *)b, "%*s %39s", path); rnote(" %s:%s", c.tls ? "https" : "http", path);
        if (path[1] == 'r') n = sprintf(h, "HTTP/1.1 302 Found\r\nLocation: %s://127.0.0.1:%d/target\r\nContent-Length: 5\r\n\r\nmoved", r_to ? "https" : "http", m_ports[r_to]); else n = sprintf(h, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\ndone"); wr(&c, (BYTE *)h, (DWORD)n);
    }
out:
    closesocket(c.s); return 0;
}
static DWORD WINAPI rsrv(void *p) { SOCKET s, l = (SOCKET)(ULONG_PTR)p; while ((s = accept(l, NULL, NULL)) != INVALID_SOCKET) CloseHandle(CreateThread(NULL, 0, rconn, (void *)(ULONG_PTR)s, 0, NULL)); return 0; }
static HRESULT w_err; /* the error in the EXCEPINFO */
static HRESULT inv(IDispatch *d, const WCHAR *name, WORD how, VARIANT *res, int n, VARIANT *args)       /* args in the order of the call */
{
    LPOLESTR nm = (LPOLESTR)name; DISPID id = 0, put = DISPID_PROPERTYPUT; DISPPARAMS dp; VARIANT rev[4]; EXCEPINFO e; UINT bad; int i; HRESULT h; memset(&dp, 0, sizeof dp); memset(&e, 0, sizeof e); w_err = 0; if ((h = IDispatch_GetIDsOfNames(d, &IID_NULL, &nm, 1, LOCALE_USER_DEFAULT, &id))) return h;
    for (i = 0; i < n; i++) rev[i] = args[n - 1 - i]; dp.cArgs = (UINT)n; dp.rgvarg = rev; if (how == DISPATCH_PROPERTYPUT) { dp.cNamedArgs = 1; dp.rgdispidNamedArgs = &put; } CALL(IDispatch_Invoke(d, id, &IID_NULL, LOCALE_USER_DEFAULT, how, &dp, res, &e, &bad)); w_err = e.scode; return g_exc ? (HRESULT)g_exc : (HRESULT)g_ret;
}
#define DOES(what, h_) do { HRESULT q_ = (h_); if (q_ == DISP_E_EXCEPTION) SAY("%s=exception_%08lX ", what, (DWORD)w_err); else SAY("%s=%08lX ", what, (DWORD)q_); } while (0)
static VARIANT vi(LONG l) { VARIANT v; VariantInit(&v); v.vt = VT_I4; v.lVal = l; return v; } static VARIANT vb(int b) { VARIANT v; VariantInit(&v); v.vt = VT_BOOL; v.boolVal = b ? VARIANT_TRUE : VARIANT_FALSE; return v; } static VARIANT vs(const WCHAR *s) { VARIANT v; VariantInit(&v); v.vt = VT_BSTR; v.bstrVal = SysAllocString(s); return v; }
static IDispatch *request(void) { IDispatch *d = NULL; CLSID c; HRESULT h = CLSIDFromProgID(L"WinHttp.WinHttpRequest.5.1", &c); if (!h) h = CoCreateInstance(&c, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&d); if (h) SAY("the_object=%08lX ", h); return d; }
static HRESULT put_opt(IDispatch *d, int i, VARIANT v) { VARIANT a[2]; a[0] = vi(i); a[1] = v; return inv(d, L"Option", DISPATCH_PROPERTYPUT, NULL, 2, a); }
static void get_opt(IDispatch *d, int i, const char *n) { VARIANT a[1], r; HRESULT h; a[0] = vi(i); VariantInit(&r); h = inv(d, L"Option", DISPATCH_PROPERTYGET, &r, 1, a); if (h) DOES(n, h); else if (r.vt == VT_I4) SAY("%s=%lX ", n, r.lVal); else if (r.vt == VT_BOOL) SAY("%s=%s ", n, r.boolVal ? "TRUE" : "FALSE"); else if (r.vt == VT_BSTR) SAY("%s=\"%ls\" ", n, r.bstrVal ? r.bstrVal : L""); else SAY("%s=vt_%d ", n, r.vt); }
static void send_it(IDispatch *d, const char *scheme, int port, const char *path) { VARIANT a[4], r; WCHAR u[80]; HRESULT h; _snwprintf(u, 80, L"%hs://127.0.0.1:%d/%hs", scheme, port, path); a[0] = vs(L"GET"); a[1] = vs(u); a[2] = vb(0); DOES("Open", inv(d, L"Open", DISPATCH_METHOD, NULL, 3, a)); DOES("Send", h = inv(d, L"Send", DISPATCH_METHOD, NULL, 0, NULL)); if (!h) { VariantInit(&r); h = inv(d, L"Status", DISPATCH_PROPERTYGET, &r, 0, NULL); if (h) DOES("Status", h); else SAY("Status=%ld ", r.lVal); VariantInit(&r); h = inv(d, L"ResponseText", DISPATCH_PROPERTYGET, &r, 0, NULL); if (!h && r.vt == VT_BSTR) SAY("text=%ls ", r.bstrVal ? r.bstrVal : L"(null)"); } }
static void r_row(void) { Sleep(60); SAY("; the_servers:%s", r_log[0] ? r_log : " nothing"); g_ret = 0; g_exc = 0; ROWST("%s", m_o); }
static void grp_whr(int arg)
{
    static const LONG pv[] = { 0, 8, 0x20, 0x28, 0x80, 0x200, 0x800, 0x2000, 0x2800, 0xA80, 0x2A80, 0x40000000, -1, 0x1000, 0x400 }; static const char *const tri[] = { "default", "FALSE", "TRUE" }; int i, k, dir; IDispatch *d; QSchCred sc; (void)arg; OleInitialize(NULL); start(); if (!m_make_cert()) { INFO("setup", "no certificate"); return; }
    memset(&sc, 0, sizeof sc); sc.ver = 5; sc.ncred = 1; sc.cred = &m_cert; { CredHandle c; LONG e = AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &sc, NULL, NULL, &c, NULL); if (!e) y_cred = c; INFO("setup", "server_credentials_with_the_defaults=%08lX", e); }
    for (i = 0; i < 2; i++) { SOCKET l; struct sockaddr_in a; int al = sizeof a; l = socket(AF_INET, SOCK_STREAM, 0); memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); bind(l, (struct sockaddr *)&a, sizeof a); listen(l, 20); getsockname(l, (struct sockaddr *)&a, &al); m_ports[i] = ntohs(a.sin_port); CloseHandle(CreateThread(NULL, 0, rsrv, (void *)(ULONG_PTR)l, 0, NULL)); }
#define NEWCASE m_o[0] = r_log[0] = 0; if (!(d = request())) { g_exc = 0; ROWST("%s", m_o); continue; }
    if (CASE("options_of_a_new_object")) do { char n[20]; NEWCASE for (i = 0; i < 20; i++) { sprintf(n, "%d", i); get_opt(d, i, n); } g_ret = 0; g_exc = 0; ROWST("%s", m_o); } while (0);
    for (dir = 0; dir < 3; dir++) for (i = 0; i < 3; i++) for (k = 0; k < 3; k++) if (CASE("redirect.%s.HttpsToHttpRedirects_%s.EnableRedirects_%s", dir == 0 ? "https_to_http" : dir == 1 ? "http_to_https" : "http_to_http", tri[i], tri[k])) { NEWCASE r_to = dir == 1; DOES("Option4", put_opt(d, 4, vi(0x3300))); if (i) DOES("Option12", put_opt(d, 12, vb(i == 2))); if (k) DOES("Option6", put_opt(d, 6, vb(k == 2))); send_it(d, dir ? "http" : "https", m_ports[dir == 0], "redirect"); IDispatch_Release(d); r_row(); }
    for (i = -1; i < 15; i++) if (i < 0 ? CASE("protocols.never_set") : CASE("protocols.put_%lX", pv[i])) { NEWCASE DOES("Option4", put_opt(d, 4, vi(0x3300))); get_opt(d, 9, "Option9_before"); if (i >= 0) { DOES("put", put_opt(d, 9, vi(pv[i]))); get_opt(d, 9, "Option9_now"); } send_it(d, "https", m_ports[1], "plain"); IDispatch_Release(d); r_row(); }
    if (CASE("protocols.put_after_Open")) do { VARIANT a[4]; WCHAR u[80]; NEWCASE DOES("Option4", put_opt(d, 4, vi(0x3300))); _snwprintf(u, 80, L"https://127.0.0.1:%d/x", m_ports[1]); a[0] = vs(L"GET"); a[1] = vs(u); a[2] = vb(0); DOES("Open", inv(d, L"Open", DISPATCH_METHOD, NULL, 3, a)); DOES("put_2000", put_opt(d, 9, vi(0x2000))); get_opt(d, 9, "Option9_now"); DOES("Send", inv(d, L"Send", DISPATCH_METHOD, NULL, 0, NULL)); send_it(d, "https", m_ports[1], "plain"); IDispatch_Release(d); r_row(); } while (0);
    for (i = 0; i < 4; i++) if (CASE("certificate.Option4_%X", i == 0 ? 0 : i == 1 ? 0x100 : i == 2 ? 0x1000 : 0x3300)) { NEWCASE if (i) DOES("Option4", put_opt(d, 4, vi(i == 1 ? 0x100 : i == 2 ? 0x1000 : 0x3300))); get_opt(d, 4, "Option4_now"); send_it(d, "https", m_ports[1], "plain"); IDispatch_Release(d); r_row(); }
}
#ifndef Q236_PART
static const Group groups[] = { { "whr", grp_whr, 0, 0, 80000 } };
int main(int argc, char **argv) { (void)main_150; (void)grp_ldap; (void)grp_ws2; (void)one_case; (void)y_cert; (void)grp_doc; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440whr"); }
#endif
