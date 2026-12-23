/*
 * sweep233_oracle.c - suite "q1440img": question 297, pictures and style sheets of an HTML document whose answers are odd.
 *   doc11, doc5   a document from http://127.0.0.1 (X-UA-Compatible IE=11 with a doctype, IE=5 without): <img> and <link> made by
 *                 createElement; the event, complete, readyState, width, fileSize, the applied rule, and what the servers were asked
 * One server of this process, one port for http and one for https; its certificate names 127.0.0.1 and localhost and is in the machine's
 * Root store for the cases "trusted" only. TLS server helpers: sweep177_oracle.c. Frame and output: see q1440.h.
 */
#define COBJMACROS
#define Q177_PART
#include "sweep177_oracle.c"
#include <ole2.h>
#include <mshtml.h>
#include <urlmon.h>
#ifdef _MSC_VER
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "urlmon.lib")
#pragma comment(lib, "uuid.lib")
#pragma comment(lib, "user32.lib")
#endif
static char m_o[3000];
#define SAY(...) snprintf(m_o + strlen(m_o), sizeof m_o - strlen(m_o), __VA_ARGS__)
static const BYTE m_gif[] = { 71, 73, 70, 56, 57, 97, 3, 0, 2, 0, 128, 0, 0, 255, 0, 0, 0, 0, 255, 44, 0, 0, 0, 0, 3, 0, 2, 0, 0, 2, 5, 4, 65, 16, 4, 81, 0, 59 };      /* 3x2 */
static const char m_css[] = "#t { color: #123456 }", m_bad[] = "GIF89a\x03\x00\x02\x00\x80garbage garbage", m_login[] = "<html><body>log in</body></html>";
enum { P_GIF, P_CSS, P_PINNED, P_LOGIN, P_BAD, P_NONE };
static const struct { const char *n; int css, status; const char *type; int body, nosniff, from, to, trust; } mc[] = {      /* from, to: 0 http, 1 https; to -1: no redirection */
    { "img.200.image_gif.picture", 0, 200, "image/gif", P_GIF, 0, 0, -1, 0 }, { "img.200.text_plain.pinned", 0, 200, "text/plain", P_PINNED, 0, 0, -1, 0 }, { "img.200.text_html.login_page", 0, 200, "text/html", P_LOGIN, 0, 0, -1, 0 }, { "img.200.image_gif.broken_body", 0, 200, "image/gif", P_BAD, 0, 0, -1, 0 },
    { "img.200.image_gif.empty_body", 0, 200, "image/gif", P_NONE, 0, 0, -1, 0 }, { "img.404.image_gif.picture", 0, 404, "image/gif", P_GIF, 0, 0, -1, 0 }, { "img.404.text_html.login_page", 0, 404, "text/html", P_LOGIN, 0, 0, -1, 0 }, { "img.200.text_plain.picture", 0, 200, "text/plain", P_GIF, 0, 0, -1, 0 }, { "img.200.text_plain.picture.nosniff", 0, 200, "text/plain", P_GIF, 1, 0, -1, 0 }, { "img.200.image_png.a_gif_picture", 0, 200, "image/png", P_GIF, 0, 0, -1, 0 }, { "img.200.text_html.picture", 0, 200, "text/html", P_GIF, 0, 0, -1, 0 }, { "img.200.no_type.picture", 0, 200, NULL, P_GIF, 0, 0, -1, 0 }, { "img.204.image_gif", 0, 204, "image/gif", P_NONE, 0, 0, -1, 0 },
    { "link.200.text_css.rule", 1, 200, "text/css", P_CSS, 0, 0, -1, 0 }, { "link.200.text_plain.rule", 1, 200, "text/plain", P_CSS, 0, 0, -1, 0 }, { "link.200.text_plain.rule.nosniff", 1, 200, "text/plain", P_CSS, 1, 0, -1, 0 }, { "link.200.text_html.login_page", 1, 200, "text/html", P_LOGIN, 0, 0, -1, 0 }, { "link.200.text_html.rule", 1, 200, "text/html", P_CSS, 0, 0, -1, 0 }, { "link.200.no_type.rule", 1, 200, NULL, P_CSS, 0, 0, -1, 0 }, { "link.200.text_css.empty_body", 1, 200, "text/css", P_NONE, 0, 0, -1, 0 }, { "link.200.text_plain.empty_body", 1, 200, "text/plain", P_NONE, 0, 0, -1, 0 }, { "link.404.text_css.rule", 1, 404, "text/css", P_CSS, 0, 0, -1, 0 },
    { "img.http_to_http", 0, 200, "image/gif", P_GIF, 0, 0, 0, 0 }, { "img.http_to_https.unknown_certificate", 0, 200, "image/gif", P_GIF, 0, 0, 1, 0 }, { "link.http_to_https.unknown_certificate", 1, 200, "text/css", P_CSS, 0, 0, 1, 0 }, { "img.https.unknown_certificate", 0, 200, "image/gif", P_GIF, 0, 1, -1, 0 },
    { "img.https.trusted", 0, 200, "image/gif", P_GIF, 0, 1, -1, 1 }, { "img.https_to_http.trusted", 0, 200, "image/gif", P_GIF, 0, 1, 0, 1 }, { "link.https_to_http.trusted", 1, 200, "text/css", P_CSS, 0, 1, 0, 1 }, { "img.http_to_https.trusted", 0, 200, "image/gif", P_GIF, 0, 0, 1, 1 }, { "link.http_to_https.trusted", 1, 200, "text/css", P_CSS, 0, 0, 1, 1 }, { "img.https_to_https.trusted", 0, 200, "image/gif", P_GIF, 0, 1, 1, 1 } };
static int m_mode, m_i, m_ports[2]; static char m_log[1200]; static volatile LONG m_lk; static PCCERT_CONTEXT m_cert;
static void mnote(const char *f, ...) { va_list a; size_t n; while (InterlockedExchange(&m_lk, 1)) Sleep(1); n = strlen(m_log); va_start(a, f); vsnprintf(m_log + n, sizeof m_log - n, f, a); va_end(a); InterlockedExchange(&m_lk, 0); }
static DWORD WINAPI mconn(void *p)
{
    Conn c; BYTE b[4000]; char f, *k, *e; int n; memset(&c, 0, sizeof c); c.s = (SOCKET)(ULONG_PTR)p;
    if (recv(c.s, &f, 1, MSG_PEEK) <= 0) goto out; if (f == 0x16 && !tls_on(&c)) { mnote(" https:handshake_fails"); goto out; }
    for (;;) {
        char h[700], ck[200] = "", path[60] = ""; const BYTE *body = NULL; DWORD len = 0; int second; n = 0; do { if (n > 3900 || rd(&c, b + n, 1) != 1) goto out; n++; b[n] = 0; } while (n < 4 || memcmp(b + n - 4, "\r\n\r\n", 4));
        sscanf((char *)b, "%*s %59s", path); for (k = (char *)b; *k; k++) if (!_strnicmp(k, "\r\ncookie: ", 10)) { snprintf(ck, sizeof ck, "%s", k + 10); if ((e = strchr(ck, '\r'))) *e = 0; break; }
        if (!strncmp(path, "/page", 5)) { static const char d11[] = "<!DOCTYPE html><html><head><title>q</title></head><body><div id=t>text</div></body></html>"; const char *d = m_mode == 11 ? d11 : d11 + 15; n = sprintf(h, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nX-UA-Compatible: IE=%d\r\nSet-Cookie: plain=1; path=/\r\nCache-Control: no-store\r\nContent-Length: %d\r\n\r\n%s", m_mode, (int)strlen(d), d); wr(&c, (BYTE *)h, (DWORD)n); continue; }
        if (strncmp(path, "/a", 2) && strncmp(path, "/b", 2)) { wr(&c, (const BYTE *)"HTTP/1.1 404 No\r\nContent-Length: 0\r\n\r\n", 38); continue; }
        second = path[1] == 'b'; mnote(" %s:%s(cookies:%s)", c.tls ? "https" : "http", second ? "second" : "first", ck[0] ? ck : "none");
        if (!second && mc[m_i].to >= 0) { n = sprintf(h, "HTTP/1.1 302 Found\r\nLocation: %s://127.0.0.1:%d/b%d_%d\r\n%sCache-Control: no-store\r\nContent-Length: 0\r\n\r\n", mc[m_i].to ? "https" : "http", m_ports[mc[m_i].to], m_i, m_mode, c.tls ? "Set-Cookie: safe=1; Secure; path=/\r\nSet-Cookie: loose=1; path=/\r\n" : ""); wr(&c, (BYTE *)h, (DWORD)n); continue; }
        switch (mc[m_i].body) { case P_GIF: body = m_gif; len = sizeof m_gif; break; case P_CSS: body = (const BYTE *)m_css; len = sizeof m_css - 1; break; case P_PINNED: body = (const BYTE *)"pinned"; len = 6; break; case P_LOGIN: body = (const BYTE *)m_login; len = sizeof m_login - 1; break; case P_BAD: body = (const BYTE *)m_bad; len = sizeof m_bad - 1; break; default: break; }
        n = sprintf(h, "HTTP/1.1 %d X\r\n", mc[m_i].status); if (mc[m_i].type) n += sprintf(h + n, "Content-Type: %s\r\n", mc[m_i].type); if (mc[m_i].nosniff) n += sprintf(h + n, "X-Content-Type-Options: nosniff\r\n"); n += sprintf(h + n, "Cache-Control: no-store\r\nContent-Length: %lu\r\n\r\n", len); if (len) memcpy(h + n, body, len); wr(&c, (BYTE *)h, (DWORD)n + len);
    }
out:
    closesocket(c.s); return 0;
}
static DWORD WINAPI msrv(void *p) { SOCKET s, l = (SOCKET)(ULONG_PTR)p; while ((s = accept(l, NULL, NULL)) != INVALID_SOCKET) CloseHandle(CreateThread(NULL, 0, mconn, (void *)(ULONG_PTR)s, 0, NULL)); return 0; }
static BOOL m_make_cert(void)
{
    static WCHAR cont[60]; CRYPT_KEY_PROV_INFO kpi; BYTE nm[128], san[200], ip[4] = { 127, 0, 0, 1 }; CERT_NAME_BLOB sub; HCRYPTKEY k; HCRYPTPROV cp; SCHANNEL_CRED a; CERT_ALT_NAME_ENTRY en[2]; CERT_ALT_NAME_INFO ai; CERT_EXTENSION ex; CERT_EXTENSIONS exs; DWORD n = sizeof san; memset(en, 0, sizeof en);
    en[0].dwAltNameChoice = CERT_ALT_NAME_IP_ADDRESS; en[0].IPAddress.cbData = 4; en[0].IPAddress.pbData = ip; en[1].dwAltNameChoice = CERT_ALT_NAME_DNS_NAME; en[1].pwszDNSName = (WCHAR *)L"localhost"; ai.cAltEntry = 2; ai.rgAltEntry = en; if (!CryptEncodeObject(X509_ASN_ENCODING, X509_ALTERNATE_NAME, &ai, san, &n)) return FALSE; ex.pszObjId = (char *)szOID_SUBJECT_ALT_NAME2; ex.fCritical = FALSE; ex.Value.cbData = n; ex.Value.pbData = san; exs.cExtension = 1; exs.rgExtension = &ex;
    sub.cbData = sizeof nm; sub.pbData = nm; CertStrToNameW(X509_ASN_ENCODING, L"CN=127.0.0.1", CERT_X500_NAME_STR, NULL, nm, &sub.cbData, NULL); _snwprintf(cont, 60, L"q1440m_%lu", GetCurrentProcessId()); if (!CryptAcquireContextW(&cp, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET)) return FALSE; CryptGenKey(cp, AT_KEYEXCHANGE, (2048u << 16) | CRYPT_EXPORTABLE, &k); CryptDestroyKey(k);
    memset(&kpi, 0, sizeof kpi); kpi.pwszContainerName = cont; kpi.pwszProvName = (WCHAR *)MS_ENH_RSA_AES_PROV_W; kpi.dwProvType = PROV_RSA_AES; kpi.dwKeySpec = AT_KEYEXCHANGE; { CRYPT_ALGORITHM_IDENTIFIER al; memset(&al, 0, sizeof al); al.pszObjId = (char *)szOID_RSA_SHA256RSA; if (!(m_cert = CertCreateSelfSignCertificate(cp, &sub, 0, &kpi, &al, NULL, NULL, &exs))) return FALSE; }
    memset(&a, 0, sizeof a); a.dwVersion = SCHANNEL_CRED_VERSION; a.cCreds = 1; a.paCred = &m_cert; a.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER; return AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &a, NULL, NULL, &y_cred, NULL) == 0;
}
typedef struct { IDispatch d; int hits; } Hit;
static HRESULT WINAPI hq(IDispatch *d, REFIID r, void **o) { if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IDispatch)) { *o = d; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI hr_(IDispatch *d) { (void)d; return 2; } static HRESULT WINAPI hc(IDispatch *d, UINT *n) { (void)d; *n = 0; return S_OK; } static HRESULT WINAPI hi(IDispatch *d, UINT i, LCID l, ITypeInfo **t) { (void)d; (void)i; (void)l; *t = NULL; return E_NOTIMPL; } static HRESULT WINAPI hn_(IDispatch *d, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)d; (void)r; (void)n; (void)c; (void)l; (void)id; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI hv(IDispatch *d, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *a) { (void)id; (void)r; (void)l; (void)f; (void)p; (void)e; (void)a; ((Hit *)d)->hits++; if (res) VariantInit(res); return S_OK; }
static IDispatchVtbl hvt = { hq, hr_, hr_, hc, hi, hn_, hv };
static void pump(DWORD ms) { MSG m; MsgWaitForMultipleObjects(0, NULL, FALSE, ms, QS_ALLINPUT); while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); } }
static char *narrow(BSTR b) { static char t[4][60]; static int k; char *s = t[k++ & 3]; snprintf(s, 60, "%ls", b ? b : L"(null)"); return s; }
static void m_case(IHTMLDocument2 *doc)
{
    Hit ok = { { &hvt }, 0 }, bad = { { &hvt }, 0 }; VARIANT vl, ve; WCHAR url[80]; BSTR tag, src, s = NULL; IHTMLElement *el = NULL; DWORD t0; int css = mc[m_i].css; HCERTSTORE root = NULL; PCCERT_CONTEXT in = NULL; m_o[0] = m_log[0] = 0;
    if (mc[m_i].trust) { root = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE, L"ROOT"); if (!root || !CertAddCertificateContextToStore(root, m_cert, CERT_STORE_ADD_REPLACE_EXISTING, &in)) SAY("the_certificate_does_not_go_into_Root(%lu) ", GetLastError()); }
    VariantInit(&vl); VariantInit(&ve); vl.vt = ve.vt = VT_DISPATCH; vl.pdispVal = &ok.d; ve.pdispVal = &bad.d; _snwprintf(url, 80, L"%hs://127.0.0.1:%d/a%d_%d", mc[m_i].from ? "https" : "http", m_ports[mc[m_i].from], m_i, m_mode); tag = SysAllocString(css ? L"link" : L"img"); src = SysAllocString(url);
    CALL(IHTMLDocument2_createElement(doc, tag, &el)); if (!el) { SAY("createElement=%08lX", (DWORD)g_ret); return; }
#define WAITEV for (t0 = GetTickCount(); !ok.hits && !bad.hits && GetTickCount() - t0 < 1800;) pump(50); pump(30); pump(30); SAY("event=%s", ok.hits && bad.hits ? "load_and_error" : ok.hits > 1 ? "load_twice" : ok.hits ? "load" : bad.hits ? "error" : "none")
    if (!css) {
        IHTMLImgElement *im = NULL; VARIANT_BOOL b = 0x55; LONG w = -1, hh = -1; IHTMLElement_QueryInterface(el, &IID_IHTMLImgElement, (void **)&im); if (!im) { SAY("no_IHTMLImgElement"); return; } IHTMLImgElement_put_onload(im, vl); IHTMLImgElement_put_onerror(im, ve); CALL(IHTMLImgElement_put_src(im, src)); if (g_ret || g_exc) SAY("put_src=%08lX ", (DWORD)g_ret); WAITEV;
        IHTMLImgElement_get_complete(im, &b); SAY(" complete=%d", b); IHTMLImgElement_get_readyState(im, &s); SAY(" readyState=%s", narrow(s)); IHTMLImgElement_get_width(im, &w); IHTMLImgElement_get_height(im, &hh); SAY(" size=%ldx%ld", w, hh); s = NULL; CALL(IHTMLImgElement_get_fileSize(im, &s)); SAY(" fileSize=%08lX:%s", (DWORD)g_ret, narrow(s)); s = NULL; CALL(IHTMLImgElement_get_mimeType(im, &s)); SAY(" mimeType=%08lX:%s", (DWORD)g_ret, narrow(s)); IHTMLImgElement_put_src(im, (BSTR)L""); IHTMLImgElement_Release(im);
    } else {
        IHTMLLinkElement *li = NULL; IHTMLElement *body = NULL, *t = NULL; IHTMLDOMNode *n1 = NULL, *n2 = NULL, *nn = NULL; IHTMLDocument3 *d3 = NULL; IHTMLElement2 *t2 = NULL; IHTMLCurrentStyle *cs = NULL; BSTR rel = SysAllocString(L"stylesheet"), id = SysAllocString(L"t"); VARIANT co; VariantInit(&co); IHTMLElement_QueryInterface(el, &IID_IHTMLLinkElement, (void **)&li); if (!li) { SAY("no_IHTMLLinkElement"); return; }
        IHTMLLinkElement_put_rel(li, rel); IHTMLLinkElement_put_onload(li, vl); IHTMLLinkElement_put_onerror(li, ve); IHTMLLinkElement_put_href(li, src); IHTMLDocument2_get_body(doc, &body); if (body) IHTMLElement_QueryInterface(body, &IID_IHTMLDOMNode, (void **)&n1); IHTMLElement_QueryInterface(el, &IID_IHTMLDOMNode, (void **)&n2); if (n1 && n2) { CALL(IHTMLDOMNode_appendChild(n1, n2, &nn)); if (g_ret || g_exc) SAY("appendChild=%08lX ", (DWORD)g_ret); } else SAY("not_in_the_document "); WAITEV;
        IHTMLLinkElement_get_readyState(li, &s); SAY(" readyState=%s", narrow(s)); IHTMLDocument2_QueryInterface(doc, &IID_IHTMLDocument3, (void **)&d3); if (d3) IHTMLDocument3_getElementById(d3, id, &t); if (t) IHTMLElement_QueryInterface(t, &IID_IHTMLElement2, (void **)&t2); if (t2) IHTMLElement2_get_currentStyle(t2, &cs); if (cs) { IHTMLCurrentStyle_get_color(cs, &co); SAY(" color_of_the_text=%s", co.vt == VT_BSTR ? narrow(co.bstrVal) : "no_string"); } else SAY(" no_currentStyle");
        if (n2) { IHTMLDOMNode *gone = NULL; IHTMLDOMNode_removeNode(n2, VARIANT_TRUE, &gone); } IHTMLLinkElement_put_href(li, (BSTR)L""); IHTMLLinkElement_Release(li);
    }
    IHTMLElement_Release(el); pump(50); SAY("; asked:%s", m_log[0] ? m_log : " nobody"); if (in) CertDeleteCertificateFromStore(in); if (root) CertCloseStore(root, 0);
}
static void prop(IHTMLDocument2 *doc, const WCHAR *n, VARIANT *v) { LPOLESTR nm = (LPOLESTR)n; DISPID id = 0; DISPPARAMS dp; memset(&dp, 0, sizeof dp); if (!IHTMLDocument2_GetIDsOfNames(doc, &IID_NULL, &nm, 1, LOCALE_USER_DEFAULT, &id)) IHTMLDocument2_Invoke(doc, id, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET, &dp, v, NULL, NULL); }
static void grp_doc(int mode)
{
    static const GUID clsid = { 0x25336920, 0x03F9, 0x11CF, { 0x8F, 0xD0, 0x00, 0xAA, 0x00, 0x68, 0x6F, 0x13 } }; IHTMLDocument2 *doc = NULL; IPersistMoniker *pm = NULL; IMoniker *mk = NULL; IBindCtx *bc = NULL; WCHAR u[80]; HRESULT h1, h2 = 0, h3 = 0; BSTR s = NULL, cm = NULL; DWORD t0; int i; VARIANT vm, vc; BOOL cert;
    OleInitialize(NULL); start(); m_mode = mode; cert = m_make_cert(); for (i = 0; i < 2; i++) { struct sockaddr_in a; int al = sizeof a; SOCKET l = socket(AF_INET, SOCK_STREAM, 0); memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); bind(l, (struct sockaddr *)&a, sizeof a); listen(l, 20); getsockname(l, (struct sockaddr *)&a, &al); m_ports[i] = ntohs(a.sin_port); CloseHandle(CreateThread(NULL, 0, msrv, (void *)(ULONG_PTR)l, 0, NULL)); }
    h1 = CoCreateInstance(&clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc); _snwprintf(u, 80, L"http://127.0.0.1:%d/page", m_ports[0]); if (doc) { IHTMLDocument2_QueryInterface(doc, &IID_IPersistMoniker, (void **)&pm); h2 = CreateURLMoniker(NULL, u, &mk); CreateBindCtx(0, &bc); if (pm && mk) h3 = IPersistMoniker_Load(pm, FALSE, mk, bc, STGM_READ); for (t0 = GetTickCount(); GetTickCount() - t0 < 6000;) { pump(50); s = NULL; IHTMLDocument2_get_readyState(doc, &s); if (s && !wcscmp(s, L"complete")) break; } }
    VariantInit(&vm); VariantInit(&vc); if (doc) { prop(doc, L"documentMode", &vm); prop(doc, L"compatMode", &vc); if (vc.vt == VT_BSTR) cm = vc.bstrVal; }
    INFO("the_document", "CoCreateInstance=%08lX CreateURLMoniker=%08lX Load=%08lX readyState=%s documentMode=%s%g compatMode=%s certificate=%d", h1, h2, h3, narrow(s), vm.vt == VT_R4 || vm.vt == VT_I4 || vm.vt == VT_R8 ? "" : "?", vm.vt == VT_R4 ? (double)vm.fltVal : vm.vt == VT_R8 ? vm.dblVal : vm.vt == VT_I4 ? (double)vm.lVal : 0.0, narrow(cm), cert); if (!doc) return;
    for (m_i = 0; m_i < (int)(sizeof mc / sizeof *mc); m_i++) if (CASE("%s", mc[m_i].n)) { m_case(doc); g_exc = 0; g_ret = 0; ROWST("%s", m_o); }
}
#ifndef Q233_PART
static const Group groups[] = { { "doc11", grp_doc, 11, 0, 42000 }, { "doc5", grp_doc, 5, 0, 42000 } };
int main(int argc, char **argv) { (void)main_150; (void)grp_ldap; (void)grp_ws2; (void)one_case; (void)y_cert; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440img"); }
#endif
