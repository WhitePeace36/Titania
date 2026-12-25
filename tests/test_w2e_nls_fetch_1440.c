/*
 * Regression tests for ST2-6-NLS (src/nls.cpp) and H8P-16-FETCH (src/mshtml_xhr.cpp, src/mshtml_dom.cpp):
 *   nls   - ST2-6-NLS: usual[] on i386 avoids ICU at startup; non-usual locale with libicuuc open failure
 *           falls back to en-US (0x0409) instead of returning nullptr and crashing in tt_nls_lcid(tt_nls_user()).
 *   fetch - H8P-16-FETCH: tt_mshtml_fetch_url_async uses tt::TryBuf without std::string copy and skips
 *           reading/buffering body when !picture (<link> stylesheet > TITANIA_TEST_XHR_MAX_BODY fires load,
 *           while <img> > cap fires error cleanly, valid <svg> fires load, non-image & nosniff fire error).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <mshtml.h>
#include <ocidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        g_fails++; \
        fprintf(stderr, "FAIL line %d: " #c " — ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
    } \
} while (0)

/* ---- Mode 1: ST2-6-NLS ---- */
static void run_nls(void)
{
    LCID lcid = GetUserDefaultLCID();
    CHECK(lcid == 0x0409, "GetUserDefaultLCID=0x%04lx (want 0x0409)", (unsigned long)lcid);
    LCID tlcid = GetThreadLocale();
    CHECK(tlcid == 0x0409, "GetThreadLocale=0x%04lx (want 0x0409)", (unsigned long)tlcid);
    LANGID ui = GetUserDefaultUILanguage();
    CHECK(ui == 0x0409, "GetUserDefaultUILanguage=0x%04x (want 0x0409)", (unsigned)ui);
    WCHAR name[LOCALE_NAME_MAX_LENGTH] = { 0 };
    int n = GetUserDefaultLocaleName(name, LOCALE_NAME_MAX_LENGTH);
    CHECK(n > 0 && wcscmp(name, L"en-US") == 0, "GetUserDefaultLocaleName n=%d name=%ls", n, name);
    if (g_fails == 0) puts("TEST_W2E_NLS_FETCH_1440 NLS OK");
}

/* ---- Mode 2: H8P-16-FETCH ---- */
static const GUID clsid_doc = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };

struct handler { IDispatch d; int hits; };
static HRESULT WINAPI h_qi(IDispatch *d, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDispatch)) { *out = d; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI h_ref(IDispatch *d) { (void)d; return 2; }
static HRESULT WINAPI h_count(IDispatch *d, UINT *n) { (void)d; *n = 0; return S_OK; }
static HRESULT WINAPI h_info(IDispatch *d, UINT i, LCID l, ITypeInfo **t) { (void)d; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI h_ids(IDispatch *d, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id)
{ (void)d; (void)r; (void)n; (void)c; (void)l; (void)id; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI h_invoke(IDispatch *d, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *a)
{
    (void)id; (void)r; (void)l; (void)f; (void)p; (void)e; (void)a;
    ((struct handler *)d)->hits++;
    if (res) VariantInit(res);
    return S_OK;
}
static IDispatchVtbl g_hvtbl = { h_qi, h_ref, h_ref, h_count, h_info, h_ids, h_invoke };

struct srv_state {
    SOCKET ls;
    volatile LONG stop;
};

static void send_all(SOCKET c, const char *buf, int len)
{
    while (len > 0) {
        int n = send(c, buf, len, 0);
        if (n <= 0) break;
        buf += n;
        len -= n;
    }
}

static DWORD WINAPI http_server_thread(void *arg)
{
    struct srv_state *st = (struct srv_state *)arg;
    char *big_body = (char *)malloc(131072);
    if (!big_body) return 1;
    memset(big_body, ' ', 131072);
    memcpy(big_body, "<svg>", 5);
    memcpy(big_body + 131072 - 6, "</svg>", 6);

    char *big_css = (char *)malloc(131072);
    if (!big_css) { free(big_body); return 1; }
    memset(big_css, 'a', 131072);

    while (!InterlockedCompareExchange(&st->stop, 0, 0)) {
        SOCKET c = accept(st->ls, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        char req[1024];
        int r = recv(c, req, sizeof(req) - 1, 0);
        if (r > 0) {
            req[r] = 0;
            if (strstr(req, "GET /big.css ")) {
                const char *hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/css\r\nContent-Length: 131072\r\nConnection: close\r\n\r\n";
                send_all(c, hdr, (int)strlen(hdr));
                send_all(c, big_css, 131072);
            } else if (strstr(req, "GET /pic.svg ")) {
                const char *body = "<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>";
                char hdr[256];
                int hlen = snprintf(hdr, sizeof hdr,
                    "HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\nContent-Length: %u\r\nConnection: close\r\n\r\n",
                    (unsigned)strlen(body));
                send_all(c, hdr, hlen);
                send_all(c, body, (int)strlen(body));
            } else if (strstr(req, "GET /huge.svg ")) {
                const char *hdr = "HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\nContent-Length: 131072\r\nConnection: close\r\n\r\n";
                send_all(c, hdr, (int)strlen(hdr));
                send_all(c, big_body, 131072);
            } else if (strstr(req, "GET /notpic.txt ")) {
                const char *body = "hello plain text";
                char hdr[256];
                int hlen = snprintf(hdr, sizeof hdr,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %u\r\nConnection: close\r\n\r\n",
                    (unsigned)strlen(body));
                send_all(c, hdr, hlen);
                send_all(c, body, (int)strlen(body));
            } else if (strstr(req, "GET /nosniff.svg ")) {
                const char *body = "<svg></svg>";
                char hdr[256];
                int hlen = snprintf(hdr, sizeof hdr,
                    "HTTP/1.1 200 OK\r\nX-Content-Type-Options: nosniff\r\nContent-Type: text/plain\r\nContent-Length: %u\r\nConnection: close\r\n\r\n",
                    (unsigned)strlen(body));
                send_all(c, hdr, hlen);
                send_all(c, body, (int)strlen(body));
            } else {
                const char *hdr = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                send_all(c, hdr, (int)strlen(hdr));
            }
        }
        closesocket(c);
    }
    free(big_css);
    free(big_body);
    return 0;
}

static int do_fetch(IHTMLDocument2 *doc, unsigned short port, BOOL is_link, const WCHAR *path, VARIANT_BOOL *out_complete)
{
    struct handler load = { { &g_hvtbl }, 0 }, err = { { &g_hvtbl }, 0 };
    VARIANT vl, ve;
    WCHAR url[128];
    VariantInit(&vl); vl.vt = VT_DISPATCH; vl.pdispVal = &load.d;
    VariantInit(&ve); ve.vt = VT_DISPATCH; ve.pdispVal = &err.d;
    swprintf(url, 128, L"http://127.0.0.1:%u%ls", (unsigned)port, path);
    BSTR tag = SysAllocString(is_link ? L"link" : L"img");
    BSTR src = SysAllocString(url);
    BSTR rel = SysAllocString(L"stylesheet");
    IHTMLElement *el = NULL;
    IHTMLImgElement *im = NULL;
    IHTMLLinkElement *li = NULL;
    CHECK(IHTMLDocument2_createElement(doc, tag, &el) == S_OK && el, "createElement %ls", path);
    if (el) {
        if (is_link) {
            CHECK(IHTMLElement_QueryInterface(el, &IID_IHTMLLinkElement, (void **)&li) == S_OK && li, "QI link");
            if (li) {
                IHTMLLinkElement_put_rel(li, rel);
                CHECK(IHTMLLinkElement_put_onload(li, vl) == S_OK && IHTMLLinkElement_put_onerror(li, ve) == S_OK, "link handlers");
                CHECK(IHTMLLinkElement_put_href(li, src) == S_OK, "put_href %ls", path);
            }
        } else {
            CHECK(IHTMLElement_QueryInterface(el, &IID_IHTMLImgElement, (void **)&im) == S_OK && im, "QI img");
            if (im) {
                CHECK(IHTMLImgElement_put_onload(im, vl) == S_OK && IHTMLImgElement_put_onerror(im, ve) == S_OK, "img handlers");
                CHECK(IHTMLImgElement_put_src(im, src) == S_OK, "put_src %ls", path);
            }
        }
    }
    for (ULONGLONG end = GetTickCount64() + 5000; !load.hits && !err.hits && GetTickCount64() < end; ) {
        MSG m;
        MsgWaitForMultipleObjects(0, NULL, FALSE, 100, QS_ALLINPUT);
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    }
    CHECK(load.hits + err.hits == 1, "%ls: load=%d err=%d", path, load.hits, err.hits);
    if (im && out_complete) {
        *out_complete = 7;
        CHECK(IHTMLImgElement_get_complete(im, out_complete) == S_OK, "get_complete %ls", path);
    }
    if (im) IHTMLImgElement_Release(im);
    if (li) IHTMLLinkElement_Release(li);
    if (el) IHTMLElement_Release(el);
    SysFreeString(tag);
    SysFreeString(src);
    SysFreeString(rel);
    return load.hits - err.hits;
}

static void run_fetch(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "socket");
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0, "bind");
    int slen = sizeof sa;
    CHECK(getsockname(ls, (struct sockaddr *)&sa, &slen) == 0, "getsockname");
    CHECK(listen(ls, 8) == 0, "listen");
    unsigned short port = ntohs(sa.sin_port);

    struct srv_state st = { ls, 0 };
    HANDLE th = CreateThread(NULL, 0, http_server_thread, &st, 0, NULL);
    CHECK(th != NULL, "CreateThread server");

    CHECK(SUCCEEDED(CoInitialize(NULL)), "CoInitialize");
    IHTMLDocument2 *doc = NULL;
    IPersistStreamInit *psi = NULL;
    CHECK(CoCreateInstance(&clsid_doc, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc) == S_OK && doc, "CoCreateInstance HTMLDocument");
    if (doc) {
        if (SUCCEEDED(IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi)) && psi) {
            IPersistStreamInit_InitNew(psi);
            IPersistStreamInit_Release(psi);
        }
        VARIANT_BOOL comp = VARIANT_FALSE;
        /* 1. <link> > 64 KiB cap MUST fire load (H8P-16-FETCH skips body when !picture) */
        CHECK(do_fetch(doc, port, TRUE, L"/big.css", NULL) == 1, "<link> big.css (>cap) must fire load");
        /* 2. <img> valid SVG fires load + complete=TRUE via TryBuf */
        CHECK(do_fetch(doc, port, FALSE, L"/pic.svg", &comp) == 1 && comp == VARIANT_TRUE, "<img> pic.svg must fire load");
        /* 3. <img> > 64 KiB cap fires error cleanly + complete=FALSE */
        CHECK(do_fetch(doc, port, FALSE, L"/huge.svg", &comp) == -1 && comp == VARIANT_FALSE, "<img> huge.svg (>cap) must fire error");
        /* 4. <img> non-picture fires error */
        CHECK(do_fetch(doc, port, FALSE, L"/notpic.txt", &comp) == -1 && comp == VARIANT_FALSE, "<img> notpic.txt must fire error");
        /* 5. <img> nosniff non-image Content-Type fires error */
        CHECK(do_fetch(doc, port, FALSE, L"/nosniff.svg", &comp) == -1 && comp == VARIANT_FALSE, "<img> nosniff.svg must fire error");
        IHTMLDocument2_Release(doc);
    }
    CoUninitialize();

    InterlockedExchange(&st.stop, 1);
    closesocket(ls);
    if (th) {
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
    }
    WSACleanup();
    if (g_fails == 0) puts("TEST_W2E_NLS_FETCH_1440 FETCH OK");
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "nls";
    if (!strcmp(mode, "nls")) run_nls();
    else if (!strcmp(mode, "fetch")) run_fetch();
    else { fprintf(stderr, "unknown mode: %s\n", mode); return 2; }
    return g_fails ? 1 : 0;
}
