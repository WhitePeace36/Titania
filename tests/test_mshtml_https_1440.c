/*
 * Wave 1440, CLR-1: pictures and style sheets of a page over https. A server whose certificate nobody vouches
 * for gets no request (and so no cookies) and the element fires error; with its CA in Root it fires load.
 * usage: test_mshtml_https_1440 HTTPS-PORT   (tests/http_server.py --tls)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <mshtml.h>
#include <ocidl.h>
#include <wincrypt.h>
#include <winhttp.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static const GUID clsid_doc = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static INTERNET_PORT port;

/* an event handler that notes that it ran */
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
static IDispatchVtbl h_vtbl = { h_qi, h_ref, h_ref, h_count, h_info, h_ids, h_invoke };

/* one request that takes any certificate: how often the server was asked for `path`; optionally its CA */
static int asked_for(const WCHAR *path, PCCERT_CONTEXT *ca)
{
    WCHAR q[128]; char buf[32] = ""; DWORD n = 0, f = SECURITY_FLAG_IGNORE_UNKNOWN_CA;
    swprintf(q, 128, L"/count?p=%ls", path);
    HINTERNET s = WinHttpOpen(L"t", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0), c = WinHttpConnect(s, L"127.0.0.1", port, 0);
    HINTERNET r = WinHttpOpenRequest(c, L"GET", q, NULL, NULL, NULL, WINHTTP_FLAG_SECURE);
    CHECK(WinHttpSetOption(r, WINHTTP_OPTION_SECURITY_FLAGS, &f, sizeof f) && WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) &&
          WinHttpReceiveResponse(r, NULL) && WinHttpReadData(r, buf, sizeof buf - 1, &n) && n, "count of %ls: error %lu", path, GetLastError());
    if (ca) {
        const CERT_CHAIN_CONTEXT *ch = NULL; DWORD len = sizeof ch;
        if (WinHttpQueryOption(r, WINHTTP_OPTION_SERVER_CERT_CHAIN_CONTEXT, &ch, &len) && ch) {
            const CERT_SIMPLE_CHAIN *sc = ch->rgpChain[0];
            if (sc->cElement >= 2) *ca = CertDuplicateCertificateContext(sc->rgpElement[1]->pCertContext);
            CertFreeCertificateChain(ch);
        }
    }
    WinHttpCloseHandle(r); WinHttpCloseHandle(c); WinHttpCloseHandle(s);
    return atoi(buf);
}

static BOOL finished;   /* the last picture was complete */
/* gives a new <img> or <link> the address and waits for its event: 1 load, -1 error, 0 none in 10 s */
static int fetch(IHTMLDocument2 *doc, BOOL link, const WCHAR *path)
{
    struct handler load = { { &h_vtbl }, 0 }, error = { { &h_vtbl }, 0 };
    VARIANT vl, ve; WCHAR url[128];
    VariantInit(&vl); vl.vt = VT_DISPATCH; vl.pdispVal = &load.d;
    VariantInit(&ve); ve.vt = VT_DISPATCH; ve.pdispVal = &error.d;
    swprintf(url, 128, L"https://127.0.0.1:%u%ls", port, path);
    BSTR tag = SysAllocString(link ? L"link" : L"img"), src = SysAllocString(url), rel = SysAllocString(L"stylesheet");
    IHTMLElement *el = NULL; IHTMLImgElement *im = NULL; IHTMLLinkElement *li = NULL;
    CHECK(IHTMLDocument2_createElement(doc, tag, &el) == S_OK && el, "createElement");
    if (link) {
        CHECK(IHTMLElement_QueryInterface(el, &IID_IHTMLLinkElement, (void **)&li) == S_OK, "link element");
        IHTMLLinkElement_put_rel(li, rel);
        CHECK(IHTMLLinkElement_put_onload(li, vl) == S_OK && IHTMLLinkElement_put_onerror(li, ve) == S_OK, "link handlers");
        CHECK(IHTMLLinkElement_put_href(li, src) == S_OK, "put_href");
    } else {
        CHECK(IHTMLElement_QueryInterface(el, &IID_IHTMLImgElement, (void **)&im) == S_OK, "img element");
        CHECK(IHTMLImgElement_put_onload(im, vl) == S_OK && IHTMLImgElement_put_onerror(im, ve) == S_OK, "img handlers");
        CHECK(IHTMLImgElement_put_src(im, src) == S_OK, "put_src");
    }
    for (ULONGLONG end = GetTickCount64() + 10000; !load.hits && !error.hits && GetTickCount64() < end; ) {
        MSG m;
        MsgWaitForMultipleObjects(0, NULL, FALSE, 200, QS_ALLINPUT);
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    }
    CHECK(load.hits + error.hits == 1, "%ls: %d load, %d error", path, load.hits, error.hits);
    if (im) {
        VARIANT_BOOL complete = 7;
        BSTR state = NULL;
        CHECK(IHTMLImgElement_get_complete(im, &complete) == S_OK && IHTMLImgElement_get_readyState(im, &state) == S_OK && state, "complete, readyState");
        finished = complete == VARIANT_TRUE;
        CHECK(state && !wcscmp(state, finished ? L"complete" : L"uninitialized") && (finished || !complete), "%ls: complete %d, readyState %ls", path, complete, state);
        SysFreeString(state);
        IHTMLImgElement_Release(im);
    }
    if (li) IHTMLLinkElement_Release(li);
    IHTMLElement_Release(el);
    SysFreeString(tag); SysFreeString(src); SysFreeString(rel);
    return load.hits - error.hits;
}

int main(int argc, char **argv)
{
    PCCERT_CONTEXT ca = NULL, added = NULL;
    IHTMLDocument2 *doc = NULL; IPersistStreamInit *psi = NULL;
    int ev, n;
    if (argc < 2) { printf("usage: test_mshtml_https_1440 HTTPS-PORT\n"); return 2; }
    port = (INTERNET_PORT)atoi(argv[1]);
    CoInitialize(NULL);
    CHECK(CoCreateInstance(&clsid_doc, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc) == S_OK && doc, "document");
    if (!doc) return 1;
    CHECK(IHTMLDocument2_QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi) == S_OK && IPersistStreamInit_InitNew(psi) >= 0, "InitNew");

    CHECK(asked_for(L"/nothing", &ca) == 0 && ca, "the server's CA");
    ev = fetch(doc, FALSE, L"/pinned-img1"); n = asked_for(L"/pinned-img1", NULL);
    CHECK(ev == -1 && n == 0, "picture, unknown CA: event %d (-1: error), %d requests (0)", ev, n);
    ev = fetch(doc, TRUE, L"/pinned-css1"); n = asked_for(L"/pinned-css1", NULL);
    CHECK(ev == -1 && n == 0, "style sheet, unknown CA: event %d (-1: error), %d requests (0)", ev, n);

    HCERTSTORE root = CertOpenSystemStoreW(0, L"Root");
    CHECK(root && ca && CertAddCertificateContextToStore(root, ca, CERT_STORE_ADD_REPLACE_EXISTING, &added), "CA into Root");
    ev = fetch(doc, FALSE, L"/pinned-img2"); n = asked_for(L"/pinned-img2", NULL);
    CHECK(ev == 1 && n == 1, "picture, trusted CA: event %d (1: load), %d requests (1)", ev, n);
    ev = fetch(doc, TRUE, L"/pinned-css2"); n = asked_for(L"/pinned-css2", NULL);
    CHECK(ev == 1 && n == 1, "style sheet, trusted CA: event %d (1: load), %d requests (1)", ev, n);
    /* CLR-7: what the server sends decides about a picture, not the status or the type (Windows 11 26100, q1440.doc11.img.* and .link.*) */
    static const struct { const WCHAR *path; int event, link; } made[] = {
        { L"200/image-gif/picture", 1 }, { L"404/image-gif/picture", 1 }, { L"200/text-plain/picture", 1 }, { L"200/image-png/picture", 1 }, { L"200/text-html/picture", 1 }, { L"200/-/picture", 1 },
        { L"200/text-plain/picture/nosniff", -1 }, { L"200/text-html/text", -1 }, { L"404/text-html/text", -1 }, { L"200/image-gif/broken", -1 }, { L"200/image-gif/empty", -1 },
        { L"200/image-gif/picture/nosniff", 1 },   /* (not recorded, and the next four neither) */
        { L"200/image-svg+xml/drawing1", 1 }, { L"200/image-svg+xml/drawing2", 1 }, { L"200/image-svg+xml/drawing3", 1 }, { L"200/text-html/page", -1 },
        { L"200/text-css/empty", 1, 1 }, { L"404/text-css/text", 1, 1 }, { L"200/text-html/text", 1, 1 }, { L"200/text-plain/text/nosniff", 1, 1 } };
    for (unsigned i = 0; i < sizeof made / sizeof *made; i++) {
        WCHAR path[100];
        swprintf(path, 100, L"/pinned-made/%ls", made[i].path);
        ev = fetch(doc, made[i].link, path);
        CHECK(ev == made[i].event && (made[i].link || finished == (ev == 1)), "%ls %ls: event %d (1: load, -1: error), complete %d", made[i].link ? L"style sheet" : L"picture", made[i].path, ev, finished);
    }
    CHECK(added && CertDeleteCertificateFromStore(added), "CA out of Root");
    CertCloseStore(root, 0);
    if (ca) CertFreeCertificateContext(ca);

    if (psi) IPersistStreamInit_Release(psi);
    IHTMLDocument2_Release(doc);
    CoUninitialize();
    if (fails) { printf("test_mshtml_https_1440: %d failed\n", fails); return 1; }
    printf("TEST_MSHTML_HTTPS_1440 OK\n");
    return 0;
}
