/*
 * Topic 495 unit test: ALL 58 P2-2 COM interfaces (16 URL monikers + 42 MSXML SAX/Schema/DOM/XHR)
 * verified against real MinGW SDK headers (urlmon.h, msxml6.h, msxml2.h) on both x86_64 and i386.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <initguid.h>
#include <ole2.h>
#include <oleauto.h>
#include <urlmon.h>
#include <wininet.h>
#include <msxml6.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int fails = 0;

#define CHECK(cond) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s\n", __LINE__, #cond); \
        fails++; \
    } \
} while (0)

#define DEF_GUID(name, a, b, c, d0, d1, d2, d3, d4, d5, d6, d7) \
    static const GUID name = { a, b, c, { d0, d1, d2, d3, d4, d5, d6, d7 } }

DEF_GUID(CLSID_SoftDistExt_,   0xB15B8DC0, 0xC7E1, 0x11D0, 0x86,0x80, 0x00,0xAA,0x00,0xBD,0xCB,0x71);
DEF_GUID(CLSID_CUri_,          0xDF2FCE13, 0x25EC, 0x45BB, 0x9D,0x4C, 0xCE,0xCD,0x47,0xC2,0x43,0x0C);
DEF_GUID(CLSID_HttpProtocol_,  0x79EAC9E2, 0xBAF9, 0x11CE, 0x8C,0x82, 0x00,0xAA,0x00,0x4B,0xA9,0x0B);
DEF_GUID(CLSID_CDwnBindInfo_,  0x3050F3C2, 0x98B5, 0x11CF, 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B);
DEF_GUID(CLSID_HTMLDocument_,  0x25336920, 0x03F9, 0x11CF, 0x8F,0xD0, 0x00,0xAA,0x00,0x68,0x6F,0x13);
DEF_GUID(CLSID_InternetSecMgr_,0x7B8A2D94, 0x0AC9, 0x11D1, 0x89,0x6C, 0x00,0xC0,0x4F,0xB6,0xBF,0xC4);
DEF_GUID(CLSID_XMLDSOControl_, 0x550DDA30, 0x0541, 0x11D2, 0x9C,0xA9, 0x00,0x60,0xB0,0xEC,0x3D,0x39);
DEF_GUID(CLSID_DOMDocument30_, 0xF5078F32, 0xC551, 0x11D3, 0x89,0xB9, 0x00,0x00,0xF8,0x1F,0xE2,0x21);
DEF_GUID(IID_IDSOControl_,     0x310AFA62, 0x0575, 0x11D2, 0x9C,0xA9, 0x00,0x60,0xB0,0xEC,0x3D,0x39);
DEF_GUID(IID_IBogus_,          0xDEAD4950, 0xBEEF, 0x4950, 0x11,0x22, 0x33,0x44,0x55,0x66,0x77,0x88);

/* IDSOControl C vtable matching msxml2.idl / xmldso.idl */
typedef struct IDSOControl_t IDSOControl_t;
typedef struct IDSOControl_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IDSOControl_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IDSOControl_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IDSOControl_t *);
    HRESULT (STDMETHODCALLTYPE *GetTypeInfoCount)(IDSOControl_t *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetTypeInfo)(IDSOControl_t *, UINT, LCID, ITypeInfo **);
    HRESULT (STDMETHODCALLTYPE *GetIDsOfNames)(IDSOControl_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (STDMETHODCALLTYPE *Invoke)(IDSOControl_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (STDMETHODCALLTYPE *get_XMLDocument)(IDSOControl_t *, IXMLDOMDocument **);
    HRESULT (STDMETHODCALLTYPE *put_XMLDocument)(IDSOControl_t *, IXMLDOMDocument *);
    HRESULT (STDMETHODCALLTYPE *get_JavaDSOCompatible)(IDSOControl_t *, BOOL *);
    HRESULT (STDMETHODCALLTYPE *put_JavaDSOCompatible)(IDSOControl_t *, BOOL);
    HRESULT (STDMETHODCALLTYPE *get_readyState)(IDSOControl_t *, LONG *);
} IDSOControl_tVtbl;
struct IDSOControl_t { const IDSOControl_tVtbl *lpVtbl; };

/* ---- Guest VBSAX Content + Error + Lexical handler for real parse round-trip ---- */
typedef struct TestVBHandler {
    IVBSAXContentHandler iface;
    LONG refs;
    int got_locator;
    int start_doc, end_doc;
    int start_elem, end_elem;
    int attr_count;
    WCHAR elem_name[64];
    WCHAR attr_val[64];
    WCHAR chars[128];
} TestVBHandler;

static HRESULT STDMETHODCALLTYPE vbh_QI(IVBSAXContentHandler *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch) || IsEqualIID(riid, &IID_IVBSAXContentHandler)) {
        This->lpVtbl->AddRef(This);
        *ppv = This;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE vbh_AddRef(IVBSAXContentHandler *This) { return ++((TestVBHandler *)This)->refs; }
static ULONG STDMETHODCALLTYPE vbh_Release(IVBSAXContentHandler *This) { return --((TestVBHandler *)This)->refs; }
static HRESULT STDMETHODCALLTYPE vbh_GTIC(IVBSAXContentHandler *This, UINT *n) { (void)This; *n = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE vbh_GTI(IVBSAXContentHandler *This, UINT i, LCID l, ITypeInfo **t) { (void)This;(void)i;(void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE vbh_GIDN(IVBSAXContentHandler *This, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)This;(void)r;(void)n;(void)c;(void)l;(void)d; return DISP_E_UNKNOWNNAME; }
static HRESULT STDMETHODCALLTYPE vbh_Inv(IVBSAXContentHandler *This, DISPID d, REFIID r, LCID l, WORD w, DISPPARAMS *p, VARIANT *v, EXCEPINFO *e, UINT *a) { (void)This;(void)d;(void)r;(void)l;(void)w;(void)p;(void)v;(void)e;(void)a; return DISP_E_MEMBERNOTFOUND; }
static HRESULT STDMETHODCALLTYPE vbh_DocLoc(IVBSAXContentHandler *This, IVBSAXLocator *loc)
{
    TestVBHandler *h = (TestVBHandler *)This;
    if (loc) {
        int line = 0, col = 0;
        if (IVBSAXLocator_get_lineNumber(loc, &line) == S_OK && IVBSAXLocator_get_columnNumber(loc, &col) == S_OK && line >= 0)
            h->got_locator = 1;
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE vbh_StartDoc(IVBSAXContentHandler *This) { ((TestVBHandler *)This)->start_doc++; return S_OK; }
static HRESULT STDMETHODCALLTYPE vbh_EndDoc(IVBSAXContentHandler *This) { ((TestVBHandler *)This)->end_doc++; return S_OK; }
static HRESULT STDMETHODCALLTYPE vbh_StartPfx(IVBSAXContentHandler *This, BSTR *p, BSTR *u) { (void)This;(void)p;(void)u; return S_OK; }
static HRESULT STDMETHODCALLTYPE vbh_EndPfx(IVBSAXContentHandler *This, BSTR *p) { (void)This;(void)p; return S_OK; }
static HRESULT STDMETHODCALLTYPE vbh_StartElem(IVBSAXContentHandler *This, BSTR *ns, BSTR *ln, BSTR *qn, IVBSAXAttributes *atts)
{
    (void)ns; (void)qn;
    TestVBHandler *h = (TestVBHandler *)This;
    h->start_elem++;
    if (ln && *ln) wcsncpy(h->elem_name, *ln, 63);
    if (atts) {
        int n = 0;
        if (IVBSAXAttributes_get_length(atts, &n) == S_OK) {
            h->attr_count += n;
            if (n > 0) {
                BSTR v = NULL;
                if (IVBSAXAttributes_getValue(atts, 0, &v) == S_OK && v) {
                    wcsncpy(h->attr_val, v, 63);
                    SysFreeString(v);
                }
            }
        }
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE vbh_EndElem(IVBSAXContentHandler *This, BSTR *ns, BSTR *ln, BSTR *qn) { (void)ns;(void)ln;(void)qn; ((TestVBHandler *)This)->end_elem++; return S_OK; }
static HRESULT STDMETHODCALLTYPE vbh_Chars(IVBSAXContentHandler *This, BSTR *ch)
{
    TestVBHandler *h = (TestVBHandler *)This;
    if (ch && *ch) wcsncat(h->chars, *ch, 120 - wcslen(h->chars));
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE vbh_WS(IVBSAXContentHandler *This, BSTR *ch) { (void)This;(void)ch; return S_OK; }
static HRESULT STDMETHODCALLTYPE vbh_PI(IVBSAXContentHandler *This, BSTR *t, BSTR *d) { (void)This;(void)t;(void)d; return S_OK; }
static HRESULT STDMETHODCALLTYPE vbh_Skip(IVBSAXContentHandler *This, BSTR *n) { (void)This;(void)n; return S_OK; }

static IVBSAXContentHandlerVtbl g_vbh_vtbl = {
    vbh_QI, vbh_AddRef, vbh_Release, vbh_GTIC, vbh_GTI, vbh_GIDN, vbh_Inv,
    vbh_DocLoc, vbh_StartDoc, vbh_EndDoc, vbh_StartPfx, vbh_EndPfx,
    vbh_StartElem, vbh_EndElem, vbh_Chars, vbh_WS, vbh_PI, vbh_Skip
};

typedef struct TestVBError {
    IVBSAXErrorHandler iface;
    LONG refs;
    int fatal_count;
    int got_loc;
} TestVBError;

static HRESULT STDMETHODCALLTYPE vbe_QI(IVBSAXErrorHandler *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch) || IsEqualIID(riid, &IID_IVBSAXErrorHandler)) {
        This->lpVtbl->AddRef(This); *ppv = This; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE vbe_AddRef(IVBSAXErrorHandler *This) { return ++((TestVBError *)This)->refs; }
static ULONG STDMETHODCALLTYPE vbe_Release(IVBSAXErrorHandler *This) { return --((TestVBError *)This)->refs; }
static HRESULT STDMETHODCALLTYPE vbe_GTIC(IVBSAXErrorHandler *This, UINT *n) { (void)This; *n = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE vbe_GTI(IVBSAXErrorHandler *This, UINT i, LCID l, ITypeInfo **t) { (void)This;(void)i;(void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE vbe_GIDN(IVBSAXErrorHandler *This, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)This;(void)r;(void)n;(void)c;(void)l;(void)d; return DISP_E_UNKNOWNNAME; }
static HRESULT STDMETHODCALLTYPE vbe_Inv(IVBSAXErrorHandler *This, DISPID d, REFIID r, LCID l, WORD w, DISPPARAMS *p, VARIANT *v, EXCEPINFO *e, UINT *a) { (void)This;(void)d;(void)r;(void)l;(void)w;(void)p;(void)v;(void)e;(void)a; return DISP_E_MEMBERNOTFOUND; }
static HRESULT STDMETHODCALLTYPE vbe_Err(IVBSAXErrorHandler *This, IVBSAXLocator *loc, BSTR *msg, LONG code) { (void)This;(void)loc;(void)msg;(void)code; return S_OK; }
static HRESULT STDMETHODCALLTYPE vbe_Fatal(IVBSAXErrorHandler *This, IVBSAXLocator *loc, BSTR *msg, LONG code)
{
    (void)msg; (void)code;
    TestVBError *e = (TestVBError *)This;
    e->fatal_count++;
    if (loc) {
        int line = 0;
        if (IVBSAXLocator_get_lineNumber(loc, &line) == S_OK && line >= 1) e->got_loc = 1;
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE vbe_Warn(IVBSAXErrorHandler *This, IVBSAXLocator *loc, BSTR *msg, LONG code) { (void)This;(void)loc;(void)msg;(void)code; return S_OK; }
static IVBSAXErrorHandlerVtbl g_vbe_vtbl = {
    vbe_QI, vbe_AddRef, vbe_Release, vbe_GTIC, vbe_GTI, vbe_GIDN, vbe_Inv, vbe_Err, vbe_Fatal, vbe_Warn
};

/* ---- Guest IXMLHTTPRequest3Callback ---- */
typedef struct TestXhrCb {
    IXMLHTTPRequest3Callback iface;
    LONG refs;
    int headers_called;
    int resp_called;
    DWORD status;
    HANDLE done_ev;
} TestXhrCb;

static HRESULT STDMETHODCALLTYPE xcb_QI(IXMLHTTPRequest3Callback *This, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IXMLHTTPRequest2Callback) || IsEqualIID(riid, &IID_IXMLHTTPRequest3Callback)) {
        This->lpVtbl->AddRef(This); *ppv = This; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE xcb_AddRef(IXMLHTTPRequest3Callback *This) { return ++((TestXhrCb *)This)->refs; }
static ULONG STDMETHODCALLTYPE xcb_Release(IXMLHTTPRequest3Callback *This) { return --((TestXhrCb *)This)->refs; }
static HRESULT STDMETHODCALLTYPE xcb_Redir(IXMLHTTPRequest3Callback *This, IXMLHTTPRequest2 *x, const WCHAR *u) { (void)This;(void)x;(void)u; return S_OK; }
static HRESULT STDMETHODCALLTYPE xcb_Hdrs(IXMLHTTPRequest3Callback *This, IXMLHTTPRequest2 *x, DWORD st, const WCHAR *m)
{
    (void)x; (void)m;
    TestXhrCb *c = (TestXhrCb *)This;
    c->headers_called++;
    c->status = st;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE xcb_Data(IXMLHTTPRequest3Callback *This, IXMLHTTPRequest2 *x, ISequentialStream *s) { (void)This;(void)x;(void)s; return S_OK; }
static DWORD WINAPI xhr_loopback_srv_495(void *arg)
{
    SOCKET s = (SOCKET)(uintptr_t)arg;
    SOCKET c = accept(s, NULL, NULL);
    if (c != INVALID_SOCKET) {
        char buf[512];
        recv(c, buf, sizeof(buf), 0);
        const char *r = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
        send(c, r, (int)strlen(r), 0);
        closesocket(c);
    }
    return 0;
}

static HRESULT STDMETHODCALLTYPE xcb_Resp(IXMLHTTPRequest3Callback *This, IXMLHTTPRequest2 *x, ISequentialStream *s)
{
    (void)x; (void)s;
    TestXhrCb *c = (TestXhrCb *)This;
    c->resp_called++;
    if (c->done_ev) SetEvent(c->done_ev);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE xcb_Err(IXMLHTTPRequest3Callback *This, IXMLHTTPRequest2 *x, HRESULT hr)
{
    (void)x; (void)hr;
    TestXhrCb *c = (TestXhrCb *)This;
    if (c->done_ev) SetEvent(c->done_ev);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE xcb_SrvCert(IXMLHTTPRequest3Callback *This, IXMLHTTPRequest3 *x, DWORD e, DWORD c, const XHR_CERT *certs) { (void)This;(void)x;(void)e;(void)c;(void)certs; return S_OK; }
static HRESULT STDMETHODCALLTYPE xcb_CliCert(IXMLHTTPRequest3Callback *This, IXMLHTTPRequest3 *x, DWORD c, const WCHAR **l) { (void)This;(void)x;(void)c;(void)l; return S_OK; }

static IXMLHTTPRequest3CallbackVtbl g_xcb_vtbl = {
    xcb_QI, xcb_AddRef, xcb_Release, xcb_Redir, xcb_Hdrs, xcb_Data, xcb_Resp, xcb_Err, xcb_SrvCert, xcb_CliCert
};

static void test_urlmon_16(void)
{
    /* 1. IUriBuilderFactory on CreateUri + CLSID_CUri */
    IUri *uri = NULL;
    CHECK(CreateUri(L"https://example.org:8443/path?k=1", Uri_CREATE_CANONICALIZE, 0, &uri) == S_OK && uri != NULL);
    if (uri) {
        IUriBuilderFactory *bf = NULL;
        CHECK(IUri_QueryInterface(uri, &IID_IUriBuilderFactory, (void **)&bf) == S_OK && bf != NULL);
        if (bf) {
            IUriBuilder *b1 = NULL, *b2 = NULL;
            CHECK(IUriBuilderFactory_CreateIUriBuilder(bf, 0, 0, NULL) == E_POINTER);
            CHECK(IUriBuilderFactory_CreateIUriBuilder(bf, 0, 0, &b1) == S_OK && b1 != NULL);
            CHECK(IUriBuilderFactory_CreateInitializedIUriBuilder(bf, 0, 0, &b2) == S_OK && b2 != NULL);
            if (b2) {
                DWORD len = 0; LPCWSTR host = NULL;
                CHECK(IUriBuilder_GetHost(b2, &len, &host) == S_OK && host && wcscmp(host, L"example.org") == 0);
                IUriBuilder_Release(b2);
            }
            if (b1) IUriBuilder_Release(b1);
            IUriBuilderFactory_Release(bf);
        }
        IUri_Release(uri);
    }

    IUnknown *curi = NULL;
    CHECK(CoCreateInstance(&CLSID_CUri_, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&curi) == S_OK && curi);
    if (curi) {
        IUriBuilderFactory *bf = NULL;
        CHECK(IUnknown_QueryInterface(curi, &IID_IUriBuilderFactory, (void **)&bf) == S_OK && bf);
        if (bf) IUriBuilderFactory_Release(bf);
        IUnknown_Release(curi);
    }

    /* 2. IInternetHostSecurityManager + IWindowForBindingUI + IHttpSecurity on SecurityManager & HTMLDocument */
    IUnknown *sm = NULL;
    CHECK(CoCreateInstance(&CLSID_InternetSecMgr_, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&sm) == S_OK && sm);
    if (sm) {
        IInternetHostSecurityManager *hsm = NULL;
        CHECK(IUnknown_QueryInterface(sm, &IID_IInternetHostSecurityManager, (void **)&hsm) == S_OK && hsm);
        if (hsm) {
            BYTE sid[128] = {0}; DWORD cb = sizeof(sid);
            CHECK(IInternetHostSecurityManager_GetSecurityId(hsm, sid, &cb, 0) == S_OK && cb > 4);
            DWORD pol = 99;
            CHECK(IInternetHostSecurityManager_ProcessUrlAction(hsm, 0x1001, (BYTE *)&pol, sizeof(pol), NULL, 0, 0, 0) == S_OK && pol == 0);
            BYTE *cpol = (BYTE *)1; DWORD ccb = 99;
            CHECK(IInternetHostSecurityManager_QueryCustomPolicy(hsm, &IID_IBogus_, &cpol, &ccb, NULL, 0, 0) == HRESULT_FROM_WIN32(ERROR_NOT_FOUND));
            CHECK(cpol == NULL && ccb == 0);
            IInternetHostSecurityManager_Release(hsm);
        }
        IWindowForBindingUI *wui = NULL;
        CHECK(IUnknown_QueryInterface(sm, &IID_IWindowForBindingUI, (void **)&wui) == S_OK && wui);
        if (wui) {
            HWND hw = (HWND)(INT_PTR)1;
            CHECK(IWindowForBindingUI_GetWindow(wui, &IID_IHttpSecurity, &hw) == S_FALSE && hw == NULL);
            IWindowForBindingUI_Release(wui);
        }
        IHttpSecurity *hs = NULL;
        CHECK(IUnknown_QueryInterface(sm, &IID_IHttpSecurity, (void **)&hs) == S_OK && hs);
        if (hs) {
            CHECK(IHttpSecurity_OnSecurityProblem(hs, 12045) == S_FALSE);
            IHttpSecurity_Release(hs);
        }
        IUnknown_Release(sm);
    }

    /* 3. IBindHost + IMonikerProp + IBindProtocol + IWinInetInfo + IWinInetHttpInfo + IWinInetHttpTimeouts + IGetBindHandle */
    IMoniker *mk = NULL;
    CHECK(CreateURLMoniker(NULL, L"https://example.com/resource", &mk) == S_OK && mk);
    if (mk) {
        IBindHost *bh = NULL;
        CHECK(IMoniker_QueryInterface(mk, &IID_IBindHost, (void **)&bh) == S_OK && bh);
        if (bh) {
            IMoniker *mk2 = NULL;
            CHECK(IBindHost_CreateMoniker(bh, L"http://example.com/test", NULL, &mk2, 0) == S_OK && mk2);
            if (mk2) IMoniker_Release(mk2);
            CHECK(IBindHost_MonikerBindToStorage(bh, NULL, NULL, NULL, &IID_IStream, NULL) == E_POINTER);
            IBindHost_Release(bh);
        }
        IMonikerProp *mp = NULL;
        CHECK(IMoniker_QueryInterface(mk, &IID_IMonikerProp, (void **)&mp) == S_OK && mp);
        if (mp) {
            CHECK(IMonikerProp_PutProperty(mp, MIMETYPEPROP, L"text/xml") == S_OK);
            CHECK(IMonikerProp_PutProperty(mp, (MONIKERPROPERTY)99, L"bad") == E_INVALIDARG);
            IMonikerProp_Release(mp);
        }
        IBindProtocol *bp = NULL;
        CHECK(IMoniker_QueryInterface(mk, &IID_IBindProtocol, (void **)&bp) == S_OK && bp);
        if (bp) {
            IBinding *bnd = NULL;
            CHECK(IBindProtocol_CreateBinding(bp, L"https://example.com/api", NULL, &bnd) == S_OK && bnd);
            if (bnd) {
                IWinInetInfo *wi = NULL;
                CHECK(IBinding_QueryInterface(bnd, &IID_IWinInetInfo, (void **)&wi) == S_OK && wi);
                if (wi) {
                    char urlbuf[128] = {0}; DWORD cb = sizeof(urlbuf);
                    CHECK(IWinInetInfo_QueryOption(wi, INTERNET_OPTION_URL, urlbuf, &cb) == S_OK);
                    CHECK(strstr(urlbuf, "example.com") != NULL);
                    DWORD htype = 0; cb = sizeof(htype);
                    CHECK(IWinInetInfo_QueryOption(wi, INTERNET_OPTION_HANDLE_TYPE, &htype, &cb) == S_OK && htype != 0);
                    IWinInetInfo_Release(wi);
                }
                IWinInetHttpInfo *whi = NULL;
                CHECK(IBinding_QueryInterface(bnd, &IID_IWinInetHttpInfo, (void **)&whi) == S_OK && whi);
                if (whi) {
                    DWORD code = 0, cb = sizeof(code), fl = 0, res = 0;
                    CHECK(IWinInetHttpInfo_QueryInfo(whi, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &code, &cb, &fl, &res) == S_OK && code == 200);
                    char ct[64] = {0}; cb = sizeof(ct);
                    CHECK(IWinInetHttpInfo_QueryInfo(whi, HTTP_QUERY_CONTENT_TYPE, ct, &cb, &fl, &res) == S_OK && ct[0] != 0);
                    IWinInetHttpInfo_Release(whi);
                }
                IWinInetHttpTimeouts *to = NULL;
                CHECK(IBinding_QueryInterface(bnd, &IID_IWinInetHttpTimeouts, (void **)&to) == S_OK && to);
                if (to) {
                    DWORD c = 0, s = 0, r = 0;
                    CHECK(IWinInetHttpTimeouts_GetRequestTimeouts(to, &c, &s, &r) == S_OK && c > 0 && s > 0 && r > 0);
                    IWinInetHttpTimeouts_Release(to);
                }
                IGetBindHandle *gbh = NULL;
                CHECK(IBinding_QueryInterface(bnd, &IID_IGetBindHandle, (void **)&gbh) == S_OK && gbh);
                if (gbh) {
                    HANDLE h = (HANDLE)(INT_PTR)1;
                    CHECK(IGetBindHandle_GetBindHandle(gbh, BINDHANDLETYPES_APPCACHE, &h) == S_FALSE && h == NULL);
                    CHECK(IGetBindHandle_GetBindHandle(gbh, BINDHANDLETYPES_COUNT, &h) == E_INVALIDARG);
                    IGetBindHandle_Release(gbh);
                }
                IBinding_Release(bnd);
            }
            IBindProtocol_Release(bp);
        }
        IMoniker_Release(mk);
    }

    /* 4. ISoftDistExt via CoCreateInstance(CLSID_SoftDistExt) */
    ISoftDistExt *sde = NULL;
    CHECK(CoCreateInstance(&CLSID_SoftDistExt_, NULL, CLSCTX_INPROC_SERVER, &IID_ISoftDistExt, (void **)&sde) == S_OK && sde);
    if (sde) {
        SOFTDISTINFO sdi;
        memset(&sdi, 0, sizeof(sdi));
        sdi.cbSize = sizeof(sdi);
        CHECK(ISoftDistExt_ProcessSoftDist(sde, L"https://example.com/pkg.cdf", NULL, &sdi) == S_OK);
        LPWSTR cb_url = NULL; DWORD max_sz = 99;
        CHECK(ISoftDistExt_GetFirstCodeBase(sde, &cb_url, &max_sz) == S_OK && cb_url && wcscmp(cb_url, L"https://example.com/pkg.cdf") == 0);
        if (cb_url) CoTaskMemFree(cb_url);
        cb_url = (LPWSTR)1;
        CHECK(ISoftDistExt_GetNextCodeBase(sde, &cb_url, &max_sz) == S_FALSE && cb_url == NULL);
        CODEBASEHOLD cbh;
        memset(&cbh, 0, sizeof(cbh));
        cbh.cbSize = sizeof(cbh);
        cbh.szDistUnit = L"Unit1";
        cbh.szCodeBase = L"https://example.com/pkg.cab";
        CHECK(ISoftDistExt_AsyncInstallDistributionUnit(sde, NULL, NULL, 0, &cbh) == S_OK);
        ISoftDistExt_Release(sde);
    }

    /* 5. IBindStatusCallbackEx + IAuthenticateEx + IHttpNegotiate2 + IBindCallbackRedirect on CDwnBindInfo */
    IUnknown *dbi = NULL;
    CHECK(CoCreateInstance(&CLSID_CDwnBindInfo_, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&dbi) == S_OK && dbi);
    if (dbi) {
        IBindStatusCallbackEx *bsce = NULL;
        CHECK(IUnknown_QueryInterface(dbi, &IID_IBindStatusCallbackEx, (void **)&bsce) == S_OK && bsce);
        if (bsce) {
            DWORD b1 = 99, b2 = 99, res = 99;
            BINDINFO bi; memset(&bi, 0, sizeof(bi)); bi.cbSize = sizeof(bi);
            CHECK(IBindStatusCallbackEx_GetBindInfoEx(bsce, &b1, &bi, &b2, &res) == S_OK && b2 == 0 && res == 0);
            IBindStatusCallbackEx_Release(bsce);
        }
        IAuthenticateEx *ae = NULL;
        CHECK(IUnknown_QueryInterface(dbi, &IID_IAuthenticateEx, (void **)&ae) == S_OK && ae);
        if (ae) {
            HWND hw = (HWND)(INT_PTR)1; LPWSTR u = (LPWSTR)1, p = (LPWSTR)1;
            AUTHENTICATEINFO ai = { AUTHENTICATEF_HTTP, 0 };
            CHECK(IAuthenticateEx_AuthenticateEx(ae, &hw, &u, &p, &ai) == S_OK && hw == NULL && u == NULL && p == NULL);
            IAuthenticateEx_Release(ae);
        }
        IHttpNegotiate2 *hn2 = NULL;
        CHECK(IUnknown_QueryInterface(dbi, &IID_IHttpNegotiate2, (void **)&hn2) == S_OK && hn2);
        if (hn2) {
            LPWSTR add = (LPWSTR)1;
            CHECK(IHttpNegotiate2_BeginningTransaction(hn2, L"https://example.com/", NULL, 0, &add) == S_OK && add == NULL);
            CHECK(IHttpNegotiate2_OnResponse(hn2, 200, L"HTTP/1.1 200 OK", NULL, &add) == S_OK && add == NULL);
            BYTE sid[64] = {0}; DWORD cb = sizeof(sid);
            CHECK(IHttpNegotiate2_GetRootSecurityId(hn2, sid, &cb, 0) == S_OK && cb > 4);
            IHttpNegotiate2_Release(hn2);
        }
        IBindCallbackRedirect *bcr = NULL;
        CHECK(IUnknown_QueryInterface(dbi, &IID_IBindCallbackRedirect, (void **)&bcr) == S_OK && bcr);
        if (bcr) {
            VARIANT_BOOL cancel = VARIANT_TRUE;
            CHECK(IBindCallbackRedirect_Redirect(bcr, L"https://example.com/new", &cancel) == S_OK && cancel == VARIANT_FALSE);
            CHECK(IBindCallbackRedirect_Redirect(bcr, NULL, &cancel) == E_INVALIDARG);
            IBindCallbackRedirect_Release(bcr);
        }
        IUnknown_Release(dbi);
    }

    /* ProtocolObj WinInetHttpInfo & HTMLDocument HostSecurityManager */
    IUnknown *hp = NULL;
    CHECK(CoCreateInstance(&CLSID_HttpProtocol_, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&hp) == S_OK && hp);
    if (hp) {
        IWinInetHttpInfo *whi = NULL;
        CHECK(IUnknown_QueryInterface(hp, &IID_IWinInetHttpInfo, (void **)&whi) == S_OK && whi);
        if (whi) IWinInetHttpInfo_Release(whi);
        IUnknown_Release(hp);
    }
    IUnknown *hdoc = NULL;
    CHECK(CoCreateInstance(&CLSID_HTMLDocument_, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&hdoc) == S_OK && hdoc);
    if (hdoc) {
        IInternetHostSecurityManager *hsm = NULL;
        CHECK(IUnknown_QueryInterface(hdoc, &IID_IInternetHostSecurityManager, (void **)&hsm) == S_OK && hsm);
        if (hsm) IInternetHostSecurityManager_Release(hsm);
        IBindHost *bh = NULL;
        CHECK(IUnknown_QueryInterface(hdoc, &IID_IBindHost, (void **)&bh) == S_OK && bh);
        if (bh) IBindHost_Release(bh);
        IUnknown_Release(hdoc);
    }
}

static void test_msxml_sax_and_ns(void)
{
    /* 1. IVBSAXAttributes on CLSID_SAXAttributes60 */
    IMXAttributes *mxa = NULL;
    CHECK(CoCreateInstance(&CLSID_SAXAttributes60, NULL, CLSCTX_INPROC_SERVER, &IID_IMXAttributes, (void **)&mxa) == S_OK && mxa);
    if (mxa) {
        BSTR bu = SysAllocString(L"urn:ns"), bl = SysAllocString(L"id"), bq = SysAllocString(L"p:id"),
             bt = SysAllocString(L"CDATA"), bv = SysAllocString(L"42");
        CHECK(IMXAttributes_addAttribute(mxa, bu, bl, bq, bt, bv) == S_OK);
        IVBSAXAttributes *vba = NULL;
        CHECK(IMXAttributes_QueryInterface(mxa, &IID_IVBSAXAttributes, (void **)&vba) == S_OK && vba);
        if (vba) {
            int len = 0, idx = -1;
            BSTR out = NULL;
            CHECK(IVBSAXAttributes_get_length(vba, &len) == S_OK && len == 1);
            CHECK(IVBSAXAttributes_getURI(vba, 0, &out) == S_OK && out && wcscmp(out, L"urn:ns") == 0); SysFreeString(out); out = NULL;
            CHECK(IVBSAXAttributes_getLocalName(vba, 0, &out) == S_OK && out && wcscmp(out, L"id") == 0); SysFreeString(out); out = NULL;
            CHECK(IVBSAXAttributes_getQName(vba, 0, &out) == S_OK && out && wcscmp(out, L"p:id") == 0); SysFreeString(out); out = NULL;
            CHECK(IVBSAXAttributes_getIndexFromName(vba, bu, bl, &idx) == S_OK && idx == 0);
            CHECK(IVBSAXAttributes_getIndexFromQName(vba, bq, &idx) == S_OK && idx == 0);
            CHECK(IVBSAXAttributes_getType(vba, 0, &out) == S_OK && out && wcscmp(out, L"CDATA") == 0); SysFreeString(out); out = NULL;
            CHECK(IVBSAXAttributes_getTypeFromName(vba, bu, bl, &out) == S_OK && out && wcscmp(out, L"CDATA") == 0); SysFreeString(out); out = NULL;
            CHECK(IVBSAXAttributes_getTypeFromQName(vba, bq, &out) == S_OK && out && wcscmp(out, L"CDATA") == 0); SysFreeString(out); out = NULL;
            CHECK(IVBSAXAttributes_getValue(vba, 0, &out) == S_OK && out && wcscmp(out, L"42") == 0); SysFreeString(out); out = NULL;
            CHECK(IVBSAXAttributes_getValueFromName(vba, bu, bl, &out) == S_OK && out && wcscmp(out, L"42") == 0); SysFreeString(out); out = NULL;
            CHECK(IVBSAXAttributes_getValueFromQName(vba, bq, &out) == S_OK && out && wcscmp(out, L"42") == 0); SysFreeString(out); out = NULL;
            IVBSAXAttributes_Release(vba);
        }
        SysFreeString(bu); SysFreeString(bl); SysFreeString(bq); SysFreeString(bt); SysFreeString(bv);
        IMXAttributes_Release(mxa);
    }

    /* 2. MXXMLWriter60: IVBSAXContentHandler, ISAXLexicalHandler, IVBSAXLexicalHandler,
          ISAXDeclHandler, IVBSAXDeclHandler, ISAXDTDHandler, IVBSAXDTDHandler,
          IVBSAXErrorHandler, IMXXMLFilter, IMXSchemaDeclHandler, ISAXEntityResolver, IVBSAXEntityResolver */
    IMXWriter *wr = NULL;
    CHECK(CoCreateInstance(&CLSID_MXXMLWriter60, NULL, CLSCTX_INPROC_SERVER, &IID_IMXWriter, (void **)&wr) == S_OK && wr);
    if (wr) {
        CHECK(IMXWriter_put_omitXMLDeclaration(wr, VARIANT_TRUE) == S_OK);
        IVBSAXContentHandler *vbch = NULL;
        ISAXLexicalHandler *slex = NULL;
        IVBSAXLexicalHandler *vblex = NULL;
        ISAXDeclHandler *sdecl = NULL;
        IVBSAXDeclHandler *vbdecl = NULL;
        ISAXDTDHandler *sdtd = NULL;
        IVBSAXDTDHandler *vbdtd = NULL;
        IVBSAXErrorHandler *vberr = NULL;
        IMXXMLFilter *mxf = NULL;
        IMXSchemaDeclHandler *msdh = NULL;
        ISAXEntityResolver *ser = NULL;
        IVBSAXEntityResolver *vber = NULL;

        CHECK(IMXWriter_QueryInterface(wr, &IID_IVBSAXContentHandler, (void **)&vbch) == S_OK && vbch);
        CHECK(IMXWriter_QueryInterface(wr, &IID_ISAXLexicalHandler, (void **)&slex) == S_OK && slex);
        CHECK(IMXWriter_QueryInterface(wr, &IID_IVBSAXLexicalHandler, (void **)&vblex) == S_OK && vblex);
        CHECK(IMXWriter_QueryInterface(wr, &IID_ISAXDeclHandler, (void **)&sdecl) == S_OK && sdecl);
        CHECK(IMXWriter_QueryInterface(wr, &IID_IVBSAXDeclHandler, (void **)&vbdecl) == S_OK && vbdecl);
        CHECK(IMXWriter_QueryInterface(wr, &IID_ISAXDTDHandler, (void **)&sdtd) == S_OK && sdtd);
        CHECK(IMXWriter_QueryInterface(wr, &IID_IVBSAXDTDHandler, (void **)&vbdtd) == S_OK && vbdtd);
        CHECK(IMXWriter_QueryInterface(wr, &IID_IVBSAXErrorHandler, (void **)&vberr) == S_OK && vberr);
        CHECK(IMXWriter_QueryInterface(wr, &IID_IMXXMLFilter, (void **)&mxf) == S_OK && mxf);
        CHECK(IMXWriter_QueryInterface(wr, &IID_IMXSchemaDeclHandler, (void **)&msdh) == S_OK && msdh);
        CHECK(IMXWriter_QueryInterface(wr, &IID_ISAXEntityResolver, (void **)&ser) == S_OK && ser);
        CHECK(IMXWriter_QueryInterface(wr, &IID_IVBSAXEntityResolver, (void **)&vber) == S_OK && vber);

        if (vbch && slex && vblex && sdecl && vbdecl && sdtd && vbdtd && vberr && mxf && msdh && ser && vber) {
            BSTR empty = SysAllocString(L""), tag = SysAllocString(L"doc"), txt = SysAllocString(L"hi"), cmt = SysAllocString(L"note");
            CHECK(IVBSAXContentHandler_startDocument(vbch) == S_OK);
            CHECK(IVBSAXContentHandler_startElement(vbch, &empty, &tag, &tag, NULL) == S_OK);
            CHECK(ISAXLexicalHandler_comment(slex, L"c1", 2) == S_OK);
            CHECK(IVBSAXLexicalHandler_comment(vblex, &cmt) == S_OK);
            CHECK(ISAXLexicalHandler_startCDATA(slex) == S_OK);
            CHECK(IVBSAXContentHandler_characters(vbch, &txt) == S_OK);
            CHECK(ISAXLexicalHandler_endCDATA(slex) == S_OK);
            CHECK(ISAXDeclHandler_elementDecl(sdecl, L"e", 1, L"ANY", 3) == S_OK);
            CHECK(IVBSAXDeclHandler_internalEntityDecl(vbdecl, &tag, &txt) == S_OK);
            CHECK(ISAXDTDHandler_notationDecl(sdtd, L"gif", 3, L"-//G", 4, L"g.exe", 5) == S_OK);
            CHECK(IVBSAXDTDHandler_notationDecl(vbdtd, &tag, &empty, &txt) == S_OK);
            CHECK(IVBSAXErrorHandler_ignorableWarning(vberr, NULL, &txt, 0) == S_OK);
            CHECK(IVBSAXContentHandler_endElement(vbch, &empty, &tag, &tag) == S_OK);
            CHECK(IVBSAXContentHandler_endDocument(vbch) == S_OK);

            VARIANT outv; VariantInit(&outv);
            CHECK(IMXWriter_get_output(wr, &outv) == S_OK && outv.vt == VT_BSTR && outv.bstrVal);
            if (outv.vt == VT_BSTR && outv.bstrVal) {
                CHECK(wcsstr(outv.bstrVal, L"<doc>") != NULL);
                CHECK(wcsstr(outv.bstrVal, L"<!--c1-->") != NULL);
                CHECK(wcsstr(outv.bstrVal, L"<!--note-->") != NULL);
                CHECK(wcsstr(outv.bstrVal, L"<![CDATA[hi]]>") != NULL);
            }
            VariantClear(&outv);

            BSTR fn = SysAllocString(L"feat"); VARIANT_BOOL fv = VARIANT_FALSE;
            CHECK(IMXXMLFilter_putFeature(mxf, fn, VARIANT_TRUE) == S_OK);
            CHECK(IMXXMLFilter_getFeature(mxf, fn, &fv) == S_OK && fv == VARIANT_TRUE);
            SysFreeString(fn);
            CHECK(IMXSchemaDeclHandler_schemaElementDecl(msdh, NULL) == S_OK);
            VARIANT rv; VariantInit(&rv);
            CHECK(ISAXEntityResolver_resolveEntity(ser, L"pub", L"sys", &rv) == S_OK);
            CHECK(IVBSAXEntityResolver_resolveEntity(vber, &tag, &txt, &rv) == S_OK);
            SysFreeString(empty); SysFreeString(tag); SysFreeString(txt); SysFreeString(cmt);
        }
        if (vbch) IVBSAXContentHandler_Release(vbch);
        if (slex) ISAXLexicalHandler_Release(slex);
        if (vblex) IVBSAXLexicalHandler_Release(vblex);
        if (sdecl) ISAXDeclHandler_Release(sdecl);
        if (vbdecl) IVBSAXDeclHandler_Release(vbdecl);
        if (sdtd) ISAXDTDHandler_Release(sdtd);
        if (vbdtd) IVBSAXDTDHandler_Release(vbdtd);
        if (vberr) IVBSAXErrorHandler_Release(vberr);
        if (mxf) IMXXMLFilter_Release(mxf);
        if (msdh) IMXSchemaDeclHandler_Release(msdh);
        if (ser) ISAXEntityResolver_Release(ser);
        if (vber) IVBSAXEntityResolver_Release(vber);
        IMXWriter_Release(wr);
    }

    /* 3. SAXXMLReader60: ISAXXMLReader, IVBSAXXMLReader, ISAXXMLFilter, IVBSAXXMLFilter, IMXXMLFilter, ISAXLocator, IVBSAXLocator */
    ISAXXMLReader *rdr = NULL;
    CHECK(CoCreateInstance(&CLSID_SAXXMLReader60, NULL, CLSCTX_INPROC_SERVER, &IID_ISAXXMLReader, (void **)&rdr) == S_OK && rdr);
    if (rdr) {
        IVBSAXXMLReader *vbr = NULL;
        ISAXXMLFilter *sflt = NULL;
        IVBSAXXMLFilter *vbflt = NULL;
        IMXXMLFilter *mxf = NULL;
        ISAXLocator *sloc = NULL;
        IVBSAXLocator *vbloc = NULL;
        CHECK(ISAXXMLReader_QueryInterface(rdr, &IID_IVBSAXXMLReader, (void **)&vbr) == S_OK && vbr);
        CHECK(ISAXXMLReader_QueryInterface(rdr, &IID_ISAXXMLFilter, (void **)&sflt) == S_OK && sflt);
        CHECK(ISAXXMLReader_QueryInterface(rdr, &IID_IVBSAXXMLFilter, (void **)&vbflt) == S_OK && vbflt);
        CHECK(ISAXXMLReader_QueryInterface(rdr, &IID_IMXXMLFilter, (void **)&mxf) == S_OK && mxf);
        CHECK(ISAXXMLReader_QueryInterface(rdr, &IID_ISAXLocator, (void **)&sloc) == S_OK && sloc);
        CHECK(ISAXXMLReader_QueryInterface(rdr, &IID_IVBSAXLocator, (void **)&vbloc) == E_NOINTERFACE && !vbloc);

        if (sloc && vbloc) {
            int ln = 0, col = 0;
            CHECK(ISAXLocator_getLineNumber(sloc, &ln) == S_OK && ln == 1);
            CHECK(IVBSAXLocator_get_columnNumber(vbloc, &col) == S_OK && col == 1);
        }
        if (sflt && vbflt) {
            ISAXXMLReader *p1 = NULL; IVBSAXXMLReader *p2 = NULL;
            CHECK(ISAXXMLFilter_putParent(sflt, rdr) == S_OK);
            CHECK(ISAXXMLFilter_getParent(sflt, &p1) == S_OK && p1 != NULL);
            if (p1) ISAXXMLReader_Release(p1);
            CHECK(ISAXXMLFilter_putParent(sflt, NULL) == S_OK);
            CHECK(IVBSAXXMLFilter_putref_parent(vbflt, vbr) == S_OK);
            CHECK(IVBSAXXMLFilter_get_parent(vbflt, &p2) == S_OK && p2 != NULL);
            if (p2) IVBSAXXMLReader_Release(p2);
            CHECK(IVBSAXXMLFilter_putref_parent(vbflt, NULL) == S_OK);
        }
        if (vbr) {
            TestVBHandler vbh; memset(&vbh, 0, sizeof(vbh)); vbh.iface.lpVtbl = &g_vbh_vtbl; vbh.refs = 1;
            TestVBError vbe; memset(&vbe, 0, sizeof(vbe)); vbe.iface.lpVtbl = &g_vbe_vtbl; vbe.refs = 1;
            CHECK(IVBSAXXMLReader_putref_contentHandler(vbr, &vbh.iface) == S_OK);
            CHECK(IVBSAXXMLReader_putref_errorHandler(vbr, &vbe.iface) == S_OK);
            VARIANT xmlv; VariantInit(&xmlv);
            xmlv.vt = VT_BSTR; xmlv.bstrVal = SysAllocString(L"<item code=\"A7\">Hello</item>");
            CHECK(IVBSAXXMLReader_parse(vbr, xmlv) == S_OK);
            VariantClear(&xmlv);
            CHECK(vbh.got_locator == 1 && vbh.start_doc == 1 && vbh.end_doc == 1);
            CHECK(vbh.start_elem == 1 && vbh.end_elem == 1 && vbh.attr_count == 1);
            CHECK(wcscmp(vbh.elem_name, L"item") == 0 && wcscmp(vbh.attr_val, L"A7") == 0 && wcscmp(vbh.chars, L"Hello") == 0);

            /* Malformed XML triggers IVBSAXErrorHandler::fatalError */
            VariantInit(&xmlv);
            xmlv.vt = VT_BSTR; xmlv.bstrVal = SysAllocString(L"<broken><unclosed>");
            CHECK(FAILED(IVBSAXXMLReader_parse(vbr, xmlv)));
            VariantClear(&xmlv);
            CHECK(vbe.fatal_count == 1 && vbe.got_loc == 1);
            CHECK(IVBSAXXMLReader_putref_contentHandler(vbr, NULL) == S_OK);
            CHECK(IVBSAXXMLReader_putref_errorHandler(vbr, NULL) == S_OK);
        }
        if (vbr) IVBSAXXMLReader_Release(vbr);
        if (sflt) ISAXXMLFilter_Release(sflt);
        if (vbflt) IVBSAXXMLFilter_Release(vbflt);
        if (mxf) IMXXMLFilter_Release(mxf);
        if (sloc) ISAXLocator_Release(sloc);
        if (vbloc) IVBSAXLocator_Release(vbloc);
        ISAXXMLReader_Release(rdr);
    }

    /* 4. IMXNamespacePrefixes from IVBMXNamespaceManager */
    IVBMXNamespaceManager *nsm = NULL;
    CHECK(CoCreateInstance(&CLSID_MXNamespaceManager60, NULL, CLSCTX_INPROC_SERVER, &IID_IVBMXNamespaceManager, (void **)&nsm) == S_OK && nsm);
    if (nsm) {
        BSTR p1 = SysAllocString(L"a"), u1 = SysAllocString(L"urn:alpha");
        CHECK(IVBMXNamespaceManager_declarePrefix(nsm, p1, u1) == S_OK);
        IMXNamespacePrefixes *pfxs = NULL;
        CHECK(IVBMXNamespaceManager_getDeclaredPrefixes(nsm, &pfxs) == S_OK && pfxs);
        if (pfxs) {
            LONG len = 0; BSTR item = NULL; IUnknown *en = NULL;
            CHECK(IMXNamespacePrefixes_get_length(pfxs, &len) == S_OK && len >= 2);
            CHECK(IMXNamespacePrefixes_get_item(pfxs, len - 1, &item) == S_OK && item && wcscmp(item, L"a") == 0);
            if (item) SysFreeString(item);
            CHECK(IMXNamespacePrefixes_get__newEnum(pfxs, &en) == S_OK && en);
            if (en) IUnknown_Release(en);
            IMXNamespacePrefixes_Release(pfxs);
        }
        IMXNamespacePrefixes *matched = NULL;
        CHECK(IVBMXNamespaceManager_getPrefixes(nsm, u1, &matched) == S_OK && matched);
        if (matched) {
            LONG len = 0;
            CHECK(IMXNamespacePrefixes_get_length(matched, &len) == S_OK && len == 1);
            IMXNamespacePrefixes_Release(matched);
        }
        SysFreeString(p1); SysFreeString(u1);
        IVBMXNamespaceManager_Release(nsm);
    }
}

static void test_msxml_som_14(void)
{
    static const WCHAR kXsd[] =
        L"<xs:schema xmlns:xs='http://www.w3.org/2001/XMLSchema' "
        L"           targetNamespace='urn:demo' xmlns:tns='urn:demo' version='2.0' id='s1'>"
        L"  <xs:simpleType name='ColorType'>"
        L"    <xs:restriction base='xs:string'>"
        L"      <xs:enumeration value='red'/>"
        L"      <xs:enumeration value='blue'/>"
        L"      <xs:minLength value='3'/>"
        L"      <xs:maxLength value='4'/>"
        L"      <xs:pattern value='[a-z]+'/>"
        L"    </xs:restriction>"
        L"  </xs:simpleType>"
        L"  <xs:attributeGroup name='CommonAttrs'>"
        L"    <xs:attribute name='lang' type='xs:string' use='optional' default='en'/>"
        L"    <xs:anyAttribute namespace='##other' processContents='lax'/>"
        L"  </xs:attributeGroup>"
        L"  <xs:group name='BodyGroup'>"
        L"    <xs:sequence>"
        L"      <xs:element name='title' type='xs:string' minOccurs='1' maxOccurs='1'/>"
        L"      <xs:any namespace='##any' processContents='skip' minOccurs='0' maxOccurs='unbounded'/>"
        L"    </xs:sequence>"
        L"  </xs:group>"
        L"  <xs:notation name='gif' public='-//W3C//GIF' system='gif.exe'/>"
        L"  <xs:complexType name='ItemType'>"
        L"    <xs:sequence>"
        L"      <xs:element name='color' type='tns:ColorType' minOccurs='1' maxOccurs='unbounded'/>"
        L"      <xs:any namespace='##other' processContents='lax' minOccurs='0' maxOccurs='1'/>"
        L"    </xs:sequence>"
        L"    <xs:attribute name='id' type='xs:int' use='required'/>"
        L"    <xs:anyAttribute namespace='##any' processContents='strict'/>"
        L"  </xs:complexType>"
        L"  <xs:element name='item' type='tns:ItemType' nillable='true'>"
        L"    <xs:key name='ItemKey'><xs:selector xpath='.'/><xs:field xpath='@id'/></xs:key>"
        L"    <xs:keyref name='ItemRef' refer='tns:ItemKey'><xs:selector xpath='.'/><xs:field xpath='@id'/></xs:keyref>"
        L"  </xs:element>"
        L"  <xs:attribute name='globalAttr' type='xs:int' fixed='7'/>"
        L"</xs:schema>";

    IXMLDOMDocument2 *xsd_doc = NULL;
    CHECK(CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&xsd_doc) == S_OK && xsd_doc);
    VARIANT_BOOL ok = VARIANT_FALSE;
    BSTR bx = SysAllocString(kXsd);
    CHECK(IXMLDOMDocument2_loadXML(xsd_doc, bx, &ok) == S_OK && ok == VARIANT_TRUE);
    SysFreeString(bx);

    IXMLDOMSchemaCollection2 *sc = NULL;
    CHECK(CoCreateInstance(&CLSID_XMLSchemaCache60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMSchemaCollection2, (void **)&sc) == S_OK && sc);
    if (sc && xsd_doc) {
        BSTR ns = SysAllocString(L"urn:demo");
        VARIANT vdoc; VariantInit(&vdoc); vdoc.vt = VT_DISPATCH; vdoc.pdispVal = (IDispatch *)xsd_doc;
        CHECK(IXMLDOMSchemaCollection2_add(sc, ns, vdoc) == S_OK);

        ISchema *schema = NULL;
        CHECK(IXMLDOMSchemaCollection2_getSchema(sc, ns, &schema) == S_OK && schema);
        if (schema) {
            /* ISchema & ISchemaItem */
            BSTR tns = NULL, ver = NULL, sid = NULL;
            SOMITEMTYPE ity = 0;
            IVBSAXAttributes *uha = NULL;
            VARIANT_BOOL wrote = VARIANT_TRUE;
            CHECK(ISchema_get_targetNamespace(schema, &tns) == S_OK && tns && wcscmp(tns, L"urn:demo") == 0); SysFreeString(tns);
            CHECK(ISchema_get_version(schema, &ver) == S_OK && ver && wcscmp(ver, L"2.0") == 0); SysFreeString(ver);
            CHECK(ISchema_get_id(schema, &sid) == S_OK && sid && wcscmp(sid, L"s1") == 0); SysFreeString(sid);
            CHECK(ISchema_get_itemType(schema, &ity) == S_OK && ity == SOMITEM_SCHEMA);
            CHECK(ISchema_get_unhandledAttributes(schema, &uha) == S_OK && uha);
            if (uha) IVBSAXAttributes_Release(uha);
            CHECK(ISchema_writeAnnotation(schema, NULL, &wrote) == S_OK && wrote == VARIANT_FALSE);

            /* ISchemaStringCollection (schemaLocations) */
            ISchemaStringCollection *locs = NULL;
            CHECK(ISchema_get_schemaLocations(schema, &locs) == S_OK && locs);
            if (locs) {
                LONG n = -1; CHECK(ISchemaStringCollection_get_length(locs, &n) == S_OK && n == 0);
                ISchemaStringCollection_Release(locs);
            }

            /* ISchemaItemCollection + ISchemaType (ColorType) + ISchemaComplexType (ItemType) */
            ISchemaItemCollection *types = NULL;
            CHECK(ISchema_get_types(schema, &types) == S_OK && types);
            if (types) {
                LONG tlen = 0;
                CHECK(ISchemaItemCollection_get_length(types, &tlen) == S_OK && tlen == 2);
                BSTR cname = SysAllocString(L"ColorType");
                ISchemaItem *citem = NULL;
                CHECK(ISchemaItemCollection_itemByName(types, cname, &citem) == S_OK && citem);
                SysFreeString(cname);
                if (citem) {
                    ISchemaType *ctype = NULL;
                    CHECK(ISchemaItem_QueryInterface(citem, &IID_ISchemaType, (void **)&ctype) == S_OK && ctype);
                    if (ctype) {
                        VARIANT_BOOL v1 = VARIANT_FALSE, v2 = VARIANT_TRUE;
                        BSTR br = SysAllocString(L"red"), bg = SysAllocString(L"green");
                        CHECK(ISchemaType_isValid(ctype, br, &v1) == S_OK && v1 == VARIANT_TRUE);
                        CHECK(ISchemaType_isValid(ctype, bg, &v2) == S_OK && v2 == VARIANT_FALSE);
                        SysFreeString(br); SysFreeString(bg);
                        ISchemaStringCollection *enums = NULL, *pats = NULL;
                        CHECK(ISchemaType_get_enumeration(ctype, &enums) == S_OK && enums);
                        if (enums) {
                            LONG el = 0; BSTR ev = NULL;
                            CHECK(ISchemaStringCollection_get_length(enums, &el) == S_OK && el == 2);
                            CHECK(ISchemaStringCollection_get_item(enums, 0, &ev) == S_OK && ev && wcscmp(ev, L"red") == 0);
                            SysFreeString(ev);
                            ISchemaStringCollection_Release(enums);
                        }
                        CHECK(ISchemaType_get_patterns(ctype, &pats) == S_OK && pats);
                        if (pats) {
                            LONG pl = 0; CHECK(ISchemaStringCollection_get_length(pats, &pl) == S_OK && pl == 1);
                            ISchemaStringCollection_Release(pats);
                        }
                        ISchemaType_Release(ctype);
                    }
                    ISchemaItem_Release(citem);
                }

                BSTR iname = SysAllocString(L"ItemType");
                ISchemaItem *iitem = NULL;
                CHECK(ISchemaItemCollection_itemByQName(types, iname, ns, &iitem) == S_OK && iitem);
                SysFreeString(iname);
                if (iitem) {
                    ISchemaComplexType *cx = NULL;
                    CHECK(ISchemaItem_QueryInterface(iitem, &IID_ISchemaComplexType, (void **)&cx) == S_OK && cx);
                    if (cx) {
                        SCHEMACONTENTTYPE ct = 0;
                        CHECK(ISchemaComplexType_get_contentType(cx, &ct) == S_OK && ct == SCHEMACONTENTTYPE_ELEMENTONLY);
                        ISchemaAny *aa = NULL;
                        CHECK(ISchemaComplexType_get_anyAttribute(cx, &aa) == S_OK && aa);
                        if (aa) {
                            SCHEMAPROCESSCONTENTS pc = 0;
                            CHECK(ISchemaAny_get_processContents(aa, &pc) == S_OK && pc == SCHEMAPROCESSCONTENTS_STRICT);
                            ISchemaAny_Release(aa);
                        }
                        ISchemaItemCollection *cattrs = NULL;
                        CHECK(ISchemaComplexType_get_attributes(cx, &cattrs) == S_OK && cattrs);
                        if (cattrs) {
                            LONG al = 0; CHECK(ISchemaItemCollection_get_length(cattrs, &al) == S_OK && al == 1);
                            ISchemaItem *ai = NULL;
                            CHECK(ISchemaItemCollection_get_item(cattrs, 0, &ai) == S_OK && ai);
                            if (ai) {
                                ISchemaAttribute *sa = NULL;
                                CHECK(ISchemaItem_QueryInterface(ai, &IID_ISchemaAttribute, (void **)&sa) == S_OK && sa);
                                if (sa) {
                                    SCHEMAUSE u = 0;
                                    CHECK(ISchemaAttribute_get_use(sa, &u) == S_OK && u == SCHEMAUSE_REQUIRED);
                                    ISchemaAttribute_Release(sa);
                                }
                                ISchemaItem_Release(ai);
                            }
                            ISchemaItemCollection_Release(cattrs);
                        }
                        ISchemaModelGroup *mg = NULL;
                        CHECK(ISchemaComplexType_get_contentModel(cx, &mg) == S_OK && mg);
                        if (mg) {
                            ISchemaItemCollection *parts = NULL;
                            CHECK(ISchemaModelGroup_get_particles(mg, &parts) == S_OK && parts);
                            if (parts) {
                                LONG plen = 0; CHECK(ISchemaItemCollection_get_length(parts, &plen) == S_OK && plen == 2);
                                ISchemaItem *p0 = NULL, *p1 = NULL;
                                CHECK(ISchemaItemCollection_get_item(parts, 0, &p0) == S_OK && p0);
                                CHECK(ISchemaItemCollection_get_item(parts, 1, &p1) == S_OK && p1);
                                if (p0) {
                                    ISchemaParticle *sp = NULL;
                                    CHECK(ISchemaItem_QueryInterface(p0, &IID_ISchemaParticle, (void **)&sp) == S_OK && sp);
                                    if (sp) {
                                        VARIANT mn, mx; VariantInit(&mn); VariantInit(&mx);
                                        CHECK(ISchemaParticle_get_minOccurs(sp, &mn) == S_OK && mn.lVal == 1);
                                        CHECK(ISchemaParticle_get_maxOccurs(sp, &mx) == S_OK && mx.lVal == -1);
                                        ISchemaParticle_Release(sp);
                                    }
                                    ISchemaItem_Release(p0);
                                }
                                if (p1) {
                                    ISchemaAny *anyp = NULL;
                                    CHECK(ISchemaItem_QueryInterface(p1, &IID_ISchemaAny, (void **)&anyp) == S_OK && anyp);
                                    if (anyp) {
                                        ISchemaStringCollection *ans = NULL;
                                        CHECK(ISchemaAny_get_namespaces(anyp, &ans) == S_OK && ans);
                                        if (ans) ISchemaStringCollection_Release(ans);
                                        ISchemaAny_Release(anyp);
                                    }
                                    ISchemaItem_Release(p1);
                                }
                                ISchemaItemCollection_Release(parts);
                            }
                            ISchemaModelGroup_Release(mg);
                        }
                        ISchemaComplexType_Release(cx);
                    }
                    ISchemaItem_Release(iitem);
                }
                ISchemaItemCollection_Release(types);
            }

            /* ISchemaElement + ISchemaIdentityConstraint */
            ISchemaItemCollection *elems = NULL;
            CHECK(ISchema_get_elements(schema, &elems) == S_OK && elems);
            if (elems) {
                ISchemaItem *ei = NULL;
                CHECK(ISchemaItemCollection_get_item(elems, 0, &ei) == S_OK && ei);
                if (ei) {
                    ISchemaElement *se = NULL;
                    CHECK(ISchemaItem_QueryInterface(ei, &IID_ISchemaElement, (void **)&se) == S_OK && se);
                    if (se) {
                        VARIANT_BOOL nil = VARIANT_FALSE;
                        CHECK(ISchemaElement_get_isNillable(se, &nil) == S_OK && nil == VARIANT_TRUE);
                        ISchemaItemCollection *ics = NULL;
                        CHECK(ISchemaElement_get_identityConstraints(se, &ics) == S_OK && ics);
                        if (ics) {
                            LONG iclen = 0; CHECK(ISchemaItemCollection_get_length(ics, &iclen) == S_OK && iclen == 2);
                            ISchemaItem *ki = NULL;
                            CHECK(ISchemaItemCollection_get_item(ics, 1, &ki) == S_OK && ki);
                            if (ki) {
                                ISchemaIdentityConstraint *ic = NULL;
                                CHECK(ISchemaItem_QueryInterface(ki, &IID_ISchemaIdentityConstraint, (void **)&ic) == S_OK && ic);
                                if (ic) {
                                    BSTR sel = NULL; ISchemaStringCollection *flds = NULL; ISchemaIdentityConstraint *rk = NULL;
                                    CHECK(ISchemaIdentityConstraint_get_selector(ic, &sel) == S_OK && sel && wcscmp(sel, L".") == 0);
                                    SysFreeString(sel);
                                    CHECK(ISchemaIdentityConstraint_get_fields(ic, &flds) == S_OK && flds);
                                    if (flds) ISchemaStringCollection_Release(flds);
                                    CHECK(ISchemaIdentityConstraint_get_referencedKey(ic, &rk) == S_OK && rk);
                                    if (rk) ISchemaIdentityConstraint_Release(rk);
                                    ISchemaIdentityConstraint_Release(ic);
                                }
                                ISchemaItem_Release(ki);
                            }
                            ISchemaItemCollection_Release(ics);
                        }
                        ISchemaElement_Release(se);
                    }
                    ISchemaItem_Release(ei);
                }
                ISchemaItemCollection_Release(elems);
            }

            /* ISchemaAttributeGroup, ISchemaModelGroup (top-level), ISchemaNotation */
            ISchemaItemCollection *ags = NULL, *mgs = NULL, *nots = NULL;
            CHECK(ISchema_get_attributeGroups(schema, &ags) == S_OK && ags);
            if (ags) {
                ISchemaItem *ai = NULL;
                CHECK(ISchemaItemCollection_get_item(ags, 0, &ai) == S_OK && ai);
                if (ai) {
                    ISchemaAttributeGroup *ag = NULL;
                    CHECK(ISchemaItem_QueryInterface(ai, &IID_ISchemaAttributeGroup, (void **)&ag) == S_OK && ag);
                    if (ag) {
                        ISchemaAny *aa = NULL; CHECK(ISchemaAttributeGroup_get_anyAttribute(ag, &aa) == S_OK && aa);
                        if (aa) ISchemaAny_Release(aa);
                        ISchemaAttributeGroup_Release(ag);
                    }
                    ISchemaItem_Release(ai);
                }
                ISchemaItemCollection_Release(ags);
            }
            CHECK(ISchema_get_modelGroups(schema, &mgs) == S_OK && mgs);
            if (mgs) {
                LONG ml = 0; CHECK(ISchemaItemCollection_get_length(mgs, &ml) == S_OK && ml == 1);
                ISchemaItemCollection_Release(mgs);
            }
            CHECK(ISchema_get_notations(schema, &nots) == S_OK && nots);
            if (nots) {
                ISchemaItem *ni = NULL;
                CHECK(ISchemaItemCollection_get_item(nots, 0, &ni) == S_OK && ni);
                if (ni) {
                    ISchemaNotation *sn = NULL;
                    CHECK(ISchemaItem_QueryInterface(ni, &IID_ISchemaNotation, (void **)&sn) == S_OK && sn);
                    if (sn) {
                        BSTR pub = NULL, sys = NULL;
                        CHECK(ISchemaNotation_get_publicIdentifier(sn, &pub) == S_OK && pub && wcscmp(pub, L"-//W3C//GIF") == 0);
                        CHECK(ISchemaNotation_get_systemIdentifier(sn, &sys) == S_OK && sys && wcscmp(sys, L"gif.exe") == 0);
                        SysFreeString(pub); SysFreeString(sys);
                        ISchemaNotation_Release(sn);
                    }
                    ISchemaItem_Release(ni);
                }
                ISchemaItemCollection_Release(nots);
            }
            ISchema_Release(schema);
        }

        /* getDeclaration on an instance DOM element */
        IXMLDOMDocument2 *inst = NULL;
        CHECK(CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&inst) == S_OK && inst);
        if (inst) {
            BSTR binst = SysAllocString(L"<item xmlns='urn:demo' id='1'><color>red</color></item>");
            VARIANT_BOOL iok = VARIANT_FALSE;
            CHECK(IXMLDOMDocument2_loadXML(inst, binst, &iok) == S_OK && iok == VARIANT_TRUE);
            SysFreeString(binst);
            IXMLDOMElement *root = NULL;
            CHECK(IXMLDOMDocument2_get_documentElement(inst, &root) == S_OK && root);
            if (root) {
                ISchemaItem *decl = NULL;
                CHECK(IXMLDOMSchemaCollection2_getDeclaration(sc, (IXMLDOMNode *)root, &decl) == S_OK && decl);
                if (decl) {
                    BSTR dn = NULL;
                    CHECK(ISchemaItem_get_name(decl, &dn) == S_OK && dn && wcscmp(dn, L"item") == 0);
                    SysFreeString(dn);
                    ISchemaItem_Release(decl);
                }
                IXMLDOMElement_Release(root);
            }
            IXMLDOMDocument2_Release(inst);
        }
        SysFreeString(ns);
        IXMLDOMSchemaCollection2_Release(sc);
    }
    if (xsd_doc) IXMLDOMDocument2_Release(xsd_doc);
}

static void test_msxml_dom_and_xhr(void)
{
    /* 1. IXMLDOMParseError2 + IXMLDOMParseErrorCollection */
    IXMLDOMDocument2 *doc = NULL;
    CHECK(CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&doc) == S_OK && doc);
    if (doc) {
        VARIANT_BOOL ok = VARIANT_TRUE;
        BSTR bad = SysAllocString(L"<bad><unclosed>");
        CHECK(IXMLDOMDocument2_loadXML(doc, bad, &ok) == S_FALSE && ok == VARIANT_FALSE);
        SysFreeString(bad);
        IXMLDOMParseError *pe = NULL;
        CHECK(IXMLDOMDocument2_get_parseError(doc, &pe) == S_OK && pe);
        if (pe) {
            IXMLDOMParseError2 *pe2 = NULL;
            CHECK(IXMLDOMParseError_QueryInterface(pe, &IID_IXMLDOMParseError2, (void **)&pe2) == S_OK && pe2);
            if (pe2) {
                BSTR xp = NULL; LONG pcnt = -1;
                CHECK(IXMLDOMParseError2_get_errorXPath(pe2, &xp) == S_OK && xp != NULL); SysFreeString(xp);
                CHECK(IXMLDOMParseError2_get_errorParametersCount(pe2, &pcnt) == S_OK && pcnt == 0);
                IXMLDOMParseErrorCollection *col = NULL;
                CHECK(IXMLDOMParseError2_get_allErrors(pe2, &col) == S_OK && col);
                if (col) {
                    LONG clen = 0; IXMLDOMParseError2 *it0 = NULL, *nx = NULL; IUnknown *en = NULL;
                    CHECK(IXMLDOMParseErrorCollection_get_length(col, &clen) == S_OK && clen == 1);
                    CHECK(IXMLDOMParseErrorCollection_get_item(col, 0, &it0) == S_OK && it0);
                    if (it0) IXMLDOMParseError2_Release(it0);
                    CHECK(IXMLDOMParseErrorCollection_get_next(col, &nx) == S_OK && nx);
                    if (nx) IXMLDOMParseError2_Release(nx);
                    CHECK(IXMLDOMParseErrorCollection_reset(col) == S_OK);
                    CHECK(IXMLDOMParseErrorCollection_get__newEnum(col, &en) == S_OK && en);
                    if (en) IUnknown_Release(en);
                    IXMLDOMParseErrorCollection_Release(col);
                }
                IXMLDOMParseError2_Release(pe2);
            }
            IXMLDOMParseError_Release(pe);
        }

        /* 2. IXMLDOMEntity & IXMLDOMNotation via DOMDocument30 (DTD enabled by default) */
        IXMLDOMDocument2 *d3 = NULL;
        CHECK(CoCreateInstance(&CLSID_DOMDocument30_, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&d3) == S_OK && d3);
        if (d3) {
            CHECK(IXMLDOMDocument2_put_validateOnParse(d3, VARIANT_FALSE) == S_OK);
            BSTR dtdxml = SysAllocString(
                L"<!DOCTYPE root [ <!ENTITY greeting 'hi'> <!NOTATION png PUBLIC '-//W3C//PNG' 'png.exe'> ]>"
                L"<root><a/><b/><b/></root>");
            VARIANT_BOOL dok = VARIANT_FALSE;
            CHECK(IXMLDOMDocument2_loadXML(d3, dtdxml, &dok) == S_OK && dok == VARIANT_TRUE);
            SysFreeString(dtdxml);
            IXMLDOMDocumentType *dt = NULL;
            CHECK(IXMLDOMDocument2_get_doctype(d3, &dt) == S_OK && dt);
            if (dt) {
                IXMLDOMNamedNodeMap *ents = NULL, *nots = NULL;
                CHECK(IXMLDOMDocumentType_get_entities(dt, &ents) == S_OK && ents);
                if (ents) {
                    LONG el = 0; IXMLDOMNode *en = NULL;
                    CHECK(IXMLDOMNamedNodeMap_get_length(ents, &el) == S_OK && el >= 1);
                    CHECK(IXMLDOMNamedNodeMap_get_item(ents, 0, &en) == S_OK && en);
                    if (en) {
                        IXMLDOMEntity *ent = NULL;
                        CHECK(IXMLDOMNode_QueryInterface(en, &IID_IXMLDOMEntity, (void **)&ent) == S_OK && ent);
                        if (ent) {
                            VARIANT vp, vs; VariantInit(&vp); VariantInit(&vs); BSTR nn = NULL;
                            IXMLDOMEntity_get_publicId(ent, &vp);
                            IXMLDOMEntity_get_systemId(ent, &vs);
                            IXMLDOMEntity_get_notationName(ent, &nn);
                            VariantClear(&vp); VariantClear(&vs); if (nn) SysFreeString(nn);
                            IXMLDOMEntity_Release(ent);
                        }
                        IXMLDOMNode_Release(en);
                    }
                    IXMLDOMNamedNodeMap_Release(ents);
                }
                CHECK(IXMLDOMDocumentType_get_notations(dt, &nots) == S_OK && nots);
                if (nots) {
                    LONG nl = 0; IXMLDOMNode *nn = NULL;
                    CHECK(IXMLDOMNamedNodeMap_get_length(nots, &nl) == S_OK && nl >= 1);
                    CHECK(IXMLDOMNamedNodeMap_get_item(nots, 0, &nn) == S_OK && nn);
                    if (nn) {
                        IXMLDOMNotation *notn = NULL;
                        CHECK(IXMLDOMNode_QueryInterface(nn, &IID_IXMLDOMNotation, (void **)&notn) == S_OK && notn);
                        if (notn) {
                            VARIANT vp, vs; VariantInit(&vp); VariantInit(&vs);
                            CHECK(IXMLDOMNotation_get_publicId(notn, &vp) == S_OK && vp.vt == VT_BSTR && wcscmp(vp.bstrVal, L"-//W3C//PNG") == 0);
                            CHECK(IXMLDOMNotation_get_systemId(notn, &vs) == S_OK && vs.vt == VT_BSTR && wcscmp(vs.bstrVal, L"png.exe") == 0);
                            VariantClear(&vp); VariantClear(&vs);
                            IXMLDOMNotation_Release(notn);
                        }
                        IXMLDOMNode_Release(nn);
                    }
                    IXMLDOMNamedNodeMap_Release(nots);
                }
                IXMLDOMDocumentType_Release(dt);
            }

            /* 3. IXTLRuntime on DOM node */
            IXMLDOMElement *root = NULL;
            CHECK(IXMLDOMDocument2_get_documentElement(d3, &root) == S_OK && root);
            if (root) {
                IXTLRuntime *xtl = NULL;
                CHECK(IXMLDOMElement_QueryInterface(root, &IID_IXTLRuntime, (void **)&xtl) == S_OK && xtl);
                if (xtl) {
                    IXMLDOMNode *last = NULL;
                    CHECK(IXMLDOMElement_get_lastChild(root, &last) == S_OK && last);
                    LONG uid = 0, dep = 0, cnum = 0, acnum = 0, anc = 0;
                    CHECK(IXTLRuntime_uniqueID(xtl, last, &uid) == S_OK && uid != 0);
                    CHECK(IXTLRuntime_depth(xtl, last, &dep) == S_OK && dep == 2);
                    CHECK(IXTLRuntime_childNumber(xtl, last, &cnum) == S_OK && cnum == 2);
                    CHECK(IXTLRuntime_absoluteChildNumber(xtl, last, &acnum) == S_OK && acnum == 3);
                    BSTR brt = SysAllocString(L"root");
                    CHECK(IXTLRuntime_ancestorChildNumber(xtl, brt, last, &anc) == S_OK && anc == 1);
                    SysFreeString(brt);
                    BSTR bf1 = SysAllocString(L"I"), bo1 = NULL;
                    CHECK(IXTLRuntime_formatIndex(xtl, 4, bf1, &bo1) == S_OK && bo1 && wcscmp(bo1, L"IV") == 0);
                    SysFreeString(bf1); SysFreeString(bo1);
                    BSTR bf2 = SysAllocString(L"0.00"), bo2 = NULL;
                    CHECK(IXTLRuntime_formatNumber(xtl, 3.5, bf2, &bo2) == S_OK && bo2 && wcscmp(bo2, L"3.50") == 0);
                    SysFreeString(bf2); SysFreeString(bo2);
                    VARIANT vd, vo; VariantInit(&vd); VariantInit(&vo);
                    vd.vt = VT_BSTR; vd.bstrVal = SysAllocString(L"2026-01-01");
                    BSTR bo3 = NULL, bo4 = NULL;
                    CHECK(IXTLRuntime_formatDate(xtl, vd, NULL, vo, &bo3) == S_OK && bo3); SysFreeString(bo3);
                    CHECK(IXTLRuntime_formatTime(xtl, vd, NULL, vo, &bo4) == S_OK && bo4); SysFreeString(bo4);
                    VariantClear(&vd);
                    if (last) IXMLDOMNode_Release(last);
                    IXTLRuntime_Release(xtl);
                }
                IXMLDOMElement_Release(root);
            }
            IXMLDOMDocument2_Release(d3);
        }

        /* 4. IDSOControl via CoCreateInstance(CLSID_XMLDSOControl) + QI on DOMDocument */
        IDSOControl_t *dso = NULL;
        CHECK(CoCreateInstance(&CLSID_XMLDSOControl_, NULL, CLSCTX_INPROC_SERVER, &IID_IDSOControl_, (void **)&dso) == S_OK && dso);
        if (dso) {
            BOOL jc = TRUE; LONG rs = 0; IXMLDOMDocument *got_doc = NULL;
            CHECK(dso->lpVtbl->put_JavaDSOCompatible(dso, TRUE) == S_OK);
            CHECK(dso->lpVtbl->get_JavaDSOCompatible(dso, &jc) == S_OK && jc == TRUE);
            CHECK(dso->lpVtbl->get_readyState(dso, &rs) == S_OK && rs == 4);
            CHECK(dso->lpVtbl->put_XMLDocument(dso, (IXMLDOMDocument *)doc) == S_OK);
            CHECK(dso->lpVtbl->get_XMLDocument(dso, &got_doc) == S_OK && got_doc != NULL);
            if (got_doc) IXMLDOMDocument_Release(got_doc);
            dso->lpVtbl->Release(dso);
        }
        IDSOControl_t *doc_dso = NULL;
        CHECK(IXMLDOMDocument2_QueryInterface(doc, &IID_IDSOControl_, (void **)&doc_dso) == S_OK && doc_dso);
        if (doc_dso) doc_dso->lpVtbl->Release(doc_dso);

        IXMLDOMDocument2_Release(doc);
    }

    /* 5. IXMLHTTPRequest2Callback & IXMLHTTPRequest3Callback on FreeThreadedXMLHTTP60 */
    IXMLHTTPRequest3 *xhr = NULL;
    CHECK(CoCreateInstance(&CLSID_FreeThreadedXMLHTTP60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPRequest3, (void **)&xhr) == S_OK && xhr);
    if (xhr) {
        WSADATA wsa;
        WSAStartup(MAKEWORD(2, 2), &wsa);
        SOCKET ls = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(ls, (struct sockaddr *)&sa, sizeof(sa));
        listen(ls, 2);
        int sl = sizeof(sa); getsockname(ls, (struct sockaddr *)&sa, &sl);
        int port = ntohs(sa.sin_port);
        HANDLE sth = CreateThread(NULL, 0, xhr_loopback_srv_495, (void *)(uintptr_t)ls, 0, NULL);

        TestXhrCb cb; memset(&cb, 0, sizeof(cb)); cb.iface.lpVtbl = &g_xcb_vtbl; cb.refs = 1;
        cb.done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        WCHAR url[64];
        swprintf(url, 64, L"http://127.0.0.1:%d/", port);
        CHECK(IXMLHTTPRequest3_Open(xhr, L"GET", url, (IXMLHTTPRequest2Callback *)&cb.iface, NULL, NULL, NULL, NULL) == S_OK);
        CHECK(IXMLHTTPRequest3_Send(xhr, NULL, 0) == S_OK);
        CHECK(WaitForSingleObject(cb.done_ev, 4000) == WAIT_OBJECT_0);
        CHECK(cb.headers_called == 1 && cb.resp_called == 1 && cb.status == 200);
        CloseHandle(cb.done_ev);
        closesocket(ls);
        if (sth) { WaitForSingleObject(sth, 1000); CloseHandle(sth); }
        WSACleanup();

        IXMLHTTPRequest3Callback *def_cb = NULL;
        CHECK(IXMLHTTPRequest3_QueryInterface(xhr, &IID_IXMLHTTPRequest3Callback, (void **)&def_cb) == S_OK && def_cb);
        if (def_cb) {
            CHECK(IXMLHTTPRequest3Callback_OnRedirect(def_cb, (IXMLHTTPRequest2 *)xhr, L"https://example.com/2") == S_OK);
            CHECK(IXMLHTTPRequest3Callback_OnHeadersAvailable(def_cb, (IXMLHTTPRequest2 *)xhr, 200, L"OK") == S_OK);
            CHECK(IXMLHTTPRequest3Callback_OnDataAvailable(def_cb, (IXMLHTTPRequest2 *)xhr, NULL) == S_OK);
            CHECK(IXMLHTTPRequest3Callback_OnResponseReceived(def_cb, (IXMLHTTPRequest2 *)xhr, NULL) == S_OK);
            CHECK(IXMLHTTPRequest3Callback_OnError(def_cb, (IXMLHTTPRequest2 *)xhr, E_FAIL) == S_OK);
            CHECK(IXMLHTTPRequest3Callback_OnServerCertificateReceived(def_cb, xhr, 0, 0, NULL) == S_OK);
            CHECK(IXMLHTTPRequest3Callback_OnClientCertificateRequested(def_cb, xhr, 0, NULL) == S_OK);
            IXMLHTTPRequest3Callback_Release(def_cb);
        }
        IXMLHTTPRequest3_Release(xhr);
    }
}

/* ---- R2 regression test helpers: 3-slot IUnknown & lying-QI guest COM object ---- */
typedef struct BadGuestObj {
    const void *lpVtbl;
    LONG refs;
    int lie_qi;
} BadGuestObj;

static HRESULT STDMETHODCALLTYPE bad_QI(IUnknown *This, REFIID riid, void **ppv)
{
    BadGuestObj *b = (BadGuestObj *)This;
    if (!ppv) return E_POINTER;
    if (b->lie_qi) {
        *ppv = (void *)(uintptr_t)0xDEAD1234u;
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IUnknown)) {
        This->lpVtbl->AddRef(This);
        *ppv = This;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE bad_AddRef(IUnknown *This) { return ++((BadGuestObj *)This)->refs; }
static ULONG STDMETHODCALLTYPE bad_Release(IUnknown *This) { return --((BadGuestObj *)This)->refs; }
static IUnknownVtbl g_bad_vtbl = { bad_QI, bad_AddRef, bad_Release };

static void test_r2_hardening(void)
{
    BadGuestObj plain3 = { &g_bad_vtbl, 1, 0 };
    BadGuestObj lying  = { &g_bad_vtbl, 1, 1 };

    /* 1. IMXXMLFilter::putref_contentHandler rejects 3-slot IUnknown, accepts IMXWriter via QI, accepts VBSAX handler */
    ISAXXMLReader *rdr = NULL;
    CHECK(CoCreateInstance(&CLSID_SAXXMLReader60, NULL, CLSCTX_INPROC_SERVER, &IID_ISAXXMLReader, (void **)&rdr) == S_OK && rdr);
    if (rdr) {
        IMXXMLFilter *mxf = NULL;
        CHECK(ISAXXMLReader_QueryInterface(rdr, &IID_IMXXMLFilter, (void **)&mxf) == S_OK && mxf);
        if (mxf) {
            CHECK(IMXXMLFilter_putref_contentHandler(mxf, (IUnknown *)&plain3) == E_NOINTERFACE);
            CHECK(IMXXMLFilter_putref_errorHandler(mxf, (IUnknown *)&plain3) == E_NOINTERFACE);
            CHECK(IMXXMLFilter_putref_dtdHandler(mxf, (IUnknown *)&plain3) == E_NOINTERFACE);
            CHECK(IMXXMLFilter_putref_entityResolver(mxf, (IUnknown *)&plain3) == E_NOINTERFACE);

            /* Passing IMXWriter (primary vtable = IDispatch) QIs cleanly to ISAXContentHandler */
            IMXWriter *wr = NULL;
            CHECK(CoCreateInstance(&CLSID_MXXMLWriter60, NULL, CLSCTX_INPROC_SERVER, &IID_IMXWriter, (void **)&wr) == S_OK && wr);
            if (wr) {
                CHECK(IMXXMLFilter_putref_contentHandler(mxf, (IUnknown *)wr) == S_OK);
                VARIANT xmlv; VariantInit(&xmlv);
                xmlv.vt = VT_BSTR; xmlv.bstrVal = SysAllocString(L"<ok/>");
                CHECK(ISAXXMLReader_parse(rdr, xmlv) == S_OK);
                VariantClear(&xmlv);
                CHECK(IMXXMLFilter_putref_contentHandler(mxf, NULL) == S_OK);
                IMXWriter_Release(wr);
            }

            /* Passing IVBSAXContentHandler routes cleanly to VBSAX handler */
            TestVBHandler vbh; memset(&vbh, 0, sizeof(vbh)); vbh.iface.lpVtbl = &g_vbh_vtbl; vbh.refs = 1;
            CHECK(IMXXMLFilter_putref_contentHandler(mxf, (IUnknown *)&vbh.iface) == S_OK);
            VARIANT xmlv; VariantInit(&xmlv);
            xmlv.vt = VT_BSTR; xmlv.bstrVal = SysAllocString(L"<vb>1</vb>");
            CHECK(ISAXXMLReader_parse(rdr, xmlv) == S_OK);
            VariantClear(&xmlv);
            CHECK(vbh.start_elem == 1 && wcscmp(vbh.elem_name, L"vb") == 0);
            CHECK(IMXXMLFilter_putref_contentHandler(mxf, NULL) == S_OK);
            IMXXMLFilter_Release(mxf);
        }
        ISAXXMLReader_Release(rdr);
    }

    /* 2. Lying QI on XHR callback & DSOControl::put_XMLDocument must NOT crash in Release() */
    IXMLHTTPRequest3 *xhr = NULL;
    CHECK(CoCreateInstance(&CLSID_FreeThreadedXMLHTTP60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPRequest3, (void **)&xhr) == S_OK && xhr);
    if (xhr) {
        CHECK(IXMLHTTPRequest3_Open(xhr, L"GET", L"https://example.com/", (IXMLHTTPRequest2Callback *)&lying, NULL, NULL, NULL, NULL) == S_OK);
        CHECK(IXMLHTTPRequest3_Send(xhr, NULL, 0) == S_OK);
        IXMLHTTPRequest3_Release(xhr);
    }
    IDSOControl_t *dso = NULL;
    CHECK(CoCreateInstance(&CLSID_XMLDSOControl_, NULL, CLSCTX_INPROC_SERVER, &IID_IDSOControl_, (void **)&dso) == S_OK && dso);
    if (dso) {
        CHECK(dso->lpVtbl->put_XMLDocument(dso, (IXMLDOMDocument *)&lying) == E_INVALIDARG);
        dso->lpVtbl->Release(dso);
    }

    /* 3. Invalid non-NULL node/BSTR pointers to IXTLRuntime & SchemaCache::getDeclaration must NOT crash */
    IXMLDOMDocument2 *doc = NULL;
    CHECK(CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&doc) == S_OK && doc);
    if (doc) {
        IXTLRuntime *xtl = NULL;
        CHECK(IXMLDOMDocument2_QueryInterface(doc, &IID_IXTLRuntime, (void **)&xtl) == S_OK && xtl);
        if (xtl) {
            LONG v = 0; BSTR b = NULL;
            IXMLDOMNode *bogus_node = (IXMLDOMNode *)(uintptr_t)0xDEAD1234u;
            BSTR bogus_bstr = (BSTR)(uintptr_t)0xDEAD1234u;
            CHECK(IXTLRuntime_uniqueID(xtl, bogus_node, &v) == E_INVALIDARG);
            CHECK(IXTLRuntime_depth(xtl, bogus_node, &v) == E_INVALIDARG);
            CHECK(IXTLRuntime_ancestorChildNumber(xtl, bogus_bstr, bogus_node, &v) == E_INVALIDARG);
            CHECK(IXTLRuntime_formatIndex(xtl, 1, bogus_bstr, &b) == E_INVALIDARG);
            CHECK(IXTLRuntime_formatNumber(xtl, 1.0, bogus_bstr, &b) == E_INVALIDARG);
            IXTLRuntime_Release(xtl);
        }
        IXMLDOMDocument2_Release(doc);
    }
    IXMLDOMSchemaCollection2 *sc = NULL;
    CHECK(CoCreateInstance(&CLSID_XMLSchemaCache60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMSchemaCollection2, (void **)&sc) == S_OK && sc);
    if (sc) {
        ISchemaItem *decl = NULL;
        CHECK(IXMLDOMSchemaCollection2_getDeclaration(sc, (IXMLDOMNode *)(uintptr_t)0xDEAD1234u, &decl) == E_INVALIDARG);
        /* 4. Self-referential substitutionGroup/keyref XSD builds & releases without cycle leak */
        IXMLDOMDocument2 *cyc = NULL;
        CHECK(CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&cyc) == S_OK && cyc);
        if (cyc) {
            BSTR x = SysAllocString(
                L"<xs:schema xmlns:xs='http://www.w3.org/2001/XMLSchema' targetNamespace='urn:cyc' xmlns:t='urn:cyc'>"
                L"  <xs:element name='a' type='xs:string' substitutionGroup='t:a'>"
                L"    <xs:keyref name='k' refer='t:k'><xs:selector xpath='.'/><xs:field xpath='.'/></xs:keyref>"
                L"  </xs:element>"
                L"</xs:schema>");
            VARIANT_BOOL ok = VARIANT_FALSE;
            if (IXMLDOMDocument2_loadXML(cyc, x, &ok) == S_OK && ok == VARIANT_TRUE) {
                BSTR ns = SysAllocString(L"urn:cyc");
                VARIANT vd; VariantInit(&vd); vd.vt = VT_DISPATCH; vd.pdispVal = (IDispatch *)cyc;
                if (IXMLDOMSchemaCollection2_add(sc, ns, vd) == S_OK) {
                    ISchema *s = NULL;
                    if (IXMLDOMSchemaCollection2_getSchema(sc, ns, &s) == S_OK && s) ISchema_Release(s);
                }
                SysFreeString(ns);
            }
            SysFreeString(x);
            IXMLDOMDocument2_Release(cyc);
        }
        IXMLDOMSchemaCollection2_Release(sc);
    }
}

int main(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK);
    test_urlmon_16();
    test_msxml_sax_and_ns();
    test_msxml_som_14();
    test_msxml_dom_and_xhr();
    test_r2_hardening();
    CoUninitialize();
    if (fails) {
        printf("P2_2_WEB_IFACES_495 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("P2_2_WEB_IFACES_495 OK\n");
    return 0;
}
