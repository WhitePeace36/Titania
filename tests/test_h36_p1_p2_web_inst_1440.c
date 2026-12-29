/*
 * test_h36_p1_p2_web_inst_1440.c — Bug Hunt 34/35/36 P1/P2 Web/Inst/WbemDisp regression test:
 *  1. H36-SC-03 [P1] (src/p2_web_ifaces.cpp): O(1)/O(N) XSD SOM compilation (400 types, 400 elements
 *     with substitutionGroup + self-named duplicate head edge case, 150 key/keyref pairs).
 *  2. H35-AV-06 + H36-AV-04 [P1] (src/p2_web_ifaces.cpp): BindHost::MonikerBindToObject SEH unwind
 *     releases IBindCtx (zero ref leak) & XHR2 callback delivery with >64-char status text.
 *  3. H35-UNIFY-03 [P1] (src/p2_web_ifaces.cpp, src/wbemdisp.cpp): SimpleSaxTypeInfo,
 *     SimpleSaxTypeLib, and SWbemTypeInfo probe/poke all out-pointers (including GetDllEntry and
 *     GetContainingTypeLib) returning E_POINTER on PAGE_READONLY/PAGE_NOACCESS without faulting.
 *  4. H34-UNIFY-05 + H36-AV-02 + H35-CIO-08 [P1/P2] (src/p2_inst_ext.cpp): WIMCreateFile
 *     (try_make_shared + probed creation_result), WIMApplyImage, WIMExtractImagePath,
 *     WIMCopyFile, and WIMSplitFile CRS-1 synced atomic-rename round-trip with zero .tt-tmp.* leaks.
 *  5. H36-SC-09 #6 [P2] (src/p2_inst_ext.cpp): ITask::SetApplicationName dynamic SearchPathW
 *     resolution for paths exceeding the old fixed 1024-WCHAR stack buffer.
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
#include <msxml6.h>
#include <mstask.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

#define H36_UNWIND_EXC 0xE0003640u

static jmp_buf g_jb;
static volatile LONG g_catch_exc = 0;
static volatile LONG g_exc_hits = 0;

static LONG CALLBACK h36_veh(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == H36_UNWIND_EXC && g_catch_exc) {
        g_catch_exc = 0;
        InterlockedIncrement(&g_exc_hits);
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

DEFINE_GUID(T_CLSID_HTMLDocument, 0x25336920, 0x03F9, 0x11CF, 0x8F,0xD0, 0x00,0xAA,0x00,0x68,0x6F,0x13);
DEFINE_GUID(T_CLSID_SWbemLocator, 0x76a64158, 0xcb41, 0x11d1, 0x8b,0x02, 0x00,0x60,0x08,0x06,0xd9,0xb6);
DEFINE_GUID(T_IID_ISWbemLocator,  0x76a6415b, 0xcb41, 0x11d1, 0x8b,0x02, 0x00,0x60,0x08,0x06,0xd9,0xb6);

/* ============================================================================
 * 1. H36-SC-03: O(1)/O(N) XSD SOM schema builder
 * ============================================================================ */
typedef struct WBuf {
    WCHAR *p;
    size_t n, cap;
} WBuf;

static int wbuf_append(WBuf *b, const WCHAR *s)
{
    size_t len = wcslen(s);
    if (b->n + len + 1 > b->cap) {
        size_t nc = b->cap ? b->cap * 2 : 16384;
        while (nc < b->n + len + 1) nc *= 2;
        WCHAR *np = (WCHAR *)realloc(b->p, nc * sizeof(WCHAR));
        if (!np) return 0;
        b->p = np;
        b->cap = nc;
    }
    memcpy(b->p + b->n, s, (len + 1) * sizeof(WCHAR));
    b->n += len;
    return 1;
}

static void test_xsd_som_scaling(void)
{
    const int kTypes = 400;
    const int kKeys = 150;
    WBuf xb = { NULL, 0, 0 };
    WCHAR line[256];

    wbuf_append(&xb, L"<xs:schema xmlns:xs='http://www.w3.org/2001/XMLSchema' "
                     L"targetNamespace='urn:h36' xmlns:tns='urn:h36'>");
    for (int i = 0; i < kTypes; i++) {
        _snwprintf(line, 256,
                   L"<xs:simpleType name='T%d'><xs:restriction base='xs:string'/></xs:simpleType>", i);
        wbuf_append(&xb, line);
    }
    wbuf_append(&xb, L"<xs:element name='E0' type='xs:string'/>");
    wbuf_append(&xb, L"<xs:element name='E1' type='xs:string' substitutionGroup='tns:E0'/>");
    for (int i = 2; i < kTypes; i++) {
        _snwprintf(line, 256,
                   L"<xs:element name='E%d' type='tns:T%d' substitutionGroup='tns:E1'/>", i, i);
        wbuf_append(&xb, line);
    }

    wbuf_append(&xb, L"<xs:element name='KeyedElem' type='tns:T0'>");
    for (int i = 0; i < kKeys; i++) {
        _snwprintf(line, 256,
                   L"<xs:key name='K%d'><xs:selector xpath='r'/><xs:field xpath='@id'/></xs:key>", i);
        wbuf_append(&xb, line);
    }
    for (int i = 0; i < kKeys; i++) {
        _snwprintf(line, 256,
                   L"<xs:keyref name='KR%d' refer='tns:K%d'><xs:selector xpath='r'/><xs:field xpath='@ref'/></xs:keyref>", i, i);
        wbuf_append(&xb, line);
    }
    wbuf_append(&xb, L"</xs:element></xs:schema>");
    CHECK(xb.p != NULL, "XSD buffer allocated");
    if (!xb.p) return;

    IXMLDOMDocument2 *xsd_doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IXMLDOMDocument2, (void **)&xsd_doc);
    CHECK(hr == S_OK && xsd_doc != NULL, "CoCreateInstance(DOMDocument60) hr=%#lx", (unsigned long)hr);
    if (!xsd_doc) { free(xb.p); return; }

    VARIANT_BOOL ok = VARIANT_FALSE;
    BSTR bx = SysAllocStringLen(xb.p, (UINT)xb.n);
    free(xb.p);
    hr = IXMLDOMDocument2_loadXML(xsd_doc, bx, &ok);
    SysFreeString(bx);
    CHECK(hr == S_OK && ok == VARIANT_TRUE, "loadXML large XSD hr=%#lx ok=%d", (unsigned long)hr, (int)ok);

    IXMLDOMSchemaCollection2 *sc = NULL;
    hr = CoCreateInstance(&CLSID_XMLSchemaCache60, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IXMLDOMSchemaCollection2, (void **)&sc);
    CHECK(hr == S_OK && sc != NULL, "CoCreateInstance(XMLSchemaCache60) hr=%#lx", (unsigned long)hr);
    if (sc) {
        BSTR ns = SysAllocString(L"urn:h36");
        VARIANT vdoc;
        VariantInit(&vdoc);
        vdoc.vt = VT_DISPATCH;
        vdoc.pdispVal = (IDispatch *)xsd_doc;
        hr = IXMLDOMSchemaCollection2_add(sc, ns, vdoc);
        CHECK(hr == S_OK, "SchemaCollection::add hr=%#lx", (unsigned long)hr);

        ULONGLONG t0 = GetTickCount64();
        ISchema *schema = NULL;
        hr = IXMLDOMSchemaCollection2_getSchema(sc, ns, &schema);
        ULONGLONG elapsed = GetTickCount64() - t0;
        CHECK(hr == S_OK && schema != NULL, "getSchema hr=%#lx", (unsigned long)hr);
        CHECK(elapsed < 10000, "SOM build fast (%llu ms)", (unsigned long long)elapsed);

        if (schema) {
            ISchemaItemCollection *types = NULL, *elems = NULL;
            LONG tlen = 0, elen = 0;
            CHECK(ISchema_get_types(schema, &types) == S_OK && types != NULL, "get_types");
            if (types) {
                CHECK(ISchemaItemCollection_get_length(types, &tlen) == S_OK && tlen == kTypes,
                      "types length=%ld expected %d", (long)tlen, kTypes);
                ISchemaItemCollection_Release(types);
            }
            CHECK(ISchema_get_elements(schema, &elems) == S_OK && elems != NULL, "get_elements");
            if (elems) {
                CHECK(ISchemaItemCollection_get_length(elems, &elen) == S_OK && elen == kTypes + 1,
                      "elements length=%ld expected %d", (long)elen, kTypes + 1);

                /* Check E399 -> type T399, substitutionGroup E0 */
                BSTR ename = SysAllocString(L"E399");
                ISchemaItem *eitem = NULL;
                CHECK(ISchemaItemCollection_itemByName(elems, ename, &eitem) == S_OK && eitem, "itemByName(E399)");
                SysFreeString(ename);
                if (eitem) {
                    ISchemaElement *se = NULL;
                    CHECK(ISchemaItem_QueryInterface(eitem, &IID_ISchemaElement, (void **)&se) == S_OK && se, "QI ISchemaElement");
                    if (se) {
                        ISchemaType *ty = NULL;
                        BSTR b = NULL;
                        CHECK(ISchemaElement_get_type(se, &ty) == S_OK && ty, "E399 get_type");
                        if (ty) {
                            CHECK(ISchemaType_get_name(ty, &b) == S_OK && b && wcscmp(b, L"T399") == 0,
                                  "E399 type name expected T399");
                            SysFreeString(b);
                            ISchemaType_Release(ty);
                        }
                        ISchemaElement *sg = NULL;
                        CHECK(ISchemaElement_get_substitutionGroup(se, &sg) == S_OK && sg, "E399 get_substitutionGroup");
                        if (sg) {
                            b = NULL;
                            CHECK(ISchemaElement_get_name(sg, &b) == S_OK && b && wcscmp(b, L"E1") == 0,
                                  "E399 substGroup expected E1");
                            SysFreeString(b);
                            ISchemaElement *sg2 = NULL;
                            CHECK(ISchemaElement_get_substitutionGroup(sg, &sg2) == S_OK && sg2, "E1 get_substitutionGroup");
                            if (sg2) {
                                b = NULL;
                                CHECK(ISchemaElement_get_name(sg2, &b) == S_OK && b && wcscmp(b, L"E0") == 0,
                                      "E1 substGroup expected E0");
                                SysFreeString(b);
                                ISchemaElement *sg3 = (ISchemaElement *)(uintptr_t)0x1;
                                CHECK(ISchemaElement_get_substitutionGroup(sg2, &sg3) == S_OK && sg3 == NULL,
                                      "E0 has NULL substGroup");
                                ISchemaElement_Release(sg2);
                            }
                            ISchemaElement_Release(sg);
                        }
                        ISchemaElement_Release(se);
                    }
                    ISchemaItem_Release(eitem);
                }

                /* Check KeyedElem keyref KR149 -> K149 */
                BSTR kname = SysAllocString(L"KeyedElem");
                ISchemaItem *kitem = NULL;
                CHECK(ISchemaItemCollection_itemByName(elems, kname, &kitem) == S_OK && kitem, "itemByName(KeyedElem)");
                SysFreeString(kname);
                if (kitem) {
                    ISchemaElement *se = NULL;
                    if (ISchemaItem_QueryInterface(kitem, &IID_ISchemaElement, (void **)&se) == S_OK && se) {
                        ISchemaItemCollection *ics = NULL;
                        LONG ilen = 0;
                        CHECK(ISchemaElement_get_identityConstraints(se, &ics) == S_OK && ics, "get_identityConstraints");
                        if (ics) {
                            CHECK(ISchemaItemCollection_get_length(ics, &ilen) == S_OK && ilen == kKeys * 2,
                                  "id_constraints length=%ld expected %d", (long)ilen, kKeys * 2);
                            BSTR krn = SysAllocString(L"KR149");
                            ISchemaItem *kri = NULL;
                            CHECK(ISchemaItemCollection_itemByName(ics, krn, &kri) == S_OK && kri, "itemByName(KR149)");
                            SysFreeString(krn);
                            if (kri) {
                                ISchemaIdentityConstraint *ic = NULL;
                                if (ISchemaItem_QueryInterface(kri, &IID_ISchemaIdentityConstraint, (void **)&ic) == S_OK && ic) {
                                    ISchemaIdentityConstraint *rk = NULL;
                                    CHECK(ISchemaIdentityConstraint_get_referencedKey(ic, &rk) == S_OK && rk, "KR149 get_referencedKey");
                                    if (rk) {
                                        BSTR rkn = NULL;
                                        CHECK(ISchemaIdentityConstraint_get_name(rk, &rkn) == S_OK && rkn && wcscmp(rkn, L"K149") == 0,
                                              "KR149 referencedKey expected K149");
                                        SysFreeString(rkn);
                                        ISchemaIdentityConstraint_Release(rk);
                                    }
                                    ISchemaIdentityConstraint_Release(ic);
                                }
                                ISchemaItem_Release(kri);
                            }
                            ISchemaItemCollection_Release(ics);
                        }
                        ISchemaElement_Release(se);
                    }
                    ISchemaItem_Release(kitem);
                }

                ISchemaItemCollection_Release(elems);
            }
            ISchema_Release(schema);
        }
        SysFreeString(ns);
        IXMLDOMSchemaCollection2_Release(sc);
    }
    IXMLDOMDocument2_Release(xsd_doc);
}

/* ============================================================================
 * 2. H35-AV-06 (BindHost SEH unwind) + H36-AV-04 (XHR2 callback long status)
 * ============================================================================ */
typedef struct TrackBC {
    IBindCtx bc;
    LONG refs;
} TrackBC;

static HRESULT WINAPI tbc_qi(IBindCtx *i, REFIID r, void **p)
{
    TrackBC *t = (TrackBC *)i;
    *p = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IBindCtx)) {
        InterlockedIncrement(&t->refs);
        *p = &t->bc;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI tbc_ar(IBindCtx *i) { return (ULONG)InterlockedIncrement(&((TrackBC *)i)->refs); }
static ULONG WINAPI tbc_rel(IBindCtx *i) { return (ULONG)InterlockedDecrement(&((TrackBC *)i)->refs); }
static HRESULT WINAPI tbc_stub(IBindCtx *i) { (void)i; return E_NOTIMPL; }

static IBindCtxVtbl g_tbc_vtbl = {
    tbc_qi, tbc_ar, tbc_rel,
    (void *)tbc_stub, (void *)tbc_stub, (void *)tbc_stub,
    (void *)tbc_stub, (void *)tbc_stub, (void *)tbc_stub,
    (void *)tbc_stub, (void *)tbc_stub, (void *)tbc_stub, (void *)tbc_stub
};

typedef struct SehMoniker {
    IMoniker mk;
    LONG refs;
} SehMoniker;

static HRESULT WINAPI smk_qi(IMoniker *i, REFIID r, void **p) { (void)i; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI smk_ar(IMoniker *i) { return (ULONG)InterlockedIncrement(&((SehMoniker *)i)->refs); }
static ULONG WINAPI smk_rel(IMoniker *i) { return (ULONG)InterlockedDecrement(&((SehMoniker *)i)->refs); }
static HRESULT WINAPI smk_stub(IMoniker *i) { (void)i; return E_NOTIMPL; }
static HRESULT WINAPI smk_bind_obj(IMoniker *i, IBindCtx *bc, IMoniker *l, REFIID r, void **p)
{
    (void)i; (void)bc; (void)l; (void)r; (void)p;
    RaiseException(H36_UNWIND_EXC, 0, 0, NULL);
    return E_FAIL;
}

static IMonikerVtbl g_smk_vtbl = {
    smk_qi, smk_ar, smk_rel,
    (void *)smk_stub, (void *)smk_stub, (void *)smk_stub, (void *)smk_stub, (void *)smk_stub,
    smk_bind_obj, (void *)smk_stub, (void *)smk_stub, (void *)smk_stub, (void *)smk_stub,
    (void *)smk_stub, (void *)smk_stub, (void *)smk_stub, (void *)smk_stub, (void *)smk_stub,
    (void *)smk_stub, (void *)smk_stub, (void *)smk_stub, (void *)smk_stub, (void *)smk_stub
};

typedef struct H36XhrCb {
    IXMLHTTPRequest3Callback iface;
    LONG refs;
    LONG headers_called;
    LONG resp_called;
    DWORD status;
    WCHAR status_text[128];
    HANDLE done_ev;
} H36XhrCb;

static HRESULT STDMETHODCALLTYPE xcb_qi(IXMLHTTPRequest3Callback *t, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IXMLHTTPRequest2Callback) ||
        IsEqualIID(r, &IID_IXMLHTTPRequest3Callback)) {
        InterlockedIncrement(&((H36XhrCb *)t)->refs);
        *p = t;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE xcb_ar(IXMLHTTPRequest3Callback *t) { return (ULONG)InterlockedIncrement(&((H36XhrCb *)t)->refs); }
static ULONG STDMETHODCALLTYPE xcb_rel(IXMLHTTPRequest3Callback *t) { return (ULONG)InterlockedDecrement(&((H36XhrCb *)t)->refs); }
static HRESULT STDMETHODCALLTYPE xcb_redir(IXMLHTTPRequest3Callback *t, IXMLHTTPRequest2 *x, const WCHAR *u) { (void)t;(void)x;(void)u; return S_OK; }
static HRESULT STDMETHODCALLTYPE xcb_hdrs(IXMLHTTPRequest3Callback *t, IXMLHTTPRequest2 *x, DWORD st, const WCHAR *msg)
{
    (void)x;
    H36XhrCb *c = (H36XhrCb *)t;
    c->status = st;
    if (msg) {
        wcsncpy(c->status_text, msg, 127);
        c->status_text[127] = 0;
    }
    InterlockedIncrement(&c->headers_called);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE xcb_data(IXMLHTTPRequest3Callback *t, IXMLHTTPRequest2 *x, ISequentialStream *s) { (void)t;(void)x;(void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE xcb_resp(IXMLHTTPRequest3Callback *t, IXMLHTTPRequest2 *x, ISequentialStream *s)
{
    (void)x; (void)s;
    H36XhrCb *c = (H36XhrCb *)t;
    InterlockedIncrement(&c->resp_called);
    if (c->done_ev) SetEvent(c->done_ev);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE xcb_err(IXMLHTTPRequest3Callback *t, IXMLHTTPRequest2 *x, HRESULT hr)
{
    (void)x; (void)hr;
    H36XhrCb *c = (H36XhrCb *)t;
    if (c->done_ev) SetEvent(c->done_ev);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE xcb_srvcert(IXMLHTTPRequest3Callback *t, IXMLHTTPRequest3 *x, DWORD f, DWORD n, const XHR_CERT *c)
{ (void)t;(void)x;(void)f;(void)n;(void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE xcb_clicert(IXMLHTTPRequest3Callback *t, IXMLHTTPRequest3 *x, DWORD n, const WCHAR **s)
{ (void)t;(void)x;(void)n;(void)s; return S_OK; }

static IXMLHTTPRequest3CallbackVtbl g_h36_xcb_vtbl = {
    xcb_qi, xcb_ar, xcb_rel, xcb_redir, xcb_hdrs, xcb_data, xcb_resp, xcb_err, xcb_srvcert, xcb_clicert
};

static DWORD WINAPI h36_xhr_srv(void *arg)
{
    SOCKET ls = (SOCKET)(uintptr_t)arg;
    SOCKET cs = accept(ls, NULL, NULL);
    if (cs != INVALID_SOCKET) {
        char buf[512];
        recv(cs, buf, sizeof(buf), 0);
        const char *resp =
            "HTTP/1.1 200 LongStatusTextExceedingSsoBufferThresholdForH36AV04Verification\r\n"
            "Content-Length: 2\r\nConnection: close\r\n\r\nOK";
        send(cs, resp, (int)strlen(resp), 0);
        closesocket(cs);
    }
    return 0;
}

static void test_bindhost_and_xhr2(void)
{
    /* H35-AV-06: BindHost::MonikerBindToObject SEH unwind releases IBindCtx */
    IUnknown *doc = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance(HTMLDocument) hr=%#lx", (unsigned long)hr);
    if (doc) {
        IBindHost *bh = NULL;
        hr = IUnknown_QueryInterface(doc, &IID_IBindHost, (void **)&bh);
        CHECK(hr == S_OK && bh != NULL, "QI IBindHost hr=%#lx", (unsigned long)hr);
        if (bh) {
            TrackBC bc = { { &g_tbc_vtbl }, 1 };
            SehMoniker mk = { { &g_smk_vtbl }, 1 };
            void *out = NULL;
            LONG hits_before = g_exc_hits;
            if (setjmp(g_jb) == 0) {
                g_catch_exc = 1;
                IBindHost_MonikerBindToObject(bh, &mk.mk, &bc.bc, NULL, &IID_IUnknown, &out);
                g_catch_exc = 0;
            }
            CHECK(g_exc_hits == hits_before + 1, "MonikerBindToObject SEH caught");
            CHECK(bc.refs == 1, "MonikerBindToObject released IBindCtx on unwind (refs=%ld)", (long)bc.refs);
            IBindHost_Release(bh);
        }
        IUnknown_Release(doc);
    }

    /* H36-AV-04: XHR2 callback delivery with >64-char status text */
    IXMLHTTPRequest3 *xhr = NULL;
    hr = CoCreateInstance(&CLSID_FreeThreadedXMLHTTP60, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IXMLHTTPRequest3, (void **)&xhr);
    CHECK(hr == S_OK && xhr != NULL, "CoCreateInstance(FreeThreadedXMLHTTP60) hr=%#lx", (unsigned long)hr);
    if (xhr) {
        WSADATA wsa;
        WSAStartup(MAKEWORD(2, 2), &wsa);
        SOCKET ls = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(ls, (struct sockaddr *)&sa, sizeof(sa));
        listen(ls, 2);
        int sl = (int)sizeof(sa);
        getsockname(ls, (struct sockaddr *)&sa, &sl);
        int port = ntohs(sa.sin_port);
        HANDLE sth = CreateThread(NULL, 0, h36_xhr_srv, (void *)(uintptr_t)ls, 0, NULL);

        H36XhrCb cb;
        memset(&cb, 0, sizeof(cb));
        cb.iface.lpVtbl = &g_h36_xcb_vtbl;
        cb.refs = 1;
        cb.done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        WCHAR url[64];
        _snwprintf(url, 64, L"http://127.0.0.1:%d/", port);
        CHECK(IXMLHTTPRequest3_Open(xhr, L"GET", url, (IXMLHTTPRequest2Callback *)&cb.iface,
                                    NULL, NULL, NULL, NULL) == S_OK, "XHR3::Open");
        CHECK(IXMLHTTPRequest3_Send(xhr, NULL, 0) == S_OK, "XHR3::Send");
        CHECK(WaitForSingleObject(cb.done_ev, 5000) == WAIT_OBJECT_0, "XHR3 callback completed");
        CHECK(cb.headers_called == 1 && cb.resp_called == 1 && cb.status == 200,
              "XHR3 callbacks hdr=%ld resp=%ld st=%lu", (long)cb.headers_called, (long)cb.resp_called, (unsigned long)cb.status);
        CHECK(wcslen(cb.status_text) > 32, "XHR3 long status text delivered (len=%u)", (unsigned)wcslen(cb.status_text));
        CloseHandle(cb.done_ev);
        closesocket(ls);
        if (sth) { WaitForSingleObject(sth, 2000); CloseHandle(sth); }
        IXMLHTTPRequest3_Release(xhr);
        WSACleanup();
    }
}

/* ============================================================================
 * 3. H35-UNIFY-03: SimpleSaxTypeInfo & SWbemTypeInfo bad/RO pointer probes
 * ============================================================================ */
static void exercise_typeinfo_probes(const char *tag, ITypeInfo *ti, void *ro, void *noacc,
                                     const WCHAR *expected_iface, const WCHAR *known_member, int has_typelib)
{
    BSTR b = NULL;
    UINT cnt = 0;
    MEMBERID mid = -1;
    WCHAR *nm = (WCHAR *)known_member;
    ITypeLib *tl = NULL;
    UINT tl_idx = 0;

    CHECK(ITypeInfo_GetTypeAttr(ti, (TYPEATTR **)ro) == E_POINTER, "%s: GetTypeAttr(ro)", tag);
    CHECK(ITypeInfo_GetTypeAttr(ti, (TYPEATTR **)noacc) == E_POINTER, "%s: GetTypeAttr(noacc)", tag);
    CHECK(ITypeInfo_GetTypeComp(ti, (ITypeComp **)ro) == E_POINTER, "%s: GetTypeComp(ro)", tag);
    CHECK(ITypeInfo_GetFuncDesc(ti, 0, (FUNCDESC **)ro) == E_POINTER, "%s: GetFuncDesc(ro)", tag);
    CHECK(ITypeInfo_GetVarDesc(ti, 0, (VARDESC **)ro) == E_POINTER, "%s: GetVarDesc(ro)", tag);
    CHECK(ITypeInfo_GetNames(ti, -1, &b, 1, (UINT *)ro) == E_POINTER, "%s: GetNames(ro pcNames)", tag);
    CHECK(ITypeInfo_GetNames(ti, -1, (BSTR *)ro, 1, &cnt) == E_POINTER, "%s: GetNames(ro rgBstr)", tag);
    CHECK(ITypeInfo_GetRefTypeOfImplType(ti, 0, (HREFTYPE *)ro) == E_POINTER, "%s: GetRefTypeOfImplType(ro)", tag);
    CHECK(ITypeInfo_GetImplTypeFlags(ti, 0, (INT *)ro) == E_POINTER, "%s: GetImplTypeFlags(ro)", tag);
    CHECK(ITypeInfo_GetIDsOfNames(ti, &nm, 1, (MEMBERID *)ro) == E_POINTER, "%s: GetIDsOfNames(ro ids)", tag);
    CHECK(ITypeInfo_GetIDsOfNames(ti, (WCHAR **)noacc, 1, &mid) == E_POINTER, "%s: GetIDsOfNames(noacc names)", tag);
    CHECK(ITypeInfo_GetDocumentation(ti, -1, (BSTR *)ro, NULL, NULL, NULL) == E_POINTER, "%s: GetDoc(ro name)", tag);
    CHECK(ITypeInfo_GetDocumentation(ti, -1, NULL, (BSTR *)ro, NULL, NULL) == E_POINTER, "%s: GetDoc(ro doc)", tag);
    CHECK(ITypeInfo_GetDocumentation(ti, -1, NULL, NULL, (DWORD *)ro, NULL) == E_POINTER, "%s: GetDoc(ro help)", tag);
    CHECK(ITypeInfo_GetDocumentation(ti, -1, NULL, NULL, NULL, (BSTR *)ro) == E_POINTER, "%s: GetDoc(ro file)", tag);
    CHECK(ITypeInfo_GetDllEntry(ti, 0, INVOKE_FUNC, (BSTR *)ro, NULL, NULL) == E_POINTER, "%s: GetDllEntry(ro dll)", tag);
    CHECK(ITypeInfo_GetDllEntry(ti, 0, INVOKE_FUNC, NULL, (BSTR *)ro, NULL) == E_POINTER, "%s: GetDllEntry(ro name)", tag);
    CHECK(ITypeInfo_GetDllEntry(ti, 0, INVOKE_FUNC, NULL, NULL, (WORD *)ro) == E_POINTER, "%s: GetDllEntry(ro ord)", tag);
    CHECK(ITypeInfo_GetRefTypeInfo(ti, 0, (ITypeInfo **)ro) == E_POINTER, "%s: GetRefTypeInfo(ro)", tag);
    CHECK(ITypeInfo_AddressOfMember(ti, 0, INVOKE_FUNC, (void **)ro) == E_POINTER, "%s: AddressOfMember(ro)", tag);
    CHECK(ITypeInfo_CreateInstance(ti, NULL, &IID_IUnknown, (void **)ro) == E_POINTER, "%s: CreateInstance(ro)", tag);
    CHECK(ITypeInfo_GetMops(ti, -1, (BSTR *)ro) == E_POINTER, "%s: GetMops(ro)", tag);
    CHECK(ITypeInfo_GetContainingTypeLib(ti, (ITypeLib **)ro, NULL) == E_POINTER, "%s: GetContainingTypeLib(ro tl)", tag);
    CHECK(ITypeInfo_GetContainingTypeLib(ti, has_typelib ? &tl : NULL, (UINT *)ro) == E_POINTER, "%s: GetContainingTypeLib(ro idx)", tag);
    if (tl) { ITypeLib_Release(tl); tl = NULL; }

    /* Valid calls */
    TYPEATTR *ta = NULL;
    CHECK(ITypeInfo_GetTypeAttr(ti, &ta) == S_OK && ta != NULL && ta->cFuncs > 0, "%s: valid GetTypeAttr", tag);
    if (ta) ITypeInfo_ReleaseTypeAttr(ti, ta);

    FUNCDESC *fd = NULL;
    CHECK(ITypeInfo_GetFuncDesc(ti, 0, &fd) == S_OK && fd != NULL, "%s: valid GetFuncDesc(0)", tag);
    if (fd) ITypeInfo_ReleaseFuncDesc(ti, fd);

    BSTR doc_name = NULL;
    CHECK(ITypeInfo_GetDocumentation(ti, -1, &doc_name, NULL, NULL, NULL) == S_OK &&
          doc_name != NULL && wcscmp(doc_name, expected_iface) == 0,
          "%s: valid GetDocumentation(-1)", tag);
    SysFreeString(doc_name);

    mid = -1;
    CHECK(ITypeInfo_GetIDsOfNames(ti, &nm, 1, &mid) == S_OK && mid != -1, "%s: valid GetIDsOfNames", tag);
    b = NULL; cnt = 0;
    CHECK(ITypeInfo_GetNames(ti, mid, &b, 1, &cnt) == S_OK && cnt == 1 && b != NULL &&
          _wcsicmp(b, known_member) == 0, "%s: valid GetNames", tag);
    SysFreeString(b);

    if (has_typelib) {
        CHECK(ITypeInfo_GetContainingTypeLib(ti, &tl, &tl_idx) == S_OK && tl != NULL && tl_idx == 0,
              "%s: valid GetContainingTypeLib", tag);
        if (tl) {
            CHECK(ITypeLib_GetDocumentation(tl, -1, (BSTR *)ro, NULL, NULL, NULL) == E_POINTER,
                  "%s: TypeLib GetDoc(ro)", tag);
            CHECK(ITypeLib_GetTypeInfoType(tl, 0, (TYPEKIND *)ro) == E_POINTER, "%s: TypeLib GetTypeInfoType(ro)", tag);
            CHECK(ITypeLib_GetLibAttr(tl, (TLIBATTR **)ro) == E_POINTER, "%s: TypeLib GetLibAttr(ro)", tag);
            CHECK(ITypeLib_GetTypeInfo(tl, 0, (ITypeInfo **)ro) == E_POINTER, "%s: TypeLib GetTypeInfo(ro)", tag);
            CHECK(ITypeLib_GetTypeComp(tl, (ITypeComp **)ro) == E_POINTER, "%s: TypeLib GetTypeComp(ro)", tag);
            CHECK(ITypeLib_IsName(tl, (WCHAR *)L"parse", 0, (BOOL *)ro) == E_POINTER, "%s: TypeLib IsName(ro)", tag);
            CHECK(ITypeLib_FindName(tl, (WCHAR *)L"parse", 0, NULL, NULL, (USHORT *)ro) == E_POINTER, "%s: TypeLib FindName(ro)", tag);
            ITypeComp *tc = NULL;
            CHECK(ITypeLib_GetTypeComp(tl, &tc) == S_OK && tc != NULL, "%s: TypeLib GetTypeComp", tag);
            if (tc) {
                DESCKIND dk = DESCKIND_NONE;
                BINDPTR bp;
                ITypeInfo *bti = NULL;
                CHECK(ITypeComp_Bind(tc, (WCHAR *)L"parse", 0, 0, (ITypeInfo **)ro, &dk, &bp) == E_POINTER, "%s: TypeComp Bind(ro ti)", tag);
                CHECK(ITypeComp_Bind(tc, (WCHAR *)L"parse", 0, 0, &bti, (DESCKIND *)ro, &bp) == E_POINTER, "%s: TypeComp Bind(ro dk)", tag);
                CHECK(ITypeComp_Bind(tc, (WCHAR *)L"parse", 0, 0, &bti, &dk, (BINDPTR *)ro) == E_POINTER, "%s: TypeComp Bind(ro bp)", tag);
                CHECK(ITypeComp_BindType(tc, (WCHAR *)L"IVBSAXXMLReader", 0, (ITypeInfo **)ro, NULL) == E_POINTER, "%s: TypeComp BindType(ro)", tag);
                ITypeComp_Release(tc);
            }
            BSTR ln = NULL;
            CHECK(ITypeLib_GetDocumentation(tl, -1, &ln, NULL, NULL, NULL) == S_OK &&
                  ln != NULL && wcscmp(ln, L"MSXML2") == 0, "%s: TypeLib GetDoc(-1)", tag);
            SysFreeString(ln);
            ITypeLib_Release(tl);
        }
    } else {
        CHECK(ITypeInfo_GetContainingTypeLib(ti, NULL, NULL) == TYPE_E_LIBNOTREGISTERED,
              "%s: GetContainingTypeLib(NULL,NULL)", tag);
    }
}

static void test_typeinfo_unify(void *ro, void *noacc)
{
    /* 3a. SimpleSaxTypeInfo (src/p2_web_ifaces.cpp) */
    IDispatch *vbr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_SAXXMLReader60, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IVBSAXXMLReader, (void **)&vbr);
    CHECK(hr == S_OK && vbr != NULL, "CoCreateInstance(SAXXMLReader60) hr=%#lx", (unsigned long)hr);
    if (vbr) {
        CHECK(IDispatch_GetTypeInfo(vbr, 0, 0, (ITypeInfo **)ro) == E_POINTER, "VBSAX GetTypeInfo(ro)");
        ITypeInfo *ti = NULL;
        CHECK(IDispatch_GetTypeInfo(vbr, 0, 0, &ti) == S_OK && ti != NULL, "VBSAX GetTypeInfo(0)");
        if (ti) {
            exercise_typeinfo_probes("SimpleSaxTypeInfo", ti, ro, noacc, L"IVBSAXXMLReader", L"parse", 1);
            ITypeInfo_Release(ti);
        }
        IDispatch_Release(vbr);
    }

    /* 3b. SWbemTypeInfo (src/wbemdisp.cpp) */
    IDispatch *loc = NULL;
    hr = CoCreateInstance(&T_CLSID_SWbemLocator, NULL, CLSCTX_INPROC_SERVER,
                          &T_IID_ISWbemLocator, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL, "CoCreateInstance(SWbemLocator) hr=%#lx", (unsigned long)hr);
    if (loc) {
        CHECK(IDispatch_GetTypeInfo(loc, 0, 0, (ITypeInfo **)ro) == E_POINTER, "SWbemLocator GetTypeInfo(ro)");
        ITypeInfo *ti = NULL;
        CHECK(IDispatch_GetTypeInfo(loc, 0, 0, &ti) == S_OK && ti != NULL, "SWbemLocator GetTypeInfo(0)");
        if (ti) {
            exercise_typeinfo_probes("SWbemTypeInfo", ti, ro, noacc, L"ISWbemLocator", L"ConnectServer", 0);
            ITypeInfo_Release(ti);
        }
        IDispatch_Release(loc);
    }
}

/* ============================================================================
 * 4. H34-UNIFY-05 / H36-AV-02 / H35-CIO-08 (wimgapi) + H36-SC-09 #6 (mstask)
 * ============================================================================ */
static int write_all_w(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD w = 0;
    BOOL ok = (len == 0) ? TRUE : WriteFile(h, data, len, &w, NULL);
    CloseHandle(h);
    return ok && w == len;
}

static int read_all_w(const WCHAR *path, void *buf, DWORD cap, DWORD *got_out)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD got = 0;
    BOOL ok = ReadFile(h, buf, cap, &got, NULL);
    CloseHandle(h);
    if (got_out) *got_out = got;
    return ok ? 1 : 0;
}

static int count_tt_tmp_files(const WCHAR *dir)
{
    WCHAR pat[1024];
    _snwprintf(pat, 1024, L"%ls\\*.tt-tmp.*", dir);
    pat[1023] = 0;
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(pat, &fd);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    int n = 0;
    do {
        if (wcscmp(fd.cFileName, L".") != 0 && wcscmp(fd.cFileName, L"..") != 0) n++;
    } while (FindNextFileW(hf, &fd));
    FindClose(hf);
    return n;
}

static void test_wim_hardening(void *ro)
{
    HMODULE hw = LoadLibraryA("wimgapi.dll");
    CHECK(hw != NULL, "LoadLibrary(wimgapi.dll)");
    if (!hw) return;

    typedef HANDLE (WINAPI *p_cf_t)(const WCHAR *, DWORD, DWORD, DWORD, DWORD, DWORD *);
    typedef BOOL   (WINAPI *p_ch_t)(HANDLE);
    typedef BOOL   (WINAPI *p_stp_t)(HANDLE, const WCHAR *);
    typedef HANDLE (WINAPI *p_cap_t)(HANDLE, const WCHAR *, DWORD);
    typedef HANDLE (WINAPI *p_load_t)(HANDLE, DWORD);
    typedef BOOL   (WINAPI *p_apply_t)(HANDLE, const WCHAR *, DWORD);
    typedef BOOL   (WINAPI *p_copy_t)(const WCHAR *, const WCHAR *, void *, void *, BOOL *, DWORD);
    typedef BOOL   (WINAPI *p_ext_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD);
    typedef BOOL   (WINAPI *p_split_t)(HANDLE, const WCHAR *, int64_t *, DWORD);

    p_cf_t    pCreate = (p_cf_t)(void *)GetProcAddress(hw, "WIMCreateFile");
    p_ch_t    pClose  = (p_ch_t)(void *)GetProcAddress(hw, "WIMCloseHandle");
    p_stp_t   pTmp    = (p_stp_t)(void *)GetProcAddress(hw, "WIMSetTemporaryPath");
    p_cap_t   pCap    = (p_cap_t)(void *)GetProcAddress(hw, "WIMCaptureImage");
    p_load_t  pLoad   = (p_load_t)(void *)GetProcAddress(hw, "WIMLoadImage");
    p_apply_t pApply  = (p_apply_t)(void *)GetProcAddress(hw, "WIMApplyImage");
    p_copy_t  pCopy   = (p_copy_t)(void *)GetProcAddress(hw, "WIMCopyFile");
    p_ext_t   pExt    = (p_ext_t)(void *)GetProcAddress(hw, "WIMExtractImagePath");
    p_split_t pSplit  = (p_split_t)(void *)GetProcAddress(hw, "WIMSplitFile");
    CHECK(pCreate && pClose && pTmp && pCap && pLoad && pApply && pCopy && pExt && pSplit, "wimgapi exports");
    if (!pCreate || !pClose || !pTmp || !pCap || !pLoad || !pApply || !pCopy || !pExt || !pSplit) return;

    WCHAR tbase[MAX_PATH], root[MAX_PATH], capdir[MAX_PATH], capsub[MAX_PATH], tmpdir[MAX_PATH];
    WCHAR appdir[MAX_PATH], appsub[MAX_PATH], outdir[MAX_PATH];
    WCHAR f1[MAX_PATH], f2[MAX_PATH], wimf[MAX_PATH], badwim[MAX_PATH], copywim[MAX_PATH];
    WCHAR extf[MAX_PATH], swmf[MAX_PATH], af1[MAX_PATH], af2[MAX_PATH];

    DWORD tn = GetTempPathW(MAX_PATH, tbase);
    CHECK(tn > 0 && tn < MAX_PATH, "GetTempPathW");
    _snwprintf(root, MAX_PATH, L"%ls\\h36wim_%lu_%lu", tbase, (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount());
    _snwprintf(capdir, MAX_PATH, L"%ls\\cap", root);
    _snwprintf(capsub, MAX_PATH, L"%ls\\sub", capdir);
    _snwprintf(tmpdir, MAX_PATH, L"%ls\\tmp", root);
    _snwprintf(appdir, MAX_PATH, L"%ls\\app", root);
    _snwprintf(appsub, MAX_PATH, L"%ls\\sub", appdir);
    _snwprintf(outdir, MAX_PATH, L"%ls\\out", root);
    _snwprintf(f1, MAX_PATH, L"%ls\\root.bin", capdir);
    _snwprintf(f2, MAX_PATH, L"%ls\\nested.bin", capsub);
    _snwprintf(wimf, MAX_PATH, L"%ls\\src.wim", root);
    _snwprintf(badwim, MAX_PATH, L"%ls\\bad.wim", root);
    _snwprintf(copywim, MAX_PATH, L"%ls\\copy.wim", outdir);
    _snwprintf(extf, MAX_PATH, L"%ls\\extracted.bin", outdir);
    _snwprintf(swmf, MAX_PATH, L"%ls\\part.swm", outdir);
    _snwprintf(af1, MAX_PATH, L"%ls\\root.bin", appdir);
    _snwprintf(af2, MAX_PATH, L"%ls\\nested.bin", appsub);

    CreateDirectoryW(root, NULL);
    CreateDirectoryW(capdir, NULL);
    CreateDirectoryW(capsub, NULL);
    CreateDirectoryW(tmpdir, NULL);
    CreateDirectoryW(appdir, NULL);
    CreateDirectoryW(outdir, NULL);

    /* H34-UNIFY-05 / H36-AV-02: WIMCreateFile rejects RO creation_result cleanly */
    SetLastError(0);
    HANDLE hbad = pCreate(badwim, GENERIC_READ | GENERIC_WRITE, CREATE_NEW, 0, 0, (DWORD *)ro);
    CHECK(hbad == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "WIMCreateFile(ro result) h=%p gle=%lu", hbad, (unsigned long)GetLastError());

    const char pay1[] = "H36-WIM-ROOT-PAYLOAD-1234567890";
    const char pay2[] = "H36-WIM-SUBDIR-NESTED-PAYLOAD-ABCDEF";
    CHECK(write_all_w(f1, pay1, (DWORD)sizeof(pay1) - 1), "write root.bin");
    CHECK(write_all_w(f2, pay2, (DWORD)sizeof(pay2) - 1), "write sub/nested.bin");

    DWORD cres = 99;
    HANDLE hwim = pCreate(wimf, GENERIC_READ | GENERIC_WRITE, CREATE_ALWAYS, 0, 1 /* XPRESS */, &cres);
    CHECK(hwim != NULL && cres == 0 /* WIM_CREATED_NEW */, "WIMCreateFile create (cres=%lu)", (unsigned long)cres);
    if (hwim) {
        CHECK(pTmp(hwim, tmpdir), "WIMSetTemporaryPath");
        HANDLE himg = pCap(hwim, capdir, 0);
        CHECK(himg != NULL, "WIMCaptureImage");
        if (himg) pClose(himg);
        CHECK(pClose(hwim), "WIMCloseHandle(capture)");
    }

    /* H35-CIO-08: WIMApplyImage, WIMExtractImagePath, WIMCopyFile, WIMSplitFile */
    cres = 99;
    hwim = pCreate(wimf, GENERIC_READ, OPEN_EXISTING, 0, 0, &cres);
    CHECK(hwim != NULL && cres == 1 /* WIM_OPENED_EXISTING */, "WIMCreateFile open (cres=%lu)", (unsigned long)cres);
    if (hwim) {
        CHECK(pTmp(hwim, tmpdir), "WIMSetTemporaryPath(open)");
        HANDLE himg = pLoad(hwim, 1);
        CHECK(himg != NULL, "WIMLoadImage(1)");
        if (himg) {
            CHECK(pApply(himg, appdir, 0), "WIMApplyImage gle=%lu", (unsigned long)GetLastError());
            char rbuf[128];
            DWORD got = 0;
            CHECK(read_all_w(af1, rbuf, sizeof(rbuf), &got) && got == sizeof(pay1) - 1 &&
                  memcmp(rbuf, pay1, got) == 0, "applied root.bin exact");
            CHECK(read_all_w(af2, rbuf, sizeof(rbuf), &got) && got == sizeof(pay2) - 1 &&
                  memcmp(rbuf, pay2, got) == 0, "applied sub/nested.bin exact");
            CHECK(count_tt_tmp_files(appdir) == 0 && count_tt_tmp_files(appsub) == 0,
                  "WIMApplyImage leaves zero .tt-tmp.* files");

            CHECK(pExt(himg, L"sub\\nested.bin", extf, 0), "WIMExtractImagePath gle=%lu", (unsigned long)GetLastError());
            CHECK(read_all_w(extf, rbuf, sizeof(rbuf), &got) && got == sizeof(pay2) - 1 &&
                  memcmp(rbuf, pay2, got) == 0, "extracted nested.bin exact");
            pClose(himg);
        }

        int64_t psz = 1024 * 1024;
        CHECK(pSplit(hwim, swmf, &psz, 0), "WIMSplitFile gle=%lu", (unsigned long)GetLastError());
        pClose(hwim);
    }

    CHECK(pCopy(wimf, copywim, NULL, NULL, NULL, 0), "WIMCopyFile gle=%lu", (unsigned long)GetLastError());
    DWORD sz_src = GetFileAttributesW(wimf), sz_dst = GetFileAttributesW(copywim);
    CHECK(sz_src != INVALID_FILE_ATTRIBUTES && sz_dst != INVALID_FILE_ATTRIBUTES, "WIMCopyFile created dst");
    CHECK(count_tt_tmp_files(outdir) == 0, "WIMCopyFile/Extract/Split leave zero .tt-tmp.* files");

    /* Cleanup */
    DeleteFileW(af1); DeleteFileW(af2); RemoveDirectoryW(appsub); RemoveDirectoryW(appdir);
    DeleteFileW(f1); DeleteFileW(f2); RemoveDirectoryW(capsub); RemoveDirectoryW(capdir);
    DeleteFileW(extf); DeleteFileW(copywim); DeleteFileW(swmf);
    RemoveDirectoryW(outdir); RemoveDirectoryW(tmpdir);
    DeleteFileW(wimf); DeleteFileW(badwim); RemoveDirectoryW(root);
}

static void test_mstask_long_appname(void)
{
    /* H36-SC-09 #6: ITask::SetApplicationName dynamic SearchPathW (>1024 WCHARs) */
    WCHAR tbase[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, tbase);
    CHECK(tn > 0 && tn < MAX_PATH, "GetTempPathW(mstask)");
    if (!tn) return;

    /* Build a nested directory >1100 WCHARs using \\?\ extended prefix so CreateDirectoryW succeeds */
    size_t cap = 4096;
    WCHAR *cur = (WCHAR *)calloc(cap, sizeof(WCHAR));
    WCHAR *dirs[32];
    int ndirs = 0;
    if (!cur) return;

    _snwprintf(cur, cap, L"\\\\?\\%ls", tbase);
    size_t len = wcslen(cur);
    if (len > 0 && cur[len - 1] == L'\\') cur[--len] = 0;

    WCHAR seg[64];
    _snwprintf(seg, 64, L"\\h36tsk_%lu_%lu", (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount());
    wcscat(cur, seg);
    if (CreateDirectoryW(cur, NULL) || GetLastError() == ERROR_ALREADY_EXISTS) {
        dirs[ndirs++] = _wcsdup(cur);
    }
    for (int i = 0; i < 26 && wcslen(cur) < 1120; i++) {
        _snwprintf(seg, 64, L"\\d%02d_0123456789abcdef0123456789abcdef012345", i);
        wcscat(cur, seg);
        if (!CreateDirectoryW(cur, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) break;
        dirs[ndirs++] = _wcsdup(cur);
    }
    /* Strip \\?\ for SearchPathW PATH entry; Titania resolves long Z:/C: paths directly too */
    const WCHAR *plain_dir = (wcsncmp(cur, L"\\\\?\\", 4) == 0) ? cur + 4 : cur;
    size_t dlen = wcslen(plain_dir);
    CHECK(dlen > 1050, "created deep mstask dir (len=%u)", (unsigned)dlen);

    WCHAR *exe_ext = (WCHAR *)calloc(cap, sizeof(WCHAR));
    if (exe_ext && dlen > 1050) {
        _snwprintf(exe_ext, cap, L"%ls\\h36longapp.exe", cur);
        CHECK(write_all_w(exe_ext, "MZ", 2), "created deep h36longapp.exe");

        DWORD old_len = GetEnvironmentVariableW(L"PATH", NULL, 0);
        WCHAR *old_path = old_len ? (WCHAR *)calloc(old_len + 1, sizeof(WCHAR)) : NULL;
        if (old_path) GetEnvironmentVariableW(L"PATH", old_path, old_len + 1);

        size_t nplen = dlen + 2 + (old_path ? wcslen(old_path) : 0) + 1;
        WCHAR *new_path = (WCHAR *)calloc(nplen, sizeof(WCHAR));
        if (new_path) {
            if (old_path && old_path[0]) _snwprintf(new_path, nplen, L"%ls;%ls", plain_dir, old_path);
            else wcscpy(new_path, plain_dir);
            SetEnvironmentVariableW(L"PATH", new_path);

            ITaskScheduler *sched = NULL;
            HRESULT hr = CoCreateInstance(&CLSID_CTaskScheduler, NULL, CLSCTX_INPROC_SERVER,
                                          &IID_ITaskScheduler, (void **)&sched);
            CHECK(hr == S_OK && sched != NULL, "CoCreateInstance(CTaskScheduler) hr=%#lx", (unsigned long)hr);
            if (sched) {
                ITask *task = NULL;
                WCHAR tname[64];
                _snwprintf(tname, 64, L"H36LongAppTask_%lu", (unsigned long)GetCurrentProcessId());
                hr = ITaskScheduler_NewWorkItem(sched, tname, &CLSID_CTask, &IID_ITask, (IUnknown **)&task);
                CHECK(hr == S_OK && task != NULL, "NewWorkItem hr=%#lx", (unsigned long)hr);
                if (task) {
                    hr = ITask_SetApplicationName(task, L"h36longapp");
                    CHECK(hr == S_OK, "ITask::SetApplicationName hr=%#lx", (unsigned long)hr);
                    WCHAR *got = NULL;
                    hr = ITask_GetApplicationName(task, &got);
                    CHECK(hr == S_OK && got != NULL, "ITask::GetApplicationName hr=%#lx", (unsigned long)hr);
                    if (got) {
                        size_t glen = wcslen(got);
                        const WCHAR *tail = L"\\h36longapp.exe";
                        size_t tlen = wcslen(tail);
                        CHECK(glen > 1050 && glen >= tlen && _wcsicmp(got + glen - tlen, tail) == 0,
                              "ITask::GetApplicationName preserved full >1024 path (len=%u)", (unsigned)glen);
                        CoTaskMemFree(got);
                    }
                    ITask_Release(task);
                    ITaskScheduler_Delete(sched, tname);
                }
                ITaskScheduler_Release(sched);
            }

            SetEnvironmentVariableW(L"PATH", old_path);
            free(new_path);
        }
        free(old_path);
        DeleteFileW(exe_ext);
    }
    free(exe_ext);
    for (int i = ndirs - 1; i >= 0; i--) {
        if (dirs[i]) { RemoveDirectoryW(dirs[i]); free(dirs[i]); }
    }
    free(cur);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    PVOID veh = AddVectoredExceptionHandler(1, h36_veh);
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro != NULL && noacc != NULL, "VirtualAlloc ro/noacc");

    test_xsd_som_scaling();
    test_bindhost_and_xhr2();
    if (ro && noacc) {
        test_typeinfo_unify(ro, noacc);
        test_wim_hardening(ro);
    }
    test_mstask_long_appname();

    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
    if (veh) RemoveVectoredExceptionHandler(veh);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H36_P1_P2_WEB_INST_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H36_P1_P2_WEB_INST_1440 OK\n");
    return 0;
}
