/*
 * Wave 633 regression test: Wine conformance crash sweep across
 * MSXML (domdoc, saxreader, schema, xmldoc, msxml6:saxreader),
 * OLE32 (marshal, moniker, ole2, storage32), and
 * JScript / VBScript (jscript, run, vbscript, run).
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <dispex.h>
#include <activscp.h>
#include <ocidl.h>
#include <objsafe.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); g_fail++; } \
} while (0)

/* ---- GUIDs ---- */
static const GUID kCLSID_DOMDocument30   = { 0xf5078f32, 0xc551, 0x11d3, { 0x89,0xb9,0x00,0x00,0xf8,0x1f,0xe2,0x21 } };
static const GUID kCLSID_XMLSchemaCache  = { 0x373984c9, 0xb845, 0x449b, { 0x91,0xe7,0x45,0xac,0x83,0x03,0x6a,0xde } };
static const GUID kCLSID_XMLDocument     = { 0xcfc399af, 0xd876, 0x11d0, { 0x9c,0x10,0x00,0xc0,0x4f,0xc9,0x9c,0x8e } };
static const GUID kCLSID_MXXMLWriter     = { 0xfc220ad8, 0xa72a, 0x4ee8, { 0x92,0x6e,0x0b,0x7a,0xd1,0x52,0xa0,0x20 } };
static const GUID kCLSID_SAXAttributes   = { 0x4dd441ad, 0x526d, 0x4a77, { 0x9f,0x1b,0x98,0x41,0xed,0x80,0x2f,0xb0 } };
static const GUID kCLSID_SAXXMLReader30  = { 0x3124c396, 0xfb13, 0x4836, { 0xa6,0xad,0x13,0x17,0xf1,0x71,0x36,0x88 } };
static const GUID kCLSID_SAXXMLReader60  = { 0x88d96a0c, 0xf192, 0x11d4, { 0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5 } };
static const GUID kCLSID_ManualResetEvent= { 0x0000032c, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kCLSID_JScript         = { 0xf414c260, 0x6ac0, 0x11cf, { 0xb6,0xd1,0x00,0xaa,0x00,0xbb,0xbb,0x58 } };
static const GUID kCLSID_VBScript        = { 0xb54f3741, 0x5b07, 0x11cf, { 0xa4,0xb0,0x00,0xaa,0x00,0x4a,0x55,0xe8 } };

static const GUID kIID_IXMLDOMDocument2  = { 0x2933bf95, 0x7b36, 0x11d2, { 0xb2,0x0e,0x00,0xc0,0x4f,0x98,0x3e,0x60 } };
static const GUID kIID_IXMLDocument      = { 0xf52e2b61, 0x18a1, 0x11d1, { 0xb1,0x05,0x00,0x80,0x5f,0x49,0x91,0x6b } };
static const GUID kIID_IMXWriter         = { 0x4d7ff4ba, 0x1565, 0x4ea8, { 0x94,0xe1,0x6e,0x72,0x4a,0x46,0xf9,0x8d } };
static const GUID kIID_IMXAttributes     = { 0xf10d27cc, 0x3ec0, 0x415c, { 0x8e,0xd8,0x77,0xab,0x1c,0x5e,0x72,0x62 } };
static const GUID kIID_ISAXXMLReader     = { 0xa4f96ed0, 0xf829, 0x476e, { 0x81,0xc0,0xcd,0xc7,0xbd,0x2a,0x08,0x02 } };
static const GUID kIID_ISAXContentHandler= { 0x1545cdfa, 0x9e4e, 0x4497, { 0xa8,0xa4,0x2b,0xf7,0xd0,0x11,0x2c,0x44 } };

/* ================================================================== 1. MSXML DOM + XSLPattern */

typedef struct MiniDOMNode MiniDOMNode;
typedef struct MiniDOMDoc2 MiniDOMDoc2;

typedef struct MiniDOMDoc2Vtbl {
    /* IUnknown */
    HRESULT (WINAPI *QueryInterface)(MiniDOMDoc2 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MiniDOMDoc2 *);
    ULONG   (WINAPI *Release)(MiniDOMDoc2 *);
    /* IDispatch */
    HRESULT (WINAPI *GetTypeInfoCount)(MiniDOMDoc2 *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(MiniDOMDoc2 *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(MiniDOMDoc2 *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(MiniDOMDoc2 *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    /* IXMLDOMNode (36 methods: slots 7..42) */
    void *node_pad[29];
    HRESULT (WINAPI *selectNodes)(MiniDOMDoc2 *, BSTR, IUnknown **);
    HRESULT (WINAPI *selectSingleNode)(MiniDOMDoc2 *, BSTR, IUnknown **);
    void *node_pad2[5];
    /* IXMLDOMDocument (slots 43..) */
    void *doc_pad[22];
    HRESULT (WINAPI *loadXML)(MiniDOMDoc2 *, BSTR, VARIANT_BOOL *);
    void *doc_pad2[4];
} MiniDOMDoc2Vtbl;
struct MiniDOMDoc2 { const MiniDOMDoc2Vtbl *lpVtbl; };

static void test_msxml_dom_and_schema(void)
{
    MiniDOMDoc2 *doc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DOMDocument30, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IXMLDOMDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance(DOMDocument30)");
    if (!doc) return;

    /* 1a. IObjectWithSite on DOMDocument (msxml3:domdoc) */
    IObjectWithSite *site = NULL;
    hr = doc->lpVtbl->QueryInterface(doc, &IID_IObjectWithSite, (void **)&site);
    CHECK(hr == S_OK && site != NULL, "DOMDocument QI(IObjectWithSite)");
    if (site) {
        hr = IObjectWithSite_SetSite(site, NULL);
        CHECK(hr == S_OK, "IObjectWithSite::SetSite(NULL)");
        IObjectWithSite_Release(site);
    }

    /* 1b. IObjectSafety with NULL riid on DOMDocument (msxml3:domdoc) */
    IObjectSafety *safety = NULL;
    hr = doc->lpVtbl->QueryInterface(doc, &IID_IObjectSafety, (void **)&safety);
    CHECK(hr == S_OK && safety != NULL, "DOMDocument QI(IObjectSafety)");
    if (safety) {
        DWORD sup = 0, en = 0;
        hr = IObjectSafety_GetInterfaceSafetyOptions(safety, NULL, &sup, &en);
        CHECK(hr == S_OK && (sup & 3) == 3 && en == 0, "IObjectSafety::GetInterfaceSafetyOptions(NULL)");
        hr = IObjectSafety_SetInterfaceSafetyOptions(safety, NULL, 1, 1);
        CHECK(hr == S_OK, "IObjectSafety::SetInterfaceSafetyOptions(NULL, 1, 1)");
        hr = IObjectSafety_SetInterfaceSafetyOptions(safety, NULL, 4, 4);
        CHECK(hr == E_FAIL, "IObjectSafety rejects INTERFACE_USES_DISPEX");
        IObjectSafety_Release(safety);
    }

    /* 1c. IDispatchEx on DOMDocument and SchemaCache (msxml3:domdoc, msxml3:schema) */
    IDispatchEx *dex = NULL;
    hr = doc->lpVtbl->QueryInterface(doc, &IID_IDispatchEx, (void **)&dex);
    CHECK(hr == S_OK && dex != NULL, "DOMDocument QI(IDispatchEx)");
    if (dex) {
        UINT tc = 0;
        hr = IDispatchEx_GetTypeInfoCount(dex, &tc);
        CHECK(hr == S_OK && tc == 1, "DOMDocument IDispatchEx::GetTypeInfoCount == 1");
        IDispatchEx_Release(dex);
    }

    IUnknown *sc = NULL;
    hr = CoCreateInstance(&kCLSID_XMLSchemaCache, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&sc);
    CHECK(hr == S_OK && sc != NULL, "CoCreateInstance(XMLSchemaCache)");
    if (sc) {
        IDispatchEx *sdex = NULL;
        hr = IUnknown_QueryInterface(sc, &IID_IDispatchEx, (void **)&sdex);
        CHECK(hr == S_OK && sdex != NULL, "SchemaCache QI(IDispatchEx)");
        if (sdex) IDispatchEx_Release(sdex);
        IUnknown_Release(sc);
    }

    /* 1d. XSLPattern '!' method operator in selectSingleNode (msxml3:schema) */
    BSTR xml = SysAllocString(L"<Root><Property><Name>testBase64</Name><Value><base64Data>AQID</base64Data></Value></Property></Root>");
    VARIANT_BOOL okv = VARIANT_FALSE;
    hr = doc->lpVtbl->loadXML(doc, xml, &okv);
    SysFreeString(xml);
    CHECK(hr == S_OK && okv == VARIANT_TRUE, "DOMDocument30 loadXML");

    BSTR q = SysAllocString(L"//Property[Name!text()='testBase64']/Value/base64Data");
    IUnknown *node = NULL;
    hr = doc->lpVtbl->selectSingleNode(doc, q, &node);
    SysFreeString(q);
    CHECK(hr == S_OK && node != NULL, "XSLPattern Name!text() selectSingleNode");
    if (node) IUnknown_Release(node);

    doc->lpVtbl->Release(doc);
}

/* ================================================================== 2. MSXML1 XMLDocument */

typedef struct MiniXMLElem MiniXMLElem;
typedef struct MiniXMLElemCol MiniXMLElemCol;
typedef struct MiniXMLDoc MiniXMLDoc;

typedef struct MiniXMLElemColVtbl {
    HRESULT (WINAPI *QueryInterface)(MiniXMLElemCol *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MiniXMLElemCol *);
    ULONG   (WINAPI *Release)(MiniXMLElemCol *);
    void   *disp_pad[4];
    HRESULT (WINAPI *put_length)(MiniXMLElemCol *, LONG);
    HRESULT (WINAPI *get_length)(MiniXMLElemCol *, LONG *);
    HRESULT (WINAPI *get__newEnum)(MiniXMLElemCol *, IUnknown **);
    HRESULT (WINAPI *item)(MiniXMLElemCol *, VARIANT, VARIANT, IDispatch **);
} MiniXMLElemColVtbl;
struct MiniXMLElemCol { const MiniXMLElemColVtbl *lpVtbl; };

typedef struct MiniXMLElemVtbl {
    HRESULT (WINAPI *QueryInterface)(MiniXMLElem *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MiniXMLElem *);
    ULONG   (WINAPI *Release)(MiniXMLElem *);
    void   *disp_pad[4];
    HRESULT (WINAPI *get_tagName)(MiniXMLElem *, BSTR *);
    HRESULT (WINAPI *put_tagName)(MiniXMLElem *, BSTR);
    HRESULT (WINAPI *get_parent)(MiniXMLElem *, MiniXMLElem **);
    HRESULT (WINAPI *setAttribute)(MiniXMLElem *, BSTR, VARIANT);
    HRESULT (WINAPI *getAttribute)(MiniXMLElem *, BSTR, VARIANT *);
    HRESULT (WINAPI *removeAttribute)(MiniXMLElem *, BSTR);
    HRESULT (WINAPI *get_children)(MiniXMLElem *, MiniXMLElemCol **);
    HRESULT (WINAPI *get_type)(MiniXMLElem *, LONG *);
    HRESULT (WINAPI *get_text)(MiniXMLElem *, BSTR *);
} MiniXMLElemVtbl;
struct MiniXMLElem { const MiniXMLElemVtbl *lpVtbl; };

typedef struct MiniXMLDocVtbl {
    HRESULT (WINAPI *QueryInterface)(MiniXMLDoc *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MiniXMLDoc *);
    ULONG   (WINAPI *Release)(MiniXMLDoc *);
    void   *disp_pad[4];
    HRESULT (WINAPI *get_root)(MiniXMLDoc *, MiniXMLElem **);
} MiniXMLDocVtbl;
struct MiniXMLDoc { const MiniXMLDocVtbl *lpVtbl; };

static void test_msxml_xmldoc(void)
{
    MiniXMLDoc *doc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_XMLDocument, NULL, CLSCTX_INPROC_SERVER,
                                  &kIID_IXMLDocument, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance(XMLDocument)");
    if (!doc) return;

    IPersistStreamInit *psi = NULL;
    hr = doc->lpVtbl->QueryInterface(doc, &IID_IPersistStreamInit, (void **)&psi);
    CHECK(hr == S_OK && psi != NULL, "XMLDocument QI(IPersistStreamInit)");
    if (psi) {
        const char *xml = "<bankaccount>\r\n  <number>1234</number>\r\n  <name>Ahab</name>\r\n</bankaccount>";
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, strlen(xml));
        if (hg) {
            void *p = GlobalLock(hg);
            memcpy(p, xml, strlen(xml));
            GlobalUnlock(hg);
            IStream *stm = NULL;
            if (SUCCEEDED(CreateStreamOnHGlobal(hg, TRUE, &stm)) && stm) {
                hr = IPersistStreamInit_Load(psi, stm);
                CHECK(hr == S_OK, "XMLDocument Load(bank.xml)");
                IStream_Release(stm);
            }
        }
        IPersistStreamInit_Release(psi);
    }

    MiniXMLElem *root = NULL;
    hr = doc->lpVtbl->get_root(doc, &root);
    CHECK(hr == S_OK && root != NULL, "XMLDocument get_root");
    if (root) {
        BSTR tag = NULL;
        hr = root->lpVtbl->get_tagName(root, &tag);
        CHECK(hr == S_OK && tag && wcscmp(tag, L"BANKACCOUNT") == 0, "XMLDocument root tagName uppercased");
        SysFreeString(tag);

        MiniXMLElemCol *col = NULL;
        hr = root->lpVtbl->get_children(root, &col);
        CHECK(hr == S_OK && col != NULL, "XMLDocument root get_children");
        if (col) {
            LONG len = 0;
            hr = col->lpVtbl->get_length(col, &len);
            CHECK(hr == S_OK && len == 2, "XMLDocument skips whitespace-only text children (len==2)");

            VARIANT vi, vn;
            VariantInit(&vi); vi.vt = VT_I4; vi.lVal = 0;
            VariantInit(&vn); vn.vt = VT_ERROR; vn.scode = DISP_E_PARAMNOTFOUND;
            IDispatch *disp = NULL;
            hr = col->lpVtbl->item(col, vi, vn, &disp);
            CHECK(hr == S_OK && disp != NULL, "XMLDocument children[0]");
            if (disp) {
                MiniXMLElem *ch = (MiniXMLElem *)disp;
                LONG ty = -1;
                ch->lpVtbl->get_type(ch, &ty);
                CHECK(ty == 0, "XMLDocument children[0] is ELEMENT");
                MiniXMLElemCol *inner = NULL;
                hr = ch->lpVtbl->get_children(ch, &inner);
                CHECK(hr == S_OK && inner != NULL, "XMLDocument children[0] has non-NULL inner children");
                if (inner) inner->lpVtbl->Release(inner);
                IDispatch_Release(disp);
            }
            col->lpVtbl->Release(col);
        }
        root->lpVtbl->Release(root);
    }
    doc->lpVtbl->Release(doc);
}

/* ================================================================== 3. SAX Writer + Reader */

typedef struct MiniSAXReader MiniSAXReader;
typedef struct MiniSAXReaderVtbl {
    HRESULT (WINAPI *QueryInterface)(MiniSAXReader *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MiniSAXReader *);
    ULONG   (WINAPI *Release)(MiniSAXReader *);
    HRESULT (WINAPI *getFeature)(MiniSAXReader *, const WCHAR *, VARIANT_BOOL *);
    HRESULT (WINAPI *putFeature)(MiniSAXReader *, const WCHAR *, VARIANT_BOOL);
    HRESULT (WINAPI *getProperty)(MiniSAXReader *, const WCHAR *, VARIANT *);
    HRESULT (WINAPI *putProperty)(MiniSAXReader *, const WCHAR *, VARIANT);
    HRESULT (WINAPI *getEntityResolver)(MiniSAXReader *, IUnknown **);
    HRESULT (WINAPI *putEntityResolver)(MiniSAXReader *, IUnknown *);
    HRESULT (WINAPI *getContentHandler)(MiniSAXReader *, IUnknown **);
    HRESULT (WINAPI *putContentHandler)(MiniSAXReader *, IUnknown *);
    HRESULT (WINAPI *getDTDHandler)(MiniSAXReader *, IUnknown **);
    HRESULT (WINAPI *putDTDHandler)(MiniSAXReader *, IUnknown *);
    HRESULT (WINAPI *getErrorHandler)(MiniSAXReader *, IUnknown **);
    HRESULT (WINAPI *putErrorHandler)(MiniSAXReader *, IUnknown *);
    HRESULT (WINAPI *getBaseURL)(MiniSAXReader *, const WCHAR **);
    HRESULT (WINAPI *putBaseURL)(MiniSAXReader *, const WCHAR *);
    HRESULT (WINAPI *getSecureBaseURL)(MiniSAXReader *, const WCHAR **);
    HRESULT (WINAPI *putSecureBaseURL)(MiniSAXReader *, const WCHAR *);
    HRESULT (WINAPI *parse)(MiniSAXReader *, VARIANT);
} MiniSAXReaderVtbl;
struct MiniSAXReader { const MiniSAXReaderVtbl *lpVtbl; };

typedef struct MiniContentHandler MiniContentHandler;
typedef struct MiniContentHandlerVtbl {
    HRESULT (WINAPI *QueryInterface)(MiniContentHandler *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MiniContentHandler *);
    ULONG   (WINAPI *Release)(MiniContentHandler *);
    HRESULT (WINAPI *putDocumentLocator)(MiniContentHandler *, IUnknown *);
    HRESULT (WINAPI *startDocument)(MiniContentHandler *);
    HRESULT (WINAPI *endDocument)(MiniContentHandler *);
    HRESULT (WINAPI *startPrefixMapping)(MiniContentHandler *, const WCHAR *, int, const WCHAR *, int);
    HRESULT (WINAPI *endPrefixMapping)(MiniContentHandler *, const WCHAR *, int);
    HRESULT (WINAPI *startElement)(MiniContentHandler *, const WCHAR *, int, const WCHAR *, int, const WCHAR *, int, IUnknown *);
    HRESULT (WINAPI *endElement)(MiniContentHandler *, const WCHAR *, int, const WCHAR *, int, const WCHAR *, int);
    HRESULT (WINAPI *characters)(MiniContentHandler *, const WCHAR *, int);
    HRESULT (WINAPI *ignorableWhitespace)(MiniContentHandler *, const WCHAR *, int);
    HRESULT (WINAPI *processingInstruction)(MiniContentHandler *, const WCHAR *, int, const WCHAR *, int);
    HRESULT (WINAPI *skippedEntity)(MiniContentHandler *, const WCHAR *, int);
} MiniContentHandlerVtbl;
struct MiniContentHandler {
    const MiniContentHandlerVtbl *lpVtbl;
    int start_calls;
    IUnknown *first_attr;
    int same_attr;
    int disp;
    int no_disp;
    int no_mxattr;
};

static HRESULT WINAPI mch_qi(MiniContentHandler *s, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_ISAXContentHandler)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mch_addref(MiniContentHandler *s) { (void)s; return 2; }
static ULONG WINAPI mch_release(MiniContentHandler *s) { (void)s; return 1; }
static HRESULT WINAPI mch_loc(MiniContentHandler *s, IUnknown *l) { (void)s; (void)l; return S_OK; }
static HRESULT WINAPI mch_sd(MiniContentHandler *s) { (void)s; return S_OK; }
static HRESULT WINAPI mch_ed(MiniContentHandler *s) { (void)s; return S_OK; }
static HRESULT WINAPI mch_spm(MiniContentHandler *s, const WCHAR *a, int b, const WCHAR *c, int d) { (void)s;(void)a;(void)b;(void)c;(void)d; return S_OK; }
static HRESULT WINAPI mch_epm(MiniContentHandler *s, const WCHAR *a, int b) { (void)s;(void)a;(void)b; return S_OK; }
static HRESULT WINAPI mch_se(MiniContentHandler *s, const WCHAR *u, int nu, const WCHAR *l, int nl, const WCHAR *q, int nq, IUnknown *attr)
{
    (void)u;(void)nu;(void)l;(void)nl;(void)q;(void)nq;
    s->start_calls++;
    if (!s->first_attr) s->first_attr = attr;
    if (s->first_attr == attr) s->same_attr++;
    if (attr) {
        void *p = NULL;
        HRESULT hr = IUnknown_QueryInterface(attr, &IID_IDispatch, &p);
        if (hr == E_NOINTERFACE) s->no_disp++;
        else if (hr == S_OK && p) s->disp++;
        if (p) IUnknown_Release((IUnknown *)p);
        p = NULL;
        if (IUnknown_QueryInterface(attr, &kIID_IMXAttributes, &p) == E_NOINTERFACE) s->no_mxattr++;
        else if (p) IUnknown_Release((IUnknown *)p);
    }
    return S_OK;
}
static HRESULT WINAPI mch_ee(MiniContentHandler *s, const WCHAR *u, int nu, const WCHAR *l, int nl, const WCHAR *q, int nq) { (void)s;(void)u;(void)nu;(void)l;(void)nl;(void)q;(void)nq; return S_OK; }
static HRESULT WINAPI mch_ch(MiniContentHandler *s, const WCHAR *c, int n) { (void)s;(void)c;(void)n; return S_OK; }
static HRESULT WINAPI mch_pi(MiniContentHandler *s, const WCHAR *a, int b, const WCHAR *c, int d) { (void)s;(void)a;(void)b;(void)c;(void)d; return S_OK; }
static HRESULT WINAPI mch_sk(MiniContentHandler *s, const WCHAR *a, int b) { (void)s;(void)a;(void)b; return S_OK; }

static const MiniContentHandlerVtbl k_mch_vtbl = {
    mch_qi, mch_addref, mch_release, mch_loc, mch_sd, mch_ed, mch_spm, mch_epm, mch_se, mch_ee, mch_ch, mch_ch, mch_pi, mch_sk
};

static void test_msxml_sax(void)
{
    /* 3a. MXXMLWriter & SAXAttributes IDispatchEx (msxml3:saxreader) */
    IUnknown *wr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_MXXMLWriter, NULL, CLSCTX_INPROC_SERVER, &kIID_IMXWriter, (void **)&wr);
    CHECK(hr == S_OK && wr != NULL, "CoCreateInstance(MXXMLWriter)");
    if (wr) {
        IDispatchEx *dex = NULL;
        hr = IUnknown_QueryInterface(wr, &IID_IDispatchEx, (void **)&dex);
        CHECK(hr == S_OK && dex != NULL, "MXXMLWriter QI(IDispatchEx)");
        if (dex) IDispatchEx_Release(dex);
        IUnknown_Release(wr);
    }

    IUnknown *sa = NULL;
    hr = CoCreateInstance(&kCLSID_SAXAttributes, NULL, CLSCTX_INPROC_SERVER, &kIID_IMXAttributes, (void **)&sa);
    CHECK(hr == S_OK && sa != NULL, "CoCreateInstance(SAXAttributes)");
    if (sa) {
        IDispatchEx *dex = NULL;
        hr = IUnknown_QueryInterface(sa, &IID_IDispatchEx, (void **)&dex);
        CHECK(hr == S_OK && dex != NULL, "SAXAttributes QI(IDispatchEx)");
        if (dex) IDispatchEx_Release(dex);
        IUnknown_Release(sa);
    }

    /* 3b. startElement's attributes: MSXML 6's expose the reader's IDispatch, not IMXAttributes (Wine's msxml6
     * saxreader.c:4283/4287, all of which passes on Windows 26100, and own-tests crash_sweep_633:388), MSXML 3's neither (msxml3
     * saxreader.c:1224/1227) */
    MiniSAXReader *rd = NULL;
    hr = CoCreateInstance(&kCLSID_SAXXMLReader60, NULL, CLSCTX_INPROC_SERVER, &kIID_ISAXXMLReader, (void **)&rd);
    CHECK(hr == S_OK && rd != NULL, "CoCreateInstance(SAXXMLReader60)");
    if (rd) {
        MiniContentHandler ch = { &k_mch_vtbl, 0, NULL, 0, 0, 0, 0 };
        rd->lpVtbl->putContentHandler(rd, (IUnknown *)&ch);
        VARIANT v;
        VariantInit(&v);
        v.vt = VT_BSTR;
        v.bstrVal = SysAllocString(L"<a k='1'><b/></a>");
        hr = rd->lpVtbl->parse(rd, v);
        VariantClear(&v);
        CHECK(hr == S_OK && ch.start_calls == 2, "SAXXMLReader60 parse 2 elements");
        CHECK(ch.same_attr == 2, "SAXXMLReader60 reuses single ISAXAttributes pointer");
        CHECK(ch.disp == 2 && ch.no_disp == 0 && ch.no_mxattr == 2, "MSXML 6 reader's ISAXAttributes expose IDispatch, not IMXAttributes");
        rd->lpVtbl->Release(rd);
    }
    rd = NULL;
    hr = CoCreateInstance(&kCLSID_SAXXMLReader30, NULL, CLSCTX_INPROC_SERVER, &kIID_ISAXXMLReader, (void **)&rd);
    CHECK(hr == S_OK && rd != NULL, "CoCreateInstance(SAXXMLReader30)");
    if (rd) {
        MiniContentHandler ch = { &k_mch_vtbl, 0, NULL, 0, 0, 0, 0 };
        rd->lpVtbl->putContentHandler(rd, (IUnknown *)&ch);
        VARIANT v;
        VariantInit(&v);
        v.vt = VT_BSTR;
        v.bstrVal = SysAllocString(L"<a k='1'><b/></a>");
        hr = rd->lpVtbl->parse(rd, v);
        VariantClear(&v);
        CHECK(hr == S_OK && ch.start_calls == 2, "SAXXMLReader30 parse 2 elements");
        CHECK(ch.disp == 0 && ch.no_disp == 2 && ch.no_mxattr == 2, "MSXML 3 reader's ISAXAttributes expose neither IDispatch nor IMXAttributes");
        rd->lpVtbl->Release(rd);
    }
}

/* ================================================================== 4. OLE32 */

static void test_ole32_fixes(void)
{
    /* 4a. ole32!DllGetClassObject(CLSID_ManualResetEvent) (ole32:marshal) */
    HMODULE h_ole = GetModuleHandleA("ole32.dll");
    typedef HRESULT (WINAPI *PFN_DGCO)(REFCLSID, REFIID, void **);
    PFN_DGCO pDGCO = h_ole ? (PFN_DGCO)(void *)GetProcAddress(h_ole, "DllGetClassObject") : NULL;
    CHECK(pDGCO != NULL, "ole32!DllGetClassObject export");
    if (pDGCO) {
        IClassFactory *cf = NULL;
        HRESULT hr = pDGCO(&kCLSID_ManualResetEvent, &IID_IClassFactory, (void **)&cf);
        CHECK(hr == S_OK && cf != NULL, "ole32!DllGetClassObject(CLSID_ManualResetEvent)");
        if (cf) IClassFactory_Release(cf);
    }

    /* 4b. FileMoniker::BindToStorage rejects missing share flags without leaking lock (ole32:moniker) */
    WCHAR tdir[MAX_PATH], fname[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    GetTempFileNameW(tdir, L"m63", 1, fname);
    IStorage *stg = NULL;
    HRESULT hr = StgCreateStorageEx(fname, STGM_SHARE_EXCLUSIVE | STGM_READWRITE, STGFMT_STORAGE,
                                    0, NULL, NULL, &IID_IStorage, (void **)&stg);
    CHECK(hr == S_OK && stg != NULL, "StgCreateStorageEx for moniker test");
    if (stg) IStorage_Release(stg);

    IMoniker *mk = NULL;
    IBindCtx *bc = NULL;
    hr = CreateFileMoniker(fname, &mk);
    CHECK(hr == S_OK && mk != NULL, "CreateFileMoniker");
    hr = CreateBindCtx(0, &bc);
    CHECK(hr == S_OK && bc != NULL, "CreateBindCtx");
    if (mk && bc) {
        stg = NULL;
        hr = IMoniker_BindToStorage(mk, bc, NULL, &IID_IStorage, (void **)&stg);
        CHECK(hr == STG_E_INVALIDFLAG && stg == NULL, "FileMoniker::BindToStorage rejects default STGM_READWRITE");
        if (stg) IStorage_Release(stg);

        BIND_OPTS bo;
        memset(&bo, 0, sizeof(bo));
        bo.cbStruct = sizeof(bo);
        bo.grfMode = STGM_READ | STGM_SHARE_DENY_WRITE;
        IBindCtx_SetBindOptions(bc, &bo);
        stg = NULL;
        hr = IMoniker_BindToStorage(mk, bc, NULL, &IID_IStorage, (void **)&stg);
        CHECK(hr == S_OK && stg != NULL, "FileMoniker::BindToStorage succeeds with STGM_READ|STGM_SHARE_DENY_WRITE");
        if (stg) IStorage_Release(stg);
    }
    if (bc) IBindCtx_Release(bc);
    if (mk) IMoniker_Release(mk);
    DeleteFileW(fname);

    /* 4c. DataCache CF_BITMAP <-> CF_DIB pairing (ole32:ole2) */
    IOleCache2 *cache = NULL;
    hr = CreateDataCache(NULL, &CLSID_NULL, &IID_IOleCache2, (void **)&cache);
    CHECK(hr == S_OK && cache != NULL, "CreateDataCache");
    if (cache) {
        FORMATETC fmt = { CF_BITMAP, NULL, DVASPECT_CONTENT, -1, TYMED_GDI };
        DWORD conn = 0;
        hr = IOleCache2_Cache(cache, &fmt, 0, &conn);
        CHECK(hr == S_OK && conn == 2, "DataCache Cache(CF_BITMAP) conn == 2");

        FORMATETC fmt_dib = { CF_DIB, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        DWORD conn2 = 0;
        hr = IOleCache2_Cache(cache, &fmt_dib, 0, &conn2);
        CHECK(hr == CACHE_S_SAMECACHE && conn2 == conn, "DataCache Cache(CF_DIB) returns CACHE_S_SAMECACHE");

        HBITMAP hbm = CreateBitmap(2, 3, 1, 32, NULL);
        STGMEDIUM med;
        memset(&med, 0, sizeof(med));
        med.tymed = TYMED_GDI;
        med.hBitmap = hbm;
        hr = IOleCache2_SetData(cache, &fmt, &med, TRUE);
        CHECK(hr == S_OK, "DataCache SetData(CF_BITMAP)");

        IDataObject *dob = NULL;
        hr = IOleCache2_QueryInterface(cache, &IID_IDataObject, (void **)&dob);
        CHECK(hr == S_OK && dob != NULL, "DataCache QI(IDataObject)");
        if (dob) {
            STGMEDIUM out_dib;
            memset(&out_dib, 0, sizeof(out_dib));
            hr = IDataObject_GetData(dob, &fmt_dib, &out_dib);
            CHECK(hr == S_OK && out_dib.tymed == TYMED_HGLOBAL && out_dib.hGlobal != NULL, "DataCache GetData(CF_DIB) from CF_BITMAP");
            if (hr == S_OK && out_dib.hGlobal) {
                BITMAPINFOHEADER *bih = (BITMAPINFOHEADER *)GlobalLock(out_dib.hGlobal);
                CHECK(bih && bih->biWidth == 2 && bih->biHeight == 3, "Converted CF_DIB has 2x3 dimensions");
                if (bih) GlobalUnlock(out_dib.hGlobal);
                ReleaseStgMedium(&out_dib);
            }
            IDataObject_Release(dob);
        }
        IOleCache2_Release(cache);
    }

    /* 4d. IStorage::MoveElementTo semantics (ole32:storage32) */
    IStorage *src = NULL, *dst = NULL;
    hr = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &src);
    CHECK(hr == S_OK && src != NULL, "Create src docfile");
    hr = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &dst);
    CHECK(hr == S_OK && dst != NULL, "Create dst docfile");
    if (src && dst) {
        IStream *s = NULL;
        hr = IStorage_CreateStream(src, L"strmC", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s);
        if (s) IStream_Release(s);
        CHECK(IStorage_MoveElementTo(src, L"strmC", NULL, L"strmC", ~0u) == STG_E_INVALIDFLAG, "MoveElementTo checks flags before dst==NULL");
        CHECK(IStorage_MoveElementTo(src, L"strmC", src, L"strmC", STGMOVE_COPY) == STG_E_ACCESSDENIED, "MoveElementTo self copy -> STG_E_ACCESSDENIED");
        CHECK(IStorage_MoveElementTo(src, L"strmC", dst, L"strmC", STGMOVE_COPY) == S_OK, "MoveElementTo copy to dst");
        CHECK(IStorage_MoveElementTo(src, L"strmC", dst, L"strmC", STGMOVE_MOVE) == STG_E_FILEALREADYEXISTS, "MoveElementTo MOVE existing -> STG_E_FILEALREADYEXISTS");
        /* src stream must still exist after failed MOVE! */
        CHECK(IStorage_DestroyElement(dst, L"strmC") == S_OK, "Destroy dst strmC");
        CHECK(IStorage_MoveElementTo(src, L"strmC", dst, L"strmC", STGMOVE_MOVE) == S_OK, "MoveElementTo MOVE succeeds after dst removed");
        s = NULL;
        hr = IStorage_OpenStream(dst, L"strmC", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &s);
        CHECK(hr == S_OK && s != NULL, "dst strmC present after MOVE");
        if (s) IStream_Release(s);
    }
    if (src) IStorage_Release(src);
    if (dst) IStorage_Release(dst);
}

/* ================================================================== 5. JScript & VBScript */

static int g_calleval_ok = 0;
static int g_vbvar_put_ok = 0;

typedef struct HostGlobal {
    const IDispatchExVtbl *lpVtbl;
} HostGlobal;

static HRESULT WINAPI hg_qi(IDispatchEx *i, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IDispatch) || IsEqualGUID(r, &IID_IDispatchEx)) { *o = i; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI hg_add(IDispatchEx *i) { (void)i; return 2; }
static ULONG WINAPI hg_rel(IDispatchEx *i) { (void)i; return 1; }
static HRESULT WINAPI hg_tic(IDispatchEx *i, UINT *n) { (void)i; *n = 0; return S_OK; }
static HRESULT WINAPI hg_ti(IDispatchEx *i, UINT a, LCID b, ITypeInfo **c) { (void)i;(void)a;(void)b; *c = NULL; return E_NOTIMPL; }
static HRESULT WINAPI hg_ids(IDispatchEx *i, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)i;(void)r;(void)n;(void)c;(void)l;(void)id; return E_NOTIMPL; }
static HRESULT WINAPI hg_inv(IDispatchEx *i, DISPID a, REFIID b, LCID c, WORD d, DISPPARAMS *e, VARIANT *f, EXCEPINFO *g, UINT *h) { (void)i;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h; return E_NOTIMPL; }
static HRESULT WINAPI hg_gdid(IDispatchEx *i, BSTR name, DWORD flags, DISPID *pid)
{
    (void)i; (void)flags;
    if (!lstrcmpiW(name, L"callEval")) { *pid = 101; return S_OK; }
    if (!lstrcmpiW(name, L"vbvar")) { *pid = 102; return S_OK; }
    *pid = -1;
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI hg_invex(IDispatchEx *i, DISPID id, LCID l, WORD wFlags, DISPPARAMS *pdp, VARIANT *res, EXCEPINFO *pei, IServiceProvider *psp)
{
    (void)i; (void)l; (void)res; (void)pei; (void)psp;
    if (id == 101 && pdp && pdp->cArgs == 1 && pdp->rgvarg && pdp->rgvarg[0].vt == VT_DISPATCH && pdp->rgvarg[0].pdispVal) {
        IDispatchEx *ev = NULL;
        if (SUCCEEDED(IDispatch_QueryInterface(pdp->rgvarg[0].pdispVal, &IID_IDispatchEx, (void **)&ev)) && ev) {
            VARIANT arg, out;
            VariantInit(&arg); arg.vt = VT_BSTR; arg.bstrVal = SysAllocString(L"var x = 5; v");
            VariantInit(&out);
            DISPPARAMS dp = { &arg, NULL, 1, 0 };
            if (SUCCEEDED(IDispatchEx_InvokeEx(ev, DISPID_VALUE, 0, DISPATCH_METHOD, &dp, &out, NULL, NULL)) &&
                out.vt == VT_I4 && out.lVal == 2)
                g_calleval_ok = 1;
            VariantClear(&arg);
            VariantClear(&out);
            IDispatchEx_Release(ev);
        }
        return S_OK;
    }
    if (id == 102) {
        if (wFlags == DISPATCH_PROPERTYPUT && pdp && pdp->cArgs == 1 && pdp->cNamedArgs == 1 &&
            pdp->rgdispidNamedArgs && pdp->rgdispidNamedArgs[0] == DISPID_PROPERTYPUT &&
            pdp->rgvarg && (pdp->rgvarg[0].vt == VT_I2 || pdp->rgvarg[0].vt == VT_I4) &&
            ((pdp->rgvarg[0].vt == VT_I2 ? pdp->rgvarg[0].iVal : pdp->rgvarg[0].lVal) == 3))
            g_vbvar_put_ok++;
        return S_OK;
    }
    return DISP_E_MEMBERNOTFOUND;
}
static HRESULT WINAPI hg_dmn(IDispatchEx *i, BSTR a, DWORD b) { (void)i;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI hg_dmi(IDispatchEx *i, DISPID a) { (void)i;(void)a; return E_NOTIMPL; }
static HRESULT WINAPI hg_gmp(IDispatchEx *i, DISPID a, DWORD b, DWORD *c) { (void)i;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI hg_gmn(IDispatchEx *i, DISPID a, BSTR *b) { (void)i;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI hg_gnd(IDispatchEx *i, DWORD a, DISPID b, DISPID *c) { (void)i;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI hg_gnsp(IDispatchEx *i, IUnknown **a) { (void)i;(void)a; return E_NOTIMPL; }

static const IDispatchExVtbl k_hg_vtbl = {
    hg_qi, hg_add, hg_rel, hg_tic, hg_ti, hg_ids, hg_inv,
    hg_gdid, hg_invex, hg_dmn, hg_dmi, hg_gmp, hg_gmn, hg_gnd, hg_gnsp
};
static HostGlobal g_host_global = { &k_hg_vtbl };

typedef struct MiniSite {
    const IActiveScriptSiteVtbl *lpVtbl;
} MiniSite;

static HRESULT WINAPI ms_qi(IActiveScriptSite *s, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IActiveScriptSite)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ms_add(IActiveScriptSite *s) { (void)s; return 2; }
static ULONG WINAPI ms_rel(IActiveScriptSite *s) { (void)s; return 1; }
static HRESULT WINAPI ms_lcid(IActiveScriptSite *s, LCID *l) { (void)s; *l = LOCALE_USER_DEFAULT; return S_OK; }
static HRESULT WINAPI ms_item(IActiveScriptSite *s, LPCOLESTR n, DWORD m, IUnknown **u, ITypeInfo **t)
{
    (void)s;
    if (t) *t = NULL;
    if (u) *u = NULL;
    if ((m & SCRIPTINFO_IUNKNOWN) && n && !lstrcmpiW(n, L"test") && u) {
        *u = (IUnknown *)&g_host_global;
        return S_OK;
    }
    return TYPE_E_ELEMENTNOTFOUND;
}
static HRESULT WINAPI ms_doc(IActiveScriptSite *s, BSTR *p) { (void)s; *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ms_st(IActiveScriptSite *s, const VARIANT *v, const EXCEPINFO *e) { (void)s; (void)v; (void)e; return S_OK; }
static HRESULT WINAPI ms_sc(IActiveScriptSite *s, SCRIPTSTATE st) { (void)s; (void)st; return S_OK; }
static int g_site_errs;
static SCODE g_site_scode;
static HRESULT g_site_ret = S_OK;   /* what OnScriptError answers */
static HRESULT WINAPI ms_err(IActiveScriptSite *s, IActiveScriptError *e)
{
    EXCEPINFO ei;
    (void)s;
    memset(&ei, 0, sizeof ei);
    g_site_errs++;
    if (e && SUCCEEDED(IActiveScriptError_GetExceptionInfo(e, &ei))) {
        g_site_scode = ei.scode;
        SysFreeString(ei.bstrSource); SysFreeString(ei.bstrDescription); SysFreeString(ei.bstrHelpFile);
    }
    return g_site_ret;
}
/* ParseScriptText of code that fails: SCRIPT_E_REPORTED after one OnScriptError with that scode (Windows 26100) */
static void check_reported(IActiveScriptParse *parse, const WCHAR *code, SCODE want, const char *what)
{
    g_site_errs = 0; g_site_scode = 0;
    HRESULT hr = parse->lpVtbl->ParseScriptText(parse, code, NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
    if (hr != 0x80020101 || g_site_errs != 1 || g_site_scode != want)
        fprintf(stderr, "  %s: hr=%#lx errs=%d scode=%#lx\n", what, (unsigned long)hr, g_site_errs, (unsigned long)g_site_scode);
    CHECK(hr == 0x80020101 && g_site_errs == 1 && g_site_scode == want, what);
}
static HRESULT WINAPI ms_ent(IActiveScriptSite *s) { (void)s; return S_OK; }
static HRESULT WINAPI ms_lv(IActiveScriptSite *s) { (void)s; return S_OK; }

static const IActiveScriptSiteVtbl k_ms_vtbl = {
    ms_qi, ms_add, ms_rel, ms_lcid, ms_item, ms_doc, ms_st, ms_sc, ms_err, ms_ent, ms_lv
};
static MiniSite g_site = { &k_ms_vtbl };

static const GUID kIID_IActiveScriptParse =
#ifdef _WIN64
    { 0xc7ef7658, 0xe1ee, 0x480e, { 0x97,0xea,0xd5,0x2c,0xb4,0xd7,0x6d,0x17 } };
#else
    { 0xbb1a2ae2, 0xa4f9, 0x11cf, { 0x8f,0x20,0x00,0x80,0x5f,0x2c,0xd0,0x64 } };
#endif

static void test_jscript_fixes(void)
{
    IActiveScript *as = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_JScript, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&as);
    CHECK(hr == S_OK && as != NULL, "CoCreateInstance(JScript)");
    if (!as) return;

    IActiveScriptParse *parse = NULL;
    hr = IActiveScript_QueryInterface(as, &kIID_IActiveScriptParse, (void **)&parse);
    CHECK(hr == S_OK && parse != NULL, "JScript QI(IActiveScriptParse)");
    if (parse) {
        IActiveScript_SetScriptSite(as, (IActiveScriptSite *)&g_site);
        parse->lpVtbl->InitNew(parse);
        IActiveScript_AddNamedItem(as, L"test", SCRIPTITEM_ISVISIBLE | SCRIPTITEM_GLOBALMEMBERS);
        IActiveScript_SetScriptState(as, SCRIPTSTATE_CONNECTED);

        /* 5a. TypeInfo for var funcvar = function(x,y), decodeURI, IIFE f1, and OOB GetFuncDesc null-out */
        BSTR src = SysAllocString(
            L"var global_var = 42;\n"
            L"function emptyfn() {}\n"
            L"var funcvar = function(x, y) { return x * y; };\n"
            L"var native_func = decodeURI;\n"
            L"(function(){ f1 = function inf(x) { return 1; } })();\n");
        hr = parse->lpVtbl->ParseScriptText(parse, src, NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
        SysFreeString(src);
        CHECK(hr == S_OK, "JScript ParseScriptText(typeinfo src)");

        IDispatch *sd = NULL;
        hr = IActiveScript_GetScriptDispatch(as, NULL, &sd);
        CHECK(hr == S_OK && sd != NULL, "JScript GetScriptDispatch");
        if (sd) {
            ITypeInfo *ti = NULL;
            hr = IDispatch_GetTypeInfo(sd, 0, LOCALE_USER_DEFAULT, &ti);
            CHECK(hr == S_OK && ti != NULL, "JScript GetTypeInfo");
            if (ti) {
                TYPEATTR *ta = NULL;
                hr = ITypeInfo_GetTypeAttr(ti, &ta);
                CHECK(hr == S_OK && ta && ta->cFuncs == 3 && ta->cVars == 1, "JScript TypeInfo cFuncs==3 (emptyfn,funcvar,f1), cVars==1 (global_var)");
                if (ta) ITypeInfo_ReleaseTypeAttr(ti, ta);

                /* OOB GetFuncDesc must zero *pp so ReleaseFuncDesc(fd) never double-frees */
                FUNCDESC *fd = (FUNCDESC *)(uintptr_t)0xdeadbeef;
                hr = ITypeInfo_GetFuncDesc(ti, 99, &fd);
                CHECK(hr == TYPE_E_ELEMENTNOTFOUND && fd == NULL, "JScript GetFuncDesc OOB sets *pp = NULL");
                ITypeInfo_ReleaseFuncDesc(ti, fd);
                ITypeInfo_Release(ti);
            }

            /* 5b. eval global dispatch + callEval(eval) inside IIFE (jscript:run) */
            IDispatchEx *dex = NULL;
            hr = IDispatch_QueryInterface(sd, &IID_IDispatchEx, (void **)&dex);
            if (SUCCEEDED(hr) && dex) {
                BSTR bn = SysAllocString(L"eval");
                DISPID eid = -1;
                hr = IDispatchEx_GetDispID(dex, bn, 0, &eid);
                SysFreeString(bn);
                CHECK(hr == S_OK && eid != -1, "JScript global GetDispID('eval')");
                IDispatchEx_Release(dex);
            }
            IDispatch_Release(sd);
        }

        g_calleval_ok = 0;
        BSTR evsrc = SysAllocString(L"(function(){ var v = 2; callEval(eval); })();");
        hr = parse->lpVtbl->ParseScriptText(parse, evsrc, NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
        SysFreeString(evsrc);
        CHECK(hr == S_OK && g_calleval_ok == 1, "JScript callEval(eval) passes IDispatchEx and evaluates in frame");
        check_reported(parse, L"(", 0x800A03EA, "JScript syntax error");
        check_reported(parse, L"var s = 'open;", 0x800A03F7, "JScript unterminated string");
        check_reported(parse, L"throw 5", 0x800A139E, "JScript uncaught throw");
        g_site_errs = 0;
        CHECK(parse->lpVtbl->ParseScriptText(parse, L"var re = /[(]/; var t = '({['; // )", NULL, NULL, NULL, 0, 0, 0, NULL, NULL) == S_OK && !g_site_errs,
              "JScript brackets in a regex, a string and a comment");
        g_site_errs = 0;
        CHECK(parse->lpVtbl->ParseScriptText(parse, L"var s = '('; if (s) /[(]/.test(s); while (0) /[(]/;", NULL, NULL, NULL, 0, 0, 0, NULL, NULL) == S_OK &&
              !g_site_errs, "JScript regex after an if/while condition");
        {   /* the regex is the whole if body: the statement after it still runs */
            VARIANT yv;
            VariantInit(&yv);
            g_site_errs = 0;
            CHECK(parse->lpVtbl->ParseScriptText(parse, L"var y = 0; if (0) /[(]/.test(s); y = 1; if (y) { var z = /[}]/; }", NULL, NULL, NULL, 0, 0, 0, NULL, NULL) == S_OK &&
                  !g_site_errs, "JScript if body that is a regex statement");
            CHECK(parse->lpVtbl->ParseScriptText(parse, L"y", NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &yv, NULL) == S_OK &&
                  V_VT(&yv) == VT_I4 && V_I4(&yv) == 1, "JScript statement after a regex if body runs (y == 1)");
            VariantClear(&yv);
        }
        /* a site that does not take the error (E_FAIL): the error itself, not SCRIPT_E_REPORTED */
        g_site_ret = E_FAIL;
        g_site_errs = 0;
        hr = parse->lpVtbl->ParseScriptText(parse, L"(", NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
        CHECK(hr == 0x800A03EA && g_site_errs == 1, "JScript syntax error the site refused");
        g_site_errs = 0;
        hr = parse->lpVtbl->ParseScriptText(parse, L"throw 5", NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
        CHECK(FAILED(hr) && hr != 0x80020101 && g_site_errs == 1, "JScript uncaught throw the site refused");
        g_site_ret = S_OK;
        check_reported(parse, L"(", 0x800A03EA, "JScript syntax error after a refused one");

        parse->lpVtbl->Release(parse);
    }
    IActiveScript_Close(as);
    IActiveScript_Release(as);
}

static void test_vbscript_fixes(void)
{
    IActiveScript *as = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_VBScript, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&as);
    CHECK(hr == S_OK && as != NULL, "CoCreateInstance(VBScript)");
    if (!as) return;

    IActiveScriptParse *parse = NULL;
    hr = IActiveScript_QueryInterface(as, &kIID_IActiveScriptParse, (void **)&parse);
    CHECK(hr == S_OK && parse != NULL, "VBScript QI(IActiveScriptParse)");
    if (parse) {
        IActiveScript_SetScriptSite(as, (IActiveScriptSite *)&g_site);
        parse->lpVtbl->InitNew(parse);
        IActiveScript_AddNamedItem(as, L"test", SCRIPTITEM_ISVISIBLE | SCRIPTITEM_GLOBALMEMBERS);
        IActiveScript_SetScriptState(as, SCRIPTSTATE_CONNECTED);

        /* 5c. Class C + new C TypeInfo (vbscript:vbscript) */
        BSTR cls = SysAllocString(
            L"class C\n"
            L"    public x\n"
            L"    public sub method\n    end sub\n"
            L"    public function add(a, b)\n        add = a + b\n    end function\n"
            L"    public property get val\n        val = x\n    end property\n"
            L"    public property let val(v)\n        x = v\n    end property\n"
            L"    public default property get defprop\n        defprop = x\n    end property\n"
            L"    private y\n"
            L"end class\n");
        hr = parse->lpVtbl->ParseScriptText(parse, cls, NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
        SysFreeString(cls);
        CHECK(hr == S_OK, "VBScript ParseScriptText(Class C)");
        check_reported(parse, L"x = 1 / 0", 0x800A000B, "VBScript division by zero");
        check_reported(parse, L"x = 5 Mod 0", 0x800A000B, "VBScript Mod 0");
        check_reported(parse, L"If Then", 0x800A03EA, "VBScript If without a condition");

        VARIANT inst;
        VariantInit(&inst);
        BSTR nc = SysAllocString(L"new C");
        hr = parse->lpVtbl->ParseScriptText(parse, nc, NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &inst, NULL);
        SysFreeString(nc);
        CHECK(hr == S_OK && inst.vt == VT_DISPATCH && inst.pdispVal != NULL, "VBScript new C returns IDispatch");
        if (inst.vt == VT_DISPATCH && inst.pdispVal) {
            ITypeInfo *ti = NULL;
            hr = IDispatch_GetTypeInfo(inst.pdispVal, 0, LOCALE_USER_DEFAULT, &ti);
            CHECK(hr == S_OK && ti != NULL, "VBScript class instance GetTypeInfo");
            if (ti) {
                BSTR nm = NULL;
                hr = ITypeInfo_GetDocumentation(ti, MEMBERID_NIL, &nm, NULL, NULL, NULL);
                CHECK(hr == S_OK && nm && wcscmp(nm, L"C") == 0, "VBScript class TypeInfo name == 'C'");
                SysFreeString(nm);

                TYPEATTR *ta = NULL;
                hr = ITypeInfo_GetTypeAttr(ti, &ta);
                CHECK(hr == S_OK && ta && ta->cFuncs == 4 && ta->cVars == 1, "VBScript class C cFuncs==4, cVars==1");
                if (ta) ITypeInfo_ReleaseTypeAttr(ti, ta);

                FUNCDESC *fd = NULL;
                hr = ITypeInfo_GetFuncDesc(ti, 0, &fd);
                CHECK(hr == S_OK && fd != NULL && fd->funckind == FUNC_DISPATCH, "VBScript class C GetFuncDesc(0)");
                if (fd) ITypeInfo_ReleaseFuncDesc(ti, fd);

                FUNCDESC *oob = (FUNCDESC *)(uintptr_t)0xdeadbeef;
                hr = ITypeInfo_GetFuncDesc(ti, 99, &oob);
                CHECK(hr == TYPE_E_ELEMENTNOTFOUND && oob == NULL, "VBScript GetFuncDesc OOB sets *pp = NULL");
                ITypeInfo_ReleaseFuncDesc(ti, oob);
                ITypeInfo_Release(ti);
            }
        }
        VariantClear(&inst);

        /* 5d. Option Explicit host global property put: vbvar = 3 and vbvar() = 3 (vbscript:run) */
        g_vbvar_put_ok = 0;
        BSTR v1 = SysAllocString(L"Option Explicit\nvbvar = 3");
        hr = parse->lpVtbl->ParseScriptText(parse, v1, NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
        SysFreeString(v1);
        CHECK(hr == S_OK && g_vbvar_put_ok == 1, "VBScript Option Explicit vbvar = 3 -> DISPATCH_PROPERTYPUT");

        BSTR v2 = SysAllocString(L"Option Explicit\nvbvar() = 3");
        hr = parse->lpVtbl->ParseScriptText(parse, v2, NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
        SysFreeString(v2);
        CHECK(hr == S_OK && g_vbvar_put_ok == 2, "VBScript Option Explicit vbvar() = 3 -> DISPATCH_PROPERTYPUT");

        /* a closed engine: DISP_E_EXCEPTION (Windows 26100, oracle p14.xml.vbs.parse_after_close) */
        CHECK(IActiveScript_Close(as) == S_OK, "VBScript Close");
        hr = parse->lpVtbl->ParseScriptText(parse, L"1", NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
        CHECK(hr == DISP_E_EXCEPTION, "VBScript ParseScriptText after Close: DISP_E_EXCEPTION");
        parse->lpVtbl->Release(parse);
    }
    IActiveScript_Close(as);
    IActiveScript_Release(as);
}

int main(void)
{
    CoInitialize(NULL);
    test_msxml_dom_and_schema();
    test_msxml_xmldoc();
    test_msxml_sax();
    test_ole32_fixes();
    test_jscript_fixes();
    test_vbscript_fixes();
    CoUninitialize();

    printf("crash_sweep_633: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("CRASH_SWEEP_633 OK\n");
    return g_fail ? 1 : 0;
}
