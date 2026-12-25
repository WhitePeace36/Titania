/*
 * Wave 917: Win11 10.0.26100 msxml3 + msxml6 + xmllite conformance & Matrix OK->EXC zero-kill tests.
 */
#define COBJMACROS
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <initguid.h>
#include <ole2.h>
#include <oleauto.h>
#include <msxml6.h>
#include <xmllite.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef HRESULT (WINAPI *pfn_CreateXmlReader)(REFIID, void **, IMalloc *);
typedef HRESULT (WINAPI *pfn_CreateXmlWriter)(REFIID, void **, IMalloc *);
typedef HRESULT (WINAPI *pfn_CreateXmlWriterOutputWithEncodingName)(IUnknown *, IMalloc *, LPCWSTR, IXmlWriterOutput **);

static const GUID kIID_IXmlWriterOutput = { 0xc1131708, 0x0f59, 0x477f, { 0x93, 0x59, 0x7d, 0x33, 0x24, 0x51, 0xbc, 0x1a } };
static const GUID kCLSID_DOMDocument30 = { 0xf5078f32, 0xc551, 0x11d3, { 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21 } };
static const GUID kCLSID_XMLHTTP30     = { 0xf5078f35, 0xc551, 0x11d3, { 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21 } };
static const GUID kCLSID_MXXMLWriter30 = { 0x3d813dfe, 0x6c91, 0x4a4e, { 0x8f, 0x41, 0x04, 0x34, 0x6a, 0x84, 0x1d, 0x9c } };

static IStream *stream_from_bytes(const void *data, ULONG len)
{
    IStream *stm = NULL;
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, len ? len : 1);
    if (!hg) return NULL;
    if (len) {
        void *p = GlobalLock(hg);
        if (p) { memcpy(p, data, len); GlobalUnlock(hg); }
    }
    if (CreateStreamOnHGlobal(hg, TRUE, &stm) != S_OK) { GlobalFree(hg); return NULL; }
    ULARGE_INTEGER sz; sz.QuadPart = len;
    IStream_SetSize(stm, sz);
    return stm;
}

static void test_xmllite_matrix_and_api(void)
{
    HMODULE hm = LoadLibraryA("xmllite.dll");
    CHECK(hm != NULL);
    if (!hm) return;

    pfn_CreateXmlReader fn_reader = (pfn_CreateXmlReader)GetProcAddress(hm, "CreateXmlReader");
    pfn_CreateXmlWriter fn_writer = (pfn_CreateXmlWriter)GetProcAddress(hm, "CreateXmlWriter");
    pfn_CreateXmlWriterOutputWithEncodingName fn_wout =
        (pfn_CreateXmlWriterOutputWithEncodingName)GetProcAddress(hm, "CreateXmlWriterOutputWithEncodingName");
    CHECK(fn_reader && fn_writer && fn_wout);
    if (!fn_reader || !fn_writer || !fn_wout) return;

    /* Matrix OK->EXC zero-kill: CreateXmlWriter & CreateXmlReader check riid BEFORE dereferencing pMalloc */
    void *bad_malloc = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(bad_malloc != NULL);
    if (bad_malloc) {
        void *obj = (void *)(uintptr_t)0xdeadbeef;
        HRESULT hr = fn_writer(&IID_IStream, &obj, (IMalloc *)bad_malloc);
        CHECK(hr == E_NOINTERFACE);
        CHECK(obj == NULL);
        CHECK(fn_writer(NULL, &obj, NULL) == E_INVALIDARG);
        CHECK(fn_writer(&IID_IXmlWriter, NULL, NULL) == E_INVALIDARG);

        obj = (void *)(uintptr_t)0xdeadbeef;
        hr = fn_reader(&IID_IStream, &obj, (IMalloc *)bad_malloc);
        CHECK(hr == E_NOINTERFACE);
        CHECK(obj == NULL);
        CHECK(fn_reader(NULL, &obj, NULL) == E_INVALIDARG);
        CHECK(fn_reader(&IID_IXmlReader, NULL, NULL) == E_INVALIDARG);
        VirtualFree(bad_malloc, 0, MEM_RELEASE);
    }

    /* Reader: Closed state GetNodeType/GetLine*, SetInput(NULL) -> Initial, BOM-less UTF-16LE, DTD attrs, depth, ReadValueChunk */
    IXmlReader *r = NULL;
    CHECK(fn_reader(&IID_IXmlReader, (void **)&r, NULL) == S_OK && r);
    if (r) {
        XmlNodeType nt = XmlNodeType_Element;
        UINT ln = 99, lp = 99;
        CHECK(IXmlReader_GetNodeType(r, &nt) == S_FALSE && nt == XmlNodeType_None);
        CHECK(IXmlReader_GetLineNumber(r, &ln) == S_FALSE && ln == 0);
        CHECK(IXmlReader_GetLinePosition(r, &lp) == S_FALSE && lp == 0);

        CHECK(IXmlReader_SetInput(r, NULL) == S_OK);
        LONG_PTR st = -1;
        CHECK(IXmlReader_GetProperty(r, XmlReaderProperty_ReadState, &st) == S_OK && st == XmlReadState_Initial);
        CHECK(IXmlReader_GetLineNumber(r, &ln) == S_OK && ln == 0);

        /* BOM-less UTF-16LE */
        static const WCHAR u16_doc[] = L"<a><b>text</b></a>";
        IStream *s1 = stream_from_bytes(u16_doc, (ULONG)(wcslen(u16_doc) * sizeof(WCHAR)));
        CHECK(IXmlReader_SetInput(r, (IUnknown *)s1) == S_OK);
        CHECK(IXmlReader_Read(r, &nt) == S_OK && nt == XmlNodeType_Element);
        UINT depth = 99;
        CHECK(IXmlReader_GetDepth(r, &depth) == S_OK && depth == 0);
        const WCHAR *loc = NULL, *qn = NULL;
        CHECK(IXmlReader_GetLocalName(r, &loc, NULL) == S_OK);
        CHECK(IXmlReader_GetQualifiedName(r, &qn, NULL) == S_OK);
        CHECK(loc == qn);
        CHECK(IXmlReader_Read(r, &nt) == S_OK && nt == XmlNodeType_Element);
        CHECK(IXmlReader_GetDepth(r, &depth) == S_OK && depth == 1);
        CHECK(IXmlReader_Read(r, &nt) == S_OK && nt == XmlNodeType_Text);
        WCHAR ch = 0; UINT rd = 0;
        CHECK(IXmlReader_ReadValueChunk(r, &ch, 1, &rd) == S_OK && rd == 1 && ch == 't');
        const WCHAR *val = NULL; UINT vlen = 0;
        CHECK(IXmlReader_GetValue(r, &val, &vlen) == S_OK && vlen == 3 && !wcscmp(val, L"ext"));
        CHECK(IXmlReader_ReadValueChunk(r, &ch, 1, &rd) == S_FALSE && rd == 0);
        CHECK(IXmlReader_Read(r, &nt) == S_OK && nt == XmlNodeType_EndElement);
        CHECK(IXmlReader_GetDepth(r, &depth) == S_OK && depth == 2); /* EndElement depth == elem depth + 1 */
        IStream_Release(s1);

        /* DTD PUBLIC/SYSTEM attributes (including raw '&' in SystemLiteral URI) */
        CHECK(IXmlReader_SetProperty(r, XmlReaderProperty_DtdProcessing, DtdProcessing_Parse) == S_OK);
        static const char dtd_xml[] = "<!DOCTYPE root PUBLIC \"pub1\" \"http://x.test/a?b=1&c=2\"><root/>";
        IStream *s2 = stream_from_bytes(dtd_xml, (ULONG)strlen(dtd_xml));
        CHECK(IXmlReader_SetInput(r, (IUnknown *)s2) == S_OK);
        CHECK(IXmlReader_Read(r, &nt) == S_OK && nt == XmlNodeType_DocumentType);
        UINT ac = 0;
        CHECK(IXmlReader_GetAttributeCount(r, &ac) == S_OK && ac == 2);
        CHECK(IXmlReader_MoveToFirstAttribute(r) == S_OK);
        CHECK(IXmlReader_GetLocalName(r, &loc, NULL) == S_OK && !wcscmp(loc, L"PUBLIC"));
        CHECK(IXmlReader_GetValue(r, &val, NULL) == S_OK && !wcscmp(val, L"pub1"));
        CHECK(IXmlReader_MoveToNextAttribute(r) == S_OK);
        CHECK(IXmlReader_GetLocalName(r, &loc, NULL) == S_OK && !wcscmp(loc, L"SYSTEM"));
        CHECK(IXmlReader_GetValue(r, &val, NULL) == S_OK && !wcscmp(val, L"http://x.test/a?b=1&c=2"));
        IStream_Release(s2);

        /* Invalid text / xml decl errors */
        static const char bad_cdata[] = "<a>text ]]> more</a>";
        IStream *s3 = stream_from_bytes(bad_cdata, (ULONG)strlen(bad_cdata));
        CHECK(IXmlReader_SetInput(r, (IUnknown *)s3) == S_OK);
        CHECK(IXmlReader_Read(r, &nt) == S_OK);
        CHECK(IXmlReader_Read(r, &nt) == (HRESULT)0xC00CEE4D); /* WC_E_CDSECTEND */
        IStream_Release(s3);

        static const char bad_decl[] = "<?xml version=\"1.0\"encoding=\"UTF-8\"?><a/>";
        IStream *s4 = stream_from_bytes(bad_decl, (ULONG)strlen(bad_decl));
        CHECK(IXmlReader_SetInput(r, (IUnknown *)s4) == S_OK);
        CHECK(IXmlReader_Read(r, &nt) == (HRESULT)0xC00CEE40); /* WC_E_XMLDECL */
        IStream_Release(s4);

        IXmlReader_Release(r);
    }

    /* Writer: output QI pointer inequality, WriteName/EntityRef/NmToken arg validation, Indent across Flush */
    IXmlWriter *w = NULL;
    CHECK(fn_writer(&IID_IXmlWriter, (void **)&w, NULL) == S_OK && w);
    if (w) {
        CHECK(IXmlWriter_WriteName(w, L"") == E_INVALIDARG);
        CHECK(IXmlWriter_WriteName(w, NULL) == E_INVALIDARG);
        CHECK(IXmlWriter_WriteEntityRef(w, L"") == E_INVALIDARG);
        CHECK(IXmlWriter_WriteNmToken(w, L"") == E_INVALIDARG);
        CHECK(IXmlWriter_WriteQualifiedName(w, L"", L"u") == E_INVALIDARG);

        IStream *out = stream_from_bytes("", 0);
        IXmlWriterOutput *wo = NULL;
        CHECK(fn_wout((IUnknown *)out, NULL, L"UTF-8", &wo) == S_OK && wo);
        IUnknown *wo_qi = NULL;
        CHECK(IUnknown_QueryInterface(wo, &kIID_IXmlWriterOutput, (void **)&wo_qi) == S_OK);
        CHECK(wo_qi != NULL && wo_qi != (IUnknown *)wo);
        IUnknown_Release(wo_qi);
        CHECK(IXmlWriter_SetOutput(w, (IUnknown *)wo) == S_OK);
        CHECK(IXmlWriter_SetProperty(w, XmlWriterProperty_Indent, TRUE) == S_OK);
        CHECK(IXmlWriter_WriteStartElement(w, NULL, L"a", NULL) == S_OK);
        CHECK(IXmlWriter_WriteStartElement(w, NULL, L"b", NULL) == S_OK);
        CHECK(IXmlWriter_WriteString(w, L"text") == S_OK);
        CHECK(IXmlWriter_WriteFullEndElement(w) == S_OK);
        CHECK(IXmlWriter_Flush(w) == S_OK);
        CHECK(IXmlWriter_WriteFullEndElement(w) == S_OK);
        CHECK(IXmlWriter_Flush(w) == S_OK);

        HGLOBAL hg = NULL;
        CHECK(GetHGlobalFromStream(out, &hg) == S_OK && hg);
        STATSTG stg;
        memset(&stg, 0, sizeof(stg));
        CHECK(IStream_Stat(out, &stg, STATFLAG_NONAME) == S_OK);
        const char *got = (const char *)GlobalLock(hg);
        static const char exp[] = "<a>\r\n  <b>text</b>\r\n</a>";
        CHECK(stg.cbSize.QuadPart == strlen(exp) && got && !memcmp(got, exp, strlen(exp)));
        if (got) GlobalUnlock(hg);

        IUnknown_Release(wo);
        IStream_Release(out);
        IXmlWriter_Release(w);
    }
    FreeLibrary(hm);
}

static void test_msxml_enum_and_dom60(void)
{
    /* i386 stack-smash regression: IEnumVARIANT::Next(4, v[3], &got) with 2 remaining items */
    IXMLDOMDocument *doc3 = NULL;
    CHECK(CoCreateInstance(&kCLSID_DOMDocument30, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument, (void **)&doc3) == S_OK);
    if (doc3) {
        BSTR xml = SysAllocString(L"<r><a/><b/><c/><d/></r>");
        VARIANT_BOOL ok = VARIANT_FALSE;
        CHECK(IXMLDOMDocument_loadXML(doc3, xml, &ok) == S_OK && ok == VARIANT_TRUE);
        SysFreeString(xml);

        BSTR q = SysAllocString(L"r/*");
        IXMLDOMNodeList *list = NULL;
        CHECK(IXMLDOMDocument_selectNodes(doc3, q, &list) == S_OK && list);
        SysFreeString(q);
        if (list) {
            IEnumVARIANT *en = NULL;
            CHECK(IXMLDOMNodeList__newEnum(list, (IUnknown **)&en) == S_OK && en);
            if (en) {
                CHECK(IEnumVARIANT_Next(en, 1, NULL, NULL) == E_INVALIDARG);
                struct {
                    VARIANT v[3];
                    DWORD canary[4];
                } guard;
                ULONG got = 0;
                memset(&guard, 0, sizeof(guard));
                guard.canary[0] = 0xCAFEBABEu;
                guard.canary[1] = 0xDEADBEEFu;
                guard.canary[2] = 0x12345678u;
                guard.canary[3] = 0x87654321u;
                CHECK(IEnumVARIANT_Skip(en, 2) == S_OK);
                V_VT(&guard.v[2]) = VT_NULL;
                CHECK(IEnumVARIANT_Next(en, 4, guard.v, &got) == S_FALSE);
                CHECK(got == 2);
                CHECK(V_VT(&guard.v[0]) == VT_DISPATCH && V_VT(&guard.v[1]) == VT_DISPATCH);
                CHECK(V_VT(&guard.v[2]) == VT_EMPTY);
                CHECK(guard.canary[0] == 0xCAFEBABEu && guard.canary[1] == 0xDEADBEEFu &&
                      guard.canary[2] == 0x12345678u && guard.canary[3] == 0x87654321u);
                VariantClear(&guard.v[0]);
                VariantClear(&guard.v[1]);
                IEnumVARIANT_Release(en);
            }
            IXMLDOMNodeList_Release(list);
        }
        IXMLDOMDocument_Release(doc3);
    }

    /* DOMDocument60: IStream QI, xmlns namespace/prefix, NormalizeAttributeValues, MaxElementDepth, validateNode */
    IXMLDOMDocument3 *doc6 = NULL;
    CHECK(CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument3, (void **)&doc6) == S_OK);
    if (doc6) {
        IStream *stm = NULL;
        ISequentialStream *sstm = NULL;
        CHECK(IXMLDOMDocument3_QueryInterface(doc6, &IID_IStream, (void **)&stm) == S_OK && stm);
        if (stm) IStream_Release(stm);
        CHECK(IXMLDOMDocument3_QueryInterface(doc6, &IID_ISequentialStream, (void **)&sstm) == E_NOINTERFACE);

        /* createNode(NODE_ATTRIBUTE, "xmlns", ...) */
        VARIANT vt; VariantInit(&vt); V_VT(&vt) = VT_I4; V_I4(&vt) = NODE_ATTRIBUTE;
        BSTR bn = SysAllocString(L"xmlns"), bu = SysAllocString(L"http://www.w3.org/2000/xmlns/");
        IXMLDOMNode *attr = NULL;
        CHECK(IXMLDOMDocument3_createNode(doc6, vt, bn, bu, &attr) == S_OK && attr);
        SysFreeString(bn); SysFreeString(bu);
        if (attr) {
            BSTR s = (BSTR)(uintptr_t)0x1;
            CHECK(IXMLDOMNode_get_prefix(attr, &s) == S_FALSE && s == NULL);
            CHECK(IXMLDOMNode_get_baseName(attr, &s) == S_OK && s && !wcscmp(s, L"xmlns"));
            SysFreeString(s);
            CHECK(IXMLDOMNode_get_namespaceURI(attr, &s) == S_OK && s && !wcscmp(s, L"http://www.w3.org/2000/xmlns/"));
            SysFreeString(s);
            IXMLDOMNode_Release(attr);
        }

        /* NormalizeAttributeValues */
        BSTR axml = SysAllocString(L"<a attr=\"v\r\na\tl\r\" />");
        VARIANT_BOOL ok = VARIANT_FALSE;
        CHECK(IXMLDOMDocument3_loadXML(doc6, axml, &ok) == S_OK && ok == VARIANT_TRUE);
        SysFreeString(axml);
        IXMLDOMElement *el = NULL;
        CHECK(IXMLDOMDocument3_get_documentElement(doc6, &el) == S_OK && el);
        if (el) {
            BSTR an = SysAllocString(L"attr");
            VARIANT av; VariantInit(&av);
            CHECK(IXMLDOMElement_getAttribute(el, an, &av) == S_OK && V_VT(&av) == VT_BSTR && !wcscmp(V_BSTR(&av), L"v\na\tl\n"));
            VariantClear(&av);
            BSTR pn = SysAllocString(L"NormalizeAttributeValues");
            VARIANT pv; VariantInit(&pv); V_VT(&pv) = VT_BOOL; V_BOOL(&pv) = VARIANT_TRUE;
            CHECK(IXMLDOMDocument3_setProperty(doc6, pn, pv) == S_OK);
            CHECK(IXMLDOMElement_getAttribute(el, an, &av) == S_OK && V_VT(&av) == VT_BSTR && !wcscmp(V_BSTR(&av), L"v a l "));
            VariantClear(&av);
            SysFreeString(pn); SysFreeString(an);
            IXMLDOMElement_Release(el);
        }

        /* MaxElementDepth case-sensitivity + E_INVALIDARG + 0xc00ce586 */
        BSTR pbad = SysAllocString(L"maxElementDepth"), pgood = SysAllocString(L"MaxElementDepth");
        VARIANT dv; VariantInit(&dv);
        CHECK(IXMLDOMDocument3_getProperty(doc6, pbad, &dv) == E_FAIL);
        V_VT(&dv) = VT_I4; V_I4(&dv) = -1;
        CHECK(IXMLDOMDocument3_setProperty(doc6, pgood, dv) == E_INVALIDARG);
        V_I4(&dv) = 1;
        CHECK(IXMLDOMDocument3_setProperty(doc6, pgood, dv) == S_OK);
        BSTR deep = SysAllocString(L"<a><b/></a>");
        CHECK(IXMLDOMDocument3_loadXML(doc6, deep, &ok) == S_FALSE);
        SysFreeString(deep);
        IXMLDOMParseError *pe = NULL;
        LONG ec = 0;
        CHECK(IXMLDOMDocument3_get_parseError(doc6, &pe) == S_OK && pe);
        if (pe) {
            CHECK(IXMLDOMParseError_get_errorCode(pe, &ec) == S_OK && ec == (LONG)0xC00CE586);
            IXMLDOMParseError_Release(pe);
        }
        SysFreeString(pbad); SysFreeString(pgood);

        /* validateNode NULL checks + doc node 0xc00ce208 */
        IXMLDOMParseError *ve = (IXMLDOMParseError *)(uintptr_t)0x1;
        CHECK(IXMLDOMDocument3_validateNode(doc6, NULL, NULL) == E_INVALIDARG);
        CHECK(IXMLDOMDocument3_validateNode(doc6, (IXMLDOMNode *)doc6, NULL) == E_INVALIDARG);
        CHECK(IXMLDOMDocument3_validateNode(doc6, NULL, &ve) == E_INVALIDARG && ve == (IXMLDOMParseError *)(uintptr_t)0x1);
        ve = NULL;
        CHECK(IXMLDOMDocument3_validateNode(doc6, (IXMLDOMNode *)doc6, &ve) == S_FALSE && ve != NULL);
        if (ve) {
            CHECK(IXMLDOMParseError_get_errorCode(ve, &ec) == S_OK && ec == (LONG)0xC00CE208);
            IXMLDOMParseError_Release(ve);
        }
        IXMLDOMDocument3_Release(doc6);
    }
}

static void test_msxml6_http_and_sax(void)
{
    /* XMLHTTP60 vs XMLHTTP30 state error codes */
    IXMLHTTPRequest *xhr6 = NULL, *xhr3 = NULL;
    CHECK(CoCreateInstance(&CLSID_XMLHTTP60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPRequest, (void **)&xhr6) == S_OK && xhr6);
    if (xhr6) {
        VARIANT v; VariantInit(&v);
        LONG st = 99; BSTR txt = NULL;
        CHECK(IXMLHTTPRequest_get_responseBody(xhr6, &v) == (HRESULT)0xc00c023f);
        CHECK(IXMLHTTPRequest_get_responseStream(xhr6, &v) == (HRESULT)0xc00c023f);
        CHECK(IXMLHTTPRequest_get_status(xhr6, &st) == (HRESULT)0xc00c023f);
        CHECK(IXMLHTTPRequest_get_statusText(xhr6, &txt) == (HRESULT)0xc00c023f);
        CHECK(IXMLHTTPRequest_send(xhr6, v) == (HRESULT)0xc00c023e);
        BSTR h = SysAllocString(L"X-Test"), hv = SysAllocString(L"1");
        CHECK(IXMLHTTPRequest_setRequestHeader(xhr6, h, hv) == (HRESULT)0xc00c023e);
        SysFreeString(h); SysFreeString(hv);
        IXMLHTTPRequest_Release(xhr6);
    }
    CHECK(CoCreateInstance(&kCLSID_XMLHTTP30, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPRequest, (void **)&xhr3) == S_OK && xhr3);
    if (xhr3) {
        VARIANT v; VariantInit(&v);
        CHECK(IXMLHTTPRequest_get_responseBody(xhr3, &v) == E_PENDING);
        CHECK(IXMLHTTPRequest_send(xhr3, v) == E_FAIL);
        IXMLHTTPRequest_Release(xhr3);
    }

    /* MXXMLWriter60 vs MXXMLWriter30 NULL qname handling */
    IMXWriter *w6 = NULL, *w3 = NULL;
    CHECK(CoCreateInstance(&CLSID_MXXMLWriter60, NULL, CLSCTX_INPROC_SERVER, &IID_IMXWriter, (void **)&w6) == S_OK && w6);
    if (w6) {
        ISAXContentHandler *ch = NULL;
        CHECK(IMXWriter_QueryInterface(w6, &IID_ISAXContentHandler, (void **)&ch) == S_OK && ch);
        CHECK(IMXWriter_put_omitXMLDeclaration(w6, VARIANT_TRUE) == S_OK);
        CHECK(ISAXContentHandler_startDocument(ch) == S_OK);
        CHECK(ISAXContentHandler_startElement(ch, NULL, 0, NULL, 0, NULL, 0, NULL) == S_OK);
        VARIANT out; VariantInit(&out);
        CHECK(IMXWriter_get_output(w6, &out) == S_OK && V_VT(&out) == VT_BSTR && !wcscmp(V_BSTR(&out), L"<>"));
        VariantClear(&out);
        CHECK(ISAXContentHandler_endElement(ch, NULL, 0, NULL, 0, NULL, 0) == S_OK);
        CHECK(IMXWriter_get_output(w6, &out) == S_OK && V_VT(&out) == VT_BSTR && !wcscmp(V_BSTR(&out), L"<></>"));   /* get_output does not empty the buffer (Windows 11, wave_917:352) */
        VariantClear(&out);
        ISAXContentHandler_Release(ch);
        IMXWriter_Release(w6);
    }
    CHECK(CoCreateInstance(&kCLSID_MXXMLWriter30, NULL, CLSCTX_INPROC_SERVER, &IID_IMXWriter, (void **)&w3) == S_OK && w3);
    if (w3) {
        ISAXContentHandler *ch = NULL;
        CHECK(IMXWriter_QueryInterface(w3, &IID_ISAXContentHandler, (void **)&ch) == S_OK && ch);
        CHECK(ISAXContentHandler_startElement(ch, NULL, 0, NULL, 0, NULL, 0, NULL) == E_INVALIDARG);
        ISAXContentHandler_Release(ch);
        IMXWriter_Release(w3);
    }
}

int main(void)
{
    CHECK(CoInitialize(NULL) == S_OK);
    test_xmllite_matrix_and_api();
    test_msxml_enum_and_dom60();
    test_msxml6_http_and_sax();
    CoUninitialize();
    if (fails) {
        printf("WAVE_917 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_917 OK\n");
    return 0;
}
