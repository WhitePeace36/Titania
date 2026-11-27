/* msxml6 DOM through the SDK's C interfaces (vtable order is checked by every call). */
#define COBJMACROS
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <initguid.h>
#include <msxml6.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
static int beq(BSTR b, const WCHAR *w) { int r = b && !wcscmp(b, w); if (!r) printf("  got '%ls', want '%ls'\n", b ? b : L"(null)", w); return r; }

int main(void)
{
    CoInitialize(NULL);
    CLSID cls;
    CHECK(CLSIDFromProgID(L"Msxml2.DOMDocument.6.0", &cls) == S_OK && IsEqualCLSID(&cls, &CLSID_DOMDocument60));
    IXMLDOMDocument2 *doc = NULL;
    CHECK(CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&doc) == S_OK && doc);
    if (!doc) { printf("MSXML FAIL\n"); return 1; }

    VARIANT_BOOL ok = VARIANT_FALSE;
    BSTR src = SysAllocString(L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n"
        L"<config xmlns:g=\"urn:game\" version=\"3\">\n  <g:video width=\"1920\" height=\"1080\"/>\n  <name>  Titania  </name>\n"
        L"  <blob xmlns:dt=\"urn:schemas-microsoft-com:datatypes\" dt:dt=\"bin.base64\">aGVsbG8=</blob>\n</config>");
    CHECK(IXMLDOMDocument2_loadXML(doc, src, &ok) == S_OK && ok == VARIANT_TRUE);
    SysFreeString(src);

    IXMLDOMElement *root = NULL; BSTR s = NULL; VARIANT v;
    CHECK(IXMLDOMDocument2_get_documentElement(doc, &root) == S_OK && root);
    CHECK(IXMLDOMElement_get_tagName(root, &s) == S_OK && beq(s, L"config")); SysFreeString(s);
    BSTR an = SysAllocString(L"version");
    CHECK(IXMLDOMElement_getAttribute(root, an, &v) == S_OK && v.vt == VT_BSTR && beq(v.bstrVal, L"3")); VariantClear(&v);
    SysFreeString(an); an = SysAllocString(L"missing");
    CHECK(IXMLDOMElement_getAttribute(root, an, &v) == S_FALSE && v.vt == VT_NULL); SysFreeString(an);

    /* whitespace-only text is dropped by default (preserveWhiteSpace = false) */
    IXMLDOMNodeList *kids = NULL; LONG n = 0;
    CHECK(IXMLDOMElement_get_childNodes(root, &kids) == S_OK && IXMLDOMNodeList_get_length(kids, &n) == S_OK && n == 3);
    IXMLDOMNode *k0 = NULL, *k0again = NULL;
    CHECK(IXMLDOMNodeList_get_item(kids, 0, &k0) == S_OK && IXMLDOMNodeList_get_item(kids, 0, &k0again) == S_OK && k0 == k0again);   /* one object per node */
    CHECK(IXMLDOMNode_get_nodeName(k0, &s) == S_OK && beq(s, L"g:video")); SysFreeString(s);
    CHECK(IXMLDOMNode_get_baseName(k0, &s) == S_OK && beq(s, L"video")); SysFreeString(s);
    CHECK(IXMLDOMNode_get_namespaceURI(k0, &s) == S_OK && beq(s, L"urn:game")); SysFreeString(s);
    IXMLDOMNode_Release(k0again); IXMLDOMNode_Release(k0); IXMLDOMNodeList_Release(kids);

    /* XPath with SelectionNamespaces */
    VARIANT ns; VariantInit(&ns); ns.vt = VT_BSTR; ns.bstrVal = SysAllocString(L"xmlns:x='urn:game'");
    BSTR prop = SysAllocString(L"SelectionNamespaces");
    CHECK(IXMLDOMDocument2_setProperty(doc, prop, ns) == S_OK); VariantClear(&ns); SysFreeString(prop);
    IXMLDOMNode *video = NULL; BSTR q = SysAllocString(L"/config/x:video/@width");
    CHECK(IXMLDOMDocument2_selectSingleNode(doc, q, &video) == S_OK && video); SysFreeString(q);
    if (video) { CHECK(IXMLDOMNode_get_text(video, &s) == S_OK && beq(s, L"1920")); SysFreeString(s); IXMLDOMNode_Release(video); }
    IXMLDOMNodeList *all = NULL; q = SysAllocString(L"//*");
    CHECK(IXMLDOMDocument2_selectNodes(doc, q, &all) == S_OK && IXMLDOMNodeList_get_length(all, &n) == S_OK && n == 4); SysFreeString(q);
    IXMLDOMNode *it; int walked = 0;
    while (IXMLDOMNodeList_nextNode(all, &it) == S_OK) { walked++; IXMLDOMNode_Release(it); }
    CHECK(walked == 4); IXMLDOMNodeList_Release(all);
    IXMLDOMNode *name = NULL; q = SysAllocString(L"config/name");
    CHECK(IXMLDOMDocument2_selectSingleNode(doc, q, &name) == S_OK && name); SysFreeString(q);
    if (name) { CHECK(IXMLDOMNode_get_text(name, &s) == S_OK && beq(s, L"Titania")); SysFreeString(s); IXMLDOMNode_Release(name); }   /* element text is trimmed */

    /* typed values: bin.base64 */
    IXMLDOMNode *blob = NULL; q = SysAllocString(L"config/blob");
    CHECK(IXMLDOMDocument2_selectSingleNode(doc, q, &blob) == S_OK && blob); SysFreeString(q);
    if (blob) {
        CHECK(IXMLDOMNode_get_dataType(blob, &v) == S_OK && v.vt == VT_BSTR && beq(v.bstrVal, L"bin.base64")); VariantClear(&v);
        CHECK(IXMLDOMNode_get_nodeTypedValue(blob, &v) == S_OK && v.vt == (VT_ARRAY | VT_UI1) && v.parray->rgsabound[0].cElements == 5 && !memcmp(v.parray->pvData, "hello", 5));
        VariantClear(&v);
        SAFEARRAY *sa = SafeArrayCreateVector(VT_UI1, 0, 3); memcpy(sa->pvData, "abc", 3);
        VariantInit(&v); v.vt = VT_ARRAY | VT_UI1; v.parray = sa;
        CHECK(IXMLDOMNode_put_nodeTypedValue(blob, v) == S_OK); VariantClear(&v);
        CHECK(IXMLDOMNode_get_text(blob, &s) == S_OK && beq(s, L"YWJj")); SysFreeString(s);
        IXMLDOMNode_Release(blob);
    }

    /* building: createElement, setAttribute, text nodes, appendChild, insertBefore, removeChild */
    IXMLDOMElement *item = NULL; BSTR tag = SysAllocString(L"item");
    CHECK(IXMLDOMDocument2_createElement(doc, tag, &item) == S_OK && item); SysFreeString(tag);
    VARIANT av; VariantInit(&av); av.vt = VT_I4; av.lVal = 42; an = SysAllocString(L"id");
    CHECK(IXMLDOMElement_setAttribute(item, an, av) == S_OK); SysFreeString(an);
    IXMLDOMText *t1 = NULL, *t2 = NULL; BSTR a1 = SysAllocString(L"a<b"), a2 = SysAllocString(L"&c");
    CHECK(IXMLDOMDocument2_createTextNode(doc, a1, &t1) == S_OK && IXMLDOMDocument2_createTextNode(doc, a2, &t2) == S_OK);
    IXMLDOMNode *out = NULL;
    CHECK(IXMLDOMElement_appendChild(item, (IXMLDOMNode *)t1, &out) == S_OK && out); if (out) IXMLDOMNode_Release(out);
    CHECK(IXMLDOMElement_appendChild(item, (IXMLDOMNode *)t2, NULL) == S_OK);
    /* adjacent text nodes stay separate objects (no merging under live wrappers) */
    CHECK(IXMLDOMText_get_data(t2, &s) == S_OK && beq(s, L"&c")); SysFreeString(s);
    CHECK(IXMLDOMElement_get_xml(item, &s) == S_OK && beq(s, L"<item id=\"42\">a&lt;b&amp;c</item>")); SysFreeString(s);
    CHECK(IXMLDOMElement_appendChild(root, (IXMLDOMNode *)item, NULL) == S_OK);
    VARIANT ref; VariantInit(&ref); ref.vt = VT_UNKNOWN; ref.punkVal = (IUnknown *)t1;
    IXMLDOMComment *cm = NULL; BSTR ct = SysAllocString(L"note");
    CHECK(IXMLDOMDocument2_createComment(doc, ct, &cm) == S_OK && IXMLDOMElement_insertBefore(item, (IXMLDOMNode *)cm, ref, NULL) == S_OK); SysFreeString(ct);
    CHECK(IXMLDOMElement_removeChild(item, (IXMLDOMNode *)t2, NULL) == S_OK);
    CHECK(IXMLDOMElement_get_xml(item, &s) == S_OK && beq(s, L"<item id=\"42\"><!--note-->a&lt;b</item>")); SysFreeString(s);
    IXMLDOMNode *par = NULL;
    CHECK(IXMLDOMText_get_parentNode(t2, &par) == S_FALSE && par == NULL);   /* detached */
    IXMLDOMComment_Release(cm); IXMLDOMText_Release(t1); IXMLDOMText_Release(t2); IXMLDOMElement_Release(item);
    SysFreeString(a1); SysFreeString(a2);

    /* save -> load round trip through a file */
    VARIANT path; VariantInit(&path); path.vt = VT_BSTR; path.bstrVal = SysAllocString(L"msxml_test.xml");
    CHECK(IXMLDOMDocument2_save(doc, path) == S_OK);
    IXMLDOMDocument2 *doc2 = NULL;
    CHECK(CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&doc2) == S_OK);
    CHECK(IXMLDOMDocument2_put_async(doc2, VARIANT_FALSE) == S_OK && IXMLDOMDocument2_load(doc2, path, &ok) == S_OK && ok == VARIANT_TRUE);
    IXMLDOMNodeList *items = NULL; tag = SysAllocString(L"item");
    CHECK(IXMLDOMDocument2_getElementsByTagName(doc2, tag, &items) == S_OK && IXMLDOMNodeList_get_length(items, &n) == S_OK && n == 1); SysFreeString(tag);
    IXMLDOMNodeList_Release(items); IXMLDOMDocument2_Release(doc2);
    VariantClear(&path); DeleteFileA("msxml_test.xml");

    /* parse errors */
    BSTR bad = SysAllocString(L"<a><b></a>");
    CHECK(IXMLDOMDocument2_loadXML(doc, bad, &ok) == S_FALSE && ok == VARIANT_FALSE); SysFreeString(bad);
    IXMLDOMParseError *pe = NULL; LONG code = 0, line = 0;
    CHECK(IXMLDOMDocument2_get_parseError(doc, &pe) == S_OK && IXMLDOMParseError_get_errorCode(pe, &code) == S_OK && code != 0);
    CHECK(IXMLDOMParseError_get_reason(pe, &s) == S_OK && s && SysStringLen(s) > 0); SysFreeString(s);
    CHECK(IXMLDOMParseError_get_line(pe, &line) == S_OK && line == 1);
    IXMLDOMParseError_Release(pe);
    IXMLDOMElement *none = NULL;
    CHECK(IXMLDOMDocument2_get_documentElement(doc, &none) == S_FALSE && none == NULL);   /* a failed load leaves an empty document */

    IXMLDOMElement_Release(root);
    IXMLDOMDocument2_Release(doc);
    CoUninitialize();
    if (!fails) printf("MSXML OK\n");
    return fails;
}
