/* Wave 1086: Wine conformance burn-down for ole32 (propvariant, moniker), xmllite (writer) and msxml3 (domdoc).
 * Every expectation is what Wine's conformance tests (run on Windows 10/11) check:
 *   - PropVariantCopy of a VT_ARRAY clears the whole 8-byte value before it copies the array (i386: the high dword).
 *   - An item moniker with a moniker to its left asks that moniker whether it is running first: a composite of two
 *     item monikers that is not in the ROT is S_FALSE, not the left item's BindToObject error.
 *   - IXmlWriter::WriteAttributeString with a NULL local name is E_INVALIDARG before the prefix's characters.
 *   - MSXML 3: create* with a NULL/empty name fail without touching the out pointer; insertBefore/replaceChild/
 *     removeChild/appendChild NULL it on failure; substringData/insertData edge cases; a text node's text is trimmed
 *     unless white space is preserved; get_baseName of unnamed nodes is S_FALSE/NULL; getAttribute/getAttributeNode
 *     name checks; hasChildNodes/get_readyState/getElementsByTagName/removeNamedItem argument checks;
 *     the <?xml?> PI cannot change; PI data cannot hold "?>" and gets its line ends normalized; put_dataType checks
 *     the type name (case-insensitive).
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <propidl.h>
#include <shlwapi.h>
#include <xmllite.h>
#include <msxml2.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static const GUID clsid_dom30 = { 0xf5078f32, 0xc551, 0x11d3, { 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21 } };
static const GUID iid_dom = { 0x2933bf81, 0x7b36, 0x11d2, { 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60 } };
static const GUID iid_xml_writer = { 0x7279fc88, 0x709d, 0x4095, { 0xb6, 0x3d, 0x69, 0xfe, 0x4b, 0x0d, 0x90, 0x30 } };
#define WC_E_NAMECHARACTER_ ((HRESULT)0xC00CEE2C)
#define BAD ((void *)(ULONG_PTR)0xdeadbeef)

static void test_propvariant(void)
{
    PROPVARIANT src, dst;
    memset(&src, 0x55, sizeof src);
    src.vt = VT_ARRAY | VT_I4;
    src.parray = NULL;
    memset(&dst, 0x77, sizeof dst);
    CHECK(PropVariantCopy(&dst, &src) == S_OK, "PropVariantCopy(NULL array)");
    CHECK(dst.vt == (VT_ARRAY | VT_I4) && dst.uhVal.QuadPart == 0, "NULL array copy: %#lx/%#lx", dst.uhVal.LowPart, dst.uhVal.HighPart);

    SAFEARRAY *sa = SafeArrayCreateVector(VT_I4, 0, 3);
    CHECK(sa != NULL, "SafeArrayCreateVector");
    if (!sa) return;
    memset(&src, 0x55, sizeof src);
    src.vt = VT_ARRAY | VT_I4;
    src.parray = sa;
    memset(&dst, 0x77, sizeof dst);
    CHECK(PropVariantCopy(&dst, &src) == S_OK && dst.parray && dst.parray != sa, "PropVariantCopy(array)");
    if (sizeof(void *) == 4) CHECK(dst.uhVal.HighPart == 0, "array copy high dword %#lx", dst.uhVal.HighPart);
    CHECK(PropVariantClear(&dst) == S_OK && dst.vt == VT_EMPTY, "PropVariantClear(copy)");
    SafeArrayDestroy(sa);
}

static void test_moniker(void)
{
    IMoniker *m1 = NULL, *m2 = NULL, *comp = NULL;
    IBindCtx *bc = NULL;
    CHECK(CreateItemMoniker(L"!", L"Test", &m1) == S_OK && CreateItemMoniker(L"#", L"Wine", &m2) == S_OK, "items");
    CHECK(CreateBindCtx(0, &bc) == S_OK, "CreateBindCtx");
    if (m1 && m2) CHECK(CreateGenericComposite(m1, m2, &comp) == S_OK, "composite");
    if (comp && bc) {
        CHECK(IMoniker_IsRunning(comp, NULL, NULL, NULL) == E_INVALIDARG, "composite IsRunning(no bind context)");
        CHECK(IMoniker_IsRunning(comp, bc, NULL, NULL) == S_FALSE, "composite not running");
        CHECK(IMoniker_IsRunning(comp, bc, NULL, comp) == S_OK, "composite newly running");
        CHECK(IMoniker_IsRunning(comp, bc, m1, comp) == S_FALSE, "composite with left");
        CHECK(IMoniker_IsRunning(comp, NULL, m1, comp) == E_INVALIDARG, "composite with left, no bind context");
        CHECK(IMoniker_IsRunning(m2, bc, m1, NULL) == S_FALSE, "item whose container is not running");
    }
    if (comp) IMoniker_Release(comp);
    if (m1) IMoniker_Release(m1);
    if (m2) IMoniker_Release(m2);
    if (bc) IBindCtx_Release(bc);
}

static void test_xmllite(void)
{
    IXmlWriter *w = NULL;
    IStream *out = SHCreateMemStream(NULL, 0);
    CHECK(CreateXmlWriter(&iid_xml_writer, (void **)&w, NULL) == S_OK && w && out, "writer");
    if (w && out && IXmlWriter_SetOutput(w, (IUnknown *)out) == S_OK) {
        CHECK(IXmlWriter_WriteStartElement(w, NULL, L"e", NULL) == S_OK, "start element");
        CHECK(IXmlWriter_WriteAttributeString(w, L"pre:fix", NULL, L"uri", L"b") == E_INVALIDARG, "bad prefix, NULL local name");
        CHECK(IXmlWriter_WriteAttributeString(w, L"pre:fix", L"local", L"uri", L"b") == WC_E_NAMECHARACTER_, "bad prefix");
    }
    if (w) IXmlWriter_Release(w);
    if (out) IStream_Release(out);
}

static BSTR B(const WCHAR *s) { return SysAllocString(s); }   /* leaked on purpose: a test process */

static void test_dom_create(IXMLDOMDocument *doc)
{
    IXMLDOMElement *e = BAD;
    IXMLDOMAttribute *a = BAD;
    IXMLDOMNode *n = BAD;
    IXMLDOMEntityReference *r = BAD;
    VARIANT t;
    CHECK(IXMLDOMDocument_createElement(doc, NULL, &e) == E_INVALIDARG && e == BAD, "createElement(NULL)");
    CHECK(IXMLDOMDocument_createElement(doc, B(L""), &e) == E_FAIL && e == BAD, "createElement(\"\")");
    CHECK(IXMLDOMDocument_createAttribute(doc, NULL, &a) == E_INVALIDARG && a == BAD, "createAttribute(NULL)");
    CHECK(IXMLDOMDocument_createAttribute(doc, B(L""), &a) == E_FAIL && a == BAD, "createAttribute(\"\")");
    CHECK(IXMLDOMDocument_createAttribute(doc, B(L"x"), NULL) == E_INVALIDARG, "createAttribute(NULL out)");
    CHECK(IXMLDOMDocument_createEntityReference(doc, NULL, &r) == E_FAIL, "createEntityReference(NULL)");
    CHECK(IXMLDOMDocument_createEntityReference(doc, B(L""), &r) == E_FAIL, "createEntityReference(\"\")");
    CHECK(IXMLDOMDocument_createEntityReference(doc, B(L"ent"), NULL) == E_INVALIDARG, "createEntityReference(NULL out)");
    r = NULL;
    CHECK(IXMLDOMDocument_createEntityReference(doc, B(L"ent"), &r) == S_OK && r, "createEntityReference(ent)");
    if (r) {
        BSTR s = NULL;
        CHECK(IXMLDOMEntityReference_get_baseName(r, &s) == S_OK && s && !wcscmp(s, L"ent"), "entityref get_baseName");
        SysFreeString(s);
        IXMLDOMEntityReference_Release(r);
    }
    static const DOMNodeType named[] = { NODE_ELEMENT, NODE_ATTRIBUTE, NODE_ENTITY_REFERENCE, NODE_PROCESSING_INSTRUCTION };
    BSTR first_nul = B(L"str1");
    first_nul[0] = 0;
    for (int i = 0; i < 4; i++) {
        V_VT(&t) = VT_I4; V_I4(&t) = named[i];
        CHECK(IXMLDOMDocument_createNode(doc, t, NULL, NULL, NULL) == E_INVALIDARG, "createNode(%d, NULL, NULL out)", named[i]);
        CHECK(IXMLDOMDocument_createNode(doc, t, B(L""), NULL, NULL) == E_INVALIDARG, "createNode(%d, \"\", NULL out)", named[i]);
        n = BAD;
        CHECK(IXMLDOMDocument_createNode(doc, t, NULL, NULL, &n) == E_FAIL && n == BAD, "createNode(%d, NULL)", named[i]);
        CHECK(IXMLDOMDocument_createNode(doc, t, B(L""), NULL, &n) == E_FAIL && n == BAD, "createNode(%d, \"\")", named[i]);
        CHECK(IXMLDOMDocument_createNode(doc, t, first_nul, NULL, &n) == E_FAIL && n == BAD, "createNode(%d, \"\\0..\")", named[i]);
        CHECK(IXMLDOMDocument_createNode(doc, t, B(L"name"), NULL, &n) == S_OK && n && n != BAD, "createNode(%d, name)", named[i]);
        if (n && n != BAD) IXMLDOMNode_Release(n);
    }
    V_VT(&t) = VT_I4; V_I4(&t) = NODE_TEXT;
    n = NULL;
    CHECK(IXMLDOMDocument_createNode(doc, t, NULL, NULL, &n) == S_OK && n, "createNode(text, NULL)");
    if (n) IXMLDOMNode_Release(n);
}

static void test_dom_children(IXMLDOMDocument *doc, IXMLDOMElement *root)
{
    IXMLDOMElement *other = NULL, *child = NULL;
    IXMLDOMAttribute *attr = NULL;
    IXMLDOMNode *out = BAD;
    VARIANT ref;
    CHECK(IXMLDOMDocument_createElement(doc, B(L"other"), &other) == S_OK && other, "createElement(other)");
    CHECK(IXMLDOMDocument_createElement(doc, B(L"child"), &child) == S_OK && child, "createElement(child)");
    CHECK(IXMLDOMDocument_createAttribute(doc, B(L"at"), &attr) == S_OK && attr, "createAttribute(at)");
    if (!other || !child || !attr) return;
    CHECK(IXMLDOMElement_removeChild(root, (IXMLDOMNode *)other, &out) == E_INVALIDARG && !out, "removeChild(not a child)");
    out = BAD;
    CHECK(IXMLDOMElement_replaceChild(root, (IXMLDOMNode *)child, (IXMLDOMNode *)other, &out) == E_INVALIDARG && !out,
          "replaceChild(old not a child)");
    out = BAD;
    CHECK(IXMLDOMElement_appendChild(root, (IXMLDOMNode *)attr, &out) == E_FAIL && !out, "appendChild(attribute)");
    out = BAD;
    V_VT(&ref) = VT_NULL;
    CHECK(IXMLDOMDocument_insertBefore(doc, (IXMLDOMNode *)doc, ref, &out) == E_FAIL && !out, "insertBefore(doc, doc)");
    out = NULL;
    CHECK(IXMLDOMElement_appendChild(root, (IXMLDOMNode *)child, &out) == S_OK && out, "appendChild(child)");
    if (out) IXMLDOMNode_Release(out);
    out = NULL;
    CHECK(IXMLDOMElement_removeChild(root, (IXMLDOMNode *)child, &out) == S_OK && out, "removeChild(child)");
    if (out) IXMLDOMNode_Release(out);
    CHECK(IXMLDOMElement_hasChildNodes(root, NULL) == E_INVALIDARG, "hasChildNodes(NULL)");
    IXMLDOMElement_Release(other);
    IXMLDOMElement_Release(child);
    IXMLDOMAttribute_Release(attr);
}

static void test_dom_text(IXMLDOMDocument *doc)
{
    IXMLDOMText *t = NULL;
    BSTR s = BAD;
    CHECK(IXMLDOMDocument_createTextNode(doc, B(L" ab "), &t) == S_OK && t, "createTextNode");
    if (!t) return;
    CHECK(IXMLDOMText_substringData(t, -1, 4, &s) == E_INVALIDARG && !s, "substringData(-1)");
    s = BAD;
    CHECK(IXMLDOMText_substringData(t, 0, -1, &s) == E_INVALIDARG && !s, "substringData(count -1)");
    s = BAD;
    CHECK(IXMLDOMText_substringData(t, 30, 0, &s) == S_FALSE && !s, "substringData(past the end)");
    s = BAD;
    CHECK(IXMLDOMText_substringData(t, 2, 0, &s) == S_FALSE && !s, "substringData(count 0)");
    s = NULL;
    CHECK(IXMLDOMText_substringData(t, 1, 10, &s) == S_OK && s && !wcscmp(s, L"ab "), "substringData(1, 10)");
    SysFreeString(s);
    CHECK(IXMLDOMText_insertData(t, -1, NULL) == S_OK, "insertData(-1, NULL)");
    CHECK(IXMLDOMText_insertData(t, 1000, B(L"")) == S_OK, "insertData(1000, \"\")");
    s = NULL;
    CHECK(IXMLDOMText_get_text(t, &s) == S_OK && s && !wcscmp(s, L"ab"), "text trimmed: %ls", s ? s : L"(null)");
    SysFreeString(s);
    s = NULL;
    CHECK(IXMLDOMText_get_data(t, &s) == S_OK && s && !wcscmp(s, L" ab "), "data untrimmed");
    SysFreeString(s);
    s = BAD;
    CHECK(IXMLDOMText_get_baseName(t, &s) == S_FALSE && !s, "text get_baseName");
    IXMLDOMDocument_put_preserveWhiteSpace(doc, VARIANT_TRUE);
    s = NULL;
    CHECK(IXMLDOMText_get_text(t, &s) == S_OK && s && !wcscmp(s, L" ab "), "text preserved");
    SysFreeString(s);
    IXMLDOMDocument_put_preserveWhiteSpace(doc, VARIANT_FALSE);
    IXMLDOMText_Release(t);
}

static void test_dom_attributes(IXMLDOMDocument *doc, IXMLDOMElement *root)
{
    VARIANT v;
    IXMLDOMAttribute *a = BAD;
    IXMLDOMNamedNodeMap *map = NULL;
    IXMLDOMNode *n = BAD;
    BSTR s = BAD;
    V_VT(&v) = VT_I4; V_I4(&v) = 0x1234;
    CHECK(IXMLDOMElement_getAttribute(root, NULL, &v) == E_INVALIDARG, "getAttribute(NULL)");
    CHECK(IXMLDOMElement_getAttribute(root, B(L"c:\\Nonexistent.xml"), &v) == E_FAIL &&
          (V_VT(&v) == VT_NULL || V_VT(&v) == VT_EMPTY), "getAttribute(bad name)");
    CHECK(IXMLDOMElement_getAttribute(root, B(L"missing"), &v) == S_FALSE && V_VT(&v) == VT_NULL, "getAttribute(missing)");
    CHECK(IXMLDOMElement_getAttribute(root, B(L"id"), &v) == S_OK && V_VT(&v) == VT_BSTR, "getAttribute(id)");
    VariantClear(&v);
    CHECK(IXMLDOMElement_getAttributeNode(root, B(L"c:\\Nonexistent.xml"), NULL) == E_FAIL, "getAttributeNode(bad, NULL)");
    CHECK(IXMLDOMElement_getAttributeNode(root, B(L"c:\\Nonexistent.xml"), &a) == E_FAIL && !a, "getAttributeNode(bad)");
    CHECK(IXMLDOMElement_getAttributeNode(root, B(L"missing"), NULL) == S_FALSE, "getAttributeNode(missing, NULL)");
    a = NULL;
    CHECK(IXMLDOMElement_getAttributeNode(root, B(L"id"), &a) == S_OK && a, "getAttributeNode(id)");
    if (a) IXMLDOMAttribute_Release(a);
    CHECK(IXMLDOMElement_get_baseName(root, &s) == S_OK && s && !wcscmp(s, L"root"), "element get_baseName");
    SysFreeString(s);
    s = BAD;
    CHECK(IXMLDOMDocument_get_baseName(doc, &s) == S_FALSE && !s, "document get_baseName");
    CHECK(IXMLDOMElement_get_attributes(root, &map) == S_OK && map, "get_attributes");
    if (map) {
        CHECK(IXMLDOMNamedNodeMap_removeNamedItem(map, NULL, &n) == E_INVALIDARG && n == BAD, "removeNamedItem(NULL)");
        n = NULL;
        CHECK(IXMLDOMNamedNodeMap_getNamedItem(map, B(L"id"), &n) == S_OK && n, "getNamedItem(id)");
        if (n) IXMLDOMNode_Release(n);
        IXMLDOMNamedNodeMap_Release(map);
    }
    IXMLDOMNodeList *list = BAD;
    CHECK(IXMLDOMDocument_getElementsByTagName(doc, NULL, &list) == E_INVALIDARG, "doc getElementsByTagName(NULL)");
    CHECK(IXMLDOMElement_getElementsByTagName(root, NULL, &list) == E_INVALIDARG, "element getElementsByTagName(NULL)");
    CHECK(IXMLDOMDocument_get_readyState(doc, NULL) == E_INVALIDARG, "get_readyState(NULL)");
}

static void test_dom_pi(IXMLDOMDocument *doc)
{
    IXMLDOMProcessingInstruction *pi = BAD;
    VARIANT v;
    BSTR s = NULL;
    CHECK(IXMLDOMDocument_createProcessingInstruction(doc, B(L"target"), B(L"Some text ?>"), &pi) == E_INVALIDARG,
          "createProcessingInstruction(\"?>\")");
    pi = NULL;
    CHECK(IXMLDOMDocument_createProcessingInstruction(doc, B(L"target"), B(L"A \nCo\rmment\r\n"), &pi) == S_OK && pi, "PI");
    if (pi) {
        CHECK(IXMLDOMProcessingInstruction_get_data(pi, &s) == S_OK && s && !wcscmp(s, L"A \nCo\nmment\n"), "PI line ends");
        SysFreeString(s);
        CHECK(IXMLDOMProcessingInstruction_put_data(pi, B(L"da?>ta")) == E_INVALIDARG, "PI put_data(\"?>\")");
        CHECK(IXMLDOMProcessingInstruction_put_text(pi, B(L"da?>ta")) == E_INVALIDARG, "PI put_text(\"?>\")");
        V_VT(&v) = VT_BSTR; V_BSTR(&v) = B(L"da?>ta");
        CHECK(IXMLDOMProcessingInstruction_put_nodeValue(pi, v) == E_INVALIDARG, "PI put_nodeValue(\"?>\")");
        CHECK(IXMLDOMProcessingInstruction_put_data(pi, B(L"data")) == S_OK, "PI put_data");
        IXMLDOMProcessingInstruction_Release(pi);
    }
    pi = NULL;
    CHECK(IXMLDOMDocument_createProcessingInstruction(doc, B(L"xml"), B(L"version=\"1.0\""), &pi) == S_OK && pi, "xml PI");
    if (pi) {
        CHECK(IXMLDOMProcessingInstruction_put_data(pi, B(L"version=\"1.0\" encoding=\"UTF-8\"")) == E_FAIL, "xml PI put_data");
        V_VT(&v) = VT_BSTR; V_BSTR(&v) = B(L"open");
        CHECK(IXMLDOMProcessingInstruction_put_nodeValue(pi, v) == E_FAIL, "xml PI put_nodeValue");
        CHECK(IXMLDOMProcessingInstruction_put_text(pi, B(L"open")) == E_FAIL, "xml PI put_text");
        IXMLDOMProcessingInstruction_Release(pi);
    }
}

static void test_dom_datatype(IXMLDOMDocument *doc)
{
    IXMLDOMElement *e = NULL;
    VARIANT v;
    CHECK(IXMLDOMDocument_createElement(doc, B(L"typed"), &e) == S_OK && e, "createElement(typed)");
    if (!e) return;
    CHECK(IXMLDOMElement_put_dataType(e, NULL) == E_INVALIDARG, "put_dataType(NULL)");
    CHECK(IXMLDOMElement_put_dataType(e, B(L"abcdefg")) == E_FAIL, "put_dataType(abcdefg)");
    CHECK(IXMLDOMElement_put_dataType(e, B(L"InT")) == S_OK, "put_dataType(InT)");
    VariantInit(&v);
    CHECK(IXMLDOMElement_get_dataType(e, &v) == S_OK && V_VT(&v) == VT_BSTR && !_wcsicmp(V_BSTR(&v), L"int"), "get_dataType");
    VariantClear(&v);
    CHECK(IXMLDOMElement_put_dataType(e, B(L"Bin.Base64")) == S_OK, "put_dataType(Bin.Base64)");
    IXMLDOMElement_Release(e);
}

static void test_msxml(void)
{
    IXMLDOMDocument *doc = NULL;
    IXMLDOMElement *root = NULL;
    VARIANT_BOOL ok = VARIANT_FALSE;
    CHECK(CoCreateInstance(&clsid_dom30, NULL, CLSCTX_INPROC_SERVER, &iid_dom, (void **)&doc) == S_OK && doc, "DOMDocument30");
    if (!doc) return;
    CHECK(IXMLDOMDocument_loadXML(doc, B(L"<root id=\"1\"><b/>text</root>"), &ok) == S_OK && ok == VARIANT_TRUE, "loadXML");
    CHECK(IXMLDOMDocument_get_documentElement(doc, &root) == S_OK && root, "documentElement");
    test_dom_create(doc);
    if (root) {
        test_dom_children(doc, root);
        test_dom_attributes(doc, root);
        IXMLDOMElement_Release(root);
    }
    test_dom_text(doc);
    test_dom_pi(doc);
    test_dom_datatype(doc);
    IXMLDOMDocument_Release(doc);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_propvariant();
    test_moniker();
    test_xmllite();
    test_msxml();
    CoUninitialize();
    if (g_fail) { printf("WAVE_1086 FAIL (%d)\n", g_fail); return 1; }
    printf("WAVE_1086 OK\n");
    return 0;
}
