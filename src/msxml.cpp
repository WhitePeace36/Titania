/*
 * msxml3/msxml6: the DOM (DOMDocument and its node, list, map and parse-error objects) on the
 * host's libxml2, for programs and launchers that read configuration through MSXML.
 *
 * Interfaces follow the SDK's vtable order (msxml6.h); IDispatch is present for layout but
 * late binding is not supported. Each libxml2 node gets one wrapper (cached in node->_private),
 * so a node always yields the same COM object, as in MSXML. Wrappers keep their document alive;
 * subtrees detached with removeChild are freed together with the document.
 * Supported: load/loadXML/save (paths, IStream, byte arrays), whitespace handling, XPath for
 * selectNodes/selectSingleNode with SelectionNamespaces, typed values (bin.base64, bin.hex, int,
 * boolean), the parse-error object. Not supported: XSLT, schema validation, async network loads.
 */
#include "oleauto.h"
#include <libxml/parser.h>
#include <libxml/tree.h>
#include <libxml/xpath.h>
#include <libxml/xpathInternals.h>
#include <libxml/xmlerror.h>
#include <string>
#include <vector>
#include <unordered_set>

using tt::IUnknown;

namespace msx {

#define MSX_GUID(name, a, b, c, ...) static const GUID name = { a, b, c, { __VA_ARGS__ } }
MSX_GUID(IID_IUnknown_, 0x00000000, 0x0000, 0x0000, 0xc0, 0, 0, 0, 0, 0, 0, 0x46);
MSX_GUID(IID_IDispatch_, 0x00020400, 0x0000, 0x0000, 0xc0, 0, 0, 0, 0, 0, 0, 0x46);
MSX_GUID(IID_IStream_, 0x0000000c, 0x0000, 0x0000, 0xc0, 0, 0, 0, 0, 0, 0, 0x46);
MSX_GUID(IID_ISequentialStream_, 0x0c733a30, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
#define DOM_IID(name, last) MSX_GUID(name, last, 0x7b36, 0x11d2, 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60)
DOM_IID(IID_Node, 0x2933bf80); DOM_IID(IID_Document, 0x2933bf81); DOM_IID(IID_NodeList, 0x2933bf82); DOM_IID(IID_NamedNodeMap, 0x2933bf83);
DOM_IID(IID_CharacterData, 0x2933bf84); DOM_IID(IID_Attribute, 0x2933bf85); DOM_IID(IID_Element, 0x2933bf86); DOM_IID(IID_Text, 0x2933bf87);
DOM_IID(IID_Comment, 0x2933bf88); DOM_IID(IID_PI, 0x2933bf89); DOM_IID(IID_CDATA, 0x2933bf8a); DOM_IID(IID_Implementation, 0x2933bf8f);
DOM_IID(IID_Document2, 0x2933bf95); DOM_IID(IID_Document3, 0x2933bf96);
MSX_GUID(IID_Fragment, 0x3efaa413, 0x272f, 0x11d2, 0x83, 0x6f, 0x00, 0x00, 0xf8, 0x7a, 0x77, 0x82);
MSX_GUID(IID_ParseError, 0x3efaa426, 0x272f, 0x11d2, 0x83, 0x6f, 0x00, 0x00, 0xf8, 0x7a, 0x77, 0x82);
MSX_GUID(IID_Selection, 0xaa634fc7, 0x5888, 0x44a7, 0xa2, 0x57, 0x3a, 0x47, 0x15, 0x0d, 0x3a, 0x0e);

typedef int DOMNodeType;
struct IXMLDOMNodeList; struct IXMLDOMNamedNodeMap; struct IXMLDOMDocument; struct IXMLDOMParseError; struct IXMLDOMImplementation;
struct IXMLDOMDocumentType; struct IXMLDOMElement; struct IXMLDOMDocumentFragment; struct IXMLDOMText; struct IXMLDOMComment;
struct IXMLDOMCDATASection; struct IXMLDOMProcessingInstruction; struct IXMLDOMAttribute; struct IXMLDOMEntityReference;
struct IXMLDOMSchemaCollection; struct IXMLDOMSelection;

#define M virtual HRESULT WINAPI
struct IXMLDOMNode : IDispatch {
    M get_nodeName(BSTR *) = 0; M get_nodeValue(VARIANT *) = 0; M put_nodeValue(VARIANT) = 0; M get_nodeType(DOMNodeType *) = 0;
    M get_parentNode(IXMLDOMNode **) = 0; M get_childNodes(IXMLDOMNodeList **) = 0; M get_firstChild(IXMLDOMNode **) = 0;
    M get_lastChild(IXMLDOMNode **) = 0; M get_previousSibling(IXMLDOMNode **) = 0; M get_nextSibling(IXMLDOMNode **) = 0;
    M get_attributes(IXMLDOMNamedNodeMap **) = 0; M insertBefore(IXMLDOMNode *, VARIANT, IXMLDOMNode **) = 0;
    M replaceChild(IXMLDOMNode *, IXMLDOMNode *, IXMLDOMNode **) = 0; M removeChild(IXMLDOMNode *, IXMLDOMNode **) = 0;
    M appendChild(IXMLDOMNode *, IXMLDOMNode **) = 0; M hasChildNodes(VARIANT_BOOL *) = 0; M get_ownerDocument(IXMLDOMDocument **) = 0;
    M cloneNode(VARIANT_BOOL, IXMLDOMNode **) = 0; M get_nodeTypeString(BSTR *) = 0; M get_text(BSTR *) = 0; M put_text(BSTR) = 0;
    M get_specified(VARIANT_BOOL *) = 0; M get_definition(IXMLDOMNode **) = 0; M get_nodeTypedValue(VARIANT *) = 0;
    M put_nodeTypedValue(VARIANT) = 0; M get_dataType(VARIANT *) = 0; M put_dataType(BSTR) = 0; M get_xml(BSTR *) = 0;
    M transformNode(IXMLDOMNode *, BSTR *) = 0; M selectNodes(BSTR, IXMLDOMNodeList **) = 0; M selectSingleNode(BSTR, IXMLDOMNode **) = 0;
    M get_parsed(VARIANT_BOOL *) = 0; M get_namespaceURI(BSTR *) = 0; M get_prefix(BSTR *) = 0; M get_baseName(BSTR *) = 0;
    M transformNodeToObject(IXMLDOMNode *, VARIANT) = 0;
};
struct IXMLDOMDocument : IXMLDOMNode {
    M get_doctype(IXMLDOMDocumentType **) = 0; M get_implementation(IXMLDOMImplementation **) = 0; M get_documentElement(IXMLDOMElement **) = 0;
    M putref_documentElement(IXMLDOMElement *) = 0; M createElement(BSTR, IXMLDOMElement **) = 0; M createDocumentFragment(IXMLDOMDocumentFragment **) = 0;
    M createTextNode(BSTR, IXMLDOMText **) = 0; M createComment(BSTR, IXMLDOMComment **) = 0; M createCDATASection(BSTR, IXMLDOMCDATASection **) = 0;
    M createProcessingInstruction(BSTR, BSTR, IXMLDOMProcessingInstruction **) = 0; M createAttribute(BSTR, IXMLDOMAttribute **) = 0;
    M createEntityReference(BSTR, IXMLDOMEntityReference **) = 0; M getElementsByTagName(BSTR, IXMLDOMNodeList **) = 0;
    M createNode(VARIANT, BSTR, BSTR, IXMLDOMNode **) = 0; M nodeFromID(BSTR, IXMLDOMNode **) = 0; M load(VARIANT, VARIANT_BOOL *) = 0;
    M get_readyState(LONG *) = 0; M get_parseError(IXMLDOMParseError **) = 0; M get_url(BSTR *) = 0; M get_async(VARIANT_BOOL *) = 0;
    M put_async(VARIANT_BOOL) = 0; M abort() = 0; M loadXML(BSTR, VARIANT_BOOL *) = 0; M save(VARIANT) = 0;
    M get_validateOnParse(VARIANT_BOOL *) = 0; M put_validateOnParse(VARIANT_BOOL) = 0; M get_resolveExternals(VARIANT_BOOL *) = 0;
    M put_resolveExternals(VARIANT_BOOL) = 0; M get_preserveWhiteSpace(VARIANT_BOOL *) = 0; M put_preserveWhiteSpace(VARIANT_BOOL) = 0;
    M put_onreadystatechange(VARIANT) = 0; M put_ondataavailable(VARIANT) = 0; M put_ontransformnode(VARIANT) = 0;
};
struct IXMLDOMDocument2 : IXMLDOMDocument {
    M get_namespaces(IXMLDOMSchemaCollection **) = 0; M get_schemas(VARIANT *) = 0; M putref_schemas(VARIANT) = 0;
    M validate(IXMLDOMParseError **) = 0; M setProperty(BSTR, VARIANT) = 0; M getProperty(BSTR, VARIANT *) = 0;
};
struct IXMLDOMDocument3 : IXMLDOMDocument2 { M validateNode(IXMLDOMNode *, IXMLDOMParseError **) = 0; M importNode(IXMLDOMNode *, VARIANT_BOOL, IXMLDOMNode **) = 0; };
struct IXMLDOMElement : IXMLDOMNode {
    M get_tagName(BSTR *) = 0; M getAttribute(BSTR, VARIANT *) = 0; M setAttribute(BSTR, VARIANT) = 0; M removeAttribute(BSTR) = 0;
    M getAttributeNode(BSTR, IXMLDOMAttribute **) = 0; M setAttributeNode(IXMLDOMAttribute *, IXMLDOMAttribute **) = 0;
    M removeAttributeNode(IXMLDOMAttribute *, IXMLDOMAttribute **) = 0; M getElementsByTagName(BSTR, IXMLDOMNodeList **) = 0; M normalize() = 0;
};
struct IXMLDOMAttribute : IXMLDOMNode { M get_name(BSTR *) = 0; M get_value(VARIANT *) = 0; M put_value(VARIANT) = 0; };
struct IXMLDOMCharacterData : IXMLDOMNode {
    M get_data(BSTR *) = 0; M put_data(BSTR) = 0; M get_length(LONG *) = 0; M substringData(LONG, LONG, BSTR *) = 0; M appendData(BSTR) = 0;
    M insertData(LONG, BSTR) = 0; M deleteData(LONG, LONG) = 0; M replaceData(LONG, LONG, BSTR) = 0;
};
struct IXMLDOMText : IXMLDOMCharacterData { M splitText(LONG, IXMLDOMText **) = 0; };
struct IXMLDOMComment : IXMLDOMCharacterData {};
struct IXMLDOMCDATASection : IXMLDOMText {};
struct IXMLDOMProcessingInstruction : IXMLDOMNode { M get_target(BSTR *) = 0; M get_data(BSTR *) = 0; M put_data(BSTR) = 0; };
struct IXMLDOMDocumentFragment : IXMLDOMNode {};
struct IXMLDOMNodeList : IDispatch { M get_item(LONG, IXMLDOMNode **) = 0; M get_length(LONG *) = 0; M nextNode(IXMLDOMNode **) = 0; M reset() = 0; M get__newEnum(IUnknown **) = 0; };
struct IXMLDOMSelection : IXMLDOMNodeList {
    M get_expr(BSTR *) = 0; M put_expr(BSTR) = 0; M get_context(IXMLDOMNode **) = 0; M putref_context(IXMLDOMNode *) = 0; M peekNode(IXMLDOMNode **) = 0;
    M matches(IXMLDOMNode *, IXMLDOMNode **) = 0; M removeNext(IXMLDOMNode **) = 0; M removeAll() = 0; M clone(IXMLDOMSelection **) = 0;
    M getProperty(BSTR, VARIANT *) = 0; M setProperty(BSTR, VARIANT) = 0;
};
struct IXMLDOMNamedNodeMap : IDispatch {
    M getNamedItem(BSTR, IXMLDOMNode **) = 0; M setNamedItem(IXMLDOMNode *, IXMLDOMNode **) = 0; M removeNamedItem(BSTR, IXMLDOMNode **) = 0;
    M get_item(LONG, IXMLDOMNode **) = 0; M get_length(LONG *) = 0; M getQualifiedItem(BSTR, BSTR, IXMLDOMNode **) = 0;
    M removeQualifiedItem(BSTR, BSTR, IXMLDOMNode **) = 0; M nextNode(IXMLDOMNode **) = 0; M reset() = 0; M get__newEnum(IUnknown **) = 0;
};
struct IXMLDOMParseError : IDispatch {
    M get_errorCode(LONG *) = 0; M get_url(BSTR *) = 0; M get_reason(BSTR *) = 0; M get_srcText(BSTR *) = 0; M get_line(LONG *) = 0;
    M get_linepos(LONG *) = 0; M get_filepos(LONG *) = 0;
};
struct IXMLDOMImplementation : IDispatch { M hasFeature(BSTR, BSTR, VARIANT_BOOL *) = 0; };
struct ISequentialStream_ : IUnknown { M Read(void *, ULONG, ULONG *) = 0; M Write(const void *, ULONG, ULONG *) = 0; };
#undef M

/* ---- helpers ---- */
pthread_mutex_t msx_lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;   /* libxml2 trees are not thread-safe */
#define LOCK tt::ScopedLock lock_(msx_lock)
bool same(const GUID &a, const GUID &b) { return !memcmp(&a, &b, sizeof a); }
BSTR bstr8(const xmlChar *s) { if (!s) return tt_SysAllocStringLen(NULL, 0); WCHAR *w = tt_u2w((const char *)s, -1); BSTR b = tt_SysAllocString(w); free(w); return b; }
BSTR bstr8n(const std::string &s) { WCHAR *w = tt_u2w(s.c_str(), (int)s.size()); BSTR b = tt_SysAllocStringLen(w, (UINT)tt_wcslen(w)); free(w); return b; }
std::string utf8(const WCHAR *w) { if (!w) return ""; char *u = tt_w2u(w, -1); std::string s(u); free(u); return s; }
const xmlChar *X(const std::string &s) { return (const xmlChar *)s.c_str(); }
HRESULT str_out(BSTR *out, BSTR v) { if (!out) { tt_SysFreeString(v); return E_INVALIDARG; } *out = v; return S_OK; }
std::string qname(xmlNodePtr n)
{
    std::string s;
    if (n->ns && n->ns->prefix) { s = (const char *)n->ns->prefix; s += ':'; }
    if (n->name) s += (const char *)n->name;
    return s;
}
std::string content(xmlNodePtr n) { xmlChar *c = xmlNodeGetContent(n); std::string s = c ? (const char *)c : ""; xmlFree(c); return s; }
std::string dump(xmlNodePtr n)
{
    xmlBufferPtr b = xmlBufferCreate();
    xmlNodeDump(b, n->doc, n, 0, 0);
    std::string s((const char *)xmlBufferContent(b), (size_t)xmlBufferLength(b));
    xmlBufferFree(b);
    return s;
}
std::string variant_string(const VARIANT &v)
{
    VARIANT r; tt_VariantInit(&r);
    if (tt_VariantChangeType(&r, &v, 0x2 /* VARIANT_ALPHABOOL */, VT_BSTR) < 0) return "";
    std::string s = utf8(r.bstrVal); tt_VariantClear(&r);
    return s;
}

#define E_ACCESSDENIED_ ((HRESULT)0x80070005)
HRESULT tt_VariantCopyInd_(VARIANT *d, const VARIANT *s)
{
    typedef HRESULT (WINAPI *fn)(VARIANT *, const VARIANT *);
    static fn f = (fn)tt_builtin_lookup("oleaut32", "VariantCopyInd");
    return f(d, s);
}
/* every live wrapper, so nodes from other COM implementations are never dereferenced as ours */
std::unordered_set<const void *> *wrappers;
void wrapper_add(const void *w) { if (!wrappers) wrappers = new std::unordered_set<const void *>(); wrappers->insert(w); }
void wrapper_remove(const void *w) { if (wrappers) wrappers->erase(w); }
bool is_wrapper(const void *w) { return wrappers && wrappers->count(w); }
/* tree links without libxml2's text-node merging (xmlAddChild & co. free a merged node) */
void set_doc(xmlNodePtr n, xmlDocPtr d) { if (n->doc == d) return; n->doc = d; for (xmlNodePtr c = n->children; c; c = c->next) set_doc(c, d); if (n->type == XML_ELEMENT_NODE) for (xmlAttrPtr a = n->properties; a; a = a->next) set_doc((xmlNodePtr)a, d); }
void link_before(xmlNodePtr parent, xmlNodePtr child, xmlNodePtr before)
{
    child->parent = parent; set_doc(child, parent->doc);
    if (before) {
        xmlNodePtr prev = before->prev;
        child->next = before; child->prev = prev; before->prev = child;
        if (prev) prev->next = child; else parent->children = child;
    } else {
        xmlNodePtr last = parent->last;
        child->prev = last; child->next = NULL;
        if (last) last->next = child; else parent->children = child;
        parent->last = child;
    }
}
void link_after(xmlNodePtr ref, xmlNodePtr child)
{
    if (ref->next) link_before(ref->parent, child, ref->next);
    else link_before(ref->parent, child, NULL);
}

struct Document;
IXMLDOMNode *wrap(xmlNodePtr n, Document *doc);   /* +1 reference */
xmlNodePtr unwrap(IXMLDOMNode *n);                 /* the node behind one of our wrappers, or NULL */

/* ---- base implementation of IUnknown/IDispatch/IXMLDOMNode for interface I ---- */
template <class I> struct NodeImpl : I {
    LONG refs = 1;
    xmlNodePtr node;
    Document *doc;                                  /* the owning document wrapper (kept alive) */
    NodeImpl(xmlNodePtr n, Document *d);
    virtual ~NodeImpl() {}
    virtual bool supports(const GUID &iid) = 0;
    virtual void destroy();

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (same(iid, IID_IUnknown_) || same(iid, IID_IDispatch_) || same(iid, IID_Node) || supports(iid)) { this->AddRef(); *out = this; return S_OK; }
        *out = NULL;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) { LOCK; destroy(); } return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (n) *n = 0; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { if (ti) *ti = NULL; return E_NOTIMPL; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWNNAME; }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBERNOTFOUND; }

    HRESULT WINAPI get_nodeName(BSTR *out) override
    {
        LOCK;
        switch (node->type) {
        case XML_TEXT_NODE: return str_out(out, bstr8((const xmlChar *)"#text"));
        case XML_CDATA_SECTION_NODE: return str_out(out, bstr8((const xmlChar *)"#cdata-section"));
        case XML_COMMENT_NODE: return str_out(out, bstr8((const xmlChar *)"#comment"));
        case XML_DOCUMENT_NODE: return str_out(out, bstr8((const xmlChar *)"#document"));
        case XML_DOCUMENT_FRAG_NODE: return str_out(out, bstr8((const xmlChar *)"#document-fragment"));
        default: return str_out(out, bstr8n(qname(node)));
        }
    }
    HRESULT WINAPI get_nodeValue(VARIANT *v) override
    {
        if (!v) return E_INVALIDARG;
        LOCK;
        tt_VariantInit(v);
        switch (node->type) {
        case XML_TEXT_NODE: case XML_CDATA_SECTION_NODE: case XML_COMMENT_NODE: case XML_PI_NODE: case XML_ATTRIBUTE_NODE:
            v->vt = VT_BSTR; v->bstrVal = bstr8n(content(node)); return S_OK;
        default: v->vt = VT_NULL; return S_FALSE;
        }
    }
    HRESULT WINAPI put_nodeValue(VARIANT v) override
    {
        LOCK;
        switch (node->type) {
        case XML_TEXT_NODE: case XML_CDATA_SECTION_NODE: case XML_COMMENT_NODE: case XML_PI_NODE: case XML_ATTRIBUTE_NODE: {
            std::string s = variant_string(v);
            xmlChar *esc = node->type == XML_ATTRIBUTE_NODE ? xmlEncodeSpecialChars(node->doc, X(s)) : NULL;
            xmlNodeSetContent(node, esc ? esc : X(s));
            xmlFree(esc);
            return S_OK;
        }
        default: return E_FAIL;
        }
    }
    HRESULT WINAPI get_nodeType(DOMNodeType *t) override
    {
        if (!t) return E_INVALIDARG;
        int ty = node->type;
        *t = ty == XML_DTD_NODE ? 10 : ty == XML_HTML_DOCUMENT_NODE ? 9 : ty;
        return S_OK;
    }
    HRESULT relative(xmlNodePtr n, IXMLDOMNode **out)
    {
        if (!out) return E_INVALIDARG;
        *out = n ? wrap(n, doc) : NULL;
        return n ? S_OK : S_FALSE;
    }
    HRESULT WINAPI get_parentNode(IXMLDOMNode **out) override
    {
        LOCK;
        if (node->type == XML_ATTRIBUTE_NODE || node->type == XML_DOCUMENT_NODE) return relative(NULL, out);
        return relative(node->parent, out);
    }
    HRESULT WINAPI get_childNodes(IXMLDOMNodeList **out) override;
    HRESULT WINAPI get_firstChild(IXMLDOMNode **out) override { LOCK; return relative(node->type == XML_ATTRIBUTE_NODE ? node->children : node->children, out); }
    HRESULT WINAPI get_lastChild(IXMLDOMNode **out) override { LOCK; return relative(node->last, out); }
    HRESULT WINAPI get_previousSibling(IXMLDOMNode **out) override { LOCK; return relative(node->type == XML_ATTRIBUTE_NODE ? NULL : node->prev, out); }
    HRESULT WINAPI get_nextSibling(IXMLDOMNode **out) override { LOCK; return relative(node->type == XML_ATTRIBUTE_NODE ? NULL : node->next, out); }
    HRESULT WINAPI get_attributes(IXMLDOMNamedNodeMap **out) override;
    HRESULT insert(IXMLDOMNode *child, xmlNodePtr before, IXMLDOMNode **out);
    HRESULT WINAPI insertBefore(IXMLDOMNode *child, VARIANT ref, IXMLDOMNode **out) override
    {
        LOCK;
        xmlNodePtr r = NULL;
        if ((ref.vt == VT_UNKNOWN || ref.vt == VT_DISPATCH) && ref.punkVal) {
            IXMLDOMNode *rn = NULL;
            if (ref.punkVal->QueryInterface(IID_Node, (void **)&rn) < 0) return E_INVALIDARG;
            r = unwrap(rn); rn->Release();
            if (!r || r->parent != node) return E_INVALIDARG;
        }
        return insert(child, r, out);
    }
    HRESULT WINAPI replaceChild(IXMLDOMNode *nw, IXMLDOMNode *old, IXMLDOMNode **out) override
    {
        LOCK;
        xmlNodePtr o = unwrap(old);
        if (!o || !nw || o->parent != node) return E_INVALIDARG;
        IXMLDOMNode *ins = NULL;
        HRESULT hr = insert(nw, o, &ins);
        if (hr < 0) return hr;
        if (ins) ins->Release();
        detach(o);
        if (out) *out = wrap(o, doc);
        return S_OK;
    }
    HRESULT WINAPI removeChild(IXMLDOMNode *child, IXMLDOMNode **out) override
    {
        LOCK;
        xmlNodePtr c = unwrap(child);
        if (!c || c->parent != node || c->type == XML_ATTRIBUTE_NODE) return E_INVALIDARG;
        detach(c);
        if (out) { child->AddRef(); *out = child; }
        return S_OK;
    }
    HRESULT WINAPI appendChild(IXMLDOMNode *child, IXMLDOMNode **out) override { LOCK; return insert(child, NULL, out); }
    HRESULT WINAPI hasChildNodes(VARIANT_BOOL *out) override { LOCK; bool h = node->children != NULL; if (out) *out = h ? VARIANT_TRUE : VARIANT_FALSE; return h ? S_OK : S_FALSE; }
    HRESULT WINAPI get_ownerDocument(IXMLDOMDocument **out) override;
    HRESULT WINAPI cloneNode(VARIANT_BOOL deep, IXMLDOMNode **out) override
    {
        LOCK;
        if (!out) return E_INVALIDARG;
        xmlNodePtr c = node->type == XML_ATTRIBUTE_NODE ? (xmlNodePtr)xmlCopyProp(NULL, (xmlAttrPtr)node) : xmlDocCopyNode(node, node->doc, deep ? 1 : 2);
        if (!c) return E_OUTOFMEMORY;
        track_detached(c);
        *out = wrap(c, doc);
        return S_OK;
    }
    HRESULT WINAPI get_nodeTypeString(BSTR *out) override
    {
        static const char *const n[] = { "", "element", "attribute", "text", "cdatasection", "entityreference", "entity",
                                         "processinginstruction", "comment", "document", "documenttype", "documentfragment", "notation" };
        int t; get_nodeType(&t);
        return str_out(out, bstr8((const xmlChar *)(t > 0 && t <= 12 ? n[t] : "")));
    }
    HRESULT WINAPI get_text(BSTR *out) override
    {
        LOCK;
        std::string s = content(node);
        if (node->type == XML_ELEMENT_NODE || node->type == XML_DOCUMENT_NODE || node->type == XML_DOCUMENT_FRAG_NODE) {
            size_t a = s.find_first_not_of(" \t\r\n"), b = s.find_last_not_of(" \t\r\n");   /* MSXML trims element text */
            s = a == std::string::npos ? "" : s.substr(a, b - a + 1);
        }
        return str_out(out, bstr8n(s));
    }
    HRESULT WINAPI put_text(BSTR t) override
    {
        LOCK;
        if (node->type == XML_DOCUMENT_NODE) return E_FAIL;
        std::string s = utf8(t);
        if (node->type == XML_ELEMENT_NODE || node->type == XML_ATTRIBUTE_NODE) {
            xmlChar *esc = xmlEncodeSpecialChars(node->doc, X(s));
            xmlNodeSetContent(node, esc); xmlFree(esc);
        } else xmlNodeSetContent(node, X(s));
        return S_OK;
    }
    HRESULT WINAPI get_specified(VARIANT_BOOL *out) override { if (out) *out = VARIANT_TRUE; return S_OK; }
    HRESULT WINAPI get_definition(IXMLDOMNode **out) override { if (out) *out = NULL; return S_FALSE; }
    std::string datatype()
    {
        if (node->type != XML_ELEMENT_NODE && node->type != XML_ATTRIBUTE_NODE) return "";
        xmlNodePtr e = node->type == XML_ATTRIBUTE_NODE ? node->parent : node;
        if (!e) return "";
        xmlChar *d = xmlGetNsProp(e, (const xmlChar *)"dt", (const xmlChar *)"urn:schemas-microsoft-com:datatypes");
        std::string s = d ? (const char *)d : ""; xmlFree(d);
        return s;
    }
    HRESULT WINAPI get_nodeTypedValue(VARIANT *v) override;
    HRESULT WINAPI put_nodeTypedValue(VARIANT v) override;
    HRESULT WINAPI get_dataType(VARIANT *v) override
    {
        if (!v) return E_INVALIDARG;
        LOCK;
        std::string d = datatype();
        tt_VariantInit(v);
        if (d.empty()) { v->vt = VT_NULL; return S_FALSE; }
        v->vt = VT_BSTR; v->bstrVal = bstr8n(d);
        return S_OK;
    }
    HRESULT WINAPI put_dataType(BSTR t) override
    {
        LOCK;
        if (node->type != XML_ELEMENT_NODE) return E_FAIL;
        xmlNsPtr ns = xmlSearchNsByHref(node->doc, node, (const xmlChar *)"urn:schemas-microsoft-com:datatypes");
        if (!ns) ns = xmlNewNs(node, (const xmlChar *)"urn:schemas-microsoft-com:datatypes", (const xmlChar *)"dt");
        xmlSetNsProp(node, ns, (const xmlChar *)"dt", X(utf8(t)));
        return S_OK;
    }
    HRESULT WINAPI get_xml(BSTR *out) override;
    HRESULT WINAPI transformNode(IXMLDOMNode *, BSTR *out) override { if (out) *out = NULL; return E_NOTIMPL; }
    HRESULT WINAPI selectNodes(BSTR expr, IXMLDOMNodeList **out) override;
    HRESULT WINAPI selectSingleNode(BSTR expr, IXMLDOMNode **out) override;
    HRESULT WINAPI get_parsed(VARIANT_BOOL *out) override { if (out) *out = VARIANT_TRUE; return S_OK; }
    HRESULT WINAPI get_namespaceURI(BSTR *out) override { LOCK; return str_out(out, bstr8(node->type <= XML_ATTRIBUTE_NODE && node->ns ? node->ns->href : NULL)); }
    HRESULT WINAPI get_prefix(BSTR *out) override { LOCK; return str_out(out, bstr8(node->type <= XML_ATTRIBUTE_NODE && node->ns ? node->ns->prefix : NULL)); }
    HRESULT WINAPI get_baseName(BSTR *out) override
    {
        LOCK;
        if (node->type == XML_ELEMENT_NODE || node->type == XML_ATTRIBUTE_NODE || node->type == XML_PI_NODE) return str_out(out, bstr8(node->name));
        return str_out(out, tt_SysAllocStringLen(NULL, 0));
    }
    HRESULT WINAPI transformNodeToObject(IXMLDOMNode *, VARIANT) override { return E_NOTIMPL; }

    void detach(xmlNodePtr c);
    void track_detached(xmlNodePtr c);
};

/* ---- the document ---- */
struct Document : NodeImpl<IXMLDOMDocument3> {
    xmlDocPtr xdoc;
    std::vector<xmlNodePtr> detached;     /* unlinked subtrees, freed with the document */
    std::vector<xmlDocPtr> retired;       /* documents replaced by a later load (wrappers may still point into them) */
    bool async = true, validate_on_parse = true, resolve = false, preserve_ws = false, has_decl = false;
    std::string sel_ns, sel_lang = "XPath", url;
    LONG err_code = 0, err_line = 0, err_pos = 0; std::string err_reason, err_src;
    Document() : NodeImpl(nullptr, nullptr)
    {
        xdoc = xmlNewDoc((const xmlChar *)"1.0");
        node = (xmlNodePtr)xdoc; xdoc->_private = this; doc = this;
        wrapper_add(this);
    }
    bool supports(const GUID &iid) override { return same(iid, IID_Document) || same(iid, IID_Document2) || same(iid, IID_Document3); }
    void destroy() override
    {
        /* every wrapper is gone (they hold references to the document): free what was detached */
        std::unordered_set<xmlNodePtr> seen;
        for (xmlNodePtr n : detached) {
            if (!seen.insert(n).second || n->parent) continue;
            bool ours = n->doc == xdoc; for (xmlDocPtr d : retired) ours = ours || n->doc == d;
            if (ours) xmlFreeNode(n);
        }
        for (xmlDocPtr d : retired) xmlFreeDoc(d);
        xmlFreeDoc(xdoc);
        wrapper_remove(this);
        delete this;
    }
    void replace(xmlDocPtr d)
    {
        /* the old tree stays allocated until destruction: wrappers may still point into it */
        xdoc->_private = NULL;
        retired.push_back(xdoc);
        xdoc = d; node = (xmlNodePtr)d; d->_private = this;
    }
    HRESULT parse(const std::string &bytes, bool force_utf8, VARIANT_BOOL *ok);

    HRESULT WINAPI get_doctype(IXMLDOMDocumentType **out) override { if (out) *out = NULL; return S_FALSE; }
    HRESULT WINAPI get_implementation(IXMLDOMImplementation **out) override;
    HRESULT WINAPI get_documentElement(IXMLDOMElement **out) override
    {
        LOCK;
        if (!out) return E_INVALIDARG;
        xmlNodePtr r = xmlDocGetRootElement(xdoc);
        *out = r ? (IXMLDOMElement *)wrap(r, this) : NULL;
        return r ? S_OK : S_FALSE;
    }
    HRESULT WINAPI putref_documentElement(IXMLDOMElement *e) override
    {
        LOCK;
        xmlNodePtr n = unwrap((IXMLDOMNode *)e);
        if (!n || n->type != XML_ELEMENT_NODE) return E_INVALIDARG;
        if (n->doc != xdoc) n = xmlDocCopyNode(n, xdoc, 1);
        else xmlUnlinkNode(n);
        xmlNodePtr old = xmlDocSetRootElement(xdoc, n);
        if (old) track_detached(old);
        return S_OK;
    }
    template <class T> HRESULT created(xmlNodePtr n, T **out)
    {
        if (!out) { if (n) { xmlFreeNode(n); } return E_INVALIDARG; }
        if (!n) return E_OUTOFMEMORY;
        track_detached(n);
        *out = (T *)wrap(n, this);
        return S_OK;
    }
    xmlNodePtr new_element(const std::string &qn, const std::string &uri)
    {
        size_t c = qn.find(':');
        std::string local = c == std::string::npos ? qn : qn.substr(c + 1), prefix = c == std::string::npos ? "" : qn.substr(0, c);
        xmlNodePtr n = xmlNewDocNode(xdoc, NULL, X(local), NULL);
        if (n && !uri.empty()) { xmlNsPtr ns = xmlNewNs(n, X(uri), prefix.empty() ? NULL : X(prefix)); xmlSetNs(n, ns); }
        else if (n && !prefix.empty()) { xmlFree((xmlChar *)n->name); n->name = xmlStrdup(X(qn)); }
        return n;
    }
    HRESULT WINAPI createElement(BSTR name, IXMLDOMElement **out) override
    {
        LOCK;
        std::string n = utf8(name);
        if (n.empty()) return E_FAIL;
        return created(new_element(n, ""), out);
    }
    HRESULT WINAPI createDocumentFragment(IXMLDOMDocumentFragment **out) override { LOCK; return created(xmlNewDocFragment(xdoc), out); }
    HRESULT WINAPI createTextNode(BSTR t, IXMLDOMText **out) override { LOCK; return created(xmlNewDocText(xdoc, X(utf8(t))), out); }
    HRESULT WINAPI createComment(BSTR t, IXMLDOMComment **out) override { LOCK; return created(xmlNewDocComment(xdoc, X(utf8(t))), out); }
    HRESULT WINAPI createCDATASection(BSTR t, IXMLDOMCDATASection **out) override { LOCK; std::string s = utf8(t); return created(xmlNewCDataBlock(xdoc, X(s), (int)s.size()), out); }
    HRESULT WINAPI createProcessingInstruction(BSTR target, BSTR data, IXMLDOMProcessingInstruction **out) override
    { LOCK; return created(xmlNewDocPI(xdoc, X(utf8(target)), X(utf8(data))), out); }
    HRESULT WINAPI createAttribute(BSTR name, IXMLDOMAttribute **out) override
    {
        LOCK;
        xmlAttrPtr a = xmlNewDocProp(xdoc, X(utf8(name)), NULL);
        return created((xmlNodePtr)a, out);
    }
    HRESULT WINAPI createEntityReference(BSTR name, IXMLDOMEntityReference **out) override { LOCK; return created(xmlNewReference(xdoc, X(utf8(name))), out); }
    HRESULT WINAPI getElementsByTagName(BSTR name, IXMLDOMNodeList **out) override;
    HRESULT WINAPI createNode(VARIANT type, BSTR name, BSTR uri, IXMLDOMNode **out) override
    {
        LOCK;
        VARIANT t; tt_VariantInit(&t);
        if (tt_VariantChangeType(&t, &type, 0, VT_I4) < 0) {
            /* a node type name ("element", "text", ...) */
            std::string s = variant_string(type);
            static const char *const names[] = { "", "element", "attribute", "text", "cdatasection", "entityreference", "", "processinginstruction", "comment", "", "", "documentfragment" };
            t.vt = VT_I4; t.lVal = 0;
            for (int i = 1; i < 12; i++) if (s == names[i]) t.lVal = i;
        }
        std::string n = utf8(name), u = utf8(uri);
        xmlNodePtr x = NULL;
        switch (t.lVal) {
        case 1: x = new_element(n, u); break;
        case 2: { x = (xmlNodePtr)xmlNewDocProp(xdoc, X(n), NULL); break; }
        case 3: x = xmlNewDocText(xdoc, (const xmlChar *)""); break;
        case 4: x = xmlNewCDataBlock(xdoc, (const xmlChar *)"", 0); break;
        case 5: x = xmlNewReference(xdoc, X(n)); break;
        case 7: x = xmlNewDocPI(xdoc, X(n), NULL); break;
        case 8: x = xmlNewDocComment(xdoc, (const xmlChar *)""); break;
        case 11: x = xmlNewDocFragment(xdoc); break;
        default: return E_INVALIDARG;
        }
        return created(x, out);
    }
    HRESULT WINAPI nodeFromID(BSTR id, IXMLDOMNode **out) override
    {
        LOCK;
        xmlAttrPtr a = xmlGetID(xdoc, X(utf8(id)));
        return relative(a ? a->parent : NULL, out);
    }
    HRESULT WINAPI load(VARIANT src, VARIANT_BOOL *ok) override;
    HRESULT WINAPI get_readyState(LONG *s) override { if (s) *s = 4; return S_OK; }   /* READYSTATE_COMPLETE: loads are synchronous */
    HRESULT WINAPI get_parseError(IXMLDOMParseError **out) override;
    HRESULT WINAPI get_url(BSTR *out) override { if (url.empty()) { if (out) *out = NULL; return S_FALSE; } return str_out(out, bstr8n(url)); }
    HRESULT WINAPI get_async(VARIANT_BOOL *v) override { if (v) *v = async ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI put_async(VARIANT_BOOL v) override { async = v != VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI abort() override { return S_OK; }
    HRESULT WINAPI loadXML(BSTR s, VARIANT_BOOL *ok) override { LOCK; url.clear(); return parse(utf8(s), true, ok); }
    HRESULT WINAPI save(VARIANT dst) override;
    HRESULT WINAPI get_validateOnParse(VARIANT_BOOL *v) override { if (v) *v = validate_on_parse ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI put_validateOnParse(VARIANT_BOOL v) override { validate_on_parse = v != VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI get_resolveExternals(VARIANT_BOOL *v) override { if (v) *v = resolve ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI put_resolveExternals(VARIANT_BOOL v) override { resolve = v != VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI get_preserveWhiteSpace(VARIANT_BOOL *v) override { if (v) *v = preserve_ws ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI put_preserveWhiteSpace(VARIANT_BOOL v) override { preserve_ws = v != VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI put_onreadystatechange(VARIANT) override { return S_OK; }
    HRESULT WINAPI put_ondataavailable(VARIANT) override { return S_OK; }
    HRESULT WINAPI put_ontransformnode(VARIANT) override { return S_OK; }
    HRESULT WINAPI get_namespaces(IXMLDOMSchemaCollection **out) override { if (out) *out = NULL; return E_NOTIMPL; }
    HRESULT WINAPI get_schemas(VARIANT *v) override { if (v) { tt_VariantInit(v); v->vt = VT_NULL; } return S_FALSE; }
    HRESULT WINAPI putref_schemas(VARIANT) override { return E_NOTIMPL; }
    HRESULT WINAPI validate(IXMLDOMParseError **out) override { if (out) *out = NULL; return E_NOTIMPL; }
    HRESULT WINAPI setProperty(BSTR name, VARIANT v) override
    {
        LOCK;
        std::string n = utf8(name);
        if (n == "SelectionNamespaces") sel_ns = variant_string(v);
        else if (n == "SelectionLanguage") { std::string l = variant_string(v); if (l != "XPath" && l != "XSLPattern") return E_FAIL; sel_lang = l; }
        else if (n != "ProhibitDTD" && n != "NewParser" && n != "ServerHTTPRequest" && n != "AllowDocumentFunction" && n != "AllowXsltScript" &&
                 n != "MaxElementDepth" && n != "MaxXMLSize" && n != "ResolveExternals" && n != "UseInlineSchema" && n != "ValidateOnParse" &&
                 n != "MultipleErrorMessages" && n != "ForcedResync" && n != "NormalizeAttributeValues") return E_FAIL;
        return S_OK;
    }
    HRESULT WINAPI getProperty(BSTR name, VARIANT *v) override
    {
        if (!v) return E_INVALIDARG;
        LOCK;
        std::string n = utf8(name);
        tt_VariantInit(v);
        if (n == "SelectionNamespaces") { v->vt = VT_BSTR; v->bstrVal = bstr8n(sel_ns); return S_OK; }
        if (n == "SelectionLanguage") { v->vt = VT_BSTR; v->bstrVal = bstr8n(sel_lang); return S_OK; }
        if (n == "ProhibitDTD" || n == "NewParser") { v->vt = VT_BOOL; v->boolVal = VARIANT_FALSE; return S_OK; }
        return E_FAIL;
    }
    HRESULT WINAPI validateNode(IXMLDOMNode *, IXMLDOMParseError **out) override { if (out) *out = NULL; return E_NOTIMPL; }
    HRESULT WINAPI importNode(IXMLDOMNode *n, VARIANT_BOOL deep, IXMLDOMNode **out) override
    {
        LOCK;
        xmlNodePtr x = unwrap(n);
        if (!x || !out) return E_INVALIDARG;
        xmlNodePtr c = xmlDocCopyNode(x, xdoc, deep ? 1 : 2);
        if (!c) return E_OUTOFMEMORY;
        track_detached(c);
        *out = wrap(c, this);
        return S_OK;
    }
};

template <class I> NodeImpl<I>::NodeImpl(xmlNodePtr n, Document *d) : node(n), doc(d)
{
    if (n) { n->_private = this; wrapper_add(this); }
    if (d && (void *)d != (void *)this) d->AddRef();
}
template <class I> void NodeImpl<I>::destroy()
{
    if (node && node->_private == this) node->_private = NULL;
    wrapper_remove(this);
    Document *d = doc;
    delete this;
    if (d) d->Release();
}
template <class I> void NodeImpl<I>::track_detached(xmlNodePtr c) { doc->detached.push_back(c); }
template <class I> void NodeImpl<I>::detach(xmlNodePtr c) { xmlUnlinkNode(c); track_detached(c); }

/* ---- concrete node classes ---- */
template <class I> struct CharDataImpl : NodeImpl<I> {
    using NodeImpl<I>::NodeImpl;
    std::u16string data16() { BSTR b = bstr8n(content(this->node)); std::u16string s((const char16_t *)b, tt_SysStringLen(b)); tt_SysFreeString(b); return s; }
    void set16(const std::u16string &s) { BSTR b = tt_SysAllocStringLen((const WCHAR *)s.data(), (UINT)s.size()); std::string u = utf8(b); tt_SysFreeString(b); xmlNodeSetContent(this->node, X(u)); }
    HRESULT WINAPI get_data(BSTR *out) override { LOCK; return str_out(out, bstr8n(content(this->node))); }
    HRESULT WINAPI put_data(BSTR d) override { LOCK; xmlNodeSetContent(this->node, X(utf8(d))); return S_OK; }
    HRESULT WINAPI get_length(LONG *n) override { LOCK; if (!n) return E_INVALIDARG; *n = (LONG)data16().size(); return S_OK; }
    HRESULT WINAPI substringData(LONG off, LONG cnt, BSTR *out) override
    {
        LOCK;
        std::u16string s = data16();
        if (off < 0 || cnt < 0 || (size_t)off > s.size()) return E_INVALIDARG;
        std::u16string r = s.substr((size_t)off, (size_t)cnt);
        return str_out(out, tt_SysAllocStringLen((const WCHAR *)r.data(), (UINT)r.size()));
    }
    HRESULT WINAPI appendData(BSTR d) override { LOCK; std::u16string s = data16(); if (d) s.append((const char16_t *)d, tt_SysStringLen(d)); set16(s); return S_OK; }
    HRESULT WINAPI insertData(LONG off, BSTR d) override
    {
        LOCK; std::u16string s = data16();
        if (off < 0 || (size_t)off > s.size()) return E_INVALIDARG;
        if (d) s.insert((size_t)off, (const char16_t *)d, tt_SysStringLen(d));
        set16(s); return S_OK;
    }
    HRESULT WINAPI deleteData(LONG off, LONG cnt) override
    {
        LOCK; std::u16string s = data16();
        if (off < 0 || cnt < 0 || (size_t)off > s.size()) return E_INVALIDARG;
        s.erase((size_t)off, (size_t)cnt); set16(s); return S_OK;
    }
    HRESULT WINAPI replaceData(LONG off, LONG cnt, BSTR d) override { HRESULT hr = deleteData(off, cnt); return hr < 0 ? hr : insertData(off, d); }
};
template <class I> struct TextImpl : CharDataImpl<I> {
    using CharDataImpl<I>::CharDataImpl;
    HRESULT WINAPI splitText(LONG off, IXMLDOMText **out) override
    {
        LOCK;
        std::u16string s = this->data16();
        if (off < 0 || (size_t)off > s.size()) return E_INVALIDARG;
        std::u16string tail = s.substr((size_t)off);
        this->set16(s.substr(0, (size_t)off));
        BSTR b = tt_SysAllocStringLen((const WCHAR *)tail.data(), (UINT)tail.size());
        xmlNodePtr n = this->node->type == XML_CDATA_SECTION_NODE ? xmlNewCDataBlock(this->node->doc, X(utf8(b)), (int)utf8(b).size()) : xmlNewDocText(this->node->doc, X(utf8(b)));
        tt_SysFreeString(b);
        if (this->node->parent) link_after(this->node, n); else this->track_detached(n);
        if (out) *out = (IXMLDOMText *)wrap(n, this->doc);
        return S_OK;
    }
};
struct Text : TextImpl<IXMLDOMText> { using TextImpl::TextImpl; bool supports(const GUID &i) override { return same(i, IID_CharacterData) || same(i, IID_Text); } };
struct CData : TextImpl<IXMLDOMCDATASection> { using TextImpl::TextImpl; bool supports(const GUID &i) override { return same(i, IID_CharacterData) || same(i, IID_Text) || same(i, IID_CDATA); } };
struct Comment : CharDataImpl<IXMLDOMComment> { using CharDataImpl::CharDataImpl; bool supports(const GUID &i) override { return same(i, IID_CharacterData) || same(i, IID_Comment); } };
struct PI : NodeImpl<IXMLDOMProcessingInstruction> {
    using NodeImpl::NodeImpl;
    bool supports(const GUID &i) override { return same(i, IID_PI); }
    HRESULT WINAPI get_target(BSTR *out) override { LOCK; return str_out(out, bstr8(node->name)); }
    HRESULT WINAPI get_data(BSTR *out) override { LOCK; return str_out(out, bstr8n(content(node))); }
    HRESULT WINAPI put_data(BSTR d) override { LOCK; xmlNodeSetContent(node, X(utf8(d))); return S_OK; }
};
struct Fragment : NodeImpl<IXMLDOMDocumentFragment> { using NodeImpl::NodeImpl; bool supports(const GUID &i) override { return same(i, IID_Fragment); } };
struct PlainNode : NodeImpl<IXMLDOMNode> { using NodeImpl::NodeImpl; bool supports(const GUID &) override { return false; } };
struct Attribute : NodeImpl<IXMLDOMAttribute> {
    using NodeImpl::NodeImpl;
    bool supports(const GUID &i) override { return same(i, IID_Attribute); }
    HRESULT WINAPI get_name(BSTR *out) override { return get_nodeName(out); }
    HRESULT WINAPI get_value(VARIANT *v) override { return get_nodeValue(v); }
    HRESULT WINAPI put_value(VARIANT v) override { return put_nodeValue(v); }
};

xmlAttrPtr find_attr(xmlNodePtr e, const std::string &qn)
{
    for (xmlAttrPtr a = e->properties; a; a = a->next) if (qname((xmlNodePtr)a) == qn) return a;
    return NULL;
}
void elements_by_tag(xmlNodePtr root, const std::string &name, std::vector<xmlNodePtr> &out)
{
    for (xmlNodePtr c = root->children; c; c = c->next) {
        if (c->type != XML_ELEMENT_NODE) continue;
        if (name == "*" || qname(c) == name) out.push_back(c);
        elements_by_tag(c, name, out);
    }
}
IXMLDOMNodeList *static_list(const std::vector<xmlNodePtr> &nodes, Document *doc);

struct Element : NodeImpl<IXMLDOMElement> {
    using NodeImpl::NodeImpl;
    bool supports(const GUID &i) override { return same(i, IID_Element); }
    HRESULT WINAPI get_tagName(BSTR *out) override { return get_nodeName(out); }
    HRESULT WINAPI getAttribute(BSTR name, VARIANT *v) override
    {
        if (!v) return E_INVALIDARG;
        LOCK;
        tt_VariantInit(v);
        xmlAttrPtr a = find_attr(node, utf8(name));
        if (!a) { v->vt = VT_NULL; return S_FALSE; }
        v->vt = VT_BSTR; v->bstrVal = bstr8n(content((xmlNodePtr)a));
        return S_OK;
    }
    HRESULT WINAPI setAttribute(BSTR name, VARIANT val) override
    {
        LOCK;
        std::string n = utf8(name), v = variant_string(val);
        if (n.empty()) return E_INVALIDARG;
        if (n == "xmlns") { xmlNsPtr ns = xmlNewNs(node, X(v), NULL); if (ns && !node->ns) xmlSetNs(node, ns); return S_OK; }
        if (!n.compare(0, 6, "xmlns:")) { xmlNewNs(node, X(v), X(n.substr(6))); return S_OK; }
        size_t c = n.find(':');
        if (c != std::string::npos) {
            xmlNsPtr ns = xmlSearchNs(node->doc, node, X(n.substr(0, c)));
            if (ns) { xmlSetNsProp(node, ns, X(n.substr(c + 1)), X(v)); return S_OK; }
        }
        xmlAttrPtr a = find_attr(node, n);
        if (a) xmlNodeSetContent((xmlNodePtr)a, NULL), xmlNodeAddContent((xmlNodePtr)a, X(v));
        else xmlSetProp(node, X(n), X(v));
        return S_OK;
    }
    HRESULT WINAPI removeAttribute(BSTR name) override
    {
        LOCK;
        xmlAttrPtr a = find_attr(node, utf8(name));
        if (!a) return S_FALSE;
        if (a->_private) { xmlUnlinkNode((xmlNodePtr)a); track_detached((xmlNodePtr)a); }
        else xmlRemoveProp(a);
        return S_OK;
    }
    HRESULT WINAPI getAttributeNode(BSTR name, IXMLDOMAttribute **out) override
    {
        LOCK;
        if (!out) return E_INVALIDARG;
        xmlAttrPtr a = find_attr(node, utf8(name));
        *out = a ? (IXMLDOMAttribute *)wrap((xmlNodePtr)a, doc) : NULL;
        return a ? S_OK : S_FALSE;
    }
    HRESULT WINAPI setAttributeNode(IXMLDOMAttribute *attr, IXMLDOMAttribute **out) override
    {
        LOCK;
        xmlNodePtr a = unwrap((IXMLDOMNode *)attr);
        if (!a || a->type != XML_ATTRIBUTE_NODE) return E_INVALIDARG;
        if (a->parent) return E_FAIL;   /* already in use by another element */
        xmlAttrPtr old = find_attr(node, qname(a));
        if (out) *out = old ? (IXMLDOMAttribute *)wrap((xmlNodePtr)old, doc) : NULL;
        if (old) { xmlUnlinkNode((xmlNodePtr)old); track_detached((xmlNodePtr)old); }
        /* link the attribute at the end of the property list */
        a->parent = node; a->doc = node->doc;
        if (!node->properties) node->properties = (xmlAttrPtr)a;
        else { xmlAttrPtr p = node->properties; while (p->next) p = p->next; p->next = (xmlAttrPtr)a; a->prev = (xmlNodePtr)p; }
        return S_OK;
    }
    HRESULT WINAPI removeAttributeNode(IXMLDOMAttribute *attr, IXMLDOMAttribute **out) override
    {
        LOCK;
        xmlNodePtr a = unwrap((IXMLDOMNode *)attr);
        if (!a || a->parent != node) return E_INVALIDARG;
        xmlUnlinkNode(a); track_detached(a);
        if (out) { attr->AddRef(); *out = attr; }
        return S_OK;
    }
    HRESULT WINAPI getElementsByTagName(BSTR name, IXMLDOMNodeList **out) override
    {
        LOCK;
        if (!out) return E_INVALIDARG;
        std::vector<xmlNodePtr> v; elements_by_tag(node, utf8(name), v);
        *out = static_list(v, doc);
        return S_OK;
    }
    HRESULT WINAPI normalize() override
    {
        LOCK;
        for (xmlNodePtr c = node->children; c;) {
            xmlNodePtr n = c->next;
            if (c->type == XML_TEXT_NODE && n && n->type == XML_TEXT_NODE && !n->_private) { xmlNodeAddContent(c, n->content); xmlUnlinkNode(n); xmlFreeNode(n); continue; }
            c = n;
        }
        return S_OK;
    }
};

IXMLDOMNode *wrap(xmlNodePtr n, Document *doc)
{
    if (!n) return NULL;
    if (n->_private) { IXMLDOMNode *w = (IXMLDOMNode *)n->_private; w->AddRef(); return w; }
    switch (n->type) {
    case XML_ELEMENT_NODE: return new Element(n, doc);
    case XML_ATTRIBUTE_NODE: return new Attribute(n, doc);
    case XML_TEXT_NODE: return new Text(n, doc);
    case XML_CDATA_SECTION_NODE: return new CData(n, doc);
    case XML_COMMENT_NODE: return new Comment(n, doc);
    case XML_PI_NODE: return new PI(n, doc);
    case XML_DOCUMENT_FRAG_NODE: return new Fragment(n, doc);
    case XML_DOCUMENT_NODE: doc->AddRef(); return doc;
    default: return new PlainNode(n, doc);
    }
}
/* our wrappers all start with NodeImpl<I>; the node pointer follows the vtable and the refcount */
xmlNodePtr unwrap(IXMLDOMNode *n)
{
    if (!n) return NULL;
    IXMLDOMNode *probe = NULL;
    if (n->QueryInterface(IID_Node, (void **)&probe) < 0) return NULL;
    probe->Release();
    if (!is_wrapper(probe)) return NULL;   /* another COM implementation: not a node of ours */
    /* every wrapper class has NodeImpl<I>'s layout: vtable, refs, node, doc */
    NodeImpl<IXMLDOMNode> *impl = (NodeImpl<IXMLDOMNode> *)probe;
    xmlNodePtr x = impl->node;
    return x && x->_private == (void *)probe ? x : NULL;
}

/* ---- node lists (live children or a static set) and the attribute map ---- */
struct NodeList final : IXMLDOMSelection {
    LONG refs = 1; Document *doc; xmlNodePtr parent; std::vector<IXMLDOMNode *> items; bool live; LONG pos = 0;
    NodeList(Document *d, xmlNodePtr p, bool lv) : doc(d), parent(p), live(lv) { d->AddRef(); }
    ~NodeList() { for (auto *i : items) i->Release(); doc->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (same(iid, IID_IUnknown_) || same(iid, IID_IDispatch_) || same(iid, IID_NodeList) || same(iid, IID_Selection)) { AddRef(); *out = this; return S_OK; }
        *out = NULL; return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) { LOCK; delete this; } return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (n) *n = 0; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **t) override { if (t) *t = NULL; return E_NOTIMPL; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWNNAME; }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBERNOTFOUND; }
    LONG count() { if (!live) return (LONG)items.size(); LONG n = 0; for (xmlNodePtr c = parent->children; c; c = c->next) n++; return n; }
    IXMLDOMNode *at(LONG i)
    {
        if (i < 0) return NULL;
        if (!live) { if ((size_t)i >= items.size()) return NULL; items[i]->AddRef(); return items[i]; }
        xmlNodePtr c = parent->children; while (c && i--) c = c->next;
        return c ? wrap(c, doc) : NULL;
    }
    HRESULT WINAPI get_item(LONG i, IXMLDOMNode **out) override { LOCK; if (!out) return E_INVALIDARG; *out = at(i); return *out ? S_OK : S_FALSE; }
    HRESULT WINAPI get_length(LONG *n) override { LOCK; if (!n) return E_INVALIDARG; *n = count(); return S_OK; }
    HRESULT WINAPI nextNode(IXMLDOMNode **out) override { LOCK; if (!out) return E_INVALIDARG; *out = at(pos); if (*out) pos++; return *out ? S_OK : S_FALSE; }
    HRESULT WINAPI reset() override { pos = 0; return S_OK; }
    HRESULT WINAPI get__newEnum(IUnknown **out) override { if (out) *out = NULL; return E_NOTIMPL; }
    HRESULT WINAPI get_expr(BSTR *out) override { if (out) *out = NULL; return E_NOTIMPL; }
    HRESULT WINAPI put_expr(BSTR) override { return E_NOTIMPL; }
    HRESULT WINAPI get_context(IXMLDOMNode **out) override { if (out) *out = NULL; return E_NOTIMPL; }
    HRESULT WINAPI putref_context(IXMLDOMNode *) override { return E_NOTIMPL; }
    HRESULT WINAPI peekNode(IXMLDOMNode **out) override { LOCK; if (!out) return E_INVALIDARG; *out = at(pos); return *out ? S_OK : S_FALSE; }
    HRESULT WINAPI matches(IXMLDOMNode *, IXMLDOMNode **out) override { if (out) *out = NULL; return E_NOTIMPL; }
    HRESULT WINAPI removeNext(IXMLDOMNode **out) override { if (out) *out = NULL; return E_NOTIMPL; }
    HRESULT WINAPI removeAll() override { return E_NOTIMPL; }
    HRESULT WINAPI clone(IXMLDOMSelection **out) override
    {
        LOCK;
        if (!out) return E_INVALIDARG;
        NodeList *c = new NodeList(doc, parent, live);
        for (auto *i : items) { i->AddRef(); c->items.push_back(i); }
        *out = c;
        return S_OK;
    }
    HRESULT WINAPI getProperty(BSTR, VARIANT *v) override { if (v) tt_VariantInit(v); return E_NOTIMPL; }
    HRESULT WINAPI setProperty(BSTR, VARIANT) override { return E_NOTIMPL; }
};
IXMLDOMNodeList *static_list(const std::vector<xmlNodePtr> &nodes, Document *doc)
{
    NodeList *l = new NodeList(doc, nullptr, false);
    for (xmlNodePtr n : nodes) l->items.push_back(wrap(n, doc));
    return l;
}

struct AttrMap final : IXMLDOMNamedNodeMap {
    LONG refs = 1; Document *doc; xmlNodePtr elem; LONG pos = 0; IXMLDOMNode *owner;
    AttrMap(Document *d, xmlNodePtr e, IXMLDOMNode *o) : doc(d), elem(e), owner(o) { o->AddRef(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (same(iid, IID_IUnknown_) || same(iid, IID_IDispatch_) || same(iid, IID_NamedNodeMap)) { AddRef(); *out = this; return S_OK; }
        *out = NULL; return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) { LOCK; owner->Release(); delete this; } return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (n) *n = 0; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **t) override { if (t) *t = NULL; return E_NOTIMPL; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWNNAME; }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBERNOTFOUND; }
    HRESULT WINAPI getNamedItem(BSTR name, IXMLDOMNode **out) override
    {
        LOCK; if (!out) return E_INVALIDARG;
        xmlAttrPtr a = find_attr(elem, utf8(name));
        *out = a ? wrap((xmlNodePtr)a, doc) : NULL;
        return a ? S_OK : S_FALSE;
    }
    HRESULT WINAPI setNamedItem(IXMLDOMNode *n, IXMLDOMNode **out) override
    {
        IXMLDOMElement *e = (IXMLDOMElement *)wrap(elem, doc);
        IXMLDOMAttribute *a = NULL, *old = NULL;
        HRESULT hr = n && n->QueryInterface(IID_Attribute, (void **)&a) >= 0 ? e->setAttributeNode(a, &old) : E_INVALIDARG;
        if (a) a->Release();
        if (out) { if (hr >= 0 && n) { n->AddRef(); *out = n; } else *out = NULL; }
        if (old) old->Release();
        e->Release();
        return hr;
    }
    HRESULT WINAPI removeNamedItem(BSTR name, IXMLDOMNode **out) override
    {
        LOCK;
        xmlAttrPtr a = find_attr(elem, utf8(name));
        if (out) *out = a ? wrap((xmlNodePtr)a, doc) : NULL;
        if (!a) return S_FALSE;
        xmlUnlinkNode((xmlNodePtr)a); doc->detached.push_back((xmlNodePtr)a);
        return S_OK;
    }
    HRESULT WINAPI get_item(LONG i, IXMLDOMNode **out) override
    {
        LOCK; if (!out) return E_INVALIDARG;
        xmlAttrPtr a = elem->properties; while (a && i > 0) { a = a->next; i--; }
        *out = a && i == 0 ? wrap((xmlNodePtr)a, doc) : NULL;
        return *out ? S_OK : S_FALSE;
    }
    HRESULT WINAPI get_length(LONG *n) override { LOCK; if (!n) return E_INVALIDARG; LONG c = 0; for (xmlAttrPtr a = elem->properties; a; a = a->next) c++; *n = c; return S_OK; }
    HRESULT WINAPI getQualifiedItem(BSTR name, BSTR uri, IXMLDOMNode **out) override
    {
        LOCK; if (!out) return E_INVALIDARG;
        std::string n = utf8(name), u = utf8(uri);
        xmlAttrPtr a = u.empty() ? xmlHasProp(elem, X(n)) : xmlHasNsProp(elem, X(n), X(u));
        *out = a ? wrap((xmlNodePtr)a, doc) : NULL;
        return a ? S_OK : S_FALSE;
    }
    HRESULT WINAPI removeQualifiedItem(BSTR name, BSTR uri, IXMLDOMNode **out) override
    {
        LOCK;
        std::string n = utf8(name), u = utf8(uri);
        xmlAttrPtr a = u.empty() ? xmlHasProp(elem, X(n)) : xmlHasNsProp(elem, X(n), X(u));
        if (out) *out = a ? wrap((xmlNodePtr)a, doc) : NULL;
        if (!a) return S_FALSE;
        xmlUnlinkNode((xmlNodePtr)a); doc->detached.push_back((xmlNodePtr)a);
        return S_OK;
    }
    HRESULT WINAPI nextNode(IXMLDOMNode **out) override { HRESULT hr = get_item(pos, out); if (hr == S_OK) pos++; return hr; }
    HRESULT WINAPI reset() override { pos = 0; return S_OK; }
    HRESULT WINAPI get__newEnum(IUnknown **out) override { if (out) *out = NULL; return E_NOTIMPL; }
};

struct ParseError final : IXMLDOMParseError {
    LONG refs = 1, code, line, pos; std::string reason, src, url;
    ParseError(LONG c, LONG l, LONG p, const std::string &r, const std::string &s, const std::string &u) : code(c), line(l), pos(p), reason(r), src(s), url(u) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (same(iid, IID_IUnknown_) || same(iid, IID_IDispatch_) || same(iid, IID_ParseError)) { AddRef(); *out = this; return S_OK; }
        *out = NULL; return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (n) *n = 0; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **t) override { if (t) *t = NULL; return E_NOTIMPL; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWNNAME; }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBERNOTFOUND; }
    HRESULT WINAPI get_errorCode(LONG *v) override { if (!v) return E_INVALIDARG; *v = code; return code ? S_OK : S_FALSE; }
    HRESULT WINAPI get_url(BSTR *v) override { return str_out(v, bstr8n(url)); }
    HRESULT WINAPI get_reason(BSTR *v) override { if (!code) { if (v) *v = NULL; return S_FALSE; } return str_out(v, bstr8n(reason)); }
    HRESULT WINAPI get_srcText(BSTR *v) override { if (!code) { if (v) *v = NULL; return S_FALSE; } return str_out(v, bstr8n(src)); }
    HRESULT WINAPI get_line(LONG *v) override { if (!v) return E_INVALIDARG; *v = line; return S_OK; }
    HRESULT WINAPI get_linepos(LONG *v) override { if (!v) return E_INVALIDARG; *v = pos; return S_OK; }
    HRESULT WINAPI get_filepos(LONG *v) override { if (!v) return E_INVALIDARG; *v = 0; return S_OK; }
};
struct Implementation final : IXMLDOMImplementation {
    LONG refs = 1;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (same(iid, IID_IUnknown_) || same(iid, IID_IDispatch_) || same(iid, IID_Implementation)) { AddRef(); *out = this; return S_OK; }
        *out = NULL; return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (n) *n = 0; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **t) override { if (t) *t = NULL; return E_NOTIMPL; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return DISP_E_UNKNOWNNAME; }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return DISP_E_MEMBERNOTFOUND; }
    HRESULT WINAPI hasFeature(BSTR f, BSTR v, VARIANT_BOOL *out) override
    {
        std::string a = utf8(f), b = utf8(v);
        for (auto &c : a) c = (char)tolower((unsigned char)c);
        bool yes = (a == "dom" || a == "xml" || a == "ms-dom") && (b.empty() || b == "1.0");
        if (out) *out = yes ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
};

/* ---- NodeImpl members that need the full set of classes ---- */
template <class I> HRESULT WINAPI NodeImpl<I>::get_childNodes(IXMLDOMNodeList **out)
{
    LOCK;
    if (!out) return E_INVALIDARG;
    *out = new NodeList(doc, node, true);
    return S_OK;
}
template <class I> HRESULT WINAPI NodeImpl<I>::get_attributes(IXMLDOMNamedNodeMap **out)
{
    LOCK;
    if (!out) return E_INVALIDARG;
    if (node->type != XML_ELEMENT_NODE) { *out = NULL; return S_FALSE; }
    *out = new AttrMap(doc, node, this);
    return S_OK;
}
template <class I> HRESULT WINAPI NodeImpl<I>::get_ownerDocument(IXMLDOMDocument **out)
{
    if (!out) return E_INVALIDARG;
    if (node->type == XML_DOCUMENT_NODE) { *out = NULL; return S_FALSE; }
    doc->AddRef(); *out = doc;
    return S_OK;
}
template <class I> HRESULT NodeImpl<I>::insert(IXMLDOMNode *child, xmlNodePtr before, IXMLDOMNode **out)
{
    xmlNodePtr c = unwrap(child);
    if (!c) return E_INVALIDARG;
    if (node->type != XML_ELEMENT_NODE && node->type != XML_DOCUMENT_NODE && node->type != XML_DOCUMENT_FRAG_NODE) return E_FAIL;
    if (c->type == XML_ATTRIBUTE_NODE || c->type == XML_DOCUMENT_NODE) return E_FAIL;
    for (xmlNodePtr p = node; p; p = p->parent) if (p == c) return E_FAIL;   /* no cycles */
    if (node->type == XML_DOCUMENT_NODE && c->type == XML_ELEMENT_NODE && xmlDocGetRootElement((xmlDocPtr)node) && c->parent != node) return E_FAIL;
    if (c->doc != node->doc) xmlDOMWrapAdoptNode(NULL, c->doc, c, node->doc, node, 0);
    if (c->type == XML_DOCUMENT_FRAG_NODE) {
        /* a fragment inserts its children */
        while (xmlNodePtr k = c->children) { xmlUnlinkNode(k); link_before(node, k, before); }
    } else {
        xmlUnlinkNode(c);
        link_before(node, c, before);
    }
    if (out) { child->AddRef(); *out = child; }
    return S_OK;
}

/* typed values: dt:dt="bin.base64" etc. (urn:schemas-microsoft-com:datatypes) */
static const char b64c[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
template <class I> HRESULT WINAPI NodeImpl<I>::get_nodeTypedValue(VARIANT *v)
{
    if (!v) return E_INVALIDARG;
    LOCK;
    std::string dt = datatype(), s = content(node);
    tt_VariantInit(v);
    if (dt == "bin.base64" || dt == "bin.hex") {
        std::vector<unsigned char> bytes;
        if (dt == "bin.base64") { uint32_t acc = 0; int bits = 0; for (char c : s) { const char *p = strchr(b64c, c); if (!p || !c) continue; acc = (acc << 6) | (uint32_t)(p - b64c); bits += 6; if (bits >= 8) { bits -= 8; bytes.push_back((unsigned char)(acc >> bits)); } } }
        else { int hi = -1; for (char c : s) { int d = isdigit((unsigned char)c) ? c - '0' : isxdigit((unsigned char)c) ? (tolower(c) - 'a' + 10) : -1; if (d < 0) continue; if (hi < 0) hi = d; else { bytes.push_back((unsigned char)(hi << 4 | d)); hi = -1; } } }
        SAFEARRAYBOUND b = { (ULONG)bytes.size(), 0 };
        typedef SAFEARRAY *(WINAPI *create_fn)(VARTYPE, UINT, SAFEARRAYBOUND *);
        static create_fn create = (create_fn)tt_builtin_lookup("oleaut32", "SafeArrayCreate");
        SAFEARRAY *sa = create(VT_UI1, 1, &b);
        if (!sa) return E_OUTOFMEMORY;
        if (!bytes.empty()) memcpy(sa->pvData, bytes.data(), bytes.size());
        v->vt = VT_ARRAY | VT_UI1; v->parray = sa;
        return S_OK;
    }
    VARIANT str; tt_VariantInit(&str); str.vt = VT_BSTR; str.bstrVal = bstr8n(s);
    VARTYPE to = dt == "int" || dt == "i4" ? VT_I4 : dt == "i8" ? VT_I8 : dt == "ui4" ? VT_UI4 : dt == "boolean" ? VT_BOOL :
                 dt == "r8" || dt == "float" || dt == "number" ? VT_R8 : dt == "r4" ? VT_R4 : VT_BSTR;
    if (to == VT_BOOL) { bool b = s == "1" || s == "true"; tt_VariantClear(&str); v->vt = VT_BOOL; v->boolVal = b ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
    if (to == VT_BSTR) { *v = str; return S_OK; }
    HRESULT hr = tt_VariantChangeType(v, &str, 0, to);
    tt_VariantClear(&str);
    return hr;
}
template <class I> HRESULT WINAPI NodeImpl<I>::put_nodeTypedValue(VARIANT v)
{
    LOCK;
    std::string dt = datatype();
    if ((dt == "bin.base64" || dt == "bin.hex") && v.vt == (VT_ARRAY | VT_UI1) && v.parray) {
        const unsigned char *d = (const unsigned char *)v.parray->pvData; size_t n = v.parray->rgsabound[0].cElements;
        std::string o;
        if (dt == "bin.base64") for (size_t i = 0; i < n; i += 3) {
            uint32_t x = (uint32_t)d[i] << 16 | (i + 1 < n ? (uint32_t)d[i + 1] << 8 : 0) | (i + 2 < n ? d[i + 2] : 0);
            o += b64c[x >> 18]; o += b64c[(x >> 12) & 63]; o += i + 1 < n ? b64c[(x >> 6) & 63] : '='; o += i + 2 < n ? b64c[x & 63] : '=';
        } else { char b[3]; for (size_t i = 0; i < n; i++) { snprintf(b, sizeof b, "%02x", d[i]); o += b; } }
        xmlNodeSetContent(node, X(o));
        return S_OK;
    }
    if (dt == "boolean" && v.vt == VT_BOOL) { xmlNodeSetContent(node, (const xmlChar *)(v.boolVal ? "1" : "0")); return S_OK; }
    std::string s = variant_string(v);
    xmlChar *esc = xmlEncodeSpecialChars(node->doc, X(s));
    xmlNodeSetContent(node, esc); xmlFree(esc);
    return S_OK;
}

/* xml property: MSXML writes "\r\n" after top-level nodes and drops the encoding from the declaration */
template <class I> HRESULT WINAPI NodeImpl<I>::get_xml(BSTR *out)
{
    LOCK;
    if (node->type == XML_DOCUMENT_NODE) {
        std::string s;
        if (doc->has_decl) {
            s = "<?xml version=\"";
            s += doc->xdoc->version ? (const char *)doc->xdoc->version : "1.0";
            s += "\"";
            if (doc->xdoc->standalone == 1) s += " standalone=\"yes\"";
            s += "?>\r\n";
        }
        for (xmlNodePtr c = doc->xdoc->children; c; c = c->next) { s += dump(c); s += "\r\n"; }
        return str_out(out, bstr8n(s));
    }
    if (node->type == XML_ATTRIBUTE_NODE) {
        std::string s = qname(node) + "=\"";
        xmlChar *v = xmlEncodeSpecialChars(node->doc, X(content(node)));
        s += (const char *)v; xmlFree(v); s += "\"";
        return str_out(out, bstr8n(s));
    }
    if (node->type == XML_DOCUMENT_FRAG_NODE) { std::string s; for (xmlNodePtr c = node->children; c; c = c->next) s += dump(c); return str_out(out, bstr8n(s)); }
    return str_out(out, bstr8n(dump(node)));
}

/* XSLPattern (the default selection language of msxml 2.x/3.0 documents) matches element names by
 * their qualified name, whatever their namespace: "UX" finds <UX xmlns="urn:x"> (WiX Burn's manifest
 * reader relies on it). As XPath, every element name test becomes *[name()='qname']. */
static std::string xsl_pattern_to_xpath(const std::string &e)
{
    std::string o;
    char prev = 0;   /* last significant character emitted */
    for (size_t i = 0; i < e.size();) {
        char c = e[i];
        if (c == '\'' || c == '"') {
            size_t j = e.find(c, i + 1);
            if (j == std::string::npos) j = e.size() - 1;
            o.append(e, i, j - i + 1); i = j + 1; prev = 'a';
            continue;
        }
        if (isalpha((unsigned char)c) || c == '_') {
            size_t j = i;
            while (j < e.size() && (isalnum((unsigned char)e[j]) || e[j] == '_' || e[j] == '-' || e[j] == '.' || (e[j] == ':' && j + 1 < e.size() && e[j + 1] != ':'))) j++;
            std::string name = e.substr(i, j - i);
            size_t k = j;
            while (k < e.size() && e[k] == ' ') k++;
            bool func = k < e.size() && e[k] == '(';
            bool axis = k + 1 < e.size() && e[k] == ':' && e[k + 1] == ':';
            bool attr = prev == '@';
            bool op = (name == "and" || name == "or" || name == "div" || name == "mod") && prev && !strchr("/[(@,|", prev);
            if (attr && name.find(':') != std::string::npos) o += "*[name()='" + name + "']";   /* @p:n */
            else if (func || axis || attr || op) o += name;
            else o += "*[name()='" + name + "']";
            i = j; prev = 'a';
            continue;
        }
        o += c;
        if (c != ' ') prev = c;
        i++;
    }
    return o;
}

/* XPath with the namespace prefixes from SelectionNamespaces ("xmlns:a='uri' xmlns:b=\"uri\"") */
static std::vector<xmlNodePtr> xpath(Document *doc, xmlNodePtr ctx, const std::string &expr_in, HRESULT *hr)
{
    std::vector<xmlNodePtr> out;
    std::string expr = doc->sel_lang == "XSLPattern" ? xsl_pattern_to_xpath(expr_in) : expr_in;
    xmlXPathContextPtr x = xmlXPathNewContext(doc->xdoc);
    x->node = ctx;
    const std::string &ns = doc->sel_ns;
    for (size_t p = ns.find("xmlns"); p != std::string::npos; p = ns.find("xmlns", p + 5)) {
        size_t colon = p + 5, eq = ns.find('=', colon);
        if (eq == std::string::npos) break;
        std::string prefix = ns[colon] == ':' ? ns.substr(colon + 1, eq - colon - 1) : "";
        char q = eq + 1 < ns.size() ? ns[eq + 1] : 0;
        size_t end = q ? ns.find(q, eq + 2) : std::string::npos;
        if ((q != '\'' && q != '"') || end == std::string::npos) break;
        if (!prefix.empty()) xmlXPathRegisterNs(x, X(prefix), X(ns.substr(eq + 2, end - eq - 2)));
    }
    xmlXPathObjectPtr r = xmlXPathEvalExpression(X(expr), x);
    if (!r) *hr = E_FAIL;
    else {
        *hr = S_OK;
        if (r->type == XPATH_NODESET && r->nodesetval)
            for (int i = 0; i < r->nodesetval->nodeNr; i++) {
                xmlNodePtr n = r->nodesetval->nodeTab[i];
                if (n->type != XML_NAMESPACE_DECL) out.push_back(n);
            }
        xmlXPathFreeObject(r);
    }
    xmlXPathFreeContext(x);
    return out;
}
template <class I> HRESULT WINAPI NodeImpl<I>::selectNodes(BSTR expr, IXMLDOMNodeList **out)
{
    LOCK;
    if (!out || !expr) return E_INVALIDARG;
    HRESULT hr;
    std::vector<xmlNodePtr> v = xpath(doc, node, utf8(expr), &hr);
    if (hr < 0) { *out = NULL; return hr; }
    *out = static_list(v, doc);
    return S_OK;
}
template <class I> HRESULT WINAPI NodeImpl<I>::selectSingleNode(BSTR expr, IXMLDOMNode **out)
{
    LOCK;
    if (!out || !expr) return E_INVALIDARG;
    HRESULT hr;
    std::vector<xmlNodePtr> v = xpath(doc, node, utf8(expr), &hr);
    if (hr < 0) { *out = NULL; return hr; }
    *out = v.empty() ? NULL : wrap(v[0], doc);
    return v.empty() ? S_FALSE : S_OK;
}

/* ---- Document members ---- */
HRESULT Document::parse(const std::string &bytes, bool force_utf8, VARIANT_BOOL *ok)
{
    if (ok) *ok = VARIANT_FALSE;
    err_code = 0; err_reason.clear(); err_src.clear(); err_line = err_pos = 0;
    size_t s = 0;
    if (bytes.compare(0, 3, "\xEF\xBB\xBF") == 0) s = 3;
    while (s < bytes.size() && isspace((unsigned char)bytes[s])) s++;
    bool decl = bytes.compare(s, 5, "<?xml") == 0;
    int opts = XML_PARSE_NONET | XML_PARSE_NOWARNING | XML_PARSE_NOERROR | (preserve_ws ? 0 : XML_PARSE_NOBLANKS) | (resolve ? XML_PARSE_DTDLOAD : 0);
    xmlParserCtxtPtr ctx = xmlNewParserCtxt();
    xmlDocPtr d = xmlCtxtReadMemory(ctx, bytes.data(), (int)bytes.size(), url.empty() ? NULL : url.c_str(), force_utf8 ? "UTF-8" : NULL, opts);
    if (!d || !xmlDocGetRootElement(d)) {
        const xmlError *e = xmlCtxtGetLastError(ctx);
        err_code = (LONG)0xC00CE501;   /* a generic MSXML parse error code; reason and position say more */
        err_reason = e && e->message ? e->message : "The document is empty or not well-formed.";
        while (!err_reason.empty() && (err_reason.back() == '\n' || err_reason.back() == '\r')) err_reason.pop_back();
        err_line = e ? e->line : 0; err_pos = e ? e->int2 : 0;
        if (e && e->line > 0) {   /* the offending source line */
            size_t p = 0; for (int l = 1; l < e->line && p != std::string::npos; l++) p = bytes.find('\n', p) + 1;
            if (p != std::string::npos && p > 0 && p <= bytes.size()) err_src = bytes.substr(p, bytes.find('\n', p) - p);
            else if (e->line == 1) err_src = bytes.substr(0, bytes.find('\n'));
        }
        if (d) xmlFreeDoc(d);
        xmlFreeParserCtxt(ctx);
        replace(xmlNewDoc((const xmlChar *)"1.0"));   /* a failed load leaves an empty document, as in MSXML */
        has_decl = false;
        return S_FALSE;
    }
    xmlFreeParserCtxt(ctx);
    replace(d);
    has_decl = decl;
    if (ok) *ok = VARIANT_TRUE;
    return S_OK;
}
HRESULT WINAPI Document::load(VARIANT src, VARIANT_BOOL *ok)
{
    LOCK;
    if (ok) *ok = VARIANT_FALSE;
    std::string bytes;
    VARIANT s; tt_VariantInit(&s);
    if (tt_VariantCopyInd_(&s, &src) < 0) return E_INVALIDARG;
    if (s.vt == VT_BSTR) {
        std::string p = utf8(s.bstrVal);
        tt_VariantClear(&s);
        url = p;
        if (!p.compare(0, 7, "http://") || !p.compare(0, 8, "https://")) {
            err_code = (LONG)0x800C0005; err_reason = "Network loads are not supported."; return S_FALSE;
        }
        if (!p.compare(0, 8, "file:///")) p = p.substr(8); else if (!p.compare(0, 7, "file://")) p = p.substr(7);
        char *u = tt_win_to_unix(p.c_str());
        FILE *f = u ? fopen(u, "rb") : NULL;
        free(u);
        if (!f) { err_code = (LONG)0x800C0006; err_reason = "The system cannot locate the object specified."; return S_FALSE; }
        /* MSXML reads the file through CreateFile, which leaves the last error at 0 on success: WiX's dutil
         * checks GetLastError() after selectNodes (ExitOnLastError), so a stale error from an earlier
         * file probe made Burn's bootstrapper fail to load its localization (bug) */
        tt_set_last_error(0);
        char buf[65536]; size_t n;
        while ((n = fread(buf, 1, sizeof buf, f)) > 0) bytes.append(buf, n);
        fclose(f);
    } else if (s.vt == (VT_ARRAY | VT_UI1) && s.parray) {
        bytes.assign((const char *)s.parray->pvData, s.parray->rgsabound[0].cElements);
        tt_VariantClear(&s);
    } else if ((s.vt == VT_UNKNOWN || s.vt == VT_DISPATCH) && s.punkVal) {
        ISequentialStream_ *st = NULL;
        if (s.punkVal->QueryInterface(IID_IStream_, (void **)&st) < 0 && s.punkVal->QueryInterface(IID_ISequentialStream_, (void **)&st) < 0) {
            /* another DOM document: copy its XML */
            IXMLDOMNode *n = NULL;
            if (s.punkVal->QueryInterface(IID_Node, (void **)&n) >= 0) { BSTR x = NULL; n->get_xml(&x); n->Release(); tt_VariantClear(&s); HRESULT hr = parse(utf8(x), true, ok); tt_SysFreeString(x); return hr; }
            tt_VariantClear(&s);
            return E_INVALIDARG;
        }
        char buf[65536]; ULONG got = 0;
        while (st->Read(buf, sizeof buf, &got) >= 0 && got) { bytes.append(buf, got); got = 0; }
        st->Release();
        tt_VariantClear(&s);
        url.clear();
    } else { tt_VariantClear(&s); return E_INVALIDARG; }
    return parse(bytes, false, ok);
}
HRESULT WINAPI Document::save(VARIANT dst)
{
    LOCK;
    xmlChar *mem = NULL; int len = 0;
    const char *enc = xdoc->encoding ? (const char *)xdoc->encoding : "UTF-8";
    xmlDocDumpMemoryEnc(xdoc, &mem, &len, enc);
    std::string out(mem ? (const char *)mem : "", (size_t)len);
    xmlFree(mem);
    /* MSXML writes CRLF line ends */
    std::string crlf; for (char c : out) { if (c == '\n') crlf += '\r'; crlf += c; }
    if (dst.vt == VT_BSTR) {
        char *u = tt_win_to_unix(utf8(dst.bstrVal).c_str());
        FILE *f = u ? fopen(u, "wb") : NULL;
        free(u);
        if (!f) return E_ACCESSDENIED_;
        bool ok = fwrite(crlf.data(), 1, crlf.size(), f) == crlf.size();
        fclose(f);
        return ok ? S_OK : E_FAIL;
    }
    if ((dst.vt == VT_UNKNOWN || dst.vt == VT_DISPATCH) && dst.punkVal) {
        ISequentialStream_ *st = NULL;
        if (dst.punkVal->QueryInterface(IID_IStream_, (void **)&st) < 0 && dst.punkVal->QueryInterface(IID_ISequentialStream_, (void **)&st) < 0) {
            IXMLDOMDocument *other = NULL;
            if (dst.punkVal->QueryInterface(IID_Document, (void **)&other) >= 0) {   /* save into another DOM document */
                BSTR x = NULL; get_xml(&x);
                VARIANT_BOOL ok; other->loadXML(x, &ok);
                tt_SysFreeString(x); other->Release();
                return S_OK;
            }
            return E_INVALIDARG;
        }
        ULONG w = 0;
        HRESULT hr = st->Write(crlf.data(), (ULONG)crlf.size(), &w);
        st->Release();
        return hr;
    }
    return E_INVALIDARG;
}
HRESULT WINAPI Document::get_parseError(IXMLDOMParseError **out)
{
    if (!out) return E_INVALIDARG;
    LOCK;
    *out = new ParseError(err_code, err_line, err_pos, err_reason, err_src, url);
    return S_OK;
}
HRESULT WINAPI Document::get_implementation(IXMLDOMImplementation **out) { if (!out) return E_INVALIDARG; *out = new Implementation(); return S_OK; }
HRESULT WINAPI Document::getElementsByTagName(BSTR name, IXMLDOMNodeList **out)
{
    LOCK;
    if (!out) return E_INVALIDARG;
    std::vector<xmlNodePtr> v; elements_by_tag((xmlNodePtr)xdoc, utf8(name), v);
    *out = static_list(v, this);
    return S_OK;
}

HRESULT create_document(const GUID &iid, void **out)
{
    Document *d = new Document();
    HRESULT hr = d->QueryInterface(iid, out);
    d->Release();
    return hr;
}
/* msxml 2.x/3.0 documents select with XSLPattern unless told otherwise */
HRESULT create_document3(const GUID &iid, void **out)
{
    Document *d = new Document();
    d->sel_lang = "XSLPattern";
    HRESULT hr = d->QueryInterface(iid, out);
    d->Release();
    return hr;
}

} // namespace msx

/* ------------------------------------------------------------------ class registration */

#define DOC_CLSID(tag, a, b, c, ...) static const GUID CLSID_##tag = { a, b, c, { __VA_ARGS__ } }; TT_COM_CLASS(msxml_##tag, CLSID_##tag, msx::create_document)
#define DOC3_CLSID(tag, a, b, c, ...) static const GUID CLSID_##tag = { a, b, c, { __VA_ARGS__ } }; TT_COM_CLASS(msxml_##tag, CLSID_##tag, msx::create_document3)
DOC3_CLSID(DOMDocument_old, 0x2933bf90, 0x7b36, 0x11d2, 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60);          /* Microsoft.XMLDOM */
DOC3_CLSID(FreeThreaded_old, 0x2933bf91, 0x7b36, 0x11d2, 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60);
DOC3_CLSID(DOMDocument, 0xf6d90f11, 0x9c73, 0x11d3, 0xb3, 0x2e, 0x00, 0xc0, 0x4f, 0x99, 0x0b, 0xb4);              /* Msxml2.DOMDocument */
DOC3_CLSID(FreeThreaded, 0xf6d90f12, 0x9c73, 0x11d3, 0xb3, 0x2e, 0x00, 0xc0, 0x4f, 0x99, 0x0b, 0xb4);
DOC3_CLSID(DOMDocument26, 0xf5078f1b, 0xc551, 0x11d3, 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21);
DOC3_CLSID(FreeThreaded26, 0xf5078f1c, 0xc551, 0x11d3, 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21);
DOC3_CLSID(DOMDocument30, 0xf5078f32, 0xc551, 0x11d3, 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21);
DOC3_CLSID(FreeThreaded30, 0xf5078f33, 0xc551, 0x11d3, 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21);
DOC_CLSID(DOMDocument40, 0x88d969c0, 0xf192, 0x11d4, 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5);
DOC_CLSID(FreeThreaded40, 0x88d969c1, 0xf192, 0x11d4, 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5);
DOC_CLSID(DOMDocument60, 0x88d96a05, 0xf192, 0x11d4, 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5);
DOC_CLSID(FreeThreaded60, 0x88d96a06, 0xf192, 0x11d4, 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5);

/* ProgIDs for CLSIDFromProgID (ole32) */
extern void tt_com_register_progid(const char *progid, const GUID *clsid);
__attribute__((constructor)) static void msxml_progids(void)
{
    tt_com_register_progid("Microsoft.XMLDOM", &CLSID_DOMDocument_old);
    tt_com_register_progid("Microsoft.FreeThreadedXMLDOM", &CLSID_FreeThreaded_old);
    tt_com_register_progid("MSXML.DOMDocument", &CLSID_DOMDocument_old);
    tt_com_register_progid("Msxml2.DOMDocument", &CLSID_DOMDocument);
    tt_com_register_progid("Msxml2.FreeThreadedDOMDocument", &CLSID_FreeThreaded);
    tt_com_register_progid("Msxml2.DOMDocument.2.6", &CLSID_DOMDocument26);
    tt_com_register_progid("Msxml2.FreeThreadedDOMDocument.2.6", &CLSID_FreeThreaded26);
    tt_com_register_progid("Msxml2.DOMDocument.3.0", &CLSID_DOMDocument30);
    tt_com_register_progid("Msxml2.FreeThreadedDOMDocument.3.0", &CLSID_FreeThreaded30);
    tt_com_register_progid("Msxml2.DOMDocument.4.0", &CLSID_DOMDocument40);
    tt_com_register_progid("Msxml2.FreeThreadedDOMDocument.4.0", &CLSID_FreeThreaded40);
    tt_com_register_progid("Msxml2.DOMDocument.6.0", &CLSID_DOMDocument60);
    tt_com_register_progid("Msxml2.FreeThreadedDOMDocument.6.0", &CLSID_FreeThreaded60);
}

/* msxml3.dll/msxml6.dll are loaded for their class factories; DllGetClassObject reaches the registry above */
typedef HRESULT (WINAPI *gco_fn)(const GUID *, const GUID *, void **);
static WINAPI HRESULT tt_msxml_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    static gco_fn gco = (gco_fn)tt_builtin_lookup("ole32", "CoGetClassObject");
    typedef HRESULT (WINAPI *cgco_fn)(const GUID *, DWORD, void *, const GUID *, void **);
    return gco ? ((cgco_fn)(void *)gco)(clsid, 1 /* CLSCTX_INPROC_SERVER */, NULL, iid, out) : E_NOTIMPL;
}
static WINAPI HRESULT tt_msxml_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_msxml_DllRegisterServer(void) { return S_OK; }
TT_EXPORTS("msxml3", msxml3, { "DllGetClassObject", (void *)tt_msxml_DllGetClassObject }, { "DllCanUnloadNow", (void *)tt_msxml_DllCanUnloadNow },
    { "DllRegisterServer", (void *)tt_msxml_DllRegisterServer }, { "DllUnregisterServer", (void *)tt_msxml_DllRegisterServer })
TT_EXPORTS("msxml6", msxml6, { "DllGetClassObject", (void *)tt_msxml_DllGetClassObject }, { "DllCanUnloadNow", (void *)tt_msxml_DllCanUnloadNow },
    { "DllRegisterServer", (void *)tt_msxml_DllRegisterServer }, { "DllUnregisterServer", (void *)tt_msxml_DllRegisterServer })
