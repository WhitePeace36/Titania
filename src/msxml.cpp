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
 * boolean), the parse-error object, DTD validation, the per-version second-level properties (ProhibitDTD,
 * MaxElementDepth, ...), XSLT on libxslt (opened at run time). Not supported: async network loads.
 */
#include "oleauto.h"
#include "oaidl.h"
#include "istream.h"
#include "com_server.h"
#include "p2_web_ifaces.h"
#include "util/base64.h"
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "util/fiber_tls.h"
#include "util/file_save.h"
#include "util/filetime.h"
#include "util/stack_room.h"
#include "util/guest_copy.h"
#include "util/peek_len.h"
#include "util/guest_probe.h"
#include <deque>
#include "util/istream_read.h"
#include "util/io_threads.h"
#include "util/disp_result.h"
#include "util/disp_table.h"
#include "util/oleaut_decl.h"
#include "util/rwlock.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/retire_drain.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include <algorithm>
#include <cmath>
#include <locale.h>
#include <memory>
#include <stdarg.h>
#include <string_view>
#include <tuple>
#include <fcntl.h>
#include <unistd.h>
#include <libxml/parser.h>
#include <libxml/tree.h>
#include <libxml/hash.h>
#include <libxml/xpath.h>
#include <libxml/xpathInternals.h>
#include <libxml/xmlerror.h>
#include <libxml/HTMLtree.h>
#include <libxml/xmlsave.h>
#include <libxml/uri.h>
#include <libxml/xmlschemas.h>
#include <libxslt/xsltInternals.h>
#include <libxslt/transform.h>
#include <libxslt/variables.h>
#include <libxslt/imports.h>
#include <libxslt/documents.h>
#include <libxslt/extensions.h>
#include <libxslt/functions.h>
#include <libxslt/extra.h>
#include <libxslt/security.h>
#include <libxslt/xsltutils.h>
#include <libxslt/xsltconfig.h>
#include <dlfcn.h>
#include <sys/stat.h>
#include <stdarg.h>
#include <new>
#include <algorithm>
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <map>

/* Older libxml2 (Ubuntu 24.04 ships 2.9.14): the few newer calls msxml uses, rebuilt from the old
 * API. Built against 2.14+ (Arch), none of this is compiled. */
#if LIBXML_VERSION < 21200
typedef xmlError *xml_error_arg;   /* xmlStructuredErrorFunc took a non-const error before 2.12 */
#else
typedef const xmlError *xml_error_arg;
#endif
#if LIBXML_VERSION < 21300
static int xmlCtxtSetOptions(xmlParserCtxtPtr c, int opts)
{
    int r = xmlCtxtUseOptions(c, opts);   /* resets the derived state (replaceEntities, loadsubset, validate) */
    c->options = opts;                    /* ... but only ever adds bits to options */
    return r;
}
#endif
#if LIBXML_VERSION < 21400
typedef int xmlParserInputFlags;
static xmlParserInputPtr xmlNewInputFromMemory(const char *url, const void *mem, size_t size, xmlParserInputFlags)
{
    if (size > INT_MAX) return NULL;
    xmlParserInputBufferPtr buf = xmlParserInputBufferCreateMem((const char *)mem, (int)size, XML_CHAR_ENCODING_NONE);   /* copies */
    if (!buf) return NULL;
    xmlParserInputPtr in = xmlNewIOInputStream(NULL, buf, XML_CHAR_ENCODING_NONE);
    if (!in) { xmlFreeParserInputBuffer(buf); return NULL; }
    if (url) in->filename = (const char *)xmlStrdup((const xmlChar *)url);
    return in;
}
#endif
/* the encoding the <?xml ?> declaration at bytes[s] names */
static std::string declared_encoding(std::string_view bytes, size_t s)
{
    size_t end = bytes.find("?>", s);
    if (end == std::string_view::npos) return {};
    size_t p = bytes.find("encoding", s);
    if (p == std::string_view::npos || p > end) return {};
    p += 8;
    while (p < end && (bytes[p] == ' ' || bytes[p] == '\t' || bytes[p] == '\r' || bytes[p] == '\n' || bytes[p] == '=')) p++;
    if (p >= end || (bytes[p] != '"' && bytes[p] != '\'')) return {};
    size_t q = bytes.find(bytes[p], p + 1);
    return q == std::string_view::npos || q > end ? std::string() : std::string(bytes.substr(p + 1, q - p - 1));
}

using tt::IUnknown;
HRESULT tt_msxml_read_stream(IUnknown *u, std::string *out);   /* a program's stream to its end (below) */
void *tt_bundled_dlopen(const char *soname, int flags);         /* proton.cpp: Titania's own lib/<arch>/<soname>, else the host's */

namespace msx {

#define MSX_GUID(name, a, b, c, ...) static const GUID name = { a, b, c, { __VA_ARGS__ } }
MSX_GUID(IID_IUnknown_, 0x00000000, 0x0000, 0x0000, 0xc0, 0, 0, 0, 0, 0, 0, 0x46);
MSX_GUID(IID_IDispatch_, 0x00020400, 0x0000, 0x0000, 0xc0, 0, 0, 0, 0, 0, 0, 0x46);
MSX_GUID(IID_IEnumVARIANT_, 0x00020404, 0x0000, 0x0000, 0xc0, 0, 0, 0, 0, 0, 0, 0x46);
MSX_GUID(IID_IStream_, 0x0000000c, 0x0000, 0x0000, 0xc0, 0, 0, 0, 0, 0, 0, 0x46);
MSX_GUID(IID_ISequentialStream_, 0x0c733a30, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
MSX_GUID(IID_IPersistStream_, 0x00000109, 0x0000, 0x0000, 0xc0, 0, 0, 0, 0, 0, 0, 0x46);
MSX_GUID(IID_IPersistStreamInit_, 0x7fd52380, 0x4e07, 0x101b, 0xae, 0x2d, 0x08, 0x00, 0x2b, 0x2e, 0xc7, 0x13);
MSX_GUID(CLSID_DOMDocument2_, 0xf6d90f11, 0x9c73, 0x11d3, 0xb3, 0x2e, 0x00, 0xc0, 0x4f, 0x99, 0x0b, 0xb4);
MSX_GUID(CLSID_DOMDocument60_, 0x88d96a05, 0xf192, 0x11d4, 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5);
#define DOM_IID(name, last) MSX_GUID(name, last, 0x7b36, 0x11d2, 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60)
DOM_IID(IID_Node, 0x2933bf80); DOM_IID(IID_Document, 0x2933bf81); DOM_IID(IID_NodeList, 0x2933bf82); DOM_IID(IID_NamedNodeMap, 0x2933bf83);
DOM_IID(IID_CharacterData, 0x2933bf84); DOM_IID(IID_Attribute, 0x2933bf85); DOM_IID(IID_Element, 0x2933bf86); DOM_IID(IID_Text, 0x2933bf87);
DOM_IID(IID_Comment, 0x2933bf88); DOM_IID(IID_PI, 0x2933bf89); DOM_IID(IID_CDATA, 0x2933bf8a);
DOM_IID(IID_DocumentType, 0x2933bf8b); DOM_IID(IID_IXMLDOMNotation, 0x2933bf8c); DOM_IID(IID_IXMLDOMEntity, 0x2933bf8d);
DOM_IID(IID_EntityRef, 0x2933bf8e);
DOM_IID(IID_Implementation, 0x2933bf8f);
DOM_IID(IID_Document2, 0x2933bf95); DOM_IID(IID_Document3, 0x2933bf96);
MSX_GUID(IID_Fragment, 0x3efaa413, 0x272f, 0x11d2, 0x83, 0x6f, 0x00, 0x00, 0xf8, 0x7a, 0x77, 0x82);
MSX_GUID(IID_IXTLRuntime, 0x3efaa425, 0x272f, 0x11d2, 0x83, 0x6f, 0x00, 0x00, 0xf8, 0x7a, 0x77, 0x82);
MSX_GUID(IID_ParseError, 0x3efaa426, 0x272f, 0x11d2, 0x83, 0x6f, 0x00, 0x00, 0xf8, 0x7a, 0x77, 0x82);
MSX_GUID(IID_IXMLDOMParseError2, 0x3efaa428, 0x272f, 0x11d2, 0x83, 0x6f, 0x00, 0x00, 0xf8, 0x7a, 0x77, 0x82);
MSX_GUID(IID_ParseErrorCollection_, 0x3efaa429, 0x272f, 0x11d2, 0x83, 0x6f, 0x00, 0x00, 0xf8, 0x7a, 0x77, 0x82);
MSX_GUID(IID_IDSOControl_, 0x310afa62, 0x0575, 0x11d2, 0x9c, 0xa9, 0x00, 0x60, 0xb0, 0xec, 0x3d, 0x39);
MSX_GUID(IID_ISchemaItem_, 0x50ea08b3, 0xdd1b, 0x4664, 0x9a, 0x50, 0xc2, 0xf4, 0x0f, 0x4b, 0xd7, 0x9a);
MSX_GUID(IID_ISchema_, 0x50ea08b4, 0xdd1b, 0x4664, 0x9a, 0x50, 0xc2, 0xf4, 0x0f, 0x4b, 0xd7, 0x9a);
MSX_GUID(IID_SchemaCollection, 0x373984c8, 0xb845, 0x449b, 0x91, 0xe7, 0x45, 0xac, 0x83, 0x03, 0x6a, 0xde);
MSX_GUID(IID_SchemaCollection2, 0x50ea08b0, 0xdd1b, 0x4664, 0x9a, 0x50, 0xc2, 0xf4, 0x0f, 0x4b, 0xd7, 0x9a);
MSX_GUID(IID_Selection, 0xaa634fc7, 0x5888, 0x44a7, 0xa2, 0x57, 0x3a, 0x47, 0x15, 0x0d, 0x3a, 0x0e);
MSX_GUID(IID_IDispatchEx_, 0xa6ef9860, 0xc720, 0x11d0, 0x93, 0x37, 0x00, 0xa0, 0xc9, 0x0d, 0xca, 0xa9);
MSX_GUID(IID_IObjectWithSite_, 0xfc4801a3, 0x2ba9, 0x11cf, 0xa2, 0x29, 0x00, 0xaa, 0x00, 0x3d, 0x73, 0x52);
MSX_GUID(IID_IObjectSafety_, 0xcb5bdc81, 0x93c1, 0x11cf, 0x8f, 0x20, 0x00, 0x80, 0x5f, 0x2c, 0xd0, 0x64);
MSX_GUID(IID_IConnectionPointContainer_, 0xb196b284, 0xbab4, 0x101a, 0xb6, 0x9c, 0x00, 0xaa, 0x00, 0x34, 0x1d, 0x07);
MSX_GUID(IID_IConnectionPoint_, 0xb196b286, 0xbab4, 0x101a, 0xb6, 0x9c, 0x00, 0xaa, 0x00, 0x34, 0x1d, 0x07);
MSX_GUID(IID_IEnumConnections_, 0xb196b287, 0xbab4, 0x101a, 0xb6, 0x9c, 0x00, 0xaa, 0x00, 0x34, 0x1d, 0x07);
MSX_GUID(IID_IEnumConnectionPoints_, 0xb196b285, 0xbab4, 0x101a, 0xb6, 0x9c, 0x00, 0xaa, 0x00, 0x34, 0x1d, 0x07);
MSX_GUID(IID_ITypeInfo_, 0x00020401, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
MSX_GUID(IID_IMoniker_, 0x0000000f, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
MSX_GUID(IID_IPropertyNotifySink_, 0x9bfbbc02, 0xeff1, 0x101a, 0x84, 0xed, 0x00, 0xaa, 0x00, 0x34, 0x1d, 0x07);
MSX_GUID(DIID_XMLDOMDocumentEvents_, 0x3efaa427, 0x272f, 0x11d2, 0x83, 0x6f, 0x00, 0x00, 0xf8, 0x7a, 0x77, 0x82);
MSX_GUID(IID_ISupportErrorInfo_, 0xdf0b3d60, 0x548f, 0x101b, 0x8e, 0x65, 0x08, 0x00, 0x2b, 0x2b, 0xd1, 0x19);
MSX_GUID(IID_IServiceProvider_, 0x6d5140c1, 0x7436, 0x11ce, 0x80, 0x34, 0x00, 0xaa, 0x00, 0x60, 0x09, 0xfa);
MSX_GUID(IID_IHTMLDocument2_, 0x332c4425, 0x26cb, 0x11d0, 0xb4, 0x83, 0x00, 0xc0, 0x4f, 0xd9, 0x01, 0x19);
MSX_GUID(SID_SContainerDispatch_, 0xb722be00, 0x4e68, 0x101b, 0xa2, 0xbc, 0x00, 0xaa, 0x00, 0x40, 0x47, 0x70);
MSX_GUID(IID_IOleClientSite_, 0x00000118, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
MSX_GUID(SID_SInternetHostSecurityManager_, 0x3af280b6, 0xcb3f, 0x11d0, 0x89, 0x1e, 0x00, 0xc0, 0x4f, 0xb6, 0xbf, 0xc4);
MSX_GUID(IID_IOleCommandTarget_, 0xb722bccb, 0x4e68, 0x101b, 0xa2, 0xbc, 0x00, 0xaa, 0x00, 0x40, 0x47, 0x70);
MSX_GUID(IID_IPersistMoniker_, 0x79eac9c9, 0xbaf9, 0x11ce, 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b);
MSX_GUID(IID_IProvideClassInfo_, 0xb196b283, 0xbab4, 0x101a, 0xb6, 0x9c, 0x00, 0xaa, 0x00, 0x34, 0x1d, 0x07);
static const GUID GUID_NULL_ = {};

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
struct IXMLDOMEntityReference : IXMLDOMNode {};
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
struct IXMLDOMParseError2 : IXMLDOMParseError {
    M get_errorXPath(BSTR *) = 0; M get_allErrors(IUnknown **) = 0;
    M errorParameters(LONG, BSTR *) = 0; M get_errorParametersCount(LONG *) = 0;
};
struct IXMLDOMParseErrorCollection_ : IDispatch {
    M get_item(LONG, IUnknown **) = 0; M get_length(LONG *) = 0;
    M get_next(IUnknown **) = 0; M reset() = 0; M get__newEnum(IUnknown **) = 0;
};
struct IXMLDOMDocumentType : IXMLDOMNode {
    M get_name(BSTR *) = 0; M get_entities(IXMLDOMNamedNodeMap **) = 0; M get_notations(IXMLDOMNamedNodeMap **) = 0;
};
struct IXMLDOMNotation : IXMLDOMNode {
    M get_publicId(VARIANT *) = 0; M get_systemId(VARIANT *) = 0;
};
struct IXMLDOMEntity : IXMLDOMNode {
    M get_publicId(VARIANT *) = 0; M get_systemId(VARIANT *) = 0; M get_notationName(BSTR *) = 0;
};
struct IXTLRuntime : IXMLDOMNode {
    M uniqueID(IXMLDOMNode *, LONG *) = 0;
    M depth(IXMLDOMNode *, LONG *) = 0;
    M childNumber(IXMLDOMNode *, LONG *) = 0;
    M ancestorChildNumber(BSTR, IXMLDOMNode *, LONG *) = 0;
    M absoluteChildNumber(IXMLDOMNode *, LONG *) = 0;
    M formatIndex(LONG, BSTR, BSTR *) = 0;
    M formatNumber(double, BSTR, BSTR *) = 0;
    M formatDate(VARIANT, BSTR, VARIANT, BSTR *) = 0;
    M formatTime(VARIANT, BSTR, VARIANT, BSTR *) = 0;
};
struct IXMLDOMSchemaCollection : IDispatch {
    M add(BSTR, VARIANT) = 0; M get(BSTR, IXMLDOMNode **) = 0; M remove(BSTR) = 0; M get_length(LONG *) = 0;
    M get_namespaceURI(LONG, BSTR *) = 0; M addCollection(IXMLDOMSchemaCollection *) = 0; M get__newEnum(IUnknown **) = 0;
};
struct IXMLDOMSchemaCollection2 : IXMLDOMSchemaCollection {
    M validate() = 0; M put_validateOnLoad(VARIANT_BOOL) = 0; M get_validateOnLoad(VARIANT_BOOL *) = 0;
    M getSchema(BSTR, void **) = 0; M getDeclaration(IXMLDOMNode *, void **) = 0;
};
struct IXMLDOMImplementation : IDispatch { M hasFeature(BSTR, BSTR, VARIANT_BOOL *) = 0; };
struct ISequentialStream_ : IUnknown { M Read(void *, ULONG, ULONG *) = 0; M Write(const void *, ULONG, ULONG *) = 0; };
struct IDispatchEx_ : IDispatch {
    M GetDispID(BSTR, DWORD, DISPID *) = 0;
    M InvokeEx(DISPID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, IUnknown *) = 0;
    M DeleteMemberByName(BSTR, DWORD) = 0;
    M DeleteMemberByDispID(DISPID) = 0;
    M GetMemberProperties(DISPID, DWORD, DWORD *) = 0;
    M GetMemberName(DISPID, BSTR *) = 0;
    M GetNextDispID(DWORD, DISPID, DISPID *) = 0;
    M GetNameSpaceParent(IUnknown **) = 0;
};
struct IObjectWithSite_ : IUnknown {
    M SetSite(IUnknown *) = 0;
    M GetSite(const GUID &, void **) = 0;
};
struct IObjectSafety_ : IUnknown {
    M GetInterfaceSafetyOptions(const GUID &, DWORD *, DWORD *) = 0;
    M SetInterfaceSafetyOptions(const GUID &, DWORD, DWORD) = 0;
};
struct IServiceProvider_ : IUnknown {
    M QueryService(const GUID &, const GUID &, void **) = 0;
};
struct IOleCommandTarget_ : IUnknown {
    M QueryStatus(const GUID *, ULONG, void *, void *) = 0;
    M Exec(const GUID *, DWORD, DWORD, VARIANT *, VARIANT *) = 0;
};
struct IPersistMoniker_ : IUnknown {
    M GetClassID(GUID *) = 0;
    M IsDirty() = 0;
    M Load(BOOL, IUnknown *, IUnknown *, DWORD) = 0;
    M Save(IUnknown *, IUnknown *, BOOL) = 0;
    M SaveCompleted(IUnknown *, IUnknown *) = 0;
    M GetCurMoniker(IUnknown **) = 0;
};
struct IMoniker_msx_ : IUnknown {
    M GetClassID(GUID *) = 0;
    M IsDirty() = 0;
    M Load(IUnknown *) = 0;
    M Save(IUnknown *, BOOL) = 0;
    M GetSizeMax(uint64_t *) = 0;
    M BindToObject(IUnknown *, IUnknown *, const GUID &, void **) = 0;
    M BindToStorage(IUnknown *, IUnknown *, const GUID &, void **) = 0;
};
struct CONNECTDATA_ { IUnknown *pUnk; DWORD dwCookie; };
struct IEnumConnections_ : IUnknown {
    M Next(ULONG, CONNECTDATA_ *, ULONG *) = 0;
    M Skip(ULONG) = 0;
    M Reset() = 0;
    M Clone(IEnumConnections_ **) = 0;
};
struct IConnectionPoint_;
struct IEnumConnectionPoints_ : IUnknown {
    M Next(ULONG, IConnectionPoint_ **, ULONG *) = 0;
    M Skip(ULONG) = 0;
    M Reset() = 0;
    M Clone(IEnumConnectionPoints_ **) = 0;
};

} // namespace msx
template <> inline constexpr const GUID *tt::disp_iid<msx::IXMLDOMNode> = &msx::IID_Node;
template <> inline constexpr const GUID *tt::disp_iid<msx::IXMLDOMElement> = &msx::IID_Element;
template <> inline constexpr const GUID *tt::disp_iid<msx::IXMLDOMAttribute> = &msx::IID_Attribute;
template <> inline constexpr const GUID *tt::disp_iid<msx::IXMLDOMSchemaCollection> = &msx::IID_SchemaCollection;
namespace msx {

/* names, numbers and argument names of the interfaces (msxml2.h, msxml2did.h) */
static constexpr tt::DispMember kIXMLDOMNode[] = {
    TT_DISP_GET(IXMLDOMNode, nodeName, 2), TT_DISP_PROP(IXMLDOMNode, nodeValue, 3), TT_DISP_GET(IXMLDOMNode, nodeType, 4),
    TT_DISP_GET(IXMLDOMNode, parentNode, 6), TT_DISP_GET(IXMLDOMNode, childNodes, 7), TT_DISP_GET(IXMLDOMNode, firstChild, 8),
    TT_DISP_GET(IXMLDOMNode, lastChild, 9), TT_DISP_GET(IXMLDOMNode, previousSibling, 10),
    TT_DISP_GET(IXMLDOMNode, nextSibling, 11), TT_DISP_GET(IXMLDOMNode, attributes, 12),
    TT_DISP_METHOD(IXMLDOMNode, insertBefore, " newChild refChild", 13),
    TT_DISP_METHOD(IXMLDOMNode, replaceChild, " newChild oldChild", 14),
    TT_DISP_METHOD(IXMLDOMNode, removeChild, " childNode", 15), TT_DISP_METHOD(IXMLDOMNode, appendChild, " newChild", 16),
    TT_DISP_METHOD(IXMLDOMNode, hasChildNodes, "", 17), TT_DISP_GET(IXMLDOMNode, ownerDocument, 18),
    TT_DISP_METHOD(IXMLDOMNode, cloneNode, " deep", 19), TT_DISP_GET(IXMLDOMNode, nodeTypeString, 21),
    TT_DISP_PROP(IXMLDOMNode, text, 24), TT_DISP_GET(IXMLDOMNode, specified, 22), TT_DISP_GET(IXMLDOMNode, definition, 23),
    TT_DISP_PROP(IXMLDOMNode, nodeTypedValue, 25), TT_DISP_PROP(IXMLDOMNode, dataType, 26), TT_DISP_GET(IXMLDOMNode, xml, 27),
    TT_DISP_METHOD(IXMLDOMNode, transformNode, " stylesheet", 28), TT_DISP_METHOD(IXMLDOMNode, selectNodes, " queryString", 29),
    TT_DISP_METHOD(IXMLDOMNode, selectSingleNode, " queryString", 30), TT_DISP_GET(IXMLDOMNode, parsed, 31),
    TT_DISP_GET(IXMLDOMNode, namespaceURI, 32), TT_DISP_GET(IXMLDOMNode, prefix, 33), TT_DISP_GET(IXMLDOMNode, baseName, 34),
    TT_DISP_METHOD(IXMLDOMNode, transformNodeToObject, " stylesheet outputObject", 35),
};
static constexpr tt::DispMember kIXMLDOMDocument[] = {
    TT_DISP_GET(IXMLDOMDocument, doctype, 38), TT_DISP_GET(IXMLDOMDocument, implementation, 39),
    TT_DISP_GET(IXMLDOMDocument, documentElement, 40),
    tt::disp_putref<&IXMLDOMDocument::putref_documentElement>("documentElement", 40),
    TT_DISP_METHOD(IXMLDOMDocument, createElement, " tagName", 41),
    TT_DISP_METHOD(IXMLDOMDocument, createDocumentFragment, "", 42),
    TT_DISP_METHOD(IXMLDOMDocument, createTextNode, " data", 43), TT_DISP_METHOD(IXMLDOMDocument, createComment, " data", 44),
    TT_DISP_METHOD(IXMLDOMDocument, createCDATASection, " data", 45),
    TT_DISP_METHOD(IXMLDOMDocument, createProcessingInstruction, " target data", 46),
    TT_DISP_METHOD(IXMLDOMDocument, createAttribute, " name", 47),
    TT_DISP_METHOD(IXMLDOMDocument, createEntityReference, " name", 49),
    TT_DISP_METHOD(IXMLDOMDocument, getElementsByTagName, " tagName", 50),
    TT_DISP_METHOD(IXMLDOMDocument, createNode, " Type name namespaceURI", 54),
    TT_DISP_METHOD(IXMLDOMDocument, nodeFromID, " idString", 56), TT_DISP_METHOD(IXMLDOMDocument, load, " xmlSource", 58),
    TT_DISP_GET(IXMLDOMDocument, readyState, -525), TT_DISP_GET(IXMLDOMDocument, parseError, 59),
    TT_DISP_GET(IXMLDOMDocument, url, 60), TT_DISP_PROP(IXMLDOMDocument, async, 61),
    TT_DISP_METHOD(IXMLDOMDocument, abort, "", 62), TT_DISP_METHOD(IXMLDOMDocument, loadXML, " bstrXML", 63),
    TT_DISP_METHOD(IXMLDOMDocument, save, " destination", 64), TT_DISP_PROP(IXMLDOMDocument, validateOnParse, 65),
    TT_DISP_PROP(IXMLDOMDocument, resolveExternals, 66), TT_DISP_PROP(IXMLDOMDocument, preserveWhiteSpace, 67),
    tt::disp_put<&IXMLDOMDocument::put_onreadystatechange>("onreadystatechange", 68),
    tt::disp_put<&IXMLDOMDocument::put_ondataavailable>("ondataavailable", 69),
    tt::disp_put<&IXMLDOMDocument::put_ontransformnode>("ontransformnode", 70),
};
static constexpr tt::DispMember kIXMLDOMDocument2[] = {
    TT_DISP_GET(IXMLDOMDocument2, namespaces, 200), TT_DISP_GET(IXMLDOMDocument2, schemas, 201),
    tt::disp_putref<&IXMLDOMDocument2::putref_schemas>("schemas", 201), TT_DISP_METHOD(IXMLDOMDocument2, validate, "", 202),
    TT_DISP_METHOD(IXMLDOMDocument2, setProperty, " name value", 203),
    TT_DISP_METHOD(IXMLDOMDocument2, getProperty, " name", 204),
};
static constexpr tt::DispMember kIXMLDOMDocument3[] = {
    TT_DISP_METHOD(IXMLDOMDocument3, validateNode, " node", 207),
    TT_DISP_METHOD(IXMLDOMDocument3, importNode, " node deep", 208),
};
static constexpr tt::DispMember kIXMLDOMElement[] = {
    TT_DISP_GET(IXMLDOMElement, tagName, 97), TT_DISP_METHOD(IXMLDOMElement, getAttribute, " name", 99),
    TT_DISP_METHOD(IXMLDOMElement, setAttribute, " name value", 100),
    TT_DISP_METHOD(IXMLDOMElement, removeAttribute, " name", 101),
    TT_DISP_METHOD(IXMLDOMElement, getAttributeNode, " name", 102),
    TT_DISP_METHOD(IXMLDOMElement, setAttributeNode, " DOMAttribute", 103),
    TT_DISP_METHOD(IXMLDOMElement, removeAttributeNode, " DOMAttribute", 104),
    TT_DISP_METHOD(IXMLDOMElement, getElementsByTagName, " tagName", 105), TT_DISP_METHOD(IXMLDOMElement, normalize, "", 106),
};
static constexpr tt::DispMember kIXMLDOMAttribute[] = {
    TT_DISP_GET(IXMLDOMAttribute, name, 118), TT_DISP_PROP(IXMLDOMAttribute, value, 120),
};
static constexpr tt::DispMember kIXMLDOMCharacterData[] = {
    TT_DISP_PROP(IXMLDOMCharacterData, data, 109), TT_DISP_GET(IXMLDOMCharacterData, length, 110),
    TT_DISP_METHOD(IXMLDOMCharacterData, substringData, " offset count", 111),
    TT_DISP_METHOD(IXMLDOMCharacterData, appendData, " data", 112),
    TT_DISP_METHOD(IXMLDOMCharacterData, insertData, " offset data", 113),
    TT_DISP_METHOD(IXMLDOMCharacterData, deleteData, " offset count", 114),
    TT_DISP_METHOD(IXMLDOMCharacterData, replaceData, " offset count data", 115),
};
static constexpr tt::DispMember kIXMLDOMText[] = {
    TT_DISP_METHOD(IXMLDOMText, splitText, " offset", 123),
};
static constexpr tt::DispMember kIXMLDOMProcessingInstruction[] = {
    TT_DISP_GET(IXMLDOMProcessingInstruction, target, 127), TT_DISP_PROP(IXMLDOMProcessingInstruction, data, 128),
};
static constexpr tt::DispMember kIXMLDOMDocumentType[] = {
    TT_DISP_GET(IXMLDOMDocumentType, name, 131), TT_DISP_GET(IXMLDOMDocumentType, entities, 132),
    TT_DISP_GET(IXMLDOMDocumentType, notations, 133),
};
static constexpr tt::DispMember kIXMLDOMNotation[] = {
    TT_DISP_GET(IXMLDOMNotation, publicId, 136), TT_DISP_GET(IXMLDOMNotation, systemId, 137),
};
static constexpr tt::DispMember kIXMLDOMEntity[] = {
    TT_DISP_GET(IXMLDOMEntity, publicId, 140), TT_DISP_GET(IXMLDOMEntity, systemId, 141),
    TT_DISP_GET(IXMLDOMEntity, notationName, 142),
};
static constexpr tt::DispMember kIXTLRuntime[] = {
    TT_DISP_METHOD(IXTLRuntime, uniqueID, " pNode", 186), TT_DISP_METHOD(IXTLRuntime, depth, " pNode", 187),
    TT_DISP_METHOD(IXTLRuntime, childNumber, " pNode", 188),
    TT_DISP_METHOD(IXTLRuntime, ancestorChildNumber, " bstr pNode", 189),
    TT_DISP_METHOD(IXTLRuntime, absoluteChildNumber, " pNode", 190),
    TT_DISP_METHOD(IXTLRuntime, formatIndex, " lIndex bstr", 191),
    TT_DISP_METHOD(IXTLRuntime, formatNumber, " dblNumber bstr", 192),
    TT_DISP_METHOD(IXTLRuntime, formatDate, " var1 bstr var2?", 193),
    TT_DISP_METHOD(IXTLRuntime, formatTime, " var1 bstr var2?", 194),
};
static constexpr tt::DispMember kIXMLDOMNodeList[] = {
    tt::disp_get<&IXMLDOMNodeList::get_item>("item index", 0), TT_DISP_GET(IXMLDOMNodeList, length, 74),
    TT_DISP_METHOD(IXMLDOMNodeList, nextNode, "", 76), TT_DISP_METHOD(IXMLDOMNodeList, reset, "", 77),
    TT_DISP_GET(IXMLDOMNodeList, _newEnum, -4),
};
static constexpr tt::DispMember kIXMLDOMSelection[] = {
    TT_DISP_PROP(IXMLDOMSelection, expr, 11), TT_DISP_GET(IXMLDOMSelection, context, 12),
    tt::disp_putref<&IXMLDOMSelection::putref_context>("context", 12), TT_DISP_METHOD(IXMLDOMSelection, peekNode, "", 13),
    TT_DISP_METHOD(IXMLDOMSelection, matches, " pNode", 14), TT_DISP_METHOD(IXMLDOMSelection, removeNext, "", 15),
    TT_DISP_METHOD(IXMLDOMSelection, removeAll, "", 16), TT_DISP_METHOD(IXMLDOMSelection, clone, "", 17),
    TT_DISP_METHOD(IXMLDOMSelection, getProperty, " name", 18), TT_DISP_METHOD(IXMLDOMSelection, setProperty, " name value", 19),
};
static constexpr tt::DispMember kIXMLDOMNamedNodeMap[] = {
    TT_DISP_METHOD(IXMLDOMNamedNodeMap, getNamedItem, " name", 83),
    TT_DISP_METHOD(IXMLDOMNamedNodeMap, setNamedItem, " newItem", 84),
    TT_DISP_METHOD(IXMLDOMNamedNodeMap, removeNamedItem, " name", 85),
    tt::disp_get<&IXMLDOMNamedNodeMap::get_item>("item index", 0), TT_DISP_GET(IXMLDOMNamedNodeMap, length, 74),
    TT_DISP_METHOD(IXMLDOMNamedNodeMap, getQualifiedItem, " baseName namespaceURI", 87),
    TT_DISP_METHOD(IXMLDOMNamedNodeMap, removeQualifiedItem, " baseName namespaceURI", 88),
    TT_DISP_METHOD(IXMLDOMNamedNodeMap, nextNode, "", 89), TT_DISP_METHOD(IXMLDOMNamedNodeMap, reset, "", 90),
    TT_DISP_GET(IXMLDOMNamedNodeMap, _newEnum, -4),
};
static constexpr tt::DispMember kIXMLDOMParseError[] = {
    TT_DISP_GET(IXMLDOMParseError, errorCode, 0), TT_DISP_GET(IXMLDOMParseError, url, 178),
    TT_DISP_GET(IXMLDOMParseError, reason, 179), TT_DISP_GET(IXMLDOMParseError, srcText, 180),
    TT_DISP_GET(IXMLDOMParseError, line, 181), TT_DISP_GET(IXMLDOMParseError, linepos, 182),
    TT_DISP_GET(IXMLDOMParseError, filepos, 183),
};
static constexpr tt::DispMember kIXMLDOMParseError2[] = {
    TT_DISP_GET(IXMLDOMParseError2, errorXPath, 189), TT_DISP_GET(IXMLDOMParseError2, allErrors, 186),
    TT_DISP_METHOD(IXMLDOMParseError2, errorParameters, " index", 187),
    TT_DISP_GET(IXMLDOMParseError2, errorParametersCount, 188),
};
static constexpr tt::DispMember kIXMLDOMParseErrorCollection_[] = {
    tt::disp_get<&IXMLDOMParseErrorCollection_::get_item>("item index", 0), TT_DISP_GET(IXMLDOMParseErrorCollection_, length, 192),
    TT_DISP_GET(IXMLDOMParseErrorCollection_, next, 193), TT_DISP_METHOD(IXMLDOMParseErrorCollection_, reset, "", 194),
    TT_DISP_GET(IXMLDOMParseErrorCollection_, _newEnum, -4),
};
static constexpr tt::DispMember kIXMLDOMImplementation[] = {
    TT_DISP_METHOD(IXMLDOMImplementation, hasFeature, " feature version", 145),
};
static constexpr tt::DispMember kIXMLDOMSchemaCollection[] = {
    TT_DISP_METHOD(IXMLDOMSchemaCollection, add, " namespaceURI var", 3),
    TT_DISP_METHOD(IXMLDOMSchemaCollection, get, " namespaceURI", 4),
    TT_DISP_METHOD(IXMLDOMSchemaCollection, remove, " namespaceURI", 5), TT_DISP_GET(IXMLDOMSchemaCollection, length, 6),
    tt::disp_get<&IXMLDOMSchemaCollection::get_namespaceURI>("namespaceURI index", 0),
    TT_DISP_METHOD(IXMLDOMSchemaCollection, addCollection, " otherCollection", 8),
    TT_DISP_GET(IXMLDOMSchemaCollection, _newEnum, -4),
};
static constexpr tt::DispMember kIXMLDOMSchemaCollection2[] = {   /* without getSchema and getDeclaration: E_NOTIMPL, untyped */
    TT_DISP_METHOD(IXMLDOMSchemaCollection2, validate, "", 1419), TT_DISP_PROP(IXMLDOMSchemaCollection2, validateOnLoad, 1420),
};
/* the table of an interface; a failed method's HRESULT is Invoke's result (recorded: createElement 80004005, save 80070003) */
template <class I> inline constexpr tt::DispTable kDom = {};
#define DOM_TABLE(I, base) template <> inline constexpr tt::DispTable kDom<I> = { k##I, std::size(k##I), base, true }
DOM_TABLE(IXMLDOMNode, nullptr);
DOM_TABLE(IXMLDOMDocument, &kDom<IXMLDOMNode>);
DOM_TABLE(IXMLDOMDocument2, &kDom<IXMLDOMDocument>);
DOM_TABLE(IXMLDOMDocument3, &kDom<IXMLDOMDocument2>);
DOM_TABLE(IXMLDOMElement, &kDom<IXMLDOMNode>);
DOM_TABLE(IXMLDOMAttribute, &kDom<IXMLDOMNode>);
DOM_TABLE(IXMLDOMCharacterData, &kDom<IXMLDOMNode>);
DOM_TABLE(IXMLDOMText, &kDom<IXMLDOMCharacterData>);
DOM_TABLE(IXMLDOMProcessingInstruction, &kDom<IXMLDOMNode>);
DOM_TABLE(IXMLDOMDocumentType, &kDom<IXMLDOMNode>);
DOM_TABLE(IXMLDOMNotation, &kDom<IXMLDOMNode>);
DOM_TABLE(IXMLDOMEntity, &kDom<IXMLDOMNode>);
DOM_TABLE(IXTLRuntime, &kDom<IXMLDOMNode>);
DOM_TABLE(IXMLDOMNodeList, nullptr);
DOM_TABLE(IXMLDOMSelection, &kDom<IXMLDOMNodeList>);
DOM_TABLE(IXMLDOMNamedNodeMap, nullptr);
DOM_TABLE(IXMLDOMParseError, nullptr);
DOM_TABLE(IXMLDOMParseError2, &kDom<IXMLDOMParseError>);
DOM_TABLE(IXMLDOMParseErrorCollection_, nullptr);
DOM_TABLE(IXMLDOMImplementation, nullptr);
DOM_TABLE(IXMLDOMSchemaCollection, nullptr);
DOM_TABLE(IXMLDOMSchemaCollection2, &kDom<IXMLDOMSchemaCollection>);
template <> inline constexpr tt::DispTable kDom<IXMLDOMComment> = kDom<IXMLDOMCharacterData>;
template <> inline constexpr tt::DispTable kDom<IXMLDOMCDATASection> = kDom<IXMLDOMText>;
template <> inline constexpr tt::DispTable kDom<IXMLDOMDocumentFragment> = kDom<IXMLDOMNode>;
template <> inline constexpr tt::DispTable kDom<IXMLDOMEntityReference> = kDom<IXMLDOMNode>;

struct MsxTypeInfo final : ITypeInfo {
    LONG refs = 1;
    GUID iid;
    const char *name;
    int tkind;
    MsxTypeInfo(const GUID &g, const char *n, int tk = 4 /* TKIND_DISPATCH */) : iid(g), name(n), tkind(tk) {}
    static BSTR bstr_a(const char *s)
    {
        if (!s) return tt_SysAllocString((const WCHAR *)u"");
        std::u16string u;
        for (const char *p = s; *p; ++p) u.push_back((unsigned char)*p);
        return tt_alloc_bstr(u);
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        const GUID *p = tt_refiid_ptr(riid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_POINTER;
        if (memcmp(p, &IID_IUnknown_, sizeof(GUID)) == 0 || memcmp(p, &IID_ITypeInfo_, sizeof(GUID)) == 0) { AddRef(); *out = this; return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI GetTypeAttr(TYPEATTR **ppTypeAttr) override
    {
        if (!ppTypeAttr || !tt_poke_zero(ppTypeAttr, sizeof(*ppTypeAttr))) return E_POINTER;
        auto *ta = (TYPEATTR *)tt_heap_alloc(sizeof(TYPEATTR), true);
        if (!ta) return E_OUTOFMEMORY;
        ta->guid = iid;
        ta->typekind = tkind;
        ta->cbAlignment = (WORD)sizeof(void *);
        ta->wTypeFlags = (tkind == 5 /* TKIND_COCLASS */) ? 0x0002 : (0x0040 | 0x1000);
        if (!tt_poke_copy(ppTypeAttr, &ta, sizeof ta)) { tt_heap_free(ta); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetTypeComp(ITypeComp **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        return (HRESULT)0x8002802B; /* TYPE_E_ELEMENTNOTFOUND */
    }
    HRESULT WINAPI GetFuncDesc(UINT, FUNCDESC **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        return (HRESULT)0x8002802B;
    }
    HRESULT WINAPI GetVarDesc(UINT, VARDESC **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        return (HRESULT)0x8002802B;
    }
    HRESULT WINAPI GetNames(MEMBERID, BSTR *, UINT, UINT *pc) override
    {
        if (!pc || !tt_mem_writable(pc, sizeof(UINT))) return E_POINTER;
        *pc = 0;
        return (HRESULT)0x8002802B;
    }
    HRESULT WINAPI GetRefTypeOfImplType(UINT, HREFTYPE *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(HREFTYPE))) return E_POINTER;
        *p = 0;
        return (HRESULT)0x8002802B;
    }
    HRESULT WINAPI GetImplTypeFlags(UINT, INT *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(INT))) return E_POINTER;
        *p = 0;
        return (HRESULT)0x8002802B;
    }
    HRESULT WINAPI GetIDsOfNames(WCHAR **names, UINT count, MEMBERID *ids) override
    {
        if (!names || !count || !ids) return E_INVALIDARG;
        if (!tt_probe_read_array(names, count, sizeof(WCHAR *)) || !tt_probe_write_array(ids, count, sizeof(MEMBERID)))
            return E_POINTER;
        for (UINT i = 0; i < count; i++) ids[i] = -1;
        return DISP_E_UNKNOWNNAME;
    }
    HRESULT WINAPI Invoke(void *pv, MEMBERID memid, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *argerr) override
    {
        if (!pv || !tt_probe_com_iface(pv, 7, true)) return E_INVALIDARG;
        GUID g = GUID_NULL_;
        tt::AppCall app;
        return ((IDispatch *)pv)->Invoke(memid, g, 0, flags, dp, res, ei, argerr);
    }
    HRESULT WINAPI GetDocumentation(MEMBERID memid, BSTR *pName, BSTR *pDoc, DWORD *pHelpCtx, BSTR *pHelpFile) override
    {
        if (pName && !tt_mem_writable(pName, sizeof(BSTR))) return E_POINTER;
        if (pDoc && !tt_mem_writable(pDoc, sizeof(BSTR))) return E_POINTER;
        if (pHelpCtx && !tt_mem_writable(pHelpCtx, sizeof(DWORD))) return E_POINTER;
        if (pHelpFile && !tt_mem_writable(pHelpFile, sizeof(BSTR))) return E_POINTER;
        if (pName) *pName = nullptr;
        if (pDoc) *pDoc = nullptr;
        if (pHelpCtx) *pHelpCtx = 0;
        if (pHelpFile) *pHelpFile = nullptr;
        if (memid == -1) {
            if (pName) {
                BSTR b = bstr_a(name);
                if (!b) return E_OUTOFMEMORY;
                if (!tt_probe_poke_copy(pName, &b, sizeof(b))) { tt_SysFreeString(b); return E_POINTER; }
            }
            return S_OK;
        }
        return (HRESULT)0x8002802B;
    }
    HRESULT WINAPI GetDllEntry(MEMBERID, int, BSTR *a, BSTR *b, WORD *c) override
    {
        if (a && tt_mem_writable(a, sizeof(BSTR))) *a = nullptr;
        if (b && tt_mem_writable(b, sizeof(BSTR))) *b = nullptr;
        if (c && tt_mem_writable(c, sizeof(WORD))) *c = 0;
        return (HRESULT)0x800288BD; /* TYPE_E_BADMODULEKIND */
    }
    HRESULT WINAPI GetRefTypeInfo(HREFTYPE, ITypeInfo **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        return (HRESULT)0x8002802B;
    }
    HRESULT WINAPI AddressOfMember(MEMBERID, int, void **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        return (HRESULT)0x800288BD;
    }
    HRESULT WINAPI CreateInstance(IUnknown *, const GUID &, void **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(void *))) return E_POINTER;
        *p = nullptr;
        return (HRESULT)0x800288BD;
    }
    HRESULT WINAPI GetMops(MEMBERID memid, BSTR *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(BSTR))) return E_POINTER;
        *p = nullptr;
        switch (memid) {
        case -1: return S_OK; /* MEMBERID_NIL: no marshaling opcodes */
        default: return (HRESULT)0x8002802B; /* TYPE_E_ELEMENTNOTFOUND */
        }
    }
    HRESULT WINAPI GetContainingTypeLib(ITypeLib **p, UINT *idx) override
    {
        if (p && tt_mem_writable(p, sizeof(void *))) *p = nullptr;
        if (idx && tt_mem_writable(idx, sizeof(UINT))) *idx = 0;
        return (HRESULT)0x8002801D; /* TYPE_E_LIBNOTREGISTERED */
    }
    void WINAPI ReleaseTypeAttr(TYPEATTR *p) override { if (p) tt_heap_free(p); }
    void WINAPI ReleaseFuncDesc(FUNCDESC *p) override { if (p) tt_heap_free(p); }
    void WINAPI ReleaseVarDesc(VARDESC *p) override { if (p) tt_heap_free(p); }
};

static HRESULT make_msx_typeinfo(UINT i, const GUID &iid, const char *name, ITypeInfo **ti, int tk = 4)
{
    if (!ti || !tt_mem_writable(ti, sizeof(void *))) return E_POINTER;
    *ti = nullptr;
    if (i != 0) return (HRESULT)0x8002000B; /* DISP_E_BADINDEX */
    auto *t = new (std::nothrow) MsxTypeInfo(iid, name, tk);
    if (!t) return E_OUTOFMEMORY;
    *ti = t;
    return S_OK;
}
struct IProvideClassInfo_ : IUnknown {
    M GetClassInfo(ITypeInfo **) = 0;
};
struct IPersistStreamInit_ : IUnknown {
    M GetClassID(GUID *) = 0;
    M IsDirty() = 0;
    M Load(IUnknown *) = 0;
    M Save(IUnknown *, BOOL) = 0;
    M GetSizeMax(ULONGLONG *) = 0;
    M InitNew() = 0;
};
#undef M

static HRESULT msx_dispex_props(const tt::DispTable *tbl, DISPID id, DWORD fetch, DWORD *out);
static HRESULT msx_dispex_name(const tt::DispTable *tbl, DISPID id, BSTR *out);
static HRESULT msx_dispex_next(const tt::DispTable *tbl, DWORD grfdex, DISPID id, DISPID *pid, LONG coll_len, DISPID coll_base);

template <class T>
static inline HRESULT qi_poke_out(void **out, T *p)
{
    void *raw = p;
    if (!tt_probe_poke_copy(out, &raw, sizeof raw)) {
        if (p) p->Release();
        return E_POINTER;
    }
    return S_OK;
}

template <class Owner, bool ZeroResOnErr = true> struct MsxDispExTearOff final : IDispatchEx_ {
    Owner *owner;
    explicit MsxDispExTearOff(Owner *o) : owner(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return owner->AddRef(); }
    ULONG WINAPI TT_NOSP Release() override { return owner->Release(); }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return owner->GetTypeInfo(i, l, t); }
    HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *id) override { return owner->GetIDsOfNames(r, n, c, l, id); }
    HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *ae) override
    {
        if (!ZeroResOnErr || !res || !tt_mem_writable(res, sizeof(VARIANT))) return owner->Invoke(id, r, l, f, p, res, e, ae);
        tt::DispResult out(res);   /* it can be one of the arguments */
        *res = {};
        return owner->Invoke(id, r, l, f, p, res, e, ae);
    }
    HRESULT WINAPI TT_NOSP GetDispID(BSTR name, DWORD, DISPID *pid) override
    {
        if (!pid || !tt_mem_writable(pid, sizeof(DISPID))) return E_POINTER;
        *pid = -1;
        if (!name) return E_INVALIDARG;
        WCHAR *nm = name;
        return owner->GetIDsOfNames(GUID_NULL_, &nm, 1, 0, pid);
    }
    HRESULT WINAPI InvokeEx(DISPID id, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, IUnknown *) override
    {
        return owner->Invoke(id, GUID_NULL_, l, f, p, res, e, nullptr);
    }
    HRESULT WINAPI DeleteMemberByName(BSTR, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI DeleteMemberByDispID(DISPID) override { return E_NOTIMPL; }
    HRESULT WINAPI GetMemberProperties(DISPID id, DWORD fetch, DWORD *out) override
    {
        return msx_dispex_props(owner->msx_disp_table(), id, fetch, out);
    }
    HRESULT WINAPI GetMemberName(DISPID id, BSTR *out) override
    {
        return msx_dispex_name(owner->msx_disp_table(), id, out);
    }
    /* Win11 26100 (S147-RP-25): DOMDocument/non-collection msxml6 IDispatchEx::GetNextDispID returns E_NOTIMPL. */
    HRESULT WINAPI GetNextDispID(DWORD, DISPID, DISPID *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetNameSpaceParent(IUnknown **) override { return E_NOTIMPL; }
};

static bool parse_nonneg_index(const WCHAR *s, LONG *out)
{
    std::u16string str;
    if (!tt_read_guest_wstr(s, str, 12) || str.empty()) return false;
    LONG v = 0;
    for (char16_t c : str) {
        if (c < u'0' || c > u'9') return false;
        if (v > (0x7fffffff - (c - u'0')) / 10) return false;
        v = v * 10 + (c - u'0');
    }
    *out = v;
    return true;
}

std::string utf8(const WCHAR *w);
static bool safe_utf8(const WCHAR *w, std::string *out);
static void release_com_safe(void *p) { tt::com_release_safe(static_cast<IUnknown *>(p)); }

template <class Owner> struct MsxCollDispExTearOff final : IDispatchEx_ {
    static constexpr DISPID COLL_BASE = 0x000f4240;
    static constexpr DISPID DISP_LENGTH = 0x0000004a;
    Owner *owner;
    explicit MsxCollDispExTearOff(Owner *o) : owner(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return owner->AddRef(); }
    ULONG WINAPI TT_NOSP Release() override { return owner->Release(); }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return owner->GetTypeInfo(i, l, t); }
    HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *id) override { return owner->GetIDsOfNames(r, n, c, l, id); }
    HRESULT WINAPI Invoke(DISPID id, const GUID &g, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *ae) override
    {
        if (!tt_mem_writable(res, sizeof(VARIANT))) res = nullptr;
        tt::DispResult result(res);
        if (id == 0 /* DISPID_VALUE */) {
            if (!p || !tt_mem_readable(p, sizeof(DISPPARAMS)) || p->cArgs != 1) return (HRESULT)0x8002000Eu /* DISP_E_BADPARAMCOUNT */;
            if (!p->rgvarg || !tt_mem_readable(p->rgvarg, sizeof(VARIANT))) return E_INVALIDARG;
            tt::SelfPin<IUnknown> self_pin(owner);
            VARIANT iv; tt_VariantInit(&iv);
            if (tt_VariantChangeType(&iv, &p->rgvarg[0], 0, VT_I4) < 0) return DISP_E_TYPEMISMATCH;
            IXMLDOMNode *n = nullptr;
            HRESULT hr = owner->get_item(iv.lVal, &n);
            if (hr < 0) return hr;
            if (res && tt_mem_writable(res, sizeof(VARIANT))) { tt_VariantInit(res); res->vt = VT_DISPATCH; res->pdispVal = n; }
            else if (n) n->Release();
            return S_OK;
        }
        if (id == DISP_LENGTH) {
            if (!(f & 2 /* DISPATCH_PROPERTYGET */)) return DISP_E_MEMBERNOTFOUND;
            LONG len = 0;
            HRESULT hr = owner->get_length(&len);
            if (hr < 0) return hr;
            if (res && tt_mem_writable(res, sizeof(VARIANT))) { tt_VariantInit(res); res->vt = VT_I4; res->lVal = len; }
            return S_OK;
        }
        if (id >= COLL_BASE) {
            IXMLDOMNode *n = nullptr;
            HRESULT hr = owner->get_item(id - COLL_BASE, &n);
            if (hr < 0) return hr;
            if (res && tt_mem_writable(res, sizeof(VARIANT))) { tt_VariantInit(res); res->vt = VT_DISPATCH; res->pdispVal = n; }
            else if (n) n->Release();
            return S_OK;
        }
        return owner->Invoke(id, g, l, f, p, res, e, ae);
    }
    HRESULT WINAPI TT_NOSP GetDispID(BSTR name, DWORD, DISPID *pid) override
    {
        if (!pid || !tt_mem_writable(pid, sizeof(DISPID))) return E_POINTER;
        *pid = -1;
        if (!name) return E_INVALIDARG;
        LONG idx = 0;
        if (parse_nonneg_index(name, &idx)) {
            if (idx > 0x7fffffff - COLL_BASE) return DISP_E_UNKNOWNNAME;
            *pid = COLL_BASE + idx;
            return S_OK;
        }
        return owner->GetIDsOfNames(GUID_NULL_, &name, 1, 0, pid);
    }
    HRESULT WINAPI InvokeEx(DISPID id, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, IUnknown *) override
    {
        return Invoke(id, GUID_NULL_, l, f, p, res, e, nullptr);
    }
    HRESULT WINAPI DeleteMemberByName(BSTR, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI DeleteMemberByDispID(DISPID) override { return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetMemberProperties(DISPID id, DWORD fetch, DWORD *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(DWORD))) return E_POINTER;
        if (id >= COLL_BASE) {
            LONG len = 0;
            if (owner->get_length(&len) >= 0 && id - COLL_BASE < len) {
                /* fdexPropCanGet | CannotPut | CannotPutRef | CannotCall | CannotConstruct | CannotSourceEvents */
                *out = (0x0001u | 0x0008u | 0x0020u | 0x0200u | 0x0800u | 0x2000u) & fetch;
                return S_OK;
            }
            *out = 0;
            return DISP_E_MEMBERNOTFOUND;
        }
        return msx_dispex_props(owner->msx_disp_table(), id, fetch, out);
    }
    HRESULT WINAPI GetMemberName(DISPID id, BSTR *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(BSTR))) return E_POINTER;
        if (id >= COLL_BASE) {
            BSTR zero = NULL;
            if (!tt_poke_copy(out, &zero, sizeof zero)) return E_POINTER;
            LONG len = 0;
            if (owner->get_length(&len) >= 0 && id - COLL_BASE < len) {
                char buf[32];
                snprintf(buf, sizeof buf, "%ld", (long)(id - COLL_BASE));
                WCHAR *w = tt_u2w(buf, -1);
                BSTR b = w ? tt_SysAllocString(w) : NULL;
                free(w);
                if (!b) return E_OUTOFMEMORY;
                if (!tt_poke_copy(out, &b, sizeof b)) { tt_SysFreeString(b); return E_POINTER; }
                return S_OK;
            }
            return DISP_E_MEMBERNOTFOUND;
        }
        return msx_dispex_name(owner->msx_disp_table(), id, out);
    }
    HRESULT WINAPI GetNextDispID(DWORD grfdex, DISPID id, DISPID *pid) override
    {
        LONG len = 0;
        if (owner->get_length(&len) < 0 || len < 0) len = 0;
        return msx_dispex_next(owner->msx_disp_table(), grfdex, id, pid, len, COLL_BASE);
    }
    HRESULT WINAPI GetNameSpaceParent(IUnknown **) override { return E_NOTIMPL; }
};

IXTLRuntime *create_xtl_runtime(IXMLDOMNode *owner);

/* ---- helpers ---- */
/* Lock hierarchy (strict, never inverted):
 *   1. Document::mu (per-Document recursive mutex; multiple docs locked in ascending pointer order)
 *   2. msx_misc_lock (standalone objects: SchemaCache, XslTemplate, XslProcessor, StaticNamedNodeMap, enums)
 *   3. doc_pin_lock (read-mostly rwlock guarding u->doc / DocNamespacesCollection::doc reparenting & teardown)
 *   4. g_wrapper_shards[64] (LEAF 64-shard rwlock for wrapper/Document lookup table) */
tt::CallMutex msx_misc_lock;
pthread_rwlock_t doc_pin_lock = PTHREAD_RWLOCK_INITIALIZER;
struct Document;
struct NodeUnk;
static Document *doc_try_pin(Document *d);
static void doc_lock_pin_push(Document *d, uintptr_t fp, unsigned *at_out);
static void doc_unlock_unpin_pop(Document *d, unsigned at);
extern "C" void tt_msx_misc_unlock_unwind(void *v);
extern "C" void tt_msx_doc_unlock_unwind(void *p);
static void doc_unlock_unpin_extra(Document *d);
static Document *node_unk_doc_read(NodeUnk *u);
static Document *unwrap_pin_entry(const void *p, NodeUnk **out_unk);
/* every call also starts with no external loads allowed; parse, validate and transform set their own policy */
#define LOCK auto lock_ = this->msx_acquire_lock()
bool same(const GUID &a, const GUID &b) { return !memcmp(&a, &b, sizeof a); }
BSTR bstr8(const xmlChar *s) { return tt_alloc_bstr_utf8_len((const char *)s, s ? strlen((const char *)s) : 0); }
BSTR bstr8n(const std::string &s) { return tt_alloc_bstr_utf8_len(s.data(), s.size()); }

static void msx_collect_disp_members(const tt::DispTable *tbl, std::vector<std::tuple<DISPID, std::string, DWORD>> &out)
{
    for (const tt::DispTable *t = tbl; t; t = t->base) {
        for (size_t i = 0; i < t->n; i++) {
            const tt::DispMember &m = t->m[i];
            const char *sp = m.sig ? strchr(m.sig, ' ') : nullptr;
            std::string nm = m.sig ? (sp ? std::string(m.sig, (size_t)(sp - m.sig)) : std::string(m.sig)) : std::string();
            DWORD can = 0;
            if (m.kind & tt::DISP_GET) can |= 0x0001u;
            if (m.kind & tt::DISP_PUT) can |= 0x0004u;
            if (m.kind & tt::DISP_PUTREF) can |= 0x0010u;
            if (m.kind & tt::DISP_METHOD) can |= 0x0100u;
            bool merged = false;
            for (auto &e : out) {
                if (std::get<0>(e) == m.id) {
                    std::get<2>(e) |= can;
                    if (std::get<1>(e).empty() && !nm.empty()) std::get<1>(e) = std::move(nm);
                    merged = true;
                    break;
                }
            }
            if (!merged) out.emplace_back(m.id, std::move(nm), can);
        }
    }
    for (auto &e : out) {
        DWORD can = std::get<2>(e);
        DWORD props = 0x0800u | 0x2000u; /* CannotConstruct | CannotSourceEvents */
        props |= (can & 0x0001u) ? 0x0001u : 0x0002u;
        props |= (can & 0x0004u) ? 0x0004u : 0x0008u;
        props |= (can & 0x0010u) ? 0x0010u : 0x0020u;
        props |= (can & 0x0100u) ? 0x0100u : 0x0200u;
        std::get<2>(e) = props;
    }
}
static HRESULT msx_dispex_props(const tt::DispTable *tbl, DISPID id, DWORD fetch, DWORD *out)
{
    if (!out || !tt_mem_writable(out, sizeof(DWORD))) return E_POINTER;
    *out = 0;
    std::vector<std::tuple<DISPID, std::string, DWORD>> members;
    msx_collect_disp_members(tbl, members);
    for (const auto &e : members) {
        if (std::get<0>(e) == id) {
            *out = std::get<2>(e) & fetch;
            return S_OK;
        }
    }
    return DISP_E_MEMBERNOTFOUND;
}
static HRESULT msx_dispex_name(const tt::DispTable *tbl, DISPID id, BSTR *out)
{
    if (!out || !tt_poke_zero(out, sizeof(*out))) return E_POINTER;
    std::vector<std::tuple<DISPID, std::string, DWORD>> members;
    msx_collect_disp_members(tbl, members);
    for (const auto &e : members) {
        if (std::get<0>(e) == id) {
            BSTR b = bstr8n(std::get<1>(e));
            if (!b) return E_OUTOFMEMORY;
            if (!tt_poke_copy(out, &b, sizeof b)) { tt_SysFreeString(b); return E_POINTER; }
            return S_OK;
        }
    }
    return DISP_E_MEMBERNOTFOUND;
}
static HRESULT msx_dispex_next(const tt::DispTable *tbl, DWORD grfdex, DISPID id, DISPID *pid, LONG coll_len, DISPID coll_base)
{
    (void)grfdex;
    if (!pid || !tt_mem_writable(pid, sizeof(DISPID))) return E_POINTER;
    *pid = -1;
    std::vector<std::tuple<DISPID, std::string, DWORD>> members;
    msx_collect_disp_members(tbl, members);
    if (id == -1 /* DISPID_STARTENUM */) {
        if (!members.empty()) { *pid = std::get<0>(members[0]); return S_OK; }
        if (coll_len > 0) { *pid = coll_base; return S_OK; }
        return S_FALSE;
    }
    if (coll_len > 0 && id >= coll_base) {
        LONG idx = id - coll_base;
        if (idx >= 0 && idx + 1 < coll_len) { *pid = coll_base + idx + 1; return S_OK; }
        return S_FALSE;
    }
    for (size_t i = 0; i < members.size(); i++) {
        if (std::get<0>(members[i]) == id) {
            if (i + 1 < members.size()) { *pid = std::get<0>(members[i + 1]); return S_OK; }
            if (coll_len > 0) { *pid = coll_base; return S_OK; }
            return S_FALSE;
        }
    }
    return S_FALSE;
}
std::string utf8(const WCHAR *w)
{
    if (!w) return {};
    char *u = tt_w2u(w, -1);
    if (!u) return {};
    std::string s;
    size_t n = strlen(u);
    if (tt::try_str_reserve(s, n)) s.assign(u, n);
    free(u);
    return s;
}
const xmlChar *X(const std::string &s) { return (const xmlChar *)s.c_str(); }
HRESULT str_out(BSTR *out, BSTR v) { if (!out || !tt_probe_poke_copy(out, &v, sizeof(v))) { tt_SysFreeString(v); return E_INVALIDARG; } return S_OK; }
static inline HRESULT msx_poke_bstr(BSTR *out, BSTR b, HRESULT bad = E_POINTER)
{
    if (!b) return E_OUTOFMEMORY;
    if (!out || !tt_probe_poke_copy(out, &b, sizeof(b))) { tt_SysFreeString(b); return bad; }
    return S_OK;
}
template <class OutT, class ObjT>
static inline HRESULT msx_poke_com(OutT **out, ObjT *obj, HRESULT null_hr = E_OUTOFMEMORY, HRESULT bad = E_POINTER)
{
    if (!obj) {
        OutT *nil = nullptr;
        return (out && tt_probe_poke_copy(out, &nil, sizeof(nil))) ? null_hr : bad;
    }
    OutT *p = static_cast<OutT *>(obj);
    if (!out || !tt_probe_poke_copy(out, &p, sizeof(p))) { obj->Release(); return bad; }
    return S_OK;
}
static bool safe_utf8(const WCHAR *w, std::string *out)
{
    if (!w) { out->clear(); return true; }
    std::u16string tmp;
    if (!tt_peek_guest_wstr(w, tmp, false) || tmp.size() > (size_t)INT_MAX) return false;
    if (tmp.empty()) { out->clear(); return true; }
    char *u = tt_w2u((const WCHAR *)tmp.c_str(), (int)tmp.size());
    if (!u) return false;
    size_t n = strlen(u);
    bool ok = tt::try_str_reserve(*out, n);
    if (ok) out->assign(u, n);
    free(u);
    return ok;
}
static bool read_guest_bstr(BSTR d, std::u16string &out, bool *oom = nullptr)
{
    out.clear();
    if (oom) *oom = false;
    if (!d) return true;
    if ((uintptr_t)d < 4 || !tt_mem_readable((const uint8_t *)d - 4, 4 + sizeof(WCHAR))) return false;
    uint32_t bytes = 0;
    if (!tt_probe_peek_copy(&bytes, (const uint8_t *)d - 4, 4)) return false;
    size_t len = bytes / 2;
    if (len) {
        size_t nbytes = 0;
        if (!tt::checked_mul(len, sizeof(WCHAR), &nbytes) || !tt_mem_readable(d, nbytes)) return false;
        if (!tt_probe_try_resize_str(out, len)) { if (oom) *oom = true; return false; }
        if (!tt_probe_peek_copy(&out[0], d, nbytes)) { out.clear(); return false; }
    }
    return true;
}
static locale_t c_num_locale()
{
    static const locale_t loc = newlocale(LC_NUMERIC_MASK, "C", (locale_t)0);
    return loc;
}
static double c_strtod(const char *s, char **end)
{
    locale_t loc = c_num_locale();
    return loc ? strtod_l(s, end, loc) : strtod(s, end);
}
static int c_snprintf(char *buf, size_t sz, const char *fmt, ...)
{
    locale_t loc = c_num_locale();
    locale_t prev = loc ? uselocale(loc) : (locale_t)0;
    va_list ap;
    va_start(ap, fmt);
    int r = vsnprintf(buf, sz, fmt, ap);
    va_end(ap);
    if (prev) uselocale(prev);
    return r;
}
static bool probe_com_slots3(const void *p)
{
    return tt_probe_com_iface(p, 3, true);
}
static inline HRESULT qi_guest_local(IUnknown *u, const GUID &iid, void **out)
{
    GUID g = iid;
    tt::AppCall app;
    return u->QueryInterface(g, out);
}
std::string qname(xmlNodePtr n)
{
    std::string s;
    if ((n->type == XML_ELEMENT_NODE || n->type == XML_ATTRIBUTE_NODE) && n->ns && n->ns->prefix) {
        s = (const char *)n->ns->prefix; s += ':';
    }
    if (n->name) s += (const char *)n->name;
    return s;
}
/* the <?xml ...?> declaration: a processing instruction "xml" that is the document's first child, as in MSXML */
bool is_xml_pi(xmlNodePtr n) { return n->type == XML_PI_NODE && n->name && !strcmp((const char *)n->name, "xml"); }
bool is_xml_decl(xmlNodePtr n) { return n && is_xml_pi(n) && n->parent && n->parent->type == XML_DOCUMENT_NODE; }
std::string content(xmlNodePtr n) { xmlChar *c = xmlNodeGetContent(n); std::string s = c ? (const char *)c : ""; xmlFree(c); return s; }
/* text a comment ("--", a final '-') or a processing instruction ("?>") cannot hold: Windows refuses it (E_INVALIDARG) */
static bool ends_markup(int type, const std::string &s)
{
    if (type == XML_COMMENT_NODE) return s.find("--") != std::string::npos || (!s.empty() && s.back() == '-');
    return type == XML_PI_NODE && s.find("?>") != std::string::npos;
}
static std::string normalize_xml_lf(const std::string &in)
{
    std::string out;
    out.reserve(in.size());
    for (size_t i = 0; i < in.size(); i++) {
        if (in[i] == '\r') {
            out.push_back('\n');
            if (i + 1 < in.size() && in[i + 1] == '\n') i++;
        } else {
            out.push_back(in[i]);
        }
    }
    return out;
}
static std::string lf_to_crlf(const std::string &in)
{
    std::string out;
    out.reserve(in.size() + 8);
    for (size_t i = 0; i < in.size(); i++) {
        if (in[i] == '\n' && (i == 0 || in[i - 1] != '\r')) out.push_back('\r');
        out.push_back(in[i]);
    }
    return out;
}
std::string dump(xmlNodePtr n)
{
    xmlBufferPtr b = xmlBufferCreate();
    if (!b) return "";
    xmlNodeDump(b, n->doc, n, 0, 0);
    const xmlChar *c = xmlBufferContent(b);
    std::string s = c ? std::string((const char *)c, (size_t)xmlBufferLength(b)) : std::string();
    xmlBufferFree(b);
    return lf_to_crlf(s);
}
std::string variant_string(const VARIANT &v)
{
    VARIANT r; tt_VariantInit(&r);
    if (tt_VariantChangeType(&r, &v, 0x2 /* VARIANT_ALPHABOOL */, VT_BSTR) < 0) return "";
    std::string s = utf8(r.bstrVal); tt_VariantClear(&r);
    return s;
}

HRESULT tt_VariantCopyInd_(VARIANT *d, const VARIANT *s)
{
    if (!d || !s) return E_INVALIDARG;
    const VARIANT *cur = s;
    bool deref_var = false;
    VARIANT cur_v{};
    for (;;) {
        if (!tt_probe_peek_copy(&cur_v, cur, sizeof(cur_v))) return E_INVALIDARG;
        if (cur_v.vt == (VT_VARIANT | VT_BYREF)) {
            if (deref_var || !cur_v.byref) return E_INVALIDARG;
            deref_var = true;
            cur = (const VARIANT *)cur_v.byref;
            continue;
        }
        if ((cur_v.vt == VT_UNKNOWN || cur_v.vt == VT_DISPATCH) && cur_v.punkVal) {
            if (!probe_com_slots3(cur_v.punkVal)) return E_INVALIDARG;
        } else if (cur_v.vt == (VT_UNKNOWN | VT_BYREF) || cur_v.vt == (VT_DISPATCH | VT_BYREF)) {
            void *p = nullptr;
            if (!cur_v.byref || !tt_probe_peek_copy(&p, cur_v.byref, sizeof(p))) return E_INVALIDARG;
            if (p && !probe_com_slots3(p)) return E_INVALIDARG;
            cur_v.vt = (VARTYPE)(cur_v.vt & ~VT_BYREF);
            cur_v.punkVal = (IUnknown *)p;
        } else if (cur_v.vt & VT_ARRAY) {
            SAFEARRAY *sa_p = nullptr;
            if (cur_v.vt & VT_BYREF) {
                if (!cur_v.byref || !tt_probe_peek_copy(&sa_p, cur_v.byref, sizeof(sa_p))) return E_INVALIDARG;
                cur_v.vt = (VARTYPE)(cur_v.vt & ~VT_BYREF);
                cur_v.parray = sa_p;
            } else {
                sa_p = cur_v.parray;
            }
            if (sa_p) {
                SAFEARRAY sa{};
                if (!tt_probe_peek_copy(&sa, sa_p, sizeof(sa))) return E_INVALIDARG;
                if (sa.cDims == 1 && sa.cbElements == 1) {
                    size_t n = sa.rgsabound[0].cElements;
                    if (n && (!sa.pvData || !tt_mem_readable(sa.pvData, n))) return E_INVALIDARG;
                }
            }
        }
        break;
    }
    tt::AppCall app;
    return tt_VariantCopyInd(d, &cur_v);
}
static void addref_com_safe(IUnknown *p) { if (p && probe_com_slots3(p)) { tt::AppCall app; p->AddRef(); } }
static void free_bstr_safe(void *p) { tt_SysFreeString(static_cast<BSTR>(p)); }
static void unaccess_sa_safe(void *p)
{
    typedef HRESULT (WINAPI *unaccess_fn)(SAFEARRAY *);
    static void *slot_;
    unaccess_fn const fn = (unaccess_fn)tt_cached_builtin(&slot_, "oleaut32", "SafeArrayUnaccessData");
    if (fn && p && !tt_unwind_ending) fn(static_cast<SAFEARRAY *>(p));
}
static HRESULT read_byte_safearray(SAFEARRAY *sa_in, tt::TryBuf *out)
{
    if (out) out->clear();
    if (!sa_in || !out) return E_INVALIDARG;
    typedef HRESULT (WINAPI *access_fn)(SAFEARRAY *, void **);
    static void *access_slot_;
    access_fn const fn_access = (access_fn)tt_cached_builtin(&access_slot_, "oleaut32", "SafeArrayAccessData");
    if (!fn_access) return E_FAIL;
    void *pv = nullptr;
    HRESULT ahr = fn_access(sa_in, &pv);
    if (ahr < 0) return ahr;
    tt::UnwindUndo sa_undo(sa_in, unaccess_sa_safe);
    SAFEARRAY sa{};
    if (!tt_probe_peek_copy(&sa, sa_in, sizeof(sa)) || sa.cDims != 1 || sa.cbElements != 1) {
        sa_undo.end();
        unaccess_sa_safe(sa_in);
        return E_INVALIDARG;
    }
    size_t n = sa.rgsabound[0].cElements;
    if (!n) {
        sa_undo.end();
        unaccess_sa_safe(sa_in);
        return S_OK;
    }
    if (!pv || !tt_mem_readable(pv, n)) {
        sa_undo.end();
        unaccess_sa_safe(sa_in);
        return E_INVALIDARG;
    }
    tt::TryBuf tmp;
    char chunk[2048];
    const char *src = static_cast<const char *>(pv);
    HRESULT hr = S_OK;
    for (size_t off = 0; off < n; ) {
        size_t take = n - off < sizeof(chunk) ? (n - off) : sizeof(chunk);
        if (!tt_probe_peek_copy(chunk, src + off, take)) { hr = E_INVALIDARG; break; }
        if (!tmp.append(chunk, take)) { hr = E_OUTOFMEMORY; break; }
        off += take;
    }
    sa_undo.end();
    unaccess_sa_safe(sa_in);
    if (hr < 0) return hr;
    out->swap(tmp);
    return S_OK;
}
static void free_var_box_safe(void *p)
{
    auto *vp = static_cast<VARIANT *>(p);
    if (!vp) return;
    VARIANT v = *vp;
    delete vp;
    if (!tt_unwind_ending) { tt::AppCall app; tt_VariantClear(&v); }
}
static void destroy_sa_safe(void *p)
{
    typedef HRESULT (WINAPI *destroy_fn)(SAFEARRAY *);
    static void *slot_;
    destroy_fn const fn = (destroy_fn)tt_cached_builtin(&slot_, "oleaut32", "SafeArrayDestroy");
    if (fn && p) fn(static_cast<SAFEARRAY *>(p));
}
/* every live wrapper -> (NodeUnk*, Document*), sharded across 64 cache-line-aligned rwlock shards so
 * independent DOMDocuments never serialize on node wrapper creation/destruction */
using WrapperMap = std::unordered_map<const void *, std::pair<NodeUnk *, Document *>>;
struct alignas(64) WrapperShard {
    pthread_rwlock_t lock = PTHREAD_RWLOCK_INITIALIZER;
    WrapperMap *map = nullptr;
    alignas(WrapperMap) unsigned char map_buf[sizeof(WrapperMap)];
};
WrapperShard g_wrapper_shards[64];
static inline WrapperShard &wrapper_shard(const void *p)
{
    uintptr_t h = (uintptr_t)p >> 4;
    h ^= h >> 6;
    return g_wrapper_shards[h & 63];
}
void wrapper_add(const void *w, NodeUnk *u, Document *d)
{
    WrapperShard &sh = wrapper_shard(w);
    tt::ScopedWrLock wl(sh.lock);
    if (!sh.map) sh.map = new (sh.map_buf) WrapperMap();
    if (sh.map) {
        auto it = sh.map->find(w);
        if (it != sh.map->end()) it->second = { u, d };
        else if (tt::try_hash_insert_probe(*sh.map)) sh.map->emplace(w, std::make_pair(u, d));
    }
}
void wrapper_remove(const void *w)
{
    WrapperShard &sh = wrapper_shard(w);
    tt::ScopedWrLock wl(sh.lock);
    if (sh.map) sh.map->erase(w);
}
bool is_wrapper(const void *w)
{
    WrapperShard &sh = wrapper_shard(w);
    tt::ScopedRdLock rl(sh.lock);
    return sh.map && sh.map->count(w);
}
/* tree links without libxml2's text-node merging (xmlAddChild & co. free a merged node) */
void set_doc(xmlNodePtr root, xmlDocPtr d)
{
    if (!root || root->doc == d) return;
    std::vector<xmlNodePtr> stk;
    stk.push_back(root);
    while (!stk.empty()) {
        xmlNodePtr n = stk.back();
        stk.pop_back();
        if (!n || n->doc == d) continue;
        n->doc = d;
        for (xmlNodePtr c = n->children; c; c = c->next)
            if (c->doc != d) stk.push_back(c);
        if (n->type == XML_ELEMENT_NODE)
            for (xmlAttrPtr a = n->properties; a; a = a->next)
                if (a->doc != d) stk.push_back((xmlNodePtr)a);
    }
}
void link_before(xmlNodePtr parent, xmlNodePtr child, xmlNodePtr before)
{
    if (child == before) return;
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

/* a local file named by a Windows path or a file: URL, opened for reading. MSXML treats file: URLs
 * as percent-escaped (with raw fallback) and plain paths as literal (with %XX fallback). Only regular
 * files: a FIFO or a device behind a mapped drive would block or never end. */
static FILE *open_regular(const char *path)
{
    if (!path) return NULL;
    int fd;
    do { fd = ::open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return NULL;
    struct stat st;
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        return NULL;
    }
    int fl = ::fcntl(fd, F_GETFL, 0);
    if (fl >= 0) ::fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    FILE *f = fdopen(fd, "rb");
    if (!f) ::close(fd);
    return f;
}
FILE *open_url(std::string u)
{
    std::string dec, raw;
    bool is_file = false;
    if (!tt_file_url_to_win_path_u8(u, &dec, &raw, &is_file)) return NULL;   /* no network/non-file loads */
    const std::string &first = is_file ? dec : raw;
    const std::string &second = is_file ? raw : dec;
    FILE *f = NULL;
    if (!first.empty()) {
        char *path = tt_win_to_unix(first.c_str());
        f = open_regular(path);
        free(path);
    }
    if (!f && !second.empty() && second != first) {
        char *path = tt_win_to_unix(second.c_str());
        f = open_regular(path);
        free(path);
    }
    return f;
}
static std::string read_all(FILE *f)
{
    std::string bytes; std::vector<char> buf(65536); size_t n;
    while ((n = fread(buf.data(), 1, buf.size(), f)) > 0) {
        if (n > bytes.max_size() - bytes.size()) {
            bytes.clear();
            break;
        }
        bytes.append(buf.data(), n);
    }
    fclose(f);
    return bytes;
}
/* The base URL libxml2 gets for a document loaded from the Windows path or URL p. MSXML resolves relative
 * references (external DTDs and entities, xsl:import/include, document(), xs:import) against the document's
 * location; libxml2 resolves URLs only, so C:\dir\s.xsl becomes file:///C:/dir/s.xsl (a UNC path
 * file://server/share/..., a relative path stays relative with forward slashes). What libxml2 resolves comes
 * back to the loaders below as a file: URL that open_url maps through the drives. Other schemes stay as given. */
std::string base_url(const std::string &p)
{
    if (p.empty()) return p;
    std::string dec, raw;
    bool is_file = false;
    if (!tt_file_url_to_win_path_u8(p, &dec, &raw, &is_file)) return p;
    std::string w = is_file ? dec : raw;
    for (char &c : w) if (c == '\\') c = '/';
    xmlChar *e = xmlURIEscapeStr((const xmlChar *)w.c_str(), (const xmlChar *)"/:");
    std::string esc = e ? (const char *)e : w;
    xmlFree(e);
    if (w.size() >= 2 && w[0] == '/' && w[1] == '/') return "file:" + esc;   /* //server/share/x */
    if (w.size() >= 2 && w[1] == ':') return "file:///" + esc;              /* C:/dir/x */
    return esc;
}

/* What a document may load besides itself (external DTDs and entities, xsl:import/include, document()):
 * the switches of the document whose operation runs on this thread (parse, validate, transform). Every
 * external load of libxml2 goes through msx_entity_loader, which applies them and reads through open_url;
 * other users of libxml2 in the process (no policy set) keep the loader they had. */
struct LoadPolicy {
    bool resolve, prohibit_dtd;
    bool schema_imports;   /* only the main document of an xs:import/include; nothing it references */
};
static tt::FiberVal<const LoadPolicy *> load_policy;
/* the loader goes in with the first policy, not at start: libxml2 (and ICU and libstdc++ behind it) loads on first
 * use (src/hostlibs.cpp), and a constructor here made every process load it (review 207b: ~2 ms per start) */
static void msx_install_loader(void);
static pthread_once_t loader_once = PTHREAD_ONCE_INIT;
static bool loader_installed = false;
static WINAPI __attribute__((noinline, cold)) void msx_ensure_loader(void)
{
    pthread_once(&loader_once, msx_install_loader);
    __atomic_store_n(&loader_installed, true, __ATOMIC_RELEASE);
}
struct PolicyScope {
    const LoadPolicy *prev;
    __attribute__((always_inline)) explicit PolicyScope(const LoadPolicy *p) : prev(load_policy.get())
    {
        if (__builtin_expect(!__atomic_load_n(&loader_installed, __ATOMIC_ACQUIRE), 0))
            msx_ensure_loader();
        load_policy.set(p);
    }
    __attribute__((always_inline)) ~PolicyScope() { load_policy.set(prev); }
};
static const LoadPolicy no_loads = { false, true };
static xmlExternalEntityLoader host_loader;
static void prohibit_subset(void *c, const xmlChar *, const xmlChar *, const xmlChar *) { xmlStopParser((xmlParserCtxtPtr)c); }
static xmlParserInputPtr msx_entity_loader(const char *url, const char *id, xmlParserCtxtPtr ctxt)
{
    const LoadPolicy *p = load_policy.get();
    if (!p) return host_loader ? host_loader(url, id, ctxt) : NULL;
    if (!p->resolve || !url) return NULL;   /* ResolveExternals off: nothing outside the document is read */
    if (p->schema_imports) {
        /* libxml2 reads an imported schema with NOENT (xmlschemas.c): the schema file itself is read
         * (nothing on the parser's input stack yet), its external DTD and entities are not, its own entities
         * are not substituted, and with ProhibitDTD a DOCTYPE stops it */
        if (!ctxt || ctxt->inputNr > 0) return NULL;
        xmlCtxtSetOptions(ctxt, ctxt->options & ~(XML_PARSE_NOENT | XML_PARSE_DTDLOAD | XML_PARSE_DTDATTR | XML_PARSE_DTDVALID));
        if (p->prohibit_dtd && ctxt->sax) ctxt->sax->internalSubset = prohibit_subset;
    }
    FILE *f = open_url(url);
    if (!f) return NULL;
    std::string b = read_all(f);
    return xmlNewInputFromMemory(url, b.data(), b.size(), (xmlParserInputFlags)0);   /* copies the bytes */
}
static void msx_install_loader(void)
{
    host_loader = xmlGetExternalEntityLoader();
    xmlSetExternalEntityLoader(msx_entity_loader);
}

struct Document;
struct NodeUnk;

extern "C" void tt_msx_misc_unlock_unwind(void *v)
{
    auto *m = static_cast<tt::CallMutex *>(v);
    if (!m || !m->owned_by_self()) return;
    m->unlock();
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (tt_nosuspend > 0) tt_nosuspend_leave();
}

static WINAPI __attribute__((noinline, cold)) void msx_call_wait_ms(tt::CallMutex *m)
{
    tt_nosuspend_leave();
    tt::may_end();
    for (bool got = false; !got; ) {
        tt::NoStop ns;
        if ((got = m->wait())) tt_nosuspend_enter();
    }
}

struct MsxCallLock {
    tt::CallMutex *m_;
    tt::CallEntry entry_;
    __attribute__((always_inline)) explicit MsxCallLock(tt::CallMutex &m)
        : m_(&m), entry_(tt_msx_misc_unlock_unwind)
    {
        tt_nosuspend_enter();
        if (__builtin_expect(!m_->try_lock(), 0))
            msx_call_wait_ms(m_);
        entry_.held(m_);
        entry_.set_region(true);
    }
    __attribute__((always_inline)) ~MsxCallLock()
    {
        entry_.pop();
        m_->unlock();
        tt_nosuspend_leave();
    }
    MsxCallLock(const MsxCallLock &) = delete;
    MsxCallLock &operator=(const MsxCallLock &) = delete;
};

struct MiscLock {
    MsxCallLock lock_{ msx_misc_lock };
    PolicyScope policy_{ &no_loads };
    __attribute__((always_inline)) MiscLock() = default;
    MiscLock(const MiscLock &) = delete;
    MiscLock &operator=(const MiscLock &) = delete;
};

static WINAPI Document *node_doc_hold_doc(Document *doc, uintptr_t fp, unsigned *at_out)
{
    if (doc) doc_lock_pin_push(doc, fp, at_out);
    return doc;
}
static WINAPI Document *node_doc_hold_unk(NodeUnk *u, Document *fallback, uintptr_t fp, unsigned *at_out)
{
    for (;;) {
        Document *cand = nullptr;
        if (u) {
            tt::ScopedRdLock rl(doc_pin_lock);
            cand = doc_try_pin(node_unk_doc_read(u));
        } else if (fallback) {
            cand = doc_try_pin(fallback);
        }
        if (!cand) return nullptr;
        doc_lock_pin_push(cand, fp, at_out);
        if (!u || node_unk_doc_read(u) == cand) {
            /* release extra try_pin ref (doc_lock_pin_push holds its own ref) */
            doc_unlock_unpin_extra(cand);
            return cand;
        }
        doc_unlock_unpin_pop(cand, *at_out);
        doc_unlock_unpin_extra(cand);
    }
}
static WINAPI void node_doc_release(Document *d, unsigned at)
{
    doc_unlock_unpin_pop(d, at);
}
struct NodeDocHold {
    Document *d = nullptr;
    unsigned at = 0;
    __attribute__((always_inline)) NodeDocHold(Document *doc, uintptr_t fp) : d(node_doc_hold_doc(doc, fp, &at)) {}
    __attribute__((always_inline)) NodeDocHold(NodeUnk *u, Document *fallback, uintptr_t fp) : d(node_doc_hold_unk(u, fallback, fp, &at)) {}
    __attribute__((always_inline)) ~NodeDocHold() { if (d) node_doc_release(d, at); }
    NodeDocHold(const NodeDocHold &) = delete;
    NodeDocHold &operator=(const NodeDocHold &) = delete;
};

struct NodeDocLock {
    NodeDocHold hold_;
    PolicyScope policy_{ &no_loads };
    __attribute__((always_inline)) explicit NodeDocLock(Document *doc)
        : hold_(doc, (uintptr_t)__builtin_frame_address(0)) {}
    __attribute__((always_inline)) NodeDocLock(NodeUnk *u, Document *fallback)
        : hold_(u, fallback, (uintptr_t)__builtin_frame_address(0)) {}
    NodeDocLock(const NodeDocLock &) = delete;
    NodeDocLock &operator=(const NodeDocLock &) = delete;
};

struct DocMultiHold {
    Document *locked[3] = {};
    unsigned at[3] = {};
    int n = 0;
    DocMultiHold(NodeUnk *u0, Document *fb0, const void *p1, const void *p2, uintptr_t fp)
    {
        for (;;) {
            NodeUnk *unks[3] = { u0, nullptr, nullptr };
            Document *docs[3] = {};
            int cnt = 0;
            {
                tt::ScopedRdLock rl(doc_pin_lock);
                Document *d0 = u0 ? doc_try_pin(node_unk_doc_read(u0)) : (fb0 ? doc_try_pin(fb0) : nullptr);
                if (d0) docs[cnt++] = d0;
                if (p1) {
                    if (Document *d1 = unwrap_pin_entry(p1, &unks[1])) docs[cnt++] = d1;
                }
                if (p2) {
                    if (Document *d2 = unwrap_pin_entry(p2, &unks[2])) docs[cnt++] = d2;
                }
            }
            /* sort ascending by pointer & deduplicate */
            for (int i = 0; i < cnt; i++)
                for (int j = i + 1; j < cnt; j++)
                    if ((uintptr_t)docs[j] < (uintptr_t)docs[i]) std::swap(docs[i], docs[j]);
            Document *uniq[3] = {};
            unsigned u_at[3] = {};
            int nu = 0;
            for (int i = 0; i < cnt; i++) {
                if (nu == 0 || uniq[nu - 1] != docs[i]) uniq[nu++] = docs[i];
                else doc_unlock_unpin_extra(docs[i]);
            }
            for (int i = 0; i < nu; i++) {
                doc_lock_pin_push(uniq[i], fp, &u_at[i]);
                doc_unlock_unpin_extra(uniq[i]);
            }
            bool ok = true;
            for (int k = 0; k < 3; k++) {
                if (!unks[k]) continue;
                Document *cur = node_unk_doc_read(unks[k]);
                bool found = false;
                for (int i = 0; i < nu; i++) if (uniq[i] == cur) { found = true; break; }
                if (!found) { ok = false; break; }
            }
            if (ok) {
                for (int i = 0; i < nu; i++) { locked[i] = uniq[i]; at[i] = u_at[i]; }
                n = nu;
                return;
            }
            for (int i = nu - 1; i >= 0; i--) doc_unlock_unpin_pop(uniq[i], u_at[i]);
        }
    }
    ~DocMultiHold() { for (int i = n - 1; i >= 0; i--) doc_unlock_unpin_pop(locked[i], at[i]); }
    DocMultiHold(const DocMultiHold &) = delete;
    DocMultiHold &operator=(const DocMultiHold &) = delete;
};

struct DocMultiLock {
    DocMultiHold hold_;
    PolicyScope policy_{ &no_loads };
    __attribute__((always_inline)) DocMultiLock(NodeUnk *u0, Document *fb0, const void *p1, const void *p2 = nullptr)
        : hold_(u0, fb0, p1, p2, (uintptr_t)__builtin_frame_address(0)) {}
    DocMultiLock(const DocMultiLock &) = delete;
    DocMultiLock &operator=(const DocMultiLock &) = delete;
};
IXMLDOMNode *create_doctype_node(NodeUnk *u, IUnknown *parent_to);

IXMLDOMNode *wrap(xmlNodePtr n, Document *doc);         /* Kind A IXMLDOMNode tear-off (+1 ref, or DocTearOff for doc) */
IXMLDOMNode *wrap_typed(xmlNodePtr n, Document *doc);   /* Kind B typed IXMLDOMElement/Attribute/... tear-off (reported ref 2) */
IXMLDOMDocument *wrap_doc(Document *doc);               /* fresh DocTearOff (+1 ref, holds 2 refs on doc_unk) */
NodeUnk *get_or_create_node_unk(xmlNodePtr n, Document *doc); /* msx_lock held, +1 ext_ref */
IXMLDOMNode *wrap_node_from_unk(NodeUnk *u);            /* Kind A tear-off adopting +1 ext_ref on u */
IXMLDOMNode *wrap_typed_from_unk(NodeUnk *u, IUnknown *parent_to); /* Kind B tear-off */
static bool node_type_supports_typed(int type, const GUID &g);
static IDispatchEx_ *create_node_dispex(NodeUnk *u);
static int doc_ver(Document *d);
static std::string xdr_datatype(Document *d, xmlNodePtr n);   /* msx_lock held */
static xmlNodePtr unwrap_locked(IXMLDOMNode *n);  /* the node behind one of our wrappers, or NULL (msx_lock held, no COM calls) */
static Document *unwrap_doc_locked(IUnknown *n);  /* owning Document* behind one of our wrappers, or NULL (msx_lock held) */
/* probes a COM pointer for IXMLDOMNode OUTSIDE msx_lock so locked paths never call QueryInterface/Release */
struct NodeProbe {
    IXMLDOMNode *ptr = NULL;
    tt::UnwindUndo undo_;
    __attribute__((always_inline)) explicit NodeProbe(IUnknown *u)
        : undo_(nullptr, release_com_safe)
    {
        if (u && probe_com_slots3(u)) {
            IXMLDOMNode *p = NULL;
            HRESULT qhr = qi_guest_local(u, IID_Node, (void **)&p);
            if (qhr >= 0 && p && probe_com_slots3(p)) {
                ptr = p;
                undo_.held(p);
            } else if (qhr >= 0 && p) {
                tt::com_release_safe(p);
            }
        }
    }
    __attribute__((always_inline)) ~NodeProbe()
    {
        undo_.end();
        tt::com_release_safe(ptr);
    }
    NodeProbe(const NodeProbe &) = delete;
    NodeProbe &operator=(const NodeProbe &) = delete;
};

struct SiteBox {
    IUnknown *p;
    LONG refs = 1;
    explicit SiteBox(IUnknown *u) : p(u) {}
    void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void unpin()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            IUnknown *u = p;
            delete this;
            if (u) tt::com_release_safe(u);
        }
    }
};

struct NodeDropList {
    std::vector<SiteBox *> boxes;
    size_t box_i = 0;
    IUnknown *schemas = nullptr;
    IUnknown *doc = nullptr;
    std::vector<IUnknown *> extra;
    size_t extra_i = 0;
};
static void drain_node_drops(void *p)
{
    auto *dl = static_cast<NodeDropList *>(p);
    if (!dl) return;
    tt::UnwindUndo u(dl, drain_node_drops);
    while (dl->box_i < dl->boxes.size()) {
        SiteBox *b = dl->boxes[dl->box_i++];
        if (b) b->unpin();
    }
    if (IUnknown *s = dl->schemas) { dl->schemas = nullptr; tt::com_release_safe(s); }
    if (IUnknown *d = dl->doc) { dl->doc = nullptr; tt::com_release_safe(d); }
    while (dl->extra_i < dl->extra.size()) {
        IUnknown *x = dl->extra[dl->extra_i++];
        if (x) tt::com_release_safe(x);
    }
    u.end();
    delete dl;
}

static HRESULT create_dom_support_error_info(void **out);
static void clear_doc_ns_coll_locked(IUnknown *coll);
static bool is_attached_xmlns_attr_locked(Document *d, xmlNodePtr node);
static void copy_elem_flags_locked(Document *d, xmlNodePtr src, xmlNodePtr dst);
static xmlNsPtr ensure_dt_ns_locked(Document *d, xmlNodePtr node);

/* Canonical per-xmlNodePtr IUnknown stored in xmlNodePtr::_private (non-document nodes).
 * Holds a core ref on Document while ext_refs > 0; in_tree contributes +1 to reported refcount
 * without creating any reference cycle with Document. */
struct NodeUnk final : IUnknown {
    LONG ext_refs = 0;
    bool in_tree = false;
    xmlNodePtr node;
    Document *doc;
    NodeUnk(xmlNodePtr n, Document *d) : in_tree(n && n->parent != NULL), node(n), doc(d) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI TT_NOSP Release() override;
};

/* ---- base implementation of IUnknown/IDispatch/IXMLDOMNode for interface I ---- */
template <class I> struct NodeImpl : I {
    LONG refs = 1;
    xmlNodePtr node;
    Document *doc_self_;                            /* for Document: this; for node tear-offs: nullptr (always use cur_doc()) */
    NodeUnk *unk = nullptr;                         /* non-null for non-Document node tear-offs */
    IUnknown *parent_to = nullptr;                  /* non-null for Kind B typed tear-off QI'd from Kind A */
    bool is_typed = false;                          /* true for Kind B typed tear-offs (reported refcount = refs + 1) */
    MsxDispExTearOff<NodeImpl<I>> dispex_to{ this };
    NodeImpl(xmlNodePtr n, Document *d);
    NodeImpl(NodeUnk *u, IUnknown *parent, bool typed);
    virtual ~NodeImpl() {}
    Document *cur_doc() const { return unk ? unk->doc : doc_self_; }
    __attribute__((always_inline)) NodeDocLock msx_acquire_lock() { return NodeDocLock(unk, doc_self_); }
    virtual bool supports(const GUID &iid) = 0;
    virtual bool qi_extra(const GUID &, void **) { return false; }
    virtual void destroy(std::vector<SiteBox *> *drop_boxes, IUnknown **drop_schemas, IUnknown **drop_doc, std::vector<IUnknown *> *drop_extra);

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof *out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_probe_peek_copy(&g, piid, sizeof(GUID))) return E_POINTER;
        if (unk) {
            if (same(g, IID_IUnknown_)) { unk->AddRef(); return qi_poke_out(out, static_cast<IUnknown *>(unk)); }
            if (!is_typed) {
                if (same(g, IID_IDispatch_) || same(g, IID_Node)) { this->AddRef(); return qi_poke_out(out, this); }
                if (same(g, IID_IDispatchEx_)) {
                    IDispatchEx_ *de = create_node_dispex(unk);
                    if (!de) return E_OUTOFMEMORY;
                    return qi_poke_out(out, de);
                }
                if (node_type_supports_typed(node->type, g)) {
                    IXMLDOMNode *tw = wrap_typed_from_unk(unk, static_cast<IUnknown *>(this));
                    if (!tw) return E_OUTOFMEMORY;
                    return qi_poke_out(out, tw);
                }
            } else {
                if (same(g, IID_IDispatch_) || supports(g)) { this->AddRef(); return qi_poke_out(out, this); }
                if (same(g, IID_Node)) {
                    unk->AddRef();
                    IXMLDOMNode *nw = wrap_node_from_unk(unk);
                    if (!nw) { unk->Release(); return E_OUTOFMEMORY; }
                    return qi_poke_out(out, nw);
                }
                if (same(g, IID_IDispatchEx_)) {
                    IDispatchEx_ *de = create_node_dispex(unk);
                    if (!de) return E_OUTOFMEMORY;
                    return qi_poke_out(out, de);
                }
            }
            if (same(g, IID_ISupportErrorInfo_)) return create_dom_support_error_info(out);
            if (qi_extra(g, out)) return S_OK;
            if (same(g, IID_IXTLRuntime)) { IXTLRuntime *x = create_xtl_runtime(this); if (!x) return E_OUTOFMEMORY; return qi_poke_out(out, x); }
            return E_NOINTERFACE;
        }
        if (same(g, IID_IUnknown_) || same(g, IID_IDispatch_) || same(g, IID_Node) || supports(g)) { this->AddRef(); return qi_poke_out(out, this); }
        if (same(g, IID_IDispatchEx_)) { this->AddRef(); return qi_poke_out(out, static_cast<IDispatchEx_ *>(&dispex_to)); }
        if (same(g, IID_ISupportErrorInfo_)) return create_dom_support_error_info(out);
        if (qi_extra(g, out)) return S_OK;
        if (same(g, IID_IXTLRuntime)) { IXTLRuntime *x = create_xtl_runtime(this); if (!x) return E_OUTOFMEMORY; return qi_poke_out(out, x); }
        if (same(g, IID_IDSOControl_) && node && node->type == XML_DOCUMENT_NODE) {
            return tt_p2_web_create_dso_control_for_doc(this, g, out);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override
    {
        LONG r = __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        return (ULONG)(r + (is_typed ? 1 : 0));
    }
    ULONG WINAPI TT_NOSP Release() override
    {
        bool typed = is_typed;
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        ULONG ret = (ULONG)(r + (typed ? 1 : 0));
        if (__builtin_expect(!r, 0)) TT_COM_COLD({
            auto *dl = new (std::nothrow) NodeDropList();
            if (dl) {
                tt::UnwindUndo drop_undo(dl, drain_node_drops);
                if (unk) {
                    NodeDocLock lock_(unk, nullptr);
                    if (__atomic_load_n(&refs, __ATOMIC_ACQUIRE) == 0)
                        destroy(&dl->boxes, &dl->schemas, &dl->doc, &dl->extra);
                } else {
                    PolicyScope policy_(&no_loads);
                    if (__atomic_load_n(&refs, __ATOMIC_ACQUIRE) == 0)
                        destroy(&dl->boxes, &dl->schemas, &dl->doc, &dl->extra);
                }
                drop_undo.end();
                drain_node_drops(dl);
            } else {
                std::vector<SiteBox *> drop_boxes;
                IUnknown *drop_schemas = nullptr;
                IUnknown *drop_doc = nullptr;
                std::vector<IUnknown *> drop_extra;
                if (unk) {
                    NodeDocLock lock_(unk, nullptr);
                    if (__atomic_load_n(&refs, __ATOMIC_ACQUIRE) == 0)
                        destroy(&drop_boxes, &drop_schemas, &drop_doc, &drop_extra);
                } else {
                    PolicyScope policy_(&no_loads);
                    if (__atomic_load_n(&refs, __ATOMIC_ACQUIRE) == 0)
                        destroy(&drop_boxes, &drop_schemas, &drop_doc, &drop_extra);
                }
                for (SiteBox *b : drop_boxes) if (b) b->unpin();
                if (drop_schemas) tt::com_release_safe(drop_schemas);
                if (drop_doc) tt::com_release_safe(drop_doc);
                for (IUnknown *u : drop_extra) if (u) tt::com_release_safe(u);
            }
        });
        return ret;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override { return make_msx_typeinfo(i, IID_Node, "IXMLDOMNode", ti); }
    TT_DISPATCH_BY_NAME(I, kDom<I>)
    const tt::DispTable *msx_disp_table() const { return &kDom<I>; }

    HRESULT WINAPI get_nodeName(BSTR *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(BSTR))) return E_INVALIDARG;
        std::string s;
        {
            LOCK;
            switch (node->type) {
            case XML_TEXT_NODE: s = "#text"; break;
            case XML_CDATA_SECTION_NODE: s = "#cdata-section"; break;
            case XML_COMMENT_NODE: s = "#comment"; break;
            case XML_DOCUMENT_NODE: s = "#document"; break;
            case XML_DOCUMENT_FRAG_NODE: s = "#document-fragment"; break;
            default: s = qname(node); break;
            }
        }
        *out = bstr8n(s);
        return S_OK;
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
        tt::SelfPin<IUnknown> self_pin(this);
        int ty;
        bool xml_decl, is_xmlns;
        {
            LOCK;
            ty = node->type;
            xml_decl = is_xml_pi(node);
            is_xmlns = is_attached_xmlns_attr_locked(cur_doc(), node);
        }
        if ((ty != XML_TEXT_NODE && ty != XML_CDATA_SECTION_NODE && ty != XML_COMMENT_NODE && ty != XML_PI_NODE && ty != XML_ATTRIBUTE_NODE) || xml_decl || is_xmlns)
            return E_FAIL;   /* also the <?xml?> declaration and xmlns attributes (Windows) */
        std::string s = variant_string(v);   /* outside msx_lock: VariantChangeType may invoke guest IDispatch */
        if (ends_markup(ty, s)) return E_INVALIDARG;
        if (ty != XML_ATTRIBUTE_NODE) s = normalize_xml_lf(s);
        LOCK;
        if (node->type == XML_ATTRIBUTE_NODE) {
            xmlChar *esc = xmlEncodeSpecialChars(node->doc, X(s));
            if (!esc) return E_OUTOFMEMORY;
            set_content_locked(node, esc, true);
            xmlFree(esc);
        } else {
            set_content_locked(node, X(s), true);
        }
        return S_OK;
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
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
        IXMLDOMNode *res = n ? wrap(n, cur_doc()) : NULL;
        if (n && !res) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(out, &res, sizeof(res))) {
            if (res) res->Release();
            return E_INVALIDARG;
        }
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
    HRESULT insert_locked(IXMLDOMNode *child_probed, xmlNodePtr before);
    HRESULT WINAPI insertBefore(IXMLDOMNode *child, VARIANT ref, IXMLDOMNode **out) override
    {
        if (!child) return E_INVALIDARG;   /* Windows: NULL child leaves *out untouched */
        IXMLDOMNode *z = nullptr;
        if (out && !tt_probe_poke_copy(out, &z, sizeof(z))) return E_POINTER; /* Windows: NULL on subsequent failure */
        tt::SelfPin<IUnknown> self_pin(this);
        bool has_ref = (ref.vt == VT_UNKNOWN || ref.vt == VT_DISPATCH) && ref.punkVal != NULL;
        NodeProbe rp(has_ref ? ref.punkVal : NULL);
        if (has_ref && !rp.ptr) return E_INVALIDARG;
        NodeProbe cp(child);
        HRESULT hr;
        {
            DocMultiLock lock_(unk, doc_self_, cp.ptr, rp.ptr);
            xmlNodePtr r = NULL;
            if (has_ref) {
                r = unwrap_locked(rp.ptr);
                if (!r || r->parent != node) return E_INVALIDARG;
            }
            hr = insert_locked(cp.ptr, r);
        }
        if (hr >= 0 && out) {
            addref_com_safe(child);
            if (!tt_probe_poke_copy(out, &child, sizeof(child))) { release_com_safe(child); return E_POINTER; }
        }
        return hr;
    }
    HRESULT WINAPI replaceChild(IXMLDOMNode *nw, IXMLDOMNode *old, IXMLDOMNode **out) override
    {
        if (!nw || !old) return E_INVALIDARG;   /* Windows: NULL arg leaves *out untouched */
        IXMLDOMNode *z = nullptr;
        if (out && !tt_probe_poke_copy(out, &z, sizeof(z))) return E_POINTER;
        tt::SelfPin<IUnknown> self_pin(this);
        NodeProbe np(nw), op(old);
        {
            DocMultiLock lock_(unk, doc_self_, np.ptr, op.ptr);
            xmlNodePtr o = unwrap_locked(op.ptr);
            if (!o || o->parent != node) return E_INVALIDARG;
            HRESULT hr = insert_locked(np.ptr, o);
            if (hr < 0) return hr;
            if (unwrap_locked(np.ptr) != o) detach(o);
        }
        if (out) {
            addref_com_safe(old);
            if (!tt_probe_poke_copy(out, &old, sizeof(old))) { release_com_safe(old); return E_POINTER; }
        }
        return S_OK;
    }
    HRESULT WINAPI removeChild(IXMLDOMNode *child, IXMLDOMNode **out) override
    {
        if (!child) return E_INVALIDARG;   /* Windows: NULL child leaves *out untouched */
        IXMLDOMNode *z = nullptr;
        if (out && !tt_probe_poke_copy(out, &z, sizeof(z))) return E_POINTER;
        tt::SelfPin<IUnknown> self_pin(this);
        NodeProbe cp(child);
        {
            DocMultiLock lock_(unk, doc_self_, cp.ptr);
            xmlNodePtr c = unwrap_locked(cp.ptr);
            if (!c || c->parent != node || c->type == XML_ATTRIBUTE_NODE) return E_INVALIDARG;
            if (node->type == XML_DTD_NODE || c->type == XML_DTD_NODE) return E_FAIL;
            detach(c);
        }
        if (out) {
            addref_com_safe(child);
            if (!tt_probe_poke_copy(out, &child, sizeof(child))) { release_com_safe(child); return E_POINTER; }
        }
        return S_OK;
    }
    HRESULT WINAPI appendChild(IXMLDOMNode *child, IXMLDOMNode **out) override
    {
        if (!child) return E_INVALIDARG;
        IXMLDOMNode *z = nullptr;
        if (out && !tt_probe_poke_copy(out, &z, sizeof(z))) return E_POINTER;
        tt::SelfPin<IUnknown> self_pin(this);
        NodeProbe cp(child);
        HRESULT hr;
        { DocMultiLock lock_(unk, doc_self_, cp.ptr); hr = insert_locked(cp.ptr, NULL); }
        if (hr >= 0 && out) {
            addref_com_safe(child);
            if (!tt_probe_poke_copy(out, &child, sizeof(child))) { release_com_safe(child); return E_POINTER; }
        }
        return hr;
    }
    HRESULT WINAPI hasChildNodes(VARIANT_BOOL *out) override
    {
        if (!out) return E_INVALIDARG;
        bool h;
        { LOCK; h = node->children != NULL; }
        VARIANT_BOOL v = h ? VARIANT_TRUE : VARIANT_FALSE;
        if (!tt_probe_poke_copy(out, &v, sizeof(v))) return E_POINTER;
        return h ? S_OK : S_FALSE;
    }
    HRESULT WINAPI get_ownerDocument(IXMLDOMDocument **out) override;
    HRESULT WINAPI cloneNode(VARIANT_BOOL deep, IXMLDOMNode **out) override
    {
        if (!out) return E_INVALIDARG;
        IXMLDOMNode *nil = nullptr;
        if (!tt_probe_poke_copy(out, &nil, sizeof(nil))) return E_POINTER;
        IXMLDOMNode *res = nullptr;
        {
            LOCK;
            xmlNodePtr c = node->type == XML_ATTRIBUTE_NODE ? (xmlNodePtr)xmlCopyProp(NULL, (xmlAttrPtr)node) : xmlDocCopyNode(node, node->doc, deep ? 1 : 2);
            if (!c) return E_OUTOFMEMORY;
            copy_elem_flags_locked(cur_doc(), node, c);
            track_detached(c);
            res = wrap(c, cur_doc());
        }
        return msx_poke_com(out, res);
    }
    HRESULT WINAPI get_nodeTypeString(BSTR *out) override
    {
        static const char *const n[] = { "", "element", "attribute", "text", "cdatasection", "entityreference", "entity",
                                         "processinginstruction", "comment", "document", "documenttype", "documentfragment", "notation" };
        int t; get_nodeType(&t);
        return str_out(out, bstr8((const xmlChar *)(t > 0 && t <= 12 ? n[t] : "")));
    }
    HRESULT WINAPI get_text(BSTR *out) override;
    HRESULT WINAPI put_text(BSTR t) override
    {
        std::string s;
        if (!safe_utf8(t, &s)) return E_INVALIDARG;
        LOCK;
        if (node->type == XML_DOCUMENT_NODE || is_xml_pi(node)) return E_FAIL;   /* the <?xml?> declaration is fixed */
        if (is_attached_xmlns_attr_locked(cur_doc(), node))
            return E_FAIL;
        if (ends_markup(node->type, s)) return E_INVALIDARG;
        if (node->type != XML_ATTRIBUTE_NODE) s = normalize_xml_lf(s);
        if (node->type == XML_ELEMENT_NODE || node->type == XML_ATTRIBUTE_NODE) {
            xmlChar *esc = xmlEncodeSpecialChars(node->doc, X(s));
            if (!esc) return E_OUTOFMEMORY;
            set_content_locked(node, esc, true); xmlFree(esc);
        } else set_content_locked(node, X(s), true);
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
        return s.empty() ? xdr_datatype(cur_doc(), node) : s;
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
        if (!t) return E_INVALIDARG;
        /* the XDR data types (case-insensitive, stored in their canonical spelling); anything else is E_FAIL */
        static const char *const types[] = { "bin.base64", "bin.hex", "boolean", "char", "date", "dateTime", "dateTime.tz",
            "entities", "entity", "enumeration", "fixed.14.4", "float", "i1", "i2", "i4", "i8", "id", "idref", "idrefs", "int",
            "nmtoken", "nmtokens", "notation", "number", "r4", "r8", "string", "time", "time.tz", "ui1", "ui2", "ui4", "ui8",
            "uri", "uuid" };
        std::string want = utf8(t);
        const char *dt = NULL;
        for (const char *x : types) if (!strcasecmp(want.c_str(), x)) { dt = x; break; }
        LOCK;
        if (node->type != XML_ELEMENT_NODE || !dt) return E_FAIL;
        xmlNsPtr ns = ensure_dt_ns_locked(cur_doc(), node);
        set_ns_attr_locked(ns, (const xmlChar *)"dt", (const xmlChar *)dt);
        return S_OK;
    }
    HRESULT WINAPI get_xml(BSTR *out) override;
    HRESULT WINAPI transformNode(IXMLDOMNode *sheet, BSTR *out) override;
    HRESULT WINAPI selectNodes(BSTR expr, IXMLDOMNodeList **out) override;
    HRESULT WINAPI selectSingleNode(BSTR expr, IXMLDOMNode **out) override;
    HRESULT WINAPI get_parsed(VARIANT_BOOL *out) override { if (out) *out = VARIANT_TRUE; return S_OK; }
    HRESULT WINAPI get_namespaceURI(BSTR *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(BSTR))) return E_INVALIDARG;
        std::string s;
        bool force_ok_empty = false;
        {
            LOCK;
            if (node->type == XML_ATTRIBUTE_NODE && !node->ns && node->name) {
                const char *nm = (const char *)node->name;
                Document *d = cur_doc();
                int v = doc_ver(d);
                if (!strcmp(nm, "xmlns")) {
                    if (v >= 6) s = "http://www.w3.org/2000/xmlns/";
                    else if (is_attached_xmlns_attr_locked(d, node)) force_ok_empty = true;
                    else s = "xmlns";
                } else if (!strncmp(nm, "xmlns:", 6)) {
                    if (v >= 6) s = "http://www.w3.org/2000/xmlns/";
                    else force_ok_empty = true;
                }
            } else if (node->type <= XML_ATTRIBUTE_NODE && node->ns && node->ns->href) {
                s = (const char *)node->ns->href;
            }
        }
        if (s.empty() && !force_ok_empty) { *out = NULL; return S_FALSE; }
        *out = s.empty() ? tt_SysAllocStringLen(NULL, 0) : bstr8n(s);
        return S_OK;
    }
    HRESULT WINAPI get_prefix(BSTR *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(BSTR))) return E_INVALIDARG;
        std::string s;
        {
            LOCK;
            if (node->type == XML_ATTRIBUTE_NODE && !node->ns && node->name) {
                const char *nm = (const char *)node->name;
                if (!strncmp(nm, "xmlns:", 6)) s = "xmlns";
                else if (!strcmp(nm, "xmlns") && doc_ver(cur_doc()) < 6) s = "xmlns";
                else if (const char *col = strchr(nm, ':'); col && col > nm) s.assign(nm, (size_t)(col - nm));
            } else if (node->type == XML_ELEMENT_NODE && !node->ns && node->name) {
                const char *nm = (const char *)node->name;
                if (const char *col = strchr(nm, ':'); col && col > nm) s.assign(nm, (size_t)(col - nm));
            } else if (node->type <= XML_ATTRIBUTE_NODE && node->ns && node->ns->prefix) {
                s = (const char *)node->ns->prefix;
            }
        }
        if (s.empty()) { *out = NULL; return S_FALSE; }
        *out = bstr8n(s);
        return S_OK;
    }
    HRESULT WINAPI get_baseName(BSTR *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(BSTR))) return E_INVALIDARG;
        std::string s;
        bool named;   /* elements, attributes, PIs, entity refs, and doctypes have a base name (v3 "xmlns": empty); other nodes: S_FALSE, NULL */
        {
            LOCK;
            named = node->type == XML_ELEMENT_NODE || node->type == XML_ATTRIBUTE_NODE || node->type == XML_PI_NODE ||
                    node->type == XML_ENTITY_REF_NODE || node->type == XML_DTD_NODE || node->type == XML_DOCUMENT_TYPE_NODE;
            if (node->type == XML_ATTRIBUTE_NODE && !node->ns && node->name) {
                const char *nm = (const char *)node->name;
                if (!strcmp(nm, "xmlns")) { if (doc_ver(cur_doc()) >= 6) s = "xmlns"; }
                else if (!strncmp(nm, "xmlns:", 6)) s = nm + 6;
                else s = nm;
            } else if (named && node->name) {
                s = (const char *)node->name;
            }
        }
        if (!named) { *out = NULL; return S_FALSE; }
        *out = s.empty() ? tt_SysAllocStringLen(NULL, 0) : bstr8n(s);
        return S_OK;
    }
    HRESULT WINAPI transformNodeToObject(IXMLDOMNode *sheet, VARIANT dst) override;

    void detach(xmlNodePtr c);
    void track_detached(xmlNodePtr c);
    void untrack_detached(xmlNodePtr c);
    void drop_children_locked(xmlNodePtr p);
    xmlAttrPtr set_ns_attr_locked(xmlNsPtr ns, const xmlChar *name, const xmlChar *v);
    void set_content_locked(xmlNodePtr n, const xmlChar *v, bool parse);
};

struct IConnectionPoint_ : IUnknown {
    virtual HRESULT WINAPI GetConnectionInterface(GUID *piid) = 0;
    virtual HRESULT WINAPI GetConnectionPointContainer(void **ppCPC) = 0;
    virtual HRESULT WINAPI Advise(IUnknown *pUnkSink, DWORD *pdwCookie) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD dwCookie) = 0;
    virtual HRESULT WINAPI EnumConnections(void **ppEnum) = 0;
};
struct IConnectionPointContainer_ : IUnknown {
    virtual HRESULT WINAPI EnumConnectionPoints(void **ppEnum) = 0;
    virtual HRESULT WINAPI FindConnectionPoint(const GUID &riid, IConnectionPoint_ **ppCP) = 0;
};

struct ISupportErrorInfo_ : IUnknown {
    virtual HRESULT WINAPI InterfaceSupportsErrorInfo(const GUID &riid) = 0;
};
static HRESULT dom_interface_supports_error_info(const GUID &riid)
{
    const GUID *p = tt_refiid_ptr(riid);
    if (!p || !tt_mem_readable(p, sizeof(GUID))) return S_FALSE;
    if (same(*p, IID_IDispatch_) || same(*p, IID_IDispatchEx_) || same(*p, IID_Node) ||
        same(*p, IID_Document) || same(*p, IID_Document2) || same(*p, IID_Document3) ||
        same(*p, IID_Element) || same(*p, IID_Attribute) || same(*p, IID_Text) ||
        same(*p, IID_Comment) || same(*p, IID_PI) || same(*p, IID_CDATA) ||
        same(*p, IID_DocumentType) || same(*p, IID_Fragment) || same(*p, IID_EntityRef) ||
        same(*p, IID_CharacterData) || same(*p, IID_NodeList) || same(*p, IID_NamedNodeMap) ||
        same(*p, IID_Selection) || same(*p, IID_Implementation) || same(*p, IID_ParseError) ||
        same(*p, IID_IXMLDOMParseError2) || same(*p, IID_ParseErrorCollection_) ||
        same(*p, IID_IXMLDOMNotation) || same(*p, IID_IXMLDOMEntity) ||
        same(*p, IID_SchemaCollection) || same(*p, IID_SchemaCollection2))
        return S_OK;
    return S_FALSE;
}
template <class Owner> struct MsxSupportErrorInfoTearOff final : ISupportErrorInfo_ {
    Owner *owner;
    explicit MsxSupportErrorInfoTearOff(Owner *o) : owner(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return owner->AddRef(); }
    ULONG WINAPI TT_NOSP Release() override { return owner->Release(); }
    HRESULT WINAPI InterfaceSupportsErrorInfo(const GUID &riid) override { return dom_interface_supports_error_info(riid); }
};
/* Windows MSXML returns a detached ISupportErrorInfo per NodeImpl::QI (domdoc.c:13157-13175):
 * EXPECT_REF(doc, 1), distinct pointers on repeated QI, and E_NOINTERFACE back to DOM interfaces. */
struct DomSupportErrorInfo final : ISupportErrorInfo_ {
    LONG refs = 1;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_POINTER;
        if (same(*p, IID_IUnknown_) || same(*p, IID_ISupportErrorInfo_)) { AddRef(); *out = this; return S_OK; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI InterfaceSupportsErrorInfo(const GUID &riid) override { return dom_interface_supports_error_info(riid); }
};
static HRESULT create_dom_support_error_info(void **out)
{
    auto *se = new (std::nothrow) DomSupportErrorInfo();
    if (!se) return E_OUTOFMEMORY;
    *out = static_cast<ISupportErrorInfo_ *>(se);
    return S_OK;
}

/* ---- the document ---- */
struct Document : NodeImpl<IXMLDOMDocument3> {
    tt::CallMutex mu;
    xmlDocPtr xdoc;
    uint64_t dom_gen = 1;                      /* bumped on every DOM child/attribute link or unlink */
    std::unordered_set<xmlNodePtr> detached;   /* root unlinked subtrees only, freed with the document */
    std::unordered_set<xmlNodePtr> ws_after;   /* nodes followed by stripped whitespace */
    std::unordered_set<xmlNodePtr> explicit_open_tags; /* parsed as <a></a> (non-self-closing) */
    std::unordered_set<xmlNodePtr> ws_only_elems;      /* parsed as <a>  </a> with stripped whitespace */
    std::unordered_set<xmlNodePtr> ws_indent_elems;    /* elements with stripped inter-element whitespace */
    std::unordered_map<xmlNodePtr, std::vector<std::string>> attr_order; /* start-tag attribute/xmlns order */
    std::string raw_dtd;                               /* raw <!DOCTYPE ...> text with \r\n */
    std::unordered_set<xmlAttrPtr> set_attrs;  /* attributes set via setAttribute (NormalizeAttributeValues) */
    struct AttrCache {
        uint64_t gen = 0;
        xmlAttrPtr tail = nullptr;
        std::unordered_map<std::string, xmlAttrPtr> by_name;
    };
    std::unordered_map<xmlNodePtr, AttrCache> attr_cache;
    AttrCache *attr_cache_valid(xmlNodePtr e)
    {
        auto it = attr_cache.find(e);
        return (it != attr_cache.end() && it->second.gen == dom_gen) ? &it->second : nullptr;
    }
    std::vector<xmlNsPtr> detached_ns;         /* unlinked namespace declarations, freed with the document */
    std::unordered_map<xmlNodePtr, std::vector<std::pair<std::string, xmlAttrPtr>>> pi_attrs; /* cached PI/xmlns pseudo-attributes */
    std::unordered_map<xmlAttrPtr, xmlNodePtr> pi_attr_owners; /* reverse map: pseudo-attr -> owner element/PI */
    void erase_detached(xmlNodePtr n)
    {
        if (!n) return;
        detached.erase(n);
        if (n->type == XML_ATTRIBUTE_NODE) {
            pi_attr_owners.erase((xmlAttrPtr)n);
            if (!pi_attrs.empty()) {
                for (auto &kv : pi_attrs)
                    for (auto &e : kv.second)
                        if ((xmlNodePtr)e.second == n) e.second = NULL;
            }
        }
    }
    std::vector<xmlDocPtr> retired;       /* documents replaced by a later load (wrappers may still point into them) */
    bool async = true, validate_on_parse = true, resolve = false, preserve_ws = false;
    std::string sel_ns, sel_lang = "XPath", url;
    /* msxml version of the class (3 = Microsoft.XMLDOM/2.6/3.0, 4, 6) and whether it is a FreeThreaded* class;
     * the second-level properties take their per-version defaults (MSDN "Second-Level DOM Properties") */
    int ver = 6; bool free_threaded = false; bool allow_leading_ws = false;
    bool prohibit_dtd = true, allow_doc_fn = false, allow_script = false, new_parser = false, normalize_attrs = false,
         inline_schema = false, multi_errors = false, forced_resync = true, server_http = false, populate_defaults = false;
    LONG max_depth = 256, max_size = 0;
    bool dirty = false;
    bool sax_writing = false;
    std::vector<xmlNodePtr> sax_stack;
    uint64_t write_stream_gen = 0;
    IUnknown *schemas = NULL;     /* an XMLSchemaCache of ours (putref_schemas) */
    IUnknown *doc_ns_coll = NULL; /* cached IXMLDOMSchemaCollection for get_namespaces */
    IUnknown *onready_cb = nullptr;
    IUnknown *ondata_cb = nullptr;
    IUnknown *ontransform_cb = nullptr;
    SiteBox *cur_moniker = nullptr;
    SiteBox *site = nullptr;      /* IObjectWithSite site (pinned atomically, never released under msx_lock) */
    DWORD safety_opts = 0;
    DWORD cp_next_cookie = 1;
    struct CpSink { GUID iid; DWORD cookie; SiteBox *box; };
    std::vector<CpSink> cp_sinks;
    std::vector<std::pair<bool, std::string>> dtd_order; /* true=notation, false=entity */

    struct ConnPoint final : IConnectionPoint_ {
        LONG refs = 1;
        Document *owner;
        GUID iid;
        ConnPoint(Document *o, const GUID &g) : owner(o), iid(g) { owner->AddRef(); }
        ~ConnPoint() { owner->Release(); }
        __attribute__((always_inline)) NodeDocLock msx_acquire_lock() { return NodeDocLock(owner); }
        HRESULT WINAPI QueryInterface(const GUID &riid, void **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
            *out = nullptr;
            const GUID *p = tt_refiid_ptr(riid);
            if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_POINTER;
            if (same(*p, IID_IUnknown_) || same(*p, IID_IConnectionPoint_)) { AddRef(); *out = this; return S_OK; }
            return E_NOINTERFACE;
        }
        ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
        ULONG WINAPI TT_NOSP Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
        HRESULT WINAPI GetConnectionInterface(GUID *piid) override
        {
            if (!piid || !tt_mem_writable(piid, sizeof(GUID))) return E_POINTER;
            *piid = iid;
            return S_OK;
        }
        HRESULT WINAPI GetConnectionPointContainer(void **ppCPC) override
        {
            if (!ppCPC || !tt_mem_writable(ppCPC, sizeof(void *))) return E_POINTER;
            return owner->QueryInterface(IID_IConnectionPointContainer_, ppCPC);
        }
        HRESULT WINAPI Advise(IUnknown *pUnkSink, DWORD *pdwCookie) override
        {
            if (!pdwCookie || !tt_mem_writable(pdwCookie, sizeof(DWORD))) return E_POINTER;
            *pdwCookie = 0;
            if (!pUnkSink || !probe_com_slots3(pUnkSink)) return E_POINTER;
            tt::SelfPin<IUnknown> self_pin(this);
            tt::CallRefs refs;
            IUnknown *sink = nullptr;
            HRESULT qhr = qi_guest_local(pUnkSink, iid, (void **)&sink);
            if (qhr < 0 || !sink || !probe_com_slots3(sink)) return (HRESULT)0x80040202 /* CONNECT_E_CANNOTCONNECT */;
            refs.hold(sink, release_com_safe);
            SiteBox *box = new (std::nothrow) SiteBox(sink);
            if (!box) return E_OUTOFMEMORY;
            refs.give(sink);
            refs.hold(box, [](void *p) { static_cast<SiteBox *>(p)->unpin(); });
            DWORD ck = 0;
            {
                LOCK;
                ck = owner->cp_next_cookie++;
                owner->cp_sinks.push_back({ iid, ck, box });
                refs.give(box);
            }
            if (!tt_probe_poke_copy(pdwCookie, &ck, sizeof(ck))) {
                SiteBox *drop = nullptr;
                {
                    LOCK;
                    for (auto it = owner->cp_sinks.begin(); it != owner->cp_sinks.end(); ++it) {
                        if (it->cookie == ck && it->box == box) {
                            drop = it->box;
                            owner->cp_sinks.erase(it);
                            break;
                        }
                    }
                }
                if (drop) drop->unpin();
                return E_POINTER;
            }
            return S_OK;
        }
        HRESULT WINAPI Unadvise(DWORD dwCookie) override
        {
            SiteBox *drop = nullptr;
            {
                LOCK;
                for (auto it = owner->cp_sinks.begin(); it != owner->cp_sinks.end(); ++it) {
                    if (it->cookie == dwCookie && same(it->iid, iid)) {
                        drop = it->box;
                        owner->cp_sinks.erase(it);
                        break;
                    }
                }
            }
            if (!drop) return (HRESULT)0x80040200 /* CONNECT_E_NOCONNECTION */;
            drop->unpin();
            return S_OK;
        }
        struct EnumConnImpl final : IEnumConnections_ {
            struct Entry { SiteBox *box; DWORD cookie; };
            LONG refs = 1;
            std::vector<Entry> items;
            size_t pos = 0;
            explicit EnumConnImpl(std::vector<Entry> v, size_t p = 0) : items(std::move(v)), pos(p) {}
            ~EnumConnImpl()
            {
                for (auto &e : items) if (e.box) e.box->unpin();
            }
            HRESULT WINAPI QueryInterface(const GUID &riid, void **out) override
            {
                if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
                *out = nullptr;
                const GUID *p = tt_refiid_ptr(riid);
                if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_POINTER;
                if (same(*p, IID_IUnknown_) || same(*p, IID_IEnumConnections_)) { AddRef(); *out = this; return S_OK; }
                return E_NOINTERFACE;
            }
            ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
            ULONG WINAPI TT_NOSP Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
            HRESULT WINAPI Next(ULONG celt, CONNECTDATA_ *rgcd, ULONG *fetched) override
            {
                if (fetched && !tt_mem_writable(fetched, sizeof(ULONG))) return E_POINTER;
                if (celt && (!rgcd || !tt_probe_write_array(rgcd, celt, sizeof(CONNECTDATA_)))) return E_POINTER;
                tt::SelfPin<IUnknown> self_pin(this);
                tt::CallRefs refs;
                tt::BoxVec<IUnknown *> added_b;
                if (!added_b.v) return E_OUTOFMEMORY;
                auto &added = *added_b.v;
                ULONG n = 0;
                while (n < celt && pos < items.size()) {
                    const Entry en = items[pos++];
                    IUnknown *u = en.box ? en.box->p : nullptr;
                    if (u && probe_com_slots3(u)) {
                        { tt::AppCall app; u->AddRef(); }
                        refs.hold(u, release_com_safe);
                        if (!tt::try_vec_grow(added, added.size() + 1)) return E_OUTOFMEMORY;
                        added.push_back(u);
                    }
                    CONNECTDATA_ cd = { u, en.cookie };
                    if (!tt_probe_poke_copy(&rgcd[n], &cd, sizeof(cd))) return E_POINTER;
                    n++;
                }
                if (fetched && !tt_probe_poke_copy(fetched, &n, sizeof(n))) return E_POINTER;
                for (IUnknown *u : added) refs.give(u);
                return n == celt ? S_OK : S_FALSE;
            }
            HRESULT WINAPI Skip(ULONG celt) override
            {
                size_t left = items.size() - pos;
                pos += celt < left ? celt : left;
                return celt <= left ? S_OK : S_FALSE;
            }
            HRESULT WINAPI Reset() override { pos = 0; return S_OK; }
            HRESULT WINAPI Clone(IEnumConnections_ **pp) override
            {
                if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
                *pp = nullptr;
                std::vector<Entry> cp = items;
                for (auto &en : cp) if (en.box) en.box->pin();
                auto *e = new (std::nothrow) EnumConnImpl(std::move(cp), pos);
                if (!e) {
                    for (auto &en : cp) if (en.box) en.box->unpin();
                    return E_OUTOFMEMORY;
                }
                *pp = e;
                return S_OK;
            }
        };
        HRESULT WINAPI EnumConnections(void **ppEnum) override
        {
            if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_POINTER;
            *ppEnum = nullptr;
            std::vector<EnumConnImpl::Entry> snap;
            {
                LOCK;
                for (const auto &s : owner->cp_sinks) {
                    if (same(s.iid, iid) && s.box) {
                        s.box->pin();
                        snap.push_back({ s.box, s.cookie });
                    }
                }
            }
            auto *e = new (std::nothrow) EnumConnImpl(std::move(snap));
            if (!e) {
                for (auto &en : snap) if (en.box) en.box->unpin();
                return E_OUTOFMEMORY;
            }
            *ppEnum = static_cast<IEnumConnections_ *>(e);
            return S_OK;
        }
    };

    struct CpcTearOff final : IConnectionPointContainer_ {
        Document *owner;
        explicit CpcTearOff(Document *o) : owner(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner->AddRef(); }
        ULONG WINAPI TT_NOSP Release() override { return owner->Release(); }
        struct EnumCpImpl final : IEnumConnectionPoints_ {
            LONG refs = 1;
            Document *owner;
            size_t pos = 0;
            explicit EnumCpImpl(Document *o, size_t p = 0) : owner(o), pos(p) { owner->AddRef(); }
            ~EnumCpImpl() { owner->Release(); }
            HRESULT WINAPI QueryInterface(const GUID &riid, void **out) override
            {
                if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
                *out = nullptr;
                const GUID *p = tt_refiid_ptr(riid);
                if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_POINTER;
                if (same(*p, IID_IUnknown_) || same(*p, IID_IEnumConnectionPoints_)) { AddRef(); *out = this; return S_OK; }
                return E_NOINTERFACE;
            }
            ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
            ULONG WINAPI TT_NOSP Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
            HRESULT WINAPI Next(ULONG celt, IConnectionPoint_ **rgcp, ULONG *fetched) override
            {
                static const GUID kIids[3] = { IID_IDispatch_, IID_IPropertyNotifySink_, DIID_XMLDOMDocumentEvents_ };
                if (fetched && !tt_mem_writable(fetched, sizeof(ULONG))) return E_POINTER;
                if (celt && (!rgcp || !tt_probe_write_array(rgcp, celt, sizeof(void *)))) return E_POINTER;
                ULONG n = 0;
                while (n < celt && pos < 3) {
                    auto *cp = new (std::nothrow) ConnPoint(owner, kIids[pos]);
                    if (!cp) { for (ULONG j = 0; j < n; j++) rgcp[j]->Release(); if (fetched) *fetched = 0; return E_OUTOFMEMORY; }
                    rgcp[n++] = cp;
                    pos++;
                }
                if (fetched) *fetched = n;
                return n == celt ? S_OK : S_FALSE;
            }
            HRESULT WINAPI Skip(ULONG celt) override
            {
                size_t left = 3 - pos;
                pos += celt < left ? celt : left;
                return celt <= left ? S_OK : S_FALSE;
            }
            HRESULT WINAPI Reset() override { pos = 0; return S_OK; }
            HRESULT WINAPI Clone(IEnumConnectionPoints_ **pp) override
            {
                if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
                auto *e = new (std::nothrow) EnumCpImpl(owner, pos);
                if (!e) { *pp = nullptr; return E_OUTOFMEMORY; }
                *pp = e;
                return S_OK;
            }
        };
        HRESULT WINAPI EnumConnectionPoints(void **ppEnum) override
        {
            if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_POINTER;
            auto *e = new (std::nothrow) EnumCpImpl(owner);
            if (!e) { *ppEnum = nullptr; return E_OUTOFMEMORY; }
            *ppEnum = static_cast<IEnumConnectionPoints_ *>(e);
            return S_OK;
        }
        HRESULT WINAPI FindConnectionPoint(const GUID &riid, IConnectionPoint_ **ppCP) override
        {
            if (!ppCP || !tt_mem_writable(ppCP, sizeof(void *))) return E_POINTER;
            *ppCP = nullptr;
            const GUID *p = tt_refiid_ptr(riid);
            if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_POINTER;
            if (!same(*p, IID_IDispatch_) && !same(*p, IID_IPropertyNotifySink_) && !same(*p, DIID_XMLDOMDocumentEvents_))
                return (HRESULT)0x80040200 /* CONNECT_E_NOCONNECTION */;
            auto *cp = new (std::nothrow) ConnPoint(owner, *p);
            if (!cp) return E_OUTOFMEMORY;
            *ppCP = cp;
            return S_OK;
        }
    } cpc_to{ this };

    struct SiteTearOff final : IObjectWithSite_ {
        Document *owner;
        explicit SiteTearOff(Document *o) : owner(o) {}
        __attribute__((always_inline)) NodeDocLock msx_acquire_lock() { return NodeDocLock(owner); }
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner->AddRef(); }
        ULONG WINAPI TT_NOSP Release() override { return owner->Release(); }
        HRESULT WINAPI SetSite(IUnknown *s) override
        {
            if (s && !probe_com_slots3(s)) return E_INVALIDARG;
            tt::CallRefs refs;
            auto safe_rel = [](void *p) {
                if (p && probe_com_slots3(p)) { tt::AppCall app; static_cast<IUnknown *>(p)->Release(); }
            };
            auto unpin_box = [](void *p) { static_cast<SiteBox *>(p)->unpin(); };
            owner->AddRef();
            refs.hold(owner);
            SiteBox *nb = nullptr;
            SiteBox *probe = nullptr;
            if (s) {
                { tt::AppCall app; s->AddRef(); }
                refs.hold(s, safe_rel);
                nb = new (std::nothrow) SiteBox(s);
                if (!nb) return E_OUTOFMEMORY;
                refs.give(s);
                refs.hold(nb, unpin_box);
                nb->pin();
                probe = nb;
                refs.hold(probe, unpin_box);
            }
            SiteBox *old = nullptr;
            { LOCK; old = owner->site; owner->site = nb; }
            if (nb) refs.give(nb);
            if (old) old->unpin();
            if (probe) {
                /* Mirror MSXML3 SetSite probes outside msx_lock while pinning s */
                IUnknown *su = probe->p;
                auto probe_qi = [&](const GUID &g) {
                    void *p = NULL;
                    HRESULT qhr = qi_guest_local(su, g, &p);
                    if (qhr >= 0 && p && probe_com_slots3(p)) {
                        tt::AppCall app;
                        ((IUnknown *)p)->Release();
                    }
                };
                probe_qi(IID_Document);
                probe_qi(IID_IHTMLDocument2_);
                probe_qi(IID_IOleClientSite_);
                IServiceProvider_ *sp = NULL;
                HRESULT sphr = qi_guest_local(su, IID_IServiceProvider_, (void **)&sp);
                if (sphr >= 0 && sp) refs.hold(sp, safe_rel);
                if (sphr >= 0 && sp && probe_com_slots3(sp)) {
                    if (tt_probe_com_iface(sp, 4, true)) {
                        auto probe_qs = [&](const GUID &sid, const GUID &iid) {
                            void *q = NULL;
                            GUID lsid = sid, liid = iid;
                            HRESULT qshr;
                            { tt::AppCall app; qshr = sp->QueryService(lsid, liid, &q); }
                            if (qshr >= 0 && q && probe_com_slots3(q)) {
                                tt::AppCall app;
                                ((IUnknown *)q)->Release();
                            }
                        };
                        probe_qs(SID_SContainerDispatch_, IID_IHTMLDocument2_);
                        probe_qs(SID_SInternetHostSecurityManager_, IID_Document);
                    }
                    refs.undo(sp);
                } else if (sp) {
                    refs.undo(sp);
                }
                refs.undo(probe);
            }
            return S_OK;
        }
        HRESULT WINAPI GetSite(const GUID &riid, void **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
            *out = NULL;
            const GUID *priid = tt_refiid_ptr(riid);
            if (!priid || !tt_mem_readable(priid, sizeof(GUID))) return E_POINTER;
            GUID g{}; memcpy(&g, priid, sizeof(GUID));
            tt::CallRefs refs;
            auto unpin_box = [](void *p) { static_cast<SiteBox *>(p)->unpin(); };
            SiteBox *b = nullptr;
            { LOCK; b = owner->site; if (b) b->pin(); }
            if (!b) return E_FAIL;
            refs.hold(b, unpin_box);
            HRESULT hr;
            { tt::AppCall app; hr = b->p->QueryInterface(g, out); }
            refs.undo(b);
            return hr;
        }
    } site_to{ this };

    struct SafetyTearOff final : IObjectSafety_ {
        Document *owner;
        explicit SafetyTearOff(Document *o) : owner(o) {}
        __attribute__((always_inline)) NodeDocLock msx_acquire_lock() { return NodeDocLock(owner); }
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner->AddRef(); }
        ULONG WINAPI TT_NOSP Release() override { return owner->Release(); }
        HRESULT WINAPI GetInterfaceSafetyOptions(const GUID &riid, DWORD *supported, DWORD *enabled) override
        {
            if (!supported || !enabled || !tt_mem_writable(supported, sizeof(DWORD)) || !tt_mem_writable(enabled, sizeof(DWORD)))
                return E_POINTER;
            const GUID *priid = tt_refiid_ptr(riid);
            if (priid) {
                if (!tt_mem_readable(priid, sizeof(GUID))) return E_POINTER;
                GUID g{}; memcpy(&g, priid, sizeof(GUID));
                if (!same(g, IID_IUnknown_) && !same(g, IID_IDispatch_) && !same(g, IID_IDispatchEx_) &&
                    !same(g, IID_Node) && !same(g, IID_Document) && !same(g, IID_Document2) &&
                    !(owner->ver >= 6 && same(g, IID_Document3))) {
                    *supported = 0; *enabled = 0; return E_NOINTERFACE;
                }
            }
            LOCK;
            *supported = 0x0b;
            *enabled = owner->safety_opts;
            return S_OK;
        }
        HRESULT WINAPI SetInterfaceSafetyOptions(const GUID &riid, DWORD mask, DWORD enabled) override
        {
            const GUID *priid = tt_refiid_ptr(riid);
            if (priid) {
                if (!tt_mem_readable(priid, sizeof(GUID))) return E_POINTER;
                GUID g{}; memcpy(&g, priid, sizeof(GUID));
                if (!same(g, IID_IUnknown_) && !same(g, IID_IDispatch_) && !same(g, IID_IDispatchEx_) &&
                    !same(g, IID_Node) && !same(g, IID_Document) && !same(g, IID_Document2) &&
                    !(owner->ver >= 6 && same(g, IID_Document3)))
                    return E_NOINTERFACE;
            }
            if (mask & ~0x0bu) return E_FAIL;
            LOCK;
            owner->safety_opts = (owner->safety_opts & ~mask) | (enabled & mask);
            return S_OK;
        }
    } safety_to{ this };

    struct PersistTearOff final : IPersistStreamInit_ {
        Document *owner;
        explicit PersistTearOff(Document *o) : owner(o) {}
        __attribute__((always_inline)) NodeDocLock msx_acquire_lock() { return NodeDocLock(owner); }
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner->AddRef(); }
        ULONG WINAPI TT_NOSP Release() override { return owner->Release(); }
        HRESULT WINAPI GetClassID(GUID *cid) override
        {
            if (!cid || !tt_mem_writable(cid, sizeof(GUID))) return E_POINTER;
            *cid = owner->ver >= 6 ? CLSID_DOMDocument60_ : CLSID_DOMDocument2_;
            return S_OK;
        }
        HRESULT WINAPI IsDirty() override { LOCK; return owner->dirty ? S_OK : S_FALSE; }
        HRESULT WINAPI Load(IUnknown *st) override;
        HRESULT WINAPI Save(IUnknown *st, BOOL clear_dirty) override;
        HRESULT WINAPI GetSizeMax(ULONGLONG *) override { return E_NOTIMPL; }
        HRESULT WINAPI InitNew() override { return S_OK; }
    } persist_to{ this };

    struct DocStream final : ::IStream_ {
        LONG refs = 1;
        Document *owner;
        __attribute__((always_inline)) NodeDocLock msx_acquire_lock() { return NodeDocLock(owner); }
        std::string buf;
        tt::TryBuf write_buf;
        size_t pos = 0;
        bool snapped = false;
        bool writing = false;
        uint64_t my_gen = 0;
        explicit DocStream(Document *o) : owner(o) { owner->AddRef(); }
        ~DocStream()
        {
            if (writing) {
                LOCK;
                if (my_gen == owner->write_stream_gen) {
                    owner->parse(std::string_view(write_buf.data() ? write_buf.data() : "", write_buf.size()), false, nullptr);
                    owner->dirty = false;
                }
            }
            owner->Release();
        }
        void ensure_snap_locked()
        {
            if (snapped) return;
            if (owner->xdoc && xmlDocGetRootElement(owner->xdoc)) {
                buf.clear();
                owner->save_bytes(&buf);
                snapped = true;
            }
        }
        HRESULT WINAPI QueryInterface(const GUID &riid, void **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
            *out = nullptr;
            const GUID *p = tt_refiid_ptr(riid);
            if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_POINTER;
            if (same(*p, IID_ISequentialStream_) || same(*p, IID_IStream_)) { AddRef(); *out = this; return S_OK; }
            if (same(*p, IID_IUnknown_)) { owner->doc_unk.AddRef(); *out = static_cast<IUnknown *>(&owner->doc_unk); return S_OK; }
            return E_NOINTERFACE;
        }
        ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
        ULONG WINAPI TT_NOSP Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
        HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) override
        {
            if (pcbRead && !tt_mem_writable(pcbRead, sizeof(ULONG))) return E_POINTER;
            if (cb && (!pv || !tt_mem_writable(pv, cb))) return E_POINTER;
            LOCK;
            if (writing) return E_FAIL;
            if (pcbRead) *pcbRead = 0;
            ensure_snap_locked();
            size_t avail = pos < buf.size() ? buf.size() - pos : 0;
            ULONG take = (ULONG)(cb < avail ? cb : avail);
            if (take) { memcpy(pv, buf.data() + pos, take); pos += take; }
            if (pcbRead) *pcbRead = take;
            return S_OK;
        }
        HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) override
        {
            if (pcbWritten && !tt_mem_writable(pcbWritten, sizeof(ULONG))) return E_POINTER;
            if (cb && (!pv || !tt_mem_readable(pv, cb))) return E_POINTER;
            LOCK;
            if (!writing) {
                xmlDocPtr nd = xmlNewDoc((const xmlChar *)"1.0");
                if (!nd) return E_OUTOFMEMORY;
                writing = true;
                my_gen = ++owner->write_stream_gen;
                owner->replace(nd);
                owner->dirty = false;
            }
            if (cb && !write_buf.append(pv, cb))
                return E_OUTOFMEMORY;
            if (pcbWritten) *pcbWritten = cb;
            return S_OK;
        }
        HRESULT WINAPI Seek(int64_t move, DWORD origin, uint64_t *newPos) override
        {
            if (newPos && !tt_mem_writable(newPos, sizeof(uint64_t))) return E_POINTER;
            LOCK;
            if (writing) {
                if (origin == 0 && move == 0) { if (newPos) *newPos = 0; return S_OK; }
                return E_NOTIMPL;
            }
            ensure_snap_locked();
            uint64_t base = 0;
            if (origin == 0) base = 0;
            else if (origin == 1) base = (uint64_t)pos;
            else if (origin == 2) base = (uint64_t)buf.size();
            else return (HRESULT)0x80030001L; /* STG_E_INVALIDFUNCTION */
            uint64_t dst = 0;
            if (move < 0) {
                uint64_t mag = (uint64_t)(-(move + 1)) + 1u;
                if (mag > base) return (HRESULT)0x80030019L; /* STG_E_SEEKERROR */
                dst = base - mag;
            } else {
                if ((uint64_t)move > (uint64_t)SIZE_MAX - base) return (HRESULT)0x80030019L;
                dst = base + (uint64_t)move;
            }
            pos = (size_t)dst;
            if (newPos) *newPos = dst;
            return S_OK;
        }
        HRESULT WINAPI SetSize(uint64_t) override { return E_NOTIMPL; }
        HRESULT WINAPI CopyTo(::IStream_ *pstm, uint64_t cb, uint64_t *pcbRead, uint64_t *pcbWritten) override
        {
            if (pcbRead && !tt_mem_writable(pcbRead, sizeof(uint64_t))) return E_POINTER;
            if (pcbWritten && !tt_mem_writable(pcbWritten, sizeof(uint64_t))) return E_POINTER;
            if (pcbRead) *pcbRead = 0;
            if (pcbWritten) *pcbWritten = 0;
            if (!pstm || !tt_probe_com_iface(pstm, 5, true)) return (HRESULT)0x80030009L; /* STG_E_INVALIDPOINTER */
            tt::SelfPin<IUnknown> self_pin(this);
            constexpr size_t CHUNK = 4096;
            char tmp[CHUNK];
            uint64_t total_rd = 0, total_wr = 0;
            HRESULT hr = S_OK;
            while (total_rd < cb) {
                size_t take = 0;
                {
                    LOCK;
                    if (writing) { hr = E_FAIL; break; }
                    ensure_snap_locked();
                    size_t avail = pos < buf.size() ? buf.size() - pos : 0;
                    uint64_t want = cb - total_rd;
                    take = want < (uint64_t)avail ? (size_t)want : avail;
                    if (take > CHUNK) take = CHUNK;
                    if (take) { memcpy(tmp, buf.data() + pos, take); pos += take; }
                }
                if (!take) break;
                total_rd += take;
                size_t wr = 0;
                hr = tt_istream_write_exact(pstm, tmp, take, &wr, E_FAIL);
                total_wr += wr;
                if (hr < 0 || wr < take) break;
            }
            if (pcbRead && !tt_probe_poke_copy(pcbRead, &total_rd, sizeof(total_rd))) return E_POINTER;
            if (pcbWritten && !tt_probe_poke_copy(pcbWritten, &total_wr, sizeof(total_wr))) return E_POINTER;
            return hr;
        }
        HRESULT WINAPI Commit(DWORD) override { return S_OK; }
        HRESULT WINAPI Revert() override { return E_NOTIMPL; }
        HRESULT WINAPI LockRegion(uint64_t, uint64_t, DWORD) override { return E_NOTIMPL; }
        HRESULT WINAPI UnlockRegion(uint64_t, uint64_t, DWORD) override { return E_NOTIMPL; }
        HRESULT WINAPI Stat(STATSTG_ *st, DWORD) override
        {
            if (!st || !tt_mem_writable(st, sizeof(STATSTG_))) return (HRESULT)0x80030009L; /* STG_E_INVALIDPOINTER */
            LOCK;
            memset(st, 0, sizeof(STATSTG_));
            st->type = 2; /* STGTY_STREAM */
            if (!writing) {
                ensure_snap_locked();
                st->cbSize = (uint64_t)buf.size();
            }
            return S_OK;
        }
        HRESULT WINAPI Clone(::IStream_ **ppstm) override
        {
            if (ppstm && tt_mem_writable(ppstm, sizeof(void *))) *ppstm = nullptr;
            return E_NOTIMPL;
        }
    };
    struct OleCmdTargetTearOff final : IOleCommandTarget_ {
        Document *owner;
        explicit OleCmdTargetTearOff(Document *o) : owner(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner->AddRef(); }
        ULONG WINAPI TT_NOSP Release() override { return owner->Release(); }
        HRESULT WINAPI QueryStatus(const GUID *, ULONG, void *, void *) override { return (HRESULT)0x80040104; }
        HRESULT WINAPI Exec(const GUID *, DWORD, DWORD, VARIANT *, VARIANT *) override { return (HRESULT)0x80040104; }
    } cmd_to{ this };

    struct PersistMonikerTearOff final : IPersistMoniker_ {
        Document *owner;
        explicit PersistMonikerTearOff(Document *o) : owner(o) {}
        __attribute__((always_inline)) NodeDocLock msx_acquire_lock() { return NodeDocLock(owner); }
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner->AddRef(); }
        ULONG WINAPI TT_NOSP Release() override { return owner->Release(); }
        HRESULT WINAPI GetClassID(GUID *cid) override { return owner->persist_to.GetClassID(cid); }
        HRESULT WINAPI IsDirty() override { return owner->persist_to.IsDirty(); }
        void set_moniker(IUnknown *pimk)
        {
            SiteBox *nb = nullptr;
            if (pimk && probe_com_slots3(pimk)) {
                { tt::AppCall app; pimk->AddRef(); }
                nb = new (std::nothrow) SiteBox(pimk);
                if (!nb) { tt::AppCall app; pimk->Release(); }
            }
            SiteBox *old = nullptr;
            { LOCK; old = owner->cur_moniker; owner->cur_moniker = nb; }
            if (old) old->unpin();
        }
        HRESULT WINAPI Load(BOOL, IUnknown *pimk, IUnknown *pibc, DWORD) override
        {
            if (!pimk || !tt_probe_com_iface(pimk, 10, true)) return E_INVALIDARG;
            tt::CallRefs refs;
            auto safe_rel = [](void *p) {
                if (p && probe_com_slots3(p)) { tt::AppCall app; static_cast<IUnknown *>(p)->Release(); }
            };
            owner->AddRef();
            refs.hold(owner);
            IUnknown *stm = nullptr;
            GUID g_stm = IID_IStream_;
            HRESULT hr;
            {
                tt::AppCall app;
                hr = ((IMoniker_msx_ *)pimk)->BindToStorage(pibc, nullptr, g_stm, (void **)&stm);
            }
            if (hr < 0 || !stm) return hr < 0 ? hr : E_FAIL;
            refs.hold(stm, safe_rel);
            hr = owner->persist_to.Load(stm);
            refs.undo(stm);
            if (hr >= 0) set_moniker(pimk);
            return hr;
        }
        HRESULT WINAPI Save(IUnknown *pimk, IUnknown *pibc, BOOL fRemember) override
        {
            tt::CallRefs refs;
            auto safe_rel = [](void *p) {
                if (p && probe_com_slots3(p)) { tt::AppCall app; static_cast<IUnknown *>(p)->Release(); }
            };
            auto unpin_box = [](void *p) { static_cast<SiteBox *>(p)->unpin(); };
            owner->AddRef();
            refs.hold(owner);
            SiteBox *held = nullptr;
            IUnknown *mk = pimk;
            if (!mk) {
                LOCK;
                held = owner->cur_moniker;
                if (held) held->pin();
            }
            if (held) {
                refs.hold(held, unpin_box);
                mk = held->p;
            }
            if (!mk) return E_INVALIDARG;
            if (!tt_probe_com_iface(mk, 10, true)) return E_INVALIDARG;
            IUnknown *stm = nullptr;
            GUID g_stm = IID_IStream_;
            HRESULT hr;
            {
                tt::AppCall app;
                hr = ((IMoniker_msx_ *)mk)->BindToStorage(pibc, nullptr, g_stm, (void **)&stm);
            }
            if (hr >= 0 && !stm) hr = E_FAIL;
            if (hr >= 0) {
                refs.hold(stm, safe_rel);
                hr = owner->persist_to.Save(stm, fRemember);
                refs.undo(stm);
            }
            if (hr >= 0 && fRemember && pimk) set_moniker(pimk);
            return hr;
        }
        HRESULT WINAPI SaveCompleted(IUnknown *pimk, IUnknown *) override
        {
            tt::SelfPin<IUnknown> self_pin(owner);
            if (pimk && probe_com_slots3(pimk)) set_moniker(pimk);
            return S_OK;
        }
        HRESULT WINAPI GetCurMoniker(IUnknown **pp) override
        {
            if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
            *pp = nullptr;
            tt::SelfPin<IUnknown> self_pin(owner);
            SiteBox *held = nullptr;
            { LOCK; held = owner->cur_moniker; if (held) held->pin(); }
            if (!held || !held->p) { if (held) held->unpin(); return E_FAIL; }
            tt::UnwindUndo held_undo(held, [](void *p) { static_cast<SiteBox *>(p)->unpin(); });
            IUnknown *mk = held->p;
            if (probe_com_slots3(mk)) { tt::AppCall app; mk->AddRef(); }
            held_undo.end();
            held->unpin();
            if (!tt_probe_poke_copy(pp, &mk, sizeof(mk))) { release_com_safe(mk); return E_POINTER; }
            return S_OK;
        }
    } pmon_to{ this };

    struct ProvideClassInfoTearOff final : IProvideClassInfo_ {
        Document *owner;
        explicit ProvideClassInfoTearOff(Document *o) : owner(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner->AddRef(); }
        ULONG WINAPI TT_NOSP Release() override { return owner->Release(); }
        HRESULT WINAPI GetClassInfo(ITypeInfo **ti) override
        {
            const GUID &cid = owner->ver >= 6 ? CLSID_DOMDocument60_ : CLSID_DOMDocument2_;
            return make_msx_typeinfo(0, cid, owner->ver >= 6 ? "DOMDocument60" : "DOMDocument30", ti, 5 /* TKIND_COCLASS */);
        }
    } pci_to{ this };

    bool qi_extra(const GUID &iid, void **out) override
    {
        if (same(iid, IID_IObjectWithSite_)) { AddRef(); *out = static_cast<IObjectWithSite_ *>(&site_to); return true; }
        if (same(iid, IID_IObjectSafety_)) { AddRef(); *out = static_cast<IObjectSafety_ *>(&safety_to); return true; }
        if (same(iid, IID_IPersistStreamInit_) || same(iid, IID_IPersistStream_)) {
            AddRef(); *out = static_cast<IPersistStreamInit_ *>(&persist_to); return true;
        }
        if (same(iid, IID_IConnectionPointContainer_)) {
            AddRef(); *out = static_cast<IConnectionPointContainer_ *>(&cpc_to); return true;
        }
        if (same(iid, IID_IOleCommandTarget_)) { AddRef(); *out = static_cast<IOleCommandTarget_ *>(&cmd_to); return true; }
        if (same(iid, IID_IPersistMoniker_)) { AddRef(); *out = static_cast<IPersistMoniker_ *>(&pmon_to); return true; }
        if (same(iid, IID_IProvideClassInfo_)) { AddRef(); *out = static_cast<IProvideClassInfo_ *>(&pci_to); return true; }
        if (same(iid, IID_IStream_)) {
            auto *s = new (std::nothrow) DocStream(this);
            if (!s) return false;
            *out = static_cast<::IStream_ *>(s);
            return true;
        }
        if ((free_threaded || ver >= 6) && tt_com_qi_ftm(this, iid, out, ver >= 6) == S_OK) return true;
        return false;
    }
    void set_version(int v, bool ft, bool lead_ws = false)
    {
        ver = v; free_threaded = ft; allow_leading_ws = lead_ws;
        if (v < 6) { prohibit_dtd = false; allow_doc_fn = true; allow_script = true; max_depth = 5000; resolve = true; }
        if (v < 4) sel_lang = "XSLPattern";
    }
    struct DocUnk final : IUnknown {
        LONG unk_refs = 0;
        Document *owner;
        explicit DocUnk(Document *o) : owner(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
            *out = NULL;
            const GUID *piid = tt_refiid_ptr(iid);
            if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
            GUID g{}; memcpy(&g, piid, sizeof(GUID));
            if (same(g, IID_IUnknown_)) { AddRef(); *out = this; return S_OK; }
            IXMLDOMDocument *to = wrap_doc(owner);
            if (!to) return E_OUTOFMEMORY;
            HRESULT hr = to->QueryInterface(g, out);
            to->Release();
            return hr;
        }
        ULONG WINAPI AddRef() override
        {
            LONG r = __atomic_add_fetch(&unk_refs, 1, __ATOMIC_ACQ_REL);
            owner->AddRef();
            return (ULONG)r;
        }
        ULONG WINAPI TT_NOSP Release() override
        {
            LONG r = __atomic_sub_fetch(&unk_refs, 1, __ATOMIC_ACQ_REL);
            owner->Release();
            return (ULONG)r;
        }
    } doc_unk{ this };

    HRESULT WINAPI cloneNode(VARIANT_BOOL deep, IXMLDOMNode **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_INVALIDARG;
        LOCK;
        Document *nd = new (std::nothrow) Document();
        if (!nd || !nd->xdoc) { if (nd) nd->Release(); return E_OUTOFMEMORY; }
        nd->set_version(ver, free_threaded);
        nd->preserve_ws = preserve_ws;
        nd->validate_on_parse = validate_on_parse;
        nd->resolve = resolve;
        nd->prohibit_dtd = prohibit_dtd;
        nd->allow_doc_fn = allow_doc_fn;
        nd->allow_script = allow_script;
        nd->inline_schema = inline_schema;
        nd->multi_errors = multi_errors;
        nd->normalize_attrs = normalize_attrs;
        nd->max_depth = max_depth;
        nd->max_size = max_size;
        nd->sel_lang = sel_lang;
        nd->sel_ns = sel_ns;
        if (deep != VARIANT_FALSE) {
            xmlDocPtr cp = xmlCopyDoc(xdoc, 1);
            if (!cp) { nd->Release(); return E_OUTOFMEMORY; }
            nd->replace(cp);
        }
        IXMLDOMDocument *to = wrap_doc(nd);
        nd->Release();
        if (!to) return E_OUTOFMEMORY;
        *out = to;
        return S_OK;
    }
    LONG err_code = 0, err_line = 0, err_pos = 0; std::string err_reason, err_src;
    Document() : NodeImpl((xmlNodePtr)nullptr, (Document *)nullptr)
    {
        xdoc = xmlNewDoc((const xmlChar *)"1.0");
        node = (xmlNodePtr)xdoc;
        if (xdoc) xdoc->_private = this;
        doc_self_ = this;
        wrapper_add(this, nullptr, this);
        wrapper_add(&doc_unk, nullptr, this);
    }
    ~Document() override = default;
    bool try_addref()
    {
        LONG r = __atomic_load_n(&refs, __ATOMIC_ACQUIRE);
        while (r > 0) {
            if (__atomic_compare_exchange_n(&refs, &r, r + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return true;
        }
        return false;
    }
    bool supports(const GUID &iid) override { return same(iid, IID_Document) || same(iid, IID_Document2) || (ver >= 6 && same(iid, IID_Document3)); }
    void destroy(std::vector<SiteBox *> *drop_boxes, IUnknown **drop_schemas, IUnknown **, std::vector<IUnknown *> *drop_extra) override
    {
        /* every wrapper is gone (they hold references to the document): free root detached subtrees */
        pi_attrs.clear();
        pi_attr_owners.clear();
        explicit_open_tags.clear();
        ws_only_elems.clear();
        ws_indent_elems.clear();
        attr_order.clear();
        if (doc_ns_coll) {
            /* Clear weak back-pointer under wrappers_lock before releasing outside lock */
            clear_doc_ns_coll_locked(doc_ns_coll);
            drop_extra->push_back(doc_ns_coll);
            doc_ns_coll = NULL;
        }
        std::vector<xmlNodePtr> roots(detached.begin(), detached.end());
        detached.clear();
        for (xmlNodePtr n : roots) {
            if (!n || n->parent) continue;
            bool ours = n->doc == xdoc; for (xmlDocPtr d : retired) ours = ours || n->doc == d;
            if (ours) xmlFreeNode(n);
        }
        for (xmlDocPtr d : retired) xmlFreeDoc(d);
        if (xdoc) xmlFreeDoc(xdoc);
        for (xmlNsPtr ns : detached_ns) xmlFreeNs(ns);
        detached_ns.clear();
        *drop_schemas = schemas; schemas = NULL;
        if (site) { drop_boxes->push_back(site); site = nullptr; }
        if (onready_cb) { drop_extra->push_back(onready_cb); onready_cb = nullptr; }
        if (ondata_cb) { drop_extra->push_back(ondata_cb); ondata_cb = nullptr; }
        if (ontransform_cb) { drop_extra->push_back(ontransform_cb); ontransform_cb = nullptr; }
        if (cur_moniker) { drop_boxes->push_back(cur_moniker); cur_moniker = nullptr; }
        for (auto &cs : cp_sinks) if (cs.box) drop_boxes->push_back(cs.box);
        cp_sinks.clear();
        wrapper_remove(&doc_unk);
        wrapper_remove(this);
        delete this;
    }
    void replace(xmlDocPtr d)
    {
        if (!d) return;
        /* the old tree stays allocated until destruction: wrappers may still point into it */
        if (xdoc) {
            xdoc->_private = NULL;
            retired.push_back(xdoc);
        }
        dtd_order.clear();
        set_attrs.clear();
        attr_cache.clear();
        sax_stack.clear();
        sax_writing = false;
        xdoc = d; node = (xmlNodePtr)d; d->_private = this;
        dom_gen++;
    }
    bool reset_empty()
    {
        xmlDocPtr d = xmlNewDoc((const xmlChar *)"1.0");
        if (!d) return false;
        replace(d);
        return true;
    }
    HRESULT parse(std::string_view bytes, bool force_utf8, VARIANT_BOOL *ok);
    bool save_bytes(std::string *out);

    HRESULT WINAPI get_doctype(IXMLDOMDocumentType **out) override
    {
        if (!out) return E_INVALIDARG;
        IXMLDOMDocumentType *nil = nullptr;
        if (!tt_probe_poke_copy(out, &nil, sizeof(nil))) return E_POINTER;
        IXMLDOMDocumentType *res = nullptr;
        bool has_dtd = false;
        {
            LOCK;
            xmlDtdPtr dtd = xmlGetIntSubset(xdoc);
            if (dtd) { has_dtd = true; res = (IXMLDOMDocumentType *)wrap_typed((xmlNodePtr)dtd, this); }
        }
        return has_dtd ? msx_poke_com(out, res) : S_FALSE;
    }
    HRESULT WINAPI get_implementation(IXMLDOMImplementation **out) override;
    HRESULT WINAPI get_documentElement(IXMLDOMElement **out) override
    {
        if (!out) return E_INVALIDARG;
        IXMLDOMElement *nil = nullptr;
        if (!tt_probe_poke_copy(out, &nil, sizeof(nil))) return E_POINTER;
        IXMLDOMElement *res = nullptr;
        bool has_root = false;
        {
            LOCK;
            xmlNodePtr r = xmlDocGetRootElement(xdoc);
            if (r) { has_root = true; res = (IXMLDOMElement *)wrap_typed(r, this); }
        }
        return has_root ? msx_poke_com(out, res) : S_FALSE;
    }
    HRESULT WINAPI putref_documentElement(IXMLDOMElement *e) override
    {
        tt::SelfPin<IUnknown> self_pin(this);
        NodeProbe ep(e);
        DocMultiLock lock_(nullptr, this, ep.ptr);
        xmlNodePtr n = unwrap_locked(ep.ptr);
        if (!n || n->type != XML_ELEMENT_NODE) return E_INVALIDARG;
        if (n->doc != xdoc) {
            n = xmlDocCopyNode(n, xdoc, 1);
            if (!n) return E_OUTOFMEMORY;
        } else { xmlUnlinkNode(n); erase_detached(n); }
        xmlNodePtr old = xmlDocSetRootElement(xdoc, n);
        if (n->_private) ((NodeUnk *)n->_private)->in_tree = true;
        if (old) {
            if (old->_private) ((NodeUnk *)old->_private)->in_tree = false;
            track_detached(old);
        }
        dom_gen++;
        return S_OK;
    }
    template <class T> T *created_locked(xmlNodePtr n)
    {
        if (!n) return nullptr;
        track_detached(n);
        return (T *)wrap_typed(n, this);
    }
    IXMLDOMNode *created_node_locked(xmlNodePtr n)
    {
        if (!n) return nullptr;
        track_detached(n);
        return wrap(n, this);
    }
    xmlNodePtr new_element(const std::string &qn, const std::string &uri)
    {
        size_t c = qn.find(':');
        std::string local = c == std::string::npos ? qn : qn.substr(c + 1), prefix = c == std::string::npos ? "" : qn.substr(0, c);
        xmlNodePtr n = xmlNewDocNode(xdoc, NULL, X(local), NULL);
        if (n && !uri.empty()) {
            /* Implicit namespace from createNode: set n->ns without adding an explicit xmlns attribute to n->nsDef. */
            xmlNsPtr ns = xmlNewNs(NULL, X(uri), prefix.empty() ? NULL : X(prefix));
            if (ns) { detached_ns.push_back(ns); xmlSetNs(n, ns); }
        }
        else if (n && !prefix.empty()) { xmlFree((xmlChar *)n->name); n->name = xmlStrdup(X(qn)); }
        return n;
    }
    HRESULT WINAPI createElement(BSTR name, IXMLDOMElement **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out)) || !name) return E_INVALIDARG;   /* Win11: out checked before the name */
        std::string n;
        if (!safe_utf8(name, &n)) return E_INVALIDARG;
        if (n.empty()) return E_FAIL;   /* no name: out stays untouched */
        IXMLDOMElement *nil = nullptr;
        if (!tt_probe_poke_copy(out, &nil, sizeof(nil))) return E_POINTER;
        IXMLDOMElement *res = nullptr;
        {
            LOCK;
            if (sax_writing) return E_FAIL;
            if (xmlValidateName(X(n), 0)) return E_FAIL;   /* not an XML Name ("1bad") */
            res = created_locked<IXMLDOMElement>(new_element(n, ""));
        }
        return msx_poke_com(out, res);
    }
    HRESULT WINAPI createDocumentFragment(IXMLDOMDocumentFragment **out) override
    {
        if (!out) return E_INVALIDARG;
        IXMLDOMDocumentFragment *nil = nullptr;
        if (!tt_probe_poke_copy(out, &nil, sizeof(nil))) return E_POINTER;
        IXMLDOMDocumentFragment *res = nullptr;
        { LOCK; res = created_locked<IXMLDOMDocumentFragment>(xmlNewDocFragment(xdoc)); }
        return msx_poke_com(out, res);
    }
    HRESULT WINAPI createTextNode(BSTR t, IXMLDOMText **out) override
    {
        if (!out) return E_INVALIDARG;
        IXMLDOMText *nil = nullptr;
        if (!tt_probe_poke_copy(out, &nil, sizeof(nil))) return E_POINTER;
        std::string raw;
        if (!safe_utf8(t, &raw)) return E_INVALIDARG;
        std::string s = normalize_xml_lf(raw);
        IXMLDOMText *res = nullptr;
        { LOCK; res = created_locked<IXMLDOMText>(xmlNewDocText(xdoc, X(s))); }
        return msx_poke_com(out, res);
    }
    HRESULT WINAPI createComment(BSTR t, IXMLDOMComment **out) override
    {
        if (!out) return E_INVALIDARG;
        IXMLDOMComment *nil = nullptr;
        if (!tt_probe_poke_copy(out, &nil, sizeof(nil))) return E_POINTER;
        std::string raw;
        if (!safe_utf8(t, &raw)) return E_INVALIDARG;
        std::string s = normalize_xml_lf(raw);
        if (ends_markup(XML_COMMENT_NODE, s)) return E_INVALIDARG;
        IXMLDOMComment *res = nullptr;
        { LOCK; res = created_locked<IXMLDOMComment>(xmlNewDocComment(xdoc, X(s))); }
        return msx_poke_com(out, res);
    }
    HRESULT WINAPI createCDATASection(BSTR t, IXMLDOMCDATASection **out) override
    {
        if (!out) return E_INVALIDARG;
        IXMLDOMCDATASection *nil = nullptr;
        if (!tt_probe_poke_copy(out, &nil, sizeof(nil))) return E_POINTER;
        std::string raw;
        if (!safe_utf8(t, &raw)) return E_INVALIDARG;
        std::string s = normalize_xml_lf(raw);
        IXMLDOMCDATASection *res = nullptr;
        { LOCK; res = created_locked<IXMLDOMCDATASection>(xmlNewCDataBlock(xdoc, X(s), (int)s.size())); }
        return msx_poke_com(out, res);
    }
    HRESULT WINAPI createProcessingInstruction(BSTR target, BSTR data, IXMLDOMProcessingInstruction **out) override
    {
        if (!out) return E_INVALIDARG;
        IXMLDOMProcessingInstruction *nil = nullptr;
        if (!tt_probe_poke_copy(out, &nil, sizeof(nil))) return E_POINTER;
        if (!target) return E_FAIL;
        std::string t, raw_d;
        if (!safe_utf8(target, &t)) return E_INVALIDARG;
        if (t.empty()) return E_FAIL;
        if (!safe_utf8(data, &raw_d)) return E_INVALIDARG;
        std::string d = normalize_xml_lf(raw_d);
        if (xmlValidateName(X(t), 0)) return E_FAIL;   /* not an XML Name ("bad name"): Win11 26100 */
        if (ends_markup(XML_PI_NODE, d)) return E_INVALIDARG;
        if (t == "xml") { HRESULT hr = check_xml_decl(data ? d : std::string(), !data); if (hr < 0) return hr; }
        IXMLDOMProcessingInstruction *res = nullptr;
        { LOCK; res = created_locked<IXMLDOMProcessingInstruction>(xmlNewDocPI(xdoc, X(t), X(d))); }
        return msx_poke_com(out, res);
    }
    /* the data of an <?xml?> declaration: version, encoding and standalone pseudo-attributes, quoted */
    static HRESULT check_xml_decl(const std::string &d, bool null)
    {
        if (null) return (HRESULT)0xC00CE507;   /* XML_E_XMLDECLSYNTAX */
        for (size_t i = 0; i < d.size();) {
            while (i < d.size() && strchr(" \t\r\n", d[i])) i++;
            if (i >= d.size()) break;
            size_t eq = d.find('=', i);
            if (eq == std::string::npos) return (HRESULT)0xC00CE501;   /* XML_E_MISSINGEQUALS */
            std::string name = d.substr(i, eq - i);
            while (!name.empty() && name.back() == ' ') name.pop_back();
            if (name != "version" && name != "encoding" && name != "standalone") return (HRESULT)0xC00CE56C;   /* XML_E_UNEXPECTED_ATTRIBUTE */
            size_t q = eq + 1;
            while (q < d.size() && d[q] == ' ') q++;
            if (q >= d.size() || (d[q] != '"' && d[q] != '\'')) return (HRESULT)0xC00CE502;   /* XML_E_MISSINGQUOTE */
            size_t end = d.find(d[q], q + 1);
            if (end == std::string::npos) return (HRESULT)0xC00CE506;   /* XML_E_BADCHARINSTRING */
            i = end + 1;
        }
        return S_OK;
    }
    HRESULT WINAPI createAttribute(BSTR name, IXMLDOMAttribute **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out)) || !name) return E_INVALIDARG;
        std::string n;
        if (!safe_utf8(name, &n)) return E_INVALIDARG;
        if (n.empty()) return E_FAIL;   /* out stays untouched */
        IXMLDOMAttribute *nil = nullptr;
        if (!tt_probe_poke_copy(out, &nil, sizeof(nil))) return E_POINTER;
        IXMLDOMAttribute *res = nullptr;
        {
            LOCK;
            xmlAttrPtr a = xmlNewDocProp(xdoc, X(n), NULL);
            res = created_locked<IXMLDOMAttribute>((xmlNodePtr)a);
        }
        return msx_poke_com(out, res);
    }
    HRESULT WINAPI createEntityReference(BSTR name, IXMLDOMEntityReference **out) override
    {
        if (!out) return E_INVALIDARG;
        IXMLDOMEntityReference *nil = nullptr;
        if (!tt_probe_poke_copy(out, &nil, sizeof(nil))) return E_POINTER;
        if (!name) return E_FAIL;
        std::string n;
        if (!safe_utf8(name, &n)) return E_INVALIDARG;
        if (n.empty() || n.find(':') != std::string::npos) return E_FAIL;
        IXMLDOMEntityReference *res = nullptr;
        { LOCK; res = created_locked<IXMLDOMEntityReference>(xmlNewReference(xdoc, X(n))); }
        return msx_poke_com(out, res);
    }
    HRESULT WINAPI getElementsByTagName(BSTR name, IXMLDOMNodeList **out) override;
    HRESULT WINAPI createNode(VARIANT type, BSTR name, BSTR uri, IXMLDOMNode **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
        tt::SelfPin<IUnknown> self_pin(this);
        /* VariantChangeType / variant_string outside msx_lock */
        VARIANT t; tt_VariantInit(&t);
        if (tt_VariantChangeType(&t, &type, 0, VT_I4) < 0) {
            /* a node type name ("element", "text", ...) */
            std::string s = variant_string(type);
            static const char *const names[] = { "", "element", "attribute", "text", "cdatasection", "entityreference", "", "processinginstruction", "comment", "", "", "documentfragment" };
            t.vt = VT_I4; t.lVal = 0;
            for (int i = 1; i < 12; i++) if (names[i][0] && !strcasecmp(s.c_str(), names[i])) t.lVal = i;
        }
        /* element, attribute, entity reference and PI need a name; without one out stays untouched */
        std::string n, u;
        if (!safe_utf8(name, &n) || !safe_utf8(uri, &u)) return E_INVALIDARG;
        if ((t.lVal == 1 || t.lVal == 2 || t.lVal == 5 || t.lVal == 7) && n.empty()) return E_FAIL;
        /* a prefixed element needs a namespace URI (Win11 26100: E_FAIL, out untouched) */
        if (t.lVal == 1 && u.empty() && n.find(':') != std::string::npos) return E_FAIL;
        if (t.lVal == 5 && (!u.empty() || n.find(':') != std::string::npos)) return E_FAIL;
        IXMLDOMNode *res = NULL;
        {
            LOCK;
            xmlNodePtr x = NULL;
            switch (t.lVal) {
            case 1: x = new_element(n, u); break;
            case 2: {
                if (n == "xmlns" || !n.compare(0, 6, "xmlns:")) {
                    x = (xmlNodePtr)xmlNewDocProp(xdoc, X(n), NULL);
                } else {
                    size_t col = n.find(':');
                    std::string pref = col == std::string::npos ? "" : n.substr(0, col);
                    std::string loc = col == std::string::npos ? n : n.substr(col + 1);
                    xmlAttrPtr a = xmlNewDocProp(xdoc, X(u.empty() ? n : loc), NULL);
                    if (a && !u.empty()) {
                        xmlNsPtr ns = xmlNewNs(NULL, X(u), pref.empty() ? NULL : X(pref));
                        if (ns) { detached_ns.push_back(ns); a->ns = ns; }
                    }
                    x = (xmlNodePtr)a;
                }
                break;
            }
            case 3: x = xmlNewDocText(xdoc, (const xmlChar *)""); break;
            case 4: x = xmlNewCDataBlock(xdoc, (const xmlChar *)"", 0); break;
            case 5: x = xmlNewReference(xdoc, X(n)); break;
            case 7: x = xmlNewDocPI(xdoc, X(n), NULL); break;
            case 8: x = xmlNewDocComment(xdoc, (const xmlChar *)""); break;
            case 11: x = xmlNewDocFragment(xdoc); break;
            default: return E_INVALIDARG;
            }
            res = created_node_locked(x);
        }
        return msx_poke_com(out, res);
    }
    HRESULT WINAPI nodeFromID(BSTR id, IXMLDOMNode **out) override
    {
        if (!id || !out || !tt_mem_writable(out, sizeof(void *))) return E_INVALIDARG;
        LOCK;
        xmlAttrPtr a = xmlGetID(xdoc, X(utf8(id)));
        xmlNodePtr parent = a ? a->parent : NULL;
        if (parent) {
            xmlNodePtr top = parent;
            while (top->parent) top = top->parent;
            if (top != (xmlNodePtr)xdoc) parent = NULL;
        }
        return relative(parent, out);
    }
    HRESULT WINAPI load(VARIANT src, VARIANT_BOOL *ok) override;
    HRESULT WINAPI get_readyState(LONG *s) override { if (!s || !tt_mem_writable(s, sizeof(*s))) return E_INVALIDARG; *s = 4; return S_OK; }   /* READYSTATE_COMPLETE: loads are synchronous */
    HRESULT WINAPI get_parseError(IXMLDOMParseError **out) override;
    HRESULT WINAPI get_url(BSTR *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(BSTR))) return E_INVALIDARG;
        std::string u;
        { LOCK; u = url; }
        if (u.empty()) { *out = NULL; return S_FALSE; }
        return str_out(out, bstr8n(u));
    }
    HRESULT WINAPI get_async(VARIANT_BOOL *v) override { if (v) { if (!tt_mem_writable(v, sizeof(*v))) return E_INVALIDARG; *v = async ? VARIANT_TRUE : VARIANT_FALSE; } return S_OK; }
    HRESULT WINAPI put_async(VARIANT_BOOL v) override { async = v != VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI abort() override { return S_OK; }
    HRESULT WINAPI loadXML(BSTR s, VARIANT_BOOL *ok) override { if (ok && !tt_mem_writable(ok, sizeof(*ok))) return E_INVALIDARG; std::string u = utf8(s); LOCK; url.clear(); return parse(u, true, ok); }
    HRESULT WINAPI save(VARIANT dst) override;
    HRESULT WINAPI get_validateOnParse(VARIANT_BOOL *v) override { if (v) { if (!tt_mem_writable(v, sizeof(*v))) return E_INVALIDARG; *v = validate_on_parse ? VARIANT_TRUE : VARIANT_FALSE; } return S_OK; }
    HRESULT WINAPI put_validateOnParse(VARIANT_BOOL v) override { validate_on_parse = v != VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI get_resolveExternals(VARIANT_BOOL *v) override { if (v) { if (!tt_mem_writable(v, sizeof(*v))) return E_INVALIDARG; *v = resolve ? VARIANT_TRUE : VARIANT_FALSE; } return S_OK; }
    HRESULT WINAPI put_resolveExternals(VARIANT_BOOL v) override { resolve = v != VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI get_preserveWhiteSpace(VARIANT_BOOL *v) override { if (v) { if (!tt_mem_writable(v, sizeof(*v))) return E_INVALIDARG; *v = preserve_ws ? VARIANT_TRUE : VARIANT_FALSE; } return S_OK; }
    HRESULT WINAPI put_preserveWhiteSpace(VARIANT_BOOL v) override { preserve_ws = v != VARIANT_FALSE; return S_OK; }
    HRESULT set_event_cb(VARIANT v, IUnknown *Document::*slot)
    {
        if (v.vt != VT_DISPATCH && v.vt != VT_UNKNOWN) return DISP_E_TYPEMISMATCH;
        tt::SelfPin<IUnknown> self_pin(this);
        tt::CallRefs refs;
        IUnknown *next = nullptr;
        if (v.punkVal) {
            if (!probe_com_slots3(v.punkVal)) return E_INVALIDARG;
            HRESULT qhr = qi_guest_local(v.punkVal, IID_IDispatch_, (void **)&next);
            if (qhr < 0 || !next || !tt_probe_com_iface(next, 7, true)) {
                if (qhr >= 0 && next && probe_com_slots3(next)) { tt::AppCall app; next->Release(); }
                return DISP_E_TYPEMISMATCH;
            }
            refs.hold(next, release_com_safe);
        }
        IUnknown *old = nullptr;
        { LOCK; old = this->*slot; this->*slot = next; if (next) refs.give(next); }
        if (old) { tt::AppCall app; old->Release(); }
        return S_OK;
    }
    HRESULT WINAPI put_onreadystatechange(VARIANT v) override { return set_event_cb(v, &Document::onready_cb); }
    HRESULT WINAPI put_ondataavailable(VARIANT v) override { return set_event_cb(v, &Document::ondata_cb); }
    HRESULT WINAPI put_ontransformnode(VARIANT v) override { return set_event_cb(v, &Document::ontransform_cb); }
    HRESULT WINAPI get_namespaces(IXMLDOMSchemaCollection **out) override;
    HRESULT WINAPI get_schemas(VARIANT *v) override;
    HRESULT WINAPI putref_schemas(VARIANT v) override;
    LONG validate_schema(xmlNodePtr n, std::string *why);
    HRESULT WINAPI validate(IXMLDOMParseError **out) override { return validate_impl(this, out, true); }
    HRESULT validate_impl(IXMLDOMNode *n, IXMLDOMParseError **out, bool allow_doc);
    /* the boolean/integer second-level properties: name, member, the msxml version that knows it */
    struct BoolProp { const char *name; bool Document::*field; int since; };
    static const BoolProp *bool_prop(const std::string &n, int ver)
    {
        static const BoolProp props[] = {
            { "ProhibitDTD", &Document::prohibit_dtd, 3 }, { "AllowDocumentFunction", &Document::allow_doc_fn, 3 },
            { "AllowXsltScript", &Document::allow_script, 3 }, { "NewParser", &Document::new_parser, 3 },
            { "ServerHTTPRequest", &Document::server_http, 3 }, { "ForcedResync", &Document::forced_resync, 3 },
            { "ValidateOnParse", &Document::validate_on_parse, 4 }, { "ResolveExternals", &Document::resolve, 4 },
            { "UseInlineSchema", &Document::inline_schema, 4 }, { "MultipleErrorMessages", &Document::multi_errors, 4 },
            { "NormalizeAttributeValues", &Document::normalize_attrs, 6 }, { "PopulateElementDefaultValues", &Document::populate_defaults, 6 },
        };
        for (const BoolProp &p : props) if (!strcasecmp(p.name, n.c_str())) return ver >= p.since ? &p : NULL;
        return NULL;
    }
    HRESULT WINAPI setProperty(BSTR name, VARIANT v) override
    {
        tt::SelfPin<IUnknown> self_pin(this);
        /* VariantChangeType outside msx_lock (may invoke guest IDispatch on VT_DISPATCH) */
        std::string n = utf8(name);
        VARIANT c; tt_VariantInit(&c);
        if (!strcasecmp(n.c_str(), "SelectionNamespaces") || !strcasecmp(n.c_str(), "SelectionLanguage")) {
            if (tt_VariantChangeType(&c, &v, 0, VT_BSTR) < 0) return E_FAIL;
            std::string val = utf8(c.bstrVal); tt_VariantClear(&c);
            if (!strcasecmp(n.c_str(), "SelectionLanguage")) {
                if (!strcasecmp(val.c_str(), "XPath")) val = "XPath";
                else if (!strcasecmp(val.c_str(), "XSLPattern")) val = "XSLPattern";
                else return E_FAIL;
                LOCK;
                sel_lang = val;
                return S_OK;
            }
            /* a malformed value is an error, but stored all the same (domdoc.c:5813; 6.0 loses the old value too) */
            { LOCK; sel_ns = val; }
            for (size_t i = 0; i < val.size();) {
                while (i < val.size() && strchr(" \t\r\n", val[i])) i++;
                if (i >= val.size()) break;
                if (val.compare(i, 5, "xmlns")) return E_FAIL;
                size_t eq = val.find('=', i);
                if (eq == std::string::npos || eq + 1 >= val.size() || (val[eq + 1] != '\'' && val[eq + 1] != '"')) return E_FAIL;
                size_t end = val.find(val[eq + 1], eq + 2);
                if (end == std::string::npos) return E_FAIL;
                if (eq > i + 5 && (val[i + 5] != ':' || eq == i + 6)) return E_FAIL;
                i = end + 1;
            }
            return S_OK;
        }
        if (n == "MaxElementDepth" || !strcasecmp(n.c_str(), "MaxXMLSize")) {
            if (tt_VariantChangeType(&c, &v, 0, VT_I4) < 0 || c.lVal < 0) return E_INVALIDARG;
            LOCK;
            (n == "MaxElementDepth" ? max_depth : max_size) = c.lVal;
            return S_OK;
        }
        if (const BoolProp *p = bool_prop(n, ver)) {
            if (tt_VariantChangeType(&c, &v, 0, VT_BOOL) < 0) return E_FAIL;
            LOCK;
            this->*(p->field) = c.boolVal != VARIANT_FALSE;
            return S_OK;
        }
        return E_FAIL;
    }
    HRESULT WINAPI getProperty(BSTR name, VARIANT *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(*v))) return E_INVALIDARG;
        std::string n = utf8(name);
        VARIANT tmp; tt_VariantInit(&tmp);
        {
            LOCK;
            if (!strcasecmp(n.c_str(), "SelectionNamespaces")) { tmp.vt = VT_BSTR; tmp.bstrVal = bstr8n(sel_ns); }
            else if (!strcasecmp(n.c_str(), "SelectionLanguage")) { tmp.vt = VT_BSTR; tmp.bstrVal = bstr8n(sel_lang); }
            else if (n == "MaxElementDepth") { tmp.vt = VT_I4; tmp.lVal = max_depth; }
            else if (!strcasecmp(n.c_str(), "MaxXMLSize")) { tmp.vt = VT_I4; tmp.lVal = max_size; }
            else if (const BoolProp *p = bool_prop(n, ver)) { tmp.vt = VT_BOOL; tmp.boolVal = this->*(p->field) ? VARIANT_TRUE : VARIANT_FALSE; }
            else return E_FAIL;
        }
        if (!tt_probe_poke_copy(v, &tmp, sizeof(tmp))) {
            if (tmp.vt == VT_BSTR && tmp.bstrVal) tt_SysFreeString(tmp.bstrVal);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI validateNode(IXMLDOMNode *n, IXMLDOMParseError **out) override;
    LONG validate_tree(xmlNodePtr n, std::string *reason, std::vector<std::pair<LONG, std::string>> *all_out = nullptr);
    HRESULT WINAPI importNode(IXMLDOMNode *n, VARIANT_BOOL deep, IXMLDOMNode **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_INVALIDARG;
        tt::SelfPin<IUnknown> self_pin(this);
        NodeProbe np(n);
        DocMultiLock lock_(nullptr, this, np.ptr);
        xmlNodePtr x = unwrap_locked(np.ptr);
        if (!x) return E_INVALIDARG;
        xmlNodePtr c = xmlDocCopyNode(x, xdoc, deep ? 1 : 2);
        if (!c) return E_OUTOFMEMORY;
        track_detached(c);
        *out = wrap(c, this);
        return S_OK;
    }
};

static Document *doc_try_pin(Document *d) { return (d && d->try_addref()) ? d : nullptr; }
static void doc_lock_pin_push(Document *d, uintptr_t fp, unsigned *at_out)
{
    {
        tt::NoStop ns;
        if (__builtin_expect(d->mu.try_lock(), 1)) {
            tt_nosuspend_enter();
            d->AddRef();
            unsigned idx = tt_unwind_locks.n;
            if (idx < sizeof tt_unwind_locks.e / sizeof *tt_unwind_locks.e) {
                tt_unwind_locks.e[idx] = { fp, d, tt_msx_doc_unlock_unwind, ++tt_unwind_seq | TT_UNWIND_REGION };
                tt_unwind_locks.n = idx + 1;
            } else tt_unwind_list_full();
            *at_out = idx;
            return;
        }
    }
    tt::may_end();
    for (;;) {
        tt::NoStop ns;
        if (d->mu.wait()) {
            tt_nosuspend_enter();
            d->AddRef();
            unsigned idx = tt_unwind_locks.n;
            if (idx < sizeof tt_unwind_locks.e / sizeof *tt_unwind_locks.e) {
                tt_unwind_locks.e[idx] = { fp, d, tt_msx_doc_unlock_unwind, ++tt_unwind_seq | TT_UNWIND_REGION };
                tt_unwind_locks.n = idx + 1;
            } else tt_unwind_list_full();
            *at_out = idx;
            return;
        }
    }
}
static void doc_unlock_unpin_pop(Document *d, unsigned at)
{
    if (at < tt_unwind_locks.n) tt_unwind_locks.n = at;
    d->mu.unlock();
    tt_nosuspend_leave();
    d->Release();
}
extern "C" void tt_msx_doc_unlock_unwind(void *p)
{
    Document *d = (Document *)p;
    if (!d || !d->mu.owned_by_self()) return;
    d->mu.unlock();
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (tt_nosuspend > 0) tt_nosuspend_leave();
    if (!tt_unwind_ending) d->Release();   /* (the last one releases objects of the program) */
}
static void doc_unlock_unpin_extra(Document *d) { if (d) d->Release(); }
static Document *node_unk_doc_read(NodeUnk *u) { return u ? __atomic_load_n(&u->doc, __ATOMIC_ACQUIRE) : nullptr; }
static Document *unwrap_pin_entry(const void *p, NodeUnk **out_unk)
{
    if (out_unk) *out_unk = nullptr;
    if (!p) return nullptr;
    WrapperShard &sh = wrapper_shard(p);
    tt::ScopedRdLock rl(sh.lock);
    if (!sh.map) return nullptr;
    auto it = sh.map->find(p);
    if (it == sh.map->end()) return nullptr;
    NodeUnk *u = it->second.first;
    if (out_unk) *out_unk = u;
    Document *d = u ? __atomic_load_n(&u->doc, __ATOMIC_ACQUIRE) : it->second.second;
    return doc_try_pin(d);
}
static int doc_ver(Document *d) { return d ? d->ver : 6; }
static bool is_attached_xmlns_attr_locked(Document *d, xmlNodePtr node)
{
    if (!node || node->type != XML_ATTRIBUTE_NODE || node->ns || !node->name) return false;
    const char *nm = (const char *)node->name;
    if (strcmp(nm, "xmlns") != 0 && strncmp(nm, "xmlns:", 6) != 0) return false;
    if (node->parent != NULL) return true;
    return d && d->pi_attr_owners.count((xmlAttrPtr)node) != 0;
}
static void copy_elem_flags_locked(Document *d, xmlNodePtr src, xmlNodePtr dst)
{
    if (!d || !src || !dst) return;
    if (d->explicit_open_tags.count(src)) d->explicit_open_tags.insert(dst);
    if (d->ws_only_elems.count(src)) d->ws_only_elems.insert(dst);
    if (d->ws_indent_elems.count(src)) d->ws_indent_elems.insert(dst);
    auto it = d->attr_order.find(src);
    if (it != d->attr_order.end()) d->attr_order[dst] = it->second;
}
static xmlNsPtr ensure_dt_ns_locked(Document *d, xmlNodePtr node)
{
    static const char *const kDtUri = "urn:schemas-microsoft-com:datatypes";
    xmlNsPtr ns = xmlSearchNsByHref(node->doc, node, (const xmlChar *)kDtUri);
    if (ns) return ns;
    /* Check if an explicit xmlns:prefix attribute in properties already declares this URI (test_xmlns_attribute). */
    for (xmlNodePtr p = node; p && p->type == XML_ELEMENT_NODE; p = p->parent) {
        for (xmlAttrPtr a = p->properties; a; a = a->next) {
            if (!a->ns && a->name && !strncmp((const char *)a->name, "xmlns:", 6)) {
                if (content((xmlNodePtr)a) == kDtUri) {
                    xmlNsPtr n = xmlNewNs(NULL, (const xmlChar *)kDtUri, a->name + 6);
                    if (n && d) d->detached_ns.push_back(n);
                    return n;
                }
            }
        }
    }
    return xmlNewNs(node, (const xmlChar *)kDtUri, (const xmlChar *)"dt");
}

ULONG WINAPI NodeUnk::AddRef()
{
    LONG r = __atomic_add_fetch(&ext_refs, 1, __ATOMIC_ACQ_REL);
    if (r == 1 && doc) doc->AddRef();
    return (ULONG)(r + (in_tree ? 1 : 0));
}
ULONG WINAPI TT_NOSP NodeUnk::Release()
{
    bool tree = in_tree;
    LONG r = __atomic_sub_fetch(&ext_refs, 1, __ATOMIC_ACQ_REL);
    ULONG ret = (ULONG)(r + (tree ? 1 : 0));
    if (__builtin_expect(r == 0, 0)) TT_COM_COLD({
        Document *drop = nullptr;
        {
            NodeDocLock lock_(this, nullptr);
            if (__atomic_load_n(&ext_refs, __ATOMIC_ACQUIRE) == 0) {
                if (node && node->_private == this) node->_private = NULL;
                wrapper_remove(this);
                drop = doc;
                delete this;
            }
        }
        if (drop) drop->Release();
    });
    return ret;
}

template <class I> NodeImpl<I>::NodeImpl(xmlNodePtr n, Document *d) : node(n), doc_self_(d) {}
template <class I> NodeImpl<I>::NodeImpl(NodeUnk *u, IUnknown *parent, bool typed)
    : node(u ? u->node : NULL), doc_self_(nullptr), unk(u), parent_to(parent), is_typed(typed)
{
    if (parent_to) parent_to->AddRef();
    wrapper_add(this, u, u ? u->doc : NULL);
}
template <class I> void NodeImpl<I>::destroy(std::vector<SiteBox *> *, IUnknown **, IUnknown **drop_doc, std::vector<IUnknown *> *)
{
    wrapper_remove(this);
    *drop_doc = parent_to ? parent_to : static_cast<IUnknown *>(unk);
    delete this;
}
/* n, one of its attributes or a descendant has a COM wrapper (iterative: libxml2 trees can be very deep) */
static bool subtree_wrapped(xmlNodePtr n)
{
    for (xmlNodePtr c = n; c;) {
        if (c->_private) return true;
        if (c->type == XML_ELEMENT_NODE)
            for (xmlAttrPtr a = c->properties; a; a = a->next) {
                if (a->_private) return true;
                for (xmlNodePtr t = a->children; t; t = t->next) if (t->_private) return true;
            }
        /* an entity reference's children are the entity's own nodes, not part of this subtree */
        if (c->children && c->type != XML_ENTITY_REF_NODE) { c = c->children; continue; }
        while (c != n && !c->next) c = c->parent;
        if (c == n) return false;
        c = c->next;
    }
    return false;
}
/* Frees p's children the way xmlNodeSetContent/xmlSetNsProp would, except subtrees a COM wrapper still points
 * into: those are detached and freed with the document (bug: freed under live wrappers, a use-after-free). */
static void drop_children(Document *d, xmlNodePtr p)
{
    if (p->type != XML_ELEMENT_NODE && p->type != XML_ATTRIBUTE_NODE && p->type != XML_DOCUMENT_FRAG_NODE) return;
    if (d && p->children) d->dom_gen++;
    for (xmlNodePtr c = p->children; c;) {
        xmlNodePtr nx = c->next;
        xmlUnlinkNode(c);
        if (subtree_wrapped(c)) d->detached.insert(c); else xmlFreeNode(c);
        c = nx;
    }
}
template <class I> void NodeImpl<I>::track_detached(xmlNodePtr c) { if (c && cur_doc()) cur_doc()->detached.insert(c); }
template <class I> void NodeImpl<I>::untrack_detached(xmlNodePtr c) { if (c && cur_doc()) cur_doc()->erase_detached(c); }
template <class I> void NodeImpl<I>::detach(xmlNodePtr c)
{
    xmlUnlinkNode(c);
    if (c && c->_private && c->type != XML_DOCUMENT_NODE) ((NodeUnk *)c->_private)->in_tree = false;
    track_detached(c);
    if (cur_doc()) cur_doc()->dom_gen++;
}
template <class I> void NodeImpl<I>::drop_children_locked(xmlNodePtr p) { drop_children(cur_doc(), p); }
/* xmlSetNsProp, but an existing attribute's old value goes through drop_children_locked */
template <class I> xmlAttrPtr NodeImpl<I>::set_ns_attr_locked(xmlNsPtr ns, const xmlChar *name, const xmlChar *v)
{
    xmlAttrPtr a = xmlHasNsProp(node, name, ns ? ns->href : NULL);
    if (!a || a->type != XML_ATTRIBUTE_NODE) {
        xmlAttrPtr r = xmlSetNsProp(node, ns, name, v);
        if (r && cur_doc()) cur_doc()->dom_gen++;
        return r;
    }
    a->ns = ns;
    set_content_locked((xmlNodePtr)a, v, false);
    return a;
}
/* n's new content (parse: entity references in v are read, as xmlNodeSetContent does): the old children go
 * through drop_children_locked, and a DTD ID attribute moves to the new value in the ID table (as xmlSetNsProp
 * does; bug: nodeFromID kept finding the old value) */
template <class I> void NodeImpl<I>::set_content_locked(xmlNodePtr n, const xmlChar *v, bool parse)
{
    xmlAttrPtr id = n->type == XML_ATTRIBUTE_NODE && ((xmlAttrPtr)n)->atype == XML_ATTRIBUTE_ID ? (xmlAttrPtr)n : NULL;
    if (id) xmlRemoveID(n->doc, id);
    drop_children_locked(n);
    if (parse) xmlNodeSetContent(n, v); else xmlNodeAddContent(n, v);
    if (n->type == XML_ATTRIBUTE_NODE && !n->children) {
        xmlNodePtr t = xmlNewDocText(n->doc, (const xmlChar *)"");
        if (t) link_before(n, t, NULL);
    }
    if (cur_doc()) { cur_doc()->dom_gen++; cur_doc()->dirty = true; }
    if (id) {
        xmlChar *s = xmlNodeGetContent(n);
        if (s) xmlAddID(NULL, n->doc, s, id);
        xmlFree(s);
    }
}

static void rebind_subtree(xmlNodePtr root, Document *new_doc, std::vector<Document *> &old_docs)
{
    if (!root) return;
    std::vector<xmlNodePtr> stk;
    stk.push_back(root);
    while (!stk.empty()) {
        xmlNodePtr n = stk.back();
        stk.pop_back();
        if (!n) continue;
        if (n->_private && n->type != XML_DOCUMENT_NODE) {
            NodeUnk *u = (NodeUnk *)n->_private;
            if (u->doc != new_doc) {
                if (__atomic_load_n(&u->ext_refs, __ATOMIC_ACQUIRE) == 0) {
                    /* NodeUnk::Release already hit 0 and is waiting for msx_lock to drop u->doc:
                     * unlink n->_private without mutating u->doc so Release drops the original doc. */
                    n->_private = NULL;
                } else {
                    Document *old = u->doc;
                    new_doc->AddRef();
                    if (old) old_docs.push_back(old);
                    {
                        tt::ScopedWrLock wl(doc_pin_lock);
                        __atomic_store_n(&u->doc, new_doc, __ATOMIC_RELEASE);
                    }
                }
            }
        }
        size_t start = stk.size();
        for (xmlNodePtr ch = n->children; ch; ch = ch->next)
            stk.push_back(ch);
        if (n->type == XML_ELEMENT_NODE)
            for (xmlAttrPtr a = n->properties; a; a = a->next)
                stk.push_back((xmlNodePtr)a);
        std::reverse(stk.begin() + (ptrdiff_t)start, stk.end());
    }
}

/* ---- concrete node classes ---- */
template <class I> struct CharDataImpl : NodeImpl<I> {
    using NodeImpl<I>::NodeImpl;
    std::u16string data16() { BSTR b = bstr8n(content(this->node)); std::u16string s((const char16_t *)b, tt_SysStringLen(b)); tt_SysFreeString(b); return s; }
    void set16(const std::u16string &s)
    {
        BSTR b = tt_alloc_bstr(s);
        std::string u = normalize_xml_lf(utf8(b));
        tt_SysFreeString(b);
        xmlNodeSetContent(this->node, X(u));
        if (Document *doc_ = this->cur_doc()) { doc_->dom_gen++; doc_->dirty = true; }
    }
    HRESULT WINAPI get_data(BSTR *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(BSTR))) return E_INVALIDARG;
        std::string s;
        { LOCK; s = content(this->node); }
        *out = bstr8n(s);
        return S_OK;
    }
    HRESULT WINAPI put_data(BSTR d) override
    {
        std::string raw;
        if (!safe_utf8(d, &raw)) return E_INVALIDARG;
        std::string s = normalize_xml_lf(raw);
        LOCK;
        if (ends_markup(this->node->type, s)) return E_INVALIDARG;
        xmlNodeSetContent(this->node, X(s));
        if (Document *doc_ = this->cur_doc()) { doc_->dom_gen++; doc_->dirty = true; }
        return S_OK;
    }
    HRESULT WINAPI get_length(LONG *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(LONG))) return E_INVALIDARG;
        LONG len = 0;
        { LOCK; len = (LONG)data16().size(); }
        return tt_probe_poke_copy(n, &len, sizeof(len)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI substringData(LONG off, LONG cnt, BSTR *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(BSTR))) return E_INVALIDARG;
        *out = NULL;
        if (off < 0 || cnt < 0) return E_INVALIDARG;
        std::u16string r;
        {
            LOCK;
            std::u16string s = data16();
            if (!cnt || (size_t)off >= s.size()) return S_FALSE;   /* nothing to return (Windows: S_FALSE, NULL) */
            r = s.substr((size_t)off, (size_t)cnt);
        }
        return msx_poke_bstr(out, tt_alloc_bstr(r));
    }
    HRESULT WINAPI appendData(BSTR d) override
    {
        std::u16string add;
        bool oom = false;
        if (!read_guest_bstr(d, add, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        LOCK;
        std::u16string s = data16();
        if (!add.empty()) s.append(add);
        set16(s);
        return S_OK;
    }
    HRESULT WINAPI insertData(LONG off, BSTR d) override
    {
        std::u16string ins;
        bool oom = false;
        if (!read_guest_bstr(d, ins, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (ins.empty()) return S_OK;   /* nothing to insert: Windows ignores the offset */
        LOCK;
        std::u16string s = data16();
        if (off < 0 || (size_t)off > s.size()) return E_INVALIDARG;
        s.insert((size_t)off, ins);
        set16(s);
        return S_OK;
    }
    HRESULT WINAPI deleteData(LONG off, LONG cnt) override
    {
        LOCK; std::u16string s = data16();
        if (off < 0 || cnt < 0 || (size_t)off > s.size()) return E_INVALIDARG;
        s.erase((size_t)off, (size_t)cnt); set16(s); return S_OK;
    }
    HRESULT WINAPI replaceData(LONG off, LONG cnt, BSTR d) override
    {
        std::u16string rep;
        bool oom = false;
        if (!read_guest_bstr(d, rep, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        LOCK;
        std::u16string s = data16();
        if (off < 0 || cnt < 0 || (size_t)off > s.size()) return E_INVALIDARG;
        s.erase((size_t)off, (size_t)cnt);
        if (!rep.empty()) s.insert((size_t)off, rep);
        set16(s);
        return S_OK;
    }
};
template <class I> struct TextImpl : CharDataImpl<I> {
    using CharDataImpl<I>::CharDataImpl;
    HRESULT WINAPI splitText(LONG off, IXMLDOMText **out) override
    {
        if (!out) return E_INVALIDARG;
        IXMLDOMText *nil = nullptr;
        if (!tt_probe_poke_copy(out, &nil, sizeof(nil))) return E_POINTER;
        if (off < 0) return E_INVALIDARG;
        IXMLDOMText *res = nullptr;
        {
            LOCK;
            std::u16string s = this->data16();
            if ((size_t)off > s.size()) return E_INVALIDARG;
            if ((size_t)off == s.size()) return S_FALSE;
            std::u16string tail = s.substr((size_t)off);
            BSTR b = tt_alloc_bstr(tail);
            if (!b && !tail.empty()) return E_OUTOFMEMORY;
            std::string u8 = utf8(b);
            tt_SysFreeString(b);
            xmlNodePtr n = this->node->type == XML_CDATA_SECTION_NODE ? xmlNewCDataBlock(this->node->doc, X(u8), (int)u8.size()) : xmlNewDocText(this->node->doc, X(u8));
            if (!n) return E_OUTOFMEMORY;
            this->set16(s.substr(0, (size_t)off));
            if (this->node->parent) { link_after(this->node, n); if (this->cur_doc()) this->cur_doc()->dom_gen++; } else this->track_detached(n);
            res = (IXMLDOMText *)wrap_typed(n, this->cur_doc());
        }
        return msx_poke_com(out, res);
    }
};
struct Text : TextImpl<IXMLDOMText> { using TextImpl::TextImpl; bool supports(const GUID &i) override { return same(i, IID_CharacterData) || same(i, IID_Text); } };
struct CData : TextImpl<IXMLDOMCDATASection> { using TextImpl::TextImpl; bool supports(const GUID &i) override { return same(i, IID_CharacterData) || same(i, IID_Text) || same(i, IID_CDATA); } };
struct Comment : CharDataImpl<IXMLDOMComment> { using CharDataImpl::CharDataImpl; bool supports(const GUID &i) override { return same(i, IID_CharacterData) || same(i, IID_Comment); } };
struct PI : NodeImpl<IXMLDOMProcessingInstruction> {
    using NodeImpl::NodeImpl;
    bool supports(const GUID &i) override { return same(i, IID_PI); }
    HRESULT WINAPI get_target(BSTR *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(BSTR))) return E_INVALIDARG;
        std::string s;
        { LOCK; if (node->name) s = (const char *)node->name; }
        *out = s.empty() ? tt_SysAllocStringLen(NULL, 0) : bstr8n(s);
        return S_OK;
    }
    HRESULT WINAPI get_data(BSTR *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(BSTR))) return E_INVALIDARG;
        std::string s;
        { LOCK; s = content(node); }
        *out = bstr8n(s);
        return S_OK;
    }
    HRESULT WINAPI put_data(BSTR d) override
    {
        std::string s = normalize_xml_lf(utf8(d));
        LOCK;
        if (is_xml_pi(node)) return E_FAIL;   /* the <?xml?> declaration is fixed */
        if (ends_markup(XML_PI_NODE, s)) return E_INVALIDARG;
        xmlNodeSetContent(node, X(s));
        if (Document *doc_ = cur_doc()) { doc_->dom_gen++; doc_->dirty = true; }
        return S_OK;
    }
};
struct Fragment : NodeImpl<IXMLDOMDocumentFragment> { using NodeImpl::NodeImpl; bool supports(const GUID &i) override { return same(i, IID_Fragment); } };
struct EntityRef : NodeImpl<IXMLDOMEntityReference> { using NodeImpl::NodeImpl; bool supports(const GUID &i) override { return same(i, IID_EntityRef); } };
struct PlainNode : NodeImpl<IXMLDOMNode> { using NodeImpl::NodeImpl; bool supports(const GUID &) override { return false; } };
struct Attribute : NodeImpl<IXMLDOMAttribute> {
    using NodeImpl::NodeImpl;
    bool supports(const GUID &i) override { return same(i, IID_Attribute); }
    HRESULT WINAPI get_name(BSTR *out) override { return get_nodeName(out); }
    HRESULT WINAPI get_value(VARIANT *v) override { return get_nodeValue(v); }
    HRESULT WINAPI put_value(VARIANT v) override { return put_nodeValue(v); }
};

xmlAttrPtr find_attr(xmlNodePtr e, const std::string &qn, Document *d = nullptr)
{
    if (d) {
        auto it = d->attr_cache.find(e);
        if (it != d->attr_cache.end() && it->second.gen == d->dom_gen) {
            auto ait = it->second.by_name.find(qn);
            return ait != it->second.by_name.end() ? ait->second : NULL;
        }
        size_t n = 0;
        xmlAttrPtr hit = NULL;
        bool cache_oom = false;
        for (xmlAttrPtr a = e->properties; a; a = a->next) {
            if (!hit && qname((xmlNodePtr)a) == qn) hit = a;
            if (!cache_oom && (++n >= 16u || it != d->attr_cache.end())) {
                if (it == d->attr_cache.end() && !tt::try_hash_insert_probe(d->attr_cache)) {
                    cache_oom = true;
                    continue;
                }
                Document::AttrCache &ac = (it != d->attr_cache.end()) ? it->second : d->attr_cache[e];
                ac.by_name.clear();
                ac.tail = NULL;
                ac.gen = 0;
                bool ok = true;
                for (xmlAttrPtr p = e->properties; p; p = p->next) {
                    std::string pqn = qname((xmlNodePtr)p);
                    if (ac.by_name.find(pqn) == ac.by_name.end() && !tt::try_hash_insert_probe(ac.by_name, pqn.size() + 1u)) {
                        ok = false;
                        break;
                    }
                    ac.by_name[std::move(pqn)] = p;
                    ac.tail = p;
                }
                if (ok) {
                    ac.gen = d->dom_gen;
                    auto ait = ac.by_name.find(qn);
                    return ait != ac.by_name.end() ? ait->second : NULL;
                }
                ac.by_name.clear();
                ac.tail = NULL;
                cache_oom = true;
            }
        }
        return hit;
    }
    for (xmlAttrPtr a = e->properties; a; a = a->next) if (qname((xmlNodePtr)a) == qn) return a;
    return NULL;
}
void elements_by_tag(xmlNodePtr root, const std::string &name, std::vector<xmlNodePtr> &out)
{
    if (!root) return;
    std::vector<xmlNodePtr> stk;
    auto push_children = [&](xmlNodePtr parent) {
        size_t start = stk.size();
        for (xmlNodePtr c = parent->children; c; c = c->next)
            stk.push_back(c);
        std::reverse(stk.begin() + (ptrdiff_t)start, stk.end());
    };
    push_children(root);
    if (name.empty()) {
        while (!stk.empty()) {
            xmlNodePtr c = stk.back();
            stk.pop_back();
            out.push_back(c);
            if (c->type == XML_ELEMENT_NODE && c->children) push_children(c);
        }
        return;
    }
    const bool wild = (name == "*");
    while (!stk.empty()) {
        xmlNodePtr c = stk.back();
        stk.pop_back();
        if (c->type != XML_ELEMENT_NODE) continue;
        if (wild || qname(c) == name) out.push_back(c);
        if (c->children) push_children(c);
    }
}
IXMLDOMNodeList *static_list(const std::vector<xmlNodePtr> &nodes, Document *doc, bool is_selection = false);

static xmlAttrPtr make_cached_attr_raw_locked(Document *d, xmlNodePtr owner_key, const std::string &name, const std::string &val);
struct Element : NodeImpl<IXMLDOMElement> {
    using NodeImpl::NodeImpl;
    bool supports(const GUID &i) override { return same(i, IID_Element); }
    HRESULT WINAPI get_tagName(BSTR *out) override { return get_nodeName(out); }
    HRESULT WINAPI getAttribute(BSTR name, VARIANT *v) override
    {
        if (!v || !name) return E_INVALIDARG;
        LOCK;
        tt_VariantInit(v);
        std::string n = utf8(name);
        if (xmlValidateName(X(n), 0)) { v->vt = VT_NULL; return E_FAIL; }   /* not an XML Name ("c:\\x.xml") */
        xmlAttrPtr a = find_attr(node, n, cur_doc());
        if (a) {
            std::string av = content((xmlNodePtr)a);
            Document *d = cur_doc();
            if (d && d->ver >= 6) {
                if (d->normalize_attrs && !d->set_attrs.count(a)) {
                    std::string norm;
                    norm.reserve(av.size());
                    for (size_t i = 0; i < av.size(); i++) {
                        if (av[i] == '\r') {
                            if (i + 1 < av.size() && av[i + 1] == '\n') i++;
                            norm.push_back(' ');
                        } else if (av[i] == '\n' || av[i] == '\t') {
                            norm.push_back(' ');
                        } else {
                            norm.push_back(av[i]);
                        }
                    }
                    av = std::move(norm);
                } else if (!d->normalize_attrs) {
                    av = normalize_xml_lf(av);
                }
            }
            v->vt = VT_BSTR; v->bstrVal = bstr8n(av);
            return S_OK;
        }
        if (n == "xmlns" || n.compare(0, 6, "xmlns:") == 0) {
            for (xmlNsPtr ns = node->nsDef; ns; ns = ns->next) {
                std::string bn = (ns->prefix && *ns->prefix) ? (std::string("xmlns:") + (const char *)ns->prefix) : std::string("xmlns");
                if (bn == n) {
                    v->vt = VT_BSTR;
                    v->bstrVal = bstr8n(ns->href ? (const char *)ns->href : "");
                    return S_OK;
                }
            }
        }
        v->vt = VT_NULL;
        return S_FALSE;
    }
    HRESULT WINAPI setAttribute(BSTR name, VARIANT val) override
    {
        tt::SelfPin<IUnknown> self_pin(this);
        std::string n = utf8(name), v = variant_string(val);   /* outside msx_lock */
        if (n.empty()) return E_INVALIDARG;
        if (xmlValidateName(X(n), 0)) return E_FAIL;   /* not an XML Name ("1x") */
        LOCK;
        if (n == "xmlns") {
            for (xmlNsPtr ns = node->nsDef; ns; ns = ns->next) {
                if (!ns->prefix) return E_FAIL;
            }
            if (node->ns && !node->ns->prefix) {
                if (node->ns->href && v != (const char *)node->ns->href) return E_INVALIDARG;
            }
            xmlNsPtr ns = xmlNewNs(node, X(v), NULL);
            if (ns && !node->ns) xmlSetNs(node, ns);
            if (cur_doc()) { cur_doc()->dom_gen++; cur_doc()->dirty = true; }
            return S_OK;
        }
        if (!n.compare(0, 6, "xmlns:")) {
            std::string pfx = n.substr(6);
            for (xmlNsPtr ns = node->nsDef; ns; ns = ns->next) {
                if (ns->prefix && pfx == (const char *)ns->prefix) {
                    if (node->ns == ns) {
                        if (ns->href && v != (const char *)ns->href) return E_INVALIDARG;
                        if (cur_doc()) cur_doc()->dirty = true;
                        return S_OK;
                    }
                    return E_FAIL;
                }
            }
            /* Check implicit namespace on element (created via createNode) */
            if (node->ns && node->ns->prefix && pfx == (const char *)node->ns->prefix) {
                if (node->ns->href && v != (const char *)node->ns->href) return E_INVALIDARG;
                xmlNsPtr ns = xmlNewNs(node, X(v), X(pfx));
                if (ns) xmlSetNs(node, ns);
                if (cur_doc()) { cur_doc()->dom_gen++; cur_doc()->dirty = true; }
                return S_OK;
            }
            xmlNewNs(node, X(v), X(pfx));
            if (cur_doc()) { cur_doc()->dom_gen++; cur_doc()->dirty = true; }
            return S_OK;
        }
        Document *d = cur_doc();
        size_t c = n.find(':');
        if (c != std::string::npos) {
            xmlNsPtr ns = xmlSearchNs(node->doc, node, X(n.substr(0, c)));
            if (ns) {
                xmlAttrPtr sa = this->set_ns_attr_locked(ns, X(n.substr(c + 1)), X(v));
                if (sa && d) d->set_attrs.insert(sa);
                return S_OK;
            }
        }
        xmlAttrPtr a = find_attr(node, n, d);
        if (a) this->set_content_locked((xmlNodePtr)a, X(v), false);
        else {
            Document::AttrCache *ac = d ? d->attr_cache_valid(node) : nullptr;
            if (ac && n.find(':') == std::string::npos && !(node->doc && (node->doc->intSubset || node->doc->extSubset))) {
                a = xmlNewDocProp(node->doc, X(n), NULL);
                if (a) {
                    xmlNodePtr t = xmlNewDocText(node->doc, X(v));
                    if (t) { t->parent = (xmlNodePtr)a; a->children = a->last = t; }
                    a->parent = node;
                    if (!node->properties) node->properties = a;
                    else if (ac->tail) { ac->tail->next = a; a->prev = ac->tail; }
                    else { xmlAttrPtr p = node->properties; while (p->next) p = p->next; p->next = a; a->prev = p; }
                    d->dom_gen++; d->dirty = true;
                    if (ac->by_name.find(n) != ac->by_name.end() || tt::try_hash_insert_probe(ac->by_name, n.size() + 1u)) {
                        ac->tail = a; ac->by_name[n] = a; ac->gen = d->dom_gen;
                    }
                }
            } else {
                a = xmlSetProp(node, X(n), X(v));
                if (a && d) { d->dom_gen++; d->dirty = true; }
            }
        }
        if (a && d) d->set_attrs.insert(a);
        return S_OK;
    }
    HRESULT WINAPI removeAttribute(BSTR name) override
    {
        LOCK;
        std::string n = utf8(name);
        Document *d = cur_doc();
        xmlAttrPtr a = find_attr(node, n, d);
        if (a) {
            if (subtree_wrapped((xmlNodePtr)a)) { xmlUnlinkNode((xmlNodePtr)a); track_detached((xmlNodePtr)a); }
            else { if (d) d->set_attrs.erase(a); xmlRemoveProp(a); }
            if (d) { d->dom_gen++; d->dirty = true; }
            return S_OK;
        }
        if (n == "xmlns" || !n.compare(0, 6, "xmlns:")) {
            for (xmlNsPtr *pp = &node->nsDef; *pp; pp = &(*pp)->next) {
                std::string bn = ((*pp)->prefix && *(*pp)->prefix)
                    ? (std::string("xmlns:") + (const char *)(*pp)->prefix)
                    : std::string("xmlns");
                if (bn == n) {
                    xmlNsPtr ns = *pp;
                    *pp = ns->next;
                    ns->next = NULL;
                    if (d) {
                        d->detached_ns.push_back(ns);
                        d->dom_gen++;
                        d->dirty = true;
                    }
                    return S_OK;
                }
            }
        }
        return S_FALSE;
    }
    HRESULT WINAPI getAttributeNode(BSTR name, IXMLDOMAttribute **out) override
    {
        if (!name) return E_FAIL;
        IXMLDOMAttribute *nil = nullptr;
        if (out && !tt_probe_poke_copy(out, &nil, sizeof(nil))) return E_POINTER;
        std::string n;
        if (!safe_utf8(name, &n)) return E_INVALIDARG;
        if (xmlValidateName(X(n), 0)) return E_FAIL;   /* not an XML Name; checked before out (Windows) */
        if (!out) return S_FALSE;
        IXMLDOMAttribute *res = nullptr;
        bool found = false;
        {
            LOCK;
            xmlAttrPtr a = find_attr(node, n, cur_doc());
            if (a) { res = (IXMLDOMAttribute *)wrap_typed((xmlNodePtr)a, cur_doc()); found = true; }
            else if (n == "xmlns" || n.compare(0, 6, "xmlns:") == 0) {
                for (xmlNsPtr ns = node->nsDef; ns; ns = ns->next) {
                    std::string bn = (ns->prefix && *ns->prefix) ? (std::string("xmlns:") + (const char *)ns->prefix) : std::string("xmlns");
                    if (bn == n) {
                        xmlAttrPtr na = make_cached_attr_raw_locked(cur_doc(), node, bn, ns->href ? (const char *)ns->href : "");
                        res = na ? (IXMLDOMAttribute *)wrap_typed((xmlNodePtr)na, cur_doc()) : nullptr;
                        found = true;
                        break;
                    }
                }
            }
        }
        if (found) return msx_poke_com(out, res);
        return tt_probe_poke_copy(out, &nil, sizeof(nil)) ? S_FALSE : E_POINTER;
    }
    HRESULT WINAPI setAttributeNode(IXMLDOMAttribute *attr, IXMLDOMAttribute **out) override
    {
        IXMLDOMAttribute *nil = nullptr;
        if (out && !tt_probe_poke_copy(out, &nil, sizeof(nil))) return E_POINTER;
        tt::SelfPin<IUnknown> self_pin(this);
        NodeProbe ap(attr);
        std::vector<Document *> old_docs;
        IXMLDOMAttribute *old_res = nullptr;
        {
            DocMultiLock lock_(unk, doc_self_, ap.ptr);
            xmlNodePtr a = unwrap_locked(ap.ptr);
            if (!a || a->type != XML_ATTRIBUTE_NODE) return E_INVALIDARG;
            if (a->parent) return E_FAIL;   /* already in use by another element */
            Document *src_doc = unwrap_doc_locked(ap.ptr);
            Document *d = cur_doc();
            std::string aqn = qname(a);
            xmlAttrPtr old = find_attr(node, aqn, d);
            Document::AttrCache *ac = d ? d->attr_cache_valid(node) : nullptr;
            if (out && old) old_res = (IXMLDOMAttribute *)wrap_typed((xmlNodePtr)old, d);
            if (old) {
                if (ac) {
                    ac->by_name.erase(aqn);
                    if (ac->tail == old) ac->tail = (xmlAttrPtr)old->prev;
                }
                xmlUnlinkNode((xmlNodePtr)old);
                if (old->_private) ((NodeUnk *)old->_private)->in_tree = false;
                track_detached((xmlNodePtr)old);
            }
            if (src_doc) src_doc->erase_detached(a);
            untrack_detached(a);
            if (a->doc != node->doc) xmlDOMWrapAdoptNode(NULL, a->doc, a, node->doc, node, 0);
            /* link the attribute at the end of the property list */
            a->parent = node; set_doc(a, node->doc);
            if (a->_private) ((NodeUnk *)a->_private)->in_tree = true;
            if (!node->properties) node->properties = (xmlAttrPtr)a;
            else if (ac && ac->tail) { ac->tail->next = (xmlAttrPtr)a; a->prev = (xmlNodePtr)ac->tail; }
            else { xmlAttrPtr p = node->properties; while (p->next) p = p->next; p->next = (xmlAttrPtr)a; a->prev = (xmlNodePtr)p; }
            if (src_doc && src_doc != d) { rebind_subtree(a, d, old_docs); src_doc->dom_gen++; }
            if (d) {
                d->dom_gen++;
                if (ac && (ac->by_name.find(aqn) != ac->by_name.end() || tt::try_hash_insert_probe(ac->by_name, aqn.size() + 1u))) {
                    ac->tail = (xmlAttrPtr)a; ac->by_name[aqn] = (xmlAttrPtr)a; ac->gen = d->dom_gen;
                }
            }
        }
        for (Document *d : old_docs) d->Release();
        if (out) return msx_poke_com(out, old_res, S_OK);
        return S_OK;
    }
    HRESULT WINAPI removeAttributeNode(IXMLDOMAttribute *attr, IXMLDOMAttribute **out) override
    {
        tt::SelfPin<IUnknown> self_pin(this);
        NodeProbe ap(attr);
        {
            DocMultiLock lock_(unk, doc_self_, ap.ptr);
            xmlNodePtr a = unwrap_locked(ap.ptr);
            if (!a || a->parent != node) return E_INVALIDARG;
            xmlUnlinkNode(a);
            if (a->_private) ((NodeUnk *)a->_private)->in_tree = false;
            track_detached(a);
            if (cur_doc()) cur_doc()->dom_gen++;
        }
        if (out) {
            addref_com_safe(attr);
            if (!tt_probe_poke_copy(out, &attr, sizeof(attr))) { release_com_safe(attr); return E_POINTER; }
        }
        return S_OK;
    }
    HRESULT WINAPI getElementsByTagName(BSTR name, IXMLDOMNodeList **out) override
    {
        if (!out || !name) return E_INVALIDARG;
        IXMLDOMNodeList *nil = nullptr;
        if (!tt_probe_poke_copy(out, &nil, sizeof(nil))) return E_POINTER;
        std::string tag;
        if (!safe_utf8(name, &tag)) return E_INVALIDARG;
        IXMLDOMNodeList *nl = nullptr;
        {
            LOCK;
            std::vector<xmlNodePtr> v; elements_by_tag(node, tag, v);
            nl = static_list(v, cur_doc(), true);
        }
        return msx_poke_com(out, nl);
    }
    HRESULT WINAPI normalize() override
    {
        LOCK;
        Document *d = cur_doc();
        for (xmlNodePtr c = node->children; c;) {
            xmlNodePtr n = c->next;
            if (c->type == XML_TEXT_NODE && n && n->type == XML_TEXT_NODE && !n->_private) { xmlNodeAddContent(c, n->content); xmlUnlinkNode(n); xmlFreeNode(n); if (d) d->dom_gen++; continue; }
            c = n;
        }
        return S_OK;
    }
};

static bool node_type_supports_typed(int type, const GUID &g)
{
    switch (type) {
    case XML_ELEMENT_NODE: return same(g, IID_Element);
    case XML_ATTRIBUTE_NODE: return same(g, IID_Attribute);
    case XML_TEXT_NODE: return same(g, IID_CharacterData) || same(g, IID_Text);
    case XML_CDATA_SECTION_NODE: return same(g, IID_CharacterData) || same(g, IID_Text) || same(g, IID_CDATA);
    case XML_COMMENT_NODE: return same(g, IID_CharacterData) || same(g, IID_Comment);
    case XML_PI_NODE: return same(g, IID_PI);
    case XML_DOCUMENT_FRAG_NODE: return same(g, IID_Fragment);
    case XML_ENTITY_REF_NODE: return same(g, IID_EntityRef);
    case XML_DTD_NODE: return same(g, IID_DocumentType);
    default: return false;
    }
}

struct NodeDispExObj final : IDispatchEx_ {
    LONG refs = 1;
    NodeUnk *unk;
    explicit NodeDispExObj(NodeUnk *u) : unk(u) { unk->AddRef(); }
    ~NodeDispExObj() { unk->Release(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof *out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_probe_peek_copy(&g, piid, sizeof(GUID))) return E_POINTER;
        if (same(g, IID_IDispatchEx_)) { AddRef(); return qi_poke_out(out, this); }
        return unk->QueryInterface(g, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override { return make_msx_typeinfo(i, IID_Node, "IXMLDOMNode", t); }
    HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *id) override
    {
        IDispatch *d = nullptr;
        HRESULT hr = unk->QueryInterface(IID_IDispatch_, (void **)&d);
        if (hr >= 0) { hr = d->GetIDsOfNames(r, n, c, l, id); d->Release(); }
        return hr;
    }
    HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *ae) override
    {
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        tt::DispResult out(res);
        if (res) memset(res, 0, sizeof(VARIANT));
        IDispatch *d = nullptr;
        HRESULT hr = unk->QueryInterface(IID_IDispatch_, (void **)&d);
        if (hr >= 0) { hr = d->Invoke(id, r, l, f, p, res, e, ae); d->Release(); }
        return hr;
    }
    HRESULT WINAPI GetDispID(BSTR name, DWORD, DISPID *pid) override
    {
        if (!pid || !tt_mem_writable(pid, sizeof(DISPID))) return E_POINTER;
        *pid = -1;
        return name ? GetIDsOfNames(GUID_NULL_, &name, 1, 0, pid) : E_INVALIDARG;
    }
    HRESULT WINAPI InvokeEx(DISPID id, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, IUnknown *) override
    {
        return Invoke(id, GUID_NULL_, l, f, p, res, e, nullptr);
    }
    const tt::DispTable *node_disp_table() const
    {
        if (!unk || !unk->node) return &kDom<IXMLDOMNode>;
        switch (unk->node->type) {
        case XML_ELEMENT_NODE: return &kDom<IXMLDOMElement>;
        case XML_ATTRIBUTE_NODE: return &kDom<IXMLDOMAttribute>;
        case XML_TEXT_NODE: return &kDom<IXMLDOMText>;
        case XML_CDATA_SECTION_NODE: return &kDom<IXMLDOMCDATASection>;
        case XML_COMMENT_NODE: return &kDom<IXMLDOMComment>;
        case XML_PI_NODE: return &kDom<IXMLDOMProcessingInstruction>;
        case XML_DOCUMENT_FRAG_NODE: return &kDom<IXMLDOMDocumentFragment>;
        case XML_ENTITY_REF_NODE: return &kDom<IXMLDOMEntityReference>;
        case XML_DTD_NODE: return &kDom<IXMLDOMDocumentType>;
        default: return &kDom<IXMLDOMNode>;
        }
    }
    HRESULT WINAPI DeleteMemberByName(BSTR, DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI DeleteMemberByDispID(DISPID) override { return E_NOTIMPL; }
    HRESULT WINAPI GetMemberProperties(DISPID id, DWORD fetch, DWORD *out) override
    {
        return msx_dispex_props(node_disp_table(), id, fetch, out);
    }
    HRESULT WINAPI GetMemberName(DISPID id, BSTR *out) override
    {
        return msx_dispex_name(node_disp_table(), id, out);
    }
    HRESULT WINAPI GetNextDispID(DWORD grfdex, DISPID id, DISPID *pid) override
    {
        return msx_dispex_next(node_disp_table(), grfdex, id, pid, 0, 0);
    }
    HRESULT WINAPI GetNameSpaceParent(IUnknown **) override { return E_NOTIMPL; }
};
static IDispatchEx_ *create_node_dispex(NodeUnk *u) { return new (std::nothrow) NodeDispExObj(u); }

/* External IXMLDOMDocument/2/3 COM tear-off: each instance has its own refcount (starting at 1),
 * holds 2 refs on Document::doc_unk (so doc->QI(IUnknown) reports 3 and doc->Release() leaves 1),
 * and shares all Document state with get_ownerDocument() tear-offs. */
struct DocTearOff final : IXMLDOMDocument3 {
    LONG refs = 1;
    Document *d;
    struct DispExFwd final : IDispatchEx_ {
        DocTearOff *o;
        explicit DispExFwd(DocTearOff *p) : o(p) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return o->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI TT_NOSP Release() override { return o->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return o->d->dispex_to.GetTypeInfoCount(n); }
        HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return o->d->dispex_to.GetTypeInfo(i, l, t); }
        HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *id) override { return o->d->dispex_to.GetIDsOfNames(r, n, c, l, id); }
        HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *ae) override { return o->d->dispex_to.Invoke(id, r, l, f, p, res, e, ae); }
        HRESULT WINAPI GetDispID(BSTR n, DWORD f, DISPID *p) override { return o->d->dispex_to.GetDispID(n, f, p); }
        HRESULT WINAPI InvokeEx(DISPID id, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, IUnknown *c) override { return o->d->dispex_to.InvokeEx(id, l, f, p, res, e, c); }
        HRESULT WINAPI DeleteMemberByName(BSTR n, DWORD f) override { return o->d->dispex_to.DeleteMemberByName(n, f); }
        HRESULT WINAPI DeleteMemberByDispID(DISPID id) override { return o->d->dispex_to.DeleteMemberByDispID(id); }
        HRESULT WINAPI GetMemberProperties(DISPID id, DWORD f, DWORD *p) override { return o->d->dispex_to.GetMemberProperties(id, f, p); }
        HRESULT WINAPI GetMemberName(DISPID id, BSTR *n) override { return o->d->dispex_to.GetMemberName(id, n); }
        HRESULT WINAPI GetNextDispID(DWORD f, DISPID id, DISPID *p) override { return o->d->dispex_to.GetNextDispID(f, id, p); }
        HRESULT WINAPI GetNameSpaceParent(IUnknown **p) override { return o->d->dispex_to.GetNameSpaceParent(p); }
    } dispex_to{ this };
    struct SiteFwd final : IObjectWithSite_ {
        DocTearOff *o;
        explicit SiteFwd(DocTearOff *p) : o(p) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return o->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI TT_NOSP Release() override { return o->Release(); }
        HRESULT WINAPI SetSite(IUnknown *s) override { return o->d->site_to.SetSite(s); }
        HRESULT WINAPI GetSite(const GUID &r, void **p) override { return o->d->site_to.GetSite(r, p); }
    } site_to{ this };
    struct SafetyFwd final : IObjectSafety_ {
        DocTearOff *o;
        explicit SafetyFwd(DocTearOff *p) : o(p) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return o->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI TT_NOSP Release() override { return o->Release(); }
        HRESULT WINAPI GetInterfaceSafetyOptions(const GUID &r, DWORD *s, DWORD *e) override { return o->d->safety_to.GetInterfaceSafetyOptions(r, s, e); }
        HRESULT WINAPI SetInterfaceSafetyOptions(const GUID &r, DWORD m, DWORD e) override { return o->d->safety_to.SetInterfaceSafetyOptions(r, m, e); }
    } safety_to{ this };
    struct PersistFwd final : IPersistStreamInit_ {
        DocTearOff *o;
        explicit PersistFwd(DocTearOff *p) : o(p) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return o->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI TT_NOSP Release() override { return o->Release(); }
        HRESULT WINAPI GetClassID(GUID *c) override { return o->d->persist_to.GetClassID(c); }
        HRESULT WINAPI IsDirty() override { return o->d->persist_to.IsDirty(); }
        HRESULT WINAPI Load(IUnknown *s) override { return o->d->persist_to.Load(s); }
        HRESULT WINAPI Save(IUnknown *s, BOOL cd) override { return o->d->persist_to.Save(s, cd); }
        HRESULT WINAPI GetSizeMax(ULONGLONG *sz) override { return o->d->persist_to.GetSizeMax(sz); }
        HRESULT WINAPI InitNew() override { return o->d->persist_to.InitNew(); }
    } persist_to{ this };
    struct CpcFwd final : IConnectionPointContainer_ {
        DocTearOff *o;
        explicit CpcFwd(DocTearOff *p) : o(p) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return o->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI TT_NOSP Release() override { return o->Release(); }
        HRESULT WINAPI EnumConnectionPoints(void **p) override { return o->d->cpc_to.EnumConnectionPoints(p); }
        HRESULT WINAPI FindConnectionPoint(const GUID &r, IConnectionPoint_ **p) override { return o->d->cpc_to.FindConnectionPoint(r, p); }
    } cpc_to{ this };
    struct CmdFwd final : IOleCommandTarget_ {
        DocTearOff *o;
        explicit CmdFwd(DocTearOff *p) : o(p) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return o->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI TT_NOSP Release() override { return o->Release(); }
        HRESULT WINAPI QueryStatus(const GUID *g, ULONG c, void *a, void *b) override { return o->d->cmd_to.QueryStatus(g, c, a, b); }
        HRESULT WINAPI Exec(const GUID *g, DWORD id, DWORD opt, VARIANT *in, VARIANT *out) override { return o->d->cmd_to.Exec(g, id, opt, in, out); }
    } cmd_to{ this };
    struct PMonFwd final : IPersistMoniker_ {
        DocTearOff *o;
        explicit PMonFwd(DocTearOff *p) : o(p) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return o->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI TT_NOSP Release() override { return o->Release(); }
        HRESULT WINAPI GetClassID(GUID *c) override { return o->d->pmon_to.GetClassID(c); }
        HRESULT WINAPI IsDirty() override { return o->d->pmon_to.IsDirty(); }
        HRESULT WINAPI Load(BOOL f, IUnknown *m, IUnknown *b, DWORD g) override { return o->d->pmon_to.Load(f, m, b, g); }
        HRESULT WINAPI Save(IUnknown *m, IUnknown *b, BOOL f) override { return o->d->pmon_to.Save(m, b, f); }
        HRESULT WINAPI SaveCompleted(IUnknown *m, IUnknown *b) override { return o->d->pmon_to.SaveCompleted(m, b); }
        HRESULT WINAPI GetCurMoniker(IUnknown **p) override { return o->d->pmon_to.GetCurMoniker(p); }
    } pmon_to{ this };
    struct PciFwd final : IProvideClassInfo_ {
        DocTearOff *o;
        explicit PciFwd(DocTearOff *p) : o(p) {}
        HRESULT WINAPI QueryInterface(const GUID &i, void **p) override { return o->QueryInterface(i, p); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI TT_NOSP Release() override { return o->Release(); }
        HRESULT WINAPI GetClassInfo(ITypeInfo **t) override { return o->d->pci_to.GetClassInfo(t); }
    } pci_to{ this };

    explicit DocTearOff(Document *doc) : d(doc)
    {
        d->doc_unk.AddRef();
        d->doc_unk.AddRef();
        wrapper_add(this, nullptr, d);
    }
    ~DocTearOff()
    {
        wrapper_remove(this);
        d->doc_unk.Release();
        d->doc_unk.Release();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof *out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_probe_peek_copy(&g, piid, sizeof(GUID))) return E_POINTER;
        if (same(g, IID_IUnknown_)) { d->doc_unk.AddRef(); return qi_poke_out(out, static_cast<IUnknown *>(&d->doc_unk)); }
        if (same(g, IID_IDispatch_) || same(g, IID_Node) || d->supports(g)) { AddRef(); return qi_poke_out(out, this); }
        if (same(g, IID_IDispatchEx_)) { AddRef(); return qi_poke_out(out, static_cast<IDispatchEx_ *>(&dispex_to)); }
        if (same(g, IID_ISupportErrorInfo_)) return create_dom_support_error_info(out);
        if (same(g, IID_IObjectWithSite_)) { AddRef(); return qi_poke_out(out, static_cast<IObjectWithSite_ *>(&site_to)); }
        if (same(g, IID_IObjectSafety_)) { AddRef(); return qi_poke_out(out, static_cast<IObjectSafety_ *>(&safety_to)); }
        if (same(g, IID_IPersistStreamInit_) || same(g, IID_IPersistStream_)) { AddRef(); return qi_poke_out(out, static_cast<IPersistStreamInit_ *>(&persist_to)); }
        if (same(g, IID_IConnectionPointContainer_)) { AddRef(); return qi_poke_out(out, static_cast<IConnectionPointContainer_ *>(&cpc_to)); }
        if (same(g, IID_IOleCommandTarget_)) { AddRef(); return qi_poke_out(out, static_cast<IOleCommandTarget_ *>(&cmd_to)); }
        if (same(g, IID_IPersistMoniker_)) { AddRef(); return qi_poke_out(out, static_cast<IPersistMoniker_ *>(&pmon_to)); }
        if (same(g, IID_IProvideClassInfo_)) { AddRef(); return qi_poke_out(out, static_cast<IProvideClassInfo_ *>(&pci_to)); }
        if (same(g, IID_IStream_)) {
            auto *s = new (std::nothrow) Document::DocStream(d);
            if (!s) return E_OUTOFMEMORY;
            return qi_poke_out(out, static_cast<::IStream_ *>(s));
        }
        if (same(g, IID_IXTLRuntime)) { IXTLRuntime *x = create_xtl_runtime(this); if (!x) return E_OUTOFMEMORY; return qi_poke_out(out, x); }
        if (same(g, IID_IDSOControl_)) return tt_p2_web_create_dso_control_for_doc(this, g, out);
        if ((d->free_threaded || d->ver >= 6) && tt_com_qi_ftm(this, g, out, d->ver >= 6) == S_OK) return S_OK;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return d->GetTypeInfoCount(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return d->GetTypeInfo(i, l, t); }
    HRESULT WINAPI GetIDsOfNames(const GUID &r, WCHAR **n, UINT c, LCID l, DISPID *id) override { return d->GetIDsOfNames(r, n, c, l, id); }
    HRESULT WINAPI Invoke(DISPID id, const GUID &r, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *ae) override { return d->Invoke(id, r, l, f, p, res, e, ae); }
    /* IXMLDOMNode */
    HRESULT WINAPI get_nodeName(BSTR *o) override { return d->get_nodeName(o); }
    HRESULT WINAPI get_nodeValue(VARIANT *v) override { return d->get_nodeValue(v); }
    HRESULT WINAPI put_nodeValue(VARIANT v) override { return d->put_nodeValue(v); }
    HRESULT WINAPI get_nodeType(DOMNodeType *t) override { return d->get_nodeType(t); }
    HRESULT WINAPI get_parentNode(IXMLDOMNode **o) override { return d->get_parentNode(o); }
    HRESULT WINAPI get_childNodes(IXMLDOMNodeList **o) override { return d->get_childNodes(o); }
    HRESULT WINAPI get_firstChild(IXMLDOMNode **o) override { return d->get_firstChild(o); }
    HRESULT WINAPI get_lastChild(IXMLDOMNode **o) override { return d->get_lastChild(o); }
    HRESULT WINAPI get_previousSibling(IXMLDOMNode **o) override { return d->get_previousSibling(o); }
    HRESULT WINAPI get_nextSibling(IXMLDOMNode **o) override { return d->get_nextSibling(o); }
    HRESULT WINAPI get_attributes(IXMLDOMNamedNodeMap **o) override { return d->get_attributes(o); }
    HRESULT WINAPI insertBefore(IXMLDOMNode *c, VARIANT r, IXMLDOMNode **o) override { return d->insertBefore(c, r, o); }
    HRESULT WINAPI replaceChild(IXMLDOMNode *n, IXMLDOMNode *old, IXMLDOMNode **o) override { return d->replaceChild(n, old, o); }
    HRESULT WINAPI removeChild(IXMLDOMNode *c, IXMLDOMNode **o) override { return d->removeChild(c, o); }
    HRESULT WINAPI appendChild(IXMLDOMNode *c, IXMLDOMNode **o) override { return d->appendChild(c, o); }
    HRESULT WINAPI hasChildNodes(VARIANT_BOOL *o) override { return d->hasChildNodes(o); }
    HRESULT WINAPI get_ownerDocument(IXMLDOMDocument **o) override { return d->get_ownerDocument(o); }
    HRESULT WINAPI cloneNode(VARIANT_BOOL deep, IXMLDOMNode **o) override { return d->cloneNode(deep, o); }
    HRESULT WINAPI get_nodeTypeString(BSTR *o) override { return d->get_nodeTypeString(o); }
    HRESULT WINAPI get_text(BSTR *o) override { return d->get_text(o); }
    HRESULT WINAPI put_text(BSTR t) override { return d->put_text(t); }
    HRESULT WINAPI get_specified(VARIANT_BOOL *o) override { return d->get_specified(o); }
    HRESULT WINAPI get_definition(IXMLDOMNode **o) override { return d->get_definition(o); }
    HRESULT WINAPI get_nodeTypedValue(VARIANT *v) override { return d->get_nodeTypedValue(v); }
    HRESULT WINAPI put_nodeTypedValue(VARIANT v) override { return d->put_nodeTypedValue(v); }
    HRESULT WINAPI get_dataType(VARIANT *v) override { return d->get_dataType(v); }
    HRESULT WINAPI put_dataType(BSTR t) override { return d->put_dataType(t); }
    HRESULT WINAPI get_xml(BSTR *o) override { return d->get_xml(o); }
    HRESULT WINAPI transformNode(IXMLDOMNode *s, BSTR *o) override { return d->transformNode(s, o); }
    HRESULT WINAPI selectNodes(BSTR e, IXMLDOMNodeList **o) override { return d->selectNodes(e, o); }
    HRESULT WINAPI selectSingleNode(BSTR e, IXMLDOMNode **o) override { return d->selectSingleNode(e, o); }
    HRESULT WINAPI get_parsed(VARIANT_BOOL *o) override { return d->get_parsed(o); }
    HRESULT WINAPI get_namespaceURI(BSTR *o) override { return d->get_namespaceURI(o); }
    HRESULT WINAPI get_prefix(BSTR *o) override { return d->get_prefix(o); }
    HRESULT WINAPI get_baseName(BSTR *o) override { return d->get_baseName(o); }
    HRESULT WINAPI transformNodeToObject(IXMLDOMNode *s, VARIANT dst) override { return d->transformNodeToObject(s, dst); }
    /* IXMLDOMDocument */
    HRESULT WINAPI get_doctype(IXMLDOMDocumentType **o) override { return d->get_doctype(o); }
    HRESULT WINAPI get_implementation(IXMLDOMImplementation **o) override { return d->get_implementation(o); }
    HRESULT WINAPI get_documentElement(IXMLDOMElement **o) override { return d->get_documentElement(o); }
    HRESULT WINAPI putref_documentElement(IXMLDOMElement *e) override { return d->putref_documentElement(e); }
    HRESULT WINAPI createElement(BSTR n, IXMLDOMElement **o) override { return d->createElement(n, o); }
    HRESULT WINAPI createDocumentFragment(IXMLDOMDocumentFragment **o) override { return d->createDocumentFragment(o); }
    HRESULT WINAPI createTextNode(BSTR t, IXMLDOMText **o) override { return d->createTextNode(t, o); }
    HRESULT WINAPI createComment(BSTR t, IXMLDOMComment **o) override { return d->createComment(t, o); }
    HRESULT WINAPI createCDATASection(BSTR t, IXMLDOMCDATASection **o) override { return d->createCDATASection(t, o); }
    HRESULT WINAPI createProcessingInstruction(BSTR t, BSTR data, IXMLDOMProcessingInstruction **o) override { return d->createProcessingInstruction(t, data, o); }
    HRESULT WINAPI createAttribute(BSTR n, IXMLDOMAttribute **o) override { return d->createAttribute(n, o); }
    HRESULT WINAPI createEntityReference(BSTR n, IXMLDOMEntityReference **o) override { return d->createEntityReference(n, o); }
    HRESULT WINAPI getElementsByTagName(BSTR n, IXMLDOMNodeList **o) override { return d->getElementsByTagName(n, o); }
    HRESULT WINAPI createNode(VARIANT t, BSTR n, BSTR u, IXMLDOMNode **o) override { return d->createNode(t, n, u, o); }
    HRESULT WINAPI nodeFromID(BSTR id, IXMLDOMNode **o) override { return d->nodeFromID(id, o); }
    HRESULT WINAPI load(VARIANT s, VARIANT_BOOL *ok) override { return d->load(s, ok); }
    HRESULT WINAPI get_readyState(LONG *s) override { return d->get_readyState(s); }
    HRESULT WINAPI get_parseError(IXMLDOMParseError **o) override { return d->get_parseError(o); }
    HRESULT WINAPI get_url(BSTR *o) override { return d->get_url(o); }
    HRESULT WINAPI get_async(VARIANT_BOOL *v) override { return d->get_async(v); }
    HRESULT WINAPI put_async(VARIANT_BOOL v) override { return d->put_async(v); }
    HRESULT WINAPI abort() override { return d->abort(); }
    HRESULT WINAPI loadXML(BSTR s, VARIANT_BOOL *ok) override { return d->loadXML(s, ok); }
    HRESULT WINAPI save(VARIANT dst) override { return d->save(dst); }
    HRESULT WINAPI get_validateOnParse(VARIANT_BOOL *v) override { return d->get_validateOnParse(v); }
    HRESULT WINAPI put_validateOnParse(VARIANT_BOOL v) override { return d->put_validateOnParse(v); }
    HRESULT WINAPI get_resolveExternals(VARIANT_BOOL *v) override { return d->get_resolveExternals(v); }
    HRESULT WINAPI put_resolveExternals(VARIANT_BOOL v) override { return d->put_resolveExternals(v); }
    HRESULT WINAPI get_preserveWhiteSpace(VARIANT_BOOL *v) override { return d->get_preserveWhiteSpace(v); }
    HRESULT WINAPI put_preserveWhiteSpace(VARIANT_BOOL v) override { return d->put_preserveWhiteSpace(v); }
    HRESULT WINAPI put_onreadystatechange(VARIANT v) override { return d->put_onreadystatechange(v); }
    HRESULT WINAPI put_ondataavailable(VARIANT v) override { return d->put_ondataavailable(v); }
    HRESULT WINAPI put_ontransformnode(VARIANT v) override { return d->put_ontransformnode(v); }
    /* IXMLDOMDocument2 */
    HRESULT WINAPI get_namespaces(IXMLDOMSchemaCollection **o) override { return d->get_namespaces(o); }
    HRESULT WINAPI get_schemas(VARIANT *v) override { return d->get_schemas(v); }
    HRESULT WINAPI putref_schemas(VARIANT v) override { return d->putref_schemas(v); }
    HRESULT WINAPI validate(IXMLDOMParseError **o) override { return d->validate(o); }
    HRESULT WINAPI setProperty(BSTR n, VARIANT v) override { return d->setProperty(n, v); }
    HRESULT WINAPI getProperty(BSTR n, VARIANT *v) override { return d->getProperty(n, v); }
    /* IXMLDOMDocument3 */
    HRESULT WINAPI validateNode(IXMLDOMNode *n, IXMLDOMParseError **o) override { return d->validateNode(n, o); }
    HRESULT WINAPI importNode(IXMLDOMNode *n, VARIANT_BOOL deep, IXMLDOMNode **o) override { return d->importNode(n, deep, o); }
};

IXMLDOMDocument *wrap_doc(Document *doc) { return doc ? new (std::nothrow) DocTearOff(doc) : NULL; }

NodeUnk *get_or_create_node_unk(xmlNodePtr n, Document *doc)
{
    if (!n || n->type == XML_DOCUMENT_NODE) return NULL;
    if (n->_private) {
        NodeUnk *u = (NodeUnk *)n->_private;
        LONG cur = __atomic_load_n(&u->ext_refs, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&u->ext_refs, &cur, cur + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return u;
        }
        n->_private = NULL;
    }
    NodeUnk *u = new (std::nothrow) NodeUnk(n, doc);
    if (!u) return NULL;
    u->ext_refs = 1;
    if (doc) doc->AddRef();
    n->_private = u;
    wrapper_add(u, u, doc);
    return u;
}

IXMLDOMNode *wrap_node_from_unk(NodeUnk *u)
{
    if (!u) return NULL;
    return new (std::nothrow) PlainNode(u, nullptr, false);
}

IXMLDOMNode *wrap_typed_from_unk(NodeUnk *u, IUnknown *parent_to)
{
    if (!u || !u->node) return NULL;
    if (!parent_to) u->AddRef();
    IXMLDOMNode *r = NULL;
    switch (u->node->type) {
    case XML_ELEMENT_NODE: r = new (std::nothrow) Element(u, parent_to, true); break;
    case XML_ATTRIBUTE_NODE: r = new (std::nothrow) Attribute(u, parent_to, true); break;
    case XML_TEXT_NODE: r = new (std::nothrow) Text(u, parent_to, true); break;
    case XML_CDATA_SECTION_NODE: r = new (std::nothrow) CData(u, parent_to, true); break;
    case XML_COMMENT_NODE: r = new (std::nothrow) Comment(u, parent_to, true); break;
    case XML_PI_NODE: r = new (std::nothrow) PI(u, parent_to, true); break;
    case XML_DOCUMENT_FRAG_NODE: r = new (std::nothrow) Fragment(u, parent_to, true); break;
    case XML_ENTITY_REF_NODE: r = new (std::nothrow) EntityRef(u, parent_to, true); break;
    case XML_DTD_NODE: r = create_doctype_node(u, parent_to); break;
    default: r = new (std::nothrow) PlainNode(u, parent_to, true); break;
    }
    if (!r && !parent_to) u->Release();
    return r;
}

HRESULT WINAPI NodeUnk::QueryInterface(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = NULL;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
    GUID g{}; memcpy(&g, piid, sizeof(GUID));
    if (same(g, IID_IUnknown_)) { AddRef(); *out = static_cast<IUnknown *>(this); return S_OK; }
    if (same(g, IID_IDispatch_) || same(g, IID_Node)) {
        AddRef();
        IXMLDOMNode *w = wrap_node_from_unk(this);
        if (!w) { Release(); return E_OUTOFMEMORY; }
        *out = w;
        return S_OK;
    }
    if (same(g, IID_IDispatchEx_)) {
        IDispatchEx_ *de = create_node_dispex(this);
        if (!de) return E_OUTOFMEMORY;
        *out = de;
        return S_OK;
    }
    if (node && node_type_supports_typed(node->type, g)) {
        IXMLDOMNode *tw = wrap_typed_from_unk(this, nullptr);
        if (!tw) return E_OUTOFMEMORY;
        *out = tw;
        return S_OK;
    }
    if (same(g, IID_ISupportErrorInfo_)) return create_dom_support_error_info(out);
    if (same(g, IID_IXTLRuntime)) {
        AddRef();
        IXMLDOMNode *w = wrap_node_from_unk(this);
        if (!w) { Release(); return E_OUTOFMEMORY; }
        IXTLRuntime *x = create_xtl_runtime(w);
        w->Release();
        if (!x) return E_OUTOFMEMORY;
        *out = x;
        return S_OK;
    }
    return E_NOINTERFACE;
}

IXMLDOMNode *wrap(xmlNodePtr n, Document *doc)
{
    if (!n) return NULL;
    if (n->type == XML_DOCUMENT_NODE) return wrap_doc(doc);
    NodeUnk *u = get_or_create_node_unk(n, doc);
    if (!u) return NULL;
    IXMLDOMNode *w = wrap_node_from_unk(u);
    if (!w) u->Release();
    return w;
}
IXMLDOMNode *wrap_typed(xmlNodePtr n, Document *doc)
{
    if (!n) return NULL;
    if (n->type == XML_DOCUMENT_NODE) return wrap_doc(doc);
    NodeUnk *u = get_or_create_node_unk(n, doc);
    if (!u) return NULL;
    IXMLDOMNode *w = wrap_typed_from_unk(u, nullptr);
    u->Release();
    return w;
}
/* Look up one of our registered wrappers (NodeImpl, NodeUnk, DocTearOff, Document). */
static xmlNodePtr unwrap_locked(IXMLDOMNode *n)
{
    if (!n) return NULL;
    WrapperShard &sh = wrapper_shard((const void *)n);
    tt::ScopedRdLock rl(sh.lock);
    if (!sh.map) return NULL;
    auto it = sh.map->find((const void *)n);
    if (it == sh.map->end()) return NULL;
    if (it->second.first) return it->second.first->node;
    if (it->second.second) return (xmlNodePtr)it->second.second->xdoc;
    return NULL;
}
static Document *unwrap_doc_locked(IUnknown *n)
{
    if (!n) return NULL;
    WrapperShard &sh = wrapper_shard((const void *)n);
    tt::ScopedRdLock rl(sh.lock);
    if (!sh.map) return NULL;
    auto it = sh.map->find((const void *)n);
    if (it == sh.map->end()) return NULL;
    if (it->second.first) return __atomic_load_n(&it->second.first->doc, __ATOMIC_ACQUIRE);
    return it->second.second;
}

/* ---- node lists (live children or a static set) and the attribute map ---- */
struct IEnumVARIANT_ : IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *pCeltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumVARIANT_ **ppEnum) = 0;
};
struct OwnedVarVec {
    std::vector<VARIANT> v;
    static void drain(OwnedVarVec *ov)
    {
        while (!ov->v.empty()) {
            VARIANT d = ov->v.back();
            ov->v.pop_back();
            if (d.vt == VT_DISPATCH && d.pdispVal) tt::com_release_safe(d.pdispVal);
            else if (d.vt == VT_UNKNOWN && d.punkVal) tt::com_release_safe(d.punkVal);
            else if (d.vt == VT_BSTR && d.bstrVal) tt_SysFreeString(d.bstrVal);
            else tt_VariantClear(&d);
        }
    }
    static void destroy(void *p)
    {
        auto *ov = static_cast<OwnedVarVec *>(p);
        if (!ov) return;
        drain(ov);
        delete ov;
    }
};
static HRESULT enum_var_preflight(ULONG celt, VARIANT *rgVar, ULONG *pCeltFetched)
{
    if (pCeltFetched && !tt_mem_writable(pCeltFetched, sizeof(ULONG))) return E_POINTER;
    if (pCeltFetched) {
        ULONG z = 0;
        if (!tt_probe_poke_copy(pCeltFetched, &z, sizeof z)) return E_POINTER;
    }
    if (celt == 0) return S_OK;
    if (!rgVar) return E_INVALIDARG;
    if (celt > 1 && !pCeltFetched) return E_INVALIDARG;
    size_t total_bytes = 0;
    if (!tt::checked_mul((size_t)celt, sizeof(VARIANT), &total_bytes) || !tt_mem_writable(rgVar, total_bytes))
        return E_POINTER;
    return S_FALSE;
}
static bool enum_var_publish(VARIANT *rgVar, ULONG celt, ULONG *pCeltFetched,
                             const VARIANT *staged, ULONG got)
{
    size_t copy_bytes = (size_t)got * sizeof(VARIANT);
    size_t check_slots = (size_t)got + (got < celt ? 1u : 0u);
    size_t check_bytes = check_slots * sizeof(VARIANT);
    if (check_bytes && !tt_mem_writable(rgVar, check_bytes)) return false;
    if (pCeltFetched && !tt_mem_writable(pCeltFetched, sizeof(ULONG))) return false;
    if (got < celt) {
        VARIANT empty;
        tt_VariantInit(&empty);
        if (!tt_probe_poke_copy(&rgVar[got], &empty, sizeof empty)) return false;
    }
    if (pCeltFetched && !tt_probe_poke_copy(pCeltFetched, &got, sizeof got)) return false;
    if (copy_bytes && !tt_probe_poke_copy(rgVar, staged, copy_bytes)) {
        if (pCeltFetched) { ULONG z = 0; (void)tt_probe_poke_copy(pCeltFetched, &z, sizeof z); }
        return false;
    }
    return true;
}

struct NodeList;
struct NodeListEnum final : IEnumVARIANT_ {
    LONG refs = 1;
    NodeList *owner = nullptr;
    IUnknown *outer = nullptr;   /* non-null when cached for QI(IID_IEnumVARIANT); null for _newEnum */
    LONG idx = 0;
    NodeListEnum(NodeList *o, IUnknown *out_unk, bool adopt_owner = false);
    ~NodeListEnum();
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *pCeltFetched) override;
    HRESULT WINAPI Skip(ULONG celt) override;
    HRESULT WINAPI Reset() override;
    HRESULT WINAPI Clone(IEnumVARIANT_ **ppEnum) override;
};
struct NodeList final : IXMLDOMSelection {
    LONG refs = 1; Document *doc = nullptr; NodeUnk *owner_unk = nullptr; xmlNodePtr owner_node = nullptr;
    std::deque<NodeUnk *> item_unks;           /* static list backed by xmlNodePtr (nullptr = Document) */
    std::vector<IXMLDOMNode *> raw_items;      /* static list backed by detached COM nodes (DTD children) */
    bool live; bool is_selection; LONG pos = 0;
    bool live_started = false; xmlNodePtr live_next = nullptr;
    Document *live_next_doc = nullptr; uint64_t live_next_gen = 0;
    Document *cache_doc = nullptr; uint64_t cache_gen = 0;
    LONG cache_idx = -1; xmlNodePtr cache_node = nullptr; LONG cache_count = -1;
    Document *match_cache_doc = nullptr; uint64_t match_cache_gen = 0; xmlNodePtr match_cache_ctx = nullptr;
    std::string match_cache_expr, match_cache_lang, match_cache_ns;
    std::unordered_set<xmlNodePtr> match_cache_set;
    bool match_cache_valid = false;
    NodeListEnum *qi_enum = nullptr;
    MsxCollDispExTearOff<NodeList> dispex_to{ this };
    std::string sel_expr;
    NodeUnk *sel_ctx_unk = nullptr;
    bool has_sel_ctx = false;
    bool has_sel_lang = false;
    std::string sel_lang_ovr;
    bool has_sel_ns = false;
    std::string sel_ns_ovr;
    explicit NodeList(Document *d, bool sel = false) : doc(d), live(false), is_selection(sel) { d->AddRef(); }
    __attribute__((always_inline)) NodeDocLock msx_acquire_lock() { return NodeDocLock(owner_unk, doc); }
    NodeList(Document *d, xmlNodePtr on, NodeUnk *ou) : doc(d), owner_unk(ou), owner_node(on), live(true), is_selection(false)
    {
        if (owner_unk) owner_unk->AddRef();
        else if (doc) doc->AddRef();
    }
    ~NodeList()
    {
        if (qi_enum) {
            { MiscLock ml; qi_enum->owner = nullptr; qi_enum->outer = nullptr; }
            qi_enum->Release();
        }
        if (sel_ctx_unk) sel_ctx_unk->Release();
        for (auto *u : item_unks) if (u) u->Release();
        for (auto *i : raw_items) if (i) i->Release();
        if (owner_unk) owner_unk->Release();
        else if (doc) doc->Release();
    }
    Document *cur_doc() const { return owner_unk ? owner_unk->doc : doc; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof *out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_probe_peek_copy(&g, piid, sizeof(GUID))) return E_POINTER;
        if (same(g, IID_IUnknown_) || same(g, IID_IDispatch_) || same(g, IID_NodeList) || (is_selection && same(g, IID_Selection))) { AddRef(); return qi_poke_out(out, this); }
        if (same(g, IID_IDispatchEx_)) { AddRef(); return qi_poke_out(out, static_cast<IDispatchEx_ *>(&dispex_to)); }
        if (same(g, IID_IEnumVARIANT_)) {
            NodeListEnum *e = nullptr;
            {
                LOCK;
                if (!qi_enum) qi_enum = new (std::nothrow) NodeListEnum(this, static_cast<IUnknown *>(this));
                e = qi_enum;
                if (e) e->AddRef();
            }
            if (!e) return E_OUTOFMEMORY;
            return qi_poke_out(out, static_cast<IEnumVARIANT_ *>(e));
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    bool try_addref()
    {
        LONG r = __atomic_load_n(&refs, __ATOMIC_ACQUIRE);
        while (r > 0) {
            if (__atomic_compare_exchange_n(&refs, &r, r + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    ULONG WINAPI TT_NOSP Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override { return make_msx_typeinfo(i, is_selection ? IID_Selection : IID_NodeList, is_selection ? "IXMLDOMSelection" : "IXMLDOMNodeList", t); }
    TT_DISPATCH_BY_NAME(IXMLDOMSelection, is_selection ? kDom<IXMLDOMSelection> : kDom<IXMLDOMNodeList>)
    const tt::DispTable *msx_disp_table() const { return &(is_selection ? kDom<IXMLDOMSelection> : kDom<IXMLDOMNodeList>); }
    LONG count()
    {
        if (!live) return !raw_items.empty() ? (LONG)raw_items.size() : (LONG)item_unks.size();
        Document *d = cur_doc();
        uint64_t gen = d ? d->dom_gen : 0;
        if (gen && cache_doc == d && cache_gen == gen && cache_count >= 0) return cache_count;
        xmlNodePtr on = owner_unk ? owner_unk->node : (d ? (xmlNodePtr)d->xdoc : owner_node);
        LONG n = 0;
        for (xmlNodePtr c = on ? on->children : NULL; c; c = c->next) n++;
        if (gen) {
            if (cache_doc != d || cache_gen != gen) { cache_doc = d; cache_gen = gen; cache_idx = -1; cache_node = nullptr; }
            cache_count = n;
        }
        return n;
    }
    IXMLDOMNode *at(LONG i)
    {
        if (i < 0) return NULL;
        if (!live) {
            if (!raw_items.empty()) {
                if ((size_t)i >= raw_items.size()) return NULL;
                raw_items[(size_t)i]->AddRef();
                return raw_items[(size_t)i];
            }
            if ((size_t)i >= item_unks.size()) return NULL;
            NodeUnk *u = item_unks[(size_t)i];
            if (!u) return wrap_doc(doc);
            u->AddRef();
            IXMLDOMNode *w = wrap_node_from_unk(u);
            if (!w) u->Release();
            return w;
        }
        Document *d = cur_doc();
        xmlNodePtr on = owner_unk ? owner_unk->node : (d ? (xmlNodePtr)d->xdoc : owner_node);
        if (!on) return NULL;
        uint64_t gen = d ? d->dom_gen : 0;
        xmlNodePtr c = NULL;
        if (gen && cache_doc == d && cache_gen == gen && cache_node && cache_idx >= 0) {
            if (i == cache_idx) {
                c = cache_node;
            } else if (i > cache_idx) {
                c = cache_node;
                LONG step = i - cache_idx;
                while (c && step--) c = c->next;
            } else if (cache_idx - i <= i) {
                c = cache_node;
                LONG step = cache_idx - i;
                while (c && step--) c = c->prev;
            } else {
                c = on->children;
                LONG step = i;
                while (c && step--) c = c->next;
            }
        } else {
            c = on->children;
            LONG step = i;
            while (c && step--) c = c->next;
            if (gen) { cache_doc = d; cache_gen = gen; cache_idx = -1; cache_node = nullptr; cache_count = -1; }
        }
        if (gen && c) { cache_idx = i; cache_node = c; }
        return c ? wrap(c, d) : NULL;
    }
    xmlNodePtr live_peek_node()
    {
        Document *d = cur_doc();
        xmlNodePtr on = owner_unk ? owner_unk->node : (d ? (xmlNodePtr)d->xdoc : owner_node);
        if (!on) return NULL;
        if (!live_started) return on->children;
        if (!live_next) return NULL;
        uint64_t gen = d ? d->dom_gen : 0;
        if (gen && live_next_doc == d && live_next_gen == gen) return live_next;
        for (xmlNodePtr c = on->children; c; c = c->next) {
            if (c == live_next) { live_next_doc = d; live_next_gen = gen; return c; }
        }
        return NULL;
    }
    HRESULT WINAPI get_item(LONG i, IXMLDOMNode **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
        IXMLDOMNode *r = NULL;
        {
            LOCK;
            r = at(i);
            if (!tt_probe_poke_copy(out, &r, sizeof(r))) goto bad_out;
            if (r && is_selection) pos = i + 1;
            return r ? S_OK : S_FALSE;
        }
    bad_out:
        if (r) r->Release();
        return E_INVALIDARG;
    }
    HRESULT WINAPI get_length(LONG *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(*n))) return E_INVALIDARG;
        LONG c = 0;
        { LOCK; c = count(); }
        return tt_probe_poke_copy(n, &c, sizeof(c)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI nextNode(IXMLDOMNode **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
        IXMLDOMNode *r = NULL;
        {
            LOCK;
            if (live) {
                xmlNodePtr n = live_peek_node();
                if (!n) {
                    if (!tt_probe_poke_copy(out, &r, sizeof(r))) return E_INVALIDARG;
                    live_started = true;
                    live_next = nullptr;
                    live_next_gen = 0;
                    return S_FALSE;
                }
                Document *d = cur_doc();
                r = wrap(n, d);
                if (!tt_probe_poke_copy(out, &r, sizeof(r))) goto bad_out;
                live_started = true;
                live_next = n->next;
                live_next_doc = d;
                live_next_gen = d ? d->dom_gen : 0;
                pos++;
                return r ? S_OK : E_OUTOFMEMORY;
            }
            r = at(pos);
            if (!tt_probe_poke_copy(out, &r, sizeof(r))) goto bad_out;
            if (r) pos++;
            return r ? S_OK : S_FALSE;
        }
    bad_out:
        if (r) r->Release();
        return E_INVALIDARG;
    }
    HRESULT WINAPI reset() override { LOCK; pos = 0; live_started = false; live_next = nullptr; live_next_gen = 0; return S_OK; }
    HRESULT WINAPI get__newEnum(IUnknown **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_INVALIDARG;
        auto *e = new (std::nothrow) NodeListEnum(this, nullptr);
        if (!e) { *out = NULL; return E_OUTOFMEMORY; }
        *out = static_cast<IUnknown *>(e);
        return S_OK;
    }
    HRESULT reeval_locked(std::vector<NodeUnk *> &drop);
    HRESULT WINAPI get_expr(BSTR *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(BSTR))) return E_INVALIDARG;
        std::string expr_copy;
        {
            LOCK;
            expr_copy = sel_expr;
        }
        return msx_poke_bstr(out, bstr8n(expr_copy));
    }
    HRESULT WINAPI put_expr(BSTR expr) override
    {
        std::string s;
        if (expr && !safe_utf8(expr, &s)) return E_INVALIDARG;
        std::vector<NodeUnk *> drop;
        HRESULT hr;
        {
            LOCK;
            std::string prev = sel_expr;
            sel_expr = s;
            hr = reeval_locked(drop);
            if (hr < 0) sel_expr = std::move(prev);
        }
        for (NodeUnk *u : drop) u->Release();
        return hr;
    }
    HRESULT WINAPI get_context(IXMLDOMNode **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_INVALIDARG;
        *out = NULL;
        IXMLDOMNode *res = nullptr;
        NodeUnk *drop_unk = nullptr;
        HRESULT null_hr = S_FALSE;
        bool has_res = false;
        {
            LOCK;
            Document *d = cur_doc();
            if (d) {
                if (sel_ctx_unk) {
                    sel_ctx_unk->AddRef();
                    res = wrap_node_from_unk(sel_ctx_unk);
                    if (!res) drop_unk = sel_ctx_unk;
                    has_res = true;
                } else if (has_sel_ctx) {
                    res = wrap_doc(d);
                    null_hr = E_OUTOFMEMORY;
                    has_res = true;
                }
            }
        }
        if (drop_unk) drop_unk->Release();
        return has_res ? msx_poke_com(out, res, null_hr) : S_FALSE;
    }
    HRESULT WINAPI putref_context(IXMLDOMNode *node) override;
    HRESULT WINAPI peekNode(IXMLDOMNode **out) override
    {
        if (!out) return E_INVALIDARG;
        IXMLDOMNode *res = nullptr;
        {
            LOCK;
            if (live) {
                xmlNodePtr n = live_peek_node();
                res = n ? wrap(n, cur_doc()) : nullptr;
            } else {
                res = at(pos);
            }
        }
        return msx_poke_com(out, res, S_FALSE);
    }
    HRESULT WINAPI matches(IXMLDOMNode *node, IXMLDOMNode **out) override;
    HRESULT WINAPI removeNext(IXMLDOMNode **out) override
    {
        if (out && !tt_mem_writable(out, sizeof(void *))) return E_INVALIDARG;
        if (out) *out = NULL;
        NodeUnk *drop_u = nullptr;
        IXMLDOMNode *w = nullptr;
        HRESULT hr = S_OK;
        {
            LOCK;
            if (live) {
                xmlNodePtr n = live_peek_node();
                live_started = true;
                if (!n) { live_next = nullptr; live_next_gen = 0; return S_FALSE; }
                Document *d = cur_doc();
                live_next = n->next;
                live_next_doc = d;
                live_next_gen = d ? d->dom_gen : 0;
                w = out ? wrap(n, d) : nullptr;
                if (d && n->parent && n->type != XML_DOCUMENT_NODE && n->type != XML_ATTRIBUTE_NODE) d->detach(n);
            } else if ((size_t)pos >= item_unks.size()) {
                hr = S_FALSE;
            } else {
                NodeUnk *u = item_unks[(size_t)pos];
                if (pos == 0) item_unks.pop_front();
                else item_unks.erase(item_unks.begin() + pos);
                Document *d = cur_doc();
                if (u) {
                    if (u->node && u->node->parent && u->node->type != XML_DOCUMENT_NODE && u->node->type != XML_ATTRIBUTE_NODE && u->doc == d && d)
                        d->detach(u->node);
                    if (out) {
                        w = wrap_node_from_unk(u);
                        if (!w) drop_u = u;
                    } else {
                        drop_u = u;
                    }
                } else if (out && d) {
                    w = wrap_doc(d);
                }
            }
        }
        if (drop_u) drop_u->Release();
        if (out && hr == S_OK) *out = w;
        return hr;
    }
    HRESULT WINAPI removeAll() override
    {
        std::vector<NodeUnk *> drop;
        {
            LOCK;
            if (live) {
                for (;;) {
                    xmlNodePtr n = live_peek_node();
                    if (!n) break;
                    Document *d = cur_doc();
                    live_started = true;
                    live_next = n->next;
                    live_next_doc = d;
                    live_next_gen = d ? d->dom_gen : 0;
                    if (d && n->parent && n->type != XML_DOCUMENT_NODE && n->type != XML_ATTRIBUTE_NODE) d->detach(n);
                }
                return S_OK;
            }
            Document *d = cur_doc();
            if ((size_t)pos < item_unks.size()) {
                drop.reserve(item_unks.size() - (size_t)pos);
                for (size_t i = (size_t)pos; i < item_unks.size(); ++i) {
                    NodeUnk *u = item_unks[i];
                    if (u) {
                        if (u->node && u->node->parent && u->node->type != XML_DOCUMENT_NODE && u->node->type != XML_ATTRIBUTE_NODE && u->doc == d && d)
                            d->detach(u->node);
                        drop.push_back(u);
                    }
                }
                item_unks.erase(item_unks.begin() + pos, item_unks.end());
            }
        }
        for (NodeUnk *u : drop) u->Release();
        return S_OK;
    }
    HRESULT WINAPI clone(IXMLDOMSelection **out) override
    {
        if (!out) return E_INVALIDARG;
        IXMLDOMSelection *nil = nullptr;
        if (!tt_probe_poke_copy(out, &nil, sizeof(nil))) return E_POINTER;
        NodeList *c = nullptr;
        bool oom = false;
        {
            LOCK;
            constexpr size_t nl_probe = sizeof(NodeList) + ((sizeof(NodeUnk *) > 512u ? sizeof(NodeUnk *) : 512u) + 16u * sizeof(void *));
            c = !tt::try_alloc_probe(nl_probe) ? nullptr
                : live ? new (std::nothrow) NodeList(cur_doc(), owner_node, owner_unk)
                       : new (std::nothrow) NodeList(doc, is_selection);
            if (!c) return E_OUTOFMEMORY;
            if (!tt::try_str_reserve(c->sel_expr, sel_expr.size()) ||
                !tt::try_str_reserve(c->sel_lang_ovr, sel_lang_ovr.size()) ||
                !tt::try_str_reserve(c->sel_ns_ovr, sel_ns_ovr.size()) ||
                !tt::try_vec_grow(c->raw_items, raw_items.size()) ||
                !tt::try_deque_push_n_ok(c->item_unks, item_unks.size())) {
                oom = true;
            } else {
                c->sel_expr = sel_expr;
                c->has_sel_ctx = has_sel_ctx;
                if (sel_ctx_unk) { sel_ctx_unk->AddRef(); c->sel_ctx_unk = sel_ctx_unk; }
                c->has_sel_lang = has_sel_lang;
                c->sel_lang_ovr = sel_lang_ovr;
                c->has_sel_ns = has_sel_ns;
                c->sel_ns_ovr = sel_ns_ovr;
                for (auto *u : item_unks) { if (u) u->AddRef(); c->item_unks.push_back(u); }
                for (auto *i : raw_items) { if (i) i->AddRef(); c->raw_items.push_back(i); }
            }
        }
        if (oom) { c->Release(); return E_OUTOFMEMORY; }
        return msx_poke_com(out, c);
    }
    HRESULT WINAPI getProperty(BSTR name, VARIANT *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(VARIANT))) return E_INVALIDARG;
        tt_VariantInit(v);
        std::string nm;
        if (!name || !safe_utf8(name, &nm)) return E_INVALIDARG;
        LOCK;
        Document *d = cur_doc();
        if (nm == "SelectionLanguage") {
            const std::string &val = has_sel_lang ? sel_lang_ovr : (d ? d->sel_lang : std::string("XPath"));
            v->vt = VT_BSTR; v->bstrVal = bstr8n(val);
            return v->bstrVal ? S_OK : E_OUTOFMEMORY;
        }
        if (nm == "SelectionNamespaces") {
            const std::string &val = has_sel_ns ? sel_ns_ovr : (d ? d->sel_ns : std::string());
            v->vt = VT_BSTR; v->bstrVal = bstr8n(val);
            return v->bstrVal ? S_OK : E_OUTOFMEMORY;
        }
        return E_INVALIDARG;
    }
    HRESULT WINAPI setProperty(BSTR name, VARIANT v) override
    {
        tt::SelfPin<IUnknown> self_pin(this);
        std::string nm;
        if (!name || !safe_utf8(name, &nm)) return E_INVALIDARG;
        VARIANT sv; tt_VariantInit(&sv);
        HRESULT chr = tt_VariantChangeType(&sv, &v, 0, VT_BSTR);
        if (chr < 0) return E_INVALIDARG;
        std::string val = utf8(sv.bstrVal);
        tt_VariantClear(&sv);
        LOCK;
        if (nm == "SelectionLanguage") {
            if (val != "XPath" && val != "XSLPattern") return E_INVALIDARG;
            sel_lang_ovr = val;
            has_sel_lang = true;
            return S_OK;
        }
        if (nm == "SelectionNamespaces") {
            sel_ns_ovr = val;
            has_sel_ns = true;
            return S_OK;
        }
        return E_INVALIDARG;
    }
};
NodeListEnum::NodeListEnum(NodeList *o, IUnknown *out_unk, bool adopt_owner) : owner(o), outer(out_unk)
{
    if (owner && !outer && !adopt_owner) owner->AddRef();
}
NodeListEnum::~NodeListEnum()
{
    if (owner && !outer) owner->Release();
}
HRESULT WINAPI NodeListEnum::QueryInterface(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = NULL;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
    GUID g{}; memcpy(&g, piid, sizeof(GUID));
    if (same(g, IID_IEnumVARIANT_)) { AddRef(); *out = static_cast<IEnumVARIANT_ *>(this); return S_OK; }
    IUnknown *u = nullptr;
    { MiscLock ml; if (outer && owner && owner->try_addref()) u = outer; }
    if (u) { HRESULT hr = u->QueryInterface(g, out); u->Release(); return hr; }
    if (same(g, IID_IUnknown_)) { AddRef(); *out = static_cast<IUnknown *>(this); return S_OK; }
    return E_NOINTERFACE;
}
HRESULT WINAPI NodeListEnum::Next(ULONG celt, VARIANT *rgVar, ULONG *pCeltFetched)
{
    HRESULT pre = enum_var_preflight(celt, rgVar, pCeltFetched);
    if (pre != S_FALSE) return pre;
    NodeList *o = nullptr;
    { MiscLock ml; if (owner && owner->try_addref()) o = owner; }
    if (!o) {
        if (!enum_var_publish(rgVar, celt, pCeltFetched, nullptr, 0)) return E_POINTER;
        return S_FALSE;
    }
    auto *staged = new (std::nothrow) OwnedVarVec();
    if (!staged) { o->Release(); return E_OUTOFMEMORY; }
    tt::UnwindUndo staged_u(staged, OwnedVarVec::destroy);
    LONG start_idx = 0;
    bool oom = false;
    {
        auto lock_ = o->msx_acquire_lock();
        start_idx = idx;
        while ((ULONG)staged->v.size() < celt) {
            IXMLDOMNode *n = o->at(start_idx + (LONG)staged->v.size());
            if (!n) break;
            if (!tt::try_vec_grow(staged->v, staged->v.size() + 1u)) {
                n->Release();
                oom = true;
                break;
            }
            VARIANT v;
            tt_VariantInit(&v);
            v.vt = VT_DISPATCH;
            v.pdispVal = n;
            staged->v.push_back(v);
        }
    }
    if (oom) {
        OwnedVarVec::drain(staged);
        staged_u.end();
        delete staged;
        o->Release();
        return E_OUTOFMEMORY;
    }
    ULONG got = (ULONG)staged->v.size();
    if (!enum_var_publish(rgVar, celt, pCeltFetched, staged->v.data(), got)) {
        OwnedVarVec::drain(staged);
        staged_u.end();
        delete staged;
        o->Release();
        return E_POINTER;
    }
    {
        auto lock_ = o->msx_acquire_lock();
        idx = start_idx + (LONG)got;
        if (!o->live && got > 0) o->pos = idx + 1;
    }
    staged_u.end();
    delete staged;
    o->Release();
    return got == celt ? S_OK : S_FALSE;
}
HRESULT WINAPI NodeListEnum::Reset()
{
    NodeList *o = nullptr;
    { MiscLock ml; if (owner && owner->try_addref()) o = owner; }
    if (o) {
        auto lock_ = o->msx_acquire_lock();
        idx = 0;
        if (!o->live) o->pos = 0;
    } else {
        MiscLock ml;
        idx = 0;
    }
    if (o) o->Release();
    return S_OK;
}
HRESULT WINAPI NodeListEnum::Skip(ULONG celt)
{
    NodeList *o = nullptr;
    { MiscLock ml; if (owner && owner->try_addref()) o = owner; }
    LONG total = 0;
    HRESULT hr = S_OK;
    if (o) {
        auto lock_ = o->msx_acquire_lock();
        total = o->count();
        if ((uint64_t)idx + celt > (uint64_t)total) { idx = total; hr = S_FALSE; }
        else idx += (LONG)celt;
    } else {
        MiscLock ml;
        if ((uint64_t)idx + celt > 0) { idx = 0; hr = S_FALSE; }
    }
    if (o) o->Release();
    return hr;
}
HRESULT WINAPI NodeListEnum::Clone(IEnumVARIANT_ **ppEnum)
{
    if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_POINTER;
    *ppEnum = NULL;
    NodeList *o = nullptr;
    LONG cur_idx = 0;
    {
        MiscLock ml;
        if (!owner || !owner->try_addref()) return (HRESULT)0x8000FFFF;
        o = owner;
        cur_idx = idx;
    }
    auto *c = new (std::nothrow) NodeListEnum(o, nullptr, true);
    if (!c) { o->Release(); return E_OUTOFMEMORY; }
    c->idx = cur_idx;
    *ppEnum = c;
    return S_OK;
}
IXMLDOMNodeList *static_list(const std::vector<xmlNodePtr> &nodes, Document *doc, bool is_selection)
{
    constexpr size_t nl_probe = sizeof(NodeList) + 512u + 32u * sizeof(void *);
    NodeList *l = tt::try_alloc_probe(nl_probe) ? new (std::nothrow) NodeList(doc, is_selection) : nullptr;
    if (!l) return NULL;
    for (xmlNodePtr n : nodes) {
        if (!n) continue;
        if (!tt::try_deque_push_ok(l->item_unks)) { l->Release(); return NULL; }
        if (n->type == XML_DOCUMENT_NODE) l->item_unks.push_back(nullptr);
        else {
            NodeUnk *u = get_or_create_node_unk(n, doc);
            if (u) l->item_unks.push_back(u);
        }
    }
    return l;
}

static std::string ns_attr_name(xmlNsPtr ns)
{
    return (ns && ns->prefix && *ns->prefix) ? (std::string("xmlns:") + (const char *)ns->prefix) : std::string("xmlns");
}
static xmlNsPtr find_nsdef(xmlNodePtr e, const std::string &qn)
{
    if (!e || (qn != "xmlns" && qn.compare(0, 6, "xmlns:") != 0)) return NULL;
    for (xmlNsPtr ns = e->nsDef; ns; ns = ns->next)
        if (ns_attr_name(ns) == qn) return ns;
    return NULL;
}
static xmlAttrPtr make_cached_attr_raw_locked(Document *d, xmlNodePtr owner_key, const std::string &name, const std::string &val)
{
    auto &vec = d->pi_attrs[owner_key];
    for (auto &e : vec) {
        if (e.first == name && e.second && d->detached.count((xmlNodePtr)e.second) && !e.second->parent) {
            xmlChar *cur = xmlNodeGetContent((xmlNodePtr)e.second);
            bool same_val = cur && strcmp((const char *)cur, val.c_str()) == 0;
            if (cur) xmlFree(cur);
            if (!same_val) {
                drop_children(d, (xmlNodePtr)e.second);
                if (!val.empty()) xmlNodeAddContent((xmlNodePtr)e.second, X(val));
            }
            return e.second;
        }
    }
    xmlAttrPtr a = xmlNewDocProp(d->xdoc, X(name), NULL);
    if (!a) return NULL;
    if (!val.empty()) xmlNodeAddContent((xmlNodePtr)a, X(val));
    d->detached.insert((xmlNodePtr)a);
    d->pi_attr_owners[a] = owner_key;
    for (auto &e : vec) {
        if (e.first == name) { e.second = a; return a; }
    }
    vec.push_back({ name, a });
    return a;
}

/* Windows MSXML NamedNodeMap::QI(IEnumVARIANT) caches a weak-owned enumerator (domdoc.c:14095-14115):
 * EXPECT_REF(map, 1), EXPECT_REF(enum1, 2), same pointer on repeat QI; _newEnum holds a strong ref. */
template <class Map> struct NamedMapEnum final : IEnumVARIANT_ {
    LONG refs = 1;
    Map *owner = nullptr;
    IUnknown *outer = nullptr;
    LONG idx = 0;
    NamedMapEnum(Map *o, IUnknown *out_unk, bool adopt_owner = false) : owner(o), outer(out_unk)
    {
        if (owner && !outer && !adopt_owner) owner->AddRef();
    }
    ~NamedMapEnum() { if (owner && !outer) owner->Release(); }
    __attribute__((always_inline)) MiscLock msx_acquire_lock() { return MiscLock(); }
    void grab_ref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof *out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_probe_peek_copy(&g, piid, sizeof(GUID))) return E_POINTER;
        if (same(g, IID_IEnumVARIANT_)) { AddRef(); return qi_poke_out(out, static_cast<IEnumVARIANT_ *>(this)); }
        IUnknown *u = nullptr;
        { LOCK; if (outer && owner && owner->try_addref()) u = outer; }
        if (u) { HRESULT hr = u->QueryInterface(g, out); u->Release(); return hr; }
        if (same(g, IID_IUnknown_)) { AddRef(); return qi_poke_out(out, static_cast<IUnknown *>(this)); }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *pCeltFetched) override
    {
        HRESULT pre = enum_var_preflight(celt, rgVar, pCeltFetched);
        if (pre != S_FALSE) return pre;
        auto *staged = new (std::nothrow) OwnedVarVec();
        if (!staged) return E_OUTOFMEMORY;
        tt::UnwindUndo staged_u(staged, OwnedVarVec::destroy);
        LONG start_idx = 0;
        { LOCK; start_idx = idx; }
        ULONG got = 0;
        while (got < celt) {
            Map *o = nullptr;
            { LOCK; if (owner && owner->try_addref()) o = owner; }
            if (!o) break;
            IXMLDOMNode *n = nullptr;
            HRESULT hr = o->get_item(start_idx + (LONG)got, &n);
            o->Release();
            if (hr != S_OK || !n) {
                if (n) n->Release();
                break;
            }
            if (!tt::try_vec_grow(staged->v, staged->v.size() + 1u)) {
                n->Release();
                OwnedVarVec::drain(staged);
                staged_u.end();
                delete staged;
                return E_OUTOFMEMORY;
            }
            VARIANT v;
            tt_VariantInit(&v);
            v.vt = VT_DISPATCH;
            v.pdispVal = n;
            staged->v.push_back(v);
            got++;
        }
        if (!enum_var_publish(rgVar, celt, pCeltFetched, staged->v.data(), got)) {
            OwnedVarVec::drain(staged);
            staged_u.end();
            delete staged;
            return E_POINTER;
        }
        { LOCK; idx = start_idx + (LONG)got; }
        staged_u.end();
        delete staged;
        return got == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        Map *o = nullptr;
        { LOCK; if (owner && owner->try_addref()) o = owner; }
        LONG total = 0;
        if (o) { o->get_length(&total); o->Release(); }
        LOCK;
        if ((uint64_t)idx + celt > (uint64_t)total) { idx = total; return S_FALSE; }
        idx += (LONG)celt;
        return S_OK;
    }
    HRESULT WINAPI Reset() override { LOCK; idx = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumVARIANT_ **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_POINTER;
        *ppEnum = NULL;
        Map *o = nullptr;
        LONG cur_idx = 0;
        { LOCK; if (!owner || !owner->try_addref()) return (HRESULT)0x8000FFFF; o = owner; cur_idx = idx; }
        auto *c = new (std::nothrow) NamedMapEnum<Map>(o, nullptr, true);
        if (!c) { o->Release(); return E_OUTOFMEMORY; }
        c->idx = cur_idx;
        *ppEnum = c;
        return S_OK;
    }
};
struct AttrMap final : IXMLDOMNamedNodeMap {
    LONG refs = 1; xmlNodePtr elem; LONG pos = 0; NodeUnk *owner_unk;
    Document *cache_doc = nullptr; uint64_t cache_gen = 0;
    LONG cache_attr_idx = -1; xmlAttrPtr cache_attr = nullptr;
    LONG cache_prop_count = -1; LONG cache_total_count = -1;
    NamedMapEnum<AttrMap> *qi_enum = nullptr;
    MsxCollDispExTearOff<AttrMap> dispex_to{ this };
    MsxSupportErrorInfoTearOff<AttrMap> sei_to{ this };
    AttrMap(xmlNodePtr e, NodeUnk *ou) : elem(e), owner_unk(ou) { if (owner_unk) owner_unk->AddRef(); }
    __attribute__((always_inline)) NodeDocLock msx_acquire_lock() { return NodeDocLock(owner_unk, nullptr); }
    ~AttrMap()
    {
        if (qi_enum) {
            { MiscLock ml; qi_enum->owner = nullptr; qi_enum->outer = nullptr; }
            qi_enum->Release();
        }
        if (owner_unk) owner_unk->Release();
    }
    bool try_addref()
    {
        LONG r = __atomic_load_n(&refs, __ATOMIC_ACQUIRE);
        while (r > 0) {
            if (__atomic_compare_exchange_n(&refs, &r, r + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return true;
        }
        return false;
    }
    Document *cur_doc() const { return owner_unk ? owner_unk->doc : NULL; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof *out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_probe_peek_copy(&g, piid, sizeof(GUID))) return E_POINTER;
        if (same(g, IID_IUnknown_) || same(g, IID_IDispatch_) || same(g, IID_NamedNodeMap)) { AddRef(); return qi_poke_out(out, this); }
        if (same(g, IID_IDispatchEx_)) { AddRef(); return qi_poke_out(out, static_cast<IDispatchEx_ *>(&dispex_to)); }
        if (same(g, IID_ISupportErrorInfo_)) { AddRef(); return qi_poke_out(out, static_cast<ISupportErrorInfo_ *>(&sei_to)); }
        if (same(g, IID_IEnumVARIANT_)) {
            NamedMapEnum<AttrMap> *e = nullptr;
            {
                LOCK;
                if (!qi_enum) qi_enum = new (std::nothrow) NamedMapEnum<AttrMap>(this, static_cast<IUnknown *>(this));
                e = qi_enum;
                if (e) e->grab_ref();
            }
            if (!e) return E_OUTOFMEMORY;
            return qi_poke_out(out, static_cast<IEnumVARIANT_ *>(e));
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override { return make_msx_typeinfo(i, IID_NamedNodeMap, "IXMLDOMNamedNodeMap", t); }
    TT_DISPATCH_BY_NAME(IXMLDOMNamedNodeMap, kDom<IXMLDOMNamedNodeMap>)
    const tt::DispTable *msx_disp_table() const { return &kDom<IXMLDOMNamedNodeMap>; }
    HRESULT WINAPI getNamedItem(BSTR name, IXMLDOMNode **out) override
    {
        if (!out) return E_INVALIDARG;
        std::string n = utf8(name);
        IXMLDOMNode *res = nullptr;
        bool found = false;
        {
            LOCK;
            xmlAttrPtr a = find_attr(elem, n, cur_doc());
            if (a) { res = wrap((xmlNodePtr)a, cur_doc()); found = true; }
            else if (xmlNsPtr ns = find_nsdef(elem, n)) {
                xmlAttrPtr na = make_cached_attr_raw_locked(cur_doc(), elem, n, ns->href ? (const char *)ns->href : "");
                res = na ? wrap((xmlNodePtr)na, cur_doc()) : nullptr;
                found = true;
            }
        }
        if (found) return msx_poke_com(out, res);
        *out = NULL;
        return S_FALSE;
    }
    HRESULT WINAPI setNamedItem(IXMLDOMNode *n, IXMLDOMNode **out) override
    {
        if (out) {
            if (!tt_mem_writable(out, sizeof(void *))) return E_POINTER;
            *out = NULL;
        }
        if (!n || !probe_com_slots3(n)) return E_INVALIDARG;
        tt::CallRefs refs;
        auto safe_rel = [](void *p) {
            if (p && probe_com_slots3(p)) { tt::AppCall app; static_cast<IUnknown *>(p)->Release(); }
        };
        AddRef();
        refs.hold(this);
        IXMLDOMAttribute *a = NULL;
        HRESULT qhr = qi_guest_local(n, IID_Attribute, (void **)&a);
        if (qhr >= 0 && a) refs.hold(a, safe_rel);
        HRESULT hr = (qhr >= 0 && a && probe_com_slots3(a)) ? S_OK : E_INVALIDARG;
        IXMLDOMElement *e = NULL;
        if (hr >= 0) {
            LOCK;
            e = (IXMLDOMElement *)wrap_typed(elem, cur_doc());
            if (!e) hr = E_OUTOFMEMORY;
        }
        if (e) refs.hold(e);
        IXMLDOMAttribute *old = NULL;
        if (hr >= 0) {
            hr = e->setAttributeNode(a, &old);
            if (old) refs.hold(old);
        }
        if (out && hr >= 0) {
            if (!probe_com_slots3(n)) return E_INVALIDARG;
            { tt::AppCall app; n->AddRef(); }
            refs.hold(n, safe_rel);
            if (!tt_probe_poke_copy(out, &n, sizeof(n))) return E_POINTER;
            refs.give(n);
        }
        return hr;
    }
    HRESULT WINAPI removeNamedItem(BSTR name, IXMLDOMNode **out) override
    {
        if (!name) return E_INVALIDARG;   /* *out stays as it is */
        std::string n;
        if (!safe_utf8(name, &n)) return E_INVALIDARG;
        if (out && !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        IXMLDOMNode *res = nullptr;
        bool found = false;
        {
            LOCK;
            Document *d = cur_doc();
            xmlAttrPtr a = find_attr(elem, n, cur_doc());
            if (a) {
                if (out) res = wrap((xmlNodePtr)a, d);
                xmlUnlinkNode((xmlNodePtr)a); d->detached.insert((xmlNodePtr)a);
                d->dom_gen++;
                found = true;
            } else if (n == "xmlns" || !n.compare(0, 6, "xmlns:")) {
                for (xmlNsPtr *pp = &elem->nsDef; *pp; pp = &(*pp)->next) {
                    if (ns_attr_name(*pp) == n) {
                        xmlNsPtr ns = *pp;
                        *pp = ns->next;
                        ns->next = NULL;
                        d->detached_ns.push_back(ns);
                        d->dom_gen++;
                        if (out) {
                            xmlAttrPtr na = make_cached_attr_raw_locked(d, elem, n, ns->href ? (const char *)ns->href : "");
                            if (na) res = wrap((xmlNodePtr)na, d);
                        }
                        found = true;
                        break;
                    }
                }
            }
        }
        if (found) return out ? msx_poke_com(out, res, S_OK) : S_OK;
        if (out) {
            IXMLDOMNode *nil = nullptr;
            if (!tt_probe_poke_copy(out, &nil, sizeof(nil))) return E_POINTER;
        }
        return S_FALSE;
    }
    bool get_item_locked(LONG i, IXMLDOMNode **res)
    {
        if (i < 0) return false;
        Document *d = cur_doc();
        uint64_t gen = d ? d->dom_gen : 0;
        if (!gen || cache_doc != d || cache_gen != gen) {
            cache_doc = d; cache_gen = gen;
            cache_attr_idx = -1; cache_attr = nullptr;
            cache_prop_count = -1; cache_total_count = -1;
        }
        if (cache_prop_count < 0 || i < cache_prop_count) {
            xmlAttrPtr a = nullptr;
            LONG cur_i = 0;
            if (cache_attr && cache_attr_idx >= 0) {
                if (i == cache_attr_idx) {
                    a = cache_attr; cur_i = i;
                } else if (i > cache_attr_idx) {
                    a = cache_attr; cur_i = cache_attr_idx;
                    while (a && cur_i < i) { a = a->next; cur_i++; }
                } else if (cache_attr_idx - i <= i) {
                    a = cache_attr; cur_i = cache_attr_idx;
                    while (a && cur_i > i) { a = (xmlAttrPtr)a->prev; cur_i--; }
                } else {
                    a = elem->properties; cur_i = 0;
                    while (a && cur_i < i) { a = a->next; cur_i++; }
                }
            } else {
                a = elem->properties; cur_i = 0;
                while (a && cur_i < i) { a = a->next; cur_i++; }
            }
            if (a) {
                if (gen) { cache_attr_idx = i; cache_attr = a; }
                *res = wrap((xmlNodePtr)a, d);
                return true;
            }
            if (gen) cache_prop_count = cur_i;
            LONG ns_i = i - cur_i;
            xmlNsPtr ns = elem->nsDef; while (ns && ns_i > 0) { ns = ns->next; ns_i--; }
            if (ns && ns_i == 0) {
                xmlAttrPtr na = make_cached_attr_raw_locked(d, elem, ns_attr_name(ns), ns->href ? (const char *)ns->href : "");
                *res = na ? wrap((xmlNodePtr)na, d) : nullptr;
                return true;
            }
            return false;
        }
        LONG ns_i = i - cache_prop_count;
        xmlNsPtr ns = elem->nsDef; while (ns && ns_i > 0) { ns = ns->next; ns_i--; }
        if (ns && ns_i == 0) {
            xmlAttrPtr na = make_cached_attr_raw_locked(d, elem, ns_attr_name(ns), ns->href ? (const char *)ns->href : "");
            *res = na ? wrap((xmlNodePtr)na, d) : nullptr;
            return true;
        }
        return false;
    }
    HRESULT WINAPI get_item(LONG i, IXMLDOMNode **out) override
    {
        if (!out) return E_INVALIDARG;
        IXMLDOMNode *nil = nullptr;
        if (!tt_probe_poke_copy(out, &nil, sizeof(nil))) return E_POINTER;
        if (i < 0) return S_FALSE;
        IXMLDOMNode *res = nullptr;
        bool found = false;
        {
            LOCK;
            found = get_item_locked(i, &res);
        }
        if (found) return msx_poke_com(out, res);
        return tt_probe_poke_copy(out, &nil, sizeof(nil)) ? S_FALSE : E_POINTER;
    }
    HRESULT WINAPI get_length(LONG *n) override
    {
        if (!n) return E_INVALIDARG;
        LONG total = 0;
        {
            LOCK;
            Document *d = cur_doc();
            uint64_t gen = d ? d->dom_gen : 0;
            if (gen && cache_doc == d && cache_gen == gen && cache_total_count >= 0) {
                total = cache_total_count;
            } else {
                LONG pc = 0, nc = 0;
                for (xmlAttrPtr a = elem->properties; a; a = a->next) pc++;
                for (xmlNsPtr ns = elem->nsDef; ns; ns = ns->next) nc++;
                if (gen) {
                    if (cache_doc != d || cache_gen != gen) {
                        cache_doc = d; cache_gen = gen;
                        cache_attr_idx = -1; cache_attr = nullptr;
                    }
                    cache_prop_count = pc;
                    cache_total_count = pc + nc;
                }
                total = pc + nc;
            }
        }
        return tt_probe_poke_copy(n, &total, sizeof(total)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI getQualifiedItem(BSTR name, BSTR uri, IXMLDOMNode **out) override
    {
        if (!out || !name) return E_INVALIDARG;   /* a NULL name leaves *out alone */
        std::string n = utf8(name), u = utf8(uri);
        IXMLDOMNode *res = nullptr;
        bool found = false;
        {
            LOCK;
            xmlAttrPtr a = u.empty() ? xmlHasProp(elem, X(n)) : xmlHasNsProp(elem, X(n), X(u));
            if (a) { res = wrap((xmlNodePtr)a, cur_doc()); found = true; }
            else if (u == "http://www.w3.org/2000/xmlns/") {
                for (xmlNsPtr ns = elem->nsDef; ns; ns = ns->next) {
                    const char *bn = (ns->prefix && *ns->prefix) ? (const char *)ns->prefix : "xmlns";
                    if (n == bn) {
                        xmlAttrPtr na = make_cached_attr_raw_locked(cur_doc(), elem, ns_attr_name(ns), ns->href ? (const char *)ns->href : "");
                        res = na ? wrap((xmlNodePtr)na, cur_doc()) : nullptr;
                        found = true;
                        break;
                    }
                }
            }
        }
        if (found) return msx_poke_com(out, res);
        *out = NULL;
        return S_FALSE;
    }
    HRESULT WINAPI removeQualifiedItem(BSTR name, BSTR uri, IXMLDOMNode **out) override
    {
        if (!name) return E_INVALIDARG;
        std::string n, u;
        if (!safe_utf8(name, &n) || !safe_utf8(uri, &u)) return E_INVALIDARG;
        if (out && !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        IXMLDOMNode *res = nullptr;
        bool found = false;
        {
            LOCK;
            Document *d = cur_doc();
            xmlAttrPtr a = u.empty() ? xmlHasProp(elem, X(n)) : xmlHasNsProp(elem, X(n), X(u));
            if (a) {
                if (out) res = wrap((xmlNodePtr)a, d);
                xmlUnlinkNode((xmlNodePtr)a); d->detached.insert((xmlNodePtr)a);
                d->dom_gen++;
                found = true;
            }
        }
        if (found) return out ? msx_poke_com(out, res) : S_OK;
        if (out) {
            IXMLDOMNode *nil = nullptr;
            if (!tt_probe_poke_copy(out, &nil, sizeof(nil))) return E_POINTER;
        }
        return S_FALSE;
    }
    HRESULT WINAPI nextNode(IXMLDOMNode **out) override
    {
        if (!out) return E_INVALIDARG;
        IXMLDOMNode *nil = nullptr;
        if (!tt_probe_poke_copy(out, &nil, sizeof(nil))) return E_POINTER;
        IXMLDOMNode *res = nullptr;
        bool found = false;
        {
            LOCK;
            found = get_item_locked(pos, &res);
            if (found && res) pos++;
        }
        if (found) return msx_poke_com(out, res);
        return tt_probe_poke_copy(out, &nil, sizeof(nil)) ? S_FALSE : E_POINTER;
    }
    HRESULT WINAPI reset() override { LOCK; pos = 0; return S_OK; }
    HRESULT WINAPI get__newEnum(IUnknown **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_INVALIDARG;
        auto *e = new (std::nothrow) NamedMapEnum<AttrMap>(this, nullptr);
        if (!e) return E_OUTOFMEMORY;
        IUnknown *iface = e;
        if (!tt_probe_poke_copy(out, &iface, sizeof(iface))) { e->Release(); return E_INVALIDARG; }
        return S_OK;
    }
};

/* <?xml ...?> processing instruction pseudo-attributes (version, encoding, standalone) */
struct PiAttrMap final : IXMLDOMNamedNodeMap {
    LONG refs = 1;
    xmlNodePtr pi;
    LONG pos = 0;
    NodeUnk *owner_unk;
    NamedMapEnum<PiAttrMap> *qi_enum = nullptr;
    MsxCollDispExTearOff<PiAttrMap> dispex_to{ this };
    MsxSupportErrorInfoTearOff<PiAttrMap> sei_to{ this };
    PiAttrMap(xmlNodePtr p, NodeUnk *ou) : pi(p), owner_unk(ou) { if (owner_unk) owner_unk->AddRef(); }
    __attribute__((always_inline)) NodeDocLock msx_acquire_lock() { return NodeDocLock(owner_unk, nullptr); }
    ~PiAttrMap()
    {
        if (qi_enum) {
            { MiscLock ml; qi_enum->owner = nullptr; qi_enum->outer = nullptr; }
            qi_enum->Release();
        }
        if (owner_unk) owner_unk->Release();
    }
    bool try_addref()
    {
        LONG r = __atomic_load_n(&refs, __ATOMIC_ACQUIRE);
        while (r > 0) {
            if (__atomic_compare_exchange_n(&refs, &r, r + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return true;
        }
        return false;
    }
    Document *cur_doc() const { return owner_unk ? owner_unk->doc : NULL; }
    static std::vector<std::pair<std::string, std::string>> parse_pseudo(xmlNodePtr p)
    {
        std::vector<std::pair<std::string, std::string>> res;
        if (!p || !p->content) return res;
        std::string d((const char *)p->content);
        for (size_t i = 0; i < d.size();) {
            while (i < d.size() && strchr(" \t\r\n", d[i])) i++;
            if (i >= d.size()) break;
            size_t eq = d.find('=', i);
            if (eq == std::string::npos) break;
            std::string name = d.substr(i, eq - i);
            while (!name.empty() && strchr(" \t\r\n", name.back())) name.pop_back();
            if (name.empty()) break;
            size_t q = eq + 1;
            while (q < d.size() && strchr(" \t\r\n", d[q])) q++;
            if (q >= d.size() || (d[q] != '"' && d[q] != '\'')) break;
            size_t end = d.find(d[q], q + 1);
            if (end == std::string::npos) break;
            res.push_back({ std::move(name), d.substr(q + 1, end - (q + 1)) });
            i = end + 1;
        }
        return res;
    }
    IXMLDOMNode *make_attr_locked(const std::string &name, const std::string &val)
    {
        xmlAttrPtr a = make_cached_attr_raw_locked(cur_doc(), pi, name, val);
        return a ? wrap((xmlNodePtr)a, cur_doc()) : NULL;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof *out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_probe_peek_copy(&g, piid, sizeof(GUID))) return E_POINTER;
        if (same(g, IID_IUnknown_) || same(g, IID_IDispatch_) || same(g, IID_NamedNodeMap)) { AddRef(); return qi_poke_out(out, this); }
        if (same(g, IID_IDispatchEx_)) { AddRef(); return qi_poke_out(out, static_cast<IDispatchEx_ *>(&dispex_to)); }
        if (same(g, IID_ISupportErrorInfo_)) { AddRef(); return qi_poke_out(out, static_cast<ISupportErrorInfo_ *>(&sei_to)); }
        if (same(g, IID_IEnumVARIANT_)) {
            NamedMapEnum<PiAttrMap> *e = nullptr;
            {
                LOCK;
                if (!qi_enum) qi_enum = new (std::nothrow) NamedMapEnum<PiAttrMap>(this, static_cast<IUnknown *>(this));
                e = qi_enum;
                if (e) e->grab_ref();
            }
            if (!e) return E_OUTOFMEMORY;
            return qi_poke_out(out, static_cast<IEnumVARIANT_ *>(e));
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override { return make_msx_typeinfo(i, IID_NamedNodeMap, "IXMLDOMNamedNodeMap", t); }
    TT_DISPATCH_BY_NAME(IXMLDOMNamedNodeMap, kDom<IXMLDOMNamedNodeMap>)
    const tt::DispTable *msx_disp_table() const { return &kDom<IXMLDOMNamedNodeMap>; }
    HRESULT WINAPI getNamedItem(BSTR name, IXMLDOMNode **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_INVALIDARG;
        *out = NULL;
        std::string n;
        if (!safe_utf8(name, &n)) return E_INVALIDARG;
        IXMLDOMNode *res = nullptr;
        bool found = false;
        {
            LOCK;
            for (const auto &kv : parse_pseudo(pi)) {
                if (kv.first == n) { res = make_attr_locked(kv.first, kv.second); found = true; break; }
            }
        }
        return found ? msx_poke_com(out, res) : S_FALSE;
    }
    HRESULT WINAPI setNamedItem(IXMLDOMNode *item, IXMLDOMNode **out) override
    {
        if (out) {
            if (!tt_mem_writable(out, sizeof(void *))) return E_INVALIDARG;
            *out = NULL;
        }
        tt::SelfPin<IUnknown> self_pin(this);
        NodeProbe np(item);
        IXMLDOMNode *res = nullptr;
        {
            DocMultiLock lock_(owner_unk, nullptr, np.ptr);
            xmlNodePtr a = unwrap_locked(np.ptr);
            if (!a || a->type != XML_ATTRIBUTE_NODE) return E_INVALIDARG;
            std::string n = qname(a), v = content(a);
            auto items = parse_pseudo(pi);
            bool replaced = false;
            for (auto &kv : items) {
                if (kv.first == n) { kv.second = v; replaced = true; break; }
            }
            if (!replaced) items.push_back({ n, v });
            std::string rebuilt;
            for (const auto &kv : items) {
                if (!rebuilt.empty()) rebuilt += ' ';
                rebuilt += kv.first + "=\"" + kv.second + "\"";
            }
            xmlNodeSetContent(pi, X(rebuilt));
            if (out) res = make_attr_locked(n, v);
        }
        if (out) { HRESULT hr = msx_poke_com(out, res); if (hr < 0) return hr; }
        return S_OK;
    }
    HRESULT WINAPI removeNamedItem(BSTR name, IXMLDOMNode **out) override
    {
        if (out) {
            if (!tt_mem_writable(out, sizeof(void *))) return E_INVALIDARG;
            *out = NULL;
        }
        if (!name) return E_INVALIDARG;
        std::string n;
        if (!safe_utf8(name, &n)) return E_INVALIDARG;
        IXMLDOMNode *res = nullptr;
        {
            LOCK;
            auto items = parse_pseudo(pi);
            std::string rebuilt, removed_val;
            bool found = false;
            for (const auto &kv : items) {
                if (!found && kv.first == n) { found = true; removed_val = kv.second; continue; }
                if (!rebuilt.empty()) rebuilt += ' ';
                rebuilt += kv.first + "=\"" + kv.second + "\"";
            }
            if (!found) return S_FALSE;
            xmlNodeSetContent(pi, X(rebuilt));
            if (out) res = make_attr_locked(n, removed_val);
        }
        if (out) { HRESULT hr = msx_poke_com(out, res); if (hr < 0) return hr; }
        return S_OK;
    }
    HRESULT WINAPI get_item(LONG i, IXMLDOMNode **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_INVALIDARG;
        *out = NULL;
        IXMLDOMNode *res = nullptr;
        {
            LOCK;
            auto items = parse_pseudo(pi);
            if (i < 0 || (size_t)i >= items.size()) return S_FALSE;
            res = make_attr_locked(items[(size_t)i].first, items[(size_t)i].second);
        }
        return msx_poke_com(out, res);
    }
    HRESULT WINAPI get_length(LONG *n) override { if (!n || !tt_mem_writable(n, sizeof(LONG))) return E_INVALIDARG; LOCK; *n = (LONG)parse_pseudo(pi).size(); return S_OK; }
    HRESULT WINAPI getQualifiedItem(BSTR name, BSTR uri, IXMLDOMNode **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *)) || !name) return E_INVALIDARG;
        if (uri) {
            WCHAR ch = 0;
            if (!tt_probe_peek_copy(&ch, uri, sizeof(ch))) return E_INVALIDARG;
            if (ch) { *out = NULL; return S_FALSE; }
        }
        return getNamedItem(name, out);
    }
    HRESULT WINAPI removeQualifiedItem(BSTR, BSTR, IXMLDOMNode **out) override { if (out) { if (!tt_mem_writable(out, sizeof(void *))) return E_INVALIDARG; *out = NULL; } return E_FAIL; }
    HRESULT WINAPI nextNode(IXMLDOMNode **out) override { if (!out || !tt_mem_writable(out, sizeof(void *))) return E_INVALIDARG; LOCK; HRESULT hr = get_item(pos, out); if (hr == S_OK) pos++; return hr; }
    HRESULT WINAPI reset() override { LOCK; pos = 0; return S_OK; }
    HRESULT WINAPI get__newEnum(IUnknown **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_INVALIDARG;
        auto *e = new (std::nothrow) NamedMapEnum<PiAttrMap>(this, nullptr);
        if (!e) return E_OUTOFMEMORY;
        IUnknown *iface = e;
        if (!tt_probe_poke_copy(out, &iface, sizeof(iface))) { e->Release(); return E_INVALIDARG; }
        return S_OK;
    }
};

struct ParseErrorCollection final : IXMLDOMParseErrorCollection_ {
    struct Enum final : IEnumVARIANT_ {
        LONG refs = 1;
        ParseErrorCollection *owner;
        size_t idx;
        pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
        Enum(ParseErrorCollection *o, size_t start = 0) : owner(o), idx(start) { owner->AddRef(); }
        ~Enum() { pthread_mutex_destroy(&mu); owner->Release(); }
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
            *out = NULL;
            const GUID *piid = tt_refiid_ptr(iid);
            if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
            GUID g{}; memcpy(&g, piid, sizeof(GUID));
            if (same(g, IID_IUnknown_) || same(g, IID_IEnumVARIANT_)) { AddRef(); *out = this; return S_OK; }
            return E_NOINTERFACE;
        }
        ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
        ULONG WINAPI TT_NOSP Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
        HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *pCeltFetched) override
        {
            HRESULT pre = enum_var_preflight(celt, rgVar, pCeltFetched);
            if (pre != S_FALSE) return pre;
            size_t start = 0;
            ULONG take = 0;
            {
                tt::ScopedLock lk(mu);
                start = idx;
                size_t avail = idx < owner->items.size() ? owner->items.size() - idx : 0;
                take = (ULONG)((size_t)celt < avail ? (size_t)celt : avail);
                for (ULONG i = 0; i < take; i++) {
                    if (!owner->items[start + i]) { take = i; break; }
                }
                idx = start + take;
            }
            auto rollback_idx = [&]() {
                tt::ScopedLock lk(mu);
                if (idx == start + take) idx = start;
            };
            auto *staged = new (std::nothrow) OwnedVarVec();
            if (!staged || (take && !tt::try_vec_grow(staged->v, take))) {
                delete staged;
                rollback_idx();
                return E_OUTOFMEMORY;
            }
            tt::UnwindUndo staged_u(staged, OwnedVarVec::destroy);
            for (ULONG i = 0; i < take; i++) {
                IDispatch *item = owner->items[start + i];
                item->AddRef();
                VARIANT v;
                tt_VariantInit(&v);
                v.vt = VT_DISPATCH;
                v.pdispVal = item;
                staged->v.push_back(v);
            }
            if (!enum_var_publish(rgVar, celt, pCeltFetched, staged->v.data(), take)) {
                rollback_idx();
                OwnedVarVec::drain(staged);
                staged_u.end();
                delete staged;
                return E_POINTER;
            }
            staged_u.end();
            delete staged;
            return take == celt ? S_OK : S_FALSE;
        }
        HRESULT WINAPI Skip(ULONG celt) override
        {
            tt::ScopedLock lk(mu);
            size_t total = owner->items.size();
            if ((uint64_t)idx + celt > (uint64_t)total) { idx = total; return S_FALSE; }
            idx += celt;
            return S_OK;
        }
        HRESULT WINAPI Reset() override
        {
            tt::ScopedLock lk(mu);
            idx = 0;
            return S_OK;
        }
        HRESULT WINAPI Clone(IEnumVARIANT_ **ppEnum) override
        {
            if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_POINTER;
            *ppEnum = NULL;
            size_t cur = 0;
            {
                tt::ScopedLock lk(mu);
                cur = idx;
            }
            auto *c = new (std::nothrow) Enum(owner, cur);
            if (!c) return E_OUTOFMEMORY;
            *ppEnum = c;
            return S_OK;
        }
    };

    LONG refs = 1;
    std::vector<IDispatch *> items;
    size_t pos = 0;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    ~ParseErrorCollection()
    {
        pthread_mutex_destroy(&mu);
        for (IDispatch *u : items) if (u) u->Release();
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof *out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_probe_peek_copy(&g, piid, sizeof(GUID))) return E_POINTER;
        if (same(g, IID_IUnknown_) || same(g, IID_IDispatch_) || same(g, IID_ParseErrorCollection_)) {
            AddRef(); return qi_poke_out(out, this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER;
        *n = 1;
        return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override
    {
        return make_msx_typeinfo(i, IID_ParseErrorCollection_, "IXMLDOMParseErrorCollection", t);
    }
    TT_DISPATCH_BY_NAME(IXMLDOMParseErrorCollection_, kDom<IXMLDOMParseErrorCollection_>)
    HRESULT WINAPI get_item(LONG idx, IUnknown **error) override
    {
        if (!error || !tt_mem_writable(error, sizeof(void *))) return E_POINTER;
        *error = NULL;
        if (idx < 0 || (size_t)idx >= items.size()) return S_FALSE;
        items[(size_t)idx]->AddRef();
        *error = items[(size_t)idx];
        return S_OK;
    }
    HRESULT WINAPI get_length(LONG *length) override
    {
        if (!length || !tt_mem_writable(length, sizeof(LONG))) return E_POINTER;
        *length = (LONG)items.size();
        return S_OK;
    }
    HRESULT WINAPI get_next(IUnknown **error) override
    {
        if (!error || !tt_mem_writable(error, sizeof(void *))) return E_POINTER;
        *error = NULL;
        IUnknown *u = nullptr;
        {
            tt::ScopedLock lk(mu);
            if (pos < items.size()) u = items[pos++];
        }
        if (!u) return S_FALSE;
        u->AddRef();
        *error = u;
        return S_OK;
    }
    HRESULT WINAPI reset() override
    {
        tt::ScopedLock lk(mu);
        pos = 0;
        return S_OK;
    }
    HRESULT WINAPI get__newEnum(IUnknown **ppunk) override
    {
        if (!ppunk || !tt_mem_writable(ppunk, sizeof(void *))) return E_POINTER;
        *ppunk = NULL;
        auto *e = new (std::nothrow) Enum(this);
        if (!e) return E_OUTOFMEMORY;
        *ppunk = e;
        return S_OK;
    }
};

struct ParseError final : IXMLDOMParseError2 {
    LONG refs = 1, code, line, pos; std::string reason, src, url;
    std::vector<std::pair<LONG, std::string>> all_errs;
    bool allow_v2 = true;
    MsxDispExTearOff<ParseError> dispex_to{ this };
    ParseError(LONG c, LONG l, LONG p, const std::string &r, const std::string &s, const std::string &u,
               std::vector<std::pair<LONG, std::string>> errs = {}, bool v2 = true)
        : code(c), line(l), pos(p), reason(r), src(s), url(u), all_errs(std::move(errs)), allow_v2(v2) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof *out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_probe_peek_copy(&g, piid, sizeof(GUID))) return E_POINTER;
        if (same(g, IID_IUnknown_) || same(g, IID_IDispatch_) || same(g, IID_ParseError) ||
            (allow_v2 && same(g, IID_IXMLDOMParseError2))) {
            AddRef(); return qi_poke_out(out, this);
        }
        if (same(g, IID_IDispatchEx_)) { AddRef(); return qi_poke_out(out, static_cast<IDispatchEx_ *>(&dispex_to)); }
        if (HRESULT fhr = tt_com_qi_ftm(this, g, out); fhr != E_NOINTERFACE) return fhr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override { return make_msx_typeinfo(i, IID_ParseError, "IXMLDOMParseError", t); }
    TT_DISPATCH_BY_NAME(IXMLDOMParseError2, kDom<IXMLDOMParseError2>)
    const tt::DispTable *msx_disp_table() const { return &kDom<IXMLDOMParseError2>; }
    HRESULT WINAPI get_errorCode(LONG *v) override { if (!v || !tt_mem_writable(v, sizeof(LONG))) return E_INVALIDARG; *v = code; return code ? S_OK : S_FALSE; }
    HRESULT WINAPI get_url(BSTR *v) override { return str_out(v, bstr8n(url)); }
    HRESULT WINAPI get_reason(BSTR *v) override { if (!v || !tt_mem_writable(v, sizeof(BSTR))) return E_INVALIDARG; if (!code) { *v = NULL; return S_FALSE; } return str_out(v, bstr8n(reason)); }
    HRESULT WINAPI get_srcText(BSTR *v) override { if (!v || !tt_mem_writable(v, sizeof(BSTR))) return E_INVALIDARG; if (!code) { *v = NULL; return S_FALSE; } return str_out(v, bstr8n(src)); }
    HRESULT WINAPI get_line(LONG *v) override { if (!v || !tt_mem_writable(v, sizeof(LONG))) return E_INVALIDARG; *v = line; return S_OK; }
    HRESULT WINAPI get_linepos(LONG *v) override { if (!v || !tt_mem_writable(v, sizeof(LONG))) return E_INVALIDARG; *v = pos; return S_OK; }
    HRESULT WINAPI get_filepos(LONG *v) override { if (!v || !tt_mem_writable(v, sizeof(LONG))) return E_INVALIDARG; *v = 0; return S_OK; }
    /* IXMLDOMParseError2 */
    HRESULT WINAPI get_errorXPath(BSTR *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(BSTR))) return E_INVALIDARG;
        *v = bstr8n("");
        return S_OK;
    }
    HRESULT WINAPI get_allErrors(IUnknown **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_INVALIDARG;
        if (all_errs.size() > 1) {
            auto *col = new (std::nothrow) ParseErrorCollection();
            if (!col) return E_OUTOFMEMORY;
            for (const auto &kv : all_errs) {
                auto *pe = new (std::nothrow) ParseError(kv.first, line, pos, kv.second, src, url);
                if (!pe) { col->Release(); return E_OUTOFMEMORY; }
                col->items.push_back(pe);
            }
            *out = col;
            return S_OK;
        }
        return tt_p2_web_create_parse_error_collection(code ? this : nullptr, IID_ParseErrorCollection_, (void **)out);
    }
    HRESULT WINAPI errorParameters(LONG index, BSTR *param) override
    {
        if (!param || !tt_mem_writable(param, sizeof(BSTR))) return E_INVALIDARG;
        *param = NULL;
        (void)index;
        return E_INVALIDARG;
    }
    HRESULT WINAPI get_errorParametersCount(LONG *count) override
    {
        if (!count || !tt_mem_writable(count, sizeof(LONG))) return E_INVALIDARG;
        *count = 0;
        return S_OK;
    }
};

/* --- Static NamedNodeMap + Entity / Notation / DocumentType + IXTLRuntime --- */
struct StaticNamedNodeMap final : IXMLDOMNamedNodeMap {
    LONG refs = 1;
    HRESULT remove_hr = E_INVALIDARG;
    std::vector<std::pair<std::string, IXMLDOMNode *>> items;
    LONG pos = 0;
    NamedMapEnum<StaticNamedNodeMap> *qi_enum = nullptr;
    MsxSupportErrorInfoTearOff<StaticNamedNodeMap> sei_to{ this };
    __attribute__((always_inline)) MiscLock msx_acquire_lock() { return MiscLock(); }
    ~StaticNamedNodeMap()
    {
        if (qi_enum) {
            { LOCK; qi_enum->owner = nullptr; qi_enum->outer = nullptr; }
            qi_enum->Release();
        }
        for (auto &kv : items) if (kv.second) kv.second->Release();
    }
    bool try_addref()
    {
        LONG r = __atomic_load_n(&refs, __ATOMIC_ACQUIRE);
        while (r > 0) {
            if (__atomic_compare_exchange_n(&refs, &r, r + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return true;
        }
        return false;
    }
    void push(const std::string &name, IXMLDOMNode *n) { if (n) items.push_back({ name, n }); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof *out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_probe_peek_copy(&g, piid, sizeof(GUID))) return E_POINTER;
        if (same(g, IID_IUnknown_) || same(g, IID_IDispatch_) || same(g, IID_NamedNodeMap)) { AddRef(); return qi_poke_out(out, this); }
        if (same(g, IID_ISupportErrorInfo_)) { AddRef(); return qi_poke_out(out, static_cast<ISupportErrorInfo_ *>(&sei_to)); }
        if (same(g, IID_IEnumVARIANT_)) {
            NamedMapEnum<StaticNamedNodeMap> *e = nullptr;
            {
                LOCK;
                if (!qi_enum) qi_enum = new (std::nothrow) NamedMapEnum<StaticNamedNodeMap>(this, static_cast<IUnknown *>(this));
                e = qi_enum;
                if (e) e->grab_ref();
            }
            if (!e) return E_OUTOFMEMORY;
            return qi_poke_out(out, static_cast<IEnumVARIANT_ *>(e));
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override { return make_msx_typeinfo(i, IID_NamedNodeMap, "IXMLDOMNamedNodeMap", t); }
    TT_DISPATCH_BY_NAME(IXMLDOMNamedNodeMap, kDom<IXMLDOMNamedNodeMap>)
    const tt::DispTable *msx_disp_table() const { return &kDom<IXMLDOMNamedNodeMap>; }
    HRESULT WINAPI getNamedItem(BSTR name, IXMLDOMNode **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_INVALIDARG;
        *out = NULL;
        std::string n;
        if (!safe_utf8(name, &n)) return E_INVALIDARG;
        for (auto &kv : items) {
            if (kv.first == n) { kv.second->AddRef(); *out = kv.second; return S_OK; }
        }
        return S_FALSE;
    }
    HRESULT WINAPI setNamedItem(IXMLDOMNode *, IXMLDOMNode **out) override { if (out) { if (!tt_mem_writable(out, sizeof(void *))) return E_POINTER; *out = NULL; } return E_FAIL; }
    HRESULT WINAPI removeNamedItem(BSTR, IXMLDOMNode **out) override { if (out) { if (!tt_mem_writable(out, sizeof(void *))) return E_POINTER; *out = NULL; } return remove_hr; }
    HRESULT WINAPI get_item(LONG i, IXMLDOMNode **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_INVALIDARG;
        if (i < 0 || i >= (LONG)items.size()) { *out = NULL; return S_FALSE; }
        items[(size_t)i].second->AddRef(); *out = items[(size_t)i].second; return S_OK;
    }
    HRESULT WINAPI get_length(LONG *n) override { if (!n || !tt_mem_writable(n, sizeof(LONG))) return E_INVALIDARG; *n = (LONG)items.size(); return S_OK; }
    HRESULT WINAPI getQualifiedItem(BSTR name, BSTR, IXMLDOMNode **out) override { return getNamedItem(name, out); }
    HRESULT WINAPI removeQualifiedItem(BSTR, BSTR, IXMLDOMNode **out) override { if (out) { if (!tt_mem_writable(out, sizeof(void *))) return E_POINTER; *out = NULL; } return E_FAIL; }
    HRESULT WINAPI nextNode(IXMLDOMNode **out) override { HRESULT hr = get_item(pos, out); if (hr == S_OK) pos++; return hr; }
    HRESULT WINAPI reset() override { pos = 0; return S_OK; }
    HRESULT WINAPI get__newEnum(IUnknown **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_INVALIDARG;
        auto *e = new (std::nothrow) NamedMapEnum<StaticNamedNodeMap>(this, nullptr);
        if (!e) return E_OUTOFMEMORY;
        IUnknown *iface = e;
        if (!tt_probe_poke_copy(out, &iface, sizeof(iface))) { e->Release(); return E_INVALIDARG; }
        return S_OK;
    }
};

static void collect_dtd_items_locked(xmlDtdPtr dtd, Document *d, std::vector<IXMLDOMNode *> &out);
template <class I>
struct DetachedDtdItemBase : I {
    LONG refs = 1;
    Document *owner_doc;
    DOMNodeType node_type;
    std::string name_, type_str_, pub_id_, sys_id_, text_;
    int sib_idx = -1;
    DetachedDtdItemBase(Document *d, DOMNodeType ty, std::string n, std::string ts, std::string pub, std::string sys, std::string txt)
        : owner_doc(d), node_type(ty), name_(std::move(n)), type_str_(std::move(ts)),
          pub_id_(std::move(pub)), sys_id_(std::move(sys)), text_(std::move(txt))
    { if (owner_doc) owner_doc->AddRef(); }
    ~DetachedDtdItemBase() { if (owner_doc) owner_doc->Release(); }
    __attribute__((always_inline)) NodeDocLock msx_acquire_lock() { return NodeDocLock(owner_doc); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override { return make_msx_typeinfo(i, IID_Node, "IXMLDOMNode", t); }
    TT_DISPATCH_BY_NAME(I, kDom<I>)
    HRESULT WINAPI get_nodeName(BSTR *o) override { return str_out(o, bstr8n(name_)); }
    HRESULT WINAPI get_nodeValue(VARIANT *v) override { if (!v || !tt_mem_writable(v, sizeof(VARIANT))) return E_INVALIDARG; tt_VariantInit(v); v->vt = VT_NULL; return S_FALSE; }
    HRESULT WINAPI put_nodeValue(VARIANT) override { return E_FAIL; }
    HRESULT WINAPI get_nodeType(DOMNodeType *t) override { if (!t || !tt_mem_writable(t, sizeof(DOMNodeType))) return E_INVALIDARG; *t = node_type; return S_OK; }
    HRESULT WINAPI get_parentNode(IXMLDOMNode **o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(void *))) return E_INVALIDARG;
        IXMLDOMNode *res = nullptr;
        {
            LOCK;
            xmlDtdPtr dtd = (owner_doc && owner_doc->xdoc) ? xmlGetIntSubset(owner_doc->xdoc) : NULL;
            if (dtd) res = wrap((xmlNodePtr)dtd, owner_doc);
        }
        return msx_poke_com(o, res, S_FALSE);
    }
    HRESULT WINAPI get_childNodes(IXMLDOMNodeList **o) override { if (!o || !tt_mem_writable(o, sizeof(void *))) return E_INVALIDARG; LOCK; *o = static_list({}, owner_doc); return S_OK; }
    HRESULT WINAPI get_firstChild(IXMLDOMNode **o) override { if (!o || !tt_mem_writable(o, sizeof(void *))) return E_INVALIDARG; *o = NULL; return S_FALSE; }
    HRESULT WINAPI get_lastChild(IXMLDOMNode **o) override { if (!o || !tt_mem_writable(o, sizeof(void *))) return E_INVALIDARG; *o = NULL; return S_FALSE; }
    HRESULT sibling_at(int idx, IXMLDOMNode **o)
    {
        if (!o || !tt_mem_writable(o, sizeof(void *))) return E_INVALIDARG;
        *o = NULL;
        if (idx < 0 || !owner_doc) return S_FALSE;
        std::vector<IXMLDOMNode *> items;
        {
            LOCK;
            xmlDtdPtr dtd = owner_doc->xdoc ? xmlGetIntSubset(owner_doc->xdoc) : NULL;
            if (dtd) collect_dtd_items_locked(dtd, owner_doc, items);
        }
        HRESULT hr = S_FALSE;
        for (size_t i = 0; i < items.size(); i++) {
            if ((int)i == idx) { *o = items[i]; hr = S_OK; }
            else items[i]->Release();
        }
        return hr;
    }
    HRESULT WINAPI get_previousSibling(IXMLDOMNode **o) override { return sib_idx > 0 ? sibling_at(sib_idx - 1, o) : sibling_at(-1, o); }
    HRESULT WINAPI get_nextSibling(IXMLDOMNode **o) override { return sib_idx >= 0 ? sibling_at(sib_idx + 1, o) : sibling_at(-1, o); }
    virtual std::string extra_ndata() const { return ""; }
    HRESULT WINAPI get_attributes(IXMLDOMNamedNodeMap **o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(void *))) return E_INVALIDARG;
        *o = NULL;
        LOCK;
        auto *map = new (std::nothrow) StaticNamedNodeMap();
        if (!map) return E_OUTOFMEMORY;
        map->remove_hr = E_FAIL;
        auto add_attr = [&](const std::string &k, const std::string &v) {
            if (v.empty() || !owner_doc || !owner_doc->xdoc) return;
            xmlAttrPtr a2 = xmlNewDocProp(owner_doc->xdoc, X(k), X(v));
            if (a2) { owner_doc->detached.insert((xmlNodePtr)a2); map->push(k, wrap((xmlNodePtr)a2, owner_doc)); }
        };
        add_attr("PUBLIC", pub_id_);
        add_attr("SYSTEM", sys_id_);
        add_attr("NDATA", extra_ndata());
        *o = map;
        return S_OK;
    }
    HRESULT WINAPI insertBefore(IXMLDOMNode *, VARIANT, IXMLDOMNode **o) override { if (o) { if (!tt_mem_writable(o, sizeof(void *))) return E_POINTER; *o = NULL; } return E_FAIL; }
    HRESULT WINAPI replaceChild(IXMLDOMNode *, IXMLDOMNode *, IXMLDOMNode **o) override { if (o) { if (!tt_mem_writable(o, sizeof(void *))) return E_POINTER; *o = NULL; } return E_FAIL; }
    HRESULT WINAPI removeChild(IXMLDOMNode *, IXMLDOMNode **o) override { if (o) { if (!tt_mem_writable(o, sizeof(void *))) return E_POINTER; *o = NULL; } return E_FAIL; }
    HRESULT WINAPI appendChild(IXMLDOMNode *, IXMLDOMNode **o) override { if (o) { if (!tt_mem_writable(o, sizeof(void *))) return E_POINTER; *o = NULL; } return E_FAIL; }
    HRESULT WINAPI hasChildNodes(VARIANT_BOOL *o) override { if (!o || !tt_mem_writable(o, sizeof(VARIANT_BOOL))) return E_INVALIDARG; *o = VARIANT_FALSE; return S_FALSE; }
    HRESULT WINAPI get_ownerDocument(IXMLDOMDocument **o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(void *))) return E_INVALIDARG;
        return msx_poke_com(o, wrap_doc(owner_doc));
    }
    HRESULT WINAPI cloneNode(VARIANT_BOOL, IXMLDOMNode **o) override { if (o) { if (!tt_mem_writable(o, sizeof(void *))) return E_POINTER; *o = NULL; } return E_FAIL; }
    HRESULT WINAPI get_nodeTypeString(BSTR *o) override { return str_out(o, bstr8n(type_str_)); }
    HRESULT WINAPI get_text(BSTR *o) override { return str_out(o, bstr8n(text_)); }
    HRESULT WINAPI put_text(BSTR) override { return E_FAIL; }
    HRESULT WINAPI get_specified(VARIANT_BOOL *o) override { if (!o || !tt_mem_writable(o, sizeof(VARIANT_BOOL))) return E_INVALIDARG; *o = VARIANT_TRUE; return S_OK; }
    HRESULT WINAPI get_definition(IXMLDOMNode **o) override { if (!o || !tt_mem_writable(o, sizeof(void *))) return E_INVALIDARG; *o = NULL; return S_FALSE; }
    HRESULT WINAPI get_nodeTypedValue(VARIANT *v) override { return get_nodeValue(v); }
    HRESULT WINAPI put_nodeTypedValue(VARIANT) override { return E_FAIL; }
    HRESULT WINAPI get_dataType(VARIANT *v) override { if (!v || !tt_mem_writable(v, sizeof(VARIANT))) return E_INVALIDARG; tt_VariantInit(v); v->vt = VT_NULL; return S_FALSE; }
    HRESULT WINAPI put_dataType(BSTR) override { return E_FAIL; }
    HRESULT WINAPI TT_NOSP get_xml(BSTR *o) override { return str_out(o, bstr8n("")); }
    HRESULT WINAPI transformNode(IXMLDOMNode *, BSTR *o) override { if (o) { if (!tt_mem_writable(o, sizeof(BSTR))) return E_POINTER; *o = NULL; } return E_FAIL; }
    HRESULT WINAPI selectNodes(BSTR, IXMLDOMNodeList **o) override { if (!o || !tt_mem_writable(o, sizeof(void *))) return E_INVALIDARG; LOCK; *o = static_list({}, owner_doc, true); return S_OK; }
    HRESULT WINAPI selectSingleNode(BSTR, IXMLDOMNode **o) override { if (!o || !tt_mem_writable(o, sizeof(void *))) return E_INVALIDARG; *o = NULL; return S_FALSE; }
    HRESULT WINAPI get_parsed(VARIANT_BOOL *o) override { if (!o || !tt_mem_writable(o, sizeof(VARIANT_BOOL))) return E_INVALIDARG; *o = VARIANT_TRUE; return S_OK; }
    HRESULT WINAPI TT_NOSP get_namespaceURI(BSTR *o) override { return str_out(o, bstr8n("")); }
    HRESULT WINAPI TT_NOSP get_prefix(BSTR *o) override { return str_out(o, bstr8n("")); }
    HRESULT WINAPI get_baseName(BSTR *o) override { return str_out(o, bstr8n(name_)); }
    HRESULT WINAPI transformNodeToObject(IXMLDOMNode *, VARIANT) override { return E_FAIL; }
    HRESULT out_opt_var(const std::string &s, VARIANT *v)
    {
        if (!v || !tt_mem_writable(v, sizeof(VARIANT))) return E_INVALIDARG;
        tt_VariantInit(v);
        if (s.empty()) { v->vt = VT_NULL; return S_FALSE; }
        v->vt = VT_BSTR; v->bstrVal = bstr8n(s);
        return S_OK;
    }
};

struct EntityNode final : DetachedDtdItemBase<IXMLDOMEntity> {
    std::string notation_name_;
    EntityNode(Document *d, std::string n, std::string pub, std::string sys, std::string notn, std::string txt)
        : DetachedDtdItemBase<IXMLDOMEntity>(d, 6, std::move(n), "entity", std::move(pub), std::move(sys), std::move(txt)),
          notation_name_(std::move(notn)) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof *out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_probe_peek_copy(&g, piid, sizeof(GUID))) return E_POINTER;
        if (same(g, IID_IUnknown_) || same(g, IID_IDispatch_) || same(g, IID_Node) || same(g, IID_IXMLDOMEntity)) {
            AddRef(); return qi_poke_out(out, this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI TT_NOSP Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    std::string extra_ndata() const override { return notation_name_; }
    HRESULT WINAPI get_xml(BSTR *o) override
    {
        std::string s = "<!ENTITY " + name_;
        if (!pub_id_.empty()) s += " PUBLIC \"" + pub_id_ + "\" \"" + sys_id_ + "\"";
        else if (!sys_id_.empty()) s += " SYSTEM \"" + sys_id_ + "\"";
        else s += " \"" + text_ + "\"";
        if (!notation_name_.empty()) s += " NDATA " + notation_name_;
        s += ">";
        return str_out(o, bstr8n(s));
    }
    HRESULT WINAPI get_publicId(VARIANT *v) override { return out_opt_var(pub_id_, v); }
    HRESULT WINAPI get_systemId(VARIANT *v) override { return out_opt_var(sys_id_, v); }
    HRESULT WINAPI get_notationName(BSTR *o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(BSTR))) return E_INVALIDARG;
        if (notation_name_.empty()) { *o = NULL; return S_FALSE; }
        *o = bstr8n(notation_name_);
        return S_OK;
    }
};

struct NotationNode final : DetachedDtdItemBase<IXMLDOMNotation> {
    NotationNode(Document *d, std::string n, std::string pub, std::string sys)
        : DetachedDtdItemBase<IXMLDOMNotation>(d, 12, std::move(n), "notation", std::move(pub), std::move(sys), "") {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof *out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_probe_peek_copy(&g, piid, sizeof(GUID))) return E_POINTER;
        if (same(g, IID_IUnknown_) || same(g, IID_IDispatch_) || same(g, IID_Node) || same(g, IID_IXMLDOMNotation)) {
            AddRef(); return qi_poke_out(out, this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI TT_NOSP Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI get_xml(BSTR *o) override
    {
        std::string s = "<!NOTATION " + name_;
        if (!pub_id_.empty()) {
            s += " PUBLIC \"" + pub_id_ + "\"";
            if (!sys_id_.empty()) s += " \"" + sys_id_ + "\"";
        } else if (!sys_id_.empty()) {
            s += " SYSTEM \"" + sys_id_ + "\"";
        }
        s += ">";
        return str_out(o, bstr8n(s));
    }
    HRESULT WINAPI get_publicId(VARIANT *v) override { return out_opt_var(pub_id_, v); }
    HRESULT WINAPI get_systemId(VARIANT *v) override { return out_opt_var(sys_id_, v); }
};

static void collect_dtd_items_locked(xmlDtdPtr dtd, Document *d, std::vector<IXMLDOMNode *> &out)
{
    if (!dtd) return;
    std::unordered_map<std::string, xmlNotationPtr> nots;
    std::unordered_map<std::string, xmlEntityPtr> ents;
    if (dtd->notations) {
        xmlHashScan((xmlHashTablePtr)dtd->notations, [](void *payload, void *data, const xmlChar *) {
            auto *m = (std::unordered_map<std::string, xmlNotationPtr> *)data;
            xmlNotationPtr nt = (xmlNotationPtr)payload;
            if (nt && nt->name) (*m)[(const char *)nt->name] = nt;
        }, &nots);
    }
    if (dtd->entities) {
        xmlHashScan((xmlHashTablePtr)dtd->entities, [](void *payload, void *data, const xmlChar *) {
            auto *m = (std::unordered_map<std::string, xmlEntityPtr> *)data;
            xmlEntityPtr e = (xmlEntityPtr)payload;
            if (e && e->name) (*m)[(const char *)e->name] = e;
        }, &ents);
    }
    auto push_not = [&](xmlNotationPtr nt) {
        auto *nn = new (std::nothrow) NotationNode(d, (const char *)nt->name,
            nt->PublicID ? (const char *)nt->PublicID : "", nt->SystemID ? (const char *)nt->SystemID : "");
        if (nn) { nn->sib_idx = (int)out.size(); out.push_back(nn); }
    };
    auto push_ent = [&](xmlEntityPtr e) {
        std::string notn = (e->etype == XML_EXTERNAL_GENERAL_UNPARSED_ENTITY && e->content) ? (const char *)e->content : "";
        std::string txt = (e->etype != XML_EXTERNAL_GENERAL_UNPARSED_ENTITY && e->content) ? (const char *)e->content : "";
        auto *en = new (std::nothrow) EntityNode(d, (const char *)e->name,
            e->ExternalID ? (const char *)e->ExternalID : "", e->SystemID ? (const char *)e->SystemID : "", notn, txt);
        if (en) { en->sib_idx = (int)out.size(); out.push_back(en); }
    };
    if (d && !d->dtd_order.empty()) {
        for (const auto &ord : d->dtd_order) {
            if (ord.first) {
                auto it = nots.find(ord.second);
                if (it != nots.end()) { push_not(it->second); nots.erase(it); }
            } else {
                auto it = ents.find(ord.second);
                if (it != ents.end()) { push_ent(it->second); ents.erase(it); }
            }
        }
    }
    for (const auto &kv : nots) push_not(kv.second);
    for (const auto &kv : ents) push_ent(kv.second);
}

struct DocType : NodeImpl<IXMLDOMDocumentType> {
    using NodeImpl::NodeImpl;
    bool supports(const GUID &i) override { return same(i, IID_DocumentType); }
    HRESULT WINAPI get_name(BSTR *out) override { return get_nodeName(out); }
    HRESULT WINAPI removeChild(IXMLDOMNode *, IXMLDOMNode **out) override { if (out) *out = NULL; return E_FAIL; }
    HRESULT WINAPI hasChildNodes(VARIANT_BOOL *out) override
    {
        if (!out) return E_INVALIDARG;
        std::vector<IXMLDOMNode *> items;
        { LOCK; collect_dtd_items_locked((xmlDtdPtr)node, cur_doc(), items); }
        bool any = !items.empty();
        for (auto *n : items) n->Release();
        VARIANT_BOOL v = any ? VARIANT_TRUE : VARIANT_FALSE;
        if (!tt_probe_poke_copy(out, &v, sizeof(v))) return E_POINTER;
        return any ? S_OK : S_FALSE;
    }
    HRESULT WINAPI get_firstChild(IXMLDOMNode **out) override
    {
        if (!out) return E_INVALIDARG;
        IXMLDOMNode *nil = nullptr;
        if (!tt_probe_poke_copy(out, &nil, sizeof(nil))) return E_POINTER;
        std::vector<IXMLDOMNode *> items;
        { LOCK; collect_dtd_items_locked((xmlDtdPtr)node, cur_doc(), items); }
        if (items.empty()) return S_FALSE;
        for (size_t i = 1; i < items.size(); i++) items[i]->Release();
        return msx_poke_com(out, items[0]);
    }
    HRESULT WINAPI get_lastChild(IXMLDOMNode **out) override
    {
        if (!out) return E_INVALIDARG;
        IXMLDOMNode *nil = nullptr;
        if (!tt_probe_poke_copy(out, &nil, sizeof(nil))) return E_POINTER;
        std::vector<IXMLDOMNode *> items;
        { LOCK; collect_dtd_items_locked((xmlDtdPtr)node, cur_doc(), items); }
        if (items.empty()) return S_FALSE;
        for (size_t i = 0; i + 1 < items.size(); i++) items[i]->Release();
        return msx_poke_com(out, items.back());
    }
    HRESULT WINAPI get_childNodes(IXMLDOMNodeList **out) override
    {
        if (!out) return E_INVALIDARG;
        IXMLDOMNodeList *nil = nullptr;
        if (!tt_probe_poke_copy(out, &nil, sizeof(nil))) return E_POINTER;
        std::vector<IXMLDOMNode *> items;
        Document *d = nullptr;
        { LOCK; d = cur_doc(); collect_dtd_items_locked((xmlDtdPtr)node, d, items); }
        constexpr size_t nl_probe = sizeof(NodeList) + ((sizeof(NodeUnk *) > 512u ? sizeof(NodeUnk *) : 512u) + 16u * sizeof(void *));
        auto *l = tt::try_alloc_probe(nl_probe) ? new (std::nothrow) NodeList(d, false) : nullptr;
        if (!l) { for (auto *n : items) n->Release(); return E_OUTOFMEMORY; }
        l->raw_items = std::move(items);
        return msx_poke_com(out, l);
    }
    HRESULT WINAPI get_entities(IXMLDOMNamedNodeMap **out) override
    {
        if (!out) return E_INVALIDARG;
        IXMLDOMNamedNodeMap *nil = nullptr;
        if (!tt_probe_poke_copy(out, &nil, sizeof(nil))) return E_POINTER;
        auto *map = new (std::nothrow) StaticNamedNodeMap();
        if (!map) return E_OUTOFMEMORY;
        bool oom = false;
        {
            LOCK;
            Document *d = cur_doc();
            xmlDtdPtr dtd = (xmlDtdPtr)node;
            if (dtd && dtd->entities) {
                std::map<std::string, xmlEntityPtr> ents;
                xmlHashScan((xmlHashTablePtr)dtd->entities, [](void *payload, void *data, const xmlChar *) {
                    auto *m = (std::map<std::string, xmlEntityPtr> *)data;
                    xmlEntityPtr e = (xmlEntityPtr)payload;
                    if (e && e->name) (*m)[(const char *)e->name] = e;
                }, &ents);
                auto push_ent = [&](xmlEntityPtr e) -> bool {
                    std::string name((const char *)e->name);
                    std::string pub = e->ExternalID ? (const char *)e->ExternalID : "";
                    std::string sys = e->SystemID ? (const char *)e->SystemID : "";
                    std::string notn = (e->etype == XML_EXTERNAL_GENERAL_UNPARSED_ENTITY && e->content) ? (const char *)e->content : "";
                    std::string txt = (e->etype != XML_EXTERNAL_GENERAL_UNPARSED_ENTITY && e->content) ? (const char *)e->content : "";
                    auto *en = new (std::nothrow) EntityNode(d, name, pub, sys, notn, txt);
                    if (!en) return false;
                    map->push(name, en);
                    return true;
                };
                if (d && !d->dtd_order.empty()) {
                    for (const auto &ord : d->dtd_order) {
                        if (ord.first) continue;
                        auto it = ents.find(ord.second);
                        if (it != ents.end()) {
                            if (!push_ent(it->second)) { oom = true; break; }
                            ents.erase(it);
                        }
                    }
                }
                if (!oom) {
                    for (const auto &kv : ents) {
                        if (!push_ent(kv.second)) { oom = true; break; }
                    }
                }
            }
        }
        if (oom) { map->Release(); return E_OUTOFMEMORY; }
        return msx_poke_com(out, map);
    }
    HRESULT WINAPI get_notations(IXMLDOMNamedNodeMap **out) override
    {
        if (!out) return E_INVALIDARG;
        IXMLDOMNamedNodeMap *nil = nullptr;
        if (!tt_probe_poke_copy(out, &nil, sizeof(nil))) return E_POINTER;
        auto *map = new (std::nothrow) StaticNamedNodeMap();
        if (!map) return E_OUTOFMEMORY;
        bool oom = false;
        {
            LOCK;
            Document *d = cur_doc();
            xmlDtdPtr dtd = (xmlDtdPtr)node;
            if (dtd && dtd->notations) {
                std::map<std::string, xmlNotationPtr> nots;
                xmlHashScan((xmlHashTablePtr)dtd->notations, [](void *payload, void *data, const xmlChar *) {
                    auto *m = (std::map<std::string, xmlNotationPtr> *)data;
                    xmlNotationPtr nt = (xmlNotationPtr)payload;
                    if (nt && nt->name) (*m)[(const char *)nt->name] = nt;
                }, &nots);
                auto push_not = [&](xmlNotationPtr nt) -> bool {
                    std::string name((const char *)nt->name);
                    std::string pub = nt->PublicID ? (const char *)nt->PublicID : "";
                    std::string sys = nt->SystemID ? (const char *)nt->SystemID : "";
                    auto *nn = new (std::nothrow) NotationNode(d, name, pub, sys);
                    if (!nn) return false;
                    map->push(name, nn);
                    return true;
                };
                if (d && !d->dtd_order.empty()) {
                    for (const auto &ord : d->dtd_order) {
                        if (!ord.first) continue;
                        auto it = nots.find(ord.second);
                        if (it != nots.end()) {
                            if (!push_not(it->second)) { oom = true; break; }
                            nots.erase(it);
                        }
                    }
                }
                if (!oom) {
                    for (const auto &kv : nots) {
                        if (!push_not(kv.second)) { oom = true; break; }
                    }
                }
            }
        }
        if (oom) { map->Release(); return E_OUTOFMEMORY; }
        return msx_poke_com(out, map);
    }
};
IXMLDOMNode *create_doctype_node(NodeUnk *u, IUnknown *parent_to) { return new (std::nothrow) DocType(u, parent_to, true); }

/* --- IXTLRuntime tear-off --- */
struct XtlRuntimeTearOff final : IXTLRuntime {
    LONG refs = 1;
    IXMLDOMNode *owner;
    explicit XtlRuntimeTearOff(IXMLDOMNode *o) : owner(o) { owner->AddRef(); }
    ~XtlRuntimeTearOff() { owner->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof *out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_probe_peek_copy(&g, piid, sizeof(GUID))) return E_POINTER;
        if (same(g, IID_IXTLRuntime)) { AddRef(); return qi_poke_out(out, this); }
        return owner->QueryInterface(g, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return owner->GetTypeInfoCount(n); }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID l, ITypeInfo **t) override { return owner->GetTypeInfo(i, l, t); }
    HRESULT WINAPI GetIDsOfNames(const GUID &g, WCHAR **n, UINT c, LCID l, DISPID *d) override { return owner->GetIDsOfNames(g, n, c, l, d); }
    HRESULT WINAPI Invoke(DISPID id, const GUID &g, LCID l, WORD f, DISPPARAMS *p, VARIANT *r, EXCEPINFO *e, UINT *a) override { return owner->Invoke(id, g, l, f, p, r, e, a); }
    HRESULT WINAPI get_nodeName(BSTR *a) override { return owner->get_nodeName(a); }
    HRESULT WINAPI get_nodeValue(VARIANT *a) override { return owner->get_nodeValue(a); }
    HRESULT WINAPI put_nodeValue(VARIANT a) override { return owner->put_nodeValue(a); }
    HRESULT WINAPI get_nodeType(DOMNodeType *a) override { return owner->get_nodeType(a); }
    HRESULT WINAPI get_parentNode(IXMLDOMNode **a) override { return owner->get_parentNode(a); }
    HRESULT WINAPI get_childNodes(IXMLDOMNodeList **a) override { return owner->get_childNodes(a); }
    HRESULT WINAPI get_firstChild(IXMLDOMNode **a) override { return owner->get_firstChild(a); }
    HRESULT WINAPI get_lastChild(IXMLDOMNode **a) override { return owner->get_lastChild(a); }
    HRESULT WINAPI get_previousSibling(IXMLDOMNode **a) override { return owner->get_previousSibling(a); }
    HRESULT WINAPI get_nextSibling(IXMLDOMNode **a) override { return owner->get_nextSibling(a); }
    HRESULT WINAPI get_attributes(IXMLDOMNamedNodeMap **a) override { return owner->get_attributes(a); }
    HRESULT WINAPI insertBefore(IXMLDOMNode *a, VARIANT b, IXMLDOMNode **c) override { return owner->insertBefore(a, b, c); }
    HRESULT WINAPI replaceChild(IXMLDOMNode *a, IXMLDOMNode *b, IXMLDOMNode **c) override { return owner->replaceChild(a, b, c); }
    HRESULT WINAPI removeChild(IXMLDOMNode *a, IXMLDOMNode **b) override { return owner->removeChild(a, b); }
    HRESULT WINAPI appendChild(IXMLDOMNode *a, IXMLDOMNode **b) override { return owner->appendChild(a, b); }
    HRESULT WINAPI hasChildNodes(VARIANT_BOOL *a) override { return owner->hasChildNodes(a); }
    HRESULT WINAPI get_ownerDocument(IXMLDOMDocument **a) override { return owner->get_ownerDocument(a); }
    HRESULT WINAPI cloneNode(VARIANT_BOOL a, IXMLDOMNode **b) override { return owner->cloneNode(a, b); }
    HRESULT WINAPI get_nodeTypeString(BSTR *a) override { return owner->get_nodeTypeString(a); }
    HRESULT WINAPI get_text(BSTR *a) override { return owner->get_text(a); }
    HRESULT WINAPI put_text(BSTR a) override { return owner->put_text(a); }
    HRESULT WINAPI get_specified(VARIANT_BOOL *a) override { return owner->get_specified(a); }
    HRESULT WINAPI get_definition(IXMLDOMNode **a) override { return owner->get_definition(a); }
    HRESULT WINAPI get_nodeTypedValue(VARIANT *a) override { return owner->get_nodeTypedValue(a); }
    HRESULT WINAPI put_nodeTypedValue(VARIANT a) override { return owner->put_nodeTypedValue(a); }
    HRESULT WINAPI get_dataType(VARIANT *a) override { return owner->get_dataType(a); }
    HRESULT WINAPI put_dataType(BSTR a) override { return owner->put_dataType(a); }
    HRESULT WINAPI get_xml(BSTR *a) override { return owner->get_xml(a); }
    HRESULT WINAPI transformNode(IXMLDOMNode *a, BSTR *b) override { return owner->transformNode(a, b); }
    HRESULT WINAPI selectNodes(BSTR a, IXMLDOMNodeList **b) override { return owner->selectNodes(a, b); }
    HRESULT WINAPI selectSingleNode(BSTR a, IXMLDOMNode **b) override { return owner->selectSingleNode(a, b); }
    HRESULT WINAPI get_parsed(VARIANT_BOOL *a) override { return owner->get_parsed(a); }
    HRESULT WINAPI get_namespaceURI(BSTR *a) override { return owner->get_namespaceURI(a); }
    HRESULT WINAPI get_prefix(BSTR *a) override { return owner->get_prefix(a); }
    HRESULT WINAPI get_baseName(BSTR *a) override { return owner->get_baseName(a); }
    HRESULT WINAPI transformNodeToObject(IXMLDOMNode *a, VARIANT b) override { return owner->transformNodeToObject(a, b); }

    HRESULT WINAPI uniqueID(IXMLDOMNode *pNode, LONG *pID) override
    {
        if (!pID || !tt_mem_writable(pID, sizeof(LONG))) return E_INVALIDARG;
        NodeProbe np(pNode);
        LONG id = 0;
        {
            DocMultiLock lock_(nullptr, nullptr, np.ptr);
            xmlNodePtr x = unwrap_locked(np.ptr);
            if (!x) return E_INVALIDARG;
            id = (LONG)((uintptr_t)x ^ ((uintptr_t)x >> 16));
            if (id == 0) id = 1;
        }
        if (!tt_probe_poke_copy(pID, &id, sizeof(id))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI depth(IXMLDOMNode *pNode, LONG *pDepth) override
    {
        if (!pDepth || !tt_mem_writable(pDepth, sizeof(LONG))) return E_INVALIDARG;
        NodeProbe np(pNode);
        DocMultiLock lock_(nullptr, nullptr, np.ptr);
        xmlNodePtr x = unwrap_locked(np.ptr);
        if (!x) return E_INVALIDARG;
        LONG d = 0;
        for (xmlNodePtr p = x->parent; p; p = p->parent) d++;
        *pDepth = d;
        return S_OK;
    }
    HRESULT WINAPI childNumber(IXMLDOMNode *pNode, LONG *pNumber) override
    {
        if (!pNumber || !tt_mem_writable(pNumber, sizeof(LONG))) return E_INVALIDARG;
        NodeProbe np(pNode);
        DocMultiLock lock_(nullptr, nullptr, np.ptr);
        xmlNodePtr x = unwrap_locked(np.ptr);
        if (!x) return E_INVALIDARG;
        LONG n = 1;
        for (xmlNodePtr s = x->prev; s; s = s->prev) {
            if (s->type == x->type && ((s->name && x->name && !strcmp((const char *)s->name, (const char *)x->name)) || (!s->name && !x->name)))
                n++;
        }
        *pNumber = n;
        return S_OK;
    }
    HRESULT WINAPI ancestorChildNumber(BSTR bstr, IXMLDOMNode *pNode, LONG *pNumber) override
    {
        if (!pNumber || !tt_mem_writable(pNumber, sizeof(LONG))) return E_INVALIDARG;
        std::string target;
        if (!safe_utf8(bstr, &target)) return E_INVALIDARG;
        NodeProbe np(pNode);
        DocMultiLock lock_(nullptr, nullptr, np.ptr);
        xmlNodePtr x = unwrap_locked(np.ptr);
        if (!x) return E_INVALIDARG;
        for (xmlNodePtr cur = x; cur; cur = cur->parent) {
            if (cur->type == XML_ELEMENT_NODE && cur->name && target == (const char *)cur->name) {
                LONG n = 1;
                for (xmlNodePtr s = cur->prev; s; s = s->prev) {
                    if (s->type == XML_ELEMENT_NODE && s->name && target == (const char *)s->name) n++;
                }
                *pNumber = n;
                return S_OK;
            }
        }
        *pNumber = 0;
        return S_FALSE;
    }
    HRESULT WINAPI absoluteChildNumber(IXMLDOMNode *pNode, LONG *pNumber) override
    {
        if (!pNumber || !tt_mem_writable(pNumber, sizeof(LONG))) return E_INVALIDARG;
        NodeProbe np(pNode);
        DocMultiLock lock_(nullptr, nullptr, np.ptr);
        xmlNodePtr x = unwrap_locked(np.ptr);
        if (!x) return E_INVALIDARG;
        LONG n = 1;
        for (xmlNodePtr s = x->prev; s; s = s->prev) n++;
        *pNumber = n;
        return S_OK;
    }
    HRESULT WINAPI formatIndex(LONG lIndex, BSTR bstr, BSTR *pbstr) override
    {
        if (!pbstr || !tt_mem_writable(pbstr, sizeof(BSTR))) return E_INVALIDARG;
        std::string fmt;
        if (!safe_utf8(bstr, &fmt)) return E_INVALIDARG;
        std::string out;
        if (fmt == "A" && lIndex >= 1 && lIndex <= 26) out.push_back((char)('A' + lIndex - 1));
        else if (fmt == "a" && lIndex >= 1 && lIndex <= 26) out.push_back((char)('a' + lIndex - 1));
        else if ((fmt == "I" || fmt == "i") && lIndex >= 1 && lIndex <= 3999) {
            static const int vals[] = { 1000,900,500,400,100,90,50,40,10,9,5,4,1 };
            static const char *syms[] = { "M","CM","D","CD","C","XC","L","XL","X","IX","V","IV","I" };
            int v = (int)lIndex;
            for (int k = 0; k < 13; k++) while (v >= vals[k]) { out += syms[k]; v -= vals[k]; }
            if (fmt == "i") for (char &c : out) c = (char)tolower((unsigned char)c);
        } else {
            out = std::to_string((long long)lIndex);
        }
        *pbstr = bstr8n(out);
        return S_OK;
    }
    HRESULT WINAPI formatNumber(double dblNumber, BSTR bstr, BSTR *pbstr) override
    {
        if (!pbstr || !tt_mem_writable(pbstr, sizeof(BSTR))) return E_INVALIDARG;
        std::string fmt;
        if (!safe_utf8(bstr, &fmt)) return E_INVALIDARG;
        int prec = 0;
        size_t dot = fmt.find('.');
        if (dot != std::string::npos) {
            for (size_t i = dot + 1; i < fmt.size(); i++) if (fmt[i] == '0' || fmt[i] == '#') prec++;
        }
        char buf[64];
        if (dot != std::string::npos) c_snprintf(buf, sizeof buf, "%.*f", prec, dblNumber);
        else c_snprintf(buf, sizeof buf, "%.15g", dblNumber);
        *pbstr = bstr8n(buf);
        return S_OK;
    }
    HRESULT WINAPI formatDate(VARIANT var1, BSTR bstr, VARIANT, BSTR *pbstr) override
    {
        if (!pbstr || !tt_mem_writable(pbstr, sizeof(BSTR))) return E_INVALIDARG;
        (void)bstr;
        *pbstr = bstr8n(variant_string(var1));
        return S_OK;
    }
    HRESULT WINAPI formatTime(VARIANT var1, BSTR bstr, VARIANT, BSTR *pbstr) override
    {
        if (!pbstr || !tt_mem_writable(pbstr, sizeof(BSTR))) return E_INVALIDARG;
        (void)bstr;
        *pbstr = bstr8n(variant_string(var1));
        return S_OK;
    }
};
IXTLRuntime *create_xtl_runtime(IXMLDOMNode *owner) { return new (std::nothrow) XtlRuntimeTearOff(owner); }
struct Implementation final : IXMLDOMImplementation {
    LONG refs = 1;
    MsxDispExTearOff<Implementation> dispex_to{ this };
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof *out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_probe_peek_copy(&g, piid, sizeof(GUID))) return E_POINTER;
        if (same(g, IID_IUnknown_) || same(g, IID_IDispatch_) || same(g, IID_Implementation)) { AddRef(); return qi_poke_out(out, this); }
        if (same(g, IID_IDispatchEx_)) { AddRef(); return qi_poke_out(out, static_cast<IDispatchEx_ *>(&dispex_to)); }
        if (HRESULT fhr = tt_com_qi_ftm(this, g, out); fhr != E_NOINTERFACE) return fhr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override { return make_msx_typeinfo(i, IID_Implementation, "IXMLDOMImplementation", t); }
    TT_DISPATCH_BY_NAME(IXMLDOMImplementation, kDom<IXMLDOMImplementation>)
    const tt::DispTable *msx_disp_table() const { return &kDom<IXMLDOMImplementation>; }
    HRESULT WINAPI hasFeature(BSTR f, BSTR v, VARIANT_BOOL *out) override
    {
        if (!f || !out || !tt_mem_writable(out, sizeof(VARIANT_BOOL))) return E_INVALIDARG;
        std::string a = utf8(f), b = utf8(v);
        for (auto &c : a) c = (char)tolower((unsigned char)c);
        bool ver_ok = (v == NULL) || b == "1.0";
        bool yes = (a == "dom" || a == "xml" || a == "ms-dom") && ver_ok;
        *out = yes ? VARIANT_TRUE : VARIANT_FALSE;
        return S_OK;
    }
};

/* ---- NodeImpl members that need the full set of classes ---- */
template <class I> HRESULT WINAPI NodeImpl<I>::get_childNodes(IXMLDOMNodeList **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    IXMLDOMNodeList *nl = nullptr;
    {
        LOCK;
        constexpr size_t nl_probe = sizeof(NodeList) + 512u + 32u * sizeof(void *);
        nl = tt::try_alloc_probe(nl_probe) ? new (std::nothrow) NodeList(cur_doc(), node, unk) : nullptr;
    }
    if (!nl) return E_OUTOFMEMORY;
    if (!tt_probe_poke_copy(out, &nl, sizeof(nl))) { nl->Release(); return E_INVALIDARG; }
    return S_OK;
}
template <class I> HRESULT WINAPI NodeImpl<I>::get_attributes(IXMLDOMNamedNodeMap **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    IXMLDOMNamedNodeMap *m = nullptr;
    bool none = false;
    {
        LOCK;
        if (node->type == XML_ELEMENT_NODE) {
            m = new (std::nothrow) AttrMap(node, unk);
        } else if (is_xml_pi(node)) {
            m = new (std::nothrow) PiAttrMap(node, unk);
        } else if (node->type == XML_DTD_NODE) {
            auto *sm = new (std::nothrow) StaticNamedNodeMap();
            if (sm) {
                xmlDtdPtr dtd = (xmlDtdPtr)node;
                Document *d = cur_doc();
                for (xmlNodePtr c = dtd->children; c; c = c->next) {
                    if (c->type == XML_ATTRIBUTE_DECL) {
                        xmlAttributePtr ad = (xmlAttributePtr)c;
                        if (ad->elem && dtd->name && !xmlStrcmp(ad->elem, dtd->name) && ad->name && ad->defaultValue) {
                            xmlAttrPtr na = xmlNewDocProp(d->xdoc, ad->name, ad->defaultValue);
                            if (na) {
                                d->detached.insert((xmlNodePtr)na);
                                sm->push((const char *)ad->name, wrap((xmlNodePtr)na, d));
                            }
                        }
                    }
                }
                m = sm;
            }
        } else {
            none = true;
        }
    }
    if (none) {
        IXMLDOMNamedNodeMap *z = nullptr;
        return tt_probe_poke_copy(out, &z, sizeof(z)) ? S_FALSE : E_INVALIDARG;
    }
    if (!m) return E_OUTOFMEMORY;
    if (!tt_probe_poke_copy(out, &m, sizeof(m))) { m->Release(); return E_INVALIDARG; }
    return S_OK;
}
template <class I> HRESULT WINAPI NodeImpl<I>::get_ownerDocument(IXMLDOMDocument **out)
{
    if (!out) return E_INVALIDARG;
    IXMLDOMDocument *res = nullptr;
    bool is_doc = false;
    {
        LOCK;
        if (node->type == XML_DOCUMENT_NODE) is_doc = true;
        else res = wrap_doc(cur_doc());
    }
    if (is_doc) return msx_poke_com(out, (IXMLDOMDocument *)nullptr, S_FALSE);
    return msx_poke_com(out, res);
}
template <class I> HRESULT NodeImpl<I>::insert_locked(IXMLDOMNode *child_probed, xmlNodePtr before)
{
    xmlNodePtr c = unwrap_locked(child_probed);
    if (!c) return E_INVALIDARG;
    if (node->type == XML_ATTRIBUTE_NODE) {
        if (c->type != XML_TEXT_NODE && c->type != XML_ENTITY_REF_NODE && c->type != XML_DOCUMENT_FRAG_NODE) return E_FAIL;
    } else if (node->type == XML_DOCUMENT_NODE) {
        if (c->type != XML_ELEMENT_NODE && c->type != XML_PI_NODE && c->type != XML_COMMENT_NODE &&
            c->type != XML_DTD_NODE && c->type != XML_DOCUMENT_FRAG_NODE)
            return E_FAIL;
    } else if (node->type != XML_ELEMENT_NODE && node->type != XML_DOCUMENT_FRAG_NODE) {
        return E_FAIL;
    }
    if (c->type == XML_ATTRIBUTE_NODE || c->type == XML_DOCUMENT_NODE) return E_FAIL;
    for (xmlNodePtr p = node; p; p = p->parent) if (p == c) return E_FAIL;   /* no cycles */
    if (node->type == XML_DOCUMENT_NODE && c->type == XML_ELEMENT_NODE && xmlDocGetRootElement((xmlDocPtr)node) && c->parent != node) return E_FAIL;
    if (c == before) return S_OK;   /* inserting a node before itself is a no-op; avoids self-cycle */
    Document *d = cur_doc();
    Document *src_doc = unwrap_doc_locked(child_probed);
    std::vector<Document *> old_docs;
    if (c->type == XML_DOCUMENT_FRAG_NODE) {
        /* a fragment inserts its children; the empty fragment stays with its document */
        while (xmlNodePtr k = c->children) {
            if (src_doc) src_doc->erase_detached(k);
            untrack_detached(k);
            xmlUnlinkNode(k);
            if (k->doc != node->doc) xmlDOMWrapAdoptNode(NULL, k->doc, k, node->doc, node, 0);
            link_before(node, k, before);
            if (k->_private && k->type != XML_DOCUMENT_NODE) ((NodeUnk *)k->_private)->in_tree = true;
            if (src_doc != d) rebind_subtree(k, d, old_docs);
        }
    } else {
        if (src_doc) src_doc->erase_detached(c);
        untrack_detached(c);
        xmlUnlinkNode(c);
        if (c->doc != node->doc) xmlDOMWrapAdoptNode(NULL, c->doc, c, node->doc, node, 0);
        link_before(node, c, before);
        if (c->_private && c->type != XML_DOCUMENT_NODE) ((NodeUnk *)c->_private)->in_tree = true;
        if (src_doc != d) rebind_subtree(c, d, old_docs);
    }
    if (d) { d->dom_gen++; d->dirty = true; }
    if (src_doc && src_doc != d) { src_doc->dom_gen++; src_doc->dirty = true; }
    for (Document *od : old_docs) od->Release();
    return S_OK;
}

static bool is_xml_blank_text(const xmlChar *s)
{
    if (!s) return true;
    for (; *s; s++) if (*s != ' ' && *s != '\t' && *s != '\r' && *s != '\n') return false;
    return true;
}

static void strip_blank_text_rec(xmlNodePtr root_parent, bool root_preserve, std::unordered_set<xmlNodePtr> &ws_after,
                                 std::unordered_set<xmlNodePtr> &ws_only_elems,
                                 std::unordered_set<xmlNodePtr> &ws_indent_elems)
{
    struct Frame { xmlNodePtr parent; bool in_preserve; };
    std::vector<Frame> stk;
    stk.push_back({ root_parent, root_preserve });
    while (!stk.empty()) {
        Frame f = stk.back();
        stk.pop_back();
        bool stripped_any = false;
        bool had_non_blank_child = false;
        bool stripped_with_newline = false;
        for (xmlNodePtr c = f.parent->children; c; ) {
            xmlNodePtr next = c->next;
            if (c->type == XML_ELEMENT_NODE) {
                had_non_blank_child = true;
                int sp = xmlNodeGetSpacePreserve(c);
                bool child_pres = (sp == 1) ? true : (sp == 0 ? false : f.in_preserve);
                stk.push_back({ c, child_pres });
            } else if (!f.in_preserve && c->type == XML_TEXT_NODE && is_xml_blank_text(c->content)) {
                stripped_any = true;
                if (c->content && (strchr((const char *)c->content, '\n') || strchr((const char *)c->content, '\r')))
                    stripped_with_newline = true;
                if (c->prev && c->next &&
                    (c->prev->type == XML_ELEMENT_NODE || c->prev->type == XML_CDATA_SECTION_NODE || c->prev->type == XML_TEXT_NODE) &&
                    (c->next->type == XML_ELEMENT_NODE || c->next->type == XML_CDATA_SECTION_NODE || c->next->type == XML_TEXT_NODE))
                    ws_after.insert(c->prev);
                xmlUnlinkNode(c);
                xmlFreeNode(c);
            } else {
                had_non_blank_child = true;
            }
            c = next;
        }
        if (f.parent->type == XML_ELEMENT_NODE && stripped_any) {
            if (!had_non_blank_child) ws_only_elems.insert(f.parent);
            else if (stripped_with_newline) ws_indent_elems.insert(f.parent);
        }
    }
}

static void collect_dom_text(xmlNodePtr root, bool root_preserve, const std::unordered_set<xmlNodePtr> *ws_after,
                             std::string &out, bool &lead_locked, bool &trail_locked)
{
    struct Frame { xmlNodePtr node; xmlNodePtr next_child; bool preserve; int depth; size_t before_out; };
    auto make_frame = [&](xmlNodePtr n, bool pres, int depth) -> Frame {
        if (n->type == XML_ELEMENT_NODE) {
            int sp = xmlNodeGetSpacePreserve(n);
            if (sp == 1) pres = true;
            else if (sp == 0) pres = false;
        }
        return { n, n->children, pres, depth, out.size() };
    };
    std::vector<Frame> stk;
    stk.push_back(make_frame(root, root_preserve, 0));
    while (!stk.empty()) {
        Frame &f = stk.back();
        if (!f.next_child) {
            xmlNodePtr done = f.node;
            size_t before = f.before_out;
            int d = f.depth;
            stk.pop_back();
            if (d > 0 && done->type == XML_ELEMENT_NODE && done->next && ws_after && ws_after->count(done) && out.size() > before) {
                out += ' ';
                trail_locked = false;
            }
            continue;
        }
        xmlNodePtr c = f.next_child;
        f.next_child = c->next;
        if (c->type == XML_CDATA_SECTION_NODE) {
            if (out.empty()) lead_locked = true;
            const char *cs = c->content ? (const char *)c->content : "";
            if (*cs) {
                out += cs;
                trail_locked = true;
            }
            if (c->next && ws_after && ws_after->count(c)) {
                out += ' ';
                trail_locked = false;
            }
        } else if (c->type == XML_TEXT_NODE) {
            const char *s = c->content ? (const char *)c->content : "";
            if (!f.preserve && is_xml_blank_text(c->content)) {
                if ((c->prev && c->next && c->prev->type == XML_ELEMENT_NODE && c->next->type == XML_ELEMENT_NODE) ||
                    (f.depth > 0 && !out.empty() && out.back() != ' ')) {
                    out += ' ';
                    trail_locked = false;
                }
            } else if (*s) {
                out += s;
                trail_locked = false;
            }
        } else if (c->type == XML_ELEMENT_NODE) {
            bool p = f.preserve;
            int d = f.depth + 1;
            stk.push_back(make_frame(c, p, d));
        } else if (c->type == XML_ENTITY_REF_NODE) {
            if (xmlChar *ec = xmlNodeGetContent(c)) {
                if (*ec) { out += (const char *)ec; trail_locked = false; }
                xmlFree(ec);
            }
        }
    }
}

template <class I> HRESULT WINAPI NodeImpl<I>::get_text(BSTR *out)
{
    if (!out || !tt_mem_writable(out, sizeof(BSTR))) return E_INVALIDARG;
    std::string s;
    {
        LOCK;
        Document *d = cur_doc();
        if (node->type == XML_ELEMENT_NODE || node->type == XML_DOCUMENT_NODE || node->type == XML_DOCUMENT_FRAG_NODE) {
            bool pres = d && d->preserve_ws;
            if (node->type == XML_ELEMENT_NODE) {
                int sp = xmlNodeGetSpacePreserve(node);
                if (sp == 1) pres = true;
                else if (sp == 0) pres = false;
            }
            bool lead_locked = false, trail_locked = false;
            collect_dom_text(node, pres, d ? &d->ws_after : nullptr, s, lead_locked, trail_locked);
            if (!pres) {
                size_t a = lead_locked ? 0 : s.find_first_not_of(" \t\r\n");
                if (a == std::string::npos) {
                    s.clear();
                } else {
                    size_t b = trail_locked ? (s.size() ? s.size() - 1 : 0) : s.find_last_not_of(" \t\r\n");
                    s = (b == std::string::npos || b < a) ? "" : s.substr(a, b - a + 1);
                }
            }
        } else {
            s = content(node);
            /* a text node's text is trimmed too unless whitespace is preserved (an attribute's value is kept as is) */
            if (node->type == XML_TEXT_NODE && !(node->parent && node->parent->type == XML_ATTRIBUTE_NODE)) {
                int sp = node->parent && node->parent->type == XML_ELEMENT_NODE ? xmlNodeGetSpacePreserve(node->parent) : -1;
                if (!(sp == 1 || (sp == -1 && d && d->preserve_ws))) {
                    size_t a = s.find_first_not_of(" \t\r\n");
                    s = a == std::string::npos ? "" : s.substr(a, s.find_last_not_of(" \t\r\n") - a + 1);
                }
            }
        }
    }
    *out = bstr8n(s);
    return S_OK;
}
/* typed values: dt:dt="bin.base64" etc. (urn:schemas-microsoft-com:datatypes) */
/* ISO 8601 text of the types date, dateTime, time (and their .tz forms) -> a VARIANT date.
 * shortcut: the .tz offset is checked, not applied (the stated wall time is kept); apply it if a program needs UTC. */
static bool xml_date_value(const std::string &s, const std::string &dt, double *out)
{
    size_t i = 0;
    auto num = [&](int digits, int *v) {
        if (s.size() - i < (size_t)digits) return false;
        int r = 0;
        for (int k = 0; k < digits; k++) { char c = s[i + k]; if (c < '0' || c > '9') return false; r = r * 10 + (c - '0'); }
        i += (size_t)digits; *v = r; return true;
    };
    auto lit = [&](char c) { if (i < s.size() && s[i] == c) { i++; return true; } return false; };
    bool want_date = !strncasecmp(dt.c_str(), "date", 4), want_time = strncasecmp(dt.c_str(), "date", 4) || !strncasecmp(dt.c_str(), "dateTime", 8);
    int y = 1899, mo = 12, d = 30, h = 0, mi = 0, sec = 0;
    double frac = 0;
    if (want_date) {
        if (!num(4, &y) || !lit('-') || !num(2, &mo) || !lit('-') || !num(2, &d)) return false;
        if (want_time && !lit('T')) want_time = false;   /* a dateTime may be only a date */
    }
    if (want_time) {
        if (!num(2, &h) || !lit(':') || !num(2, &mi)) return false;
        if (lit(':')) {
            if (!num(2, &sec)) return false;
            if (lit('.')) {
                double scale = 0.1;
                size_t st = i;
                for (; i < s.size() && s[i] >= '0' && s[i] <= '9'; i++, scale /= 10) frac += (s[i] - '0') * scale;
                if (i == st) return false;
            }
        }
    }
    int tz_sec = 0;
    if (dt.size() > 3 && !strcasecmp(dt.c_str() + dt.size() - 3, ".tz") && i < s.size() && !lit('Z')) {
        int th = 0, tm = 0;
        int sign = lit('+') ? 1 : (lit('-') ? -1 : 0);
        if (!sign || !num(2, &th) || !lit(':') || !num(2, &tm) || th > 14 || tm > 59) return false;
        tz_sec = sign * (th * 3600 + tm * 60);
    }
    if (i != s.size() || mo < 1 || mo > 12 || d < 1 || d > tt_days_in_month(y, mo) || h > 23 || mi > 59 || sec > 59) return false;
    (void)frac;
    int64_t day_i = tt_days_from_civil(y, mo, d) - tt_days_from_civil(1899, 12, 30);
    int64_t total_sec = (int64_t)h * 3600 + (int64_t)mi * 60 + sec + tz_sec;
    while (total_sec < 0) { total_sec += 86400; day_i -= 1; }
    while (total_sec >= 86400) { total_sec -= 86400; day_i += 1; }
    double t = (double)total_sec / 86400.0;
    *out = day_i >= 0 ? (double)day_i + t : (double)day_i - t;   /* VT_DATE: fraction in [0, 1) counts away from 0 */
    return true;
}
template <class I> HRESULT WINAPI NodeImpl<I>::get_nodeTypedValue(VARIANT *v)
{
    if (!v) return E_INVALIDARG;
    std::string dt, s;
    bool no_val = false;
    bool trim_ws = false;
    {
        LOCK;
        if (node->type == XML_DOCUMENT_NODE || node->type == XML_DOCUMENT_FRAG_NODE ||
            node->type == XML_DTD_NODE || node->type == XML_ENTITY_REF_NODE ||
            node->type == XML_ENTITY_DECL || node->type == XML_NOTATION_NODE) {
            no_val = true;
        } else {
            dt = datatype();
            s = content(node);
            Document *d = cur_doc();
            trim_ws = dt.empty() && (!d || !d->preserve_ws) && node->type == XML_ELEMENT_NODE;
        }
    }
    tt_VariantInit(v);
    if (no_val) { v->vt = VT_NULL; return S_FALSE; }
    if (trim_ws) {
        size_t a = s.find_first_not_of(" \t\r\n"), b = s.find_last_not_of(" \t\r\n");
        s = a == std::string::npos ? "" : s.substr(a, b - a + 1);
    }
    std::string dtl = dt;
    for (char &ch : dtl) ch = (char)tolower((unsigned char)ch);
    if (dtl == "bin.base64" || dtl == "bin.hex") {
        std::vector<unsigned char> bytes;
        if (dtl == "bin.base64") tt_base64_decode(s.data(), s.size(), bytes, TT_B64_IGNORE_BAD);
        else { int hi = -1; for (char c : s) { int d = isdigit((unsigned char)c) ? c - '0' : isxdigit((unsigned char)c) ? (tolower((unsigned char)c) - 'a' + 10) : -1; if (d < 0) continue; if (hi < 0) hi = d; else { bytes.push_back((unsigned char)(hi << 4 | d)); hi = -1; } } }
        SAFEARRAYBOUND b = { (ULONG)bytes.size(), 0 };
        typedef SAFEARRAY *(WINAPI *create_fn)(VARTYPE, UINT, SAFEARRAYBOUND *);
        static void *create_slot_; create_fn const create = (create_fn)tt_cached_builtin(&create_slot_, "oleaut32", "SafeArrayCreate");
        SAFEARRAY *sa = create(VT_UI1, 1, &b);
        if (!sa) return E_OUTOFMEMORY;
        if (!bytes.empty()) memcpy(sa->pvData, bytes.data(), bytes.size());
        v->vt = VT_ARRAY | VT_UI1; v->parray = sa;
        return S_OK;
    }
    if (dtl == "i8" || dtl == "ui8") { v->vt = VT_NULL; return S_OK; }   /* no typed value for these (Windows) */
    if (dtl == "char") {   /* the character's code (Windows) */
        WCHAR *w = tt_u2w(s.c_str(), (int)s.size());
        v->vt = VT_I4; v->lVal = w ? (LONG)w[0] : 0;
        free(w);
        return S_OK;
    }
    if (dtl == "date" || dtl == "datetime" || dtl == "datetime.tz" || dtl == "time" || dtl == "time.tz") {
        double dd = 0;
        if (!xml_date_value(s, dtl, &dd)) return DISP_E_TYPEMISMATCH;
        v->vt = VT_DATE; v->date = dd;
        return S_OK;
    }
    VARIANT str; tt_VariantInit(&str); str.vt = VT_BSTR; str.bstrVal = bstr8n(s);
    /* Note: MSXML dt:dt="number" is returned as VT_BSTR, NOT VT_R8 (Wine msxml3:domdoc.c:7124). */
    VARTYPE to = dtl == "int" || dtl == "i4" ? VT_I4 : dtl == "i1" ? VT_I1 : dtl == "i2" ? VT_I2 :
                 dtl == "ui1" ? VT_UI1 : dtl == "ui2" ? VT_UI2 : dtl == "ui4" ? VT_UI4 : dtl == "boolean" ? VT_BOOL :
                 dtl == "fixed.14.4" ? VT_CY : dtl == "r8" || dtl == "float" ? VT_R8 : dtl == "r4" ? VT_R4 : VT_BSTR;
    if (to == VT_BOOL) { bool b = s == "1" || s == "true"; tt_VariantClear(&str); v->vt = VT_BOOL; v->boolVal = b ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
    if (to == VT_BSTR) { *v = str; return S_OK; }
    HRESULT hr = tt_VariantChangeType(v, &str, 0, to);
    tt_VariantClear(&str);
    return hr;
}
template <class I> HRESULT WINAPI NodeImpl<I>::put_nodeTypedValue(VARIANT v)
{
    tt::SelfPin<IUnknown> self_pin(this);
    std::string dt;
    { LOCK; dt = datatype(); }
    if ((dt == "bin.base64" || dt == "bin.hex") && v.vt == (VT_ARRAY | VT_UI1) && v.parray) {
        tt::TryBuf buf;
        HRESULT hr = read_byte_safearray(v.parray, &buf);
        if (hr < 0) return hr;
        const unsigned char *d = (const unsigned char *)buf.data();
        size_t n = buf.size();
        std::string o;
        if (dt == "bin.base64") o = tt_base64_encode(d, n);
        else { char b[3]; for (size_t i = 0; i < n; i++) { snprintf(b, sizeof b, "%02x", d[i]); o += b; } }
        LOCK;
        set_content_locked(node, X(o), true);
        return S_OK;
    }
    if (dt == "boolean" && v.vt == VT_BOOL) { LOCK; set_content_locked(node, (const xmlChar *)(v.boolVal ? "1" : "0"), true); return S_OK; }
    std::string s = variant_string(v);   /* outside msx_lock */
    LOCK;
    xmlChar *esc = xmlEncodeSpecialChars(node->doc, X(s));
    if (!esc) return E_OUTOFMEMORY;
    set_content_locked(node, esc, true); xmlFree(esc);
    return S_OK;
}

static std::string format_xml_decl_bstr(xmlNodePtr c)
{
    std::string d = content(c);
    auto get_pa = [&](const char *key) -> std::string {
        size_t kl = strlen(key);
        size_t p = d.find(key);
        while (p != std::string::npos) {
            bool left_ok = (p == 0 || isspace((unsigned char)d[p - 1]));
            size_t q = p + kl;
            while (q < d.size() && isspace((unsigned char)d[q])) q++;
            if (left_ok && q < d.size() && d[q] == '=') {
                q++;
                while (q < d.size() && isspace((unsigned char)d[q])) q++;
                if (q < d.size() && (d[q] == '"' || d[q] == '\'')) {
                    char qt = d[q++];
                    size_t e = d.find(qt, q);
                    if (e != std::string::npos) return d.substr(q, e - q);
                }
            }
            p = d.find(key, p + 1);
        }
        return "";
    };
    std::string ver = get_pa("version");
    if (ver.empty()) ver = "1.0";
    std::string enc = get_pa("encoding");
    std::string st = get_pa("standalone");
    std::string res = "<?xml version=\"" + ver + "\"";
    if (!enc.empty() && !strncasecmp(enc.c_str(), "UTF-16", 6)) res += " encoding=\"" + enc + "\"";
    if (!st.empty()) res += " standalone=\"" + st + "\"";
    res += "?>";
    return res;
}
static std::string xml_encode_attr_val(xmlDocPtr xdoc, const std::string &v)
{
    xmlChar *enc = xmlEncodeSpecialChars(xdoc, X(v));
    std::string r = enc ? (const char *)enc : v;
    xmlFree(enc);
    return lf_to_crlf(r);
}

static void msxml_dump_node(Document *doc, xmlNodePtr root, std::string &out,
                            std::unordered_map<std::string, std::string> &ns_scope)
{
    if (!root) return;
    struct Frame {
        xmlNodePtr n;
        std::string tag;
        xmlNodePtr next_child;
        bool indent_here;
        int depth;
        std::vector<std::pair<std::string, std::pair<bool, std::string>>> saved_scope;
    };
    std::vector<Frame> stk;
    auto push_node = [&](xmlNodePtr n, int depth) {
        if (!n) return;
        if (n->type == XML_DTD_NODE) {
            if (doc && !doc->raw_dtd.empty()) { out += doc->raw_dtd; return; }
            out += dump(n);
            return;
        }
        if (n->type != XML_ELEMENT_NODE) {
            out += dump(n);
            return;
        }
        std::string tag = qname(n);
        out += '<';
        out += tag;

        /* Collect explicit nsDef and properties maps */
        std::unordered_map<std::string, std::string> explicit_ns; /* attr_name ("xmlns" or "xmlns:p") -> href */
        std::vector<std::pair<std::string, std::string>> nsdef_list;
        for (xmlNsPtr ns = n->nsDef; ns; ns = ns->next) {
            std::string an = ns_attr_name(ns);
            std::string hv = ns->href ? (const char *)ns->href : "";
            explicit_ns[an] = hv;
            nsdef_list.push_back({ an, hv });
        }
        std::unordered_map<std::string, xmlAttrPtr> prop_map;
        std::vector<xmlAttrPtr> prop_list;
        for (xmlAttrPtr a = n->properties; a; a = a->next) {
            std::string an = qname((xmlNodePtr)a);
            if (an == "xmlns" || !an.compare(0, 6, "xmlns:")) {
                if (explicit_ns.count(an)) continue; /* deduplicate xmlns already in nsDef */
                explicit_ns[an] = content((xmlNodePtr)a);
            }
            prop_map[an] = a;
            prop_list.push_back(a);
        }

        /* Save outer ns_scope bindings we modify */
        std::vector<std::pair<std::string, std::pair<bool, std::string>>> saved_scope;
        auto set_scope = [&](const std::string &pfx, const std::string &href) {
            auto it = ns_scope.find(pfx);
            if (it != ns_scope.end()) saved_scope.push_back({ pfx, { true, it->second } });
            else saved_scope.push_back({ pfx, { false, "" } });
            ns_scope[pfx] = href;
        };

        /* Compute implicit xmlns bindings required by n->ns or attribute namespaces not covered by explicit_ns or ns_scope */
        std::vector<std::pair<std::string, std::string>> implicit_ns;
        auto need_implicit = [&](const std::string &pfx, const std::string &href) {
            if (pfx == "xml" && href == "http://www.w3.org/XML/1998/namespace") return;
            std::string an = pfx.empty() ? "xmlns" : ("xmlns:" + pfx);
            if (explicit_ns.count(an)) return;
            for (const auto &im : implicit_ns) if (im.first == an) return;
            auto it = ns_scope.find(pfx);
            std::string cur = (it != ns_scope.end()) ? it->second : "";
            if (cur != href) {
                implicit_ns.push_back({ an, href });
                set_scope(pfx, href);
            }
        };
        if (n->ns) {
            std::string pfx = (n->ns->prefix && *n->ns->prefix) ? (const char *)n->ns->prefix : "";
            std::string href = n->ns->href ? (const char *)n->ns->href : "";
            need_implicit(pfx, href);
        } else {
            /* Element in no namespace under a non-empty default namespace -> emit xmlns="" */
            auto it = ns_scope.find("");
            if (it != ns_scope.end() && !it->second.empty() && !explicit_ns.count("xmlns")) {
                implicit_ns.push_back({ "xmlns", "" });
                set_scope("", "");
            }
        }
        for (xmlAttrPtr a : prop_list) {
            if (a->ns && a->ns->prefix && *a->ns->prefix && a->ns->href) {
                need_implicit((const char *)a->ns->prefix, (const char *)a->ns->href);
            }
        }

        /* Emit implicit xmlns bindings first */
        for (const auto &im : implicit_ns) {
            out += ' '; out += im.first; out += "=\""; out += xml_encode_attr_val(n->doc, im.second); out += '"';
        }

        /* Emit explicit nsDef + properties in recorded start-tag order (or nsDef then properties) */
        std::unordered_set<std::string> emitted;
        auto emit_ns = [&](const std::string &an, const std::string &hv) {
            if (!emitted.insert(an).second) return;
            out += ' '; out += an; out += "=\""; out += xml_encode_attr_val(n->doc, hv); out += '"';
            std::string pfx = (an == "xmlns") ? "" : an.substr(6);
            set_scope(pfx, hv);
        };
        auto emit_prop = [&](xmlAttrPtr a) {
            std::string an = qname((xmlNodePtr)a);
            if (!emitted.insert(an).second) return;
            std::string av = content((xmlNodePtr)a);
            out += ' '; out += an; out += "=\""; out += xml_encode_attr_val(n->doc, av); out += '"';
            if (an == "xmlns" || !an.compare(0, 6, "xmlns:")) {
                std::string pfx = (an == "xmlns") ? "" : an.substr(6);
                set_scope(pfx, av);
            }
        };

        if (doc) {
            auto oit = doc->attr_order.find(n);
            if (oit != doc->attr_order.end()) {
                for (const std::string &an : oit->second) {
                    auto pit = prop_map.find(an);
                    if (pit != prop_map.end()) { emit_prop(pit->second); continue; }
                    auto nit = explicit_ns.find(an);
                    if (nit != explicit_ns.end()) emit_ns(nit->first, nit->second);
                }
            }
        }
        for (const auto &kv : nsdef_list) emit_ns(kv.first, kv.second);
        for (xmlAttrPtr a : prop_list) emit_prop(a);

        if (!n->children) {
            if (doc && doc->ws_only_elems.count(n)) {
                out += ">\r\n</"; out += tag; out += '>';
            } else if (doc && doc->explicit_open_tags.count(n)) {
                out += "></"; out += tag; out += '>';
            } else {
                out += "/>";
            }
            for (auto it = saved_scope.rbegin(); it != saved_scope.rend(); ++it) {
                if (it->second.first) ns_scope[it->first] = it->second.second;
                else ns_scope.erase(it->first);
            }
            return;
        }
        bool indent_here = doc && doc->ws_indent_elems.count(n) != 0;
        if (indent_here) {
            for (xmlNodePtr c = n->children; c; c = c->next) {
                if (c->type == XML_TEXT_NODE || c->type == XML_CDATA_SECTION_NODE) { indent_here = false; break; }
            }
        }
        out += indent_here ? ">\r\n" : ">";
        stk.push_back({ n, std::move(tag), n->children, indent_here, depth, std::move(saved_scope) });
    };

    push_node(root, 0);
    while (!stk.empty()) {
        Frame &f = stk.back();
        if (f.next_child) {
            xmlNodePtr c = f.next_child;
            f.next_child = c->next;
            bool ind = f.indent_here;
            int child_depth = f.depth + 1;
            if (ind) out.append((size_t)child_depth, '\t');
            size_t prev_sz = stk.size();
            push_node(c, child_depth);
            if (ind && stk.size() == prev_sz) out += "\r\n";
        } else {
            if (f.indent_here) out.append((size_t)f.depth, '\t');
            out += "</"; out += f.tag; out += '>';
            for (auto it = f.saved_scope.rbegin(); it != f.saved_scope.rend(); ++it) {
                if (it->second.first) ns_scope[it->first] = it->second.second;
                else ns_scope.erase(it->first);
            }
            stk.pop_back();
            if (!stk.empty() && stk.back().indent_here) out += "\r\n";
        }
    }
}

/* xml property: MSXML3 writes "\r\n" after top-level nodes (MSXML6 does not) and drops non-UTF-16 encoding from the declaration */
template <class I> HRESULT WINAPI NodeImpl<I>::get_xml(BSTR *out)
{
    if (!out || !tt_mem_writable(out, sizeof(BSTR))) return E_INVALIDARG;
    std::string s;
    {
        LOCK;
        Document *d = cur_doc();
        bool add_nl = !d || d->ver < 6 || !d->preserve_ws;
        if (node->type == XML_DOCUMENT_NODE) {
            for (xmlNodePtr c = d->xdoc->children; c; c = c->next) {
                if (is_xml_decl(c) && c == d->xdoc->children) {
                    s += format_xml_decl_bstr(c);
                    if (add_nl) s += "\r\n";
                    continue;
                }
                std::unordered_map<std::string, std::string> scope;
                msxml_dump_node(d, c, s, scope);
                if (add_nl) s += "\r\n";
            }
        } else if (is_xml_pi(node)) {
            s = format_xml_decl_bstr(node);
        } else if (node->type == XML_ATTRIBUTE_NODE) {
            s = qname(node) + "=\"";
            xmlChar *v = xmlEncodeSpecialChars(node->doc, X(content(node)));
            if (!v) return E_OUTOFMEMORY;
            s += (const char *)v; xmlFree(v); s += "\"";
        } else if (node->type == XML_DOCUMENT_FRAG_NODE) {
            for (xmlNodePtr c = node->children; c; c = c->next) {
                std::unordered_map<std::string, std::string> scope;
                msxml_dump_node(d, c, s, scope);
            }
        } else {
            std::unordered_map<std::string, std::string> scope;
            msxml_dump_node(d, node, s, scope);
        }
    }
    *out = bstr8n(s);
    return S_OK;
}

/* XSLPattern (the default selection language of msxml 2.x/3.0 documents) matches element names by
 * their qualified name, whatever their namespace: "UX" finds <UX xmlns="urn:x"> (WiX Burn's manifest
 * reader relies on it). As XPath, every element name test becomes *[name()='qname'], except a prefix
 * registered in SelectionNamespaces, which selects by namespace as in XPath. */
static void xsl_nodetype_fn(xmlXPathParserContextPtr ctxt, int nargs)
{
    if (nargs != 0) { xmlXPathSetArityError(ctxt); return; }
    xmlNodePtr n = ctxt->context->node;
    double nt = 0;
    if (n) {
        switch (n->type) {
        case XML_ELEMENT_NODE:       nt = 1; break;
        case XML_ATTRIBUTE_NODE:     nt = 2; break;
        case XML_TEXT_NODE:          nt = 3; break;
        case XML_CDATA_SECTION_NODE: nt = 4; break;
        case XML_ENTITY_REF_NODE:    nt = 5; break;
        case XML_ENTITY_NODE:        nt = 6; break;
        case XML_PI_NODE:            nt = 7; break;
        case XML_COMMENT_NODE:       nt = 8; break;
        case XML_DOCUMENT_NODE:      nt = 9; break;
        case XML_DTD_NODE:           nt = 10; break;
        case XML_DOCUMENT_FRAG_NODE: nt = 11; break;
        case XML_NOTATION_NODE:      nt = 12; break;
        default: break;
        }
    }
    valuePush(ctxt, xmlXPathNewFloat(nt));
}

static void xsl_nsdefs_fn(xmlXPathParserContextPtr ctxt, int nargs)
{
    if (nargs != 0) { xmlXPathSetArityError(ctxt); return; }
    xmlNodeSetPtr set = xmlXPathNodeSetCreate(NULL);
    xmlNodePtr cur = ctxt->context ? ctxt->context->node : NULL;
    Document *doc = ctxt->context ? (Document *)ctxt->context->userData : NULL;
    if (cur && cur->type == XML_ELEMENT_NODE && doc) {
        for (xmlNsPtr ns = cur->nsDef; ns; ns = ns->next) {
            xmlAttrPtr a = make_cached_attr_raw_locked(doc, cur, ns_attr_name(ns), ns->href ? (const char *)ns->href : "");
            if (a) xmlXPathNodeSetAdd(set, (xmlNodePtr)a);
        }
    }
    valuePush(ctxt, xmlXPathWrapNodeSet(set));
}

static int win_coll_strcmp(const std::string &a, const std::string &b)
{
    int ci = strcasecmp(a.c_str(), b.c_str());
    if (ci != 0) return ci;
    /* Windows locale collation: lowercase sorts before uppercase when case-insensitively equal */
    size_t n = a.size() < b.size() ? a.size() : b.size();
    for (size_t i = 0; i < n; i++) {
        unsigned char ca = (unsigned char)a[i], cb = (unsigned char)b[i];
        if (ca != cb) {
            bool ua = isupper(ca) != 0, ub = isupper(cb) != 0;
            if (ua != ub) return ua ? 1 : -1;
            return ca < cb ? -1 : 1;
        }
    }
    return a.size() < b.size() ? -1 : (a.size() > b.size() ? 1 : 0);
}

static void xsl_cmp_fn(xmlXPathParserContextPtr ctxt, int nargs)
{
    if (nargs != 5) { xmlXPathSetArityError(ctxt); return; }
    int all_mode = (int)xmlXPathPopNumber(ctxt);
    int ci_mode  = (int)xmlXPathPopNumber(ctxt);
    xmlChar *op_x = xmlXPathPopString(ctxt);
    xmlXPathObjectPtr rhs = valuePop(ctxt);
    xmlXPathObjectPtr lhs = valuePop(ctxt);
    if (!op_x || !rhs || !lhs) {
        xmlFree(op_x);
        if (rhs) xmlXPathFreeObject(rhs);
        if (lhs) xmlXPathFreeObject(lhs);
        valuePush(ctxt, xmlXPathNewBoolean(0));
        return;
    }
    std::string op((const char *)op_x);
    xmlFree(op_x);

    auto collect_vals = [](xmlXPathObjectPtr obj, std::vector<std::string> &out) {
        if (obj->type == XPATH_NODESET) {
            if (obj->nodesetval) {
                for (int i = 0; i < obj->nodesetval->nodeNr; i++) {
                    xmlChar *s = xmlXPathCastNodeToString(obj->nodesetval->nodeTab[i]);
                    out.emplace_back(s ? (const char *)s : "");
                    xmlFree(s);
                }
            }
        } else {
            xmlChar *s = xmlXPathCastToString(obj);
            out.emplace_back(s ? (const char *)s : "");
            xmlFree(s);
        }
    };
    std::vector<std::string> lv, rv;
    collect_vals(lhs, lv);
    collect_vals(rhs, rv);
    xmlXPathFreeObject(lhs);
    xmlXPathFreeObject(rhs);

    auto cmp_pair = [&](const std::string &a, const std::string &b) -> bool {
        int c = 0;
        if (ci_mode) {
            c = strcasecmp(a.c_str(), b.c_str());
        } else {
            char *ea = nullptr, *eb = nullptr;
            double da = (!a.empty()) ? c_strtod(a.c_str(), &ea) : NAN;
            double db = (!b.empty()) ? c_strtod(b.c_str(), &eb) : NAN;
            if (ea && *ea == '\0' && eb && *eb == '\0' && std::isfinite(da) && std::isfinite(db)) {
                c = (da < db) ? -1 : (da > db ? 1 : 0);
            } else {
                c = win_coll_strcmp(a, b);
            }
        }
        if (op == "=")  return c == 0;
        if (op == "!=") return c != 0;
        if (op == "<")  return c < 0;
        if (op == "<=") return c <= 0;
        if (op == ">")  return c > 0;
        if (op == ">=") return c >= 0;
        return false;
    };

    int res = 0;
    if (all_mode) {
        res = 1;
        for (const auto &a : lv) {
            for (const auto &b : rv) {
                if (!cmp_pair(a, b)) { res = 0; break; }
            }
            if (!res) break;
        }
    } else {
        res = 0;
        for (const auto &a : lv) {
            for (const auto &b : rv) {
                if (cmp_pair(a, b)) { res = 1; break; }
            }
            if (res) break;
        }
    }
    valuePush(ctxt, xmlXPathNewBoolean(res));
}

static std::string xsl_pattern_to_xpath(const std::string &e, const std::string &ns, bool *bad = nullptr, int depth = 0);

/* is `prefix` declared in SelectionNamespaces ("xmlns:a='uri' xmlns:b=\"uri\"")? Such a prefix selects by namespace
 * as in XPath and takes precedence over the document's own prefixes (Windows); any other is matched by qname */
static bool xsl_ns_registered(const std::string &ns, const std::string &prefix)
{
    const std::string key = "xmlns:" + prefix + "=";
    for (size_t p = ns.find(key); p != std::string::npos; p = ns.find(key, p + 1))
        if (!p || isspace((unsigned char)ns[p - 1])) return true;
    return false;
}

static bool xsl_try_rewrite_cmp(const std::string &e, size_t lo, size_t hi, const std::vector<size_t> &match,
                                const std::string &ns, std::string &out_xp, bool *bad, int depth)
{
    while (lo < hi && isspace((unsigned char)e[lo])) lo++;
    while (hi > lo && isspace((unsigned char)e[hi - 1])) hi--;
    if (lo >= hi) return false;

    int all_mode = 0;
    if (hi - lo >= 5 && e[lo] == '$' && e[lo + 4] == '$') {
        std::string q = e.substr(lo + 1, 3);
        for (char &ch : q) ch = (char)tolower((unsigned char)ch);
        if (q == "all" || q == "any") {
            all_mode = (q == "all") ? 1 : 0;
            lo += 5;
            while (lo < hi && isspace((unsigned char)e[lo])) lo++;
        }
    }

    /* Find top-level comparison operator ($ieq$/$ine$/$ilt$/$ile$/$igt$/$ige$ or != / <= / >= / < / > / =) */
    size_t op_pos = std::string::npos, op_len = 0;
    std::string op_norm;
    int ci_mode = 0;
    for (size_t i = lo; i < hi; i++) {
        char c = e[i];
        if (c == '\'' || c == '"') {
            size_t q = e.find(c, i + 1);
            if (q == std::string::npos || q >= hi) break;
            i = q; continue;
        }
        if (c == '(' || c == '[') {
            if (match[i] == std::string::npos || match[i] >= hi) return false;
            i = match[i];
            continue;
        }
        if (c == ')' || c == ']') continue;
        if ((c == '|' && i + 1 < hi && e[i + 1] == '|') ||
            (c == '&' && i + 1 < hi && e[i + 1] == '&'))
            return false; /* compound boolean expression: leave to outer translator */
        if (c == '$') {
            size_t j = e.find('$', i + 1);
            if (j != std::string::npos && j < hi && j > i + 1) {
                std::string tok = e.substr(i + 1, j - i - 1);
                for (char &ch : tok) ch = (char)tolower((unsigned char)ch);
                if (tok == "and" || tok == "or") return false;
                const char *mapped = nullptr;
                if (tok == "ieq" || tok == "eq") mapped = "=";
                else if (tok == "ine" || tok == "ne") mapped = "!=";
                else if (tok == "ilt" || tok == "lt") mapped = "<";
                else if (tok == "ile" || tok == "le") mapped = "<=";
                else if (tok == "igt" || tok == "gt") mapped = ">";
                else if (tok == "ige" || tok == "ge") mapped = ">=";
                if (mapped) {
                    if (op_pos != std::string::npos) return false;
                    op_pos = i; op_len = j - i + 1; op_norm = mapped; ci_mode = (tok[0] == 'i');
                    i = j;
                    continue;
                }
            }
        }
        if (c == '!' && i + 1 < hi && e[i + 1] == '=') {
            if (op_pos != std::string::npos) return false;
            op_pos = i; op_len = 2; op_norm = "!="; i++; continue;
        }
        if ((c == '<' || c == '>') && i + 1 < hi && e[i + 1] == '=') {
            if (op_pos != std::string::npos) return false;
            op_pos = i; op_len = 2; op_norm = e.substr(i, 2); i++; continue;
        }
        if (c == '<' || c == '>' || c == '=') {
            if (op_pos != std::string::npos) return false;
            op_pos = i; op_len = 1; op_norm.assign(1, c); continue;
        }
    }
    if (op_pos == std::string::npos) return false;

    size_t la = lo; while (la < op_pos && isspace((unsigned char)e[la])) la++;
    size_t ra = op_pos + op_len; while (ra < hi && isspace((unsigned char)e[ra])) ra++;
    bool lhs_paren = (la < op_pos && e[la] == '(');
    bool rhs_is_str = (ra < hi && (e[ra] == '\'' || e[ra] == '"'));
    bool need_custom = ci_mode || all_mode ||
                       (rhs_is_str && (op_norm == "<" || op_norm == "<=" || op_norm == ">" || op_norm == ">=")) ||
                       (lhs_paren && (op_norm == "=" || op_norm == "!="));
    if (!need_custom) return false;

    bool b1 = false, b2 = false;
    std::string lxp = xsl_pattern_to_xpath(e.substr(lo, op_pos - lo), ns, &b1, depth + 1);
    std::string rxp = xsl_pattern_to_xpath(e.substr(op_pos + op_len, hi - (op_pos + op_len)), ns, &b2, depth + 1);
    if ((b1 || b2) && bad) *bad = true;
    out_xp = "__xsl_cmp(" + lxp + "," + rxp + ",'" + op_norm + "'," + (ci_mode ? "1" : "0") + "," + (all_mode ? "1" : "0") + ")";
    return true;
}

static std::string xsl_pattern_to_xpath(const std::string &e, const std::string &ns, bool *bad, int depth)
{
    (void)depth;
    if (tt_stack_ends(65536)) { if (bad) *bad = true; return ""; }
    /* Precompute matching '('->')' and '['->']' in O(N) to avoid O(N^2) scans on unmatched/nested delimiters */
    std::vector<size_t> match(e.size(), std::string::npos);
    {
        std::vector<size_t> pst, bst;
        for (size_t p = 0; p < e.size(); p++) {
            char ch = e[p];
            if (ch == '\'' || ch == '"') {
                size_t q = e.find(ch, p + 1);
                if (q == std::string::npos) break;
                p = q;
            } else if (ch == '(') {
                pst.push_back(p);
            } else if (ch == ')') {
                if (!pst.empty()) { match[pst.back()] = p; pst.pop_back(); }
            } else if (ch == '[') {
                bst.push_back(p);
            } else if (ch == ']') {
                if (!bst.empty()) { match[bst.back()] = p; bst.pop_back(); }
            }
        }
    }
    size_t no_close_paren_from = std::string::npos;
    size_t cached_rp = std::string::npos;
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
        if (c == '$') {
            size_t j = e.find('$', i + 1);
            if (j != std::string::npos && j > i + 1) {
                std::string op = e.substr(i + 1, j - i - 1);
                for (char &ch : op) ch = (char)tolower((unsigned char)ch);
                if (op == "eq" || op == "ieq") { o += " = "; i = j + 1; prev = '='; continue; }
                if (op == "ne" || op == "ine") { o += " != "; i = j + 1; prev = '='; continue; }
                if (op == "lt" || op == "ilt") { o += " < "; i = j + 1; prev = '<'; continue; }
                if (op == "le" || op == "ile") { o += " <= "; i = j + 1; prev = '<'; continue; }
                if (op == "gt" || op == "igt") { o += " > "; i = j + 1; prev = '>'; continue; }
                if (op == "ge" || op == "ige") { o += " >= "; i = j + 1; prev = '>'; continue; }
                if (op == "and") { o += " and "; i = j + 1; prev = '('; continue; }
                if (op == "or")  { o += " or "; i = j + 1; prev = '('; continue; }
                if (op == "any" || op == "all") { o += " "; i = j + 1; continue; }
                if (op == "not") {
                    i = j + 1;
                    while (i < e.size() && isspace((unsigned char)e[i])) i++;
                    /* Wrap remainder of current operand in not(...) up to lower-precedence boolean op */
                    int dep = 0;
                    size_t start = i, end = i;
                    while (end < e.size()) {
                        char ec = e[end];
                        if (ec == '\'' || ec == '"') {
                            size_t q = e.find(ec, end + 1);
                            end = (q == std::string::npos) ? e.size() : q + 1;
                            continue;
                        }
                        if (ec == '(' || ec == '[') dep++;
                        else if (ec == ')' || ec == ']') { if (dep == 0) break; dep--; }
                        else if (dep == 0 && (ec == '|' || ec == '&')) break;
                        else if (dep == 0 && ec == '$') {
                            size_t nj = e.find('$', end + 1);
                            if (nj != std::string::npos && nj > end + 1) {
                                std::string nop = e.substr(end + 1, nj - end - 1);
                                for (char &ch : nop) ch = (char)tolower((unsigned char)ch);
                                if (nop == "and" || nop == "or") break;
                            }
                        }
                        end++;
                    }
                    bool sub_bad = false;
                    std::string inner = xsl_pattern_to_xpath(e.substr(start, end - start), ns, &sub_bad, depth + 1);
                    if (sub_bad && bad) *bad = true;
                    o += "not(" + inner + ")";
                    i = end; prev = ')';
                    continue;
                }
                if (bad) *bad = true;
                return "";
            }
        }
        if (c == '|' && i + 1 < e.size() && e[i + 1] == '|') {
            o += " or "; i += 2; prev = '('; continue;
        }
        if (c == '&' && i + 1 < e.size() && e[i + 1] == '&') {
            o += " and "; i += 2; prev = '('; continue;
        }
        if (c == '(' && prev == '/') {
            /* XSLPattern parenthesized step like root//(elem)[0] -> root//elem[position()=1] */
            size_t rp = match[i];
            if (rp != std::string::npos) {
                bool sub_bad = false;
                std::string inner = xsl_pattern_to_xpath(e.substr(i + 1, rp - i - 1), ns, &sub_bad, depth + 1);
                if (sub_bad && bad) *bad = true;
                o += inner;
                i = rp + 1; prev = 'a';
                continue;
            }
        }
        if (c == '[') {
            /* Find matching ']' for custom XSLPattern comparison/quantifier rewrite */
            size_t rb_pos = match[i];
            if (rb_pos != std::string::npos) {
                std::string rewritten;
                if (xsl_try_rewrite_cmp(e, i + 1, rb_pos, match, ns, rewritten, bad, depth + 1)) {
                    o += "[" + rewritten + "]";
                    i = rb_pos + 1; prev = ']';
                    continue;
                }
            }
            /* XSLPattern numeric predicate [N] (or [$any$/$all$ N]) is 0-based -> XPath [N+1] */
            size_t k = i + 1;
            while (k < e.size() && isspace((unsigned char)e[k])) k++;
            if (k + 5 <= e.size() && e[k] == '$' && e[k + 4] == '$') {
                std::string q = e.substr(k + 1, 3);
                for (char &ch : q) ch = (char)tolower((unsigned char)ch);
                if (q == "any" || q == "all") {
                    k += 5;
                    while (k < e.size() && isspace((unsigned char)e[k])) k++;
                }
            }
            size_t num_s = k;
            bool has_digit = false;
            while (k < e.size() && isdigit((unsigned char)e[k])) { has_digit = true; k++; }
            if (k < e.size() && e[k] == '.') { k++; while (k < e.size() && isdigit((unsigned char)e[k])) k++; }
            size_t num_e = k;
            while (k < e.size() && isspace((unsigned char)e[k])) k++;
            if (has_digit && k < e.size() && e[k] == ']') {
                double nv = c_strtod(e.substr(num_s, num_e - num_s).c_str(), nullptr);
                double pos = nv + 1.0;
                if (!std::isfinite(pos)) { if (bad) *bad = true; return ""; }
                char nb[128];
                if (pos == floor(pos) && pos >= 0.0 && pos < 1e15) {
                    c_snprintf(nb, sizeof nb, "[position()=%.0f]", pos);
                } else {
                    c_snprintf(nb, sizeof nb, "[position()=%.12f]", pos);
                    char *dot = strchr(nb, '.');
                    if (dot) {
                        char *br = strchr(dot, ']');
                        if (br) {
                            char *t = br - 1;
                            while (t > dot && *t == '0') t--;
                            if (t == dot) t--;
                            t[1] = ']'; t[2] = '\0';
                        }
                    }
                }
                o += nb;
                i = k + 1; prev = ']';
                continue;
            }
        }
        if (isalpha((unsigned char)c) || c == '_') {
            size_t j = i;
            while (j < e.size() && (isalnum((unsigned char)e[j]) || e[j] == '_' || e[j] == '-' || e[j] == '.' || (e[j] == ':' && j + 1 < e.size() && e[j + 1] != ':'))) j++;
            std::string name = e.substr(i, j - i);
            const size_t colon = name.find(':');
            if (colon == name.size() - 1 && j < e.size() && e[j] == '*') {   /* p:* */
                const std::string pre = name.substr(0, colon);
                o += xsl_ns_registered(ns, pre) ? name + "*" : "*[starts-with(name(),'" + name + "')]";
                i = j + 1; prev = 'a';
                continue;
            }
            size_t k = j;
            while (k < e.size() && isspace((unsigned char)e[k])) k++;
            bool func = k < e.size() && e[k] == '(';
            bool axis = k + 1 < e.size() && e[k] == ':' && e[k + 1] == ':';
            bool attr = prev == '@';
            bool op = (name == "and" || name == "or" || name == "div" || name == "mod") && prev && !strchr("/[(@,|", prev);
            if (func && (name == "attribute" || name == "element" || name == "pi" || name == "textnode" ||
                         name == "cdata" || name == "index" || name == "end" || name == "nodeName")) {
                size_t rp = std::string::npos;
                if (cached_rp != std::string::npos && k + 1 <= cached_rp) {
                    rp = cached_rp;
                } else if (k + 1 < no_close_paren_from) {
                    for (size_t s = k + 1; s < e.size(); s++) {
                        if (e[s] == '\'' || e[s] == '"') {
                            size_t q = e.find(e[s], s + 1);
                            if (q == std::string::npos) break;
                            s = q;
                        } else if (e[s] == ')') { rp = s; break; }
                    }
                    if (rp == std::string::npos) no_close_paren_from = k + 1;
                    else cached_rp = rp;
                }
                if (rp != std::string::npos) {
                    size_t a0 = k + 1, a1 = rp;
                    while (a0 < a1 && isspace((unsigned char)e[a0])) a0++;
                    if (name == "index")         { if (a0 == a1) { o += "(position()-1)"; i = rp + 1; prev = ')'; continue; } }
                    else if (name == "end")      { if (a0 == a1) { o += "(position()=last())"; i = rp + 1; prev = ')'; continue; } }
                    else if (name == "nodeName") { if (a0 == a1) { o += "name()"; i = rp + 1; prev = ')'; continue; } }
                    else if (name == "textnode") { if (a0 == a1) { o += "text()"; i = rp + 1; prev = ')'; continue; } }
                    else if (name == "cdata")    { if (a0 == a1) { o += "text()[nodeType()=4]"; i = rp + 1; prev = ')'; continue; } }
                    else { /* attribute / element / pi */
                        while (a1 > a0 && isspace((unsigned char)e[a1 - 1])) a1--;
                        size_t alen = a1 - a0;
                        bool quoted = alen >= 2 && (e[a0] == '\'' || e[a0] == '"') &&
                                      e.find(e[a0], a0 + 1) == a1 - 1;
                        if (alen && !quoted) { if (bad) *bad = true; return ""; }
                        std::string inner = quoted ? e.substr(a0 + 1, alen - 2) : "";
                        if (inner.find('\'') != std::string::npos || inner.find('"') != std::string::npos) {
                            if (bad) *bad = true;
                            return "";
                        }
                        if (name == "attribute") {
                            if (inner.empty() || inner == "*") o += "@*";
                            else if (inner.find(':') != std::string::npos) o += "@*[name()='" + inner + "']";
                            else o += "@" + inner;
                        } else if (name == "element") {
                            o += (inner.empty() || inner == "*") ? "*" : ("*[name()='" + inner + "']");
                        } else {
                            o += (inner.empty() || inner == "*") ? "processing-instruction()" : ("processing-instruction('" + inner + "')");
                        }
                        i = rp + 1; prev = ')'; continue;
                    }
                }
            }
            if (colon != std::string::npos && !func && !axis && xsl_ns_registered(ns, name.substr(0, colon))) o += name;
            else if (attr && colon != std::string::npos) o += "*[name()='" + name + "']";   /* @p:n */
            else if (func || axis || attr || op) o += name;
            else o += "*[name()='" + name + "']";
            i = j; prev = 'a';
            continue;
        }
        if (c == '@') {
            size_t k = i + 1;
            while (k < e.size() && isspace((unsigned char)e[k])) k++;
            if (k < e.size() && e[k] == '*' && prev != '/') {
                o += "(@* | __xsl_nsdefs())";
                i = k + 1; prev = ')';
                continue;
            }
            o += '@';
            i = k; prev = '@';
            continue;
        }
        if (c == '-' && (!prev || strchr("/[(@,|=<>+-", prev))) {
            size_t k = i + 1;
            while (k < e.size() && isspace((unsigned char)e[k])) k++;
            if (k >= e.size() || (!isdigit((unsigned char)e[k]) && e[k] != '.')) {
                if (bad) *bad = true;
                return "";
            }
        }
        if (c == '!' && (i + 1 >= e.size() || e[i + 1] != '=')) {
            /* XSLPattern method syntax: "d ! value()" -> string value of d (omit "! value()") */
            size_t k = i + 1;
            while (k < e.size() && isspace((unsigned char)e[k])) k++;
            if (!e.compare(k, 5, "value")) {
                size_t m = k + 5;
                while (m < e.size() && isspace((unsigned char)e[m])) m++;
                if (m < e.size() && e[m] == '(') {
                    m++;
                    while (m < e.size() && isspace((unsigned char)e[m])) m++;
                    if (m < e.size() && e[m] == ')') {
                        i = m + 1;
                        prev = ')';
                        continue;
                    }
                }
            }
            o += '/';
            prev = '/';
            i++;
            continue;
        }
        o += c;
        if (!isspace((unsigned char)c)) prev = c;
        i++;
    }
    return o;
}

/* XPath with the namespace prefixes from SelectionNamespaces ("xmlns:a='uri' xmlns:b=\"uri\"") */
static void collect_nsdefs_preorder(Document *doc, xmlNodePtr root, std::vector<xmlNodePtr> &out)
{
    if (!root) return;
    std::vector<xmlNodePtr> stack;
    if (!tt::try_vec_grow(stack, 1u)) return;
    stack.push_back(root);
    while (!stack.empty()) {
        xmlNodePtr n = stack.back();
        stack.pop_back();
        if (n->type == XML_ELEMENT_NODE) {
            for (xmlNsPtr ns = n->nsDef; ns; ns = ns->next) {
                xmlAttrPtr a = make_cached_attr_raw_locked(doc, n, ns_attr_name(ns), ns->href ? (const char *)ns->href : "");
                if (a && tt::try_vec_grow(out, out.size() + 1u)) out.push_back((xmlNodePtr)a);
            }
        }
        for (xmlNodePtr c = n->last; c; c = c->prev) {
            if (!tt::try_vec_grow(stack, stack.size() + 1u)) return;
            stack.push_back(c);
        }
    }
}

static std::vector<xmlNodePtr> xpath(Document *doc, xmlNodePtr ctx, const std::string &expr_in, HRESULT *hr)
{
    std::vector<xmlNodePtr> out;
    if (expr_in == ".." && ctx && ctx->type == XML_ATTRIBUTE_NODE && !ctx->parent && doc) {
        auto it = doc->pi_attr_owners.find((xmlAttrPtr)ctx);
        if (it != doc->pi_attr_owners.end() && it->second) {
            *hr = S_OK;
            out.push_back(it->second);
            return out;
        }
    }
    if (doc->sel_lang == "XSLPattern" && expr_in == "//@xmlns:*") {
        *hr = S_OK;
        collect_nsdefs_preorder(doc, (xmlNodePtr)doc->xdoc, out);
        return out;
    }
    if (ctx && ctx->type != XML_DOCUMENT_NODE) {
        xmlNodePtr top = ctx;
        while (top->parent) top = top->parent;
        if (top->type != XML_DOCUMENT_NODE) {
            if (expr_in == "/") { *hr = S_OK; out.push_back(top); return out; }
            if (expr_in == ".." && !ctx->parent) { *hr = S_OK; return out; }
        }
    }
    bool bad_pat = false;
    std::string expr = doc->sel_lang == "XSLPattern" ? xsl_pattern_to_xpath(expr_in, doc->sel_ns, &bad_pat) : expr_in;
    if (bad_pat) { *hr = E_FAIL; return out; }
    xmlXPathContextPtr x = xmlXPathNewContext(doc->xdoc);
    x->node = ctx;
    x->userData = doc;
    if (doc->sel_lang == "XSLPattern") {
        xmlXPathRegisterFunc(x, X("nodeType"), xsl_nodetype_fn);
        xmlXPathRegisterFunc(x, X("__xsl_cmp"), xsl_cmp_fn);
        xmlXPathRegisterFunc(x, X("__xsl_nsdefs"), xsl_nsdefs_fn);
    }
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
    if (!r || r->type != XPATH_NODESET) { *hr = E_FAIL; if (r) xmlXPathFreeObject(r); }   /* "count(//x)": no node-set, an error in MSXML */
    else {
        *hr = S_OK;
        if (r->type == XPATH_NODESET && r->nodesetval)
            for (int i = 0; i < r->nodesetval->nodeNr; i++) {
                xmlNodePtr n = r->nodesetval->nodeTab[i];
                if (n->type == XML_NAMESPACE_DECL) {
                    xmlNsPtr ns = (xmlNsPtr)n;
                    xmlNodePtr owner = ns->next ? (xmlNodePtr)ns->next : ctx;
                    xmlAttrPtr a = make_cached_attr_raw_locked(doc, owner, ns_attr_name(ns), ns->href ? (const char *)ns->href : "");
                    if (a) out.push_back((xmlNodePtr)a);
                } else {
                    out.push_back(n);
                }
            }
        xmlXPathFreeObject(r);
    }
    xmlXPathFreeContext(x);
    return out;
}
HRESULT NodeList::reeval_locked(std::vector<NodeUnk *> &drop)
{
    Document *d = cur_doc();
    if (!d) return E_FAIL;
    xmlNodePtr ctx_n = sel_ctx_unk ? sel_ctx_unk->node : (xmlNodePtr)d->xdoc;
    if (!ctx_n) ctx_n = (xmlNodePtr)d->xdoc;
    std::string saved_lang = d->sel_lang;
    std::string saved_ns = d->sel_ns;
    if (has_sel_lang) d->sel_lang = sel_lang_ovr;
    if (has_sel_ns) d->sel_ns = sel_ns_ovr;
    HRESULT hr = S_OK;
    std::vector<xmlNodePtr> v = sel_expr.empty() ? std::vector<xmlNodePtr>{} : xpath(d, ctx_n, sel_expr, &hr);
    d->sel_lang = std::move(saved_lang);
    d->sel_ns = std::move(saved_ns);
    if (hr < 0) return hr;
    if (!tt::try_vec_grow(drop, drop.size() + item_unks.size()) ||
        !tt::try_deque_push_n_ok(item_unks, v.size()))
        return E_OUTOFMEMORY;
    for (auto *u : item_unks) if (u) drop.push_back(u);
    item_unks.clear();
    for (xmlNodePtr n : v) {
        if (!n) continue;
        if (n->type == XML_DOCUMENT_NODE) item_unks.push_back(nullptr);
        else {
            NodeUnk *u = get_or_create_node_unk(n, d);
            if (u) item_unks.push_back(u);
        }
    }
    pos = 0;
    return S_OK;
}
HRESULT WINAPI NodeList::putref_context(IXMLDOMNode *node)
{
    std::vector<NodeUnk *> drop;
    HRESULT hr;
    if (!node) {
        {
            LOCK;
            if (sel_ctx_unk) { drop.push_back(sel_ctx_unk); sel_ctx_unk = nullptr; }
            has_sel_ctx = false;
            hr = reeval_locked(drop);
        }
        for (NodeUnk *u : drop) u->Release();
        return hr;
    }
    tt::SelfPin<IUnknown> self_pin(this);
    NodeProbe np(node);
    {
        LOCK;
        Document *d = cur_doc();
        xmlNodePtr xn = unwrap_locked(np.ptr);
        if (!xn || unwrap_doc_locked(np.ptr) != d) return E_INVALIDARG;
        if (sel_ctx_unk) { drop.push_back(sel_ctx_unk); sel_ctx_unk = nullptr; }
        has_sel_ctx = true;
        if (xn->type != XML_DOCUMENT_NODE) sel_ctx_unk = get_or_create_node_unk(xn, d);
        hr = reeval_locked(drop);
    }
    for (NodeUnk *u : drop) u->Release();
    return hr;
}
HRESULT WINAPI NodeList::matches(IXMLDOMNode *node, IXMLDOMNode **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_INVALIDARG;
    *out = NULL;
    if (!node) return E_INVALIDARG;
    tt::SelfPin<IUnknown> self_pin(this);
    NodeProbe np(node);
    IXMLDOMNode *res = nullptr;
    bool found = false;
    {
        LOCK;
        xmlNodePtr target = unwrap_locked(np.ptr);
        if (!target) return E_INVALIDARG;
        Document *d = cur_doc();
        if (!d || sel_expr.empty()) return S_FALSE;
        xmlNodePtr ctx_n = sel_ctx_unk ? sel_ctx_unk->node : (xmlNodePtr)d->xdoc;
        if (!ctx_n) ctx_n = (xmlNodePtr)d->xdoc;
        const std::string &eff_lang = has_sel_lang ? sel_lang_ovr : d->sel_lang;
        const std::string &eff_ns = has_sel_ns ? sel_ns_ovr : d->sel_ns;
        bool matched = false;
        if (!match_cache_valid || match_cache_doc != d || match_cache_gen != d->dom_gen ||
            match_cache_ctx != ctx_n || match_cache_expr != sel_expr ||
            match_cache_lang != eff_lang || match_cache_ns != eff_ns) {
            std::string saved_lang = d->sel_lang;
            std::string saved_ns = d->sel_ns;
            if (has_sel_lang) d->sel_lang = sel_lang_ovr;
            if (has_sel_ns) d->sel_ns = sel_ns_ovr;
            HRESULT hr = S_OK;
            std::vector<xmlNodePtr> v = xpath(d, ctx_n, sel_expr, &hr);
            d->sel_lang = std::move(saved_lang);
            d->sel_ns = std::move(saved_ns);
            if (hr < 0) return hr;
            const std::string &cur_lang = has_sel_lang ? sel_lang_ovr : d->sel_lang;
            const std::string &cur_ns = has_sel_ns ? sel_ns_ovr : d->sel_ns;
            match_cache_valid = false;
            match_cache_set.clear();
            bool cache_ok = tt::try_str_reserve(match_cache_expr, sel_expr.size()) &&
                            tt::try_str_reserve(match_cache_lang, cur_lang.size()) &&
                            tt::try_str_reserve(match_cache_ns, cur_ns.size());
            for (xmlNodePtr n : v) {
                if (n == target) matched = true;
                if (cache_ok) {
                    if (tt::try_hash_insert_probe(match_cache_set)) match_cache_set.insert(n);
                    else cache_ok = false;
                }
            }
            if (cache_ok) {
                match_cache_doc = d;
                match_cache_gen = d->dom_gen;
                match_cache_ctx = ctx_n;
                match_cache_expr = sel_expr;
                match_cache_lang = cur_lang;
                match_cache_ns = cur_ns;
                match_cache_valid = true;
            } else {
                match_cache_set.clear();
            }
        } else {
            matched = match_cache_set.count(target) != 0;
        }
        if (matched) {
            res = (target->type == XML_DOCUMENT_NODE) ? (IXMLDOMNode *)wrap_doc(d) : wrap(target, d);
            found = true;
        }
    }
    return found ? msx_poke_com(out, res) : S_FALSE;
}
template <class I> HRESULT WINAPI NodeImpl<I>::selectNodes(BSTR expr, IXMLDOMNodeList **out)
{
    if (!out || !expr) return E_INVALIDARG;
    IXMLDOMNodeList *nil = nullptr;
    if (!tt_probe_poke_copy(out, &nil, sizeof(nil))) return E_POINTER;
    std::string expr_s;
    if (!safe_utf8(expr, &expr_s)) return E_INVALIDARG;
    NodeList *nl = nullptr;
    HRESULT hr = S_OK;
    {
        LOCK;
        Document *d = cur_doc();
        std::vector<xmlNodePtr> v = xpath(d, node, expr_s, &hr);
        if (hr < 0) return hr;
        nl = (NodeList *)static_list(v, d, true);
        if (!nl) return E_OUTOFMEMORY;
        nl->sel_expr = std::move(expr_s);
        nl->has_sel_ctx = true;
        if (node && node->type != XML_DOCUMENT_NODE) nl->sel_ctx_unk = get_or_create_node_unk(node, d);
    }
    return msx_poke_com(out, nl);
}
template <class I> HRESULT WINAPI NodeImpl<I>::selectSingleNode(BSTR expr, IXMLDOMNode **out)
{
    if (!out || !expr) return E_INVALIDARG;
    IXMLDOMNode *nil = nullptr;
    if (!tt_probe_poke_copy(out, &nil, sizeof(nil))) return E_POINTER;
    std::string expr_s;
    if (!safe_utf8(expr, &expr_s)) return E_INVALIDARG;
    IXMLDOMNode *res = nullptr;
    bool found = false;
    HRESULT hr = S_OK;
    {
        LOCK;
        Document *d = cur_doc();
        std::vector<xmlNodePtr> v = xpath(d, node, expr_s, &hr);
        if (hr < 0) return hr;
        if (!v.empty()) { found = true; res = wrap(v[0], d); }
    }
    return found ? msx_poke_com(out, res) : S_FALSE;
}

/* ---- XSLT (transformNode, transformNodeToObject, XSLTemplate/XSLProcessor) on libxslt ----
 * libxslt is opened at run time (like FFmpeg): the 32-bit runtime still builds and runs on hosts without
 * lib32 libxslt, where transforms return E_NOTIMPL. Everything below runs under msx_lock. */
struct XsltLib {
    bool ok = false;
    decltype(&xsltParseStylesheetDoc) parse_doc; decltype(&xsltFreeStylesheet) free_style;
    decltype(&xsltNewTransformContext) new_ctxt; decltype(&xsltFreeTransformContext) free_ctxt;
    decltype(&xsltApplyStylesheetUser) apply; decltype(&xsltEvalUserParams) eval_params;
    decltype(&xsltNextImport) next_import; decltype(&xsltSetLoaderFunc) set_loader;
    decltype(&xsltRegisterExtModuleFunction) reg_ext_fn; decltype(&xsltFunctionNodeSet) node_set;
    decltype(&xsltSetGenericErrorFunc) set_error; decltype(&xsltNewSecurityPrefs) new_sec;
    decltype(&xsltSetSecurityPrefs) set_sec; decltype(&xsltSetCtxtSecurityPrefs) set_ctxt_sec;
    decltype(&xsltSecurityForbid) forbid; decltype(&xsltSetTransformErrorFunc) set_transform_error;
    xsltSecurityPrefsPtr sec_doc_on = NULL, sec_doc_off = NULL;
};
XsltLib xslt;
static pthread_once_t xslt_once = PTHREAD_ONCE_INIT;
/* the transform in progress on this thread (loader and error callbacks have no context of ours) */
struct XsltRun { LoadPolicy pol; bool allow_doc_fn, imports; std::string error; };
static tt::FiberVal<XsltRun *> xslt_run;

static void xslt_error(void *, const char *fmt, ...)
{
    XsltRun *run = xslt_run.get();
    if (!run || !run->error.empty()) return;
    char buf[512]; va_list ap; va_start(ap, fmt); vsnprintf(buf, sizeof buf, fmt, ap); va_end(ap);
    run->error = buf;
}
/* a document read for XSLT (xsl:import/include, document()) under the stylesheet document's switches:
 * ProhibitDTD rejects one with a DOCTYPE; external DTDs are loaded and entities substituted only where the
 * document's own load would do it (libxslt asks for NOENT|DTDLOAD|DTDATTR on everything). */
static xmlDocPtr parse_external(const std::string &bytes, const char *uri, xmlDictPtr dict, int options, const LoadPolicy &pol);
static xmlDocPtr xslt_loader(const xmlChar *uri, xmlDictPtr dict, int options, void *ctxt, xsltLoadType type)
{
    XsltRun *run = xslt_run.get();
    if (!uri || !run) return NULL;
    if (type == XSLT_LOAD_DOCUMENT && !run->allow_doc_fn) return NULL;
    if (type == XSLT_LOAD_STYLESHEET && !run->imports) return NULL;
    FILE *f = open_url((const char *)uri);
    if (!f) return NULL;
    return parse_external(read_all(f), (const char *)uri, dict, options, run->pol);
}
enum { XSLT_MIN_VERSION = 10134 };   /* 1.1.34 */
static_assert(LIBXSLT_VERSION >= XSLT_MIN_VERSION, "libxslt headers older than the minimum");
static void xslt_load_once(void)
{
#ifdef TT_BUNDLED_XML
    void *h = tt_bundled_dlopen("libxslt.so.1", RTLD_NOW | RTLD_LOCAL);
#else
    /* host libxml2 build: the host's libxslt, linked against the same libxml2 soname as hostlibs' (one libxml2 per process) */
    void *h = dlopen("libxslt.so.1", RTLD_NOW | RTLD_LOCAL);
#endif
    if (!h) return;
    /* the structure fields read below (maxTemplateDepth, state, errors, the xsl:output fields) are laid out
     * as in the build host's headers since 1.1.34; an older library is not used (transforms: E_NOTIMPL) */
    const int *ver = (const int *)dlsym(h, "xsltLibxsltVersion");
    if (!ver || *ver < XSLT_MIN_VERSION) { tt_log("msxml: libxslt %d is older than %d, XSLT is not available\n", ver ? *ver : 0, XSLT_MIN_VERSION); dlclose(h); return; }
#define XS(f, n) if (!(*(void **)&xslt.f = dlsym(h, #n))) return;
    XS(parse_doc, xsltParseStylesheetDoc) XS(free_style, xsltFreeStylesheet) XS(new_ctxt, xsltNewTransformContext)
    XS(free_ctxt, xsltFreeTransformContext) XS(apply, xsltApplyStylesheetUser) XS(eval_params, xsltEvalUserParams)
    XS(next_import, xsltNextImport) XS(set_loader, xsltSetLoaderFunc) XS(reg_ext_fn, xsltRegisterExtModuleFunction)
    XS(node_set, xsltFunctionNodeSet) XS(set_error, xsltSetGenericErrorFunc) XS(new_sec, xsltNewSecurityPrefs)
    XS(set_sec, xsltSetSecurityPrefs) XS(set_ctxt_sec, xsltSetCtxtSecurityPrefs) XS(forbid, xsltSecurityForbid)
    XS(set_transform_error, xsltSetTransformErrorFunc)
#undef XS
    xslt.set_error(NULL, xslt_error);
    xslt.set_loader(xslt_loader);
    /* msxsl:node-set() turns a result tree fragment into a node set, as MSXML does */
    xslt.reg_ext_fn((const xmlChar *)"node-set", (const xmlChar *)"urn:schemas-microsoft-com:xslt", xslt.node_set);
    /* MSXML has no XSLT output to files or the network (xsl:document, exsl:document); document() reads
     * local files only when AllowDocumentFunction is on */
    for (int on = 0; on < 2; on++) {
        xsltSecurityPrefsPtr p = xslt.new_sec();
        if (!p) return;
        xslt.set_sec(p, XSLT_SECPREF_WRITE_FILE, xslt.forbid); xslt.set_sec(p, XSLT_SECPREF_CREATE_DIRECTORY, xslt.forbid);
        xslt.set_sec(p, XSLT_SECPREF_WRITE_NETWORK, xslt.forbid); xslt.set_sec(p, XSLT_SECPREF_READ_NETWORK, xslt.forbid);
        if (!on) xslt.set_sec(p, XSLT_SECPREF_READ_FILE, xslt.forbid);
        (on ? xslt.sec_doc_on : xslt.sec_doc_off) = p;
    }
    xslt.ok = true;
}
static bool xslt_load()
{
    pthread_once(&xslt_once, xslt_load_once);
    return xslt.ok;
}

/* what a stylesheet may load: the switches of the document it comes from. xsl:import/include: MSXML 6
 * resolves them only with ResolveExternals on, 3.0 always. */
static XsltRun xslt_settings(xmlDocPtr sheet)
{
    Document *o = sheet ? (Document *)sheet->_private : NULL;
    if (!o) return { { false, true }, false, false, "" };
    return { { o->resolve, o->prohibit_dtd }, o->allow_doc_fn, o->ver < 6 || o->resolve, "" };
}
/* a compiled stylesheet: libxslt takes over a private copy of the stylesheet's document */
static xsltStylesheetPtr xslt_compile(xmlNodePtr sheet, HRESULT *hr)
{
    *hr = E_NOTIMPL;
    if (!xslt_load()) return NULL;
    *hr = E_FAIL;
    xmlDocPtr copy = xmlCopyDoc(sheet->doc, 1);
    if (!copy) { *hr = E_OUTOFMEMORY; return NULL; }
    XsltRun run = xslt_settings(sheet->doc), *prev = xslt_run.get();
    xslt_run.set(&run);
    PolicyScope ps(&run.pol);
    xsltStylesheetPtr st = xslt.parse_doc(copy);
    xslt_run.set(prev);
    if (!st) { xmlFreeDoc(copy); return NULL; }
    if (st->errors) { xslt.free_style(st); return NULL; }   /* frees the copy too */
    *hr = S_OK;
    return st;
}

/* the first value an xsl:output attribute has in the import tree */
#define XSLT_OUT_PTR(res, style, name) { res = NULL; for (xsltStylesheetPtr s_ = style; s_; s_ = xslt.next_import(s_)) if (s_->name) { res = s_->name; break; } }
#define XSLT_OUT_INT(res, style, name) { res = -1; for (xsltStylesheetPtr s_ = style; s_; s_ = xslt.next_import(s_)) if (s_->name != -1) { res = s_->name; break; } }
static void xslt_write_text(xmlDocPtr result, xmlOutputBufferPtr out)
{
    /* method="text": the text nodes in document order (iteratively: result trees can be deep) */
    for (xmlNodePtr cur = result->children; cur;) {
        if (cur->type == XML_TEXT_NODE || cur->type == XML_CDATA_SECTION_NODE) xmlOutputBufferWriteString(out, (const char *)cur->content);
        if (cur->children && cur->type != XML_ENTITY_REF_NODE) { cur = cur->children; continue; }
        while (cur && !cur->next) { cur = cur->parent; if (cur == (xmlNodePtr)result) cur = NULL; }
        if (cur) cur = cur->next;
    }
}
static HRESULT xslt_write(xsltStylesheetPtr st, xmlDocPtr result, bool for_bstr, const char *enc, xmlOutputBufferPtr out)
{
    const xmlChar *method; int indent;
    XSLT_OUT_PTR(method, st, method);
    XSLT_OUT_INT(indent, st, indent);
    if (st->methodURI && !(method && xmlStrEqual(method, (const xmlChar *)"xhtml"))) return E_FAIL;   /* qualified (unknown) method */
    if (!method && result->type == XML_HTML_DOCUMENT_NODE) method = (const xmlChar *)"html";
    if (method && (xmlStrEqual(method, (const xmlChar *)"html") || xmlStrEqual(method, (const xmlChar *)"xhtml"))) {
        htmlSetMetaEncoding(result, (const xmlChar *)enc);
        xmlElementType t = result->type;
        result->type = XML_HTML_DOCUMENT_NODE;
        if (result->intSubset) {
            xmlDtdPtr dtd = result->intSubset;
            std::string s = "<!DOCTYPE "; s += (const char *)dtd->name;
            if (dtd->ExternalID) { s += " PUBLIC \""; s += (const char *)dtd->ExternalID; s += "\""; if (dtd->SystemID) { s += " \""; s += (const char *)dtd->SystemID; s += "\""; } }
            else if (dtd->SystemID) { s += " SYSTEM \""; s += (const char *)dtd->SystemID; s += "\""; }
            s += ">\n";
            xmlOutputBufferWriteString(out, s.c_str());
        }
        for (xmlNodePtr c = result->children; c; c = c->next)
            if (c->type != XML_DTD_NODE) htmlNodeDumpFormatOutput(out, result, c, enc, indent == -1 ? 1 : indent);
        result->type = t;
    } else if (method && xmlStrEqual(method, (const xmlChar *)"text")) {
        xslt_write_text(result, out);
    } else {
        int omit, standalone;
        XSLT_OUT_INT(omit, st, omitXmlDeclaration);
        XSLT_OUT_INT(standalone, st, standalone);
        if (omit != 1) {
            std::string d = "<?xml version=\""; d += result->version ? (const char *)result->version : "1.0"; d += "\"";
            if (!for_bstr) { d += " encoding=\""; d += enc; d += "\""; }   /* a BSTR has no encoding */
            if (standalone != -1) d += standalone ? " standalone=\"yes\"" : " standalone=\"no\"";
            d += "?>";
            xmlOutputBufferWriteString(out, d.c_str());
        }
        for (xmlNodePtr c = result->children; c; c = c->next) {
            xmlNodeDumpOutput(out, result, c, 0, indent == 1, enc);
            if (indent == 1 && (c->type == XML_DTD_NODE || (c->type == XML_COMMENT_NODE && c->next))) xmlOutputBufferWriteString(out, "\r\n");
        }
    }
    xmlOutputBufferFlush(out);
    return S_OK;
}
static int xslt_mem_write(void *ctx, const char *buf, int len)
{
    if (len > 0) ((std::string *)ctx)->append(buf, (size_t)len);
    return len;
}
static int xslt_mem_close(void *) { return 0; }
static HRESULT write_stream_all(ISequentialStream_ *st, const std::string &data)
{
    if (!tt_probe_com_iface(st, 5, true)) return E_INVALIDARG;
    if (data.empty()) return S_OK;
    return tt_istream_write_all(st, data.data(), data.size());
}
/* parameters as XPath expressions, optional namespace URI, or cloned node/node-set documents */
struct XslNodeDoc {
    std::shared_ptr<xmlDoc> doc;
    bool is_doc = false;
};
struct XslParam {
    std::string name;
    std::string uri;
    std::string expr;
    bool is_nodeset = false;
    std::vector<XslNodeDoc> node_docs;
};
struct XslExtObj {
    std::string uri;
    IDispatch *disp = NULL;
};
struct CompiledSheet {
    xsltStylesheetPtr st = NULL;
    explicit CompiledSheet(xsltStylesheetPtr s) : st(s) {}
    ~CompiledSheet() { if (st) xslt.free_style(st); }
    CompiledSheet(const CompiledSheet &) = delete;
    CompiledSheet &operator=(const CompiledSheet &) = delete;
};
struct XsltExtState {
    const std::vector<XslExtObj> *objs = nullptr;
    xmlXPathFuncLookupFunc prev_func = nullptr;
    void *prev_data = nullptr;
};
static tt::FiberVal<XsltExtState *> g_xslt_ext_state;

struct XsltExtArgsBox {
    int n = 0;
    VARIANT *v = nullptr;
};
static void xslt_ext_args_free(void *p)
{
    auto *b = static_cast<XsltExtArgsBox *>(p);
    if (!b) return;
    if (b->v) {
        if (!tt_unwind_ending && b->n > 0) {
            tt::UnwindUndo retry(b, xslt_ext_args_free);
            while (b->n > 0) {
                VARIANT tmp = b->v[--b->n];
                tt_VariantInit(&b->v[b->n]);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                { tt::AppCall app; tt_VariantClear(&tmp); }
            }
            retry.end();
        }
        VARIANT *v = b->v;
        b->v = nullptr;
        b->n = 0;
        tt_heap_free(v);
    }
    delete b;
}
static void msx_com_ext_func(xmlXPathParserContextPtr pctxt, int nargs)
{
    if (!pctxt || nargs < 0) return;
    XsltExtState *st = g_xslt_ext_state.get();
    IDispatch *disp = nullptr;
    std::string mname;
    const xmlChar *fn_name = pctxt->context ? pctxt->context->function : NULL;
    const xmlChar *fn_uri  = pctxt->context ? pctxt->context->functionURI : NULL;
    if (st && st->objs && fn_name && *fn_name && fn_uri && *fn_uri) {
        for (const auto &eo : *st->objs) {
            if (eo.disp && eo.uri == (const char *)fn_uri) {
                disp = eo.disp;
                mname = (const char *)fn_name;
                break;
            }
        }
    }
    std::vector<xmlXPathObjectPtr> raw_args;
    if (nargs > 0 && !tt::try_vec_grow(raw_args, (size_t)nargs)) {
        for (int i = 0; i < nargs; i++) { xmlXPathObjectPtr o = valuePop(pctxt); if (o) xmlXPathFreeObject(o); }
        xmlXPathErr(pctxt, XPATH_MEMORY_ERROR);
        return;
    }
    for (int i = 0; i < nargs; i++) raw_args.push_back(valuePop(pctxt));
    if (!disp || mname.empty() || !tt_probe_com_iface(disp, 7, true)) {
        for (xmlXPathObjectPtr o : raw_args) if (o) xmlXPathFreeObject(o);
        xmlXPathErr(pctxt, XPATH_UNKNOWN_FUNC_ERROR);
        return;
    }
    tt::CallRefs refs;
    auto *abox = new (std::nothrow) XsltExtArgsBox();
    auto *vres = new (std::nothrow) VARIANT;
    if (!abox || !vres) {
        delete abox;
        delete vres;
        for (xmlXPathObjectPtr o : raw_args) if (o) xmlXPathFreeObject(o);
        xmlXPathErr(pctxt, XPATH_MEMORY_ERROR);
        return;
    }
    tt_VariantInit(vres);
    refs.hold(vres, free_var_box_safe);
    refs.hold(abox, xslt_ext_args_free);
    if (nargs > 0) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)nargs, sizeof(VARIANT), &bytes) ||
            !(abox->v = (VARIANT *)tt_heap_alloc(bytes, true))) {
            for (xmlXPathObjectPtr o : raw_args) if (o) xmlXPathFreeObject(o);
            xmlXPathErr(pctxt, XPATH_MEMORY_ERROR);
            return;
        }
        abox->n = nargs;
        for (int i = 0; i < nargs; i++) {
            tt_VariantInit(&abox->v[i]);
            xmlXPathObjectPtr xo = raw_args[(size_t)i];
            if (!xo) continue;
            switch (xo->type) {
            case XPATH_BOOLEAN:
                abox->v[i].vt = VT_BOOL;
                abox->v[i].boolVal = xo->boolval ? VARIANT_TRUE : VARIANT_FALSE;
                break;
            case XPATH_NUMBER:
                abox->v[i].vt = VT_R8;
                abox->v[i].dblVal = xo->floatval;
                break;
            default: {
                xmlChar *xs = xmlXPathCastToString(xo);
                abox->v[i].vt = VT_BSTR;
                abox->v[i].bstrVal = xs ? bstr8(xs) : tt_SysAllocStringLen(NULL, 0);
                if (xs) xmlFree(xs);
                break;
            }
            }
        }
    }
    for (xmlXPathObjectPtr o : raw_args) if (o) xmlXPathFreeObject(o);
    raw_args.clear();
    BSTR bm = bstr8n(mname);
    if (!bm) { xmlXPathErr(pctxt, XPATH_MEMORY_ERROR); return; }
    refs.hold(bm, free_bstr_safe);
    WCHAR *nm = bm;
    DISPID dispid = -1;
    HRESULT hr;
    { tt::AppCall app; hr = disp->GetIDsOfNames(GUID_NULL_, &nm, 1, 0x0409u, &dispid); }
    if (hr < 0) {
        xmlXPathErr(pctxt, XPATH_UNKNOWN_FUNC_ERROR);
        return;
    }
    DISPPARAMS dp = { abox->v, NULL, (UINT)nargs, 0 };
    { tt::AppCall app; hr = disp->Invoke(dispid, GUID_NULL_, 0x0409u, 3 /* DISPATCH_METHOD | DISPATCH_PROPERTYGET */, &dp, vres, NULL, NULL); }
    if (hr < 0) {
        xmlXPathErr(pctxt, XPATH_UNKNOWN_FUNC_ERROR);
        return;
    }
    xmlXPathObjectPtr xres = NULL;
    switch (vres->vt) {
    case VT_EMPTY:
    case VT_NULL:
        xres = xmlXPathNewString((const xmlChar *)"");
        break;
    case VT_BOOL:
        xres = xmlXPathNewBoolean(vres->boolVal ? 1 : 0);
        break;
    case VT_I1: case VT_I2: case VT_I4: case VT_INT:
    case VT_UI1: case VT_UI2: case VT_UI4: case VT_UINT:
    case VT_I8: case VT_UI8: case VT_R4: case VT_R8:
    case VT_DECIMAL: case VT_CY: {
        VARIANT num; tt_VariantInit(&num);
        if (tt_VariantChangeType(&num, vres, 0, VT_R8) >= 0) xres = xmlXPathNewFloat(num.dblVal);
        else xres = xmlXPathNewFloat(0.0);
        break;
    }
    case VT_BSTR: {
        std::string s = utf8(vres->bstrVal);
        xres = xmlXPathNewString((const xmlChar *)s.c_str());
        break;
    }
    default: {
        VARIANT sv; tt_VariantInit(&sv);
        if (tt_VariantChangeType(&sv, vres, 0, VT_BSTR) >= 0) {
            std::string s = utf8(sv.bstrVal);
            tt_VariantClear(&sv);
            xres = xmlXPathNewString((const xmlChar *)s.c_str());
        } else {
            xres = xmlXPathNewString((const xmlChar *)"");
        }
        break;
    }
    }
    valuePush(pctxt, xres ? xres : xmlXPathNewString((const xmlChar *)""));
}
static xmlXPathFunction msx_ext_func_lookup(void *data, const xmlChar *name, const xmlChar *ns_uri)
{
    auto *st = static_cast<XsltExtState *>(data);
    if (st && st->objs && name && ns_uri && *ns_uri) {
        for (const auto &eo : *st->objs) {
            if (eo.disp && eo.uri == (const char *)ns_uri)
                return msx_com_ext_func;
        }
    }
    if (st && st->prev_func) return st->prev_func(st->prev_data, name, ns_uri);
    return NULL;
}
static std::shared_ptr<xmlDoc> xsl_clone_node_doc(xmlNodePtr n)
{
    if (!n) return nullptr;
    xmlDocPtr d = NULL;
    if (n->type == XML_DOCUMENT_NODE) {
        d = xmlCopyDoc((xmlDocPtr)n, 1);
    } else {
        d = xmlNewDoc((const xmlChar *)"1.0");
        if (!d) return nullptr;
        if (n->doc && n->doc->URL) d->URL = xmlStrdup(n->doc->URL);
        xmlNodePtr c = NULL;
        if (n->type == XML_ATTRIBUTE_NODE) {
            xmlChar *val = xmlNodeGetContent(n);
            c = xmlNewDocText(d, val);
            xmlFree(val);
        } else {
            c = xmlDocCopyNode(n, d, 1);
        }
        if (!c) { xmlFreeDoc(d); return nullptr; }
        if (c->type == XML_ELEMENT_NODE) xmlDocSetRootElement(d, c);
        else xmlAddChild((xmlNodePtr)d, c);
    }
    return tt::try_wrap_shared<xmlDoc>(d, xmlFreeDoc);
}
static bool xpath_literal(const VARIANT &v, std::string &expr)
{
    char buf[64];
    switch (v.vt) {
    case VT_BOOL: expr = v.boolVal ? "true()" : "false()"; return true;
    case VT_I1: case VT_I2: case VT_I4: case VT_INT: case VT_UI1: case VT_UI2: case VT_UI4: case VT_UINT: case VT_I8: case VT_UI8: case VT_R4: case VT_R8: case VT_DECIMAL: case VT_CY: {
        VARIANT r; tt_VariantInit(&r);
        if (tt_VariantChangeType(&r, &v, 0, VT_R8) < 0) return false;
        c_snprintf(buf, sizeof buf, "%.17g", r.dblVal);
        expr = buf; return true;
    }
    case VT_BSTR: {
        std::string s = utf8(v.bstrVal);
        if (s.find('\'') == std::string::npos) expr = "'" + s + "'";
        else if (s.find('"') == std::string::npos) expr = "\"" + s + "\"";
        else {   /* both quote kinds: concat('..', "'", '..') */
            expr = "concat(''";
            size_t a = 0;
            for (size_t q; (q = s.find('\'', a)) != std::string::npos; a = q + 1) expr += ", '" + s.substr(a, q - a) + "', \"'\"";
            expr += ", '" + s.substr(a) + "')";
        }
        return true;
    }
    default: return false;
    }
}
/* transform `input`'s document with a compiled stylesheet into a BSTR or encoded byte buffer (caller writes to stream unlocked) */
static HRESULT xslt_transform(xsltStylesheetPtr st, xmlNodePtr input, const XsltRun &cfg, const std::vector<XslParam> &params, BSTR *str, std::string *stream_bytes,
                              const std::string *start_mode = nullptr, const std::string *start_mode_uri = nullptr, const std::vector<XslExtObj> *ext_objs = nullptr)
{
    if (str) *str = NULL;
    xmlDocPtr in_doc = input->doc;
    /* transformNode of a node other than the document starts at that node (libxslt starts at a document's
     * root): the transform runs on a document holding a copy of the node's subtree */
    struct Temp { xmlDocPtr d = NULL; ~Temp() { if (d) xmlFreeDoc(d); } } temp;
    if (input->type != XML_DOCUMENT_NODE) {
        temp.d = xmlNewDoc((const xmlChar *)"1.0");
        if (!temp.d) return E_OUTOFMEMORY;
        if (in_doc->URL) temp.d->URL = xmlStrdup(in_doc->URL);   /* document('') and relative URLs */
        xmlNodePtr c;
        if (input->type == XML_ATTRIBUTE_NODE) { xmlChar *v = xmlNodeGetContent(input); c = xmlNewDocText(temp.d, v); xmlFree(v); }
        else c = xmlDocCopyNode(input, temp.d, 1);
        if (!c) return E_OUTOFMEMORY;
        if (c->type == XML_ELEMENT_NODE) xmlDocSetRootElement(temp.d, c);
        else xmlAddChild((xmlNodePtr)temp.d, c);
        in_doc = temp.d;
    }
    /* the <?xml?> declaration node is no processing instruction to XSLT */
    xmlNodePtr decl = !temp.d && is_xml_decl(in_doc->children) ? in_doc->children : NULL;
    if (decl) xmlUnlinkNode(decl);
    struct Relink { xmlDocPtr d; xmlNodePtr n; ~Relink() { if (n) link_before((xmlNodePtr)d, n, d->children); } } relink = { in_doc, decl };
    XsltRun run = cfg, *prev = xslt_run.get();
    if (!xslt_run.set(&run)) return E_OUTOFMEMORY;
    run.error.clear();
    PolicyScope ps(&run.pol);
    xsltTransformContextPtr ctxt = xslt.new_ctxt(st, in_doc);
    if (!ctxt) { xslt_run.set(prev); return E_OUTOFMEMORY; }
    xslt.set_ctxt_sec(run.allow_doc_fn ? xslt.sec_doc_on : xslt.sec_doc_off, ctxt);
    xslt.set_transform_error(ctxt, NULL, xslt_error);
    /* template recursion runs on this thread's stack: measured at no more than 350 bytes a level on x86-64
     * (no crash at 24000 levels on an 8 MiB thread), so 1000 levels stay inside a 1 MB Windows stack; deeper
     * recursion fails the transform (E_FAIL) */
    ctxt->maxTemplateDepth = 1000;
    if (start_mode && !start_mode->empty()) {
        ctxt->mode = xmlDictLookup(ctxt->dict, (const xmlChar *)start_mode->c_str(), (int)start_mode->size());
        if (start_mode_uri && !start_mode_uri->empty())
            ctxt->modeURI = xmlDictLookup(ctxt->dict, (const xmlChar *)start_mode_uri->c_str(), (int)start_mode_uri->size());
    }
    XsltExtState ext_state;
    XsltExtState *prev_ext = g_xslt_ext_state.get();
    struct XsltCtxtGuard {
        xsltTransformContextPtr ctxt;
        XsltRun *prev_run;
        XsltExtState *prev_ext;
        const LoadPolicy *prev_pol;
    };
    auto *cguard = new (std::nothrow) XsltCtxtGuard{ ctxt, prev, prev_ext, ps.prev };
    if (!cguard) {
        xslt.free_ctxt(ctxt);
        xslt_run.set(prev);
        return E_OUTOFMEMORY;
    }
    tt::UnwindUndo xslt_undo(cguard, [](void *p) {
        auto *g = static_cast<XsltCtxtGuard *>(p);
        g_xslt_ext_state.set(g->prev_ext);
        if (g->ctxt) xslt.free_ctxt(g->ctxt);
        load_policy.set(g->prev_pol);
        xslt_run.set(g->prev_run);
        delete g;
    });
    bool params_ok = true;
    if (ext_objs && !ext_objs->empty() && ctxt->xpathCtxt) {
        ext_state.objs = ext_objs;
        ext_state.prev_func = ctxt->xpathCtxt->funcLookupFunc;
        ext_state.prev_data = ctxt->xpathCtxt->funcLookupData;
        if (g_xslt_ext_state.set(&ext_state))
            xmlXPathRegisterFuncLookup(ctxt->xpathCtxt, msx_ext_func_lookup, &ext_state);
        else
            params_ok = false;
    }
    std::vector<const char *> pv;
    for (const XslParam &p : params) {
        if (!p.is_nodeset && p.uri.empty()) {
            pv.push_back(p.name.c_str());
            pv.push_back(p.expr.c_str());
        }
    }
    pv.push_back(NULL);
    if (pv.size() > 1 && xslt.eval_params(ctxt, pv.data()) != 0) params_ok = false;
    for (const XslParam &p : params) {
        if (!params_ok) break;
        if (!p.is_nodeset && p.uri.empty()) continue;
        if (!ctxt->globalVars) ctxt->globalVars = xmlHashCreate(20);
        if (!ctxt->globalVars) { params_ok = false; break; }
        const xmlChar *name_d = xmlDictLookup(ctxt->dict, (const xmlChar *)p.name.c_str(), (int)p.name.size());
        const xmlChar *uri_d = p.uri.empty() ? NULL : xmlDictLookup(ctxt->dict, (const xmlChar *)p.uri.c_str(), (int)p.uri.size());
        xmlXPathObjectPtr val = NULL;
        if (p.is_nodeset) {
            val = xmlXPathNewNodeSet(NULL);
            if (val) {
                for (const auto &nd : p.node_docs) {
                    xmlDocPtr pd = nd.doc.get();
                    if (!pd) continue;
                    xmlNodePtr target = nd.is_doc ? (xmlNodePtr)pd : (xmlDocGetRootElement(pd) ? xmlDocGetRootElement(pd) : pd->children);
                    if (target) xmlXPathNodeSetAdd(val->nodesetval, target);
                }
            }
        } else {
            val = xmlXPathEval((const xmlChar *)p.expr.c_str(), ctxt->xpathCtxt);
        }
        if (!val || !name_d) {
            if (val) xmlXPathFreeObject(val);
            params_ok = false;
            break;
        }
        xsltStackElemPtr elem = (xsltStackElemPtr)xmlMalloc(sizeof(xsltStackElem));
        if (!elem) {
            xmlXPathFreeObject(val);
            params_ok = false;
            break;
        }
        memset(elem, 0, sizeof(xsltStackElem));
        elem->computed = 1;
        elem->name = name_d;
        elem->nameURI = uri_d;
        elem->value = val;
        elem->level = 0;
        elem->context = ctxt;
        if (xmlHashUpdateEntry2(ctxt->globalVars, name_d, uri_d, elem, NULL) < 0) {
            xmlXPathFreeObject(val);
            xmlFree(elem);
            params_ok = false;
            break;
        }
    }
    xmlDocPtr result = NULL;
    if (params_ok) result = xslt.apply(st, in_doc, NULL, NULL, NULL, ctxt);
    bool failed = !params_ok || !result || ctxt->state == XSLT_STATE_ERROR || ctxt->state == XSLT_STATE_STOPPED;
    xslt_undo.back();
    xslt_undo.end();
    g_xslt_ext_state.set(prev_ext);
    xslt.free_ctxt(ctxt);
    xslt_run.set(prev);
    delete cguard;
    if (failed) { if (result) xmlFreeDoc(result); return E_FAIL; }
    HRESULT hr = S_OK;
    bool empty = !result->children || (result->children->type == XML_DTD_NODE && !result->children->next);
    if (stream_bytes) {
        stream_bytes->clear();
        if (!empty) {
            const xmlChar *enc; XSLT_OUT_PTR(enc, st, encoding);
            const char *e = enc ? (const char *)enc : "UTF-16";   /* MSXML's default output encoding */
            xmlCharEncodingHandlerPtr h = xmlFindCharEncodingHandler(e);
            xmlOutputBufferPtr out = xmlOutputBufferCreateIO(xslt_mem_write, xslt_mem_close, stream_bytes, h);
            if (!out) { if (h) xmlCharEncCloseFunc(h); hr = E_OUTOFMEMORY; }
            else { hr = xslt_write(st, result, false, e, out); if (xmlOutputBufferClose(out) < 0 && hr == S_OK) hr = E_FAIL; }
        }
    } else if (empty) *str = tt_SysAllocStringLen(NULL, 0);
    else {
        xmlOutputBufferPtr out = xmlAllocOutputBuffer(NULL);   /* UTF-8, converted to the BSTR below */
        if (!out) hr = E_OUTOFMEMORY;
        else {
            hr = xslt_write(st, result, true, "UTF-16", out);
            std::string s((const char *)xmlOutputBufferGetContent(out), xmlOutputBufferGetSize(out));
            xmlOutputBufferClose(out);
            *str = bstr8n(s);
        }
    }
    xmlFreeDoc(result);
    return hr;
}
/* a document object of ours (found without QueryInterface: MSXML asks a foreign output object only for streams) */
static Document *our_document_pinned(IUnknown *u)
{
    if (!u) return NULL;
    WrapperShard &sh = wrapper_shard((const void *)u);
    tt::ScopedRdLock rl(sh.lock);
    if (!sh.map) return NULL;
    auto it = sh.map->find((const void *)u);
    if (it == sh.map->end() || it->second.first) return NULL;
    return doc_try_pin(it->second.second);
}
/* the transform behind transformNode/transformNodeToObject: the stylesheet is compiled for this call (doc locks held) */
static HRESULT transform_node_locked(xmlNodePtr input, IXMLDOMNode *sheet_probed, BSTR *str, std::string *stream_bytes)
{
    xmlNodePtr s = unwrap_locked(sheet_probed);
    if (!s) return E_FAIL;
    HRESULT hr;
    xsltStylesheetPtr st = xslt_compile(s, &hr);
    if (!st) return hr;
    /* AllowDocumentFunction etc. are properties of the stylesheet's document */
    hr = xslt_transform(st, input, xslt_settings(s->doc), {}, str, stream_bytes);
    xslt.free_style(st);
    return hr;
}
template <class I> HRESULT WINAPI NodeImpl<I>::transformNode(IXMLDOMNode *sheet, BSTR *out)
{
    if (!sheet || !out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    *out = NULL;
    tt::SelfPin<IUnknown> self_pin(this);
    NodeProbe sp(sheet);
    BSTR res = NULL;
    HRESULT hr;
    {
        DocMultiLock lock_(unk, doc_self_, sp.ptr);
        hr = transform_node_locked(node, sp.ptr, &res, NULL);
    }
    if (hr < 0) {
        if (res) tt_SysFreeString(res);
        return hr;
    }
    if (!tt_probe_poke_copy(out, &res, sizeof(res))) {
        if (res) tt_SysFreeString(res);
        return E_POINTER;
    }
    return hr;
}
template <class I> HRESULT WINAPI NodeImpl<I>::transformNodeToObject(IXMLDOMNode *sheet, VARIANT dst)
{
    if (!sheet) return E_INVALIDARG;
    if (dst.vt != VT_UNKNOWN && dst.vt != VT_DISPATCH) return E_INVALIDARG;
    if (!dst.punkVal) return E_INVALIDARG;
    tt::SelfPin<IUnknown> self_pin(this);
    NodeProbe sp(sheet);
    if (Document *out_doc = our_document_pinned(dst.punkVal)) {   /* one of our documents: load the result into it */
        BSTR s = NULL;
        HRESULT hr;
        {
            DocMultiLock lock_(unk, doc_self_, sp.ptr);
            hr = transform_node_locked(node, sp.ptr, &s, NULL);
        }
        if (hr >= 0) { VARIANT_BOOL ok; hr = out_doc->loadXML(s, &ok); }
        tt_SysFreeString(s);
        out_doc->Release();
        return hr;
    }
    /* foreign destination: QI and Write completely outside document locks */
    if (!probe_com_slots3(dst.punkVal)) return E_INVALIDARG;
    tt::CallRefs refs;
    ISequentialStream_ *st = NULL;
    HRESULT qhr = qi_guest_local(dst.punkVal, IID_IStream_, (void **)&st);
    if (qhr < 0) qhr = qi_guest_local(dst.punkVal, IID_ISequentialStream_, (void **)&st);
    if (qhr >= 0 && st) refs.hold(st, release_com_safe);
    if (qhr < 0 || !tt_probe_com_iface(st, 5, true)) return E_INVALIDARG;
    std::string out_bytes;
    HRESULT hr;
    {
        DocMultiLock lock_(unk, doc_self_, sp.ptr);
        hr = transform_node_locked(node, sp.ptr, NULL, &out_bytes);
    }
    if (hr >= 0 && !out_bytes.empty()) {
        HRESULT whr = write_stream_all(st, out_bytes);
        if (whr < 0) hr = E_FAIL;
    }
    return hr;
}

/* ---- Document members ---- */
/* parser limits that MSXML enforces and libxml2's defaults do not match: ProhibitDTD (on by default in
 * 6.0, it also keeps entity bombs out) and MaxElementDepth (256 in 6.0, unlimited in 3.0) */
struct ParseGuard {
    bool prohibit_dtd; LONG max_depth; HRESULT hit;
    internalSubsetSAXFunc subset; startElementNsSAX2Func start; endElementNsSAX2Func end; LONG depth;
    notationDeclSAXFunc notation; entityDeclSAXFunc entity; unparsedEntityDeclSAXFunc unparsed;
    std::vector<std::pair<bool, std::string>> dtd_order;
    bool complete_tail = false;
};
static void guard_notation(void *c, const xmlChar *name, const xmlChar *pub, const xmlChar *sys)
{
    ParseGuard *g = (ParseGuard *)((xmlParserCtxtPtr)c)->_private;
    if (name) g->dtd_order.push_back({ true, (const char *)name });
    if (g->notation) g->notation(c, name, pub, sys);
}
static void guard_entity(void *c, const xmlChar *name, int type, const xmlChar *pub, const xmlChar *sys, xmlChar *content)
{
    ParseGuard *g = (ParseGuard *)((xmlParserCtxtPtr)c)->_private;
    if (name && type != XML_INTERNAL_PARAMETER_ENTITY && type != XML_EXTERNAL_PARAMETER_ENTITY)
        g->dtd_order.push_back({ false, (const char *)name });
    if (g->entity) g->entity(c, name, type, pub, sys, content);
}
static void guard_unparsed(void *c, const xmlChar *name, const xmlChar *pub, const xmlChar *sys, const xmlChar *notn)
{
    ParseGuard *g = (ParseGuard *)((xmlParserCtxtPtr)c)->_private;
    if (name) g->dtd_order.push_back({ false, (const char *)name });
    if (g->unparsed) g->unparsed(c, name, pub, sys, notn);
}
static void guard_subset(void *c, const xmlChar *name, const xmlChar *ext, const xmlChar *sys)
{
    xmlParserCtxtPtr ctx = (xmlParserCtxtPtr)c;
    ParseGuard *g = (ParseGuard *)ctx->_private;
    if (g->prohibit_dtd) { g->hit = S_FALSE; xmlStopParser(ctx); return; }
    if (g->subset) g->subset(c, name, ext, sys);
}
static bool xml_valid_trailing_misc(std::string_view tail, bool complete, bool &is_elem)
{
    is_elem = false;
    size_t i = 0, n = tail.size();
    while (i < n) {
        unsigned char c = (unsigned char)tail[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') { i++; continue; }
        if (c == '<') {
            if (i + 3 < n && tail.compare(i, 4, "<!--") == 0) {
                size_t e = tail.find("-->", i + 4);
                if (e == std::string_view::npos) return !complete;
                if (e > i + 4 && tail[e - 1] == '-') return false;
                for (size_t k = i + 4; k < e; k++) {
                    unsigned char cc = (unsigned char)tail[k];
                    if (cc < 0x20 && cc != '\t' && cc != '\r' && cc != '\n') return false;
                    if (cc == '-' && k + 1 < e && tail[k + 1] == '-') return false;
                }
                i = e + 3;
                continue;
            }
            if (i + 1 < n && tail[i + 1] == '?') {
                size_t e = tail.find("?>", i + 2);
                if (e == std::string_view::npos) return !complete;
                if (e == i + 2) return false;
                unsigned char t0 = (unsigned char)tail[i + 2];
                if (!isalpha(t0) && t0 != '_' && t0 < 0x80) return false;
                if (e >= i + 5 &&
                    (tail[i + 2] == 'x' || tail[i + 2] == 'X') &&
                    (tail[i + 3] == 'm' || tail[i + 3] == 'M') &&
                    (tail[i + 4] == 'l' || tail[i + 4] == 'L') &&
                    (i + 5 == e || tail[i + 5] == ' ' || tail[i + 5] == '\t' || tail[i + 5] == '\r' || tail[i + 5] == '\n'))
                    return false;
                for (size_t k = i + 2; k < e; k++) {
                    unsigned char cc = (unsigned char)tail[k];
                    if (cc < 0x20 && cc != '\t' && cc != '\r' && cc != '\n') return false;
                }
                i = e + 2;
                continue;
            }
            if (!complete && (i + 1 == n ||
                (i + 2 == n && tail[i + 1] == '!') ||
                (i + 3 == n && tail[i + 1] == '!' && tail[i + 2] == '-')))
                return true;
            if (i + 1 < n && (isalpha((unsigned char)tail[i + 1]) || tail[i + 1] == '_' || tail[i + 1] == ':'))
                is_elem = true;
            return false;
        }
        return false;
    }
    return true;
}
static void guard_start(void *c, const xmlChar *l, const xmlChar *p, const xmlChar *u, int nns, const xmlChar **ns, int na, int nd, const xmlChar **a)
{
    xmlParserCtxtPtr ctx = (xmlParserCtxtPtr)c;
    ParseGuard *g = (ParseGuard *)ctx->_private;
    g->depth++;
    if (g->max_depth && g->depth > g->max_depth) { g->hit = E_FAIL; xmlStopParser(ctx); return; }
    /* MSXML rejects unbound namespace prefixes on elements and attributes (libxml2 treats them as non-fatal). */
    if (p && !u) { g->hit = (HRESULT)0xC00CE01D; xmlStopParser(ctx); return; }
    for (int i = 0; i < na; i++) {
        if (a[5 * i + 1] && !a[5 * i + 2]) { g->hit = (HRESULT)0xC00CE01D; xmlStopParser(ctx); return; }
    }
    if (g->start) g->start(c, l, p, u, nns, ns, na, nd, a);
}
static void guard_end(void *c, const xmlChar *l, const xmlChar *p, const xmlChar *u)
{
    xmlParserCtxtPtr ctx = (xmlParserCtxtPtr)c;
    ParseGuard *g = (ParseGuard *)ctx->_private;
    g->depth--;
    if (g->end) g->end(c, l, p, u);
    /* libxml2 2.15 skips trailing Misc checks after a non-fatal NS URI warning; validate remaining bytes at root close. */
    if (g->depth == 0 && g->hit == S_OK && ctx->input && ctx->input->cur && ctx->input->end && ctx->input->cur < ctx->input->end) {
        bool is_elem = false;
        std::string_view tail((const char *)ctx->input->cur, (size_t)(ctx->input->end - ctx->input->cur));
        if (!xml_valid_trailing_misc(tail, g->complete_tail, is_elem)) {
            g->hit = is_elem ? (HRESULT)0xC00CE555 : (HRESULT)0xC00CE556;
            xmlStopParser(ctx);
        }
    }
}
static xmlDocPtr parse_external(const std::string &bytes, const char *uri, xmlDictPtr dict, int options, const LoadPolicy &pol)
{
    xmlParserCtxtPtr pc = xmlNewParserCtxt();
    if (!pc) return NULL;
    if (dict) { xmlDictFree(pc->dict); pc->dict = dict; xmlDictReference(dict); }
    int dtd_opts = XML_PARSE_NOENT | XML_PARSE_DTDLOAD | XML_PARSE_DTDATTR | XML_PARSE_DTDVALID;
    int keep = pol.prohibit_dtd ? 0 : XML_PARSE_NOENT | XML_PARSE_DTDATTR | (pol.resolve ? XML_PARSE_DTDLOAD : 0);
    options = (options & ~dtd_opts) | (options & keep);
    ParseGuard g = { pol.prohibit_dtd, 0, S_OK, pc->sax->internalSubset, pc->sax->startElementNs, pc->sax->endElementNs, 0, nullptr, nullptr, nullptr, {} };
    pc->_private = &g;
    pc->sax->internalSubset = guard_subset;
    PolicyScope ps(&pol);
    xmlDocPtr d = bytes.size() <= (size_t)INT_MAX
        ? xmlCtxtReadMemory(pc, bytes.data(), (int)bytes.size(), uri, NULL, options | XML_PARSE_NONET | XML_PARSE_NOWARNING | XML_PARSE_NOERROR | XML_PARSE_HUGE)
        : NULL;
    if (d && g.hit != S_OK) { xmlFreeDoc(d); d = NULL; }
    xmlFreeParserCtxt(pc);
    return d;
}
static void scan_parsed_xml_meta(std::string_view bytes, xmlDocPtr d,
                                 std::unordered_set<xmlNodePtr> &explicit_open,
                                 std::unordered_map<xmlNodePtr, std::vector<std::string>> &attr_ord,
                                 std::string &raw_dtd)
{
    /* Collect all parsed elements in document pre-order */
    std::vector<xmlNodePtr> elems;
    std::vector<xmlNodePtr> stk;
    for (xmlNodePtr c = d->last; c; c = c->prev) stk.push_back(c);
    while (!stk.empty()) {
        xmlNodePtr cur = stk.back(); stk.pop_back();
        if (cur->type == XML_ELEMENT_NODE) {
            elems.push_back(cur);
            for (xmlNodePtr c = cur->last; c; c = c->prev)
                if (c->type == XML_ELEMENT_NODE) stk.push_back(c);
        }
    }
    size_t ei = 0;
    for (size_t i = 0; i < bytes.size(); ) {
        if (bytes[i] != '<') { i++; continue; }
        if (bytes.compare(i, 9, "<![CDATA[") == 0) {
            size_t e = bytes.find("]]>", i + 9);
            i = (e == std::string::npos) ? bytes.size() : e + 3;
            continue;
        }
        if (bytes.compare(i, 4, "<!--") == 0) {
            size_t e = bytes.find("-->", i + 4);
            i = (e == std::string::npos) ? bytes.size() : e + 3;
            continue;
        }
        if (bytes.compare(i, 2, "<?") == 0) {
            size_t e = bytes.find("?>", i + 2);
            i = (e == std::string::npos) ? bytes.size() : e + 2;
            continue;
        }
        if (bytes.compare(i, 9, "<!DOCTYPE") == 0) {
            int br = 0; char dq = 0; size_t j = i + 9;
            while (j < bytes.size()) {
                char dc = bytes[j++];
                if (dq) { if (dc == dq) dq = 0; }
                else if (dc == '"' || dc == '\'') dq = dc;
                else if (dc == '[') br++;
                else if (dc == ']' && br > 0) br--;
                else if (dc == '>' && br == 0) break;
            }
            if (raw_dtd.empty()) {
                std::string_view raw = bytes.substr(i, j - i);
                std::string norm;
                norm.reserve(raw.size() + 16);
                for (size_t k = 0; k < raw.size(); k++) {
                    if (raw[k] == '\r') {
                        if (k + 1 < raw.size() && raw[k + 1] == '\n') k++;
                        norm += "\r\n";
                    } else if (raw[k] == '\n') {
                        norm += "\r\n";
                    } else {
                        norm += raw[k];
                    }
                }
                raw_dtd = std::move(norm);
            }
            i = j;
            continue;
        }
        if (bytes.compare(i, 2, "<!") == 0) {
            size_t e = bytes.find('>', i + 2);
            i = (e == std::string::npos) ? bytes.size() : e + 1;
            continue;
        }
        if (i + 1 < bytes.size() && bytes[i + 1] == '/') {
            size_t e = bytes.find('>', i + 2);
            i = (e == std::string::npos) ? bytes.size() : e + 1;
            continue;
        }
        /* Start tag: parse tag name, attribute order, and self-closing vs explicit open tag */
        size_t j = i + 1;
        while (j < bytes.size() && !isspace((unsigned char)bytes[j]) && bytes[j] != '>' && bytes[j] != '/') j++;
        std::vector<std::string> aord;
        bool self_close = false;
        while (j < bytes.size()) {
            size_t prev_j = j;
            while (j < bytes.size() && isspace((unsigned char)bytes[j])) j++;
            if (j >= bytes.size()) break;
            if (bytes[j] == '>') { j++; break; }
            if (bytes[j] == '/' && j + 1 < bytes.size() && bytes[j + 1] == '>') { self_close = true; j += 2; break; }
            size_t ns = j;
            while (j < bytes.size() && !isspace((unsigned char)bytes[j]) && bytes[j] != '=' && bytes[j] != '>' && bytes[j] != '/') j++;
            std::string aname(bytes.substr(ns, j - ns));
            while (j < bytes.size() && isspace((unsigned char)bytes[j])) j++;
            if (j < bytes.size() && bytes[j] == '=') {
                j++;
                while (j < bytes.size() && isspace((unsigned char)bytes[j])) j++;
                if (j < bytes.size() && (bytes[j] == '"' || bytes[j] == '\'')) {
                    char q = bytes[j++];
                    size_t qe = bytes.find(q, j);
                    j = (qe == std::string::npos) ? bytes.size() : qe + 1;
                    if (!aname.empty()) aord.push_back(std::move(aname));
                    continue;
                }
            }
            if (j == prev_j) j++;
        }
        if (ei < elems.size()) {
            xmlNodePtr el = elems[ei++];
            if (!self_close) explicit_open.insert(el);
            if (!aord.empty()) attr_ord[el] = std::move(aord);
        }
        i = (j > i) ? j : (i + 1);
    }
}

HRESULT Document::parse(std::string_view bytes, bool force_utf8, VARIANT_BOOL *ok)
{
    VARIANT_BOOL vf = VARIANT_FALSE;
    if (ok && !tt_probe_poke_copy(ok, &vf, sizeof(vf))) return E_POINTER;
    err_code = 0; err_reason.clear(); err_src.clear(); err_line = err_pos = 0;
    size_t s = 0;
    if (bytes.compare(0, 3, "\xEF\xBB\xBF") == 0) s = 3;
    while (s < bytes.size() && isspace((unsigned char)bytes[s])) s++;
    bool decl = bytes.compare(s, 5, "<?xml") == 0;
    /* Legacy DOMDocument / DOMDocument26 loadXML() allows leading whitespace before <?xml?> (domdoc.c:1576). */
    std::string_view raw_in = bytes;
    if (allow_leading_ws && force_utf8 && decl && s > 0 && bytes.compare(0, 3, "\xEF\xBB\xBF") != 0) {
        raw_in = bytes.substr(s);
        s = 0;
    }
    /* Windows MSXML does not support "Windows-936" as an XML encoding name (domdoc.c:11937). */
    if (!force_utf8 && decl) {
        std::string enc = declared_encoding(raw_in, s);
        if (!strcasecmp(enc.c_str(), "windows-936")) {
            err_code = (LONG)0xC00CE56E;
            err_reason = "System does not support the specified encoding.\r\n";
            if (!reset_empty()) return E_OUTOFMEMORY;
            url.clear();
            return S_FALSE;
        }
    }
    /* XML_PARSE_HUGE lifts libxml2's 10 MB text limit and raises its depth limit from 256 to 2048 levels
     * (MSXML 3.0 has none; MaxElementDepth is checked below). Leave XML_PARSE_NOBLANKS off so our
     * strip_blank_text_rec tracks ws_after / ws_only_elems / ws_indent_elems accurately for get_text & get_xml. */
    int opts = XML_PARSE_NONET | XML_PARSE_NOWARNING | XML_PARSE_NOERROR | XML_PARSE_HUGE |
               (resolve && !prohibit_dtd ? XML_PARSE_DTDLOAD : 0);
#if LIBXML_VERSION < 21300
    if (force_utf8) opts |= XML_PARSE_IGNORE_ENC;   /* else the declaration switches the decoder mid-document (2.13+ ignores it) */
#endif
    xmlParserCtxtPtr ctx = xmlNewParserCtxt();
    if (!ctx) return E_OUTOFMEMORY;
    /* external DTDs and entities: through msx_entity_loader with this document's switches, relative to its location */
    LoadPolicy pol = { resolve, prohibit_dtd };
    PolicyScope ps(&pol);
    std::string base = base_url(url);
    ParseGuard g = { prohibit_dtd, max_depth, S_OK, ctx->sax->internalSubset, ctx->sax->startElementNs, ctx->sax->endElementNs, 0, ctx->sax->notationDecl, ctx->sax->entityDecl, ctx->sax->unparsedEntityDecl, {}, force_utf8 };
    ctx->_private = &g;
    ctx->sax->internalSubset = guard_subset;
    ctx->sax->notationDecl = guard_notation;
    ctx->sax->entityDecl = guard_entity;
    ctx->sax->unparsedEntityDecl = guard_unparsed;
    ctx->sax->startElementNs = guard_start;
    ctx->sax->endElementNs = guard_end;
    /* Preserve raw \r/\n/\t inside quoted start-tag attribute values for MSXML6 NormalizeAttributeValues
     * while skipping comments, CDATA sections, PIs, and declarations verbatim so payloads are never altered. */
    std::string patched_bytes;
    std::string_view parse_src = raw_in;
    if ((ver >= 6 || preserve_ws) && force_utf8) {
        std::string_view src_b = raw_in;
        bool has_attr_ws = false;
        for (char ch : src_b) if (ch == '\r' || ch == '\n' || ch == '\t') { has_attr_ws = true; break; }
        if (has_attr_ws) {
            patched_bytes.reserve(src_b.size() + 32);
            bool in_tag = false, rewrote_any = false;
            char q = 0;
            for (size_t i = 0; i < src_b.size(); ) {
                if (!in_tag) {
                    if (src_b[i] == '<') {
                        if (src_b.compare(i, 9, "<![CDATA[") == 0) {
                            size_t e = src_b.find("]]>", i + 9);
                            size_t n = (e == std::string_view::npos) ? (src_b.size() - i) : (e + 3 - i);
                            patched_bytes.append(src_b.data() + i, n); i += n; continue;
                        }
                        if (src_b.compare(i, 4, "<!--") == 0) {
                            size_t e = src_b.find("-->", i + 4);
                            size_t n = (e == std::string_view::npos) ? (src_b.size() - i) : (e + 3 - i);
                            patched_bytes.append(src_b.data() + i, n); i += n; continue;
                        }
                        if (src_b.compare(i, 2, "<?") == 0) {
                            size_t e = src_b.find("?>", i + 2);
                            size_t n = (e == std::string_view::npos) ? (src_b.size() - i) : (e + 2 - i);
                            patched_bytes.append(src_b.data() + i, n); i += n; continue;
                        }
                        if (src_b.compare(i, 2, "<!") == 0) {
                            int br = 0; char dq = 0; size_t j = i + 2;
                            while (j < src_b.size()) {
                                char dc = src_b[j++];
                                if (dq) { if (dc == dq) dq = 0; }
                                else if (dc == '"' || dc == '\'') dq = dc;
                                else if (dc == '[') br++;
                                else if (dc == ']' && br > 0) br--;
                                else if (dc == '>' && br == 0) break;
                            }
                            patched_bytes.append(src_b.data() + i, j - i); i = j; continue;
                        }
                        if (i + 1 < src_b.size() && src_b[i + 1] != '/') in_tag = true;
                    }
                    patched_bytes.push_back(src_b[i++]);
                } else if (!q) {
                    char c = src_b[i++];
                    if (c == '"' || c == '\'') q = c;
                    else if (c == '>') in_tag = false;
                    patched_bytes.push_back(c);
                } else {
                    char c = src_b[i++];
                    if (c == q) { q = 0; patched_bytes.push_back(c); }
                    else if (c == '\r') {
                        if (i < src_b.size() && src_b[i] == '\n') i++;
                        patched_bytes.append("&#10;"); rewrote_any = true;
                    } else if (c == '\n') { patched_bytes.append("&#10;"); rewrote_any = true; }
                    else if (c == '\t') { patched_bytes.append("&#9;"); rewrote_any = true; }
                    else patched_bytes.push_back(c);
                }
            }
            if (rewrote_any) parse_src = patched_bytes;
        }
    }
    xmlDocPtr d = NULL;
    if (max_size && bytes.size() / 1024 > (size_t)max_size) g.hit = E_OUTOFMEMORY;   /* larger than MaxXMLSize (KB) */
    else if (parse_src.size() > (size_t)INT_MAX) g.hit = E_OUTOFMEMORY;
    /* UTF-16 needs its byte order mark: MSXML does not guess it from "<\0" */
    else if (!force_utf8 && bytes.size() >= 2 && bytes[0] == '<' && bytes[1] == 0) g.hit = 2;
    else d = xmlCtxtReadMemory(ctx, parse_src.data() ? parse_src.data() : "", (int)parse_src.size(), base.empty() ? NULL : base.c_str(), force_utf8 ? "UTF-8" : NULL, opts);
    if (!d || !xmlDocGetRootElement(d) || g.hit != S_OK) {
        const xmlError *e = xmlCtxtGetLastError(ctx);
        err_code = (LONG)0xC00CE501;   /* a generic MSXML parse error code; reason and position say more */
        err_reason = e && e->message ? e->message : "The document is empty or not well-formed.";
        if (g.hit == S_FALSE) err_reason = "DTD is prohibited.";
        else if (g.hit == 2 || g.hit == (HRESULT)0xC00CE556) { err_code = (LONG)0xC00CE556; err_reason = "Invalid at the top level of the document."; }
        else if (g.hit == (HRESULT)0xC00CE555) { err_code = (LONG)0xC00CE555; err_reason = "Only one top level element is allowed in an XML document."; }
        else if (g.hit == (HRESULT)0xC00CE01D) { err_code = (LONG)0xC00CE01D; err_reason = "Reference to undeclared namespace prefix."; }
        else if (g.hit == E_FAIL) { err_code = ver >= 6 ? (LONG)0xC00CE586 : (LONG)0x80004004; err_reason = "Element depth exceeds limit in MaxElementDepth property."; }
        else if (g.hit == E_OUTOFMEMORY) err_reason = "Document size exceeds limit in MaxXMLSize property.";
        else if ((d && !xmlDocGetRootElement(d)) || (e && e->code == XML_ERR_DOCUMENT_EMPTY)) {
            if (s < bytes.size() && bytes[s] != '<') { err_code = (LONG)0xC00CE556; err_reason = "Invalid at the top level of the document."; }   /* XML_E_INVALIDATROOTLEVEL */
            else { err_code = (LONG)0xC00CE558; err_reason = "XML document must have a top level element."; }   /* XML_E_MISSINGROOT */
        }
        err_line = e ? e->line : 0; err_pos = e ? e->int2 : 0;
        if (e && e->line > 0) {   /* the offending source line */
            size_t p = 0; for (int l = 1; l < e->line && p != std::string::npos; l++) { p = bytes.find('\n', p); if (p != std::string::npos) p++; }
            if (p != std::string_view::npos && p <= bytes.size()) err_src = std::string(bytes.substr(p, bytes.find('\n', p) - p));
        }
        /* MSXML's code and position (1-based column) for libxml2's error, which stands after the offending construct */
        size_t col = err_pos > 0 ? (size_t)err_pos - 1 : 0;   /* 0-based index of libxml2's column in err_src */
        auto back_to = [&](const char *what) { size_t k = err_src.rfind(what, col); return k == std::string::npos ? -1L : (long)k; };
        if (g.hit == S_FALSE) {   /* DTD prohibited (MSXML 6's default): at the DOCTYPE's name */
            err_code = (LONG)0xC00CE584;   /* XML_E_DTD_PROHIBITED */
            size_t q = bytes.find("<!DOCTYPE", s);
            if (q != std::string::npos) {
                for (q += 9; q < bytes.size() && isspace((unsigned char)bytes[q]); q++) {}
                size_t nl = bytes.rfind('\n', q ? q - 1 : 0);
                err_line = 1 + (LONG)std::count(bytes.begin(), bytes.begin() + (long)q, '\n');
                err_pos = (LONG)(q - (nl == std::string::npos || nl >= q ? 0 : nl + 1)) + 1;
            }
        }
        else if (g.hit != S_OK) {}
        else if (!e) {}
        else if (err_code == (LONG)0xC00CE558 || e->code == XML_ERR_TAG_NOT_FINISHED || e->code == XML_ERR_LTSLASH_REQUIRED) {   /* the end came too soon: no position */
            if (err_code != (LONG)0xC00CE558) err_code = (LONG)0xC00CE553;   /* an element left open */
            err_line = err_pos = 0;
        }
        else if (e->code == XML_ERR_TAG_NAME_MISMATCH) {   /* at the end tag's name */
            err_code = (LONG)0xC00CE56D;   /* XML_E_ENDTAGMISMATCH */
            if (long k = back_to("</"); k >= 0) err_pos = (LONG)k + 3;
        }
        else if (e->code == XML_ERR_ATTRIBUTE_REDEFINED) {   /* after the start tag that holds it twice */
            err_code = (LONG)0xC00CE554;   /* XML_E_DUPLICATEATTRIBUTE */
            if (size_t k = err_src.find('>', col); k != std::string::npos) err_pos = (LONG)k + 2;
        }
        else if (e->code == XML_ERR_UNDECLARED_ENTITY || e->code == XML_WAR_UNDECLARED_ENTITY) {   /* after the '&' */
            err_code = (LONG)0xC00CE002;   /* XML_E_UNDECLAREDENTITY */
            if (long k = back_to("&"); k >= 0) err_pos = (LONG)k + 2;
        }
        else if (e->code == XML_ERR_DOCUMENT_END) {   /* content after the root: a second element (at its name) or text */
            bool element = col + 1 < err_src.size() && err_src[col] == '<' && (isalpha((unsigned char)err_src[col + 1]) || err_src[col + 1] == '_' || err_src[col + 1] == ':');
            err_code = element ? (LONG)0xC00CE555 /* XML_E_MULTIPLEROOTS */ : (LONG)0xC00CE556;   /* XML_E_INVALIDATROOTLEVEL */
            if (element) err_pos++;
        }
        while (!err_reason.empty() && (err_reason.back() == '\n' || err_reason.back() == '\r')) err_reason.pop_back();
        err_reason += "\r\n";
        if (d) xmlFreeDoc(d);
        xmlFreeParserCtxt(ctx);
        if (!reset_empty()) return E_OUTOFMEMORY;   /* a failed load leaves an empty document, as in MSXML */
        url.clear();   /* get_url is S_FALSE after a failed load */
        return S_FALSE;
    }
    if (decl && d->standalone != -1) {   /* the declaration becomes a "xml" processing instruction before everything else */
        std::string pi = "version=\"" + std::string(d->version ? (const char *)d->version : "1.0") + "\"";
#if LIBXML_VERSION < 21400
        std::string decl_enc = declared_encoding(bytes, s);
        const xmlChar *enc = decl_enc.empty() ? NULL : (const xmlChar *)decl_enc.c_str();
#else
        const xmlChar *enc = xmlCtxtGetDeclaredEncoding(ctx);
#endif
        if (enc) pi += " encoding=\"" + std::string((const char *)enc) + "\"";
        if (d->standalone >= 0) pi += d->standalone ? " standalone=\"yes\"" : " standalone=\"no\"";
        if (xmlNodePtr n = xmlNewDocPI(d, (const xmlChar *)"xml", X(pi))) link_before((xmlNodePtr)d, n, d->children);
    }
    xmlFreeParserCtxt(ctx);
    std::unordered_set<xmlNodePtr> parsed_ws, parsed_ws_only, parsed_ws_indent, parsed_explicit_open;
    std::unordered_map<xmlNodePtr, std::vector<std::string>> parsed_attr_ord;
    std::string parsed_raw_dtd;
    if (raw_in.find('\0') == std::string_view::npos)
        scan_parsed_xml_meta(raw_in, d, parsed_explicit_open, parsed_attr_ord, parsed_raw_dtd);
    if (!preserve_ws) strip_blank_text_rec((xmlNodePtr)d, false, parsed_ws, parsed_ws_only, parsed_ws_indent);
    /* validateOnParse: a document with a DTD must be valid against it (schemas: see validate) */
    /* a DOCTYPE whose external DTD could not be read (a network URL: loads are local only) has
     * nothing to validate against: the document loads as if MSXML had fetched the DTD */
    bool have_dtd = (d->intSubset && d->intSubset->children) || d->extSubset;
    if (validate_on_parse && have_dtd) {
        std::string why;
        if (LONG code = validate_tree((xmlNodePtr)d, &why)) {
            err_code = code; err_reason = why + "\r\n";
            xmlFreeDoc(d);
            if (!reset_empty()) return E_OUTOFMEMORY;
            return S_FALSE;
        }
    }
    /* ... and against the schema of its namespace when a schema cache is set */
    if (validate_on_parse && schemas) {
        std::string why;
        LONG code = validate_schema((xmlNodePtr)d, &why);
        if (code != 0 && code != 1) {
            err_code = code; err_reason = why + "\r\n";
            xmlFreeDoc(d);
            if (!reset_empty()) return E_OUTOFMEMORY;
            return S_FALSE;
        }
    }
    ws_after.insert(parsed_ws.begin(), parsed_ws.end());
    ws_only_elems.insert(parsed_ws_only.begin(), parsed_ws_only.end());
    ws_indent_elems.insert(parsed_ws_indent.begin(), parsed_ws_indent.end());
    explicit_open_tags.insert(parsed_explicit_open.begin(), parsed_explicit_open.end());
    for (auto &kv : parsed_attr_ord) attr_order[kv.first] = std::move(kv.second);
    raw_dtd = std::move(parsed_raw_dtd);
    replace(d);
    dirty = false;
    dtd_order = std::move(g.dtd_order);
    VARIANT_BOOL vt = VARIANT_TRUE;
    if (ok && !tt_probe_poke_copy(ok, &vt, sizeof(vt))) return E_POINTER;
    return S_OK;
}
/* DTD validation; returns 0 or the MSXML error code of the first problem */
struct ValidationEntry { LONG ms_code; int prio; std::string msg; };
struct ValidationResult { std::vector<ValidationEntry> errs; };
static bool xml_text_is_ws(const xmlChar *s)
{
    if (!s) return true;
    for (; *s; ++s) {
        if (*s != ' ' && *s != '\t' && *s != '\r' && *s != '\n') return false;
    }
    return true;
}
static LONG map_dtd_error(int code, xmlNodePtr node, const char *msg, int *prio_out)
{
    /* MSXML validates while parsing: start-tag / present-attribute errors (prio 0) precede
     * missing required attributes (prio 1), which precede content-model errors (prio 2). */
    int prio = 0;
    LONG ms = (LONG)0xC00CE225; /* E_XML_INVALID */
    switch (code) {
    case XML_DTD_UNKNOWN_ELEM:      ms = (LONG)0xC00CE00D; break; /* element undeclared */
    case XML_DTD_UNKNOWN_ID:        ms = (LONG)0xC00CE00E; break; /* IDREF target not found */
    case XML_DTD_ROOT_NAME:         ms = (LONG)0xC00CE013; break; /* root name does not match DOCTYPE */
    case XML_DTD_UNKNOWN_ATTRIBUTE: ms = (LONG)0xC00CE015; break; /* attribute not declared */
    case XML_DTD_ATTRIBUTE_DEFAULT: ms = (LONG)0xC00CE016; break; /* fixed attribute mismatch */
    case XML_DTD_ATTRIBUTE_VALUE:   ms = (LONG)0xC00CE017; break; /* invalid attribute value */
    case XML_DTD_ID_REDEFINED:      ms = (LONG)0xC00CE200; break; /* duplicate ID */
    case XML_DTD_MISSING_ATTRIBUTE: ms = (LONG)0xC00CE020; prio = 1; break; /* required attribute missing */
    case XML_DTD_INVALID_CHILD:     ms = (LONG)0xC00CE014; prio = 2; break; /* invalid child in mixed content */
    case XML_DTD_NOT_PCDATA:        ms = (LONG)0xC00CE018; prio = 2; break; /* text not allowed */
    case XML_DTD_NOT_EMPTY: {
        prio = 2;
        bool has_text = false, has_elem = false;
        if (node) {
            for (xmlNodePtr c = node->children; c; c = c->next) {
                if (c->type == XML_ELEMENT_NODE) { has_elem = true; break; }
                if ((c->type == XML_TEXT_NODE || c->type == XML_CDATA_SECTION_NODE) && !xml_text_is_ws(c->content)) {
                    has_text = true; break;
                }
            }
        }
        ms = has_text && !has_elem ? (LONG)0xC00CE018 : (LONG)0xC00CE014;
        break;
    }
    case XML_DTD_CONTENT_MODEL: {
        prio = 2;
        bool has_text = false, has_elem = false;
        if (node) {
            for (xmlNodePtr c = node->children; c; c = c->next) {
                if (c->type == XML_ELEMENT_NODE) has_elem = true;
                else if ((c->type == XML_TEXT_NODE || c->type == XML_CDATA_SECTION_NODE) && !xml_text_is_ws(c->content)) has_text = true;
            }
        } else if (msg) {
            if (strstr(msg, "got (CDATA")) has_text = true;
            else if (strstr(msg, "got (")) has_elem = true;
        }
        if (!has_elem && !has_text) ms = (LONG)0xC00CE011;      /* XML_EMPTY_NOT_ALLOWED */
        else if (has_text) ms = (LONG)0xC00CE018;               /* XML_ILLEGAL_TEXT */
        else ms = (LONG)0xC00CE014;                             /* XML_INVALID_CONTENT */
        break;
    }
    default: break;
    }
    if (prio_out) *prio_out = prio;
    return ms;
}
static void validation_error(void *ctx, xml_error_arg e)
{
    ValidationResult *r = (ValidationResult *)ctx;
    if (!e || e->level < XML_ERR_ERROR) return;
    int prio = 0;
    std::string msg = e->message ? e->message : "";
    while (!msg.empty() && (msg.back() == '\n' || msg.back() == '\r')) msg.pop_back();
    LONG ms = map_dtd_error(e->code, (xmlNodePtr)e->node, msg.c_str(), &prio);
    r->errs.push_back({ ms, prio, std::move(msg) });
}
LONG Document::validate_tree(xmlNodePtr n, std::string *reason, std::vector<std::pair<LONG, std::string>> *all_out)
{
    xmlDocPtr d = n->doc;
    ValidationResult r;
    xmlValidCtxtPtr v = xmlNewValidCtxt();
    if (!v) return (LONG)E_OUTOFMEMORY;
    /* xmlValidateDocument reads the external subset itself when the load did not: never here. The load
     * read it when ResolveExternals allowed it; without it validation uses the internal subset, as MSXML. */
    LoadPolicy pol = { false, true };
    PolicyScope ps(&pol);
    xmlChar *sys = NULL, *pub = NULL;
    if (!d->extSubset && d->intSubset) { sys = (xmlChar *)d->intSubset->SystemID; pub = (xmlChar *)d->intSubset->ExternalID; d->intSubset->SystemID = d->intSubset->ExternalID = NULL; }
    xmlSetStructuredErrorFunc(&r, validation_error);
    int ok = n == (xmlNodePtr)d ? xmlValidateDocument(v, d) : xmlValidateElement(v, d, n);
    xmlSetStructuredErrorFunc(NULL, NULL);
    if (d->intSubset && (sys || pub)) { d->intSubset->SystemID = sys; d->intSubset->ExternalID = pub; }
    xmlFreeValidCtxt(v);
    if (ok) return 0;
    if (r.errs.empty()) {
        if (reason) *reason = "Validation failed.";
        return (LONG)0xC00CE225;
    }
    std::stable_sort(r.errs.begin(), r.errs.end(),
                     [](const ValidationEntry &a, const ValidationEntry &b) { return a.prio < b.prio; });
    if (reason) *reason = r.errs[0].msg;
    if (all_out) {
        all_out->clear();
        for (const auto &e : r.errs) all_out->push_back({ e.ms_code, e.msg.empty() ? "" : e.msg + "\r\n" });
    }
    return r.errs[0].ms_code;
}
HRESULT WINAPI Document::validateNode(IXMLDOMNode *n, IXMLDOMParseError **out)
{
    if (!n || !out || !tt_mem_writable(out, sizeof(void *))) return E_INVALIDARG;
    return validate_impl(n, out, false);
}
HRESULT Document::validate_impl(IXMLDOMNode *n, IXMLDOMParseError **out, bool allow_doc)
{
    IXMLDOMParseError *z = nullptr;
    if (out && !tt_probe_poke_copy(out, &z, sizeof(z))) return E_INVALIDARG;
    tt::SelfPin<IUnknown> self_pin(this);
    NodeProbe np(n && n != this ? n : NULL);
    DocMultiLock lock_(nullptr, this, np.ptr);
    LONG code = 0; std::string why;
    HRESULT hr = S_OK;
    xmlNodePtr x = n == this ? (xmlNodePtr)xdoc : unwrap_locked(np.ptr);
    if (!n) hr = E_INVALIDARG;
    else if (!x || x->doc != xdoc) hr = E_FAIL;
    else if (!allow_doc && (x->type == XML_DOCUMENT_NODE || x->type == XML_DTD_NODE ||
                            x->type == XML_DOCUMENT_TYPE_NODE || x->type == XML_DOCUMENT_FRAG_NODE)) {
        code = (LONG)0xC00CE208;
        why = "The node is neither valid nor invalid because no DTD/Schema declaration was found.";
        hr = S_FALSE;
    }
    else if (!xmlDocGetRootElement(xdoc)) { code = (LONG)0xC00CE223; why = "The document is not well-formed."; hr = S_FALSE; }   /* E_XML_NOTWF */
    else if (x->type == XML_ATTRIBUTE_NODE) {
        /* MSXML6 validateNode on attribute nodes succeeds if document is loaded */
        hr = S_OK;
    }
    else {
        bool dtd = xdoc->intSubset || xdoc->extSubset;
        /* Check duplicate DTD-declared ID attribute on detached element against existing document tree */
        if (dtd && !allow_doc && x->type == XML_ELEMENT_NODE && !x->parent && x->name) {
            for (xmlAttrPtr a = x->properties; a; a = a->next) {
                if (!a->name) continue;
                bool is_id = (a->atype == XML_ATTRIBUTE_ID);
                if (!is_id && xdoc->intSubset) {
                    xmlAttributePtr ad = xmlGetDtdAttrDesc(xdoc->intSubset, x->name, a->name);
                    if (ad && ad->atype == XML_ATTRIBUTE_ID) is_id = true;
                }
                if (!is_id && xdoc->extSubset) {
                    xmlAttributePtr ad = xmlGetDtdAttrDesc(xdoc->extSubset, x->name, a->name);
                    if (ad && ad->atype == XML_ATTRIBUTE_ID) is_id = true;
                }
                if (is_id) {
                    std::string idv = content((xmlNodePtr)a);
                    if (!idv.empty() && xmlGetID(xdoc, X(idv))) {
                        code = (LONG)0xC00CE200;
                        why = "ID already defined.";
                        hr = S_FALSE;
                        break;
                    }
                }
            }
        }
        if (hr == S_OK) {
            std::vector<std::pair<LONG, std::string>> all_errs;
            if (dtd && (code = validate_tree(x, &why, multi_errors ? &all_errs : nullptr))) {
                hr = S_FALSE;
                if (out) {
                    IXMLDOMParseError *pe = new (std::nothrow) ParseError(code, 0, 0, code ? why + "\r\n" : "", "", url, std::move(all_errs));
                    if (!pe) return E_OUTOFMEMORY;
                    if (!tt_probe_poke_copy(out, &pe, sizeof(pe))) { pe->Release(); return E_INVALIDARG; }
                    return hr;
                }
            } else {
                LONG sc = validate_schema(x, &why);
                if (sc == 1 && !dtd) { code = (LONG)0xC00CE224; why = "No DTD or schema to validate against."; hr = S_FALSE; }   /* E_XML_NODTD */
                else if (sc > 1 || sc < 0) { code = sc; hr = S_FALSE; }
            }
        }
    }
    if (out) {
        IXMLDOMParseError *pe = new (std::nothrow) ParseError(code, 0, 0, code ? why + "\r\n" : "", "", url);
        if (!pe) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(out, &pe, sizeof(pe))) { pe->Release(); return E_INVALIDARG; }
    }
    return hr;
}
HRESULT WINAPI Document::load(VARIANT src, VARIANT_BOOL *ok)
{
    VARIANT_BOOL vf = VARIANT_FALSE;
    if (ok && !tt_probe_poke_copy(ok, &vf, sizeof(vf))) return E_INVALIDARG;
    tt::SelfPin<IUnknown> self_pin(this);
    /* extract input (file I/O, SAFEARRAY, guest IStream/IXMLDOMNode COM calls) completely OUTSIDE msx_lock */
    std::string bytes, new_url;
    tt::TryBuf sa_bytes;
    bool use_sa_bytes = false;
    bool set_url = false, clear_url = false, force_utf8 = false;
    LONG load_err = 0;
    const char *load_reason = NULL;
    if ((src.vt & VT_BYREF) && !src.byref) return E_INVALIDARG;
    tt::CallRefs var_refs;
    auto *sp = new (std::nothrow) VARIANT;
    if (!sp) return E_OUTOFMEMORY;
    tt_VariantInit(sp);
    var_refs.hold(sp, free_var_box_safe);
    if (tt_VariantCopyInd_(sp, &src) < 0) return E_INVALIDARG;
    VARIANT &s = *sp;
    if (s.vt == VT_BSTR) {
        std::string p = utf8(s.bstrVal);
        var_refs.undo(sp);
        if (!strncasecmp(p.c_str(), "http://", 7) || !strncasecmp(p.c_str(), "https://", 8)) {
            set_url = true; new_url = p;
            load_err = (LONG)0x800C0005; load_reason = "Network loads are not supported.";
        } else {
            FILE *f = open_url(p);
            if (!f) {
                clear_url = true;
                load_err = (LONG)0x800C0006; load_reason = "The system cannot locate the object specified.";
            } else {
                /* MSXML reads the file through CreateFile, which leaves the last error at 0 on success: WiX's dutil
                 * checks GetLastError() after selectNodes (ExitOnLastError), so a stale error from an earlier
                 * file probe made Burn's bootstrapper fail to load its localization (bug) */
                tt_set_last_error(0);
                bytes = read_all(f);
                set_url = true; new_url = p;
            }
        }
    } else if (s.vt == (VT_ARRAY | VT_UI1) && s.parray) {
        HRESULT hr = read_byte_safearray(s.parray, &sa_bytes);
        var_refs.undo(sp);
        if (hr < 0) return hr;
        use_sa_bytes = true;
    } else if ((s.vt == VT_UNKNOWN || s.vt == VT_DISPATCH) && s.punkVal) {
        tt::CallRefs refs;
        IUnknown *src_unk = s.punkVal;
        s.vt = VT_EMPTY;
        s.punkVal = NULL;
        refs.hold(src_unk, release_com_safe);
        var_refs.undo(sp);
        if (!probe_com_slots3(src_unk)) return E_INVALIDARG;
        ISequentialStream_ *st = NULL;
        HRESULT qhr = qi_guest_local(src_unk, IID_IStream_, (void **)&st);
        if (qhr < 0) qhr = qi_guest_local(src_unk, IID_ISequentialStream_, (void **)&st);
        if (qhr < 0 || !st) {
            /* another DOM document: copy its XML */
            IXMLDOMNode *n = NULL;
            qhr = qi_guest_local(src_unk, IID_Node, (void **)&n);
            if (qhr >= 0 && n) refs.hold(n, release_com_safe);
            if (qhr >= 0 && tt_probe_com_iface(n, 35, true)) {
                BSTR x = NULL;
                { tt::AppCall app; n->get_xml(&x); }
                if (x) refs.hold(x, free_bstr_safe);
                refs.undo(n);
                bytes = utf8(x);
                force_utf8 = true;
            } else {
                return E_INVALIDARG;
            }
        } else {
            release_com_safe(st);
            HRESULT hr = tt_msxml_read_stream(src_unk, &bytes);
            if (hr < 0) return hr;   /* *ok stays VARIANT_FALSE */
            clear_url = true;
        }
    } else { return E_INVALIDARG; }
    LOCK;
    if (set_url) url = new_url;
    else if (clear_url) url.clear();
    if (load_err) { err_code = load_err; err_reason = load_reason; return S_FALSE; }
    std::string_view view = use_sa_bytes
        ? std::string_view(sa_bytes.data() ? sa_bytes.data() : "", sa_bytes.size())
        : std::string_view(bytes);
    return parse(view, force_utf8, ok);
}
/* the document as save() writes it: in its declaration's encoding, CRLF line ends */
bool Document::save_bytes(std::string *crlf_out)
{
    std::string &crlf = *crlf_out;
    /* the encoding named by the <?xml?> declaration (UTF-8 without one); the declaration itself is
     * the document's first child and is written like any other node */
    std::string enc = "UTF-8";
    if (is_xml_decl(xdoc->children)) {
        std::string d = content(xdoc->children);
        size_t e = d.find("encoding=");
        if (e != std::string::npos && e + 9 < d.size()) {
            size_t end = d.find(d[e + 9], e + 10);
            if (end != std::string::npos) enc = d.substr(e + 10, end - e - 10);
        }
    }
    xmlBufferPtr buf = xmlBufferCreate();
    if (!buf) return false;
    xmlSaveCtxtPtr sc = xmlSaveToBuffer(buf, enc.c_str(), XML_SAVE_NO_DECL);
    if (!sc) { enc = "UTF-8"; sc = xmlSaveToBuffer(buf, "UTF-8", XML_SAVE_NO_DECL); }   /* an encoding libxml2 does not know */
    if (!sc) { xmlBufferFree(buf); return false; }
    xmlSaveDoc(sc, xdoc);
    xmlSaveClose(sc);
    const xmlChar *bc = xmlBufferContent(buf);
    if (!bc) { xmlBufferFree(buf); return false; }
    std::string out((const char *)bc, (size_t)xmlBufferLength(buf));
    xmlBufferFree(buf);
    /* MSXML writes CRLF line ends (in 16-bit units for UTF-16) */
    if (out.size() >= 2 && ((unsigned char)out[0] == 0xFF && (unsigned char)out[1] == 0xFE)) {
        for (size_t i = 0; i + 1 < out.size(); i += 2) { if (out[i] == '\n' && !out[i + 1]) crlf.append("\r\0", 2); crlf.append(out, i, 2); }
    } else if (out.size() >= 2 && ((unsigned char)out[0] == 0xFE && (unsigned char)out[1] == 0xFF)) {
        for (size_t i = 0; i + 1 < out.size(); i += 2) { if (!out[i] && out[i + 1] == '\n') crlf.append("\0\r", 2); crlf.append(out, i, 2); }
    } else for (char c : out) { if (c == '\n') crlf += '\r'; crlf += c; }
    return true;
}
HRESULT WINAPI Document::save(VARIANT dst_in)
{
    if ((dst_in.vt & VT_BYREF) && !dst_in.byref) return E_INVALIDARG;
    tt::SelfPin<IUnknown> self_pin(this);
    tt::CallRefs var_refs;
    auto *dstp = new (std::nothrow) VARIANT;
    if (!dstp) return E_OUTOFMEMORY;
    tt_VariantInit(dstp);
    var_refs.hold(dstp, free_var_box_safe);
    if (tt_VariantCopyInd_(dstp, &dst_in) < 0) return E_INVALIDARG;
    VARIANT &dst = *dstp;
    if (dst.vt == VT_BSTR) {
        std::string crlf;
        {
            LOCK;
            if (!save_bytes(&crlf)) return E_OUTOFMEMORY;
        }
        DWORD e = tt_save_file(dst.bstrVal, crlf.data(), crlf.size());
        return e ? (HRESULT)(0x80070000u | e) : S_OK;   /* HRESULT_FROM_WIN32 (inferred) */
    }
    if ((dst.vt == VT_UNKNOWN || dst.vt == VT_DISPATCH) && dst.punkVal) {
        tt::CallRefs refs;
        IUnknown *dst_unk = dst.punkVal;
        dst.vt = VT_EMPTY;
        dst.punkVal = NULL;
        refs.hold(dst_unk, release_com_safe);
        if (!probe_com_slots3(dst_unk)) return E_INVALIDARG;
        ISequentialStream_ *st = NULL;
        HRESULT qhr = qi_guest_local(dst_unk, IID_IStream_, (void **)&st);
        if (qhr < 0) qhr = qi_guest_local(dst_unk, IID_ISequentialStream_, (void **)&st);
        if (qhr >= 0 && st) refs.hold(st, release_com_safe);
        if (qhr < 0 || !tt_probe_com_iface(st, 5, true)) {
            if (qhr >= 0 && st) refs.undo(st);
            IXMLDOMDocument *other = NULL;
            qhr = qi_guest_local(dst_unk, IID_Document, (void **)&other);
            if (qhr >= 0 && other) refs.hold(other, release_com_safe);
            if (qhr >= 0 && tt_probe_com_iface(other, 66, true)) {   /* save into another DOM document */
                BSTR x = NULL; get_xml(&x);
                if (x) refs.hold(x, free_bstr_safe);
                VARIANT_BOOL ok;
                { tt::AppCall app; other->loadXML(x, &ok); }
                return S_OK;
            }
            return E_INVALIDARG;
        }
        std::string crlf;
        bool got = false;
        {
            LOCK;
            got = save_bytes(&crlf);
        }
        if (!got) return E_OUTOFMEMORY;
        return write_stream_all(st, crlf);
    }
    return E_INVALIDARG;
}
HRESULT WINAPI Document::PersistTearOff::Load(IUnknown *st)
{
    if (!st || !probe_com_slots3(st)) return E_INVALIDARG;
    tt::SelfPin<IUnknown> self_pin(owner);
    std::string bytes;
    HRESULT hr = tt_msxml_read_stream(st, &bytes);
    if (hr < 0) return hr;
    LOCK;
    owner->url.clear();
    VARIANT_BOOL ok = VARIANT_FALSE;
    owner->parse(bytes, false, &ok);
    if (ok == VARIANT_TRUE) return S_OK;
    return owner->err_code ? (HRESULT)owner->err_code : (HRESULT)0xC00CE556;
}
HRESULT WINAPI Document::PersistTearOff::Save(IUnknown *st, BOOL clear_dirty)
{
    if (!st || !probe_com_slots3(st)) return E_INVALIDARG;
    tt::SelfPin<IUnknown> self_pin(owner);
    tt::CallRefs refs;
    ISequentialStream_ *ss = NULL;
    HRESULT qhr = qi_guest_local(st, IID_IStream_, (void **)&ss);
    if (qhr < 0) qhr = qi_guest_local(st, IID_ISequentialStream_, (void **)&ss);
    if (qhr >= 0 && ss) refs.hold(ss, release_com_safe);
    if (qhr < 0 || !tt_probe_com_iface(ss, 5, true)) return E_INVALIDARG;
    std::string crlf;
    bool got = false;
    {
        LOCK;
        got = owner->save_bytes(&crlf);
    }
    if (!got) return E_OUTOFMEMORY;
    HRESULT hr = write_stream_all(ss, crlf);
    refs.undo(ss);
    if (hr >= 0 && clear_dirty) { LOCK; owner->dirty = false; }
    return hr;
}
HRESULT WINAPI Document::get_parseError(IXMLDOMParseError **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_INVALIDARG;
    IXMLDOMParseError *pe = nullptr;
    {
        LOCK;
        pe = new (std::nothrow) ParseError(err_code, err_line, err_pos, err_reason, err_src, url, {}, ver >= 4);
    }
    if (!pe) return E_OUTOFMEMORY;
    if (!tt_probe_poke_copy(out, &pe, sizeof(pe))) { pe->Release(); return E_INVALIDARG; }
    return S_OK;
}
HRESULT WINAPI Document::get_implementation(IXMLDOMImplementation **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_INVALIDARG;
    IXMLDOMImplementation *impl = new (std::nothrow) Implementation();
    if (!impl) return E_OUTOFMEMORY;
    if (!tt_probe_poke_copy(out, &impl, sizeof(impl))) { impl->Release(); return E_INVALIDARG; }
    return S_OK;
}
HRESULT WINAPI Document::getElementsByTagName(BSTR name, IXMLDOMNodeList **out)
{
    if (!out || !name) return E_INVALIDARG;
    IXMLDOMNodeList *nil = nullptr;
    if (!tt_probe_poke_copy(out, &nil, sizeof(nil))) return E_POINTER;
    std::string tag;
    if (!safe_utf8(name, &tag)) return E_INVALIDARG;
    IXMLDOMNodeList *nl = nullptr;
    {
        LOCK;
        std::vector<xmlNodePtr> v; elements_by_tag((xmlNodePtr)xdoc, tag, v);
        nl = static_list(v, this);
    }
    return msx_poke_com(out, nl);
}

template <int V, bool FT, bool LeadWs = false> HRESULT create_document(const GUID &iid, void **out)
{
    Document *d = new (std::nothrow) Document();   /* the constructor registers the wrapper under wrappers_lock */
    if (!d || !d->xdoc) { if (d) d->Release(); return E_OUTOFMEMORY; }
    d->set_version(V, FT, LeadWs);
    IXMLDOMDocument *to = wrap_doc(d);
    d->Release();
    if (!to) return E_OUTOFMEMORY;
    HRESULT hr = to->QueryInterface(iid, out);
    to->Release();
    return hr;
}

/* ---- XSLTemplate / XSLProcessor ---- */
MSX_GUID(IID_XSLTemplate, 0x2933bf93, 0x7b36, 0x11d2, 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60);
MSX_GUID(IID_XSLProcessor, 0x2933bf92, 0x7b36, 0x11d2, 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60);
struct IXSLProcessor;
#define M virtual HRESULT WINAPI
struct IXSLTemplate : IDispatch { M putref_stylesheet(IXMLDOMNode *) = 0; M get_stylesheet(IXMLDOMNode **) = 0; M createProcessor(IXSLProcessor **) = 0; };
struct IXSLProcessor : IDispatch {
    M put_input(VARIANT) = 0; M get_input(VARIANT *) = 0; M get_ownerTemplate(IXSLTemplate **) = 0; M setStartMode(BSTR, BSTR) = 0;
    M get_startMode(BSTR *) = 0; M get_startModeURI(BSTR *) = 0; M put_output(VARIANT) = 0; M get_output(VARIANT *) = 0;
    M transform(VARIANT_BOOL *) = 0; M reset() = 0; M get_readyState(LONG *) = 0; M addParameter(BSTR, VARIANT, BSTR) = 0;
    M addObject(IDispatch *, BSTR) = 0; M get_stylesheet(IXMLDOMNode **) = 0;
};
#undef M
static constexpr tt::DispMember kIXSLTemplate[] = {
    tt::disp_putref<&IXSLTemplate::putref_stylesheet>("stylesheet", 2), TT_DISP_GET(IXSLTemplate, stylesheet, 2),
    TT_DISP_METHOD(IXSLTemplate, createProcessor, "", 3),
};
static constexpr tt::DispMember kIXSLProcessor[] = {
    tt::disp_put<&IXSLProcessor::put_input>("input", 2), TT_DISP_GET(IXSLProcessor, input, 2),
    TT_DISP_GET(IXSLProcessor, ownerTemplate, 3), TT_DISP_METHOD(IXSLProcessor, setStartMode, " p uri=", 4),
    TT_DISP_GET(IXSLProcessor, startMode, 5), TT_DISP_GET(IXSLProcessor, startModeURI, 6),
    tt::disp_put<&IXSLProcessor::put_output>("output", 7), TT_DISP_GET(IXSLProcessor, output, 7),
    TT_DISP_METHOD(IXSLProcessor, transform, "", 8), TT_DISP_METHOD(IXSLProcessor, reset, "", 9),
    TT_DISP_GET(IXSLProcessor, readyState, 10), TT_DISP_METHOD(IXSLProcessor, addParameter, " p var uri=", 11),
    TT_DISP_METHOD(IXSLProcessor, addObject, " obj uri", 12), TT_DISP_GET(IXSLProcessor, stylesheet, 13),
};
DOM_TABLE(IXSLTemplate, nullptr);
DOM_TABLE(IXSLProcessor, nullptr);
#define XSL_DISPATCH(I) \
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(UINT))) return E_POINTER; *n = 1; return S_OK; } \
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **t) override { return make_msx_typeinfo(i, IID_IDispatch_, "IDispatch", t); } \
    TT_DISPATCH_BY_NAME(I, kDom<I>) \
    const tt::DispTable *msx_disp_table() const { return &kDom<I>; }

struct XslTemplate final : IXSLTemplate {
    LONG refs = 1;
    MsxDispExTearOff<XslTemplate> dispex_to{ this };
    __attribute__((always_inline)) MiscLock msx_acquire_lock() { return MiscLock(); }
    IXMLDOMNode *sheet = NULL;            /* the stylesheet node as given (one of our wrappers, kept alive) */
    std::shared_ptr<CompiledSheet> compiled; /* compiled once, shared by every processor of this template */
    XsltRun cfg = {};                     /* the stylesheet document's switches when it was set */
    IXMLDOMNode *detach_locked() { compiled.reset(); IXMLDOMNode *old = sheet; sheet = NULL; return old; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof *out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_probe_peek_copy(&g, piid, sizeof(GUID))) return E_POINTER;
        if (same(g, IID_IUnknown_) || same(g, IID_IDispatch_) || same(g, IID_XSLTemplate)) { AddRef(); return qi_poke_out(out, this); }
        if (same(g, IID_IDispatchEx_)) { AddRef(); return qi_poke_out(out, static_cast<IDispatchEx_ *>(&dispex_to)); }
        if (HRESULT fhr = tt_com_qi_ftm(this, g, out); fhr != E_NOINTERFACE) return fhr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD({
            IXMLDOMNode *old = NULL;
            { LOCK; old = detach_locked(); }
            if (old) old->Release();
            delete this;
        });
        return (ULONG)r;
    }
    XSL_DISPATCH(IXSLTemplate)
    HRESULT WINAPI putref_stylesheet(IXMLDOMNode *n) override
    {
        if (!n) {
            IXMLDOMNode *old = NULL;
            { LOCK; old = detach_locked(); }
            if (old) old->Release();
            return S_OK;
        }
        tt::SelfPin<IUnknown> self_pin(this);
        NodeProbe np(n);
        IXMLDOMNode *old = NULL;
        HRESULT hr = S_OK;
        xsltStylesheetPtr c = NULL;
        XsltRun new_cfg = {};
        {
            DocMultiLock dlock(nullptr, nullptr, np.ptr);
            xmlNodePtr x = unwrap_locked(np.ptr);
            if (!x) return E_FAIL;
            /* the template is shared between threads: MSXML takes only a FreeThreadedDOMDocument's nodes */
            Document *owner = (Document *)x->doc->_private;
            if (!owner || !owner->free_threaded) return E_FAIL;
            c = xslt_compile(x, &hr);
            if (!c) return hr;
            new_cfg = xslt_settings(x->doc);
        }
        auto cs = tt::try_make_shared<CompiledSheet>(c);
        if (!cs) { xslt.free_style(c); return E_OUTOFMEMORY; }
        {
            LOCK;
            old = detach_locked();
            compiled = std::move(cs);
            sheet = np.ptr;
            sheet->AddRef();   /* np.ptr is verified our own NodeImpl wrapper (atomic AddRef, no guest code) */
            cfg = new_cfg;
        }
        if (old) old->Release();
        return S_OK;
    }
    HRESULT WINAPI get_stylesheet(IXMLDOMNode **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_INVALIDARG;
        IXMLDOMNode *s = NULL;
        {
            LOCK;
            s = sheet;
            if (s) s->AddRef();   /* sheet is our own NodeImpl wrapper */
        }
        *out = s;
        return S_OK;
    }
    HRESULT WINAPI createProcessor(IXSLProcessor **out) override;
};

MSX_GUID(IID_IResponse_, 0xD97A6DA0, 0xA864, 0x11CF, 0x83, 0xBE, 0x00, 0xA0, 0xC9, 0x0C, 0x2B, 0xD8);
struct IResponse_ : IDispatch {
    virtual HRESULT WINAPI s7() = 0; virtual HRESULT WINAPI s8() = 0;
    virtual HRESULT WINAPI s9() = 0; virtual HRESULT WINAPI s10() = 0;
    virtual HRESULT WINAPI s11() = 0; virtual HRESULT WINAPI s12() = 0;
    virtual HRESULT WINAPI s13() = 0; virtual HRESULT WINAPI s14() = 0;
    virtual HRESULT WINAPI s15() = 0; virtual HRESULT WINAPI s16() = 0;
    virtual HRESULT WINAPI s17() = 0; virtual HRESULT WINAPI s18() = 0;
    virtual HRESULT WINAPI s19() = 0; virtual HRESULT WINAPI s20() = 0;
    virtual HRESULT WINAPI BinaryWrite(VARIANT input) = 0;
};

static void msxml_drain_retired_xsl(void);
TT_RETIRE_DRAIN_HOOK(g_msxml_xsl_drain_hook, msxml_drain_retired_xsl)

struct XslProcessor final : IXSLProcessor {
    LONG refs = 1;
    XslTemplate *tpl;
    __attribute__((always_inline)) MiscLock msx_acquire_lock() { return MiscLock(); }
    /* dedicated leaf mutex for guest-facing input/output COM pointers (never nested with msx_lock) */
    pthread_mutex_t io_lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t io_cv = PTHREAD_COND_INITIALIZER;
    struct IoPinRec { XslProcessor *proc; IUnknown *obj; uint64_t fid; IoPinRec *next_retired = nullptr; };
    struct ExtPinsGuard { XslProcessor *proc; std::vector<IoPinRec *> recs; ExtPinsGuard *next_retired = nullptr; };
    static inline IoPinRec *retired_io_pins = nullptr;
    static inline ExtPinsGuard *retired_ext_guards = nullptr;
    static void retire_io_pin(IoPinRec *rec)
    {
        IoPinRec *h = __atomic_load_n(&retired_io_pins, __ATOMIC_RELAXED);
        do { rec->next_retired = h; }
        while (!__atomic_compare_exchange_n(&retired_io_pins, &h, rec, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_msxml_xsl_drain_hook);
    }
    static void retire_ext_guard(ExtPinsGuard *g)
    {
        ExtPinsGuard *h = __atomic_load_n(&retired_ext_guards, __ATOMIC_RELAXED);
        do { g->next_retired = h; }
        while (!__atomic_compare_exchange_n(&retired_ext_guards, &h, g, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_msxml_xsl_drain_hook);
    }
    static void drain_retired_io_pins()
    {
        if (__builtin_expect(!__atomic_load_n(&retired_io_pins, __ATOMIC_ACQUIRE) &&
                             !__atomic_load_n(&retired_ext_guards, __ATOMIC_ACQUIRE), 1))
            return;
        if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
            tt_retire_drain_mark(&g_msxml_xsl_drain_hook);
            return;
        }
        if (__builtin_expect(__atomic_load_n(&retired_io_pins, __ATOMIC_ACQUIRE) != nullptr, 0)) {
            tt::UnwindUndo repush(nullptr, [](void *p) {
                auto *rem = static_cast<IoPinRec *>(p);
                if (!rem) return;
                IoPinRec *tail = rem;
                while (tail->next_retired) tail = tail->next_retired;
                IoPinRec *h = __atomic_load_n(&retired_io_pins, __ATOMIC_RELAXED);
                do { tail->next_retired = h; }
                while (!__atomic_compare_exchange_n(&retired_io_pins, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
                tt_retire_drain_mark(&g_msxml_xsl_drain_hook);
            }, /*at_end=*/true);
            IoPinRec *list = nullptr;
            {
                tt::NoStop ns;
                list = __atomic_exchange_n(&retired_io_pins, (IoPinRec *)nullptr, __ATOMIC_ACQ_REL);
                repush.held(list);
            }
            while (list) {
                IoPinRec *cur = list;
                {
                    tt::NoStop ns;
                    list = cur->next_retired;
                    cur->next_retired = nullptr;
                    repush.held(list);
                }
                delete cur;
            }
            repush.end();
        }
        if (__builtin_expect(__atomic_load_n(&retired_ext_guards, __ATOMIC_ACQUIRE) != nullptr, 0)) {
            tt::UnwindUndo repush(nullptr, [](void *p) {
                auto *rem = static_cast<ExtPinsGuard *>(p);
                if (!rem) return;
                ExtPinsGuard *tail = rem;
                while (tail->next_retired) tail = tail->next_retired;
                ExtPinsGuard *h = __atomic_load_n(&retired_ext_guards, __ATOMIC_RELAXED);
                do { tail->next_retired = h; }
                while (!__atomic_compare_exchange_n(&retired_ext_guards, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
                tt_retire_drain_mark(&g_msxml_xsl_drain_hook);
            }, /*at_end=*/true);
            ExtPinsGuard *list = nullptr;
            {
                tt::NoStop ns;
                list = __atomic_exchange_n(&retired_ext_guards, (ExtPinsGuard *)nullptr, __ATOMIC_ACQ_REL);
                repush.held(list);
            }
            while (list) {
                ExtPinsGuard *cur = list;
                {
                    tt::NoStop ns;
                    list = cur->next_retired;
                    cur->next_retired = nullptr;
                    repush.held(list);
                }
                delete cur;
            }
            repush.end();
        }
    }
    std::vector<IoPinRec *> io_pinners;
    IXMLDOMNode *input = NULL;
    IUnknown *output = NULL;          /* stream, IResponse, or DOM document given to put_output */
    IUnknown *output_extra = NULL;    /* secondary stream ref (Windows MSXML holds 2 refs on stream output) */
    bool output_is_response = false;
    BSTR outstr = NULL;               /* the result when no output object is set */
    std::vector<XslParam> params;
    std::vector<XslExtObj> ext_objs;  /* guarded by io_lock + io_pinners (guest IDispatch*) */
    std::string mode, mode_uri;
    LONG state = 0;                   /* READYSTATE_UNINITIALIZED until a transform completes */
    XslProcessor(XslTemplate *t) : tpl(t) { t->AddRef(); }
    ~XslProcessor() { pthread_cond_destroy(&io_cv); pthread_mutex_destroy(&io_lock); }
    void unpin_io_rec_locked(IoPinRec *rec)
    {
        for (size_t i = 0; i < io_pinners.size(); i++) {
            if (io_pinners[i] == rec) {
                io_pinners.erase(io_pinners.begin() + (long)i);
                break;
            }
        }
        pthread_cond_broadcast(&io_cv);
    }
    static void io_pin_undo(void *p)
    {
        if (!p) return;
        auto *rec = static_cast<IoPinRec *>(p);
        tt_mutex_lock_plain(&rec->proc->io_lock);
        rec->proc->unpin_io_rec_locked(rec);
        tt_mutex_unlock_plain(&rec->proc->io_lock);
        retire_io_pin(rec);
    }
    HRESULT pin_and_addref_io(bool want_output, IUnknown **out_obj, bool *out_is_resp = nullptr)
    {
        drain_retired_io_pins();
        *out_obj = NULL;
        tt::SelfPin<IUnknown> spin(this);
        IoPinRec *rec = nullptr;
        IUnknown *obj = nullptr;
        uint64_t self = tt_fiber_id();
        tt::UnwindUndo pin_unwind(nullptr, io_pin_undo, true);
        {
            tt::ScopedLock l(io_lock);
            obj = want_output ? output : (IUnknown *)input;
            if (out_is_resp) *out_is_resp = output_is_response;
            if (obj) {
                rec = new (std::nothrow) IoPinRec{ this, obj, self };
                if (!rec || !tt::try_vec_grow(io_pinners, io_pinners.size() + 1u)) { delete rec; return E_OUTOFMEMORY; }
                io_pinners.push_back(rec);
                pin_unwind.held(rec);
            }
        }
        if (!obj) return S_OK;
        { tt::AppCall app; obj->AddRef(); }
        {
            tt::ScopedLock l(io_lock);
            unpin_io_rec_locked(rec);
            pin_unwind.end();
        }
        delete rec;
        *out_obj = obj;
        return S_OK;
    }
    void wait_io_unpinned_locked(IUnknown *old, uint64_t self)
    {
        if (!old) return;
        for (;;) {
            if (tt_process_only_exiter()) break;
            bool busy = false;
            for (const IoPinRec *p : io_pinners) {
                if (p->obj == old && p->fid != self) { busy = true; break; }
            }
            if (!busy) break;
            tt_cond_wait_look(&io_cv, &io_lock);
        }
    }
    MsxDispExTearOff<XslProcessor> dispex_to{ this };
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof *out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_probe_peek_copy(&g, piid, sizeof(GUID))) return E_POINTER;
        if (same(g, IID_IUnknown_) || same(g, IID_IDispatch_) || same(g, IID_XSLProcessor)) { AddRef(); return qi_poke_out(out, this); }
        if (same(g, IID_IDispatchEx_)) { AddRef(); return qi_poke_out(out, static_cast<IDispatchEx_ *>(&dispex_to)); }
        if (HRESULT fhr = tt_com_qi_ftm(this, g, out); fhr != E_NOINTERFACE) return fhr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD({
            IXMLDOMNode *in = input;
            IUnknown *oe = output_extra;
            IUnknown *o = output;
            BSTR os = outstr;
            XslTemplate *t = tpl;
            std::vector<IDispatch *> exts;
            exts.reserve(ext_objs.size());
            for (auto &eo : ext_objs) if (eo.disp) exts.push_back(eo.disp);
            ext_objs.clear();
            input = NULL; output_extra = NULL; output = NULL; outstr = NULL; tpl = NULL;
            delete this;
            tt::CallRefs refs;
            if (t) refs.hold(t, [](void *p) { static_cast<XslTemplate *>(p)->Release(); });
            if (os) refs.hold(os, free_bstr_safe);
            if (o) refs.hold(o, release_com_safe);
            if (oe) refs.hold(oe, release_com_safe);
            if (in) refs.hold(in, release_com_safe);
            for (IDispatch *d : exts) refs.hold(d, release_com_safe);
        });
        return (ULONG)r;
    }
    XSL_DISPATCH(IXSLProcessor)
    HRESULT WINAPI put_input(VARIANT v) override
    {
        tt::SelfPin<IUnknown> self_pin(this);
        tt::CallRefs refs;
        auto *sv = new (std::nothrow) VARIANT;
        if (!sv) return E_OUTOFMEMORY;
        tt_VariantInit(sv);
        refs.hold(sv, free_var_box_safe);
        HRESULT chr;
        { tt::AppCall app; chr = tt_VariantCopyInd_(sv, &v); }
        if (chr < 0) return E_INVALIDARG;
        IXMLDOMNode *n = NULL;
        HRESULT hr;
        if ((sv->vt == VT_UNKNOWN || sv->vt == VT_DISPATCH) && sv->punkVal) {
            if (!probe_com_slots3(sv->punkVal)) hr = E_INVALIDARG;
            else {
                hr = qi_guest_local(sv->punkVal, IID_Node, (void **)&n);
                if (hr >= 0 && !probe_com_slots3(n)) { n = NULL; hr = E_INVALIDARG; }
                else if (hr >= 0 && n) refs.hold(n, release_com_safe);
            }
        }
        else {   /* anything else is a source for a new document's load() (a path, bytes, a stream) */
            Document *d;
            { LOCK; d = new (std::nothrow) Document(); }
            if (!d || !d->xdoc) { if (d) d->Release(); hr = E_OUTOFMEMORY; }
            else {
                refs.hold(d, release_com_safe);
                VARIANT_BOOL ok = VARIANT_FALSE;
                hr = d->load(*sv, &ok);
                if (hr == S_OK) { n = d; d->AddRef(); refs.hold(n, release_com_safe); }
                else if (hr == S_FALSE) hr = E_FAIL;
                refs.undo(d);
            }
        }
        refs.undo(sv);
        if (hr < 0) return hr;
        IXMLDOMNode *old = NULL;
        uint64_t self = tt_fiber_id();
        tt_undo_left_below();
        {
            tt::ScopedLock l(io_lock);
            old = input;
            input = n;
            if (n) refs.give(n);
            wait_io_unpinned_locked(old, self);
        }
        if (old) refs.hold(old, release_com_safe);
        return S_OK;
    }
    HRESULT WINAPI get_input(VARIANT *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(VARIANT))) return E_INVALIDARG;
        tt_VariantInit(v);
        IUnknown *in = NULL;
        HRESULT hr = pin_and_addref_io(false, &in);
        if (hr < 0) return hr;
        if (in) {
            VARIANT tmp; tt_VariantInit(&tmp);
            tmp.vt = VT_DISPATCH; tmp.pdispVal = (IXMLDOMNode *)in;
            if (!tt_probe_poke_copy(v, &tmp, sizeof(tmp))) {
                release_com_safe(in);
                return E_POINTER;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI get_ownerTemplate(IXSLTemplate **out) override { if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG; *out = tpl; tpl->AddRef(); return S_OK; }
    HRESULT WINAPI setStartMode(BSTR m, BSTR uri) override
    {
        std::string mm, uu;
        if (!safe_utf8(m, &mm) || !safe_utf8(uri, &uu)) return E_INVALIDARG;
        LOCK;
        mode = std::move(mm); mode_uri = std::move(uu);
        return S_OK;
    }
    HRESULT WINAPI get_startMode(BSTR *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(BSTR))) return E_INVALIDARG;
        std::string mm;
        { LOCK; mm = mode; }
        *out = bstr8n(mm);
        return S_OK;
    }
    HRESULT WINAPI get_startModeURI(BSTR *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(BSTR))) return E_INVALIDARG;
        std::string uu;
        { LOCK; uu = mode_uri; }
        *out = bstr8n(uu);
        return S_OK;
    }
    HRESULT WINAPI put_output(VARIANT v) override
    {
        tt::SelfPin<IUnknown> self_pin(this);
        tt::CallRefs refs;
        IUnknown *o = NULL;
        IUnknown *o_extra = NULL;
        bool is_resp = false;
        if (v.vt == VT_UNKNOWN || v.vt == VT_DISPATCH) {
            if (v.punkVal) {
                if (!probe_com_slots3(v.punkVal)) return E_INVALIDARG;
                bool is_doc = false;
                if (Document *od = our_document_pinned(v.punkVal)) {
                    refs.hold(od, release_com_safe);
                    o = v.punkVal; { tt::AppCall app; o->AddRef(); } is_doc = true;
                    refs.hold(o, release_com_safe);
                    refs.undo(od);
                }
                if (!is_doc) {
                    void *p = NULL;
                    HRESULT qhr = qi_guest_local(v.punkVal, IID_IStream_, &p);
                    if (qhr < 0) { p = NULL; qhr = qi_guest_local(v.punkVal, IID_ISequentialStream_, &p); }
                    if (qhr >= 0) {
                        if (!p || !tt_probe_com_iface(p, 5, true)) {
                            if (p && probe_com_slots3(p)) { tt::AppCall app; ((IUnknown *)p)->Release(); }
                            return E_FAIL;
                        }
                        o = (IUnknown *)p;
                        refs.hold(o, release_com_safe);
                        o_extra = o;
                        { tt::AppCall app; o_extra->AddRef(); } /* Windows MSXML holds 2 refs on stream output (domdoc.c:9941) */
                        refs.hold(o_extra, release_com_safe);
                    } else {
                        p = NULL;
                        qhr = qi_guest_local(v.punkVal, IID_IResponse_, &p);
                        if (qhr >= 0 && p && tt_probe_com_iface(p, 22, true)) {
                            o = (IUnknown *)p;
                            refs.hold(o, release_com_safe);
                            is_resp = true;
                        } else {
                            if (qhr >= 0 && p && probe_com_slots3(p)) { tt::AppCall app; ((IUnknown *)p)->Release(); }
                            return E_FAIL;
                        }
                    }
                }
            }
        } else if (v.vt != VT_EMPTY) return E_FAIL;
        IUnknown *old = NULL;
        IUnknown *old_extra = NULL;
        uint64_t self = tt_fiber_id();
        tt_undo_left_below();
        {
            tt::ScopedLock l(io_lock);
            old = output;
            old_extra = output_extra;
            output = o;
            output_extra = o_extra;
            output_is_response = is_resp;
            if (o) refs.give(o);
            if (o_extra) refs.give(o_extra);
            wait_io_unpinned_locked(old, self);
        }
        if (old) refs.hold(old, release_com_safe);
        if (old_extra) refs.hold(old_extra, release_com_safe);
        return S_OK;
    }
    HRESULT WINAPI get_output(VARIANT *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof(VARIANT))) return E_INVALIDARG;
        tt_VariantInit(v);
        IUnknown *out = NULL;
        HRESULT hr = pin_and_addref_io(true, &out);
        if (hr < 0) return hr;
        if (out) {
            VARIANT tmp; tt_VariantInit(&tmp);
            tmp.vt = VT_UNKNOWN; tmp.punkVal = out;
            if (!tt_probe_poke_copy(v, &tmp, sizeof(tmp))) {
                release_com_safe(out);
                return E_POINTER;
            }
            return S_OK;
        }
        BSTR s = NULL;
        {
            LOCK;
            if (outstr) s = tt_SysAllocStringLen(outstr, tt_SysStringLen(outstr));
        }
        if (s) {
            VARIANT tmp; tt_VariantInit(&tmp);
            tmp.vt = VT_BSTR; tmp.bstrVal = s;
            if (!tt_probe_poke_copy(v, &tmp, sizeof(tmp))) {
                tt_SysFreeString(s);
                return E_POINTER;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI transform(VARIANT_BOOL *ok) override
    {
        if (!ok || !tt_mem_writable(ok, sizeof(VARIANT_BOOL))) return E_INVALIDARG;
        *ok = VARIANT_FALSE;
        tt::SelfPin<IUnknown> self_pin(this);
        tt::CallRefs refs;
        IUnknown *in_raw = NULL;
        HRESULT phr = pin_and_addref_io(false, &in_raw);
        if (phr < 0) return phr;
        IXMLDOMNode *in_ref = (IXMLDOMNode *)in_raw;
        if (!in_ref) return E_FAIL;
        refs.hold(in_ref, release_com_safe);
        /* snapshot/pin output only after in_ref->AddRef() completes so a same-thread
         * reentrant put_output() inside in_ref->AddRef() cannot destroy out_ref first */
        IUnknown *out_ref = NULL;
        bool out_is_resp = false;
        phr = pin_and_addref_io(true, &out_ref, &out_is_resp);
        if (phr < 0) return phr;
        if (out_ref) refs.hold(out_ref, release_com_safe);
        NodeProbe inp(in_ref);
        Document *out_doc = (out_ref && !out_is_resp) ? our_document_pinned(out_ref) : NULL;
        if (out_doc) refs.hold(out_doc, [](void *p) { static_cast<Document *>(p)->Release(); });
        ISequentialStream_ *st = NULL;
        if (out_ref && !out_doc && !out_is_resp) {
            HRESULT qhr = qi_guest_local(out_ref, IID_ISequentialStream_, (void **)&st);
            if (qhr >= 0 && st) {
                refs.hold(st, release_com_safe);
                if (!probe_com_slots3(st)) { refs.undo(st); st = NULL; }
            } else {
                st = NULL;
            }
        }
        std::string out_bytes;
        BSTR doc_xml = NULL;
        HRESULT hr = S_OK;
        bool done_direct = false;
        tt::BoxVec<XslExtObj> ext_snap;
        if (!ext_snap.v) return E_OUTOFMEMORY;
        {
            drain_retired_io_pins();
            auto *epg = new (std::nothrow) ExtPinsGuard{ this, {} };
            if (!epg) return E_OUTOFMEMORY;
            tt::UnwindUndo ep_undo(epg, [](void *p) {
                auto *g = static_cast<ExtPinsGuard *>(p);
                if (!g->recs.empty()) {
                    tt_mutex_lock_plain(&g->proc->io_lock);
                    for (IoPinRec *rec : g->recs) {
                        g->proc->unpin_io_rec_locked(rec);
                        retire_io_pin(rec);
                    }
                    tt_mutex_unlock_plain(&g->proc->io_lock);
                }
                retire_ext_guard(g);
            }, true);
            uint64_t self = tt_fiber_id();
            tt::BoxVec<std::pair<std::string, IDispatch *>> raw_exts;
            bool oom = !raw_exts.v;
            if (!oom) {
                tt::ScopedLock l(io_lock);
                for (const auto &eo : ext_objs) {
                    if (!eo.disp) continue;
                    auto *rec = new (std::nothrow) IoPinRec{ this, eo.disp, self };
                    if (!rec || !tt::try_vec_grow(io_pinners, io_pinners.size() + 1) ||
                        !tt::try_vec_grow(epg->recs, epg->recs.size() + 1) ||
                        !tt::try_vec_grow(*raw_exts.v, raw_exts.v->size() + 1)) {
                        delete rec;
                        oom = true;
                        break;
                    }
                    io_pinners.push_back(rec);
                    epg->recs.push_back(rec);
                    raw_exts.v->emplace_back(eo.uri, eo.disp);
                }
            }
            if (oom) {
                if (!epg->recs.empty()) {
                    tt::ScopedLock l(io_lock);
                    for (IoPinRec *rec : epg->recs) { unpin_io_rec_locked(rec); delete rec; }
                    epg->recs.clear();
                }
                ep_undo.end();
                delete epg;
                return E_OUTOFMEMORY;
            }
            for (size_t i = 0; i < raw_exts.v->size(); i++) {
                IDispatch *d = (*raw_exts.v)[i].second;
                if (!tt::com_addref_safe(d)) continue;
                refs.hold(d, release_com_safe);
                if (!tt::try_vec_grow(*ext_snap.v, ext_snap.v->size() + 1)) { oom = true; break; }
                ext_snap.v->push_back({ std::move((*raw_exts.v)[i].first), d });
            }
            if (!epg->recs.empty()) {
                tt::ScopedLock l(io_lock);
                for (IoPinRec *rec : epg->recs) { unpin_io_rec_locked(rec); delete rec; }
                epg->recs.clear();
            }
            ep_undo.end();
            delete epg;
            if (oom) return E_OUTOFMEMORY;
        }
        std::shared_ptr<CompiledSheet> sheet_snap;
        XsltRun cfg_snap = {};
        std::vector<XslParam> params_snap;
        std::string mode_snap, mode_uri_snap;
        std::shared_ptr<xmlDoc> in_copy;
        {
            DocMultiLock in_lock(nullptr, nullptr, inp.ptr);
            LOCK;
            if (!tpl->compiled || !tpl->compiled->st) return E_FAIL;
            xmlNodePtr in = unwrap_locked(inp.ptr);
            if (!in) return E_FAIL;
            sheet_snap = tpl->compiled;
            cfg_snap = tpl->cfg;
            params_snap = params;
            mode_snap = mode;
            mode_uri_snap = mode_uri;
            in_copy = xsl_clone_node_doc(in);
            if (!in_copy) return E_OUTOFMEMORY;
        }
        /* Run XSLT completely unlocked on the cloned input document so guest IDispatch extension
         * callbacks (addObject) never execute under Document::mu or msx_misc_lock. */
        if (out_doc) {
            hr = xslt_transform(sheet_snap->st, (xmlNodePtr)in_copy.get(), cfg_snap, params_snap, &doc_xml, NULL, &mode_snap, &mode_uri_snap, ext_snap.v);
        } else if (st || out_is_resp) {
            hr = xslt_transform(sheet_snap->st, (xmlNodePtr)in_copy.get(), cfg_snap, params_snap, NULL, &out_bytes, &mode_snap, &mode_uri_snap, ext_snap.v);
        } else {
            BSTR s = NULL;
            hr = xslt_transform(sheet_snap->st, (xmlNodePtr)in_copy.get(), cfg_snap, params_snap, &s, NULL, &mode_snap, &mode_uri_snap, ext_snap.v);
            if (hr >= 0) {
                LOCK;
                tt_SysFreeString(outstr);
                outstr = s;
                state = 4;
                done_direct = true;
            } else {
                tt_SysFreeString(s);
            }
        }
        if (doc_xml) refs.hold(doc_xml, free_bstr_safe);
        VARIANT_BOOL vtrue = VARIANT_TRUE;
        if (done_direct && !tt_probe_poke_copy(ok, &vtrue, sizeof(vtrue))) return E_POINTER;
        if (out_doc) {
            if (hr >= 0) { VARIANT_BOOL b; hr = out_doc->loadXML(doc_xml, &b); }
            if (hr >= 0) { { LOCK; state = 4; } if (!tt_probe_poke_copy(ok, &vtrue, sizeof(vtrue))) return E_POINTER; }
        } else if (st && hr >= 0) {
            if (!out_bytes.empty() && write_stream_all(st, out_bytes) < 0) hr = E_FAIL;
            if (hr >= 0) { { LOCK; state = 4; } if (!tt_probe_poke_copy(ok, &vtrue, sizeof(vtrue))) return E_POINTER; }
        } else if (out_is_resp && out_ref && hr >= 0) {
            typedef SAFEARRAY *(WINAPI *create_fn)(VARTYPE, UINT, SAFEARRAYBOUND *);
            static void *create_slot_;
            create_fn const sa_create = (create_fn)tt_cached_builtin(&create_slot_, "oleaut32", "SafeArrayCreate");
            SAFEARRAYBOUND bnd = { (ULONG)out_bytes.size(), 0 };
            SAFEARRAY *sa = sa_create ? sa_create(VT_UI1, 1, &bnd) : NULL;
            if (!sa) return E_OUTOFMEMORY;
            refs.hold(sa, destroy_sa_safe);
            if (!out_bytes.empty() && sa->pvData) memcpy(sa->pvData, out_bytes.data(), out_bytes.size());
            VARIANT arg; tt_VariantInit(&arg);
            arg.vt = VT_ARRAY | VT_UI1;
            arg.parray = sa;
            if (tt_probe_com_iface(out_ref, 22, true)) { tt::AppCall app; ((IResponse_ *)out_ref)->BinaryWrite(arg); }
            refs.undo(sa);
            { LOCK; state = 4; }
            if (!tt_probe_poke_copy(ok, &vtrue, sizeof(vtrue))) return E_POINTER;
        }
        return hr < 0 ? hr : S_OK;
    }
    HRESULT WINAPI reset() override { LOCK; tt_SysFreeString(outstr); outstr = NULL; state = 0; return S_OK; }
    HRESULT WINAPI get_readyState(LONG *s) override
    {
        if (!s || !tt_mem_writable(s, sizeof(*s))) return E_INVALIDARG;
        LONG v;
        { LOCK; v = state; }
        *s = v;
        return S_OK;
    }
    HRESULT WINAPI addParameter(BSTR name, VARIANT v, BSTR uri) override
    {
        std::string n, u;
        if (!safe_utf8(name, &n) || !safe_utf8(uri, &u)) return E_INVALIDARG;
        if (n.empty()) return E_INVALIDARG;
        tt::SelfPin<IUnknown> self_pin(this);
        tt::CallRefs refs;
        auto *sp = new (std::nothrow) VARIANT;
        if (!sp) return E_OUTOFMEMORY;
        tt_VariantInit(sp);
        refs.hold(sp, free_var_box_safe);
        if (tt_VariantCopyInd_(sp, &v) < 0) return E_INVALIDARG;
        bool remove_param = (sp->vt == VT_EMPTY || sp->vt == VT_NULL);
        XslParam param;
        param.name = n;
        param.uri = u;
        bool ok = remove_param;
        if (!remove_param && (sp->vt == VT_UNKNOWN || sp->vt == VT_DISPATCH)) {
            param.is_nodeset = true;
            if (!sp->punkVal) {
                ok = true;
            } else if (probe_com_slots3(sp->punkVal)) {
                auto clone_one_node = [&](IXMLDOMNode *nd) -> HRESULT {
                    {
                        NodeProbe np(nd);
                        if (np.ptr) {
                            DocMultiLock dl(nullptr, nullptr, np.ptr);
                            xmlNodePtr xn = unwrap_locked(np.ptr);
                            if (xn) {
                                auto d = xsl_clone_node_doc(xn);
                                if (!d) return E_OUTOFMEMORY;
                                if (!tt::try_vec_grow(param.node_docs, param.node_docs.size() + 1)) return E_OUTOFMEMORY;
                                param.node_docs.push_back({ std::move(d), xn->type == XML_DOCUMENT_NODE });
                                return S_OK;
                            }
                        }
                    }
                    if (!tt_probe_com_iface(nd, 35, true)) return E_INVALIDARG;
                    BSTR x = NULL;
                    HRESULT ghr;
                    { tt::AppCall app; ghr = nd->get_xml(&x); }
                    if (ghr < 0 || !x) return ghr < 0 ? ghr : E_FAIL;
                    std::string xs;
                    bool ok_xml = safe_utf8(x, &xs);
                    tt_SysFreeString(x);
                    if (!ok_xml) return E_INVALIDARG;
                    xmlDocPtr pd = xs.size() <= (size_t)INT_MAX
                        ? xmlReadMemory(xs.data(), (int)xs.size(), "", NULL, XML_PARSE_NONET | XML_PARSE_NOWARNING | XML_PARSE_NOERROR | XML_PARSE_HUGE)
                        : NULL;
                    if (!pd) return E_FAIL;
                    auto d = tt::try_wrap_shared<xmlDoc>(pd, xmlFreeDoc);
                    if (!d || !tt::try_vec_grow(param.node_docs, param.node_docs.size() + 1)) return E_OUTOFMEMORY;
                    param.node_docs.push_back({ std::move(d), false });
                    return S_OK;
                };
                IXMLDOMNode *nd = NULL;
                HRESULT qhr = qi_guest_local(sp->punkVal, IID_Node, (void **)&nd);
                if (qhr >= 0 && nd) {
                    refs.hold(nd, release_com_safe);
                    HRESULT chr = clone_one_node(nd);
                    refs.undo(nd);
                    if (chr < 0) return chr;
                    ok = true;
                } else {
                    IXMLDOMNodeList *nl = NULL;
                    qhr = qi_guest_local(sp->punkVal, IID_NodeList, (void **)&nl);
                    if (qhr >= 0 && nl) {
                        refs.hold(nl, release_com_safe);
                        if (!tt_probe_com_iface(nl, 9, true)) return E_INVALIDARG;
                        LONG len = 0;
                        HRESULT lhr;
                        { tt::AppCall app; lhr = nl->get_length(&len); }
                        if (lhr < 0) return lhr;
                        for (LONG k = 0; k < len; k++) {
                            IXMLDOMNode *item = NULL;
                            HRESULT ihr;
                            { tt::AppCall app; ihr = nl->get_item(k, &item); }
                            if (ihr < 0) return ihr;
                            if (!item) continue;
                            refs.hold(item, release_com_safe);
                            HRESULT chr = clone_one_node(item);
                            refs.undo(item);
                            if (chr < 0) return chr;
                        }
                        refs.undo(nl);
                        ok = true;
                    }
                }
            }
        } else if (!remove_param) {
            ok = xpath_literal(*sp, param.expr);
        }
        refs.undo(sp);
        if (!ok) return E_INVALIDARG;
        LOCK;
        size_t i = 0;
        while (i < params.size() && (params[i].name != n || params[i].uri != u)) i++;
        if (remove_param) {   /* removes the parameter */
            if (i < params.size()) params.erase(params.begin() + (long)i);
            return S_OK;
        }
        if (i < params.size()) params[i] = std::move(param);
        else {
            if (!tt::try_vec_grow(params, params.size() + 1)) return E_OUTOFMEMORY;
            params.push_back(std::move(param));
        }
        return S_OK;
    }
    HRESULT WINAPI addObject(IDispatch *obj, BSTR uri) override
    {
        std::string u;
        if (!safe_utf8(uri, &u) || u.empty()) return E_INVALIDARG;
        tt::SelfPin<IUnknown> self_pin(this);
        tt::CallRefs refs;
        if (obj) {
            if (!tt_probe_com_iface(obj, 7, true)) return E_INVALIDARG;
            { tt::AppCall app; obj->AddRef(); }
            refs.hold(obj, release_com_safe);
        }
        IDispatch *old = NULL;
        uint64_t self = tt_fiber_id();
        tt_undo_left_below();
        {
            tt::ScopedLock l(io_lock);
            size_t i = 0;
            while (i < ext_objs.size() && ext_objs[i].uri != u) i++;
            if (!obj) {
                if (i < ext_objs.size()) {
                    old = ext_objs[i].disp;
                    ext_objs.erase(ext_objs.begin() + (long)i);
                }
            } else if (i < ext_objs.size()) {
                old = ext_objs[i].disp;
                ext_objs[i].disp = obj;
                refs.give(obj);
            } else {
                if (!tt::try_vec_grow(ext_objs, ext_objs.size() + 1)) return E_OUTOFMEMORY;
                ext_objs.push_back({ std::move(u), obj });
                refs.give(obj);
            }
            if (old) wait_io_unpinned_locked(old, self);
        }
        if (old) refs.hold(old, release_com_safe);
        return S_OK;
    }
    HRESULT WINAPI get_stylesheet(IXMLDOMNode **out) override { return tpl->get_stylesheet(out); }
};
static void msxml_drain_retired_xsl(void) { XslProcessor::drain_retired_io_pins(); }

HRESULT WINAPI XslTemplate::createProcessor(IXSLProcessor **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_INVALIDARG;
    *out = NULL;
    XslProcessor *p = NULL;
    {
        LOCK;
        /* Win11 26100 (S147-RP-25): createProcessor without stylesheet returns E_FAIL. */
        if (!compiled) return E_FAIL;
        p = new (std::nothrow) XslProcessor(this);
    }
    *out = p;
    return p ? S_OK : E_OUTOFMEMORY;
}
HRESULT create_xsl_template(const GUID &iid, void **out)
{
    XslTemplate *t = new (std::nothrow) XslTemplate();
    if (!t) return E_OUTOFMEMORY;
    HRESULT hr = t->QueryInterface(iid, out);
    t->Release();
    return hr;
}

/* ---- XMLSchemaCache: XSD schemas for validate()/validateOnParse ---- */
struct SchemaCache;
SchemaCache *our_cache(IUnknown *u);
static LONG xdr_validate(xmlDocPtr schema, xmlNodePtr el, std::string *why);
struct ValidationMsg { std::string msg; };
struct SchemaCache final : IXMLDOMSchemaCollection2 {
    LONG refs = 1; int ver;
    MsxDispExTearOff<SchemaCache, false> dispex_to{ this };
    MsxSupportErrorInfoTearOff<SchemaCache> sei_to{ this };
    /* what xs:import/xs:include read: the schema files, under the version's ProhibitDTD default */
    const LoadPolicy *import_policy() const
    {
        static const LoadPolicy v6 = { true, true, true }, v3 = { true, false, true };
        return ver >= 6 ? &v6 : &v3;
    }
    bool validate_on_load = true;
    struct Entry { std::string uri; xmlDocPtr doc; xmlSchemaPtr schema; };
    std::vector<Entry> entries;
    explicit SchemaCache(int v) : ver(v) {}
    __attribute__((always_inline)) MiscLock msx_acquire_lock() { return MiscLock(); }
    static std::unordered_set<const void *> *caches;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof *out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_probe_peek_copy(&g, piid, sizeof(GUID))) return E_POINTER;
        /* MSXML 6 also answers its class id (an internal identity check, seen in Wine's tests) */
        static const GUID clsid60 = { 0x88d96a07, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
        if (same(g, IID_IUnknown_) || same(g, IID_IDispatch_) || same(g, IID_SchemaCollection) || same(g, IID_SchemaCollection2) ||
            (ver >= 6 && same(g, clsid60))) { AddRef(); return qi_poke_out(out, this); }
        if (same(g, IID_IDispatchEx_)) { AddRef(); return qi_poke_out(out, static_cast<IDispatchEx_ *>(&dispex_to)); }
        if (same(g, IID_ISupportErrorInfo_)) { AddRef(); return qi_poke_out(out, static_cast<ISupportErrorInfo_ *>(&sei_to)); }
        if (HRESULT fhr = tt_com_qi_ftm(this, g, out); fhr != E_NOINTERFACE) return fhr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD({ LOCK; for (Entry &e : entries) free_entry(e); if (caches) caches->erase(this); delete this; });
        return (ULONG)r;
    }
    XSL_DISPATCH(IXMLDOMSchemaCollection2)
    static void free_entry(Entry &e) { if (e.schema) xmlSchemaFree(e.schema); if (e.doc) xmlFreeDoc(e.doc); }
    Entry *find(const std::string &u) { for (Entry &e : entries) if (e.uri == u) return &e; return NULL; }
    HRESULT WINAPI add(BSTR uri, VARIANT var) override
    {
        std::string u;
        if (!safe_utf8(uri, &u)) return E_INVALIDARG;
        if ((var.vt & VT_BYREF) && !var.byref) return E_INVALIDARG;
        tt::SelfPin<IUnknown> self_pin(this);
        tt::CallRefs refs;
        auto *vp = new (std::nothrow) VARIANT;
        if (!vp) return E_OUTOFMEMORY;
        tt_VariantInit(vp);
        refs.hold(vp, free_var_box_safe);
        if (tt_VariantCopyInd_(vp, &var) < 0) return E_INVALIDARG;
        VARIANT &v = *vp;
        /* file I/O and COM NodeProbe run outside msx_lock */
        std::string file_path, file_bytes;
        if (v.vt == VT_BSTR) {
            file_path = utf8(v.bstrVal);
            FILE *f = open_url(file_path);
            if (!f) return E_FAIL;
            file_bytes = read_all(f);
        }
        NodeProbe np((v.vt == VT_DISPATCH || v.vt == VT_UNKNOWN) && v.punkVal ? v.punkVal : NULL);
        xmlDocPtr copied_doc = NULL;
        if ((v.vt == VT_DISPATCH || v.vt == VT_UNKNOWN) && v.punkVal && np.ptr) {
            DocMultiLock dlock(nullptr, nullptr, np.ptr);
            if (xmlNodePtr x = unwrap_locked(np.ptr)) copied_doc = xmlCopyDoc(x->doc, 1);
        }
        LOCK;
        if (v.vt == VT_NULL || v.vt == VT_EMPTY) {   /* removes the namespace's schema */
            if (copied_doc) xmlFreeDoc(copied_doc);
            for (size_t i = 0; i < entries.size(); i++) if (entries[i].uri == u) { free_entry(entries[i]); entries.erase(entries.begin() + (long)i); break; }
            return S_OK;
        }
        xmlDocPtr d = NULL;
        if (v.vt == VT_BSTR) {   /* a schema file */
            /* its location is the base of xs:import/xs:include */
            d = file_bytes.size() <= (size_t)INT_MAX
                ? xmlReadMemory(file_bytes.data(), (int)file_bytes.size(), base_url(file_path).c_str(), NULL, XML_PARSE_NONET | XML_PARSE_NOWARNING | XML_PARSE_NOERROR | XML_PARSE_HUGE)
                : NULL;
        } else if ((v.vt == VT_DISPATCH || v.vt == VT_UNKNOWN) && v.punkVal) {
            if (SchemaCache *other = our_cache(v.punkVal)) { if (copied_doc) xmlFreeDoc(copied_doc); HRESULT hr = addCollection(other); return hr; }
            if (!copied_doc) return E_INVALIDARG;
            d = copied_doc; copied_doc = NULL;
        } else { if (copied_doc) xmlFreeDoc(copied_doc); return E_INVALIDARG; }
        if (copied_doc) xmlFreeDoc(copied_doc);
        if (!d) return E_FAIL;
        /* the <?xml?> declaration node is no part of the schema */
        if (is_xml_decl(d->children)) { xmlNodePtr pi = d->children; xmlUnlinkNode(pi); xmlFreeNode(pi); }
        xmlNodePtr root = xmlDocGetRootElement(d);
        bool is_xdr = ver < 6 && root && root->type == XML_ELEMENT_NODE && root->name &&
                      !strcmp((const char *)root->name, "Schema") && root->ns && root->ns->href &&
                      !strcmp((const char *)root->ns->href, "urn:schemas-microsoft-com:xml-data");
        xmlSchemaPtr sc = NULL;
        if (!is_xdr) {
            xmlSchemaParserCtxtPtr pc = xmlSchemaNewDocParserCtxt(d);
            if (pc) {
                xmlSchemaSetParserStructuredErrors(pc, [](void *, xml_error_arg) {}, NULL);
                /* xs:import/xs:include of local files, relative to the schema's location */
                PolicyScope ps(import_policy());
                sc = xmlSchemaParse(pc);
                xmlSchemaFreeParserCtxt(pc);
            }
            if (!sc) { xmlFreeDoc(d); return E_FAIL; }
            /* the schema's targetNamespace must be the namespace it is added for */
            xmlChar *tns = root ? xmlGetProp(root, (const xmlChar *)"targetNamespace") : NULL;
            bool match = u == (tns ? (const char *)tns : "");
            xmlFree(tns);
            if (!match) { xmlSchemaFree(sc); xmlFreeDoc(d); return E_FAIL; }
        }
        if (Entry *e = find(u)) { free_entry(*e); e->doc = d; e->schema = sc; }
        else entries.push_back({ u, d, sc });
        return S_OK;
    }
    HRESULT WINAPI get(BSTR uri, IXMLDOMNode **out) override
    {
        if (ver >= 6) return E_NOTIMPL;   /* 6.0: neither get nor remove */
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = NULL;
        std::string u;
        if (!safe_utf8(uri, &u)) return E_INVALIDARG;
        IXMLDOMNode *res = NULL;
        {
            LOCK;
            Entry *e = find(u);
            if (!e || !e->doc) return S_OK;
            xmlDocPtr copy = xmlCopyDoc(e->doc, 1);
            if (!copy) return E_OUTOFMEMORY;
            Document *nd = new (std::nothrow) Document();
            if (!nd || !nd->xdoc) { if (nd) nd->Release(); xmlFreeDoc(copy); return E_OUTOFMEMORY; }
            nd->set_version(ver, false);
            nd->replace(copy);
            xmlNodePtr root = xmlDocGetRootElement(copy);
            if (root) {
                res = wrap(root, nd);
                nd->Release();   /* wrapper holds a ref on nd */
            } else {
                res = (IXMLDOMNode *)nd;
            }
        }
        *out = res;
        return S_OK;
    }
    HRESULT WINAPI remove(BSTR uri) override
    {
        if (ver >= 6) return E_NOTIMPL;
        std::string u;
        if (!safe_utf8(uri, &u)) return E_INVALIDARG;
        LOCK;
        for (size_t i = 0; i < entries.size(); i++) if (entries[i].uri == u) { free_entry(entries[i]); entries.erase(entries.begin() + i); break; }
        return S_OK;
    }
    HRESULT WINAPI get_length(LONG *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(LONG))) return E_POINTER;
        LONG len = 0;
        { LOCK; len = (LONG)entries.size(); }
        *n = len;
        return S_OK;
    }
    HRESULT WINAPI get_namespaceURI(LONG i, BSTR *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(BSTR))) return E_POINTER;
        std::string u;
        {
            LOCK;
            if (i < 0 || i >= (LONG)entries.size()) return E_FAIL;   /* *out untouched */
            u = entries[i].uri;
        }
        *out = bstr8n(u);
        return S_OK;
    }
    HRESULT WINAPI addCollection(IXMLDOMSchemaCollection *c) override
    {
        if (!c) return E_POINTER;
        LOCK;
        SchemaCache *o = our_cache(c);
        if (!o) return E_INVALIDARG;
        if (o == this) return S_OK;
        for (Entry &e : o->entries) {
            xmlDocPtr d = xmlCopyDoc(e.doc, 1);
            if (!d) return E_OUTOFMEMORY;
            xmlSchemaPtr sc = NULL;
            if (e.schema) {
                xmlSchemaParserCtxtPtr pc = xmlSchemaNewDocParserCtxt(d);
                PolicyScope ps(import_policy());
                sc = pc ? xmlSchemaParse(pc) : NULL;
                if (pc) xmlSchemaFreeParserCtxt(pc);
                if (!sc) { xmlFreeDoc(d); return E_FAIL; }
            }
            if (Entry *m = find(e.uri)) { free_entry(*m); m->doc = d; m->schema = sc; }
            else entries.push_back({ e.uri, d, sc });
        }
        return S_OK;
    }
    struct SchemaEnum final : IEnumVARIANT_ {
        LONG refs = 1;
        SchemaCache *owner;
        size_t pos = 0;
        explicit SchemaEnum(SchemaCache *o, size_t p = 0) : owner(o), pos(p) { owner->AddRef(); }
        ~SchemaEnum() { owner->Release(); }
        __attribute__((always_inline)) MiscLock msx_acquire_lock() { return MiscLock(); }
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
            *out = NULL;
            const GUID *p = tt_refiid_ptr(iid);
            if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_POINTER;
            if (same(*p, IID_IUnknown_) || same(*p, IID_IEnumVARIANT_)) { AddRef(); *out = this; return S_OK; }
            return E_NOINTERFACE;
        }
        ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
        ULONG WINAPI TT_NOSP Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
        HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *fetched) override
        {
            HRESULT pre = enum_var_preflight(celt, rgVar, fetched);
            if (pre != S_FALSE) return pre;
            std::vector<std::string> uris;
            size_t start = 0;
            ULONG take = 0;
            {
                LOCK;
                start = pos;
                size_t avail = pos < owner->entries.size() ? owner->entries.size() - pos : 0;
                take = (ULONG)((size_t)celt < avail ? (size_t)celt : avail);
                if (take) {
                    if (!tt::try_vec_grow(uris, take)) return E_OUTOFMEMORY;
                    for (ULONG i = 0; i < take; i++) {
                        if (!tt::try_alloc_probe(owner->entries[start + i].uri.size() + 1u)) return E_OUTOFMEMORY;
                        uris.push_back(owner->entries[start + i].uri);
                    }
                    pos = start + take;
                }
            }
            auto rollback_pos = [&]() {
                LOCK;
                if (pos == start + take) pos = start;
            };
            auto *staged = new (std::nothrow) OwnedVarVec();
            if (!staged || (take && !tt::try_vec_grow(staged->v, take))) {
                delete staged;
                rollback_pos();
                return E_OUTOFMEMORY;
            }
            tt::UnwindUndo staged_u(staged, OwnedVarVec::destroy);
            for (ULONG i = 0; i < take; i++) {
                BSTR b = bstr8n(uris[i]);
                if (!b) {
                    rollback_pos();
                    OwnedVarVec::drain(staged);
                    staged_u.end();
                    delete staged;
                    return E_OUTOFMEMORY;
                }
                VARIANT v;
                tt_VariantInit(&v);
                v.vt = VT_BSTR;
                v.bstrVal = b;
                staged->v.push_back(v);
            }
            if (!enum_var_publish(rgVar, celt, fetched, staged->v.data(), take)) {
                rollback_pos();
                OwnedVarVec::drain(staged);
                staged_u.end();
                delete staged;
                return E_POINTER;
            }
            staged_u.end();
            delete staged;
            return take == celt ? S_OK : S_FALSE;
        }
        HRESULT WINAPI Skip(ULONG celt) override
        {
            LOCK;
            size_t left = pos < owner->entries.size() ? owner->entries.size() - pos : 0;
            pos += celt < left ? celt : left;
            return celt <= left ? S_OK : S_FALSE;
        }
        HRESULT WINAPI Reset() override { LOCK; pos = 0; return S_OK; }
        HRESULT WINAPI Clone(IEnumVARIANT_ **pp) override
        {
            if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
            size_t p = 0;
            { LOCK; p = pos; }
            auto *e = new (std::nothrow) SchemaEnum(owner, p);
            if (!e) { *pp = NULL; return E_OUTOFMEMORY; }
            *pp = e;
            return S_OK;
        }
    };
    HRESULT WINAPI get__newEnum(IUnknown **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        auto *e = new (std::nothrow) SchemaEnum(this);
        if (!e) { *out = NULL; return E_OUTOFMEMORY; }
        *out = static_cast<IUnknown *>(e);
        return S_OK;
    }
    HRESULT WINAPI validate() override { return S_OK; }   /* schemas are checked when added */
    HRESULT WINAPI put_validateOnLoad(VARIANT_BOOL b) override { LOCK; validate_on_load = b != VARIANT_FALSE; return S_OK; }
    HRESULT WINAPI get_validateOnLoad(VARIANT_BOOL *b) override
    {
        if (!b || !tt_mem_writable(b, sizeof(VARIANT_BOOL))) return E_POINTER;
        VARIANT_BOOL v = VARIANT_FALSE;
        { LOCK; v = validate_on_load ? VARIANT_TRUE : VARIANT_FALSE; }
        *b = v;
        return S_OK;
    }
    HRESULT WINAPI getSchema(BSTR ns, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = NULL;
        std::string u;
        if (!safe_utf8(ns, &u)) return E_INVALIDARG;
        LOCK;
        Entry *e = find(u);
        if (!e || !e->doc) return E_FAIL;
        return tt_p2_web_build_schema_som(e->doc, e->uri.c_str(), IID_ISchema_, out);
    }
    HRESULT WINAPI getDeclaration(IXMLDOMNode *n, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = NULL;
        if (!n) return E_INVALIDARG;
        tt::SelfPin<IUnknown> self_pin(this);
        NodeProbe np(n);
        std::string xname, ns;
        bool is_attr = false;
        {
            DocMultiLock dlock(nullptr, nullptr, np.ptr);
            xmlNodePtr x = unwrap_locked(np.ptr);
            if (!x || !x->name) return E_INVALIDARG;
            xname = (const char *)x->name;
            if ((x->type == XML_ELEMENT_NODE || x->type == XML_ATTRIBUTE_NODE) && x->ns && x->ns->href)
                ns = (const char *)x->ns->href;
            is_attr = (x->type == XML_ATTRIBUTE_NODE);
        }
        LOCK;
        Entry *e = find(ns);
        if (!e && !entries.empty()) e = &entries[0];
        if (!e || !e->doc) return E_FAIL;
        return tt_p2_web_find_schema_decl(e->doc, e->uri.c_str(), xname.c_str(), is_attr, IID_ISchemaItem_, out);
    }

    /* XSD validation of n's subtree against the schema of its root's namespace:
     * 0 valid, 1 no schema for it, else an MSXML error code */
    LONG validate_node(xmlNodePtr n, std::string *why)
    {
        xmlNodePtr root = n->type == XML_DOCUMENT_NODE ? xmlDocGetRootElement((xmlDocPtr)n) : n;
        if (!root) return 1;
        Entry *e = find((root->type == XML_ELEMENT_NODE || root->type == XML_ATTRIBUTE_NODE) && root->ns && root->ns->href ? (const char *)root->ns->href : "");
        if (!e) return 1;
        if (!e->schema) return e->doc && root->type == XML_ELEMENT_NODE ? xdr_validate(e->doc, root, why) : 1;
        xmlSchemaValidCtxtPtr vc = xmlSchemaNewValidCtxt(e->schema);
        if (!vc) return (LONG)E_OUTOFMEMORY;
        ValidationMsg m;
        xmlSchemaSetValidStructuredErrors(vc, [](void *c, xml_error_arg err) {
            ValidationMsg *mm = (ValidationMsg *)c;
            if (mm->msg.empty() && err && err->message) mm->msg = err->message;
        }, &m);
        int r = n->type == XML_DOCUMENT_NODE ? xmlSchemaValidateDoc(vc, (xmlDocPtr)n) : xmlSchemaValidateOneElement(vc, n);
        xmlSchemaFreeValidCtxt(vc);
        if (!r) return 0;
        while (!m.msg.empty() && (m.msg.back() == '\n' || m.msg.back() == '\r')) m.msg.pop_back();
        if (why) *why = m.msg;
        return (LONG)0xC00CE225;   /* E_XML_INVALID */
    }
};
std::unordered_set<const void *> *SchemaCache::caches;
SchemaCache *our_cache(IUnknown *u) { return u && SchemaCache::caches && SchemaCache::caches->count(u) ? (SchemaCache *)u : NULL; }

/* An XDR schema (urn:schemas-microsoft-com:xml-data) in the document's schema cache, under the node's namespace, gives
 * elements and attributes their data type: dt:type of their ElementType/AttributeType or of its <datatype> child.
 * The XML 1.0 types (string, id, nmtoken, entity, ...) are no data type to MSXML (Wine's Windows-verified schema.c). */
static const char XDR_NS[] = "urn:schemas-microsoft-com:xml-data", DT_NS[] = "urn:schemas-microsoft-com:datatypes";
static xmlNodePtr xdr_decl(xmlNodePtr parent, const char *kind, const xmlChar *name)
{
    for (xmlNodePtr c = parent ? parent->children : NULL; c; c = c->next) {
        if (c->type != XML_ELEMENT_NODE || !c->ns || !c->ns->href || strcmp((const char *)c->ns->href, XDR_NS) ||
            strcmp((const char *)c->name, kind)) continue;
        xmlChar *nm = xmlGetProp(c, (const xmlChar *)"name");
        bool hit = nm && !xmlStrcmp(nm, name);
        xmlFree(nm);
        if (hit) return c;
    }
    return NULL;
}
static std::string xdr_type_of(xmlNodePtr decl)
{
    xmlChar *t = decl ? xmlGetNsProp(decl, (const xmlChar *)"type", (const xmlChar *)DT_NS) : NULL;
    for (xmlNodePtr c = decl && !t ? decl->children : NULL; c && !t; c = c->next)
        if (c->type == XML_ELEMENT_NODE && !strcmp((const char *)c->name, "datatype"))
            t = xmlGetNsProp(c, (const xmlChar *)"type", (const xmlChar *)DT_NS);
    std::string s = t ? (const char *)t : "";
    xmlFree(t);
    static const char *const xml_types[] = { "string", "id", "idref", "idrefs", "nmtoken", "nmtokens", "entity", "entities",
                                              "notation", "enumeration" };
    for (const char *x : xml_types) if (s == x) return "";
    return s;
}
/* XDR validation (MSXML 3): every element needs an ElementType; its content (empty, textOnly, eltOnly, mixed) and
 * content model (<element>s and <group>s, order seq/one/many, minOccurs/maxOccurs) must match its child elements;
 * an open model (the default) takes further declared elements after the model; required attributes must be there
 * and a closed model takes no undeclared attribute.
 * shortcut: dt:type values are not checked; check them when a program needs invalid values rejected. */
static std::string xdr_attr(xmlNodePtr d, const char *name, const char *def)
{
    xmlChar *v = xmlGetProp(d, (const xmlChar *)name);
    std::string s = v ? (const char *)v : def;
    xmlFree(v);
    return s;
}
static bool xdr_is(xmlNodePtr c, const char *kind)
{
    return c->type == XML_ELEMENT_NODE && c->ns && c->ns->href && !strcmp((const char *)c->ns->href, XDR_NS) &&
           !strcmp((const char *)c->name, kind);
}
typedef std::vector<size_t> XdrSet;   /* positions in the child element list (0..n) a particle can end at: sorted, unique */
static bool xdr_add(XdrSet &s, size_t e)   /* -> whether e is new */
{
    auto it = std::lower_bound(s.begin(), s.end(), e);
    if (it != s.end() && *it == e) return false;
    s.insert(it, e);
    return true;
}
static void xdr_merge(XdrSet &s, const XdrSet &add) { for (size_t e : add) xdr_add(s, e); }
static void xdr_group_once(xmlNodePtr g, const std::string &order, const std::vector<const xmlChar *> &kids, size_t pos, XdrSet &out, int depth);
/* `p` (an <element> or <group>) matched from pos, minOccurs to maxOccurs times; each round costs what it reaches, so
 * maxOccurs="*" over n children is O(n) (bug: O(n^2), a position array per round) */
static void xdr_particle(xmlNodePtr p, const std::vector<const xmlChar *> &kids, size_t pos, XdrSet &out, int depth)
{
    std::string mn = xdr_attr(p, "minOccurs", "1"), mx = xdr_attr(p, "maxOccurs", "1");
    size_t lo = (size_t)atoi(mn.c_str()), hi = mx == "*" ? kids.size() + 1 : (size_t)atoi(mx.c_str());
    XdrSet cur{ pos };
    if (lo == 0) xdr_add(out, pos);
    const bool element = xdr_is(p, "element");
    std::string type = element ? xdr_attr(p, "type", "") : "";
    std::string order = xdr_attr(p, "order", "seq");
    for (size_t i = 1; i <= hi; i++) {   /* round i: the positions after i occurrences */
        XdrSet next;
        for (size_t c : cur) {
            if (element) {
                if (c < kids.size() && type == (const char *)kids[c]) xdr_add(next, c + 1);
                continue;
            }
            XdrSet r;
            xdr_group_once(p, order, kids, c, r, depth + 1);
            xdr_merge(next, r);
        }
        if (next.empty() || next == cur) {   /* no match, or nothing new: later rounds give the same */
            xdr_merge(out, next);   /* a fixed point: also round lo's */
            break;
        }
        if (i >= lo) xdr_merge(out, next);
        cur.swap(next);
    }
}
static void xdr_group_once(xmlNodePtr g, const std::string &order, const std::vector<const xmlChar *> &kids, size_t pos, XdrSet &out, int depth)
{
    if (tt_stack_ends(65536)) return;
    std::vector<xmlNodePtr> parts;
    for (xmlNodePtr c = g->children; c; c = c->next) if (xdr_is(c, "element") || xdr_is(c, "group")) parts.push_back(c);
    if (order == "one") {
        for (xmlNodePtr p : parts) xdr_particle(p, kids, pos, out, depth);
        return;
    }
    if (order == "many") {   /* the parts in any order, any number of times */
        XdrSet seen{ pos };
        std::vector<size_t> todo{ pos };
        while (!todo.empty()) {
            size_t c = todo.back(); todo.pop_back();
            for (xmlNodePtr p : parts) {
                XdrSet r;
                xdr_particle(p, kids, c, r, depth);
                for (size_t e : r) if (xdr_add(seen, e)) todo.push_back(e);
            }
        }
        xdr_merge(out, seen);
        return;
    }
    XdrSet cur{ pos };   /* seq */
    for (xmlNodePtr p : parts) {
        XdrSet next;
        for (size_t c : cur) xdr_particle(p, kids, c, next, depth);
        cur.swap(next);
    }
    xdr_merge(out, cur);
}
static bool xdr_element(xmlNodePtr root, xmlNodePtr start_el, std::string *why, int)
{
    std::vector<xmlNodePtr> stack;
    if (!tt::try_vec_grow(stack, 1u)) { *why = "Out of memory."; return false; }
    stack.push_back(start_el);
    while (!stack.empty()) {
        xmlNodePtr el = stack.back();
        stack.pop_back();
        std::string name = (const char *)el->name;
        xmlNodePtr et = xdr_decl(root, "ElementType", el->name);
        if (!et) { *why = "Element '" + name + "' is used but not declared in the DTD/Schema."; return false; }
        xmlChar *dt = xmlGetNsProp(et, (const xmlChar *)"type", (const xmlChar *)DT_NS);
        std::string content = xdr_attr(et, "content", dt ? "textOnly" : "mixed"), model = xdr_attr(et, "model", "open");   /* a typed element holds text */
        xmlFree(dt);
        std::vector<xmlNodePtr> kids;
        std::vector<const xmlChar *> names;
        bool text = false;
        for (xmlNodePtr c = el->children; c; c = c->next) {
            if (c->type == XML_ELEMENT_NODE) {
                if (!tt::try_vec_grow(kids, kids.size() + 1u) || !tt::try_vec_grow(names, names.size() + 1u)) {
                    *why = "Out of memory.";
                    return false;
                }
                kids.push_back(c);
                names.push_back(c->name);
            } else if ((c->type == XML_TEXT_NODE || c->type == XML_CDATA_SECTION_NODE) && c->content &&
                       strspn((const char *)c->content, " \t\r\n") != strlen((const char *)c->content)) {
                text = true;
            } else if (c->type == XML_ENTITY_REF_NODE) {
                text = true;
            }
        }
        std::string bad = "Element content is invalid according to the DTD/Schema.";
        if ((content == "empty" && text) || (content == "eltOnly" && text)) { *why = bad; return false; }
        XdrSet ends;
        if (content == "eltOnly" || content == "mixed")
            xdr_group_once(et, xdr_attr(et, "order", content == "mixed" ? "many" : "seq"), names, 0, ends, 0);
        else ends.push_back(0);   /* empty, textOnly: no modelled elements */
        bool ok = !ends.empty() && ends.back() == names.size();
        if (!ok && model == "open" && !ends.empty()) {   /* declared extras after the model: from the latest end on */
            size_t k = names.size();
            while (k > ends.back() && xdr_decl(root, "ElementType", names[k - 1])) k--;
            ok = k == ends.back();
        }
        if (!ok) { *why = bad; return false; }
        for (xmlNodePtr c = et->children; c; c = c->next) {
            if (!xdr_is(c, "attribute") || xdr_attr(c, "required", "no") != "yes") continue;
            std::string t = xdr_attr(c, "type", "");
            if (!xmlHasProp(el, (const xmlChar *)t.c_str())) { *why = "Required attribute '" + t + "' is missing."; return false; }
        }
        for (xmlAttrPtr a = model == "closed" ? el->properties : NULL; a; a = a->next) {
            if (a->ns) continue;
            bool declared = false;
            for (xmlNodePtr c = et->children; c && !declared; c = c->next)
                declared = xdr_is(c, "attribute") && xdr_attr(c, "type", "") == (const char *)a->name;
            if (!declared) { *why = "Attribute '" + std::string((const char *)a->name) + "' is not declared."; return false; }
        }
        const char *el_ns = el->ns ? (const char *)el->ns->href : "";
        for (size_t i = kids.size(); i-- > 0;) {   /* elements of other namespaces belong to other schemas */
            xmlNodePtr k = kids[i];
            const char *k_ns = k->ns ? (const char *)k->ns->href : "";
            if (strcmp(k_ns, el_ns) == 0) {
                if (!tt::try_vec_grow(stack, stack.size() + 1u)) { *why = "Out of memory."; return false; }
                stack.push_back(k);
            }
        }
    }
    return true;
}
static LONG xdr_validate(xmlDocPtr schema, xmlNodePtr el, std::string *why)
{
    xmlNodePtr root = xmlDocGetRootElement(schema);
    if (!root) return 1;
    std::string w;
    if (xdr_element(root, el, &w, 0)) return 0;
    if (why) *why = w;
    return (LONG)0xC00CE225;   /* E_XML_INVALID */
}

static std::string xdr_datatype(Document *d, xmlNodePtr n)
{
    MsxCallLock ml(msx_misc_lock);
    SchemaCache *c = d ? our_cache(d->schemas) : NULL;
    xmlNodePtr el = n->type == XML_ATTRIBUTE_NODE ? n->parent : n;
    if (!c || !el || !n->name) return "";
    SchemaCache::Entry *e = c->find(el->ns && el->ns->href ? (const char *)el->ns->href : "");
    xmlNodePtr root = e && e->doc && !e->schema ? xmlDocGetRootElement(e->doc) : NULL;
    if (!root) return "";
    xmlNodePtr et = xdr_decl(root, "ElementType", el->name);
    if (n->type == XML_ELEMENT_NODE) return xdr_type_of(et);
    xmlNodePtr at = xdr_decl(et, "AttributeType", n->name);
    return xdr_type_of(at ? at : xdr_decl(root, "AttributeType", n->name));
}
HRESULT WINAPI Document::get_schemas(VARIANT *v)
{
    if (!v || !tt_mem_writable(v, sizeof(*v))) return E_INVALIDARG;
    VARIANT tmp; tt_VariantInit(&tmp);
    HRESULT hr = S_OK;
    {
        LOCK;
        if (!schemas) { tmp.vt = VT_NULL; hr = S_FALSE; }
        else { tmp.vt = VT_DISPATCH; tmp.pdispVal = (IDispatch *)schemas; schemas->AddRef(); }
    }
    if (!tt_probe_poke_copy(v, &tmp, sizeof(tmp))) {
        if (tmp.vt == VT_DISPATCH && tmp.pdispVal) tmp.pdispVal->Release();
        return E_POINTER;
    }
    return hr;
}
HRESULT WINAPI Document::putref_schemas(VARIANT v)
{
    IUnknown *c = NULL, *old = NULL;
    {
        LOCK;
        if (v.vt == VT_DISPATCH || v.vt == VT_UNKNOWN) {
            if (v.punkVal) {
                MsxCallLock ml(msx_misc_lock);
                SchemaCache *sc = our_cache(v.punkVal);
                if (!sc) return E_FAIL;
                __atomic_add_fetch(&sc->refs, 1, __ATOMIC_ACQ_REL);
                c = sc;
            }
        } else if (v.vt != VT_NULL && v.vt != VT_EMPTY) return E_FAIL;
        old = schemas;
        schemas = c;
    }
    if (old) old->Release();
    return S_OK;
}
/* 0 valid, 1 no schema applies, else an MSXML error code */
LONG Document::validate_schema(xmlNodePtr n, std::string *why)
{
    MsxCallLock ml(msx_misc_lock);
    SchemaCache *c = our_cache(schemas);
    return c ? c->validate_node(n, why) : 1;
}
struct DocNamespacesCollection final : IXMLDOMSchemaCollection {
    struct Enum final : IEnumVARIANT_ {
        LONG refs = 1;
        DocNamespacesCollection *owner;
        size_t idx = 0;
        Enum(DocNamespacesCollection *o, size_t start = 0) : owner(o), idx(start) { owner->AddRef(); }
        ~Enum() { owner->Release(); }
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
            *out = NULL;
            const GUID *piid = tt_refiid_ptr(iid);
            if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
            GUID g{}; memcpy(&g, piid, sizeof(GUID));
            if (same(g, IID_IUnknown_) || same(g, IID_IEnumVARIANT_)) { AddRef(); *out = this; return S_OK; }
            return E_NOINTERFACE;
        }
        ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
        ULONG WINAPI TT_NOSP Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
        HRESULT WINAPI Next(ULONG celt, VARIANT *rgVar, ULONG *pCeltFetched) override
        {
            HRESULT pre = enum_var_preflight(celt, rgVar, pCeltFetched);
            if (pre != S_FALSE) return pre;
            std::vector<std::string> uris = owner->collect_uris_safe();
            size_t start = idx;
            size_t avail = start < uris.size() ? uris.size() - start : 0;
            ULONG take = (ULONG)((size_t)celt < avail ? (size_t)celt : avail);
            auto *staged = new (std::nothrow) OwnedVarVec();
            if (!staged || (take && !tt::try_vec_grow(staged->v, take))) {
                delete staged;
                return E_OUTOFMEMORY;
            }
            tt::UnwindUndo staged_u(staged, OwnedVarVec::destroy);
            for (ULONG i = 0; i < take; i++) {
                BSTR b = bstr8n(uris[start + i]);
                if (!b) {
                    OwnedVarVec::drain(staged);
                    staged_u.end();
                    delete staged;
                    return E_OUTOFMEMORY;
                }
                VARIANT v;
                tt_VariantInit(&v);
                v.vt = VT_BSTR;
                v.bstrVal = b;
                staged->v.push_back(v);
            }
            if (!enum_var_publish(rgVar, celt, pCeltFetched, staged->v.data(), take)) {
                OwnedVarVec::drain(staged);
                staged_u.end();
                delete staged;
                return E_POINTER;
            }
            idx = start + take;
            staged_u.end();
            delete staged;
            return take == celt ? S_OK : S_FALSE;
        }
        HRESULT WINAPI Skip(ULONG celt) override
        {
            size_t total = owner->collect_uris_safe().size();
            if ((uint64_t)idx + celt > (uint64_t)total) { idx = total; return S_FALSE; }
            idx += celt;
            return S_OK;
        }
        HRESULT WINAPI Reset() override { idx = 0; return S_OK; }
        HRESULT WINAPI Clone(IEnumVARIANT_ **ppEnum) override
        {
            if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_POINTER;
            auto *c = new (std::nothrow) Enum(owner, idx);
            if (!c) return E_OUTOFMEMORY;
            *ppEnum = c;
            return S_OK;
        }
    };

    LONG refs = 1;
    Document *doc; /* non-owning weak back-pointer, cleared by Document::destroy under msx_lock */
    int ver;
    MsxDispExTearOff<DocNamespacesCollection, false> dispex_to{ this };
    explicit DocNamespacesCollection(Document *d) : doc(d), ver(d ? d->ver : 3) {}
    std::vector<std::string> collect_uris_safe() const
    {
        Document *d = nullptr;
        {
            tt::ScopedRdLock rl(doc_pin_lock);
            d = doc_try_pin(doc);
        }
        if (!d) return {};
        std::vector<std::string> res;
        {
            NodeDocLock lock_(d);
            res = collect_uris_locked(d);
        }
        d->Release();
        return res;
    }
    std::vector<std::string> collect_uris_locked(Document *d) const
    {
        std::vector<std::string> res;
        if (!d || !d->xdoc) return res;
        std::unordered_set<std::string> seen;
        auto add_uri = [&](const xmlChar *href) {
            if (!href || !*href) return;
            std::string u((const char *)href);
            if (seen.insert(u).second) res.push_back(std::move(u));
        };
        std::vector<xmlNodePtr> stk;
        for (xmlNodePtr c = d->xdoc->last; c; c = c->prev) stk.push_back(c);
        while (!stk.empty()) {
            xmlNodePtr cur = stk.back(); stk.pop_back();
            if (cur->type == XML_ELEMENT_NODE) {
                for (xmlNsPtr ns = cur->nsDef; ns; ns = ns->next) add_uri(ns->href);
                if (cur->ns) add_uri(cur->ns->href);
                for (xmlAttrPtr a = cur->properties; a; a = a->next) if (a->ns) add_uri(a->ns->href);
                for (xmlNodePtr c = cur->last; c; c = c->prev)
                    if (c->type == XML_ELEMENT_NODE) stk.push_back(c);
            }
        }
        return res;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_poke_zero(out, sizeof *out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_probe_peek_copy(&g, piid, sizeof(GUID))) return E_POINTER;
        if (same(g, IID_IUnknown_) || same(g, IID_IDispatch_) || same(g, IID_SchemaCollection)) {
            AddRef(); return qi_poke_out(out, this);
        }
        if (same(g, IID_IDispatchEx_)) { AddRef(); return qi_poke_out(out, static_cast<IDispatchEx_ *>(&dispex_to)); }
        if (same(g, IID_ISupportErrorInfo_)) return create_dom_support_error_info(out);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    XSL_DISPATCH(IXMLDOMSchemaCollection)
    HRESULT WINAPI add(BSTR, VARIANT) override { return E_FAIL; }
    HRESULT WINAPI get(BSTR, IXMLDOMNode **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = NULL;
        return ver >= 6 ? E_NOTIMPL : S_OK;
    }
    HRESULT WINAPI remove(BSTR) override { return E_FAIL; }
    HRESULT WINAPI get_length(LONG *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof(LONG))) return E_POINTER;
        *n = (LONG)collect_uris_safe().size();
        return S_OK;
    }
    HRESULT WINAPI get_namespaceURI(LONG i, BSTR *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(BSTR))) return E_POINTER;
        auto uris = collect_uris_safe();
        if (i < 0 || (size_t)i >= uris.size()) {
            if (ver >= 6) *out = NULL;
            return E_FAIL;
        }
        *out = bstr8n(uris[(size_t)i]);
        return S_OK;
    }
    HRESULT WINAPI addCollection(IXMLDOMSchemaCollection *) override { return E_FAIL; }
    HRESULT WINAPI get__newEnum(IUnknown **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        auto *e = new (std::nothrow) Enum(this);
        if (!e) return E_OUTOFMEMORY;
        *out = static_cast<IUnknown *>(e);
        return S_OK;
    }
};
static void clear_doc_ns_coll_locked(IUnknown *coll)
{
    if (!coll) return;
    tt::ScopedWrLock wl(doc_pin_lock);
    static_cast<DocNamespacesCollection *>(coll)->doc = nullptr;
}
HRESULT WINAPI Document::get_namespaces(IXMLDOMSchemaCollection **out)
{
    if (!out) return E_POINTER;
    IXMLDOMSchemaCollection *nil = nullptr;
    if (!tt_probe_poke_copy(out, &nil, sizeof(nil))) return E_POINTER;
    IXMLDOMSchemaCollection *res = nullptr;
    {
        LOCK;
        if (!doc_ns_coll) {
            auto *c = new (std::nothrow) DocNamespacesCollection(this);
            if (!c) return E_OUTOFMEMORY;
            doc_ns_coll = c;
        }
        doc_ns_coll->AddRef();
        res = static_cast<IXMLDOMSchemaCollection *>(doc_ns_coll);
    }
    return msx_poke_com(out, res);
}

template <int V> HRESULT create_schema_cache(const GUID &iid, void **out)
{
    SchemaCache *c = new (std::nothrow) SchemaCache(V);
    if (!c) return E_OUTOFMEMORY;
    {
        MiscLock lock_;
        if (!SchemaCache::caches) SchemaCache::caches = new (std::nothrow) std::unordered_set<const void *>();
        if (!SchemaCache::caches) { delete c; return E_OUTOFMEMORY; }
        SchemaCache::caches->insert(c);
    }
    HRESULT hr = c->QueryInterface(iid, out);
    c->Release();
    return hr;
}

} // namespace msx

/* for msxml_http.cpp: responseXML and request bodies. A response is parsed with the defaults of the
 * request class's version (6.0: ProhibitDTD), and never loads anything besides itself: no external DTD or
 * entity (ResolveExternals off) and no validation, which would fetch the DTD (as MSXML's responseXML). */
HRESULT tt_msxml_doc_from_bytes(const std::string &bytes, int version, IDispatch **out)
{
    msx::PolicyScope policy_(&msx::no_loads);
    msx::Document *d = new (std::nothrow) msx::Document();
    if (!d || !d->xdoc) { if (d) d->Release(); *out = NULL; return E_OUTOFMEMORY; }
    d->set_version(version, false);
    d->resolve = false; d->validate_on_parse = false;
    VARIANT_BOOL ok;
    HRESULT hr = d->parse(bytes, false, &ok);
    *out = d;
    return hr;
}
/* A program's stream read to its end (load(), send()), from where it stands. Its end position (Seek to the end and
 * back, as wic's stream_length) is its length: read up to it, never at it (bug: 64 KiB Reads until one returned
 * nothing, a Read at the end of the program's stream; a stream over an array may assert there, the Guild Wars 2
 * class, topic 254). Without seeking (a forward-only stream fails the Seeks without moving) Stat's size is only a
 * capacity hint: Reads sized to it first, then on until a Read returns nothing, fails or says S_FALSE, as Windows
 * and Wine read (bug: Stat's size as a hard stop truncated a stream whose Stat understates its length, e.g. a
 * decompressing wrapper passing the container's Stat through). Accepted: such a stream whose Stat is exact gets one
 * Read at its end. A failing Read ends the data (Wine and Windows parse what came). E_INVALIDARG: not a stream;
 * a Seek back to the start position failing: its error (the stream was left at its end). */
HRESULT tt_msxml_read_stream(IUnknown *u, std::string *out)
{
    if (!tt_probe_com_iface(u, 3, true)) return E_INVALIDARG;
    tt::CallRefs refs;
    IStream_ *is = nullptr;
    msx::ISequentialStream_ *st = nullptr;
    HRESULT qhr = msx::qi_guest_local(u, IID_IStream_, (void **)&is);
    if (qhr >= 0 && is) {
        st = (msx::ISequentialStream_ *)is;
    } else {
        qhr = msx::qi_guest_local(u, msx::IID_ISequentialStream_, (void **)&st);
        if (qhr < 0 || !st) return E_INVALIDARG;
    }
    refs.hold(st, msx::release_com_safe);
    if (!tt_probe_com_iface(st, 4, true)) return E_INVALIDARG;
    uint64_t left = ~0ull;   /* bytes still to read; ~0: unknown */
    bool exact = false;      /* left is the stream's end, no Read beyond it */
    if (is && tt_probe_com_iface(is, 6, true)) {
        uint64_t pos = 0, end = 0, np = 0;
        HRESULT shr = tt_istream_seek(is, 0, 1 /* STREAM_SEEK_CUR */, &pos);
        bool have_pos = shr >= 0;
        if (!have_pos) pos = 0;   /* whatever a failing Seek left there */
        HRESULT ehr = have_pos ? tt_istream_seek(is, 0, 2 /* STREAM_SEEK_END */, &end) : E_FAIL;
        if (have_pos && ehr >= 0) {
            HRESULT hr = tt_istream_seek(is, (int64_t)pos, 0 /* STREAM_SEEK_SET */, &np);
            if (hr < 0 && end >= pos) hr = tt_istream_seek(is, -(int64_t)(end - pos), 1 /* STREAM_SEEK_CUR */, &np);   /* SET refused */
            if (hr < 0) return hr;
            left = end > pos ? end - pos : 0;
            exact = true;
        } else if (tt_probe_com_iface(is, 13, true)) {
            /* no end position: Stat's size from the start as a hint (a stream without Seek: assume position 0) */
            STATSTG_ stat = {};
            HRESULT sthr = tt_istream_stat(is, &stat, sizeof(stat), 1 /* STATFLAG_NONAME */);
            if (sthr >= 0) {
                if (stat.cbSize) left = stat.cbSize > pos ? stat.cbSize - pos : 0;
                /* STATFLAG_NONAME ignored: the name is CoTaskMemAlloc'd */
                if (stat.pwcsName) tt_CoTaskMemFree(stat.pwcsName);
            }
            if (!left) left = ~0ull;   /* a hint of 0 (or already past it): read on */
        }
    }
    char buf[4096];
    while (left) {
        size_t want = left < sizeof(buf) ? (size_t)left : sizeof(buf), got = 0;
        HRESULT hr = tt_istream_read_exact(st, buf, want, &got, S_FALSE);
        if (got) {
            size_t need = 0;
            if (!tt::checked_add(out->size(), got, &need) || !tt::try_str_reserve(*out, need)) {
                out->clear();
                return E_OUTOFMEMORY;
            }
            out->append(buf, got);
        }
        if (hr == E_OUTOFMEMORY) { out->clear(); return E_OUTOFMEMORY; }
        if (hr < 0 || hr == S_FALSE || !got) break;
        if (left != ~0ull && !(left -= got) && !exact) left = ~0ull;   /* past a Stat hint: on to the real end */
    }
    return S_OK;
}
bool tt_msxml_doc_bytes(IUnknown *u, std::string *out)
{
    msx::Document *d = msx::our_document_pinned(u);
    if (!d) return false;
    bool ok = false;
    {
        msx::NodeDocLock lock_(d);
        ok = d->save_bytes(out);
    }
    d->Release();
    return ok;
}
bool tt_msxml_xslt_transform(const std::string &xml_bytes, const std::string &xsl_bytes, std::string *out_utf8)
{
    if (!out_utf8 || xml_bytes.size() > (size_t)INT_MAX || xsl_bytes.size() > (size_t)INT_MAX) return false;
    out_utf8->clear();
    msx::PolicyScope policy_(&msx::no_loads);
    if (!msx::xslt_load()) return false;
    xmlDocPtr xdoc = xmlReadMemory(xml_bytes.data(), (int)xml_bytes.size(), "input.xml", NULL,
                                   XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING | XML_PARSE_HUGE);
    if (!xdoc) return false;
    xmlDocPtr sdoc = xmlReadMemory(xsl_bytes.data(), (int)xsl_bytes.size(), "style.xsl", NULL,
                                   XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING | XML_PARSE_HUGE);
    if (!sdoc) { xmlFreeDoc(xdoc); return false; }
    HRESULT hr = S_OK;
    xsltStylesheetPtr st = msx::xslt_compile((xmlNodePtr)sdoc, &hr);
    xmlFreeDoc(sdoc);
    if (!st) { xmlFreeDoc(xdoc); return false; }
    BSTR b = NULL;
    hr = msx::xslt_transform(st, (xmlNodePtr)xdoc, msx::xslt_settings(NULL), {}, &b, NULL);
    msx::xslt.free_style(st);
    xmlFreeDoc(xdoc);
    if (hr < 0 || !b) { if (b) tt_SysFreeString(b); return false; }
    *out_utf8 = msx::utf8(b);
    tt_SysFreeString(b);
    return true;
}

/* ------------------------------------------------------------------ class registration */

#define DOC_CLSID(tag, v, ft, lws, a, b, c, ...) static const GUID CLSID_##tag = { a, b, c, { __VA_ARGS__ } }; TT_COM_CLASS(msxml_##tag, CLSID_##tag, (msx::create_document<v, ft, lws>))
DOC_CLSID(DOMDocument_old, 3, false, true, 0x2933bf90, 0x7b36, 0x11d2, 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60);          /* Microsoft.XMLDOM */
DOC_CLSID(FreeThreaded_old, 3, true, true, 0x2933bf91, 0x7b36, 0x11d2, 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60);
DOC_CLSID(DOMDocument, 3, false, false, 0xf6d90f11, 0x9c73, 0x11d3, 0xb3, 0x2e, 0x00, 0xc0, 0x4f, 0x99, 0x0b, 0xb4);              /* Msxml2.DOMDocument */
DOC_CLSID(FreeThreaded, 3, true, false, 0xf6d90f12, 0x9c73, 0x11d3, 0xb3, 0x2e, 0x00, 0xc0, 0x4f, 0x99, 0x0b, 0xb4);
DOC_CLSID(DOMDocument26, 3, false, true, 0xf5078f1b, 0xc551, 0x11d3, 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21);
DOC_CLSID(FreeThreaded26, 3, true, true, 0xf5078f1c, 0xc551, 0x11d3, 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21);
DOC_CLSID(DOMDocument30, 3, false, false, 0xf5078f32, 0xc551, 0x11d3, 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21);
DOC_CLSID(FreeThreaded30, 3, true, false, 0xf5078f33, 0xc551, 0x11d3, 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21);
DOC_CLSID(DOMDocument60, 6, false, false, 0x88d96a05, 0xf192, 0x11d4, 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5);
DOC_CLSID(FreeThreaded60, 6, true, false, 0x88d96a06, 0xf192, 0x11d4, 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5);

#define XSL_CLSID(tag, a, b, c, ...) static const GUID CLSID_##tag = { a, b, c, { __VA_ARGS__ } }; TT_COM_CLASS(msxml_##tag, CLSID_##tag, msx::create_xsl_template)
XSL_CLSID(XSLTemplate, 0x2933bf94, 0x7b36, 0x11d2, 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60);
XSL_CLSID(XSLTemplate26, 0xf5078f21, 0xc551, 0x11d3, 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21);
XSL_CLSID(XSLTemplate30, 0xf5078f36, 0xc551, 0x11d3, 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21);
XSL_CLSID(XSLTemplate60, 0x88d96a08, 0xf192, 0x11d4, 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5);

#define SC_CLSID(tag, v, a, b, c, ...) static const GUID CLSID_##tag = { a, b, c, { __VA_ARGS__ } }; TT_COM_CLASS(msxml_##tag, CLSID_##tag, msx::create_schema_cache<v>)
SC_CLSID(XMLSchemaCache, 3, 0x373984c9, 0xb845, 0x449b, 0x91, 0xe7, 0x45, 0xac, 0x83, 0x03, 0x6a, 0xde);
SC_CLSID(XMLSchemaCache26, 3, 0xf5078f1d, 0xc551, 0x11d3, 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21);
SC_CLSID(XMLSchemaCache30, 3, 0xf5078f34, 0xc551, 0x11d3, 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21);
SC_CLSID(XMLSchemaCache60, 6, 0x88d96a07, 0xf192, 0x11d4, 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5);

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
    tt_com_register_progid("Msxml2.DOMDocument.6.0", &CLSID_DOMDocument60);
    tt_com_register_progid("Msxml2.FreeThreadedDOMDocument.6.0", &CLSID_FreeThreaded60);
    tt_com_register_progid("Msxml2.XMLSchemaCache", &CLSID_XMLSchemaCache);
    tt_com_register_progid("Msxml2.XMLSchemaCache.2.6", &CLSID_XMLSchemaCache26);
    tt_com_register_progid("Msxml2.XMLSchemaCache.3.0", &CLSID_XMLSchemaCache30);
    tt_com_register_progid("Msxml2.XMLSchemaCache.6.0", &CLSID_XMLSchemaCache60);
    tt_com_register_progid("Msxml2.XSLTemplate", &CLSID_XSLTemplate);
    tt_com_register_progid("Msxml2.XSLTemplate.2.6", &CLSID_XSLTemplate26);
    tt_com_register_progid("Msxml2.XSLTemplate.3.0", &CLSID_XSLTemplate30);
    tt_com_register_progid("Msxml2.XSLTemplate.6.0", &CLSID_XSLTemplate60);
}

static msx::Document *msxml_qi_doc(tt::IUnknown *unk)
{
    return msx::our_document_pinned(unk);
}
namespace tt_p2_web_script {
bool tt_msxml_is_domdoc(tt::IUnknown *unk)
{
    msx::Document *d = msxml_qi_doc(unk);
    if (!d) return false;
    d->Release();
    return true;
}
HRESULT tt_msxml_sax_start_doc(tt::IUnknown *unk)
{
    using namespace msx;
    Document *d = msxml_qi_doc(unk);
    if (!d) return E_INVALIDARG;
    HRESULT hr = S_OK;
    {
        NodeDocLock lock_(d);
        xmlDocPtr nd = xmlNewDoc(X("1.0"));
        if (!nd) hr = E_OUTOFMEMORY;
        else {
            d->replace(nd);
            d->sax_stack.clear();
            d->sax_writing = true;
        }
    }
    d->Release();
    return hr;
}
HRESULT tt_msxml_sax_start_elem(tt::IUnknown *unk, const char *uri, const char *qn,
                                const std::vector<std::pair<std::string, std::string>> &attrs,
                                const char *pending_text)
{
    using namespace msx;
    Document *d = msxml_qi_doc(unk);
    if (!d) return E_INVALIDARG;
    HRESULT hr = S_OK;
    {
        NodeDocLock lock_(d);
        if (!d->xdoc) hr = E_FAIL;
        else if (!tt::try_vec_grow(d->sax_stack, d->sax_stack.size() + 1)) hr = E_OUTOFMEMORY;
        else {
            xmlNodePtr parent = d->sax_stack.empty() ? (xmlNodePtr)d->xdoc : d->sax_stack.back();
            if (pending_text && *pending_text && !d->sax_stack.empty()) {
                xmlNodePtr tn = xmlNewDocText(d->xdoc, X(pending_text));
                if (tn) xmlAddChild(parent, tn);
            }
            xmlNodePtr el = d->new_element(qn ? qn : "", uri ? uri : "");
            if (!el) hr = E_OUTOFMEMORY;
            else {
                for (const auto &kv : attrs) xmlNewProp(el, X(kv.first), X(kv.second));
                xmlAddChild(parent, el);
                d->sax_stack.push_back(el);
                d->dom_gen++;
            }
        }
    }
    d->Release();
    return hr;
}
HRESULT tt_msxml_sax_end_elem(tt::IUnknown *unk, const char *pending_text)
{
    using namespace msx;
    Document *d = msxml_qi_doc(unk);
    if (!d) return E_INVALIDARG;
    {
        NodeDocLock lock_(d);
        if (!d->sax_stack.empty()) {
            xmlNodePtr cur = d->sax_stack.back();
            if (pending_text && *pending_text && d->xdoc) {
                xmlNodePtr tn = xmlNewDocText(d->xdoc, X(pending_text));
                if (tn) xmlAddChild(cur, tn);
            }
            d->sax_stack.pop_back();
            d->dom_gen++;
        }
    }
    d->Release();
    return S_OK;
}
HRESULT tt_msxml_sax_end_doc(tt::IUnknown *unk)
{
    using namespace msx;
    Document *d = msxml_qi_doc(unk);
    if (!d) return S_OK;
    {
        NodeDocLock lock_(d);
        d->sax_writing = false;
        d->sax_stack.clear();
    }
    d->Release();
    return S_OK;
}
}

/* msxml3.dll/msxml6.dll are loaded for their class factories; DllGetClassObject reaches the registry above */
static WINAPI HRESULT tt_msxml_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    return tt_dll_get_class_object(clsid, iid, out);
}
static WINAPI HRESULT tt_msxml_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_msxml_DllRegisterServer(void) { return S_OK; }
static WINAPI BOOL tt_msxml_DllMain(HMODULE hinst, DWORD reason, void *reserved)
{
    (void)hinst; (void)reason; (void)reserved;
    return TRUE;
}
static WINAPI HRESULT tt_msxml_DllGetActivationFactory(void *activatableClassId, void **factory)
{
    (void)activatableClassId;
    if (!factory || !tt_mem_writable(factory, sizeof(*factory))) return E_POINTER;
    *factory = nullptr;
    return (HRESULT)0x80040111u /* CLASS_E_CLASSNOTAVAILABLE */;
}
static WINAPI HRESULT tt_msxml_DllSetProperty(const GUID *prop, const void *val)
{
    (void)prop; (void)val;
    return E_NOTIMPL;
}
TT_EXPORTS("msxml3", msxml3, { "DllGetClassObject", (void *)tt_msxml_DllGetClassObject }, { "DllCanUnloadNow", (void *)tt_msxml_DllCanUnloadNow },
    { "DllMain", (void *)tt_msxml_DllMain },
    { "DllRegisterServer", (void *)tt_msxml_DllRegisterServer }, { "DllUnregisterServer", (void *)tt_msxml_DllRegisterServer })
TT_EXPORTS("msxml6", msxml6, { "DllGetClassObject", (void *)tt_msxml_DllGetClassObject }, { "DllCanUnloadNow", (void *)tt_msxml_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_msxml_DllGetActivationFactory }, { "DllSetProperty", (void *)tt_msxml_DllSetProperty },
    { "DllRegisterServer", (void *)tt_msxml_DllRegisterServer }, { "DllUnregisterServer", (void *)tt_msxml_DllRegisterServer })
