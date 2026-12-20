/*
 * wave_1297_msxml_conformance: Dual-arch regression test for Wave 1297 Win11 26100
 * msxml3 + msxml6 DOMDocument, SAXXMLReader, MXXMLWriter, and SAXAttributes fixes.
 */
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static const GUID kCLSID_DOMDocument30   = { 0xF5078F32, 0xC551, 0x11D3, { 0x89,0xB9,0x00,0x00,0xF8,0x1F,0xE2,0x21 } };
static const GUID kCLSID_DOMDocument60   = { 0x88D96A05, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID kCLSID_SAXXMLReader30  = { 0x3124C396, 0xFB13, 0x4836, { 0xA6,0xAD,0x13,0x17,0xF1,0x71,0x36,0x88 } };
static const GUID kCLSID_SAXXMLReader60  = { 0x88D96A0C, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID kCLSID_MXXMLWriter30   = { 0x3D813DFE, 0x6C91, 0x4A4E, { 0x8F,0x41,0x04,0x34,0x6A,0x84,0x1D,0x9C } };
static const GUID kCLSID_MXXMLWriter60   = { 0x88D96A0F, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID kCLSID_SAXAttributes30 = { 0x3E784A01, 0xF3AE, 0x4DC0, { 0x93,0x54,0x95,0x26,0xB9,0x37,0x0E,0xBA } };
static const GUID kCLSID_SAXAttributes60 = { 0x88D96A0E, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };

static const GUID kIID_IXMLDOMDocument   = { 0x2933BF81, 0x7B36, 0x11D2, { 0xB2,0x0E,0x00,0xC0,0x4F,0x98,0x3E,0x60 } };
static const GUID kIID_IXMLDOMDocument2  = { 0x2933BF95, 0x7B36, 0x11D2, { 0xB2,0x0E,0x00,0xC0,0x4F,0x98,0x3E,0x60 } };
static const GUID kIID_IXMLDOMParseError2 = { 0x3EFAA428, 0x272F, 0x11D2, { 0x83,0x6F,0x00,0x00,0xF8,0x7A,0x77,0x82 } };
static const GUID kIID_IOleCommandTarget = { 0xB722BCCB, 0x4E68, 0x101B, { 0xA2,0xBC,0x00,0xAA,0x00,0x40,0x47,0x70 } };
static const GUID kIID_IPersistMoniker   = { 0x79EAC9C9, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID kIID_IProvideClassInfo = { 0xB196B283, 0xBAB4, 0x101A, { 0xB6,0x9C,0x00,0xAA,0x00,0x34,0x1D,0x07 } };
static const GUID kIID_ISAXXMLReader     = { 0xA4F96ED0, 0xF829, 0x476E, { 0x81,0xC0,0xCD,0xC7,0xBD,0x2A,0x08,0x02 } };
static const GUID kIID_IMXWriter         = { 0x4D7FF4BA, 0x1565, 0x4EA8, { 0x94,0xE1,0x6E,0x72,0x4A,0x46,0xF9,0x8D } };
static const GUID kIID_ISAXContentHandler = { 0x1545CDFA, 0x9E4E, 0x4497, { 0xA8,0xA4,0x2B,0xF7,0xD0,0x11,0x2C,0x44 } };
static const GUID kIID_ISAXLexicalHandler = { 0x7F85D5F5, 0x47A8, 0x4497, { 0xBD,0xA5,0x84,0xBA,0x04,0x81,0x9E,0xA6 } };
static const GUID kIID_ISAXDeclHandler   = { 0x862629AC, 0x771A, 0x47B2, { 0x83,0x37,0x4E,0x68,0x43,0xC1,0xBE,0x90 } };
static const GUID kIID_IMXAttributes     = { 0xF10D27CC, 0x3EC0, 0x415C, { 0x8E,0xD8,0x77,0xAB,0x1C,0x5E,0x72,0x62 } };
static const GUID kIID_ISAXAttributes    = { 0xF078ABE1, 0x45D2, 0x4832, { 0x91,0xEA,0x44,0x66,0xCE,0x2F,0x25,0xC9 } };
static const GUID kIID_IVBSAXContentHandler = { 0x2ED7290A, 0x4DD5, 0x4B46, { 0xBB,0x26,0x4E,0x41,0x55,0xE7,0x7F,0xAA } };

/* Minimal COM vtables for msxml interfaces */
typedef struct IXMLDOMNode_t IXMLDOMNode_t;
typedef struct IXMLDOMDocument2_t IXMLDOMDocument2_t;
typedef struct IXMLDOMParseError2_t IXMLDOMParseError2_t;
typedef struct IXMLDOMParseErrorCollection_t IXMLDOMParseErrorCollection_t;
typedef struct IXMLDOMImplementation_t IXMLDOMImplementation_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_item)(void *, LONG, void **);
    HRESULT (WINAPI *get_length)(void *, LONG *);
    HRESULT (WINAPI *get_next)(void *, void **);
    HRESULT (WINAPI *reset)(void *);
    HRESULT (WINAPI *get__newEnum)(void *, IUnknown **);
} IXMLDOMParseErrorCollectionVtbl_t;
struct IXMLDOMParseErrorCollection_t { const IXMLDOMParseErrorCollectionVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_errorCode)(void *, LONG *);
    HRESULT (WINAPI *get_url)(void *, BSTR *);
    HRESULT (WINAPI *get_reason)(void *, BSTR *);
    HRESULT (WINAPI *get_srcText)(void *, BSTR *);
    HRESULT (WINAPI *get_line)(void *, LONG *);
    HRESULT (WINAPI *get_linepos)(void *, LONG *);
    HRESULT (WINAPI *get_filepos)(void *, LONG *);
    HRESULT (WINAPI *get_errorXPath)(void *, BSTR *);
    HRESULT (WINAPI *get_allErrors)(void *, IXMLDOMParseErrorCollection_t **);
} IXMLDOMParseError2Vtbl_t;
struct IXMLDOMParseError2_t { const IXMLDOMParseError2Vtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *hasFeature)(void *, BSTR, BSTR, VARIANT_BOOL *);
} IXMLDOMImplementationVtbl_t;
struct IXMLDOMImplementation_t { const IXMLDOMImplementationVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_nodeName)(void *, BSTR *);
    HRESULT (WINAPI *get_nodeValue)(void *, VARIANT *);
    HRESULT (WINAPI *put_nodeValue)(void *, VARIANT);
    HRESULT (WINAPI *get_nodeType)(void *, int *);
    HRESULT (WINAPI *get_parentNode)(void *, IXMLDOMNode_t **);
    HRESULT (WINAPI *get_childNodes)(void *, void **);
    HRESULT (WINAPI *get_firstChild)(void *, IXMLDOMNode_t **);
    HRESULT (WINAPI *get_lastChild)(void *, IXMLDOMNode_t **);
    HRESULT (WINAPI *get_previousSibling)(void *, IXMLDOMNode_t **);
    HRESULT (WINAPI *get_nextSibling)(void *, IXMLDOMNode_t **);
    HRESULT (WINAPI *get_attributes)(void *, void **);
    HRESULT (WINAPI *insertBefore)(void *, IXMLDOMNode_t *, VARIANT, IXMLDOMNode_t **);
    HRESULT (WINAPI *replaceChild)(void *, IXMLDOMNode_t *, IXMLDOMNode_t *, IXMLDOMNode_t **);
    HRESULT (WINAPI *removeChild)(void *, IXMLDOMNode_t *, IXMLDOMNode_t **);
    HRESULT (WINAPI *appendChild)(void *, IXMLDOMNode_t *, IXMLDOMNode_t **);
    HRESULT (WINAPI *hasChildNodes)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_ownerDocument)(void *, void **);
    HRESULT (WINAPI *cloneNode)(void *, VARIANT_BOOL, IXMLDOMNode_t **);
    HRESULT (WINAPI *get_nodeTypeString)(void *, BSTR *);
    HRESULT (WINAPI *get_text)(void *, BSTR *);
    HRESULT (WINAPI *put_text)(void *, BSTR);
    HRESULT (WINAPI *get_specified)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_definition)(void *, IXMLDOMNode_t **);
    HRESULT (WINAPI *get_nodeTypedValue)(void *, VARIANT *);
    HRESULT (WINAPI *put_nodeTypedValue)(void *, VARIANT);
    HRESULT (WINAPI *get_dataType)(void *, VARIANT *);
    HRESULT (WINAPI *put_dataType)(void *, BSTR);
    HRESULT (WINAPI *get_xml)(void *, BSTR *);
    HRESULT (WINAPI *transformNode)(void *, IXMLDOMNode_t *, BSTR *);
    HRESULT (WINAPI *selectNodes)(void *, BSTR, void **);
    HRESULT (WINAPI *selectSingleNode)(void *, BSTR, IXMLDOMNode_t **);
    HRESULT (WINAPI *get_parsed)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_namespaceURI)(void *, BSTR *);
    HRESULT (WINAPI *get_prefix)(void *, BSTR *);
    HRESULT (WINAPI *get_baseName)(void *, BSTR *);
    HRESULT (WINAPI *transformNodeToObject)(void *, IXMLDOMNode_t *, VARIANT);
    /* IXMLDOMDocument */
    HRESULT (WINAPI *get_doctype)(void *, IXMLDOMNode_t **);
    HRESULT (WINAPI *get_implementation)(void *, IXMLDOMImplementation_t **);
    HRESULT (WINAPI *get_documentElement)(void *, IXMLDOMNode_t **);
    HRESULT (WINAPI *putref_documentElement)(void *, IXMLDOMNode_t *);
    HRESULT (WINAPI *createElement)(void *, BSTR, IXMLDOMNode_t **);
    HRESULT (WINAPI *createDocumentFragment)(void *, IXMLDOMNode_t **);
    HRESULT (WINAPI *createTextNode)(void *, BSTR, IXMLDOMNode_t **);
    HRESULT (WINAPI *createComment)(void *, BSTR, IXMLDOMNode_t **);
    HRESULT (WINAPI *createCDATASection)(void *, BSTR, IXMLDOMNode_t **);
    HRESULT (WINAPI *createProcessingInstruction)(void *, BSTR, BSTR, IXMLDOMNode_t **);
    HRESULT (WINAPI *createAttribute)(void *, BSTR, IXMLDOMNode_t **);
    HRESULT (WINAPI *createEntityReference)(void *, BSTR, IXMLDOMNode_t **);
    HRESULT (WINAPI *getElementsByTagName)(void *, BSTR, void **);
    HRESULT (WINAPI *createNode)(void *, VARIANT, BSTR, BSTR, IXMLDOMNode_t **);
    HRESULT (WINAPI *nodeFromID)(void *, BSTR, IXMLDOMNode_t **);
    HRESULT (WINAPI *load)(void *, VARIANT, VARIANT_BOOL *);
    HRESULT (WINAPI *get_readyState)(void *, LONG *);
    HRESULT (WINAPI *get_parseError)(void *, IXMLDOMParseError2_t **);
    HRESULT (WINAPI *get_url)(void *, BSTR *);
    HRESULT (WINAPI *get_async)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_async)(void *, VARIANT_BOOL);
    HRESULT (WINAPI *abort)(void *);
    HRESULT (WINAPI *loadXML)(void *, BSTR, VARIANT_BOOL *);
    HRESULT (WINAPI *save)(void *, VARIANT);
    HRESULT (WINAPI *get_validateOnParse)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_validateOnParse)(void *, VARIANT_BOOL);
    HRESULT (WINAPI *get_resolveExternals)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_resolveExternals)(void *, VARIANT_BOOL);
    HRESULT (WINAPI *get_preserveWhiteSpace)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_preserveWhiteSpace)(void *, VARIANT_BOOL);
    HRESULT (WINAPI *put_onreadystatechange)(void *, VARIANT);
    HRESULT (WINAPI *put_ondataavailable)(void *, VARIANT);
    HRESULT (WINAPI *put_ontransformnode)(void *, VARIANT);
    /* IXMLDOMDocument2 */
    HRESULT (WINAPI *get_namespaces)(void *, void **);
    HRESULT (WINAPI *get_schemas)(void *, VARIANT *);
    HRESULT (WINAPI *putref_schemas)(void *, VARIANT);
    HRESULT (WINAPI *validate)(void *, IXMLDOMParseError2_t **);
    HRESULT (WINAPI *setProperty)(void *, BSTR, VARIANT);
    HRESULT (WINAPI *getProperty)(void *, BSTR, VARIANT *);
} IXMLDOMDocument2Vtbl_t;
struct IXMLDOMDocument2_t { const IXMLDOMDocument2Vtbl_t *lpVtbl; };
struct IXMLDOMNode_t { const IXMLDOMDocument2Vtbl_t *lpVtbl; };

typedef struct ISAXXMLReader_t ISAXXMLReader_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *getFeature)(void *, const WCHAR *, VARIANT_BOOL *);
    HRESULT (WINAPI *putFeature)(void *, const WCHAR *, VARIANT_BOOL);
    HRESULT (WINAPI *getProperty)(void *, const WCHAR *, VARIANT *);
    HRESULT (WINAPI *putProperty)(void *, const WCHAR *, VARIANT);
    HRESULT (WINAPI *getEntityResolver)(void *, void **);
    HRESULT (WINAPI *putEntityResolver)(void *, void *);
    HRESULT (WINAPI *getContentHandler)(void *, void **);
    HRESULT (WINAPI *putContentHandler)(void *, void *);
    HRESULT (WINAPI *getDTDHandler)(void *, void **);
    HRESULT (WINAPI *putDTDHandler)(void *, void *);
    HRESULT (WINAPI *getErrorHandler)(void *, void **);
    HRESULT (WINAPI *putErrorHandler)(void *, void *);
    HRESULT (WINAPI *getBaseURL)(void *, const WCHAR **);
    HRESULT (WINAPI *putBaseURL)(void *, const WCHAR *);
    HRESULT (WINAPI *getSecureBaseURL)(void *, const WCHAR **);
    HRESULT (WINAPI *putSecureBaseURL)(void *, const WCHAR *);
    HRESULT (WINAPI *parse)(void *, VARIANT);
    HRESULT (WINAPI *parseURL)(void *, const WCHAR *);
} ISAXXMLReaderVtbl_t;
struct ISAXXMLReader_t { const ISAXXMLReaderVtbl_t *lpVtbl; };

typedef struct IMXWriter_t IMXWriter_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *put_output)(void *, VARIANT);
    HRESULT (WINAPI *get_output)(void *, VARIANT *);
    HRESULT (WINAPI *put_encoding)(void *, BSTR);
    HRESULT (WINAPI *get_encoding)(void *, BSTR *);
    HRESULT (WINAPI *put_byteOrderMark)(void *, VARIANT_BOOL);
    HRESULT (WINAPI *get_byteOrderMark)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_indent)(void *, VARIANT_BOOL);
    HRESULT (WINAPI *get_indent)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_standalone)(void *, VARIANT_BOOL);
    HRESULT (WINAPI *get_standalone)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_omitXMLDeclaration)(void *, VARIANT_BOOL);
    HRESULT (WINAPI *get_omitXMLDeclaration)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_version)(void *, BSTR);
    HRESULT (WINAPI *get_version)(void *, BSTR *);
    HRESULT (WINAPI *put_disableOutputEscaping)(void *, VARIANT_BOOL);
    HRESULT (WINAPI *get_disableOutputEscaping)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *flush)(void *);
} IMXWriterVtbl_t;
struct IMXWriter_t { const IMXWriterVtbl_t *lpVtbl; };

typedef struct ISAXContentHandler_t ISAXContentHandler_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *putDocumentLocator)(void *, void *);
    HRESULT (WINAPI *startDocument)(void *);
    HRESULT (WINAPI *endDocument)(void *);
    HRESULT (WINAPI *startPrefixMapping)(void *, const WCHAR *, int, const WCHAR *, int);
    HRESULT (WINAPI *endPrefixMapping)(void *, const WCHAR *, int);
    HRESULT (WINAPI *startElement)(void *, const WCHAR *, int, const WCHAR *, int, const WCHAR *, int, void *);
    HRESULT (WINAPI *endElement)(void *, const WCHAR *, int, const WCHAR *, int, const WCHAR *, int);
    HRESULT (WINAPI *characters)(void *, const WCHAR *, int);
    HRESULT (WINAPI *ignorableWhitespace)(void *, const WCHAR *, int);
    HRESULT (WINAPI *processingInstruction)(void *, const WCHAR *, int, const WCHAR *, int);
    HRESULT (WINAPI *skippedEntity)(void *, const WCHAR *, int);
} ISAXContentHandlerVtbl_t;
struct ISAXContentHandler_t { const ISAXContentHandlerVtbl_t *lpVtbl; };

typedef struct ISAXLexicalHandler_t ISAXLexicalHandler_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *startDTD)(void *, const WCHAR *, int, const WCHAR *, int, const WCHAR *, int);
    HRESULT (WINAPI *endDTD)(void *);
    HRESULT (WINAPI *startEntity)(void *, const WCHAR *, int);
    HRESULT (WINAPI *endEntity)(void *, const WCHAR *, int);
    HRESULT (WINAPI *startCDATA)(void *);
    HRESULT (WINAPI *endCDATA)(void *);
    HRESULT (WINAPI *comment)(void *, const WCHAR *, int);
} ISAXLexicalHandlerVtbl_t;
struct ISAXLexicalHandler_t { const ISAXLexicalHandlerVtbl_t *lpVtbl; };

typedef struct IMXAttributes_t IMXAttributes_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *addAttribute)(void *, BSTR, BSTR, BSTR, BSTR, BSTR);
} IMXAttributesVtbl_t;
struct IMXAttributes_t { const IMXAttributesVtbl_t *lpVtbl; };

typedef struct ISAXAttributes_t ISAXAttributes_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *getLength)(void *, int *);
    HRESULT (WINAPI *getURI)(void *, int, const WCHAR **, int *);
    HRESULT (WINAPI *getLocalName)(void *, int, const WCHAR **, int *);
    HRESULT (WINAPI *getQName)(void *, int, const WCHAR **, int *);
    HRESULT (WINAPI *getName)(void *, int, const WCHAR **, int *, const WCHAR **, int *, const WCHAR **, int *);
    HRESULT (WINAPI *getIndexFromName)(void *, const WCHAR *, int, const WCHAR *, int, int *);
    HRESULT (WINAPI *getIndexFromQName)(void *, const WCHAR *, int, int *);
} ISAXAttributesVtbl_t;
struct ISAXAttributes_t { const ISAXAttributesVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *putref_documentLocator)(void *, IUnknown *);
    HRESULT (WINAPI *startDocument)(void *);
    HRESULT (WINAPI *endDocument)(void *);
    HRESULT (WINAPI *startPrefixMapping)(void *, BSTR *, BSTR *);
    HRESULT (WINAPI *endPrefixMapping)(void *, BSTR *);
    HRESULT (WINAPI *startElement)(void *, BSTR *, BSTR *, BSTR *, IUnknown *);
    HRESULT (WINAPI *endElement)(void *, BSTR *, BSTR *, BSTR *);
    HRESULT (WINAPI *characters)(void *, BSTR *);
    HRESULT (WINAPI *ignorableWhitespace)(void *, BSTR *);
    HRESULT (WINAPI *processingInstruction)(void *, BSTR *, BSTR *);
    HRESULT (WINAPI *skippedEntity)(void *, BSTR *);
} IVBSAXContentHandlerVtbl_t;
typedef struct { const IVBSAXContentHandlerVtbl_t *lpVtbl; } IVBSAXContentHandler_t;

typedef struct {
    const ISAXContentHandlerVtbl_t *lpVtbl;
    int is_v6;
    int saw_elem;
} AttrCheckHandler;

static HRESULT WINAPI ach_qi(void *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_ISAXContentHandler)) {
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ach_addref(void *self) { (void)self; return 2; }
static ULONG WINAPI ach_release(void *self) { (void)self; return 1; }
static HRESULT WINAPI ach_put_loc(void *s, void *l) { (void)s; (void)l; return S_OK; }
static HRESULT WINAPI ach_ok0(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI ach_pfx(void *s, const WCHAR *a, int na, const WCHAR *b, int nb) { (void)s; (void)a; (void)na; (void)b; (void)nb; return S_OK; }
static HRESULT WINAPI ach_epfx(void *s, const WCHAR *a, int na) { (void)s; (void)a; (void)na; return S_OK; }
static HRESULT WINAPI ach_start_elem(void *self, const WCHAR *u, int nu, const WCHAR *l, int nl,
                                     const WCHAR *q, int nq, void *atts)
{
    AttrCheckHandler *h = (AttrCheckHandler *)self;
    (void)u; (void)nu; (void)l; (void)nl; (void)q; (void)nq;
    h->saw_elem++;
    if (atts) {
        ISAXAttributes_t *sa = (ISAXAttributes_t *)atts;
        HRESULT hr = sa->lpVtbl->getIndexFromQName(sa, NULL, 0, NULL);
        CHECK(hr == (h->is_v6 ? E_INVALIDARG : E_POINTER),
              "reader startElement atts getIndexFromQName(NULL) v%d hr=%#lx", h->is_v6 ? 6 : 3, hr);
        const WCHAR *ptr = (const WCHAR *)(uintptr_t)0xdeadbeef;
        int len = -1;
        hr = sa->lpVtbl->getURI(sa, 99, &ptr, &len);
        CHECK(hr == E_INVALIDARG && (h->is_v6 ? (ptr == NULL && len == 0) : (ptr == (const WCHAR *)(uintptr_t)0xdeadbeef && len == -1)),
              "reader startElement atts getURI OOB v%d hr=%#lx len=%d", h->is_v6 ? 6 : 3, hr, len);
    }
    return S_OK;
}
static HRESULT WINAPI ach_end_elem(void *s, const WCHAR *a, int na, const WCHAR *b, int nb, const WCHAR *c, int nc)
{ (void)s; (void)a; (void)na; (void)b; (void)nb; (void)c; (void)nc; return S_OK; }
static HRESULT WINAPI ach_chars(void *s, const WCHAR *a, int na) { (void)s; (void)a; (void)na; return S_OK; }
static const ISAXContentHandlerVtbl_t g_ach_vtbl = {
    ach_qi, ach_addref, ach_release, ach_put_loc, ach_ok0, ach_ok0,
    ach_pfx, ach_epfx, ach_start_elem, ach_end_elem, ach_chars, ach_chars, ach_pfx, ach_epfx
};

static void test_domdoc_interfaces_and_dtd(const GUID *clsid, int is_v6)
{
    IXMLDOMDocument2_t *doc = NULL;
    HRESULT hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &kIID_IXMLDOMDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance DOMDocument v%d hr=%#lx", is_v6 ? 6 : 3, hr);
    if (!doc) return;

    void *pv = NULL;
    hr = doc->lpVtbl->QueryInterface(doc, &kIID_IOleCommandTarget, &pv);
    CHECK(hr == S_OK && pv != NULL, "QI IOleCommandTarget hr=%#lx", hr);
    if (pv) IUnknown_Release((IUnknown *)pv);
    pv = NULL;
    hr = doc->lpVtbl->QueryInterface(doc, &kIID_IPersistMoniker, &pv);
    CHECK(hr == S_OK && pv != NULL, "QI IPersistMoniker hr=%#lx", hr);
    if (pv) IUnknown_Release((IUnknown *)pv);
    pv = NULL;
    hr = doc->lpVtbl->QueryInterface(doc, &kIID_IProvideClassInfo, &pv);
    CHECK(hr == S_OK && pv != NULL, "QI IProvideClassInfo hr=%#lx", hr);
    if (pv) IUnknown_Release((IUnknown *)pv);
    pv = NULL;
    hr = doc->lpVtbl->QueryInterface(doc, &IID_ISequentialStream, &pv);
    CHECK(hr == E_NOINTERFACE, "QI ISequentialStream on doc hr=%#lx", hr);

    /* DocStream QI + Write -> parse on Release + Read EOF returns S_OK */
    IStream *stm = NULL;
    hr = doc->lpVtbl->QueryInterface(doc, &IID_IStream, (void **)&stm);
    CHECK(hr == S_OK && stm != NULL, "QI IStream hr=%#lx", hr);
    if (stm) {
        void *p2 = NULL;
        hr = IStream_QueryInterface(stm, &kIID_IXMLDOMDocument, &p2);
        CHECK(hr == E_NOINTERFACE, "DocStream QI IXMLDOMDocument hr=%#lx", hr);
        ULONG wr = 0;
        hr = IStream_Write(stm, "<a>hello</a>", 12, &wr);
        CHECK(hr == S_OK && wr == 12, "DocStream Write hr=%#lx wr=%lu", hr, wr);
        IStream_Release(stm);
        BSTR xml = NULL;
        hr = doc->lpVtbl->get_xml(doc, &xml);
        CHECK(hr == S_OK && xml && wcscmp(xml, L"<a>hello</a>\r\n") == 0, "DocStream parse xml=%ls", xml ? xml : L"(null)");
        if (xml) SysFreeString(xml);

        stm = NULL;
        hr = doc->lpVtbl->QueryInterface(doc, &IID_IStream, (void **)&stm);
        CHECK(hr == S_OK && stm != NULL, "QI IStream for read hr=%#lx", hr);
        if (stm) {
            char buf[32] = {0};
            ULONG rd = 0;
            hr = IStream_Read(stm, buf, 14, &rd);
            CHECK(hr == S_OK && rd == 14 && memcmp(buf, "<a>hello</a>\r\n", 14) == 0, "DocStream Read hr=%#lx rd=%lu", hr, rd);
            rd = 99;
            hr = IStream_Read(stm, buf, 4, &rd);
            CHECK(hr == S_OK && rd == 0, "DocStream EOF Read hr=%#lx rd=%lu", hr, rd);
            IStream_Release(stm);
        }
    }

    /* DTD validation error codes + MultipleErrorMessages */
    if (is_v6) {
        VARIANT v; VariantInit(&v); V_VT(&v) = VT_BOOL; V_BOOL(&v) = VARIANT_FALSE;
        BSTR p = SysAllocString(L"ProhibitDTD");
        CHECK(doc->lpVtbl->setProperty(doc, p, v) == S_OK, "ProhibitDTD=false");
        SysFreeString(p);
    }
    doc->lpVtbl->put_validateOnParse(doc, VARIANT_FALSE);

    static const struct { const WCHAR *xml; LONG want; } cases[] = {
        { L"<!DOCTYPE r [<!ELEMENT r (a+)> <!ELEMENT a EMPTY>]><r>  </r>", (LONG)0xC00CE011 },
        { L"<!DOCTYPE r [<!ELEMENT r (d)> <!ELEMENT d EMPTY> <!ELEMENT a EMPTY>]><r><d><a/></d></r>", (LONG)0xC00CE014 },
        { L"<!DOCTYPE r [<!ELEMENT r (d)> <!ELEMENT d EMPTY>]><r><d>txt</d></r>", (LONG)0xC00CE018 },
        { L"<!DOCTYPE r [<!ELEMENT r (a)> <!ELEMENT a EMPTY>]><r>oops<a/></r>", (LONG)0xC00CE018 },
        { L"<!DOCTYPE r [<!ELEMENT r (a,a)> <!ELEMENT a EMPTY> <!ATTLIST a id ID #REQUIRED>]><r><a id=\"x\"/><a id=\"x\"/></r>", (LONG)0xC00CE200 },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        BSTR s = SysAllocString(cases[i].xml);
        VARIANT_BOOL ok = VARIANT_FALSE;
        hr = doc->lpVtbl->loadXML(doc, s, &ok);
        SysFreeString(s);
        CHECK(hr == S_OK, "loadXML case %u hr=%#lx", (unsigned)i, hr);
        IXMLDOMParseError2_t *err = NULL;
        hr = doc->lpVtbl->validate(doc, &err);
        CHECK(hr == S_FALSE && err != NULL, "validate case %u hr=%#lx", (unsigned)i, hr);
        if (err) {
            LONG code = 0;
            err->lpVtbl->get_errorCode(err, &code);
            CHECK(code == cases[i].want, "validate case %u got %#lx want %#lx", (unsigned)i, code, cases[i].want);
            err->lpVtbl->Release(err);
        }
    }

    if (is_v6) {
        VARIANT v; VariantInit(&v); V_VT(&v) = VT_BOOL; V_BOOL(&v) = VARIANT_TRUE;
        BSTR p = SysAllocString(L"MultipleErrorMessages");
        CHECK(doc->lpVtbl->setProperty(doc, p, v) == S_OK, "MultipleErrorMessages=true");
        SysFreeString(p);
        BSTR s = SysAllocString(L"<!DOCTYPE r [<!ELEMENT r EMPTY><!ATTLIST r req CDATA #REQUIRED sent (yes|no) \"no\">]><r sent=\"bad\"/>");
        doc->lpVtbl->loadXML(doc, s, NULL);
        SysFreeString(s);
        IXMLDOMParseError2_t *err = NULL;
        hr = doc->lpVtbl->validate(doc, &err);
        CHECK(hr == S_FALSE && err != NULL, "multi validate hr=%#lx", hr);
        if (err) {
            LONG code = 0;
            err->lpVtbl->get_errorCode(err, &code);
            CHECK(code == (LONG)0xC00CE017, "multi primary error %#lx != 0xc00ce017", code);
            IXMLDOMParseErrorCollection_t *col = NULL;
            hr = err->lpVtbl->get_allErrors(err, &col);
            CHECK(hr == S_OK && col != NULL, "get_allErrors hr=%#lx", hr);
            if (col) {
                LONG len = 0;
                col->lpVtbl->get_length(col, &len);
                CHECK(len == 2, "allErrors length=%ld want 2", len);
                CHECK(col->lpVtbl->GetTypeInfoCount(col, NULL) == E_POINTER, "col GetTypeInfoCount(NULL) -> E_POINTER");
                CHECK(col->lpVtbl->GetTypeInfoCount(col, (UINT *)(uintptr_t)0x1) == E_POINTER, "col GetTypeInfoCount(bad) -> E_POINTER");
                CHECK(col->lpVtbl->GetTypeInfo(col, 0, 0, (void **)(uintptr_t)0x1) == E_POINTER, "col GetTypeInfo(bad) -> E_POINTER");
                void *it1 = NULL, *it2 = NULL, *it3 = NULL;
                CHECK(col->lpVtbl->get_next(col, &it1) == S_OK && it1 != NULL, "col get_next 1");
                CHECK(col->lpVtbl->get_next(col, &it2) == S_OK && it2 != NULL, "col get_next 2");
                CHECK(col->lpVtbl->get_next(col, &it3) == S_FALSE && it3 == NULL, "col get_next 3 -> S_FALSE");
                if (it1) IUnknown_Release((IUnknown *)it1);
                if (it2) IUnknown_Release((IUnknown *)it2);
                CHECK(col->lpVtbl->reset(col) == S_OK, "col reset");
                IUnknown *eu = NULL;
                CHECK(col->lpVtbl->get__newEnum(col, &eu) == S_OK && eu != NULL, "col get__newEnum");
                if (eu) {
                    IEnumVARIANT *ev = NULL;
                    CHECK(IUnknown_QueryInterface(eu, &IID_IEnumVARIANT, (void **)&ev) == S_OK && ev != NULL, "col QI IEnumVARIANT");
                    if (ev) {
                        VARIANT vs[3];
                        ULONG got = 0;
                        VariantInit(&vs[0]); VariantInit(&vs[1]); VariantInit(&vs[2]);
                        CHECK(IEnumVARIANT_Next(ev, 3, vs, &got) == S_FALSE && got == 2, "col enum Next got=%lu", got);
                        CHECK(V_VT(&vs[0]) == VT_DISPATCH && V_DISPATCH(&vs[0]) != NULL, "col enum[0] VT_DISPATCH");
                        CHECK(V_VT(&vs[1]) == VT_DISPATCH && V_DISPATCH(&vs[1]) != NULL, "col enum[1] VT_DISPATCH");
                        VariantClear(&vs[0]); VariantClear(&vs[1]); VariantClear(&vs[2]);
                        CHECK(IEnumVARIANT_Reset(ev) == S_OK, "col enum Reset");
                        IEnumVARIANT *ev2 = NULL;
                        CHECK(IEnumVARIANT_Clone(ev, &ev2) == S_OK && ev2 != NULL, "col enum Clone");
                        if (ev2) {
                            got = 0;
                            CHECK(IEnumVARIANT_Next(ev2, 1, &vs[0], &got) == S_OK && got == 1, "col enum clone Next");
                            VariantClear(&vs[0]);
                            IEnumVARIANT_Release(ev2);
                        }
                        IEnumVARIANT_Release(ev);
                    }
                    IUnknown_Release(eu);
                }
                col->lpVtbl->Release(col);
            }
            err->lpVtbl->Release(err);
        }
    }

    /* cloneNode(VARIANT_FALSE) preserves properties and creates empty doc */
    VARIANT mv; VariantInit(&mv); V_VT(&mv) = VT_I4; V_I4(&mv) = 19;
    BSTR mp = SysAllocString(L"MaxElementDepth");
    doc->lpVtbl->setProperty(doc, mp, mv);
    IXMLDOMNode_t *cloned = NULL;
    hr = doc->lpVtbl->cloneNode(doc, VARIANT_FALSE, &cloned);
    CHECK(hr == S_OK && cloned != NULL, "cloneNode(FALSE) hr=%#lx", hr);
    if (cloned) {
        IXMLDOMDocument2_t *d2 = NULL;
        hr = cloned->lpVtbl->QueryInterface(cloned, &kIID_IXMLDOMDocument2, (void **)&d2);
        CHECK(hr == S_OK && d2 != NULL, "clone QI doc2 hr=%#lx", hr);
        if (d2) {
            IXMLDOMNode_t *root = NULL;
            CHECK(d2->lpVtbl->get_documentElement(d2, &root) == S_FALSE && !root, "shallow clone must be empty");
            VARIANT got; VariantInit(&got);
            CHECK(d2->lpVtbl->getProperty(d2, mp, &got) == S_OK && V_VT(&got) == VT_I4 && V_I4(&got) == 19,
                  "shallow clone preserved MaxElementDepth=%ld", V_I4(&got));
            d2->lpVtbl->Release(d2);
        }
        cloned->lpVtbl->Release(cloned);
    }
    SysFreeString(mp);

    /* hasFeature & nodeFromID NULL check & createEntityReference validation */
    IXMLDOMImplementation_t *impl = NULL;
    if (doc->lpVtbl->get_implementation(doc, &impl) == S_OK && impl) {
        VARIANT_BOOL b = VARIANT_TRUE;
        BSTR dom = SysAllocString(L"DOM"), emp = SysAllocString(L"");
        CHECK(impl->lpVtbl->hasFeature(impl, NULL, emp, &b) == E_INVALIDARG, "hasFeature(NULL) -> E_INVALIDARG");
        CHECK(impl->lpVtbl->hasFeature(impl, dom, emp, &b) == S_OK && b == VARIANT_FALSE, "hasFeature(DOM,'') -> FALSE");
        CHECK(impl->lpVtbl->hasFeature(impl, dom, NULL, &b) == S_OK && b == VARIANT_TRUE, "hasFeature(DOM,NULL) -> TRUE");
        SysFreeString(dom); SysFreeString(emp);
        impl->lpVtbl->Release(impl);
    }
    IXMLDOMNode_t *sentinel = (IXMLDOMNode_t *)(uintptr_t)0x1;
    CHECK(doc->lpVtbl->nodeFromID(doc, NULL, &sentinel) == E_INVALIDARG && sentinel == (IXMLDOMNode_t *)(uintptr_t)0x1,
          "nodeFromID(NULL) untouched");
    BSTR bad_ent = SysAllocString(L"p:ent");
    IXMLDOMNode_t *er = NULL;
    CHECK(doc->lpVtbl->createEntityReference(doc, bad_ent, &er) == E_FAIL, "createEntityReference('p:ent') -> E_FAIL");
    SysFreeString(bad_ent);

    doc->lpVtbl->Release(doc);
}

static void test_sax_and_writer(const GUID *reader_clsid, const GUID *writer_clsid, const GUID *attr_clsid, int is_v6)
{
    ISAXXMLReader_t *r = NULL;
    HRESULT hr = CoCreateInstance(reader_clsid, NULL, CLSCTX_INPROC_SERVER, &kIID_ISAXXMLReader, (void **)&r);
    CHECK(hr == S_OK && r != NULL, "CoCreateInstance SAXXMLReader v%d hr=%#lx", is_v6 ? 6 : 3, hr);
    if (r) {
        VARIANT_BOOL vb = 123;
        hr = r->lpVtbl->getFeature(r, L"normalize-line-breaks", &vb);
        CHECK(is_v6 ? (hr == E_INVALIDARG && vb == 123) : (hr == S_OK && vb == VARIANT_TRUE),
              "normalize-line-breaks v%d hr=%#lx vb=%d", is_v6 ? 6 : 3, hr, vb);
        vb = 123;
        hr = r->lpVtbl->getFeature(r, L"schema-validation", &vb);
        CHECK(is_v6 ? (hr == S_OK && vb == VARIANT_FALSE) : (hr == E_INVALIDARG && vb == 123),
              "schema-validation v%d hr=%#lx vb=%d", is_v6 ? 6 : 3, hr, vb);

        VARIANT v; VariantInit(&v);
        hr = r->lpVtbl->getProperty(r, L"max-element-depth", &v);
        CHECK(hr == S_OK && V_VT(&v) == VT_I4 && V_I4(&v) == (is_v6 ? 256 : 5000),
              "max-element-depth default v%d=%ld", is_v6 ? 6 : 3, V_I4(&v));
        V_VT(&v) = VT_I4; V_I4(&v) = 1;
        CHECK(r->lpVtbl->putProperty(r, L"max-element-depth", v) == S_OK, "put max-element-depth=1");
        V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(L"<a><b/></a>");
        hr = r->lpVtbl->parse(r, v);
        VariantClear(&v);
        CHECK(hr == (is_v6 ? (HRESULT)0xC00CEE92 : E_ABORT), "max-element-depth exceeded v%d hr=%#lx", is_v6 ? 6 : 3, hr);

        V_VT(&v) = VT_I4; V_I4(&v) = 4194304;
        hr = r->lpVtbl->putProperty(r, L"max-xml-size", v);
        CHECK(is_v6 ? (hr == S_OK) : (hr == E_INVALIDARG), "max-xml-size 4194304 v%d hr=%#lx", is_v6 ? 6 : 3, hr);

        /* Reset depth and verify parsing with max-xml-size=4194304 (i386 64-bit overflow check)
         * and reader-delivered ISAXAttributes v3/v6 version parity. */
        V_VT(&v) = VT_I4; V_I4(&v) = 32;
        CHECK(r->lpVtbl->putProperty(r, L"max-element-depth", v) == S_OK, "reset max-element-depth=32");
        AttrCheckHandler ach = { &g_ach_vtbl, is_v6, 0 };
        CHECK(r->lpVtbl->putContentHandler(r, (IUnknown *)&ach) == S_OK, "putContentHandler ach");
        V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(L"<a k=\"1\"/>");
        hr = r->lpVtbl->parse(r, v);
        VariantClear(&v);
        CHECK(hr == S_OK && ach.saw_elem == 1, "parse with max-xml-size=4194304 v%d hr=%#lx saw=%d",
              is_v6 ? 6 : 3, hr, ach.saw_elem);
        r->lpVtbl->putContentHandler(r, NULL);

        VariantInit(&v);
        hr = r->lpVtbl->getProperty(r, L"http://xml.org/sax/properties/lexical-handler", &v);
        CHECK(hr == S_OK && V_VT(&v) == VT_UNKNOWN && V_UNKNOWN(&v) == NULL, "lexical-handler unset VT_UNKNOWN");
        r->lpVtbl->Release(r);
    }

    IMXWriter_t *w = NULL;
    hr = CoCreateInstance(writer_clsid, NULL, CLSCTX_INPROC_SERVER, &kIID_IMXWriter, (void **)&w);
    CHECK(hr == S_OK && w != NULL, "CoCreateInstance MXXMLWriter v%d hr=%#lx", is_v6 ? 6 : 3, hr);
    if (w) {
        BSTR bad = SysAllocString(L"test"), emp = SysAllocString(L"");
        CHECK(w->lpVtbl->put_encoding(w, bad) == E_INVALIDARG, "put_encoding('test') -> E_INVALIDARG");
        hr = w->lpVtbl->put_encoding(w, emp);
        CHECK(is_v6 ? (hr == S_OK) : (hr == E_INVALIDARG), "put_encoding('') v%d hr=%#lx", is_v6 ? 6 : 3, hr);
        SysFreeString(bad); SysFreeString(emp);

        w->lpVtbl->put_indent(w, VARIANT_TRUE);
        ISAXContentHandler_t *ch = NULL;
        ISAXLexicalHandler_t *lh = NULL;
        CHECK(w->lpVtbl->QueryInterface(w, &kIID_ISAXContentHandler, (void **)&ch) == S_OK && ch, "QI ISAXContentHandler");
        CHECK(w->lpVtbl->QueryInterface(w, &kIID_ISAXLexicalHandler, (void **)&lh) == S_OK && lh, "QI ISAXLexicalHandler");
        if (ch && lh) {
            w->lpVtbl->put_omitXMLDeclaration(w, VARIANT_TRUE);
            ch->lpVtbl->startDocument(ch);
            ch->lpVtbl->startElement(ch, L"", 0, L"", 0, L"a", 1, NULL);
            lh->lpVtbl->comment(lh, L"hi", 2);
            ch->lpVtbl->endElement(ch, L"", 0, L"", 0, L"a", 1);
            ch->lpVtbl->endDocument(ch);
            VARIANT out; VariantInit(&out);
            CHECK(w->lpVtbl->get_output(w, &out) == S_OK && V_VT(&out) == VT_BSTR &&
                  wcscmp(V_BSTR(&out), L"<a>\r\n\t<!--hi-->\r\n</a>") == 0,
                  "indent comment v%d got '%ls'", is_v6 ? 6 : 3, V_VT(&out) == VT_BSTR ? V_BSTR(&out) : L"");
            VariantClear(&out);
        }
        if (lh) lh->lpVtbl->Release(lh);
        if (ch) ch->lpVtbl->Release(ch);
        /* Unmapped BSTR pointer in IVBSAXContentHandler::characters must not fault on b - 4. */
        IVBSAXContentHandler_t *vbch = NULL;
        if (w->lpVtbl->QueryInterface(w, &kIID_IVBSAXContentHandler, (void **)&vbch) == S_OK && vbch) {
            BSTR bogus = (BSTR)(uintptr_t)0x2;
            hr = vbch->lpVtbl->characters(vbch, &bogus);
            CHECK(FAILED(hr), "IVBSAXContentHandler::characters(bogus BSTR) v%d hr=%#lx", is_v6 ? 6 : 3, hr);
            hr = vbch->lpVtbl->ignorableWhitespace(vbch, &bogus);
            CHECK(FAILED(hr), "IVBSAXContentHandler::ignorableWhitespace(bogus BSTR) v%d hr=%#lx", is_v6 ? 6 : 3, hr);
            vbch->lpVtbl->Release(vbch);
        }
        w->lpVtbl->Release(w);
    }

    IMXAttributes_t *ma = NULL;
    hr = CoCreateInstance(attr_clsid, NULL, CLSCTX_INPROC_SERVER, &kIID_IMXAttributes, (void **)&ma);
    CHECK(hr == S_OK && ma != NULL, "CoCreateInstance SAXAttributes v%d hr=%#lx", is_v6 ? 6 : 3, hr);
    if (ma) {
        hr = ma->lpVtbl->addAttribute(ma, NULL, NULL, NULL, NULL, NULL);
        CHECK(is_v6 ? (hr == S_OK) : (hr == E_INVALIDARG), "addAttribute(NULLs) v%d hr=%#lx", is_v6 ? 6 : 3, hr);
        ISAXAttributes_t *sa = NULL;
        if (ma->lpVtbl->QueryInterface(ma, &kIID_ISAXAttributes, (void **)&sa) == S_OK && sa) {
            hr = sa->lpVtbl->getIndexFromQName(sa, NULL, 0, NULL);
            CHECK(hr == (is_v6 ? E_INVALIDARG : E_POINTER), "getIndexFromQName(NULL) v%d hr=%#lx", is_v6 ? 6 : 3, hr);
            const WCHAR *ptr = (const WCHAR *)(uintptr_t)0xdeadbeef;
            int len = -1;
            hr = sa->lpVtbl->getQName(sa, 99, &ptr, &len);
            CHECK(hr == E_INVALIDARG && (is_v6 ? (ptr == NULL && len == 0) : (ptr == (const WCHAR *)(uintptr_t)0xdeadbeef && len == -1)),
                  "getQName OOB v%d hr=%#lx len=%d", is_v6 ? 6 : 3, hr, len);
            sa->lpVtbl->Release(sa);
        }
        ma->lpVtbl->Release(ma);
    }
}

int main(void)
{
    CoInitialize(NULL);
    test_domdoc_interfaces_and_dtd(&kCLSID_DOMDocument30, 0);
    test_domdoc_interfaces_and_dtd(&kCLSID_DOMDocument60, 1);
    test_sax_and_writer(&kCLSID_SAXXMLReader30, &kCLSID_MXXMLWriter30, &kCLSID_SAXAttributes30, 0);
    test_sax_and_writer(&kCLSID_SAXXMLReader60, &kCLSID_MXXMLWriter60, &kCLSID_SAXAttributes60, 1);
    CoUninitialize();
    if (g_fails) {
        printf("WAVE_1297_MSXML_CONFORMANCE FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_1297_MSXML_CONFORMANCE OK\n");
    return 0;
}
