/*
 * test_sib_stl_t4c_1440: Dual-arch regression test for OOM-guarded locked STL mutations in
 * src/mshtml_dom.cpp (135 sites) and src/p2_web_script_classes.cpp (176 sites):
 *   1. MSHTML DOM: HTML parse/serialize, splitText/appendData/insertData/replaceData/substringData,
 *      normalize, clearAttributes/mergeAttributes, put_innerHTML/put_innerText/put_outerHTML,
 *      applyElement, replaceAdjacentText, removeNode, DomAttrCollection (length/item/_newEnum),
 *      DomChildrenCollection (_newEnum), HTMLSelectElement (put_length grow/shrink), HTMLTable
 *      (createTHead/TFoot/Caption, insertRow/deleteRow, moveRow, insertCell/deleteCell),
 *      TxtRange (put_text, pasteHTML), StyleSheets (addImport, _newEnum), getElementById, title.
 *   2. p2_web_script_classes: Dictionary (Add/put_Item/get_Item/put_Key text+binary stress),
 *      WshNetwork (Map/Enum/Remove drives & printers), ScriptControl (JScript + VBScript:
 *      with-stack, var, delete >32 props compaction, @cc_on @set, Modules Add/_NewEnum,
 *      GetTypeInfo), MXXMLWriter60 + SAXAttributes60 + SAXXMLReader60 (parse->write with indent,
 *      PI, comment, CDATA, DTD), MXNamespaceManager (push/declare/getPrefix/getDeclaredPrefixes/
 *      reset), FreeThreadedXMLHTTP60 (SetProperty/SetRequestHeader/GetAllResponseHeaders).
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <mshtml.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define DEF_GUID(name, a, b, c, d0, d1, d2, d3, d4, d5, d6, d7) \
    static const GUID name = { a, b, c, { d0, d1, d2, d3, d4, d5, d6, d7 } }

DEF_GUID(CLSID_HTMLDoc_,       0x25336920, 0x03F9, 0x11CF, 0x8F, 0xD0, 0x00, 0xAA, 0x00, 0x68, 0x6F, 0x13);
DEF_GUID(CLSID_Dictionary_,    0xEE09B103, 0x97E0, 0x11CF, 0x97, 0x8F, 0x00, 0xA0, 0x24, 0x63, 0xE0, 0x6F);
DEF_GUID(CLSID_WshNetwork_,    0x093FF999, 0x1EA0, 0x4079, 0x95, 0x25, 0x96, 0x14, 0xC3, 0x50, 0x4B, 0x74);
DEF_GUID(CLSID_JScript_,       0xF414C260, 0x6AC0, 0x11CF, 0xB6, 0xD1, 0x00, 0xAA, 0x00, 0xBB, 0xBB, 0x58);
DEF_GUID(CLSID_VBScript_,      0xB54F3741, 0x5B07, 0x11CF, 0xA4, 0xB0, 0x00, 0xAA, 0x00, 0x4A, 0x55, 0xE8);
DEF_GUID(CLSID_ScriptControl_, 0x0E59F1D5, 0x1FBE, 0x11D0, 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC);
DEF_GUID(CLSID_MXXMLWriter60_, 0x88D96A0F, 0xF192, 0x11D4, 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5);
DEF_GUID(CLSID_SAXXMLReader60_,0x88D96A0C, 0xF192, 0x11D4, 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5);
DEF_GUID(CLSID_SAXAttrs60_,    0x88D96A0E, 0xF192, 0x11D4, 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5);
DEF_GUID(CLSID_MXNsMgr60_,     0x88D96A11, 0xF192, 0x11D4, 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5);
DEF_GUID(CLSID_XHR60_,         0x88D96A09, 0xF192, 0x11D4, 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5);

DEF_GUID(IID_IDictionary_,     0x42C642C1, 0x97E1, 0x11CF, 0x97, 0x8F, 0x00, 0xA0, 0x24, 0x63, 0xE0, 0x6F);
DEF_GUID(IID_IActiveScript_,   0xBB1A2AE1, 0xA4F9, 0x11CF, 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64);
#ifdef _WIN64
DEF_GUID(IID_IActiveScriptParse_, 0xC7EF7658, 0xE1EE, 0x480E, 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17);
#else
DEF_GUID(IID_IActiveScriptParse_, 0xBB1A2AE2, 0xA4F9, 0x11CF, 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64);
#endif
DEF_GUID(IID_IScriptControl_,  0x0E59F1D3, 0x1FBE, 0x11D0, 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC);
DEF_GUID(IID_IMXWriter_,       0x4D7FF4BA, 0x1565, 0x4EA8, 0x94, 0xE1, 0x6E, 0x72, 0x4A, 0x46, 0xF9, 0x8D);
DEF_GUID(IID_ISAXXMLReader_,   0xA4F96ED0, 0xF829, 0x476E, 0x81, 0xC0, 0xCD, 0xC7, 0xBD, 0x2A, 0x08, 0x02);
DEF_GUID(IID_IMXAttributes_,   0xF10D27CC, 0x3EC0, 0x415C, 0x8E, 0xD8, 0x77, 0xAB, 0x1C, 0x5E, 0x72, 0x62);
DEF_GUID(IID_IMXNsMgr_,        0xC90352F6, 0x643C, 0x4FBC, 0xBB, 0x23, 0xE9, 0x96, 0xEB, 0x2D, 0x51, 0xFD);
DEF_GUID(IID_IVBMXNsMgr_,      0xC90352F5, 0x643C, 0x4FBC, 0xBB, 0x23, 0xE9, 0x96, 0xEB, 0x2D, 0x51, 0xFD);
DEF_GUID(IID_IXMLHTTPReq2_,    0xE5D37DC0, 0x552A, 0x4D52, 0x9C, 0xC0, 0xA1, 0x4D, 0x54, 0x6F, 0xBD, 0x04);
DEF_GUID(IID_ISAXContent_,     0x1545CDFA, 0x9E4E, 0x4497, 0xA8, 0xA4, 0x2B, 0xF7, 0xD0, 0x11, 0x2C, 0x44);

typedef struct IDictionary_c IDictionary_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDictionary_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDictionary_c *);
    ULONG   (WINAPI *Release)(IDictionary_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IDictionary_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IDictionary_c *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IDictionary_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IDictionary_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *putref_Item)(IDictionary_c *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *put_Item)(IDictionary_c *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *get_Item)(IDictionary_c *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *Add)(IDictionary_c *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *get_Count)(IDictionary_c *, LONG *);
    HRESULT (WINAPI *Exists)(IDictionary_c *, VARIANT *, VARIANT_BOOL *);
    HRESULT (WINAPI *Items)(IDictionary_c *, VARIANT *);
    HRESULT (WINAPI *put_Key)(IDictionary_c *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *Keys)(IDictionary_c *, VARIANT *);
    HRESULT (WINAPI *Remove)(IDictionary_c *, VARIANT *);
    HRESULT (WINAPI *RemoveAll)(IDictionary_c *);
    HRESULT (WINAPI *put_CompareMode)(IDictionary_c *, LONG);
    HRESULT (WINAPI *get_CompareMode)(IDictionary_c *, LONG *);
    HRESULT (WINAPI *_NewEnum)(IDictionary_c *, IUnknown **);
    HRESULT (WINAPI *get_HashVal)(IDictionary_c *, VARIANT *, VARIANT *);
} IDictionaryVtbl_c;
struct IDictionary_c { const IDictionaryVtbl_c *lpVtbl; };

typedef struct IScriptControl_c IScriptControl_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IScriptControl_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IScriptControl_c *);
    ULONG   (WINAPI *Release)(IScriptControl_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IScriptControl_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IScriptControl_c *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IScriptControl_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IScriptControl_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Language)(IScriptControl_c *, BSTR *);
    HRESULT (WINAPI *put_Language)(IScriptControl_c *, BSTR);
    HRESULT (WINAPI *get_State)(IScriptControl_c *, LONG *);
    HRESULT (WINAPI *put_State)(IScriptControl_c *, LONG);
    HRESULT (WINAPI *put_SitehWnd)(IScriptControl_c *, LONG);
    HRESULT (WINAPI *get_SitehWnd)(IScriptControl_c *, LONG *);
    HRESULT (WINAPI *get_Timeout)(IScriptControl_c *, LONG *);
    HRESULT (WINAPI *put_Timeout)(IScriptControl_c *, LONG);
    HRESULT (WINAPI *get_AllowUI)(IScriptControl_c *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_AllowUI)(IScriptControl_c *, VARIANT_BOOL);
    HRESULT (WINAPI *get_UseSafeSubset)(IScriptControl_c *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_UseSafeSubset)(IScriptControl_c *, VARIANT_BOOL);
    HRESULT (WINAPI *get_Modules)(IScriptControl_c *, void **);
    HRESULT (WINAPI *get_Error)(IScriptControl_c *, void **);
    HRESULT (WINAPI *get_CodeObject)(IScriptControl_c *, IDispatch **);
    HRESULT (WINAPI *get_Procedures)(IScriptControl_c *, void **);
    HRESULT (WINAPI *_AboutBox)(IScriptControl_c *);
    HRESULT (WINAPI *AddObject)(IScriptControl_c *, BSTR, IDispatch *, VARIANT_BOOL);
    HRESULT (WINAPI *Reset)(IScriptControl_c *);
    HRESULT (WINAPI *AddCode)(IScriptControl_c *, BSTR);
    HRESULT (WINAPI *Eval)(IScriptControl_c *, BSTR, VARIANT *);
    HRESULT (WINAPI *ExecuteStatement)(IScriptControl_c *, BSTR);
    HRESULT (WINAPI *Run)(IScriptControl_c *, BSTR, SAFEARRAY **, VARIANT *);
} IScriptControlVtbl_c;
struct IScriptControl_c { const IScriptControlVtbl_c *lpVtbl; };

typedef struct IMXAttributes_c IMXAttributes_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMXAttributes_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMXAttributes_c *);
    ULONG   (WINAPI *Release)(IMXAttributes_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IMXAttributes_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IMXAttributes_c *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IMXAttributes_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IMXAttributes_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *addAttribute)(IMXAttributes_c *, BSTR, BSTR, BSTR, BSTR, BSTR);
    HRESULT (WINAPI *addAttributeFromIndex)(IMXAttributes_c *, VARIANT, int);
    HRESULT (WINAPI *clear)(IMXAttributes_c *);
    HRESULT (WINAPI *removeAttribute)(IMXAttributes_c *, int);
} IMXAttributesVtbl_c;
struct IMXAttributes_c { const IMXAttributesVtbl_c *lpVtbl; };

typedef struct ISAXXMLReader_c ISAXXMLReader_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISAXXMLReader_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISAXXMLReader_c *);
    ULONG   (WINAPI *Release)(ISAXXMLReader_c *);
    HRESULT (WINAPI *getFeature)(ISAXXMLReader_c *, const WCHAR *, VARIANT_BOOL *);
    HRESULT (WINAPI *putFeature)(ISAXXMLReader_c *, const WCHAR *, VARIANT_BOOL);
    HRESULT (WINAPI *getProperty)(ISAXXMLReader_c *, const WCHAR *, VARIANT *);
    HRESULT (WINAPI *putProperty)(ISAXXMLReader_c *, const WCHAR *, VARIANT);
    HRESULT (WINAPI *getEntityResolver)(ISAXXMLReader_c *, void **);
    HRESULT (WINAPI *putEntityResolver)(ISAXXMLReader_c *, void *);
    HRESULT (WINAPI *getContentHandler)(ISAXXMLReader_c *, void **);
    HRESULT (WINAPI *putContentHandler)(ISAXXMLReader_c *, void *);
    HRESULT (WINAPI *getDTDHandler)(ISAXXMLReader_c *, void **);
    HRESULT (WINAPI *putDTDHandler)(ISAXXMLReader_c *, void *);
    HRESULT (WINAPI *getErrorHandler)(ISAXXMLReader_c *, void **);
    HRESULT (WINAPI *putErrorHandler)(ISAXXMLReader_c *, void *);
    HRESULT (WINAPI *getBaseURL)(ISAXXMLReader_c *, const WCHAR **);
    HRESULT (WINAPI *putBaseURL)(ISAXXMLReader_c *, const WCHAR *);
    HRESULT (WINAPI *getSecureBaseURL)(ISAXXMLReader_c *, const WCHAR **);
    HRESULT (WINAPI *putSecureBaseURL)(ISAXXMLReader_c *, const WCHAR *);
    HRESULT (WINAPI *parse)(ISAXXMLReader_c *, VARIANT);
    HRESULT (WINAPI *parseURL)(ISAXXMLReader_c *, const WCHAR *);
} ISAXXMLReaderVtbl_c;
struct ISAXXMLReader_c { const ISAXXMLReaderVtbl_c *lpVtbl; };

typedef struct IMXWriter_c IMXWriter_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMXWriter_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMXWriter_c *);
    ULONG   (WINAPI *Release)(IMXWriter_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IMXWriter_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IMXWriter_c *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IMXWriter_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IMXWriter_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *put_output)(IMXWriter_c *, VARIANT);
    HRESULT (WINAPI *get_output)(IMXWriter_c *, VARIANT *);
    HRESULT (WINAPI *put_encoding)(IMXWriter_c *, BSTR);
    HRESULT (WINAPI *get_encoding)(IMXWriter_c *, BSTR *);
    HRESULT (WINAPI *put_byteOrderMark)(IMXWriter_c *, VARIANT_BOOL);
    HRESULT (WINAPI *get_byteOrderMark)(IMXWriter_c *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_indent)(IMXWriter_c *, VARIANT_BOOL);
    HRESULT (WINAPI *get_indent)(IMXWriter_c *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_standalone)(IMXWriter_c *, VARIANT_BOOL);
    HRESULT (WINAPI *get_standalone)(IMXWriter_c *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_omitXMLDeclaration)(IMXWriter_c *, VARIANT_BOOL);
    HRESULT (WINAPI *get_omitXMLDeclaration)(IMXWriter_c *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_version)(IMXWriter_c *, BSTR);
    HRESULT (WINAPI *get_version)(IMXWriter_c *, BSTR *);
    HRESULT (WINAPI *put_disableOutputEscaping)(IMXWriter_c *, VARIANT_BOOL);
    HRESULT (WINAPI *get_disableOutputEscaping)(IMXWriter_c *, VARIANT_BOOL *);
    HRESULT (WINAPI *flush)(IMXWriter_c *);
} IMXWriterVtbl_c;
struct IMXWriter_c { const IMXWriterVtbl_c *lpVtbl; };

typedef struct IMXNsMgr_c IMXNsMgr_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMXNsMgr_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMXNsMgr_c *);
    ULONG   (WINAPI *Release)(IMXNsMgr_c *);
    HRESULT (WINAPI *putAllowOverride)(IMXNsMgr_c *, VARIANT_BOOL);
    HRESULT (WINAPI *getAllowOverride)(IMXNsMgr_c *, VARIANT_BOOL *);
    HRESULT (WINAPI *reset)(IMXNsMgr_c *);
    HRESULT (WINAPI *pushContext)(IMXNsMgr_c *);
    HRESULT (WINAPI *pushNodeContext)(IMXNsMgr_c *, IUnknown *, VARIANT_BOOL);
    HRESULT (WINAPI *popContext)(IMXNsMgr_c *);
    HRESULT (WINAPI *declarePrefix)(IMXNsMgr_c *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *getDeclaredPrefix)(IMXNsMgr_c *, LONG, WCHAR *, int *);
    HRESULT (WINAPI *getPrefix)(IMXNsMgr_c *, const WCHAR *, LONG, WCHAR *, int *);
    HRESULT (WINAPI *getURI)(IMXNsMgr_c *, const WCHAR *, IUnknown *, WCHAR *, int *);
} IMXNsMgrVtbl_c;
struct IMXNsMgr_c { const IMXNsMgrVtbl_c *lpVtbl; };

typedef struct IXMLHTTPReq2_c IXMLHTTPReq2_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXMLHTTPReq2_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXMLHTTPReq2_c *);
    ULONG   (WINAPI *Release)(IXMLHTTPReq2_c *);
    HRESULT (WINAPI *Open)(IXMLHTTPReq2_c *, const WCHAR *, const WCHAR *, IUnknown *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *Send)(IXMLHTTPReq2_c *, IUnknown *, ULONGLONG);
    HRESULT (WINAPI *Abort)(IXMLHTTPReq2_c *);
    HRESULT (WINAPI *SetCookie)(IXMLHTTPReq2_c *, const void *, DWORD *);
    HRESULT (WINAPI *SetCustomResponseStream)(IXMLHTTPReq2_c *, IUnknown *);
    HRESULT (WINAPI *SetProperty)(IXMLHTTPReq2_c *, DWORD, ULONGLONG);
    HRESULT (WINAPI *SetRequestHeader)(IXMLHTTPReq2_c *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *GetAllResponseHeaders)(IXMLHTTPReq2_c *, WCHAR **);
    HRESULT (WINAPI *GetCookie)(IXMLHTTPReq2_c *, const WCHAR *, const WCHAR *, DWORD, ULONG *, void **);
    HRESULT (WINAPI *GetResponseHeader)(IXMLHTTPReq2_c *, const WCHAR *, WCHAR **);
} IXMLHTTPReq2Vtbl_c;
struct IXMLHTTPReq2_c { const IXMLHTTPReq2Vtbl_c *lpVtbl; };

static HRESULT disp_call(IDispatch *disp, const WCHAR *name, WORD flags,
                         VARIANT *args, UINT nargs, VARIANT *res)
{
    static const GUID kNullGuid = { 0, 0, 0, { 0,0,0,0,0,0,0,0 } };
    DISPID id = -1;
    LPOLESTR nm = (LPOLESTR)name;
    HRESULT hr = IDispatch_GetIDsOfNames(disp, &kNullGuid, &nm, 1, LOCALE_USER_DEFAULT, &id);
    if (FAILED(hr)) return hr;
    DISPPARAMS dp;
    memset(&dp, 0, sizeof(dp));
    dp.rgvarg = args;
    dp.cArgs = nargs;
    if (res) VariantInit(res);
    return IDispatch_Invoke(disp, id, &kNullGuid, LOCALE_USER_DEFAULT, flags, &dp, res, NULL, NULL);
}

static void test_mshtml_dom(void)
{
    IHTMLDocument2 *doc2 = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_HTMLDoc_, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc2);
    CHECK(SUCCEEDED(hr) && doc2 != NULL, "CoCreateInstance(HTMLDocument) hr=0x%lx", (unsigned long)hr);
    if (!doc2) return;

    /* Load complex HTML via write() */
    SAFEARRAY *sa = SafeArrayCreateVector(VT_VARIANT, 0, 1);
    CHECK(sa != NULL, "SafeArrayCreateVector");
    if (sa) {
        VARIANT v; VariantInit(&v);
        v.vt = VT_BSTR;
        v.bstrVal = SysAllocString(
            L"<!DOCTYPE html><html><head><title>Init</title><style>p { color: red; }</style></head>"
            L"<body><div id='root' data-a='1' data-b='2'>Hello &amp; World</div>"
            L"<select id='sel'><option value='a'>A</option><option value='b'>B</option></select>"
            L"<table id='tbl'><tr><td>C0</td></tr><tr><td>C1</td></tr></table>"
            L"<form id='frm' action='http://example.invalid/'><input name='q' value='hi'><textarea name='t'>txt</textarea></form>"
            L"<iframe id='fr1'></iframe></body></html>");
        LONG idx = 0;
        SafeArrayPutElement(sa, &idx, &v);
        VariantClear(&v);
        hr = IHTMLDocument2_write(doc2, sa);
        CHECK(SUCCEEDED(hr), "IHTMLDocument2::write hr=0x%lx", (unsigned long)hr);
        SafeArrayDestroy(sa);
    }

    /* put_title / get_title */
    BSTR btitle = SysAllocString(L"GuardedTitle");
    hr = IHTMLDocument2_put_title(doc2, btitle);
    SysFreeString(btitle);
    CHECK(SUCCEEDED(hr), "put_title hr=0x%lx", (unsigned long)hr);
    BSTR got_title = NULL;
    hr = IHTMLDocument2_get_title(doc2, &got_title);
    CHECK(SUCCEEDED(hr) && got_title && wcscmp(got_title, L"GuardedTitle") == 0, "get_title");
    if (got_title) SysFreeString(got_title);

    /* getElementById + attributes + clearAttributes + mergeAttributes + innerHTML/Text */
    IHTMLDocument3 *doc3 = NULL;
    hr = IHTMLDocument2_QueryInterface(doc2, &IID_IHTMLDocument3, (void **)&doc3);
    CHECK(SUCCEEDED(hr) && doc3 != NULL, "QI IHTMLDocument3");
    if (doc3) {
        BSTR bid = SysAllocString(L"root");
        IHTMLElement *root_el = NULL;
        hr = IHTMLDocument3_getElementById(doc3, bid, &root_el);
        SysFreeString(bid);
        CHECK(SUCCEEDED(hr) && root_el != NULL, "getElementById(root)");
        if (root_el) {
            /* IHTMLDOMNode: attributes + childNodes + text node ops */
            IHTMLDOMNode *dn = NULL;
            if (SUCCEEDED(IHTMLElement_QueryInterface(root_el, &IID_IHTMLDOMNode, (void **)&dn)) && dn) {
                IDispatch *attrs_disp = NULL;
                if (SUCCEEDED(IHTMLDOMNode_get_attributes(dn, &attrs_disp)) && attrs_disp) {
                    IHTMLAttributeCollection *ac = NULL;
                    if (SUCCEEDED(IDispatch_QueryInterface(attrs_disp, &IID_IHTMLAttributeCollection, (void **)&ac)) && ac) {
                        LONG alen = 0;
                        CHECK(SUCCEEDED(IHTMLAttributeCollection_get_length(ac, &alen)) && alen > 0, "attrs length=%ld", alen);
                        IUnknown *enu = NULL;
                        CHECK(SUCCEEDED(IHTMLAttributeCollection_get__newEnum(ac, &enu)) && enu != NULL, "attrs _newEnum");
                        if (enu) IUnknown_Release(enu);
                        IHTMLAttributeCollection_Release(ac);
                    }
                    IDispatch_Release(attrs_disp);
                }
                IDispatch *ch_disp = NULL;
                if (SUCCEEDED(IHTMLDOMNode_get_childNodes(dn, &ch_disp)) && ch_disp) {
                    IHTMLDOMChildrenCollection *cc = NULL;
                    if (SUCCEEDED(IDispatch_QueryInterface(ch_disp, &IID_IHTMLDOMChildrenCollection, (void **)&cc)) && cc) {
                        IUnknown *enu = NULL;
                        CHECK(SUCCEEDED(IHTMLDOMChildrenCollection_get__newEnum(cc, &enu)) && enu != NULL, "children _newEnum");
                        if (enu) IUnknown_Release(enu);
                        IHTMLDOMChildrenCollection_Release(cc);
                    }
                    IDispatch_Release(ch_disp);
                }
                IHTMLDOMNode *fc = NULL;
                if (SUCCEEDED(IHTMLDOMNode_get_firstChild(dn, &fc)) && fc) {
                    IHTMLDOMTextNode *tn = NULL;
                    if (SUCCEEDED(IHTMLDOMNode_QueryInterface(fc, &IID_IHTMLDOMTextNode, (void **)&tn)) && tn) {
                        IHTMLDOMNode *rhs = NULL;
                        CHECK(SUCCEEDED(IHTMLDOMTextNode_splitText(tn, 5, &rhs)) && rhs != NULL, "splitText");
                        if (rhs) IHTMLDOMNode_Release(rhs);
                        IHTMLDOMTextNode_Release(tn);
                    }
                    IHTMLDOMTextNode2 *tn2 = NULL;
                    if (SUCCEEDED(IHTMLDOMNode_QueryInterface(fc, &IID_IHTMLDOMTextNode2, (void **)&tn2)) && tn2) {
                        BSTR s1 = SysAllocString(L"!");
                        BSTR s2 = SysAllocString(L"XX");
                        BSTR sub = NULL;
                        CHECK(SUCCEEDED(IHTMLDOMTextNode2_appendData(tn2, s1)), "appendData");
                        CHECK(SUCCEEDED(IHTMLDOMTextNode2_insertData(tn2, 0, s1)), "insertData");
                        CHECK(SUCCEEDED(IHTMLDOMTextNode2_replaceData(tn2, 0, 1, s2)), "replaceData");
                        CHECK(SUCCEEDED(IHTMLDOMTextNode2_substringData(tn2, 0, 2, &sub)) && sub && wcscmp(sub, L"XX") == 0, "substringData");
                        if (sub) SysFreeString(sub);
                        SysFreeString(s1);
                        SysFreeString(s2);
                        IHTMLDOMTextNode2_Release(tn2);
                    }
                    IHTMLDOMNode_Release(fc);
                }
                IHTMLDOMNode_Release(dn);
            }
            /* normalize() merges split text nodes (IHTMLElement4::normalize) */
            IHTMLElement4 *el4 = NULL;
            if (SUCCEEDED(IHTMLElement_QueryInterface(root_el, &IID_IHTMLElement4, (void **)&el4)) && el4) {
                CHECK(SUCCEEDED(IHTMLElement4_normalize(el4)), "normalize");
                IHTMLElement4_Release(el4);
            }
            /* clearAttributes, innerHTML, innerText, replaceAdjacentText */
            IHTMLElement2 *el2 = NULL;
            if (SUCCEEDED(IHTMLElement_QueryInterface(root_el, &IID_IHTMLElement2, (void **)&el2)) && el2) {
                CHECK(SUCCEEDED(IHTMLElement2_clearAttributes(el2)), "clearAttributes");
                BSTR w = SysAllocString(L"beforeend");
                BSTR nt = SysAllocString(L"Tail");
                BSTR oldt = NULL;
                CHECK(SUCCEEDED(IHTMLElement2_replaceAdjacentText(el2, w, nt, &oldt)), "replaceAdjacentText");
                if (oldt) SysFreeString(oldt);
                SysFreeString(w);
                SysFreeString(nt);
                IHTMLElement2_Release(el2);
            }
            BSTR ih = SysAllocString(L"<span>Alpha</span><b>Beta</b>");
            CHECK(SUCCEEDED(IHTMLElement_put_innerHTML(root_el, ih)), "put_innerHTML");
            SysFreeString(ih);
            BSTR got_ih = NULL;
            CHECK(SUCCEEDED(IHTMLElement_get_innerHTML(root_el, &got_ih)) && got_ih && wcsstr(got_ih, L"Alpha") != NULL, "get_innerHTML");
            if (got_ih) SysFreeString(got_ih);
            BSTR it = SysAllocString(L"PlainText");
            CHECK(SUCCEEDED(IHTMLElement_put_innerText(root_el, it)), "put_innerText");
            SysFreeString(it);
            IHTMLElement_Release(root_el);
        }

        /* Select element put_length grow & shrink */
        BSTR bsel = SysAllocString(L"sel");
        IHTMLElement *sel_el = NULL;
        if (SUCCEEDED(IHTMLDocument3_getElementById(doc3, bsel, &sel_el)) && sel_el) {
            IHTMLSelectElement *sel = NULL;
            if (SUCCEEDED(IHTMLElement_QueryInterface(sel_el, &IID_IHTMLSelectElement, (void **)&sel)) && sel) {
                CHECK(SUCCEEDED(IHTMLSelectElement_put_length(sel, 5)), "select put_length(5)");
                LONG slen = 0;
                CHECK(SUCCEEDED(IHTMLSelectElement_get_length(sel, &slen)) && slen == 5, "select len=%ld", slen);
                CHECK(SUCCEEDED(IHTMLSelectElement_put_length(sel, 1)), "select put_length(1)");
                CHECK(SUCCEEDED(IHTMLSelectElement_get_length(sel, &slen)) && slen == 1, "select shrunk len=%ld", slen);
                IHTMLSelectElement_Release(sel);
            }
            IHTMLElement_Release(sel_el);
        }
        SysFreeString(bsel);

        /* Table createTHead/TFoot/Caption, insertRow/deleteRow, moveRow, insertCell/deleteCell */
        BSTR btbl = SysAllocString(L"tbl");
        IHTMLElement *tbl_el = NULL;
        if (SUCCEEDED(IHTMLDocument3_getElementById(doc3, btbl, &tbl_el)) && tbl_el) {
            IHTMLTable *tbl = NULL;
            if (SUCCEEDED(IHTMLElement_QueryInterface(tbl_el, &IID_IHTMLTable, (void **)&tbl)) && tbl) {
                IDispatch *hd = NULL, *ft = NULL, *row = NULL;
                IHTMLTableCaption *cap = NULL;
                CHECK(SUCCEEDED(IHTMLTable_createTHead(tbl, &hd)) && hd != NULL, "createTHead");
                if (hd) IDispatch_Release(hd);
                CHECK(SUCCEEDED(IHTMLTable_createTFoot(tbl, &ft)) && ft != NULL, "createTFoot");
                if (ft) IDispatch_Release(ft);
                CHECK(SUCCEEDED(IHTMLTable_createCaption(tbl, &cap)) && cap != NULL, "createCaption");
                if (cap) IHTMLTableCaption_Release(cap);
                CHECK(SUCCEEDED(IHTMLTable_insertRow(tbl, -1, &row)) && row != NULL, "table insertRow");
                if (row) {
                    IHTMLTableRow *tr = NULL;
                    if (SUCCEEDED(IDispatch_QueryInterface(row, &IID_IHTMLTableRow, (void **)&tr)) && tr) {
                        IDispatch *c0 = NULL, *c1 = NULL;
                        CHECK(SUCCEEDED(IHTMLTableRow_insertCell(tr, -1, &c0)) && c0 != NULL, "insertCell 0");
                        CHECK(SUCCEEDED(IHTMLTableRow_insertCell(tr, 0, &c1)) && c1 != NULL, "insertCell 1");
                        if (c0) IDispatch_Release(c0);
                        if (c1) IDispatch_Release(c1);
                        CHECK(SUCCEEDED(IHTMLTableRow_deleteCell(tr, 0)), "deleteCell");
                        IHTMLTableRow_Release(tr);
                    }
                    IDispatch_Release(row);
                }
                IHTMLTable2 *tbl2 = NULL;
                if (SUCCEEDED(IHTMLElement_QueryInterface(tbl_el, &IID_IHTMLTable2, (void **)&tbl2)) && tbl2) {
                    IDispatch *mv = NULL;
                    CHECK(SUCCEEDED(IHTMLTable2_moveRow(tbl2, 0, 2, &mv)) && mv != NULL, "moveRow");
                    if (mv) IDispatch_Release(mv);
                    IHTMLTable2_Release(tbl2);
                }
                CHECK(SUCCEEDED(IHTMLTable_deleteRow(tbl, -1)), "table deleteRow");
                IHTMLTable_Release(tbl);
            }
            IHTMLElement_Release(tbl_el);
        }
        SysFreeString(btbl);

        IHTMLDocument3_Release(doc3);
    }

    /* StyleSheets collection + addImport */
    IHTMLStyleSheetsCollection *ssc = NULL;
    if (SUCCEEDED(IHTMLDocument2_get_styleSheets(doc2, &ssc)) && ssc) {
        LONG sslen = 0;
        CHECK(SUCCEEDED(IHTMLStyleSheetsCollection_get_length(ssc, &sslen)) && sslen >= 1, "styleSheets len=%ld", sslen);
        IUnknown *enu = NULL;
        CHECK(SUCCEEDED(IHTMLStyleSheetsCollection_get__newEnum(ssc, &enu)) && enu != NULL, "styleSheets _newEnum");
        if (enu) IUnknown_Release(enu);
        VARIANT idx; VariantInit(&idx); idx.vt = VT_I4; idx.lVal = 0;
        VARIANT res; VariantInit(&res);
        if (SUCCEEDED(IHTMLStyleSheetsCollection_item(ssc, &idx, &res)) && res.vt == VT_DISPATCH && res.pdispVal) {
            IHTMLStyleSheet *ss = NULL;
            if (SUCCEEDED(IDispatch_QueryInterface(res.pdispVal, &IID_IHTMLStyleSheet, (void **)&ss)) && ss) {
                BSTR url = SysAllocString(L"http://example.invalid/a.css");
                LONG pos = -1;
                CHECK(SUCCEEDED(IHTMLStyleSheet_addImport(ss, url, -1, &pos)) && pos == 0, "addImport pos=%ld", pos);
                SysFreeString(url);
                IHTMLStyleSheet_Release(ss);
            }
        }
        VariantClear(&res);
        IHTMLStyleSheetsCollection_Release(ssc);
    }

    /* Body TxtRange: put_text + pasteHTML */
    IHTMLElement *body = NULL;
    if (SUCCEEDED(IHTMLDocument2_get_body(doc2, &body)) && body) {
        IHTMLBodyElement *be = NULL;
        if (SUCCEEDED(IHTMLElement_QueryInterface(body, &IID_IHTMLBodyElement, (void **)&be)) && be) {
            IHTMLTxtRange *tr = NULL;
            if (SUCCEEDED(IHTMLBodyElement_createTextRange(be, &tr)) && tr) {
                BSTR ptxt = SysAllocString(L"ReplacedText");
                CHECK(SUCCEEDED(IHTMLTxtRange_put_text(tr, ptxt)), "TxtRange put_text");
                SysFreeString(ptxt);
                BSTR phtml = SysAllocString(L"<b>Bold</b>");
                CHECK(SUCCEEDED(IHTMLTxtRange_pasteHTML(tr, phtml)), "TxtRange pasteHTML");
                SysFreeString(phtml);
                IHTMLTxtRange_Release(tr);
            }
            IHTMLBodyElement_Release(be);
        }
        IHTMLElement_Release(body);
    }

    IHTMLDocument2_Release(doc2);
}

static void test_dictionary(void)
{
    IDictionary_c *dict = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_Dictionary_, NULL, CLSCTX_INPROC_SERVER, &IID_IDictionary_, (void **)&dict);
    CHECK(SUCCEEDED(hr) && dict != NULL, "CoCreateInstance(Dictionary) hr=0x%lx", (unsigned long)hr);
    if (!dict) return;

    CHECK(SUCCEEDED(dict->lpVtbl->put_CompareMode(dict, 1)), "Dictionary CompareMode=1");
    for (int i = 0; i < 64; i++) {
        WCHAR kbuf[32], vbuf[32];
        swprintf(kbuf, 32, L"Key_%03d_LongerThanSSO", i);
        swprintf(vbuf, 32, L"Val_%03d", i);
        VARIANT k, v;
        VariantInit(&k); VariantInit(&v);
        k.vt = VT_BSTR; k.bstrVal = SysAllocString(kbuf);
        v.vt = VT_BSTR; v.bstrVal = SysAllocString(vbuf);
        hr = dict->lpVtbl->Add(dict, &k, &v);
        CHECK(SUCCEEDED(hr), "Dictionary Add %d hr=0x%lx", i, (unsigned long)hr);
        VariantClear(&k);
        VariantClear(&v);
    }
    LONG cnt = 0;
    CHECK(SUCCEEDED(dict->lpVtbl->get_Count(dict, &cnt)) && cnt == 64, "Dictionary Count=%ld", cnt);

    /* Rekey via put_Key (exercises splice + guarded index_.emplace) */
    VARIANT oldk, newk, gotv;
    VariantInit(&oldk); VariantInit(&newk); VariantInit(&gotv);
    oldk.vt = VT_BSTR; oldk.bstrVal = SysAllocString(L"key_010_longerthansso");
    newk.vt = VT_BSTR; newk.bstrVal = SysAllocString(L"RenamedKey_010_LongerThanSSO");
    CHECK(SUCCEEDED(dict->lpVtbl->put_Key(dict, &oldk, &newk)), "Dictionary put_Key");
    CHECK(SUCCEEDED(dict->lpVtbl->get_Item(dict, &newk, &gotv)) && gotv.vt == VT_BSTR &&
          wcscmp(gotv.bstrVal, L"Val_010") == 0, "Dictionary get_Item after put_Key");
    VariantClear(&oldk);
    VariantClear(&newk);
    VariantClear(&gotv);

    VARIANT keys; VariantInit(&keys);
    CHECK(SUCCEEDED(dict->lpVtbl->Keys(dict, &keys)) && (keys.vt & VT_ARRAY), "Dictionary Keys");
    VariantClear(&keys);
    dict->lpVtbl->Release(dict);
}

static void test_wsh_network(void)
{
    IDispatch *net = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WshNetwork_, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&net);
    CHECK(SUCCEEDED(hr) && net != NULL, "CoCreateInstance(WshNetwork) hr=0x%lx", (unsigned long)hr);
    if (!net) return;

    VARIANT args[2], res;
    VariantInit(&args[0]); VariantInit(&args[1]);
    args[1].vt = VT_BSTR; args[1].bstrVal = SysAllocString(L"T:");
    args[0].vt = VT_BSTR; args[0].bstrVal = SysAllocString(L"\\\\srv\\share");
    hr = disp_call(net, L"MapNetworkDrive", DISPATCH_METHOD, args, 2, &res);
    CHECK(SUCCEEDED(hr), "MapNetworkDrive hr=0x%lx", (unsigned long)hr);
    VariantClear(&res);
    VariantClear(&args[0]); VariantClear(&args[1]);

    hr = disp_call(net, L"EnumNetworkDrives", DISPATCH_METHOD, NULL, 0, &res);
    CHECK(SUCCEEDED(hr) && res.vt == VT_DISPATCH && res.pdispVal != NULL, "EnumNetworkDrives");
    VariantClear(&res);

    args[0].vt = VT_BSTR; args[0].bstrVal = SysAllocString(L"T:");
    hr = disp_call(net, L"RemoveNetworkDrive", DISPATCH_METHOD, args, 1, &res);
    CHECK(SUCCEEDED(hr), "RemoveNetworkDrive hr=0x%lx", (unsigned long)hr);
    VariantClear(&args[0]); VariantClear(&res);

    args[1].vt = VT_BSTR; args[1].bstrVal = SysAllocString(L"LPT9:");
    args[0].vt = VT_BSTR; args[0].bstrVal = SysAllocString(L"\\\\srv\\prn");
    hr = disp_call(net, L"AddPrinterConnection", DISPATCH_METHOD, args, 2, &res);
    CHECK(SUCCEEDED(hr), "AddPrinterConnection hr=0x%lx", (unsigned long)hr);
    VariantClear(&res);
    VariantClear(&args[0]); VariantClear(&args[1]);

    hr = disp_call(net, L"EnumPrinterConnections", DISPATCH_METHOD, NULL, 0, &res);
    CHECK(SUCCEEDED(hr) && res.vt == VT_DISPATCH && res.pdispVal != NULL, "EnumPrinterConnections");
    VariantClear(&res);

    IDispatch_Release(net);
}

typedef struct IActiveScript_c IActiveScript_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActiveScript_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActiveScript_c *);
    ULONG   (WINAPI *Release)(IActiveScript_c *);
    HRESULT (WINAPI *SetScriptSite)(IActiveScript_c *, void *);
    HRESULT (WINAPI *GetScriptSite)(IActiveScript_c *, REFIID, void **);
    HRESULT (WINAPI *SetScriptState)(IActiveScript_c *, LONG);
    HRESULT (WINAPI *GetScriptState)(IActiveScript_c *, LONG *);
    HRESULT (WINAPI *Close)(IActiveScript_c *);
    HRESULT (WINAPI *AddNamedItem)(IActiveScript_c *, const WCHAR *, DWORD);
    HRESULT (WINAPI *AddTypeLib)(IActiveScript_c *, REFGUID, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *GetScriptDispatch)(IActiveScript_c *, const WCHAR *, IDispatch **);
    HRESULT (WINAPI *GetCurrentScriptThreadID)(IActiveScript_c *, DWORD *);
    HRESULT (WINAPI *GetScriptThreadID)(IActiveScript_c *, DWORD, DWORD *);
    HRESULT (WINAPI *GetScriptThreadState)(IActiveScript_c *, DWORD, LONG *);
    HRESULT (WINAPI *InterruptScriptThread)(IActiveScript_c *, DWORD, const EXCEPINFO *, DWORD);
    HRESULT (WINAPI *Clone)(IActiveScript_c *, IActiveScript_c **);
} IActiveScriptVtbl_c;
struct IActiveScript_c { const IActiveScriptVtbl_c *lpVtbl; };

typedef struct IActiveScriptParse_c IActiveScriptParse_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActiveScriptParse_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActiveScriptParse_c *);
    ULONG   (WINAPI *Release)(IActiveScriptParse_c *);
    HRESULT (WINAPI *InitNew)(IActiveScriptParse_c *);
    HRESULT (WINAPI *AddScriptlet)(IActiveScriptParse_c *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, DWORD_PTR, ULONG, DWORD, BSTR *, EXCEPINFO *);
    HRESULT (WINAPI *ParseScriptText)(IActiveScriptParse_c *, const WCHAR *, const WCHAR *, IUnknown *, const WCHAR *, DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);
} IActiveScriptParseVtbl_c;
struct IActiveScriptParse_c { const IActiveScriptParseVtbl_c *lpVtbl; };

typedef struct MiniSite MiniSite;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MiniSite *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MiniSite *);
    ULONG   (WINAPI *Release)(MiniSite *);
    HRESULT (WINAPI *GetLCID)(MiniSite *, LCID *);
    HRESULT (WINAPI *GetItemInfo)(MiniSite *, const WCHAR *, DWORD, IUnknown **, ITypeInfo **);
    HRESULT (WINAPI *GetDocVersionString)(MiniSite *, BSTR *);
    HRESULT (WINAPI *OnScriptTerminate)(MiniSite *, const VARIANT *, const EXCEPINFO *);
    HRESULT (WINAPI *OnStateChange)(MiniSite *, LONG);
    HRESULT (WINAPI *OnScriptError)(MiniSite *, void *);
    HRESULT (WINAPI *OnEnterScript)(MiniSite *);
    HRESULT (WINAPI *OnLeaveScript)(MiniSite *);
} MiniSiteVtbl;
struct MiniSite { const MiniSiteVtbl *lpVtbl; };
static HRESULT WINAPI ms_qi(MiniSite *s, REFIID r, void **p) { (void)r; *p = s; return S_OK; }
static ULONG WINAPI ms_ar(MiniSite *s) { (void)s; return 1; }
static HRESULT WINAPI ms_lcid(MiniSite *s, LCID *l) { (void)s; *l = 0x409; return S_OK; }
static HRESULT WINAPI ms_item(MiniSite *s, const WCHAR *n, DWORD f, IUnknown **u, ITypeInfo **t) { (void)s; (void)n; (void)f; if (u) *u = NULL; if (t) *t = NULL; return TYPE_E_ELEMENTNOTFOUND; }
static HRESULT WINAPI ms_ver(MiniSite *s, BSTR *v) { (void)s; *v = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ms_term(MiniSite *s, const VARIANT *v, const EXCEPINFO *e) { (void)s; (void)v; (void)e; return S_OK; }
static HRESULT WINAPI ms_state(MiniSite *s, LONG st) { (void)s; (void)st; return S_OK; }
static HRESULT WINAPI ms_err(MiniSite *s, void *e) { (void)s; (void)e; return S_OK; }
static HRESULT WINAPI ms_ent(MiniSite *s) { (void)s; return S_OK; }
static const MiniSiteVtbl g_ms_vtbl = { ms_qi, ms_ar, ms_ar, ms_lcid, ms_item, ms_ver, ms_term, ms_state, ms_err, ms_ent, ms_ent };

static void test_active_script_engines(void)
{
    MiniSite site = { &g_ms_vtbl };
    /* JScript: queued+persistent script, UNINITIALIZED reset, with-stack, >32 prop delete compaction, @cc_on, GetTypeInfo */
    IActiveScript_c *as = NULL;
    IActiveScriptParse_c *asp = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_JScript_, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript_, (void **)&as);
    CHECK(SUCCEEDED(hr) && as != NULL, "CoCreateInstance(JScript) hr=0x%lx", (unsigned long)hr);
    if (as) {
        CHECK(SUCCEEDED(as->lpVtbl->QueryInterface(as, &IID_IActiveScriptParse_, (void **)&asp)) && asp != NULL, "QI IActiveScriptParse(JScript)");
        if (asp) {
            CHECK(SUCCEEDED(asp->lpVtbl->InitNew(asp)), "JScript InitNew");
            CHECK(SUCCEEDED(as->lpVtbl->SetScriptSite(as, &site)), "JScript SetScriptSite");
            EXCEPINFO ei; memset(&ei, 0, sizeof(ei));
            /* Queue persistent script while INITIALIZED */
            CHECK(SUCCEEDED(asp->lpVtbl->ParseScriptText(asp,
                L"/*@cc_on @set @myv = 7 @*/\n"
                L"var o = {};\n"
                L"for (var i = 0; i < 40; i++) o['prop_long_name_' + i] = i;\n"
                L"for (var i = 0; i < 36; i++) delete o['prop_long_name_' + i];\n"
                L"var w = { val: 42 };\n"
                L"var out_v = 0;\n"
                L"with (w) { var val = 99; out_v = val; }\n"
                L"function add2(a, b) { return a + b; }\n",
                NULL, NULL, NULL, 0, 0, 0x40 /* SCRIPTTEXT_ISPERSISTENT */, NULL, &ei)), "JScript ParseScriptText persistent");
            CHECK(SUCCEEDED(as->lpVtbl->SetScriptState(as, 1 /* STARTED */)), "JScript STARTED");
            VARIANT ev; VariantInit(&ev);
            hr = asp->lpVtbl->ParseScriptText(asp, L"out_v + add2(o.prop_long_name_38, 1)", NULL, NULL, NULL, 0, 0, 0x20 /* ISEXPRESSION */, &ev, &ei);
            CHECK(SUCCEEDED(hr) && (ev.vt == VT_I4 || ev.vt == VT_R8), "JScript eval hr=0x%lx vt=%u", (unsigned long)hr, ev.vt);
            double dv = (ev.vt == VT_I4) ? (double)ev.lVal : ev.dblVal;
            CHECK(dv == 138.0, "JScript eval expected 138 got %.1f", dv);
            VariantClear(&ev);
            IDispatch *sd = NULL;
            if (SUCCEEDED(as->lpVtbl->GetScriptDispatch(as, NULL, &sd)) && sd) {
                ITypeInfo *ti = NULL;
                CHECK(SUCCEEDED(IDispatch_GetTypeInfo(sd, 0, LOCALE_USER_DEFAULT, &ti)) && ti != NULL, "JScript GetTypeInfo");
                if (ti) ITypeInfo_Release(ti);
                IDispatch_Release(sd);
            }
            CHECK(SUCCEEDED(as->lpVtbl->SetScriptState(as, 0 /* UNINITIALIZED */)), "JScript UNINITIALIZED");
            CHECK(SUCCEEDED(as->lpVtbl->Close(as)), "JScript Close");
            asp->lpVtbl->Release(asp);
        }
        as->lpVtbl->Release(as);
    }

    /* VBScript: global decls, Const, Function */
    as = NULL; asp = NULL;
    hr = CoCreateInstance(&CLSID_VBScript_, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript_, (void **)&as);
    CHECK(SUCCEEDED(hr) && as != NULL, "CoCreateInstance(VBScript) hr=0x%lx", (unsigned long)hr);
    if (as) {
        CHECK(SUCCEEDED(as->lpVtbl->QueryInterface(as, &IID_IActiveScriptParse_, (void **)&asp)) && asp != NULL, "QI IActiveScriptParse(VBScript)");
        if (asp) {
            CHECK(SUCCEEDED(asp->lpVtbl->InitNew(asp)), "VBScript InitNew");
            CHECK(SUCCEEDED(as->lpVtbl->SetScriptSite(as, &site)), "VBScript SetScriptSite");
            CHECK(SUCCEEDED(as->lpVtbl->SetScriptState(as, 1 /* STARTED */)), "VBScript STARTED");
            EXCEPINFO ei; memset(&ei, 0, sizeof(ei));
            CHECK(SUCCEEDED(asp->lpVtbl->ParseScriptText(asp,
                L"Dim gx\nConst gc = 5\nFunction Mul2(n)\nMul2 = n * 2\nEnd Function\n",
                NULL, NULL, NULL, 0, 0, 0, NULL, &ei)), "VBScript ParseScriptText");
            VARIANT ev; VariantInit(&ev);
            hr = asp->lpVtbl->ParseScriptText(asp, L"Mul2(gc) + 1", NULL, NULL, NULL, 0, 0, 0x20 /* ISEXPRESSION */, &ev, &ei);
            LONG vres = (ev.vt == VT_I2) ? (LONG)ev.iVal : ev.lVal;
            CHECK(SUCCEEDED(hr) && (ev.vt == VT_I2 || ev.vt == VT_I4) && vres == 11, "VBScript eval hr=0x%lx vt=%u val=%ld", (unsigned long)hr, ev.vt, vres);
            VariantClear(&ev);
            CHECK(SUCCEEDED(as->lpVtbl->Close(as)), "VBScript Close");
            asp->lpVtbl->Release(asp);
        }
        as->lpVtbl->Release(as);
    }
}

#ifndef _WIN64
static void test_script_control(void)
{
    IScriptControl_c *sc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ScriptControl_, NULL, CLSCTX_INPROC_SERVER, &IID_IScriptControl_, (void **)&sc);
    CHECK(SUCCEEDED(hr) && sc != NULL, "CoCreateInstance(ScriptControl) hr=0x%lx", (unsigned long)hr);
    if (!sc) return;

    /* JScript: with-stack, var, delete (>32 props triggers maybe_compact_props_locked), @cc_on @set, GetTypeInfo */
    BSTR lang = SysAllocString(L"JScript");
    CHECK(SUCCEEDED(sc->lpVtbl->put_Language(sc, lang)), "ScriptControl JScript");
    SysFreeString(lang);

    BSTR code = SysAllocString(
        L"/*@cc_on @set @myv = 7 @*/\n"
        L"var o = {};\n"
        L"for (var i = 0; i < 40; i++) o['prop_long_name_' + i] = i;\n"
        L"for (var i = 0; i < 36; i++) delete o['prop_long_name_' + i];\n"
        L"var w = { val: 42 };\n"
        L"var out_v = 0;\n"
        L"with (w) { var val = 99; out_v = val; }\n"
        L"function add2(a, b) { return a + b; }\n");
    CHECK(SUCCEEDED(sc->lpVtbl->AddCode(sc, code)), "JScript AddCode");
    SysFreeString(code);

    BSTR expr = SysAllocString(L"out_v + add2(o.prop_long_name_38, 1)");
    VARIANT ev; VariantInit(&ev);
    hr = sc->lpVtbl->Eval(sc, expr, &ev);
    SysFreeString(expr);
    CHECK(SUCCEEDED(hr) && (ev.vt == VT_I4 || ev.vt == VT_R8), "JScript Eval hr=0x%lx vt=%u", (unsigned long)hr, ev.vt);
    double dv = (ev.vt == VT_I4) ? (double)ev.lVal : ev.dblVal;
    CHECK(dv == 138.0, "JScript Eval expected 138 got %.1f", dv);
    VariantClear(&ev);

    IDispatch *co = NULL;
    if (SUCCEEDED(sc->lpVtbl->get_CodeObject(sc, &co)) && co) {
        ITypeInfo *ti = NULL;
        CHECK(SUCCEEDED(IDispatch_GetTypeInfo(co, 0, LOCALE_USER_DEFAULT, &ti)) && ti != NULL, "CodeObject GetTypeInfo");
        if (ti) ITypeInfo_Release(ti);
        IDispatch_Release(co);
    }

    /* VBScript: global decls, procs, reset */
    lang = SysAllocString(L"VBScript");
    CHECK(SUCCEEDED(sc->lpVtbl->put_Language(sc, lang)), "ScriptControl VBScript");
    SysFreeString(lang);

    BSTR vcode = SysAllocString(L"Dim gx\nConst gc = 5\nFunction Mul2(n)\nMul2 = n * 2\nEnd Function\n");
    CHECK(SUCCEEDED(sc->lpVtbl->AddCode(sc, vcode)), "VBScript AddCode");
    SysFreeString(vcode);

    BSTR vexpr = SysAllocString(L"Mul2(gc) + 1");
    VariantInit(&ev);
    hr = sc->lpVtbl->Eval(sc, vexpr, &ev);
    SysFreeString(vexpr);
    {
        LONG vres = (ev.vt == VT_I2) ? (LONG)ev.iVal : ev.lVal;
        CHECK(SUCCEEDED(hr) && (ev.vt == VT_I2 || ev.vt == VT_I4) && vres == 11, "VBScript Eval hr=0x%lx vt=%u val=%ld", (unsigned long)hr, ev.vt, vres);
    }
    VariantClear(&ev);

    sc->lpVtbl->Release(sc);
}
#endif

static void test_msxml_writer_and_ns(void)
{
    IMXWriter_c *wr = NULL;
    ISAXXMLReader_c *rd = NULL;
    IMXAttributes_c *at = NULL;
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_MXXMLWriter60_, NULL, CLSCTX_INPROC_SERVER, &IID_IMXWriter_, (void **)&wr)) && wr, "MXXMLWriter60");
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_SAXXMLReader60_, NULL, CLSCTX_INPROC_SERVER, &IID_ISAXXMLReader_, (void **)&rd)) && rd, "SAXXMLReader60");
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_SAXAttrs60_, NULL, CLSCTX_INPROC_SERVER, &IID_IMXAttributes_, (void **)&at)) && at, "SAXAttributes60");
    if (at) {
        BSTR empty = SysAllocString(L"");
        BSTR nm = SysAllocString(L"k1");
        BSTR tp = SysAllocString(L"CDATA");
        BSTR vl = SysAllocString(L"v1");
        CHECK(SUCCEEDED(at->lpVtbl->addAttribute(at, empty, nm, nm, tp, vl)), "SAXAttributes addAttribute");
        SysFreeString(empty); SysFreeString(nm); SysFreeString(tp); SysFreeString(vl);
        at->lpVtbl->Release(at);
    }
    if (wr && rd) {
        CHECK(SUCCEEDED(wr->lpVtbl->put_indent(wr, VARIANT_TRUE)), "MXXMLWriter put_indent");
        IUnknown *ch = NULL;
        CHECK(SUCCEEDED(wr->lpVtbl->QueryInterface(wr, &IID_ISAXContent_, (void **)&ch)) && ch, "QI ISAXContentHandler");
        if (ch) {
            CHECK(SUCCEEDED(rd->lpVtbl->putContentHandler(rd, ch)), "putContentHandler");
            VARIANT vin; VariantInit(&vin);
            vin.vt = VT_BSTR;
            vin.bstrVal = SysAllocString(
                L"<?xml version=\"1.0\"?><?pi target?><!-- cmt -->"
                L"<root a=\"1&amp;2\"><child><![CDATA[raw<txt>]]></child><empty/></root>");
            CHECK(SUCCEEDED(rd->lpVtbl->parse(rd, vin)), "SAXXMLReader parse into MXXMLWriter");
            VariantClear(&vin);

            VARIANT vout; VariantInit(&vout);
            CHECK(SUCCEEDED(wr->lpVtbl->get_output(wr, &vout)) && vout.vt == VT_BSTR && vout.bstrVal &&
                  wcsstr(vout.bstrVal, L"<root") != NULL && wcsstr(vout.bstrVal, L"raw") != NULL, "MXXMLWriter get_output");
            VariantClear(&vout);

            VARIANT propv; VariantInit(&propv);
            CHECK(SUCCEEDED(rd->lpVtbl->getProperty(rd, L"xmldecl-version", &propv)), "SAXXMLReader getProperty xmldecl-version");
            VariantClear(&propv);
            IUnknown_Release(ch);
        }
    }
    if (rd) rd->lpVtbl->Release(rd);
    if (wr) wr->lpVtbl->Release(wr);

    /* MXNamespaceManager */
    IMXNsMgr_c *ns = NULL;
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_MXNsMgr60_, NULL, CLSCTX_INPROC_SERVER, &IID_IMXNsMgr_, (void **)&ns)) && ns, "MXNamespaceManager60");
    if (ns) {
        CHECK(SUCCEEDED(ns->lpVtbl->pushContext(ns)), "pushContext");
        CHECK(SUCCEEDED(ns->lpVtbl->declarePrefix(ns, L"p1", L"urn:test:one")), "declarePrefix p1");
        CHECK(SUCCEEDED(ns->lpVtbl->declarePrefix(ns, L"p2", L"urn:test:one")), "declarePrefix p2");
        WCHAR buf[64];
        int len = 64;
        CHECK(SUCCEEDED(ns->lpVtbl->getPrefix(ns, L"urn:test:one", 1, buf, &len)) && wcscmp(buf, L"p2") == 0, "getPrefix[1]=%ls", buf);
        len = 64;
        CHECK(SUCCEEDED(ns->lpVtbl->getURI(ns, L"p1", NULL, buf, &len)) && wcscmp(buf, L"urn:test:one") == 0, "getURI(p1)");
        IDispatch *vb = NULL;
        if (SUCCEEDED(ns->lpVtbl->QueryInterface(ns, &IID_IVBMXNsMgr_, (void **)&vb)) && vb) {
            VARIANT r;
            CHECK(SUCCEEDED(disp_call(vb, L"getDeclaredPrefixes", DISPATCH_METHOD, NULL, 0, &r)) && r.vt == VT_DISPATCH, "getDeclaredPrefixes");
            VariantClear(&r);
            IDispatch_Release(vb);
        }
        CHECK(SUCCEEDED(ns->lpVtbl->reset(ns)), "MXNamespaceManager reset");
        ns->lpVtbl->Release(ns);
    }

    /* FreeThreadedXMLHTTP60: SetProperty, SetRequestHeader, GetAllResponseHeaders, GetResponseHeader */
    IXMLHTTPReq2_c *xhr = NULL;
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_XHR60_, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPReq2_, (void **)&xhr)) && xhr, "FreeThreadedXMLHTTP60");
    if (xhr) {
        CHECK(SUCCEEDED(xhr->lpVtbl->SetProperty(xhr, 1 /* XHR_PROP_TIMEOUT */, 5000)), "XHR SetProperty");
        CHECK(SUCCEEDED(xhr->lpVtbl->SetRequestHeader(xhr, L"X-Test", L"Value1")), "XHR SetRequestHeader");
        WCHAR *hdrs = NULL;
        HRESULT hr = xhr->lpVtbl->GetAllResponseHeaders(xhr, &hdrs);
        CHECK(hr == (HRESULT)0x8000000A /* E_PENDING */, "XHR GetAllResponseHeaders hr=0x%lx", (unsigned long)hr);
        hr = xhr->lpVtbl->GetResponseHeader(xhr, L"Content-Type", &hdrs);
        CHECK(hr == (HRESULT)0x8000000A /* E_PENDING */, "XHR GetResponseHeader hr=0x%lx", (unsigned long)hr);
        xhr->lpVtbl->Release(xhr);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);
    test_mshtml_dom();
    test_dictionary();
    test_wsh_network();
    test_active_script_engines();
#ifndef _WIN64
    test_script_control();
#endif
    test_msxml_writer_and_ns();
    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_SIB_STL_T4C_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_STL_T4C_1440 OK\n");
    return 0;
}
