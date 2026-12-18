/*
 * p2_web_436: Comprehensive tests for Topic 436 (P2-2 100% REAL-Wine & 0-Stub Closure):
 *   - xmllite.dll (6 exports): IXmlWriter + IXmlReader round-trip, UTF-8/UTF-16/CP1252,
 *     namespaces, attributes, comments, CDATA, PIs, indentation, DTD prohibit/parse, WriteNode
 *   - hlink.dll (16 exports + DllGetClassObject/DllCanUnloadNow): IHlink, IHlinkBrowseContext,
 *     IEnumHLITEM, IExtensionServices/IAuthenticate/IHttpNegotiate, clone, data-object, translate, parse
 *   - iertutil.dll (5 exports): CreateUri, CreateUriWithFragment, CreateIUriBuilder,
 *     PrivateCoInternetCombineIUri, PrivateCoInternetParseIUri
 *   - ieframe.dll (4 exports): IEGetWriteableHKCU, IERefreshElevationPolicy, OpenURL, SetQueryNetSessionCount
 *   - mshtml.dll (5) & npmshtml.dll (3): RNIGetCompatibleVersion, NP_GetEntryPoints, NP_Initialize,
 *     NP_Shutdown, NPAPI plugin lifecycle, ShowHTMLDialog, RunHTMLApplication, PrintHTML
 *   - bcp47langs.dll (2): GetFontFallbackLanguageList (valid/invalid/NULL/short-buf), GetUserLanguages
 *   - scrrun.dll (1): DoOpenPipeStream -> real ITextStream write/read/line/column/EOF over Win32 pipe
 */
#define COBJMACROS
#include <initguid.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <ole2.h>
#include <urlmon.h>
#include <xmllite.h>
#include <hlink.h>
#include <hlguids.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

/* ================================================================== 1. xmllite.dll */

typedef HRESULT (WINAPI *pfn_CreateXmlReader)(REFIID, void **, IMalloc *);
typedef HRESULT (WINAPI *pfn_CreateXmlReaderInputCP)(IUnknown *, IMalloc *, UINT, BOOL, LPCWSTR, IXmlReaderInput **);
typedef HRESULT (WINAPI *pfn_CreateXmlReaderInputName)(IUnknown *, IMalloc *, LPCWSTR, BOOL, LPCWSTR, IXmlReaderInput **);
typedef HRESULT (WINAPI *pfn_CreateXmlWriter)(REFIID, void **, IMalloc *);
typedef HRESULT (WINAPI *pfn_CreateXmlWriterOutputCP)(IUnknown *, IMalloc *, UINT, IXmlWriterOutput **);
typedef HRESULT (WINAPI *pfn_CreateXmlWriterOutputName)(IUnknown *, IMalloc *, LPCWSTR, IXmlWriterOutput **);

static void test_xmllite(void)
{
    HMODULE h = LoadLibraryA("xmllite.dll");
    CHECK(h != NULL);
    if (!h) return;

    pfn_CreateXmlReader pCreateReader = (pfn_CreateXmlReader)GetProcAddress(h, "CreateXmlReader");
    pfn_CreateXmlReaderInputCP pInCP = (pfn_CreateXmlReaderInputCP)GetProcAddress(h, "CreateXmlReaderInputWithEncodingCodePage");
    pfn_CreateXmlReaderInputName pInName = (pfn_CreateXmlReaderInputName)GetProcAddress(h, "CreateXmlReaderInputWithEncodingName");
    pfn_CreateXmlWriter pCreateWriter = (pfn_CreateXmlWriter)GetProcAddress(h, "CreateXmlWriter");
    pfn_CreateXmlWriterOutputCP pOutCP = (pfn_CreateXmlWriterOutputCP)GetProcAddress(h, "CreateXmlWriterOutputWithEncodingCodePage");
    pfn_CreateXmlWriterOutputName pOutName = (pfn_CreateXmlWriterOutputName)GetProcAddress(h, "CreateXmlWriterOutputWithEncodingName");
    CHECK(pCreateReader && pInCP && pInName && pCreateWriter && pOutCP && pOutName);
    if (!pCreateReader || !pCreateWriter || !pInCP || !pInName || !pOutCP || !pOutName) return;

    /* Invalid arg checks */
    void *dummy = (void *)0xdeadbeef;
    CHECK(pCreateReader(NULL, &dummy, NULL) == E_INVALIDARG && dummy == NULL);
    CHECK(pCreateReader(&IID_IXmlReader, NULL, NULL) == E_INVALIDARG);
    CHECK(pCreateWriter(NULL, &dummy, NULL) == E_INVALIDARG && dummy == NULL);
    CHECK(pInCP(NULL, NULL, 65001, FALSE, NULL, (IXmlReaderInput **)&dummy) == E_INVALIDARG);
    CHECK(pOutName(NULL, NULL, L"UTF-8", (IXmlWriterOutput **)&dummy) == E_INVALIDARG);

    /* Write a rich XML document to an HGLOBAL IStream in UTF-8 with indentation */
    IStream *stm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm != NULL);
    IXmlWriter *w = NULL;
    CHECK(pCreateWriter(&IID_IXmlWriter, (void **)&w, NULL) == S_OK && w != NULL);

    IXmlWriterOutput *wout = NULL;
    CHECK(pOutName((IUnknown *)stm, NULL, L"UTF-8", &wout) == S_OK && wout != NULL);
    CHECK(IXmlWriter_SetOutput(w, wout) == S_OK);
    CHECK(IXmlWriter_SetProperty(w, XmlWriterProperty_Indent, TRUE) == S_OK);
    LONG_PTR prop = 0;
    CHECK(IXmlWriter_GetProperty(w, XmlWriterProperty_Indent, &prop) == S_OK && prop == TRUE);

    CHECK(IXmlWriter_WriteStartDocument(w, XmlStandalone_Yes) == S_OK);
    CHECK(IXmlWriter_WriteComment(w, L" topic 436 comment ") == S_OK);
    CHECK(IXmlWriter_WriteProcessingInstruction(w, L"pi", L"target=1") == S_OK);
    CHECK(IXmlWriter_WriteStartElement(w, L"ns", L"root", L"urn:titania:test") == S_OK);
    CHECK(IXmlWriter_WriteAttributeString(w, NULL, L"id", NULL, L"a&b<\"c\"") == S_OK);
    CHECK(IXmlWriter_WriteStartElement(w, NULL, L"item", NULL) == S_OK);
    CHECK(IXmlWriter_WriteString(w, L"hello & <world>") == S_OK);
    CHECK(IXmlWriter_WriteEndElement(w) == S_OK);
    CHECK(IXmlWriter_WriteStartElement(w, NULL, L"cdata", NULL) == S_OK);
    CHECK(IXmlWriter_WriteCData(w, L"<raw>&data") == S_OK);
    CHECK(IXmlWriter_WriteEndElement(w) == S_OK);
    CHECK(IXmlWriter_WriteStartElement(w, NULL, L"empty", NULL) == S_OK);
    CHECK(IXmlWriter_WriteEndElement(w) == S_OK);
    CHECK(IXmlWriter_WriteEndDocument(w) == S_OK);
    CHECK(IXmlWriter_Flush(w) == S_OK);
    IUnknown_Release(wout);
    IXmlWriter_Release(w);

    /* Rewind and read back via IXmlReader + CreateXmlReaderInputWithEncodingName */
    LARGE_INTEGER zero = {0};
    CHECK(IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL) == S_OK);

    IXmlReader *r = NULL;
    CHECK(pCreateReader(&IID_IXmlReader, (void **)&r, NULL) == S_OK && r != NULL);
    IXmlReaderInput *rin = NULL;
    CHECK(pInName((IUnknown *)stm, NULL, L"UTF-8", TRUE, L"http://test.local/doc.xml", &rin) == S_OK && rin != NULL);
    CHECK(IXmlReader_SetInput(r, rin) == S_OK);

    const WCHAR *base = NULL; UINT base_len = 0;
    CHECK(IXmlReader_GetBaseUri(r, &base, &base_len) == S_OK && base && wcscmp(base, L"http://test.local/doc.xml") == 0);

    int saw_decl = 0, saw_comment = 0, saw_pi = 0, saw_root = 0, saw_item_text = 0, saw_cdata = 0, saw_empty = 0;
    XmlNodeType nt = XmlNodeType_None;
    while (IXmlReader_Read(r, &nt) == S_OK) {
        const WCHAR *loc = NULL, *val = NULL, *ns = NULL, *pref = NULL;
        UINT len = 0;
        if (nt == XmlNodeType_XmlDeclaration) {
            saw_decl++;
            CHECK(IXmlReader_MoveToAttributeByName(r, L"standalone", NULL) == S_OK);
            CHECK(IXmlReader_GetValue(r, &val, &len) == S_OK && wcscmp(val, L"yes") == 0);
            CHECK(IXmlReader_MoveToElement(r) == S_OK);
        } else if (nt == XmlNodeType_Comment) {
            CHECK(IXmlReader_GetValue(r, &val, &len) == S_OK && wcscmp(val, L" topic 436 comment ") == 0);
            saw_comment++;
        } else if (nt == XmlNodeType_ProcessingInstruction) {
            CHECK(IXmlReader_GetLocalName(r, &loc, &len) == S_OK && wcscmp(loc, L"pi") == 0);
            CHECK(IXmlReader_GetValue(r, &val, &len) == S_OK && wcscmp(val, L"target=1") == 0);
            saw_pi++;
        } else if (nt == XmlNodeType_Element) {
            CHECK(IXmlReader_GetLocalName(r, &loc, &len) == S_OK);
            if (wcscmp(loc, L"root") == 0) {
                saw_root++;
                CHECK(IXmlReader_GetPrefix(r, &pref, NULL) == S_OK && wcscmp(pref, L"ns") == 0);
                CHECK(IXmlReader_GetNamespaceUri(r, &ns, NULL) == S_OK && wcscmp(ns, L"urn:titania:test") == 0);
                UINT ac = 0;
                CHECK(IXmlReader_GetAttributeCount(r, &ac) == S_OK && ac == 2); /* xmlns:ns + id */
                CHECK(IXmlReader_MoveToAttributeByName(r, L"id", NULL) == S_OK);
                CHECK(IXmlReader_GetValue(r, &val, &len) == S_OK && wcscmp(val, L"a&b<\"c\"") == 0);
                /* ReadValueChunk: Win11 26100 (Wine's xmllite reader.c test_read_value_chunk, run on Windows) reads no
                 * chunk once GetValue returned the value (S_FALSE, 0), and a chunk read first is skipped by GetValue */
                WCHAR chunk[4] = {0}; UINT got = 7;
                CHECK(IXmlReader_ReadValueChunk(r, chunk, 3, &got) == S_FALSE && got == 0);
                CHECK(IXmlReader_MoveToAttributeByName(r, L"id", NULL) == S_OK);
                CHECK(IXmlReader_ReadValueChunk(r, chunk, 3, &got) == S_OK && got == 3 && wcsncmp(chunk, L"a&b", 3) == 0);
                CHECK(IXmlReader_GetValue(r, &val, &len) == S_OK && wcscmp(val, L"<\"c\"") == 0);
                CHECK(IXmlReader_MoveToElement(r) == S_OK);
                UINT ln = 0, lp = 0;
                CHECK(IXmlReader_GetLineNumber(r, &ln) == S_OK && ln >= 1);
                CHECK(IXmlReader_GetLinePosition(r, &lp) == S_OK && lp >= 1);
            } else if (wcscmp(loc, L"empty") == 0) {
                CHECK(IXmlReader_IsEmptyElement(r) == TRUE);
                saw_empty++;
            }
        } else if (nt == XmlNodeType_Text) {
            CHECK(IXmlReader_GetValue(r, &val, &len) == S_OK);
            if (wcscmp(val, L"hello & <world>") == 0) saw_item_text++;
        } else if (nt == XmlNodeType_CDATA) {
            CHECK(IXmlReader_GetValue(r, &val, &len) == S_OK && wcscmp(val, L"<raw>&data") == 0);
            saw_cdata++;
        }
    }
    CHECK(IXmlReader_IsEOF(r) == TRUE);
    CHECK(saw_decl == 1 && saw_comment == 1 && saw_pi == 1 && saw_root == 1 && saw_item_text == 1 && saw_cdata == 1 && saw_empty == 1);
    IUnknown_Release(rin);

    /* UTF-16LE round-trip via CodePage APIs */
    IStream *stm16 = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm16) == S_OK);
    IXmlWriter *w16 = NULL;
    IXmlWriterOutput *wo16 = NULL;
    CHECK(pCreateWriter(&IID_IXmlWriter, (void **)&w16, NULL) == S_OK);
    CHECK(pOutCP((IUnknown *)stm16, NULL, 1200, &wo16) == S_OK);
    CHECK(IXmlWriter_SetOutput(w16, wo16) == S_OK);
    CHECK(IXmlWriter_WriteStartDocument(w16, XmlStandalone_Omit) == S_OK);
    CHECK(IXmlWriter_WriteElementString(w16, NULL, L"utf16", NULL, L"val16") == S_OK);
    CHECK(IXmlWriter_WriteEndDocument(w16) == S_OK);
    CHECK(IXmlWriter_Flush(w16) == S_OK);
    IUnknown_Release(wo16);
    IXmlWriter_Release(w16);

    CHECK(IStream_Seek(stm16, zero, STREAM_SEEK_SET, NULL) == S_OK);
    IXmlReaderInput *ri16 = NULL;
    CHECK(pInCP((IUnknown *)stm16, NULL, 1200, FALSE, NULL, &ri16) == S_OK);
    CHECK(IXmlReader_SetInput(r, ri16) == S_OK);
    int saw_utf16 = 0;
    while (IXmlReader_Read(r, &nt) == S_OK) {
        if (nt == XmlNodeType_Text) {
            const WCHAR *v = NULL;
            if (IXmlReader_GetValue(r, &v, NULL) == S_OK && wcscmp(v, L"val16") == 0) saw_utf16++;
        }
    }
    CHECK(saw_utf16 == 1);
    IUnknown_Release(ri16);
    IStream_Release(stm16);

    /* DTD prohibit vs parse */
    IStream *dtd_stm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &dtd_stm) == S_OK);
    const char dtd_xml[] = "<!DOCTYPE root><root/>";
    ULONG wr = 0;
    IStream_Write(dtd_stm, dtd_xml, (ULONG)strlen(dtd_xml), &wr);
    IStream_Seek(dtd_stm, zero, STREAM_SEEK_SET, NULL);
    CHECK(IXmlReader_SetProperty(r, XmlReaderProperty_DtdProcessing, DtdProcessing_Prohibit) == S_OK);
    CHECK(IXmlReader_SetInput(r, (IUnknown *)dtd_stm) == S_OK);
    CHECK(IXmlReader_Read(r, &nt) == (HRESULT)WC_E_DTDPROHIBITED);

    IStream_Seek(dtd_stm, zero, STREAM_SEEK_SET, NULL);
    CHECK(IXmlReader_SetProperty(r, XmlReaderProperty_DtdProcessing, DtdProcessing_Parse) == S_OK);
    CHECK(IXmlReader_SetInput(r, (IUnknown *)dtd_stm) == S_OK);
    CHECK(IXmlReader_Read(r, &nt) == S_OK && nt == XmlNodeType_DocumentType);
    CHECK(IXmlReader_Read(r, &nt) == S_OK && nt == XmlNodeType_Element);
    IStream_Release(dtd_stm);

    /* WriteNode copy test */
    IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
    CHECK(IXmlReader_SetInput(r, (IUnknown *)stm) == S_OK);
    IStream *copy_stm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &copy_stm) == S_OK);
    IXmlWriter *wc = NULL;
    CHECK(pCreateWriter(&IID_IXmlWriter, (void **)&wc, NULL) == S_OK);
    CHECK(IXmlWriter_SetOutput(wc, (IUnknown *)copy_stm) == S_OK);
    while (IXmlReader_Read(r, &nt) == S_OK) {
        if (nt == XmlNodeType_Element) {
            CHECK(IXmlWriter_WriteNode(wc, r, TRUE) == S_OK);
            break;
        }
    }
    CHECK(IXmlWriter_Flush(wc) == S_OK);
    IXmlWriter_Release(wc);
    IStream_Release(copy_stm);

    /* Review regression checks: unterminated <?xml, trailing '-' in comment, dup attr hex, odd UTF-16LE */
    {
        IStream *es = NULL; ULONG w = 0;
        CreateStreamOnHGlobal(NULL, TRUE, &es);
        IStream_Write(es, "<?xml version=\"1.0\"", 19, &w);
        IStream_Seek(es, zero, STREAM_SEEK_SET, NULL);
        IXmlReader_SetInput(r, (IUnknown *)es);
        CHECK(IXmlReader_Read(r, &nt) == (HRESULT)MX_E_INPUTEND);
        IStream_Release(es);

        CreateStreamOnHGlobal(NULL, TRUE, &es);
        IStream_Write(es, "<!-- bad ---><r/>", 17, &w);
        IStream_Seek(es, zero, STREAM_SEEK_SET, NULL);
        IXmlReader_SetInput(r, (IUnknown *)es);
        CHECK(IXmlReader_Read(r, &nt) == (HRESULT)WC_E_COMMENT);
        IStream_Release(es);

        CreateStreamOnHGlobal(NULL, TRUE, &es);
        IStream_Write(es, "<r a=\"1\" a=\"2\"/>", 16, &w);
        IStream_Seek(es, zero, STREAM_SEEK_SET, NULL);
        IXmlReader_SetInput(r, (IUnknown *)es);
        CHECK(IXmlReader_Read(r, &nt) == (HRESULT)WC_E_UNIQUEATTRIBUTE);
        IStream_Release(es);

        CreateStreamOnHGlobal(NULL, TRUE, &es);
        const unsigned char odd_u16[3] = { 0xFF, 0xFE, '<' };
        IStream_Write(es, odd_u16, 3, &w);
        IStream_Seek(es, zero, STREAM_SEEK_SET, NULL);
        IXmlReader_SetInput(r, (IUnknown *)es);
        CHECK(IXmlReader_Read(r, &nt) == (HRESULT)MX_E_ENCODING);
        IStream_Release(es);
    }

    IXmlReader_Release(r);
    IStream_Release(stm);
    FreeLibrary(h);
}

/* ================================================================== 2. hlink.dll */

typedef HRESULT (WINAPI *pfn_HlinkCreateFromString)(LPCWSTR, LPCWSTR, LPCWSTR, IHlinkSite *, DWORD, IUnknown *, REFIID, void **);
typedef HRESULT (WINAPI *pfn_HlinkCreateFromMoniker)(IMoniker *, LPCWSTR, LPCWSTR, IHlinkSite *, DWORD, IUnknown *, REFIID, void **);
typedef HRESULT (WINAPI *pfn_HlinkCreateBrowseContext)(IUnknown *, REFIID, void **);
typedef HRESULT (WINAPI *pfn_HlinkClone)(IHlink *, REFIID, IHlinkSite *, DWORD, void **);
typedef HRESULT (WINAPI *pfn_HlinkIsShortcut)(LPCWSTR);
typedef HRESULT (WINAPI *pfn_HlinkTranslateURL)(LPCWSTR, DWORD, LPWSTR *);
typedef HRESULT (WINAPI *pfn_HlinkParseDisplayName)(IBindCtx *, LPCWSTR, BOOL, ULONG *, IMoniker **);
typedef HRESULT (WINAPI *pfn_HlinkCreateExtensionServices)(LPCWSTR, HWND, LPCWSTR, LPCWSTR, IUnknown *, REFIID, void **);
typedef HRESULT (WINAPI *pfn_HlinkOnNavigate)(IHlinkFrame *, IHlinkBrowseContext *, DWORD, IMoniker *, LPCWSTR, LPCWSTR, ULONG *);
typedef HRESULT (WINAPI *pfn_HlinkUpdateStackItem)(IHlinkFrame *, IHlinkBrowseContext *, ULONG, IMoniker *, LPCWSTR, LPCWSTR);
typedef HRESULT (WINAPI *pfn_HlinkNavigate)(IHlink *, IHlinkFrame *, DWORD, IBindCtx *, IBindStatusCallback *, IHlinkBrowseContext *);
typedef HRESULT (WINAPI *pfn_HlinkNavigateToStringReference)(LPCWSTR, LPCWSTR, IHlinkSite *, DWORD, IHlinkFrame *, DWORD, IBindCtx *, IBindStatusCallback *, IHlinkBrowseContext *);
typedef HRESULT (WINAPI *pfn_HlinkGetSpecialReference)(ULONG, LPWSTR *);
typedef HRESULT (WINAPI *pfn_HlinkQueryCreateFromData)(IDataObject *);
typedef HRESULT (WINAPI *pfn_HlinkCreateFromData)(IDataObject *, IHlinkSite *, DWORD, IUnknown *, REFIID, void **);
typedef HRESULT (WINAPI *pfn_HlinkResolveMonikerForData)(IMoniker *, DWORD, IBindCtx *, ULONG, FORMATETC *, IBindStatusCallback *, IMoniker *);

/* Minimal guest IDataObject serving CF_UNICODETEXT for HlinkQueryCreateFromData / HlinkCreateFromData */
typedef struct {
    const IDataObjectVtbl *lpVtbl;
    LONG ref;
    const WCHAR *url;
} UrlDataObj;

static HRESULT WINAPI udo_qi(IDataObject *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDataObject)) {
        *ppv = This; InterlockedIncrement(&((UrlDataObj *)This)->ref); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI udo_addref(IDataObject *This) { return (ULONG)InterlockedIncrement(&((UrlDataObj *)This)->ref); }
static ULONG WINAPI udo_rel(IDataObject *This) { return (ULONG)InterlockedDecrement(&((UrlDataObj *)This)->ref); }
static HRESULT WINAPI udo_getdata(IDataObject *This, FORMATETC *fe, STGMEDIUM *stg)
{
    UrlDataObj *u = (UrlDataObj *)This;
    if (fe->cfFormat != CF_UNICODETEXT || !(fe->tymed & TYMED_HGLOBAL)) return DV_E_FORMATETC;
    size_t bytes = (wcslen(u->url) + 1) * sizeof(WCHAR);
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!hg) return E_OUTOFMEMORY;
    void *p = GlobalLock(hg);
    memcpy(p, u->url, bytes);
    GlobalUnlock(hg);
    stg->tymed = TYMED_HGLOBAL;
    stg->hGlobal = hg;
    stg->pUnkForRelease = NULL;
    return S_OK;
}
static HRESULT WINAPI udo_getdatahere(IDataObject *t, FORMATETC *f, STGMEDIUM *s) { (void)t; (void)f; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI udo_query(IDataObject *t, FORMATETC *fe) { (void)t; return (fe->cfFormat == CF_UNICODETEXT) ? S_OK : DV_E_FORMATETC; }
static HRESULT WINAPI udo_canon(IDataObject *t, FORMATETC *i, FORMATETC *o) { (void)t; (void)i; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI udo_set(IDataObject *t, FORMATETC *f, STGMEDIUM *s, BOOL r) { (void)t; (void)f; (void)s; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI udo_enum(IDataObject *t, DWORD d, IEnumFORMATETC **e) { (void)t; (void)d; (void)e; return E_NOTIMPL; }
static HRESULT WINAPI udo_dadv(IDataObject *t, FORMATETC *f, DWORD a, IAdviseSink *s, DWORD *c) { (void)t; (void)f; (void)a; (void)s; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI udo_dunadv(IDataObject *t, DWORD c) { (void)t; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI udo_enumadv(IDataObject *t, IEnumSTATDATA **e) { (void)t; (void)e; return E_NOTIMPL; }

static const IDataObjectVtbl udo_vtbl = {
    udo_qi, udo_addref, udo_rel, udo_getdata, udo_getdatahere, udo_query, udo_canon, udo_set, udo_enum, udo_dadv, udo_dunadv, udo_enumadv
};

static void test_hlink(void)
{
    HMODULE h = LoadLibraryA("hlink.dll");
    CHECK(h != NULL);
    if (!h) return;

    pfn_HlinkCreateFromString pFromStr = (pfn_HlinkCreateFromString)GetProcAddress(h, "HlinkCreateFromString");
    pfn_HlinkCreateFromMoniker pFromMk = (pfn_HlinkCreateFromMoniker)GetProcAddress(h, "HlinkCreateFromMoniker");
    pfn_HlinkCreateBrowseContext pCreateBC = (pfn_HlinkCreateBrowseContext)GetProcAddress(h, "HlinkCreateBrowseContext");
    pfn_HlinkClone pClone = (pfn_HlinkClone)GetProcAddress(h, "HlinkClone");
    pfn_HlinkIsShortcut pIsSc = (pfn_HlinkIsShortcut)GetProcAddress(h, "HlinkIsShortcut");
    pfn_HlinkTranslateURL pTrans = (pfn_HlinkTranslateURL)GetProcAddress(h, "HlinkTranslateURL");
    pfn_HlinkParseDisplayName pParseDN = (pfn_HlinkParseDisplayName)GetProcAddress(h, "HlinkParseDisplayName");
    pfn_HlinkCreateExtensionServices pExtServ = (pfn_HlinkCreateExtensionServices)GetProcAddress(h, "HlinkCreateExtensionServices");
    pfn_HlinkOnNavigate pOnNav = (pfn_HlinkOnNavigate)GetProcAddress(h, "HlinkOnNavigate");
    pfn_HlinkUpdateStackItem pUpdateStack = (pfn_HlinkUpdateStackItem)GetProcAddress(h, "HlinkUpdateStackItem");
    pfn_HlinkNavigate pNav = (pfn_HlinkNavigate)GetProcAddress(h, "HlinkNavigate");
    pfn_HlinkNavigateToStringReference pNavStr = (pfn_HlinkNavigateToStringReference)GetProcAddress(h, "HlinkNavigateToStringReference");
    pfn_HlinkGetSpecialReference pGetSpec = (pfn_HlinkGetSpecialReference)GetProcAddress(h, "HlinkGetSpecialReference");
    pfn_HlinkQueryCreateFromData pQData = (pfn_HlinkQueryCreateFromData)GetProcAddress(h, "HlinkQueryCreateFromData");
    pfn_HlinkCreateFromData pFromData = (pfn_HlinkCreateFromData)GetProcAddress(h, "HlinkCreateFromData");
    pfn_HlinkResolveMonikerForData pResolveMk = (pfn_HlinkResolveMonikerForData)GetProcAddress(h, "HlinkResolveMonikerForData");

    CHECK(pFromStr && pFromMk && pCreateBC && pClone && pIsSc && pTrans && pParseDN && pExtServ);
    CHECK(pOnNav && pUpdateStack && pNav && pNavStr && pGetSpec && pQData && pFromData && pResolveMk);
    if (!pFromStr || !pCreateBC || !pClone || !pExtServ) return;

    /* HlinkIsShortcut */
    CHECK(pIsSc(NULL) == E_INVALIDARG);
    CHECK(pIsSc(L"test.url") == S_OK);
    CHECK(pIsSc(L"TEST.URL") == S_OK);
    CHECK(pIsSc(L"test.txt") == S_FALSE);
    CHECK(pIsSc(L"a") == S_FALSE);

    /* HlinkTranslateURL */
    WCHAR *turl = NULL;
    CHECK(pTrans(L"www.example.com", HLTRANSLATEF_DEFAULT, &turl) == S_OK && turl && wcscmp(turl, L"http://www.example.com") == 0);
    CoTaskMemFree(turl);
    turl = NULL;
    CHECK(pTrans(L"https://already.ok/", HLTRANSLATEF_DEFAULT, &turl) == S_FALSE && turl == NULL);
    /* Win11: HLTRANSLATEF_DONTAPPLYDEFAULTPREFIX still guesses known prefixes (www./ftp./drive),
     * suppressing only the fallback default http:// prefix on unprefixed hosts. */
    CHECK(pTrans(L"www.example.com", HLTRANSLATEF_DONTAPPLYDEFAULTPREFIX, &turl) == S_OK && turl && wcscmp(turl, L"http://www.example.com") == 0);
    CoTaskMemFree(turl);
    turl = NULL;
    CHECK(pTrans(L"example.com", HLTRANSLATEF_DONTAPPLYDEFAULTPREFIX, &turl) == S_FALSE && turl == NULL);

    /* HlinkCreateFromString + split #fragment + getters + HlinkClone */
    IHlink *hl = NULL;
    CHECK(pFromStr(L"https://example.com/page#sec1", NULL, L"My Page", NULL, 0, NULL, &IID_IHlink, (void **)&hl) == S_OK && hl != NULL);
    if (hl) {
        WCHAR *tgt = NULL, *loc = NULL, *fn = NULL;
        CHECK(IHlink_GetStringReference(hl, HLINKGETREF_DEFAULT, &tgt, &loc) == S_OK);
        CHECK(tgt && wcscmp(tgt, L"https://example.com/page") == 0);
        CHECK(loc && wcscmp(loc, L"sec1") == 0);
        CHECK(IHlink_GetFriendlyName(hl, HLFNAMEF_DEFAULT, &fn) == S_OK && fn && wcscmp(fn, L"My Page") == 0);
        CoTaskMemFree(tgt); CoTaskMemFree(loc); CoTaskMemFree(fn);

        IHlink *cloned = NULL;
        CHECK(pClone(hl, &IID_IHlink, NULL, 0, (void **)&cloned) == S_OK && cloned != NULL);
        if (cloned) {
            WCHAR *ct = NULL, *cl = NULL, *cfn = NULL;
            CHECK(IHlink_GetStringReference(cloned, HLINKGETREF_DEFAULT, &ct, &cl) == S_OK);
            CHECK(ct && wcscmp(ct, L"https://example.com/page") == 0);
            CHECK(cl && wcscmp(cl, L"sec1") == 0);
            CHECK(IHlink_GetFriendlyName(cloned, HLFNAMEF_DEFAULT, &cfn) == S_OK && cfn && wcscmp(cfn, L"My Page") == 0);
            CoTaskMemFree(ct); CoTaskMemFree(cl); CoTaskMemFree(cfn);
            IHlink_Release(cloned);
        }
        IHlink_Release(hl);
    }

    /* HlinkQueryCreateFromData & HlinkCreateFromData */
    UrlDataObj udo = { &udo_vtbl, 1, L"https://data.example/item" };
    CHECK(pQData((IDataObject *)&udo) == S_OK);
    hl = NULL;
    CHECK(pFromData((IDataObject *)&udo, NULL, 0, NULL, &IID_IHlink, (void **)&hl) == S_OK && hl != NULL);
    if (hl) {
        WCHAR *tgt = NULL;
        CHECK(IHlink_GetStringReference(hl, HLINKGETREF_DEFAULT, &tgt, NULL) == S_OK && tgt && wcscmp(tgt, L"https://data.example/item") == 0);
        CoTaskMemFree(tgt);
        IHlink_Release(hl);
    }

    /* HlinkCreateBrowseContext + stack + enum + HlinkOnNavigate + HlinkUpdateStackItem */
    IHlinkBrowseContext *bc = NULL;
    CHECK(pCreateBC(NULL, &IID_IHlinkBrowseContext, (void **)&bc) == S_OK && bc != NULL);
    if (bc) {
        HLBWINFO info = {0}, out_info = {0};
        info.cbSize = sizeof(info);
        info.grfHLBWIF = HLBWIF_HASFRAMEWNDINFO;
        info.rcFramePos.right = 800; info.rcFramePos.bottom = 600;
        CHECK(IHlinkBrowseContext_SetBrowseWindowInfo(bc, &info) == S_OK);
        CHECK(IHlinkBrowseContext_GetBrowseWindowInfo(bc, &out_info) == S_OK && out_info.rcFramePos.right == 800);

        IMoniker *mk1 = NULL, *mk2 = NULL;
        CHECK(CreateURLMoniker(NULL, L"https://a.test/1", &mk1) == S_OK);
        CHECK(CreateURLMoniker(NULL, L"https://b.test/2", &mk2) == S_OK);
        CHECK(IHlinkBrowseContext_SetInitialHlink(bc, mk1, NULL, L"First") == S_OK);
        CHECK(IHlinkBrowseContext_SetInitialHlink(bc, mk1, NULL, L"Dup") == CO_E_ALREADYINITIALIZED);

        ULONG id2 = 0;
        CHECK(pOnNav(NULL, bc, 0, mk2, L"top", L"Second", &id2) == S_OK && id2 != 0);
        CHECK(IHlinkBrowseContext_QueryHlink(bc, HLQF_ISCURRENT, HLID_CURRENT) == S_OK);
        CHECK(IHlinkBrowseContext_QueryHlink(bc, HLQF_ISVALID, HLID_PREVIOUS) == S_OK);
        CHECK(pUpdateStack(NULL, bc, id2, mk2, L"updated", L"Second Updated") == S_OK);

        IEnumHLITEM *en = NULL;
        CHECK(IHlinkBrowseContext_EnumNavigationStack(bc, 0, HLFNAMEF_DEFAULT, &en) == S_OK && en != NULL);
        if (en) {
            HLITEM items[4]; ULONG fetched = 0;
            CHECK(IEnumHLITEM_Next(en, 4, items, &fetched) == S_FALSE && fetched == 2);
            CHECK(wcscmp(items[0].pwzFriendlyName, L"First") == 0);
            CHECK(wcscmp(items[1].pwzFriendlyName, L"Second Updated") == 0);
            CoTaskMemFree(items[0].pwzFriendlyName);
            CoTaskMemFree(items[1].pwzFriendlyName);
            IEnumHLITEM_Release(en);
        }
        if (mk1) IMoniker_Release(mk1);
        if (mk2) IMoniker_Release(mk2);
        IHlinkBrowseContext_Release(bc);
    }

    /* HlinkCreateExtensionServices -> IExtensionServices, IAuthenticate, IHttpNegotiate */
    IExtensionServices *es = NULL;
    CHECK(pExtServ(L"X-Test: 1", (HWND)(ULONG_PTR)0x1234, L"alice", L"secret", NULL, &IID_IExtensionServices, (void **)&es) == S_OK && es != NULL);
    if (es) {
        IAuthenticate *auth = NULL;
        CHECK(IExtensionServices_QueryInterface(es, &IID_IAuthenticate, (void **)&auth) == S_OK && auth != NULL);
        if (auth) {
            HWND hw = NULL; WCHAR *u = NULL, *p = NULL;
            CHECK(IAuthenticate_Authenticate(auth, &hw, &u, &p) == S_OK);
            CHECK(hw == (HWND)(ULONG_PTR)0x1234 && u && wcscmp(u, L"alice") == 0 && p && wcscmp(p, L"secret") == 0);
            CoTaskMemFree(u); CoTaskMemFree(p);
            IAuthenticate_Release(auth);
        }
        IHttpNegotiate *hn = NULL;
        CHECK(IExtensionServices_QueryInterface(es, &IID_IHttpNegotiate, (void **)&hn) == S_OK && hn != NULL);
        if (hn) {
            WCHAR *hdrs = NULL;
            CHECK(IHttpNegotiate_BeginningTransaction(hn, L"http://x", NULL, 0, &hdrs) == S_OK);
            CHECK(hdrs && wcscmp(hdrs, L"X-Test: 1\r\n") == 0);
            CoTaskMemFree(hdrs);
            IHttpNegotiate_Release(hn);
        }
        IExtensionServices_Release(es);
    }

    /* HlinkParseDisplayName + HlinkResolveMonikerForData + HlinkNavigate on temp file */
    WCHAR tmp_dir[MAX_PATH], tmp_f[MAX_PATH];
    if (GetTempPathW(MAX_PATH, tmp_dir) && GetTempFileNameW(tmp_dir, L"hl4", 0, tmp_f)) {
        HANDLE hf = CreateFileW(tmp_f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hf, "HLINK", 5, &wr, NULL); CloseHandle(hf); }
        IBindCtx *pbc = NULL;
        CreateBindCtx(0, &pbc);
        IMoniker *pmk = NULL; ULONG eaten = 0;
        CHECK(pParseDN(pbc, L"https://example.org/x", FALSE, &eaten, &pmk) == S_OK && pmk != NULL && eaten > 0);
        if (pmk) IMoniker_Release(pmk);

        IMoniker *fmk = NULL;
        if (CreateURLMonikerEx(NULL, tmp_f, &fmk, URL_MK_UNIFORM) == S_OK && fmk) {
            CHECK(pResolveMk(fmk, 0, pbc, 0, NULL, NULL, NULL) == S_OK);
            IHlink *fhl = NULL;
            CHECK(pFromMk(fmk, NULL, L"TmpFile", NULL, 0, NULL, &IID_IHlink, (void **)&fhl) == S_OK && fhl);
            if (fhl) {
                CHECK(pNav(fhl, NULL, 0, pbc, NULL, NULL) == S_OK);
                IHlink_Release(fhl);
            }
            IMoniker_Release(fmk);
        }
        CHECK(pNavStr(tmp_f, NULL, NULL, 0, NULL, 0, pbc, NULL, NULL) == S_OK);
        if (pbc) IBindCtx_Release(pbc);
        DeleteFileW(tmp_f);
    }

    /* HlinkGetSpecialReference */
    HKEY hk = NULL;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Internet Explorer\\Main",
                        0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL) == ERROR_SUCCESS) {
        const WCHAR home[] = L"https://home.titania.test/";
        RegSetValueExW(hk, L"Start Page", 0, REG_SZ, (const BYTE *)home, (DWORD)((wcslen(home) + 1) * sizeof(WCHAR)));
        WCHAR *ref = NULL;
        CHECK(pGetSpec(HLSR_HOME, &ref) == S_OK && ref && wcscmp(ref, home) == 0);
        CoTaskMemFree(ref);
        CHECK(pGetSpec(99, &ref) == E_INVALIDARG);
        RegDeleteValueW(hk, L"Start Page");
        RegCloseKey(hk);
    }

    FreeLibrary(h);
}

/* ================================================================== 3. iertutil.dll */

typedef HRESULT (WINAPI *pfn_CreateUri)(LPCWSTR, DWORD, DWORD_PTR, IUri **);
typedef HRESULT (WINAPI *pfn_CreateUriWithFragment)(LPCWSTR, LPCWSTR, DWORD, DWORD_PTR, IUri **);
typedef HRESULT (WINAPI *pfn_CreateIUriBuilder)(IUri *, DWORD, DWORD_PTR, IUriBuilder **);
typedef HRESULT (WINAPI *pfn_PrivateCombineIUri)(IUri *, IUri *, DWORD, IUri **, DWORD_PTR);
typedef HRESULT (WINAPI *pfn_PrivateParseIUri)(IUri *, PARSEACTION, DWORD, LPWSTR, DWORD, DWORD *, DWORD_PTR);

static void test_iertutil(void)
{
    HMODULE h = LoadLibraryA("iertutil.dll");
    CHECK(h != NULL);
    if (!h) return;

    pfn_CreateUri pCU = (pfn_CreateUri)GetProcAddress(h, "CreateUri");
    pfn_CreateUriWithFragment pCUF = (pfn_CreateUriWithFragment)GetProcAddress(h, "CreateUriWithFragment");
    pfn_CreateIUriBuilder pCUB = (pfn_CreateIUriBuilder)GetProcAddress(h, "CreateIUriBuilder");
    pfn_PrivateCombineIUri pComb = (pfn_PrivateCombineIUri)GetProcAddress(h, "PrivateCoInternetCombineIUri");
    pfn_PrivateParseIUri pParse = (pfn_PrivateParseIUri)GetProcAddress(h, "PrivateCoInternetParseIUri");
    CHECK(pCU && pCUF && pCUB && pComb && pParse);
    if (!pCU || !pCUF || !pCUB || !pComb || !pParse) return;

    IUri *base = NULL, *rel = NULL, *comb = NULL, *frag = NULL;
    CHECK(pCU(L"https://example.com/a/b", Uri_CREATE_CANONICALIZE, 0, &base) == S_OK && base);
    CHECK(pCU(L"../c", Uri_CREATE_ALLOW_RELATIVE, 0, &rel) == S_OK && rel);
    CHECK(pComb(base, rel, 0, &comb, 0) == S_OK && comb);
    if (comb) {
        WCHAR out[256] = {0}; DWORD cch = 0;
        CHECK(pParse(comb, PARSE_DOMAIN, 0, out, 256, &cch, 0) == S_OK && wcscmp(out, L"example.com") == 0);
        IUri_Release(comb);
    }
    CHECK(pCUF(L"https://example.com/p", L"#frag", Uri_CREATE_CANONICALIZE, 0, &frag) == S_OK && frag);
    if (frag) {
        BSTR f = NULL;
        CHECK(IUri_GetFragment(frag, &f) == S_OK && f && wcscmp(f, L"#frag") == 0);
        SysFreeString(f);
        IUriBuilder *b = NULL;
        CHECK(pCUB(frag, 0, 0, &b) == S_OK && b);
        if (b) IUriBuilder_Release(b);
        IUri_Release(frag);
    }
    if (base) IUri_Release(base);
    if (rel) IUri_Release(rel);
    FreeLibrary(h);
}

/* ================================================================== 4. ieframe.dll */

typedef HRESULT (WINAPI *pfn_IEGetWriteableHKCU)(HKEY *);
typedef HRESULT (WINAPI *pfn_IERefreshElevationPolicy)(void);
typedef void    (WINAPI *pfn_OpenURL)(HWND, HINSTANCE, LPCSTR, int);
typedef LONG    (WINAPI *pfn_SetQueryNetSessionCount)(DWORD);

static void test_ieframe(void)
{
    HMODULE h = LoadLibraryA("ieframe.dll");
    CHECK(h != NULL);
    if (!h) return;

    pfn_IEGetWriteableHKCU pHkcu = (pfn_IEGetWriteableHKCU)GetProcAddress(h, "IEGetWriteableHKCU");
    pfn_IERefreshElevationPolicy pElev = (pfn_IERefreshElevationPolicy)GetProcAddress(h, "IERefreshElevationPolicy");
    pfn_OpenURL pOpen = (pfn_OpenURL)GetProcAddress(h, "OpenURL");
    pfn_SetQueryNetSessionCount pSess = (pfn_SetQueryNetSessionCount)GetProcAddress(h, "SetQueryNetSessionCount");
    CHECK(pHkcu && pElev && pOpen && pSess);
    if (!pHkcu || !pElev || !pSess) return;

    HKEY hk = NULL;
    CHECK(pHkcu(NULL) == E_INVALIDARG);
    CHECK(pHkcu(&hk) == S_OK && hk != NULL);
    if (hk) RegCloseKey(hk);

    CHECK(pElev() == S_OK);

    LONG base = pSess(0);
    CHECK(pSess(1) == base + 1);
    CHECK(pSess(0) == base + 1);
    CHECK(pSess(2) == base);
    CHECK(pSess(99) == 0);

    FreeLibrary(h);
}

/* ================================================================== 5. mshtml.dll & npmshtml.dll */

typedef struct { void *pdata; void *ndata; } NPP_t_test;
typedef struct {
    unsigned short size;
    unsigned short version;
    short (__cdecl *newp)(char *, NPP_t_test *, unsigned short, short, char **, char **, void *);
    short (__cdecl *destroy)(NPP_t_test *, void **);
    short (__cdecl *setwindow)(NPP_t_test *, void *);
    short (__cdecl *newstream)(NPP_t_test *, char *, void *, unsigned char, unsigned short *);
    short (__cdecl *destroystream)(NPP_t_test *, void *, short);
    void  (__cdecl *asfile)(NPP_t_test *, void *, const char *);
    int   (__cdecl *writeready)(NPP_t_test *, void *);
    int   (__cdecl *write)(NPP_t_test *, void *, int, int, void *);
    void  (__cdecl *print)(NPP_t_test *, void *);
    short (__cdecl *event)(NPP_t_test *, void *);
    void  (__cdecl *urlnotify)(NPP_t_test *, const char *, short, void *);
    void  *javaClass;
    short (__cdecl *getvalue)(NPP_t_test *, int, void *);
    short (__cdecl *setvalue)(NPP_t_test *, int, void *);
    unsigned char (__cdecl *gotfocus)(NPP_t_test *, int);
    void  (__cdecl *lostfocus)(NPP_t_test *);
} NPPluginFuncs_test;

typedef short   (WINAPI *pfn_NP_GetEntryPoints)(NPPluginFuncs_test *);
typedef short   (WINAPI *pfn_NP_Initialize)(void *);
typedef short   (WINAPI *pfn_NP_Shutdown)(void);
typedef DWORD   (WINAPI *pfn_RNIGetCompatibleVersion)(void);
typedef HRESULT (WINAPI *pfn_ShowHTMLDialog)(HWND, IMoniker *, VARIANT *, WCHAR *, VARIANT *);
typedef HRESULT (WINAPI *pfn_RunHTMLApplication)(HINSTANCE, HINSTANCE, LPSTR, INT);
typedef void    (WINAPI *pfn_PrintHTML)(HWND, HINSTANCE, LPCSTR, INT);

static void test_mshtml_npmshtml(void)
{
    HMODULE hm = LoadLibraryA("mshtml.dll");
    HMODULE hn = LoadLibraryA("npmshtml.dll");
    CHECK(hm != NULL && hn != NULL);
    if (!hm || !hn) return;

    pfn_RNIGetCompatibleVersion pRni = (pfn_RNIGetCompatibleVersion)GetProcAddress(hm, "RNIGetCompatibleVersion");
    pfn_NP_GetEntryPoints pMsEp = (pfn_NP_GetEntryPoints)GetProcAddress(hm, "NP_GetEntryPoints");
    pfn_ShowHTMLDialog pShow = (pfn_ShowHTMLDialog)GetProcAddress(hm, "ShowHTMLDialog");
    pfn_RunHTMLApplication pRun = (pfn_RunHTMLApplication)GetProcAddress(hm, "RunHTMLApplication");
    pfn_PrintHTML pPrint = (pfn_PrintHTML)GetProcAddress(hm, "PrintHTML");

    pfn_NP_GetEntryPoints pNpEp = (pfn_NP_GetEntryPoints)GetProcAddress(hn, "NP_GetEntryPoints");
    pfn_NP_Initialize pNpInit = (pfn_NP_Initialize)GetProcAddress(hn, "NP_Initialize");
    pfn_NP_Shutdown pNpShut = (pfn_NP_Shutdown)GetProcAddress(hn, "NP_Shutdown");

    CHECK(pRni && pMsEp && pShow && pRun && pPrint && pNpEp && pNpInit && pNpShut);
    if (!pRni || !pMsEp || !pNpEp || !pNpInit || !pNpShut) return;

    CHECK(pRni() == 0x20000);

    unsigned short fake_browser[4] = { sizeof(fake_browser), 0x19, 0, 0 };
    CHECK(pNpInit(fake_browser) == 0);

    NPPluginFuncs_test funcs;
    memset(&funcs, 0, sizeof(funcs));
    funcs.size = sizeof(funcs);
    CHECK(pNpEp(&funcs) == 0);
    CHECK(funcs.version == 0x0019 && funcs.newp && funcs.destroy && funcs.getvalue && funcs.write);

    NPP_t_test inst = {0};
    CHECK(funcs.newp("text/html", &inst, 1, 0, NULL, NULL, NULL) == 0 && inst.pdata != NULL);
    const char *pname = NULL;
    CHECK(funcs.getvalue(&inst, 1, &pname) == 0 && pname && strstr(pname, "MSHTML") != NULL);
    CHECK(funcs.writeready(&inst, NULL) > 0);
    CHECK(funcs.write(&inst, NULL, 0, 4, (void *)"test") == 4);
    CHECK(funcs.destroy(&inst, NULL) == 0 && inst.pdata == NULL);
    CHECK(pNpShut() == 0);

    /* ShowHTMLDialog / RunHTMLApplication / PrintHTML */
    VARIANT vout;
    vout.vt = VT_I4;
    CHECK(pShow(NULL, NULL, NULL, NULL, &vout) == E_INVALIDARG && vout.vt == VT_EMPTY);
    CHECK(pRun(NULL, NULL, "", SW_HIDE) == S_OK);
    CHECK(pRun(NULL, NULL, "C:\\nonexistent_436_test.hta", SW_HIDE) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
    pPrint(NULL, NULL, "", SW_HIDE);

    FreeLibrary(hn);
    FreeLibrary(hm);
}

/* ================================================================== 6. bcp47langs.dll */

typedef HRESULT (WINAPI *pfn_GetFontFallbackLanguageList)(LPCWSTR, SIZE_T, LPWSTR, SIZE_T *);
typedef HRESULT (WINAPI *pfn_GetUserLanguages)(WCHAR, void **);
typedef LPCWSTR (WINAPI *pfn_WindowsGetStringRawBuffer)(void *, UINT32 *);
typedef HRESULT (WINAPI *pfn_WindowsDeleteString)(void *);

static void test_bcp47langs(void)
{
    HMODULE h = LoadLibraryA("bcp47langs.dll");
    HMODULE hcb = LoadLibraryA("combase.dll");
    CHECK(h != NULL && hcb != NULL);
    if (!h || !hcb) return;

    pfn_GetFontFallbackLanguageList pFallback = (pfn_GetFontFallbackLanguageList)GetProcAddress(h, "GetFontFallbackLanguageList");
    pfn_GetUserLanguages pUserLangs = (pfn_GetUserLanguages)GetProcAddress(h, "GetUserLanguages");
    pfn_WindowsGetStringRawBuffer pRaw = (pfn_WindowsGetStringRawBuffer)GetProcAddress(hcb, "WindowsGetStringRawBuffer");
    pfn_WindowsDeleteString pDel = (pfn_WindowsDeleteString)GetProcAddress(hcb, "WindowsDeleteString");
    CHECK(pFallback && pUserLangs && pRaw && pDel);
    if (!pFallback || !pUserLangs || !pRaw || !pDel) return;

    WCHAR buf[128] = {0};
    SIZE_T req = 0;
    CHECK(pFallback(L"en-US", 0, buf, &req) == E_INVALIDARG);
    CHECK(pFallback(L"en-US", 128, NULL, &req) == E_INVALIDARG);
    CHECK(pFallback(L"deadbeef", 128, buf, &req) == E_INVALIDARG);
    CHECK(pFallback(L"en-US", 1, buf, &req) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && req >= 6);
    CHECK(pFallback(L"en-US", 128, buf, &req) == S_OK && wcscmp(buf, L"en-US") == 0 && req == 6);
    CHECK(pFallback(L"ja-JP", 128, buf, &req) == S_OK && wcsncmp(buf, L"ja-JP", 5) == 0 && req >= 6);
    CHECK(pFallback(NULL, 128, buf, &req) == S_OK && buf[0] != 0 && req > 1);

    void *hstr = NULL;
    CHECK(pUserLangs(L';', NULL) == E_INVALIDARG);
    CHECK(pUserLangs(L';', &hstr) == S_OK && hstr != NULL);
    if (hstr) {
        UINT32 len = 0;
        LPCWSTR raw = pRaw(hstr, &len);
        CHECK(raw != NULL && len > 0);
        pDel(hstr);
    }

    FreeLibrary(hcb);
    FreeLibrary(h);
}

/* ================================================================== 7. scrrun.dll */

typedef struct ITextStream_t ITextStream_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITextStream_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ITextStream_t *);
    ULONG   (WINAPI *Release)(ITextStream_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(ITextStream_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ITextStream_t *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(ITextStream_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ITextStream_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Line)(ITextStream_t *, LONG *);
    HRESULT (WINAPI *get_Column)(ITextStream_t *, LONG *);
    HRESULT (WINAPI *get_AtEndOfStream)(ITextStream_t *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_AtEndOfLine)(ITextStream_t *, VARIANT_BOOL *);
    HRESULT (WINAPI *Read)(ITextStream_t *, LONG, BSTR *);
    HRESULT (WINAPI *ReadLine)(ITextStream_t *, BSTR *);
    HRESULT (WINAPI *ReadAll)(ITextStream_t *, BSTR *);
    HRESULT (WINAPI *Write)(ITextStream_t *, BSTR);
    HRESULT (WINAPI *WriteLine)(ITextStream_t *, BSTR);
    HRESULT (WINAPI *WriteBlankLines)(ITextStream_t *, LONG);
    HRESULT (WINAPI *Skip)(ITextStream_t *, LONG);
    HRESULT (WINAPI *SkipLine)(ITextStream_t *);
    HRESULT (WINAPI *Close)(ITextStream_t *);
} ITextStreamVtbl_t;

struct ITextStream_t { const ITextStreamVtbl_t *lpVtbl; };

typedef HRESULT (WINAPI *pfn_DoOpenPipeStream)(HANDLE, LONG, ITextStream_t **);

static void test_scrrun(void)
{
    HMODULE h = LoadLibraryA("scrrun.dll");
    CHECK(h != NULL);
    if (!h) return;

    pfn_DoOpenPipeStream pOpenPipe = (pfn_DoOpenPipeStream)GetProcAddress(h, "DoOpenPipeStream");
    CHECK(pOpenPipe != NULL);
    if (!pOpenPipe) return;

    ITextStream_t *ts_bad = (ITextStream_t *)0x1;
    CHECK(pOpenPipe(INVALID_HANDLE_VALUE, 1, &ts_bad) == E_INVALIDARG && ts_bad == NULL);
    CHECK(pOpenPipe((HANDLE)1, 99, &ts_bad) == E_INVALIDARG && ts_bad == NULL);

    HANDLE hRead = NULL, hWrite = NULL;
    CHECK(CreatePipe(&hRead, &hWrite, NULL, 0) != FALSE);
    if (hRead && hWrite) {
        ITextStream_t *wstm = NULL, *rstm = NULL;
        CHECK(pOpenPipe(hWrite, 2 /* ForWriting */, &wstm) == S_OK && wstm != NULL);
        CHECK(pOpenPipe(hRead, 1 /* ForReading */, &rstm) == S_OK && rstm != NULL);
        if (wstm && rstm) {
            BSTR b1 = SysAllocString(L"alpha");
            BSTR b2 = SysAllocString(L"beta");
            CHECK(wstm->lpVtbl->WriteLine(wstm, b1) == S_OK);
            CHECK(wstm->lpVtbl->Write(wstm, b2) == S_OK);
            CHECK(wstm->lpVtbl->Close(wstm) == S_OK);
            SysFreeString(b1);
            SysFreeString(b2);

            VARIANT_BOOL eos = VARIANT_TRUE;
            CHECK(rstm->lpVtbl->get_AtEndOfStream(rstm, &eos) == S_OK && eos == VARIANT_FALSE);

            BSTR line1 = NULL, rest = NULL;
            CHECK(rstm->lpVtbl->ReadLine(rstm, &line1) == S_OK && line1 && wcscmp(line1, L"alpha") == 0);
            LONG ln = 0;
            CHECK(rstm->lpVtbl->get_Line(rstm, &ln) == S_OK && ln == 2);
            CHECK(rstm->lpVtbl->ReadAll(rstm, &rest) == S_OK && rest && wcscmp(rest, L"beta") == 0);
            CHECK(rstm->lpVtbl->get_AtEndOfStream(rstm, &eos) == S_OK && eos == VARIANT_TRUE);
            SysFreeString(line1);
            SysFreeString(rest);

            rstm->lpVtbl->Close(rstm);
            CHECK(rstm->lpVtbl->get_AtEndOfStream(rstm, &eos) == E_FAIL);
            CHECK(rstm->lpVtbl->Skip(rstm, 1) == E_FAIL);
            rstm->lpVtbl->Release(rstm);
            wstm->lpVtbl->Release(wstm);
        }
    }

    FreeLibrary(h);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_xmllite();
    test_hlink();
    test_iertutil();
    test_ieframe();
    test_mshtml_npmshtml();
    test_bcp47langs();
    test_scrrun();
    CoUninitialize();
    if (!fails) printf("P2_WEB_436 OK\n");
    return fails;
}
