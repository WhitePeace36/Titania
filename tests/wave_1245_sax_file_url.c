/*
 * wave_1245_sax_file_url: Regression test for AoE3:DE ISAXXMLReader::parseURL
 * file: URL normalization and all sibling local file: URL readers
 * (IVBSAXXMLReader::parseURL, IXMLDOMDocument2::load, IXMLDocument::put_URL,
 * CLSID_FileProtocol, plus SAX parseURL xmldecl/encoding & FILE_SHARE_WRITE).
 */
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <msxml2.h>
#include <stdio.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- Local COM interface definitions (dual-arch safe, no SDK drift) ---- */

static const GUID kCLSID_SAXXMLReader30 = { 0x3124C396, 0xFB13, 0x4836, { 0xA6,0xAD,0x13,0x17,0xF1,0x71,0x36,0x88 } };
static const GUID kCLSID_SAXXMLReader60 = { 0x88D96A0C, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID kIID_ISAXXMLReader    = { 0xA4F96ED0, 0xF829, 0x476E, { 0x81,0xC0,0xCD,0xC7,0xBD,0x2A,0x08,0x02 } };
static const GUID kIID_IVBSAXXMLReader  = { 0x8C033CAA, 0x6CD6, 0x4F73, { 0xB7,0x28,0x45,0x31,0xAF,0x74,0x94,0x5F } };
static const GUID kIID_ISAXContentHandler = { 0x1545CDFA, 0x9E4E, 0x4497, { 0xA8,0xA4,0x2B,0xF7,0xD0,0x11,0x2C,0x44 } };
static const GUID kCLSID_DOMDocument30  = { 0xF5078F32, 0xC551, 0x11D3, { 0x89,0xB9,0x00,0x00,0xF8,0x1F,0xE2,0x21 } };
static const GUID kIID_IXMLDOMDocument2 = { 0x2933BF95, 0x7B36, 0x11D2, { 0xB2,0x0E,0x00,0xC0,0x4F,0x98,0x3E,0x60 } };
static const GUID kCLSID_DOMDocument60  = { 0x88D96A05, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID kCLSID_XMLDocument    = { 0xCFC399AF, 0xD876, 0x11D0, { 0x9C,0x10,0x00,0xC0,0x4F,0xC9,0x9C,0x8E } };
static const GUID kIID_IXMLDocument     = { 0xF52E2B61, 0x18A1, 0x11D1, { 0xB1,0x05,0x00,0x80,0x5F,0x49,0x91,0x6B } };
static const GUID kCLSID_FileProtocol   = { 0x79EAC9E7, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };
static const GUID kIID_IInternetProtocol = { 0x79EAC9E4, 0xBAF9, 0x11CE, { 0x8C,0x82,0x00,0xAA,0x00,0x4B,0xA9,0x0B } };

typedef struct ISAXXMLReader_t ISAXXMLReader_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISAXXMLReader_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISAXXMLReader_t *);
    ULONG   (WINAPI *Release)(ISAXXMLReader_t *);
    HRESULT (WINAPI *getFeature)(ISAXXMLReader_t *, const WCHAR *, VARIANT_BOOL *);
    HRESULT (WINAPI *putFeature)(ISAXXMLReader_t *, const WCHAR *, VARIANT_BOOL);
    HRESULT (WINAPI *getProperty)(ISAXXMLReader_t *, const WCHAR *, VARIANT *);
    HRESULT (WINAPI *putProperty)(ISAXXMLReader_t *, const WCHAR *, VARIANT);
    HRESULT (WINAPI *getEntityResolver)(ISAXXMLReader_t *, void **);
    HRESULT (WINAPI *putEntityResolver)(ISAXXMLReader_t *, void *);
    HRESULT (WINAPI *getContentHandler)(ISAXXMLReader_t *, void **);
    HRESULT (WINAPI *putContentHandler)(ISAXXMLReader_t *, void *);
    HRESULT (WINAPI *getDTDHandler)(ISAXXMLReader_t *, void **);
    HRESULT (WINAPI *putDTDHandler)(ISAXXMLReader_t *, void *);
    HRESULT (WINAPI *getErrorHandler)(ISAXXMLReader_t *, void **);
    HRESULT (WINAPI *putErrorHandler)(ISAXXMLReader_t *, void *);
    HRESULT (WINAPI *getBaseURL)(ISAXXMLReader_t *, const WCHAR **);
    HRESULT (WINAPI *putBaseURL)(ISAXXMLReader_t *, const WCHAR *);
    HRESULT (WINAPI *getSecureBaseURL)(ISAXXMLReader_t *, const WCHAR **);
    HRESULT (WINAPI *putSecureBaseURL)(ISAXXMLReader_t *, const WCHAR *);
    HRESULT (WINAPI *parse)(ISAXXMLReader_t *, VARIANT);
    HRESULT (WINAPI *parseURL)(ISAXXMLReader_t *, const WCHAR *);
} ISAXXMLReaderVtbl_t;
struct ISAXXMLReader_t { const ISAXXMLReaderVtbl_t *lpVtbl; };

typedef struct IVBSAXXMLReader_t IVBSAXXMLReader_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IVBSAXXMLReader_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IVBSAXXMLReader_t *);
    ULONG   (WINAPI *Release)(IVBSAXXMLReader_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(IVBSAXXMLReader_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IVBSAXXMLReader_t *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IVBSAXXMLReader_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IVBSAXXMLReader_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *getFeature)(IVBSAXXMLReader_t *, BSTR, VARIANT_BOOL *);
    HRESULT (WINAPI *putFeature)(IVBSAXXMLReader_t *, BSTR, VARIANT_BOOL);
    HRESULT (WINAPI *getProperty)(IVBSAXXMLReader_t *, BSTR, VARIANT *);
    HRESULT (WINAPI *putProperty)(IVBSAXXMLReader_t *, BSTR, VARIANT);
    HRESULT (WINAPI *get_entityResolver)(IVBSAXXMLReader_t *, void **);
    HRESULT (WINAPI *putref_entityResolver)(IVBSAXXMLReader_t *, void *);
    HRESULT (WINAPI *get_contentHandler)(IVBSAXXMLReader_t *, void **);
    HRESULT (WINAPI *putref_contentHandler)(IVBSAXXMLReader_t *, void *);
    HRESULT (WINAPI *get_dtdHandler)(IVBSAXXMLReader_t *, void **);
    HRESULT (WINAPI *putref_dtdHandler)(IVBSAXXMLReader_t *, void *);
    HRESULT (WINAPI *get_errorHandler)(IVBSAXXMLReader_t *, void **);
    HRESULT (WINAPI *putref_errorHandler)(IVBSAXXMLReader_t *, void *);
    HRESULT (WINAPI *get_baseURL)(IVBSAXXMLReader_t *, BSTR *);
    HRESULT (WINAPI *put_baseURL)(IVBSAXXMLReader_t *, BSTR);
    HRESULT (WINAPI *get_secureBaseURL)(IVBSAXXMLReader_t *, BSTR *);
    HRESULT (WINAPI *put_secureBaseURL)(IVBSAXXMLReader_t *, BSTR);
    HRESULT (WINAPI *parse)(IVBSAXXMLReader_t *, VARIANT);
    HRESULT (WINAPI *parseURL)(IVBSAXXMLReader_t *, BSTR);
} IVBSAXXMLReaderVtbl_t;
struct IVBSAXXMLReader_t { const IVBSAXXMLReaderVtbl_t *lpVtbl; };

typedef struct IXMLDocument_t IXMLDocument_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXMLDocument_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXMLDocument_t *);
    ULONG   (WINAPI *Release)(IXMLDocument_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(IXMLDocument_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IXMLDocument_t *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IXMLDocument_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IXMLDocument_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_root)(IXMLDocument_t *, void **);
    HRESULT (WINAPI *get_fileSize)(IXMLDocument_t *, BSTR *);
    HRESULT (WINAPI *get_fileModifiedDate)(IXMLDocument_t *, BSTR *);
    HRESULT (WINAPI *get_fileUpdatedDate)(IXMLDocument_t *, BSTR *);
    HRESULT (WINAPI *get_URL)(IXMLDocument_t *, BSTR *);
    HRESULT (WINAPI *put_URL)(IXMLDocument_t *, BSTR);
} IXMLDocumentVtbl_t;
struct IXMLDocument_t { const IXMLDocumentVtbl_t *lpVtbl; };

typedef struct IInternetProtocol_t IInternetProtocol_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IInternetProtocol_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IInternetProtocol_t *);
    ULONG   (WINAPI *Release)(IInternetProtocol_t *);
    HRESULT (WINAPI *Start)(IInternetProtocol_t *, LPCWSTR, void *, void *, DWORD, ULONG_PTR);
    HRESULT (WINAPI *Continue)(IInternetProtocol_t *, void *);
    HRESULT (WINAPI *Abort)(IInternetProtocol_t *, HRESULT, DWORD);
    HRESULT (WINAPI *Terminate)(IInternetProtocol_t *, DWORD);
    HRESULT (WINAPI *Suspend)(IInternetProtocol_t *);
    HRESULT (WINAPI *Resume)(IInternetProtocol_t *);
    HRESULT (WINAPI *Read)(IInternetProtocol_t *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(IInternetProtocol_t *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
    HRESULT (WINAPI *LockRequest)(IInternetProtocol_t *, DWORD);
    HRESULT (WINAPI *UnlockRequest)(IInternetProtocol_t *);
} IInternetProtocolVtbl_t;
struct IInternetProtocol_t { const IInternetProtocolVtbl_t *lpVtbl; };

/* ---- Recording ISAXContentHandler ---- */

typedef struct TestContentHandler {
    const void *lpVtbl;
    LONG refs;
    int start_doc;
    int end_doc;
    int start_elem;
    int end_elem;
    WCHAR last_elem[64];
    WCHAR chars[128];
    int chars_len;
} TestContentHandler;

static void reset_handler(TestContentHandler *h)
{
    h->start_doc = h->end_doc = h->start_elem = h->end_elem = 0;
    h->last_elem[0] = 0;
    h->chars[0] = 0;
    h->chars_len = 0;
}

static HRESULT WINAPI ch_QI(TestContentHandler *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &kIID_ISAXContentHandler)) {
        InterlockedIncrement(&self->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ch_AddRef(TestContentHandler *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI ch_Release(TestContentHandler *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT WINAPI ch_putDocumentLocator(TestContentHandler *s, void *loc) { (void)s; (void)loc; return S_OK; }
static HRESULT WINAPI ch_startDocument(TestContentHandler *s) { s->start_doc++; return S_OK; }
static HRESULT WINAPI ch_endDocument(TestContentHandler *s) { s->end_doc++; return S_OK; }
static HRESULT WINAPI ch_startPrefixMapping(TestContentHandler *s, const WCHAR *p, int np, const WCHAR *u, int nu)
{ (void)s; (void)p; (void)np; (void)u; (void)nu; return S_OK; }
static HRESULT WINAPI ch_endPrefixMapping(TestContentHandler *s, const WCHAR *p, int np)
{ (void)s; (void)p; (void)np; return S_OK; }
static ISAXXMLReader_t *in_elem_reader;   /* startElement asks it for the declared encoding */
static WCHAR in_elem_enc[64];

static HRESULT WINAPI ch_startElement(TestContentHandler *s, const WCHAR *uri, int nUri,
                                      const WCHAR *ln, int nLn, const WCHAR *qn, int nQn, void *atts)
{
    (void)uri; (void)nUri; (void)qn; (void)nQn; (void)atts;
    s->start_elem++;
    if (in_elem_reader) {
        VARIANT v;
        VariantInit(&v);
        in_elem_reader->lpVtbl->getProperty(in_elem_reader, L"xmldecl-encoding", &v);
        lstrcpynW(in_elem_enc, v.vt == VT_BSTR && v.bstrVal ? v.bstrVal : L"", 64);
        VariantClear(&v);
    }
    if (ln && nLn > 0) {
        int cp = nLn < 63 ? nLn : 63;
        memcpy(s->last_elem, ln, (size_t)cp * sizeof(WCHAR));
        s->last_elem[cp] = 0;
    }
    return S_OK;
}
static HRESULT WINAPI ch_endElement(TestContentHandler *s, const WCHAR *uri, int nUri,
                                    const WCHAR *ln, int nLn, const WCHAR *qn, int nQn)
{
    (void)uri; (void)nUri; (void)ln; (void)nLn; (void)qn; (void)nQn;
    s->end_elem++;
    return S_OK;
}
static HRESULT WINAPI ch_characters(TestContentHandler *s, const WCHAR *c, int n)
{
    if (c && n > 0 && s->chars_len < 127) {
        int avail = 127 - s->chars_len;
        int cp = n < avail ? n : avail;
        memcpy(s->chars + s->chars_len, c, (size_t)cp * sizeof(WCHAR));
        s->chars_len += cp;
        s->chars[s->chars_len] = 0;
    }
    return S_OK;
}
static HRESULT WINAPI ch_ignorableWhitespace(TestContentHandler *s, const WCHAR *c, int n) { (void)s; (void)c; (void)n; return S_OK; }
static HRESULT WINAPI ch_processingInstruction(TestContentHandler *s, const WCHAR *t, int nt, const WCHAR *d, int nd)
{ (void)s; (void)t; (void)nt; (void)d; (void)nd; return S_OK; }
static HRESULT WINAPI ch_skippedEntity(TestContentHandler *s, const WCHAR *n, int nn) { (void)s; (void)n; (void)nn; return S_OK; }

static const void *const kChVtbl[] = {
    (const void *)ch_QI,
    (const void *)ch_AddRef,
    (const void *)ch_Release,
    (const void *)ch_putDocumentLocator,
    (const void *)ch_startDocument,
    (const void *)ch_endDocument,
    (const void *)ch_startPrefixMapping,
    (const void *)ch_endPrefixMapping,
    (const void *)ch_startElement,
    (const void *)ch_endElement,
    (const void *)ch_characters,
    (const void *)ch_ignorableWhitespace,
    (const void *)ch_processingInstruction,
    (const void *)ch_skippedEntity,
};

static int write_bytes_w(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD w = 0;
    BOOL ok = WriteFile(h, data, len, &w, NULL);
    CloseHandle(h);
    return ok && w == len;
}

static void to_fwd(WCHAR *s)
{
    for (; *s; s++) if (*s == L'\\') *s = L'/';
}

static void check_sax_url(ISAXXMLReader_t *r, TestContentHandler *h, const WCHAR *url,
                          const WCHAR *expect_elem, const WCHAR *expect_chars, const char *label)
{
    reset_handler(h);
    HRESULT hr = r->lpVtbl->parseURL(r, url);
    CHECK(hr == S_OK, "ISAXXMLReader::parseURL(%s) failed: hr=0x%08lx", label, (unsigned long)hr);
    CHECK(h->start_doc == 1 && h->end_doc == 1, "%s: start/end doc=%d/%d", label, h->start_doc, h->end_doc);
    CHECK(h->start_elem >= 1 && h->end_elem == h->start_elem, "%s: elem=%d/%d", label, h->start_elem, h->end_elem);
    if (expect_elem)
        CHECK(wcscmp(h->last_elem, expect_elem) == 0, "%s: elem mismatch", label);
    if (expect_chars)
        CHECK(wcscmp(h->chars, expect_chars) == 0, "%s: chars mismatch", label);
}

static void check_sax_prop(ISAXXMLReader_t *r, const WCHAR *prop, const WCHAR *expect, const char *label)
{
    VARIANT v;
    VariantInit(&v);
    HRESULT hr = r->lpVtbl->getProperty(r, prop, &v);
    CHECK(hr == S_OK && v.vt == VT_BSTR && (expect ? v.bstrVal && wcscmp(v.bstrVal, expect) == 0 : !v.bstrVal),
          "%s: prop hr=0x%08lx vt=%d", label, (unsigned long)hr, (int)v.vt);
    VariantClear(&v);
}

static void check_dom_load(IXMLDOMDocument2 *doc, const WCHAR *url, const WCHAR *expect_text, const char *label)
{
    VARIANT v;
    VariantInit(&v);
    v.vt = VT_BSTR;
    v.bstrVal = SysAllocString(url);
    VARIANT_BOOL ok = VARIANT_FALSE;
    HRESULT hr = IXMLDOMDocument2_load(doc, v, &ok);
    CHECK(hr == S_OK && ok == VARIANT_TRUE, "DOM::load(%s) hr=0x%08lx ok=%d", label, (unsigned long)hr, (int)ok);
    if (hr == S_OK && expect_text) {
        BSTR t = NULL;
        HRESULT hr2 = IXMLDOMDocument2_get_text(doc, &t);
        CHECK(hr2 == S_OK && t && wcscmp(t, expect_text) == 0, "DOM::get_text(%s) mismatch", label);
        SysFreeString(t);
    }
    VariantClear(&v);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    WCHAR tmp[MAX_PATH];
    DWORD tlen = GetTempPathW(MAX_PATH, tmp);
    CHECK(tlen > 0 && tlen < MAX_PATH - 64, "GetTempPathW len=%lu", (unsigned long)tlen);

    WCHAR dir[MAX_PATH];
    swprintf(dir, MAX_PATH, L"%swave1245_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(dir, NULL), "CreateDirectoryW failed");

    /* Prepare test XML files */
    WCHAR p_basic[MAX_PATH], p_space[MAX_PATH], p_utf8[MAX_PATH], p_litpct[MAX_PATH];
    WCHAR p_w1252[MAX_PATH], p_u16le[MAX_PATH], p_rel[MAX_PATH];
    swprintf(p_basic, MAX_PATH, L"%s\\DefaultProfile.xml", dir);
    swprintf(p_space, MAX_PATH, L"%s\\my profile.xml", dir);
    swprintf(p_utf8,  MAX_PATH, L"%s\\caf\x00E9 file.xml", dir);
    swprintf(p_litpct, MAX_PATH, L"%s\\lit%%20name.xml", dir);
    swprintf(p_w1252, MAX_PATH, L"%s\\win1252.xml", dir);
    swprintf(p_u16le, MAX_PATH, L"%s\\utf16le.xml", dir);
    swprintf(p_rel,   MAX_PATH, L"%s\\rel_sub.xml", dir);

    static const char kBasicXml[] = "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?><profile><item>aoe3</item></profile>";
    static const char kSpaceXml[] = "<profile><item>space-ok</item></profile>";
    static const char kUtf8Xml[]  = "<profile><item>cafe-ok</item></profile>";
    static const char kLitXml[]   = "<profile><item>lit-pct-ok</item></profile>";
    static const char kW1252Xml[] = "<?xml version=\"1.0\" encoding=\"Windows-1252\"?><r>\xE4</r>";
    static const WCHAR kU16Xml[]  = L"\xFEFF<?xml version=\"1.0\" encoding=\"utf-16\"?><r>u16ok</r>";

    CHECK(write_bytes_w(p_basic, kBasicXml, (DWORD)(sizeof(kBasicXml) - 1)), "write p_basic");
    CHECK(write_bytes_w(p_space, kSpaceXml, (DWORD)(sizeof(kSpaceXml) - 1)), "write p_space");
    CHECK(write_bytes_w(p_utf8,  kUtf8Xml,  (DWORD)(sizeof(kUtf8Xml) - 1)),  "write p_utf8");
    CHECK(write_bytes_w(p_litpct, kLitXml,  (DWORD)(sizeof(kLitXml) - 1)),   "write p_litpct");
    CHECK(write_bytes_w(p_w1252, kW1252Xml, (DWORD)(sizeof(kW1252Xml) - 1)), "write p_w1252");
    CHECK(write_bytes_w(p_u16le, kU16Xml,   (DWORD)(sizeof(kU16Xml) - sizeof(WCHAR))), "write p_u16le");
    CHECK(write_bytes_w(p_rel,   kBasicXml, (DWORD)(sizeof(kBasicXml) - 1)), "write p_rel");

    WCHAR fwd_basic[MAX_PATH], pipe_basic[MAX_PATH], fwd_dir[MAX_PATH];
    wcscpy(fwd_basic, p_basic); to_fwd(fwd_basic);
    wcscpy(pipe_basic, fwd_basic);
    if (pipe_basic[1] == L':') pipe_basic[1] = L'|';
    wcscpy(fwd_dir, dir); to_fwd(fwd_dir);

    /* ---- 1. ISAXXMLReader::parseURL (both MSXML 3.0 and 6.0) ---- */
    const GUID *sax_clsids[2] = { &kCLSID_SAXXMLReader30, &kCLSID_SAXXMLReader60 };
    for (int ci = 0; ci < 2; ci++) {
        ISAXXMLReader_t *r = NULL;
        hr = CoCreateInstance(sax_clsids[ci], NULL, CLSCTX_INPROC_SERVER, &kIID_ISAXXMLReader, (void **)&r);
        CHECK(hr == S_OK && r != NULL, "CoCreateInstance SAXXMLReader[%d] hr=0x%08lx", ci, (unsigned long)hr);
        if (!r) continue;

        TestContentHandler h = { kChVtbl, 1, 0, 0, 0, 0, {0}, {0}, 0 };
        CHECK(r->lpVtbl->putContentHandler(r, &h) == S_OK, "putContentHandler");

        WCHAR url[MAX_PATH + 64];

        in_elem_reader = r;
        /* MSXML 3 has the declaration only during the parse, 6 also afterwards (Win11 26100) */
        /* Exact AoE3:DE form: file:\\C:\...\DefaultProfile.xml */
        swprintf(url, MAX_PATH + 64, L"file:\\\\%s", p_basic);
        check_sax_url(r, &h, url, L"item", L"aoe3", "file:\\\\drive");
        check_sax_prop(r, L"xmldecl-version", ci ? L"1.0" : NULL, "parseURL xmldecl-version");
        check_sax_prop(r, L"xmldecl-encoding", ci ? L"utf-8" : NULL, "parseURL xmldecl-encoding");
        check_sax_prop(r, L"xmldecl-standalone", ci ? L"yes" : NULL, "parseURL xmldecl-standalone");
        CHECK(!wcscmp(in_elem_enc, L"utf-8"), "reader %d: utf-8 in startElement", ci);

        /* Case-insensitive FILE:\\ */
        swprintf(url, MAX_PATH + 64, L"FILE:\\\\%s", p_basic);
        check_sax_url(r, &h, url, L"item", L"aoe3", "FILE:\\\\drive");

        /* file:\\\C:\... */
        swprintf(url, MAX_PATH + 64, L"file:\\\\\\%s", p_basic);
        check_sax_url(r, &h, url, L"item", L"aoe3", "file:\\\\\\drive");

        /* file://C:\... and file://C:/... */
        swprintf(url, MAX_PATH + 64, L"file://%s", p_basic);
        check_sax_url(r, &h, url, L"item", L"aoe3", "file://drive_bs");
        swprintf(url, MAX_PATH + 64, L"file://%s", fwd_basic);
        check_sax_url(r, &h, url, L"item", L"aoe3", "file://drive_fs");

        /* file:///C:/... and file:/C:/... */
        swprintf(url, MAX_PATH + 64, L"file:///%s", fwd_basic);
        check_sax_url(r, &h, url, L"item", L"aoe3", "file:///drive");
        swprintf(url, MAX_PATH + 64, L"file:/%s", fwd_basic);
        check_sax_url(r, &h, url, L"item", L"aoe3", "file:/drive");

        /* file://localhost/C:/... and file://LOCALHOST\C:\... */
        swprintf(url, MAX_PATH + 64, L"file://localhost/%s", fwd_basic);
        check_sax_url(r, &h, url, L"item", L"aoe3", "file://localhost/drive");
        swprintf(url, MAX_PATH + 64, L"file://LOCALHOST\\%s", p_basic);
        check_sax_url(r, &h, url, L"item", L"aoe3", "file://LOCALHOST\\drive");

        /* file:///C|/path */
        swprintf(url, MAX_PATH + 64, L"file:///%s", pipe_basic);
        check_sax_url(r, &h, url, L"item", L"aoe3", "file:///drive|pipe");

        /* #fragment and ?query stripping */
        swprintf(url, MAX_PATH + 64, L"file:///%s#section1", fwd_basic);
        check_sax_url(r, &h, url, L"item", L"aoe3", "file:///drive#frag");
        swprintf(url, MAX_PATH + 64, L"file:///%s?ver=2#top", fwd_basic);
        check_sax_url(r, &h, url, L"item", L"aoe3", "file:///drive?query#frag");

        /* Plain DOS path */
        check_sax_url(r, &h, p_basic, L"item", L"aoe3", "plain DOS path");

        /* %20 space decoding */
        swprintf(url, MAX_PATH + 64, L"file:///%s/my%%20profile.xml", fwd_dir);
        check_sax_url(r, &h, url, L"item", L"space-ok", "file:/// %20 space");

        /* UTF-8 multibyte %C3%A9 decoding */
        swprintf(url, MAX_PATH + 64, L"file:///%s/caf%%C3%%A9%%20file.xml", fwd_dir);
        check_sax_url(r, &h, url, L"item", L"cafe-ok", "file:/// UTF-8 %C3%A9");

        /* Raw fallback when filename on disk literally contains %20 */
        swprintf(url, MAX_PATH + 64, L"file:///%s/lit%%20name.xml", fwd_dir);
        check_sax_url(r, &h, url, L"item", L"lit-pct-ok", "file:/// raw literal %20 fallback");

        /* Relative file:foo.xml */
        {
            WCHAR prev_cwd[MAX_PATH];
            GetCurrentDirectoryW(MAX_PATH, prev_cwd);
            SetCurrentDirectoryW(dir);
            check_sax_url(r, &h, L"file:rel_sub.xml", L"item", L"aoe3", "file:relative");
            SetCurrentDirectoryW(prev_cwd);
        }

        /* FILE_SHARE_READ | FILE_SHARE_WRITE: file held open for writing by another handle */
        {
            HANDLE hw = CreateFileW(p_basic, GENERIC_READ | GENERIC_WRITE,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hw != INVALID_HANDLE_VALUE, "open p_basic for shared write");
            if (hw != INVALID_HANDLE_VALUE) {
                swprintf(url, MAX_PATH + 64, L"file:\\\\%s", p_basic);
                check_sax_url(r, &h, url, L"item", L"aoe3", "shared-write open file");
                CloseHandle(hw);
            }
        }

        /* XML declaration encoding handling: Windows-1252 and UTF-16 LE BOM */
        {
            static const WCHAR kExpectAe[] = { 0x00E4, 0 };
            swprintf(url, MAX_PATH + 64, L"file:\\\\%s", p_w1252);
            check_sax_url(r, &h, url, L"r", kExpectAe, "parseURL Windows-1252");
            check_sax_prop(r, L"xmldecl-encoding", ci ? L"Windows-1252" : NULL, "parseURL w1252 enc");
            CHECK(!wcscmp(in_elem_enc, L"Windows-1252"), "reader %d: Windows-1252 in startElement", ci);

            swprintf(url, MAX_PATH + 64, L"file:\\\\%s", p_u16le);
            check_sax_url(r, &h, url, L"r", L"u16ok", "parseURL UTF-16 LE BOM");
            check_sax_prop(r, L"xmldecl-encoding", ci ? L"utf-16" : NULL, "parseURL u16le enc");
            CHECK(!wcscmp(in_elem_enc, L"utf-16"), "reader %d: utf-16 in startElement", ci);
            check_sax_prop(r, L"xmldecl-version", ci ? L"1.0" : NULL, "parseURL u16le version");
        }

        /* Error cases: NULL, empty, missing file, non-file URI schemes */
        CHECK(r->lpVtbl->parseURL(r, NULL) == E_INVALIDARG, "parseURL(NULL) != E_INVALIDARG");
        CHECK(r->lpVtbl->parseURL(r, L"") == E_INVALIDARG, "parseURL(empty) != E_INVALIDARG");
        swprintf(url, MAX_PATH + 64, L"file:\\\\%s\\no_such_file.xml", dir);
        CHECK(FAILED(r->lpVtbl->parseURL(r, url)), "parseURL(missing) succeeded");
        CHECK(FAILED(r->lpVtbl->parseURL(r, L"http://127.0.0.1:1/x.xml")), "parseURL(http) succeeded");
        CHECK(FAILED(r->lpVtbl->parseURL(r, L"HTTPS://127.0.0.1:1/x.xml")), "parseURL(HTTPS) succeeded");
        CHECK(FAILED(r->lpVtbl->parseURL(r, L"ftp://127.0.0.1/x.xml")), "parseURL(ftp) succeeded");
        CHECK(FAILED(r->lpVtbl->parseURL(r, L"mailto:test@example.com")), "parseURL(mailto) succeeded");
        CHECK(FAILED(r->lpVtbl->parseURL(r, L"res://foo.dll/1")), "parseURL(res) succeeded");

        /* ---- 2. IVBSAXXMLReader::parseURL (BSTR delegation) ---- */
        if (ci == 0) {
            IVBSAXXMLReader_t *vbr = NULL;
            hr = r->lpVtbl->QueryInterface(r, &kIID_IVBSAXXMLReader, (void **)&vbr);
            CHECK(hr == S_OK && vbr != NULL, "QI IVBSAXXMLReader hr=0x%08lx", (unsigned long)hr);
            if (vbr) {
                CHECK(vbr->lpVtbl->parseURL(vbr, NULL) == E_INVALIDARG, "VB parseURL(NULL)");

                swprintf(url, MAX_PATH + 64, L"file:\\\\%s", p_basic);
                BSTR b = SysAllocString(url);
                reset_handler(&h);
                CHECK(vbr->lpVtbl->parseURL(vbr, b) == S_OK && wcscmp(h.chars, L"aoe3") == 0,
                      "VB parseURL(file:\\\\drive)");
                SysFreeString(b);

                swprintf(url, MAX_PATH + 64, L"file://localhost/%s/my%%20profile.xml#frag", fwd_dir);
                b = SysAllocString(url);
                reset_handler(&h);
                CHECK(vbr->lpVtbl->parseURL(vbr, b) == S_OK && wcscmp(h.chars, L"space-ok") == 0,
                      "VB parseURL(file://localhost %%20 #frag)");
                SysFreeString(b);

                b = SysAllocString(L"http://127.0.0.1:1/x.xml");
                CHECK(FAILED(vbr->lpVtbl->parseURL(vbr, b)), "VB parseURL(http) succeeded");
                SysFreeString(b);

                vbr->lpVtbl->Release(vbr);
            }
        }

        r->lpVtbl->putContentHandler(r, NULL);
        in_elem_reader = NULL;
        r->lpVtbl->Release(r);
    }

    /* ---- 3. IXMLDOMDocument2::load (msxml.cpp: both 3.0 and 6.0) ---- */
    {
        const GUID *dom_clsids[2] = { &kCLSID_DOMDocument30, &kCLSID_DOMDocument60 };
        for (int di = 0; di < 2; di++) {
            IXMLDOMDocument2 *doc = NULL;
            hr = CoCreateInstance(dom_clsids[di], NULL, CLSCTX_INPROC_SERVER, &kIID_IXMLDOMDocument2, (void **)&doc);
            CHECK(hr == S_OK && doc != NULL, "CoCreateInstance DOMDocument[%d] hr=0x%08lx", di, (unsigned long)hr);
            if (!doc) continue;
            WCHAR url[MAX_PATH + 64];
            swprintf(url, MAX_PATH + 64, L"file:\\\\%s", p_basic);
            check_dom_load(doc, url, L"aoe3", "DOM file:\\\\drive");

            swprintf(url, MAX_PATH + 64, L"file://localhost/%s", fwd_basic);
            check_dom_load(doc, url, L"aoe3", "DOM file://localhost/drive");

            swprintf(url, MAX_PATH + 64, L"file:///%s", pipe_basic);
            check_dom_load(doc, url, L"aoe3", "DOM file:///C|/");

            swprintf(url, MAX_PATH + 64, L"file:///%s?q=1#frag", fwd_basic);
            check_dom_load(doc, url, L"aoe3", "DOM file:/// ?query #frag");

            swprintf(url, MAX_PATH + 64, L"file:///%s/caf%%C3%%A9%%20file.xml", fwd_dir);
            check_dom_load(doc, url, L"cafe-ok", "DOM file:/// UTF-8 %C3%A9");

            swprintf(url, MAX_PATH + 64, L"file:///%s/lit%%20name.xml", fwd_dir);
            check_dom_load(doc, url, L"lit-pct-ok", "DOM file:/// raw literal %20");

            /* Non-file URI schemes must fail */
            const WCHAR *bad_urls[] = { L"HTTP://127.0.0.1:1/x.xml", L"ftp://127.0.0.1/x.xml", L"mailto:a@b" };
            for (int i = 0; i < 3; i++) {
                VARIANT v;
                VariantInit(&v);
                v.vt = VT_BSTR;
                v.bstrVal = SysAllocString(bad_urls[i]);
                VARIANT_BOOL ok = VARIANT_TRUE;
                HRESULT lhr = IXMLDOMDocument2_load(doc, v, &ok);
                CHECK(lhr != S_OK && ok == VARIANT_FALSE, "DOM::load(%d) unexpectedly succeeded", i);
                VariantClear(&v);
            }
            IXMLDOMDocument2_Release(doc);
        }
    }

    /* ---- 4. IXMLDocument::put_URL (p123_com_classes.cpp sibling) ---- */
    {
        IXMLDocument_t *xdoc = NULL;
        hr = CoCreateInstance(&kCLSID_XMLDocument, NULL, CLSCTX_INPROC_SERVER, &kIID_IXMLDocument, (void **)&xdoc);
        CHECK(hr == S_OK && xdoc != NULL, "CoCreateInstance XMLDocument hr=0x%08lx", (unsigned long)hr);
        if (xdoc) {
            WCHAR url[MAX_PATH + 64];
            swprintf(url, MAX_PATH + 64, L"file:\\\\%s", p_basic);
            BSTR b = SysAllocString(url);
            CHECK(xdoc->lpVtbl->put_URL(xdoc, b) == S_OK, "IXMLDocument::put_URL(file:\\\\)");
            SysFreeString(b);

            swprintf(url, MAX_PATH + 64, L"file://localhost/%s/my%%20profile.xml#f", fwd_dir);
            b = SysAllocString(url);
            CHECK(xdoc->lpVtbl->put_URL(xdoc, b) == S_OK, "IXMLDocument::put_URL(localhost %%20 #f)");
            SysFreeString(b);

            b = SysAllocString(L"ftp://127.0.0.1/x.xml");
            CHECK(FAILED(xdoc->lpVtbl->put_URL(xdoc, b)), "IXMLDocument::put_URL(ftp) succeeded");
            SysFreeString(b);

            xdoc->lpVtbl->Release(xdoc);
        }
    }

    /* ---- 5. CLSID_FileProtocol::Start (p2_web_mshtml_classes.cpp sibling) ---- */
    {
        const WCHAR *fp_urls[3];
        WCHAR u0[MAX_PATH + 64], u1[MAX_PATH + 64], u2[MAX_PATH + 64];
        swprintf(u0, MAX_PATH + 64, L"file:\\\\%s", p_basic);
        swprintf(u1, MAX_PATH + 64, L"file://localhost/%s/my%%20profile.xml#frag", fwd_dir);
        swprintf(u2, MAX_PATH + 64, L"file:/%s/caf%%C3%%A9%%20file.xml?q=1", fwd_dir);
        fp_urls[0] = u0; fp_urls[1] = u1; fp_urls[2] = u2;
        for (int i = 0; i < 3; i++) {
            IInternetProtocol_t *proto = NULL;
            hr = CoCreateInstance(&kCLSID_FileProtocol, NULL, CLSCTX_INPROC_SERVER, &kIID_IInternetProtocol, (void **)&proto);
            CHECK(hr == S_OK && proto != NULL, "CoCreateInstance FileProtocol[%d] hr=0x%08lx", i, (unsigned long)hr);
            if (!proto) continue;
            hr = proto->lpVtbl->Start(proto, fp_urls[i], NULL, NULL, 0, 0);
            CHECK(hr == S_OK, "FileProtocol::Start[%d] hr=0x%08lx", i, (unsigned long)hr);
            char buf[128] = {0};
            ULONG got = 0;
            HRESULT rhr = proto->lpVtbl->Read(proto, buf, sizeof(buf) - 1, &got);
            CHECK((rhr == S_OK || rhr == S_FALSE) && got > 0 && strstr(buf, "<profile>") != NULL,
                  "FileProtocol::Read[%d] hr=0x%08lx got=%lu", i, (unsigned long)rhr, (unsigned long)got);
            proto->lpVtbl->Terminate(proto, 0);
            proto->lpVtbl->Release(proto);
        }
    }

    DeleteFileW(p_basic);
    DeleteFileW(p_space);
    DeleteFileW(p_utf8);
    DeleteFileW(p_litpct);
    DeleteFileW(p_w1252);
    DeleteFileW(p_u16le);
    DeleteFileW(p_rel);
    RemoveDirectoryW(dir);

    CoUninitialize();

    if (g_fails == 0) {
        printf("WAVE_1245 OK\n");
        return 0;
    }
    printf("WAVE_1245 FAILED (%d failures)\n", g_fails);
    return 1;
}
