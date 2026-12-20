/* msxml6 DOM through the SDK's C interfaces (vtable order is checked by every call). */
#define COBJMACROS
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <initguid.h>
#include <objsafe.h>
#include <ocidl.h>
#include <docobj.h>
#include <perhist.h>
#include <mshtml.h>
#include <msxml6.h>
#include "strict_stream.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
static int beq(BSTR b, const WCHAR *w) { int r = b && !wcscmp(b, w); if (!r) printf("  got '%ls', want '%ls'\n", b ? b : L"(null)", w); return r; }

/* ---- helpers for the per-area tests below ---- */
static const GUID clsid_doc30 = { 0xf5078f32, 0xc551, 0x11d3, { 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21 } };   /* Msxml2.DOMDocument.3.0 */
static const GUID clsid_ft30 = { 0xf5078f33, 0xc551, 0x11d3, { 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21 } };    /* FreeThreadedDOMDocument.3.0 */
static IXMLDOMDocument2 *new_doc(const GUID *clsid)
{
    IXMLDOMDocument2 *d = NULL;
    CHECK(CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&d) == S_OK && d);
    if (d) IXMLDOMDocument2_put_async(d, VARIANT_FALSE);
    return d;
}
static HRESULT load_str(IXMLDOMDocument2 *d, const WCHAR *xml)
{
    BSTR b = SysAllocString(xml); VARIANT_BOOL ok = VARIANT_TRUE;
    HRESULT hr = IXMLDOMDocument2_loadXML(d, b, &ok);
    SysFreeString(b);
    if ((hr == S_OK) != (ok == VARIANT_TRUE)) { printf("  loadXML hr %lx but ok %d\n", hr, ok); fails++; }
    return hr;
}
static LONG parse_code(IXMLDOMDocument2 *d, BSTR *reason)
{
    IXMLDOMParseError *pe = NULL; LONG c = 0;
    if (IXMLDOMDocument2_get_parseError(d, &pe) != S_OK || !pe) return -1;
    IXMLDOMParseError_get_errorCode(pe, &c);
    if (reason) IXMLDOMParseError_get_reason(pe, reason);
    IXMLDOMParseError_Release(pe);
    return c;
}
static HRESULT set_prop(IXMLDOMDocument2 *d, const WCHAR *name, VARIANT v)
{
    BSTR n = SysAllocString(name);
    HRESULT hr = IXMLDOMDocument2_setProperty(d, n, v);
    SysFreeString(n);
    return hr;
}
static HRESULT get_prop(IXMLDOMDocument2 *d, const WCHAR *name, VARIANT *v)
{
    BSTR n = SysAllocString(name);
    VariantInit(v);
    HRESULT hr = IXMLDOMDocument2_getProperty(d, n, v);
    SysFreeString(n);
    return hr;
}
static VARIANT vbool(BOOL b) { VARIANT v; VariantInit(&v); v.vt = VT_BOOL; v.boolVal = b ? VARIANT_TRUE : VARIANT_FALSE; return v; }
static VARIANT vi4(LONG l) { VARIANT v; VariantInit(&v); v.vt = VT_I4; v.lVal = l; return v; }
static WCHAR *nested(int depth)   /* <a><a>...</a></a> */
{
    WCHAR *s = malloc((depth * 7 + 1) * sizeof(WCHAR)), *p = s;
    for (int i = 0; i < depth; i++) { wcscpy(p, L"<a>"); p += 3; }
    for (int i = 0; i < depth; i++) { wcscpy(p, L"</a>"); p += 4; }
    *p = 0;
    return s;
}

static void write_file(const char *path, const char *text)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); DWORD w;
    WriteFile(h, text, (DWORD)strlen(text), &w, NULL); CloseHandle(h);
}
/* the current directory when it is on Z: (the host's root), and its host path: a file there can be named
 * as file:///host/path, which only a load that bypasses Titania's drive mapping (libxml2's own) reads */
static int host_cwd(char *win, char *host)
{
    GetCurrentDirectoryA(MAX_PATH, win);
    if ((win[0] != 'Z' && win[0] != 'z') || win[1] != ':' || win[2] != '\\') { printf("  (cwd %s is not on Z:: host-path checks skipped)\n", win); return 0; }
    strcpy(host, win + 2);
    for (char *c = host; *c; c++) if (*c == '\\') *c = '/';
    return 1;
}

/* second-level properties: per-version defaults, round trips, unknown names, and their effect on parsing */
static void test_properties(void)
{
    IXMLDOMDocument2 *d3 = new_doc(&clsid_doc30), *d6 = new_doc(&CLSID_DOMDocument60);
    VARIANT v;
    if (!d3 || !d6) return;
    /* defaults (MSDN second-level DOM properties) */
    CHECK(get_prop(d3, L"ProhibitDTD", &v) == S_OK && v.vt == VT_BOOL && v.boolVal == VARIANT_FALSE);
    CHECK(get_prop(d6, L"ProhibitDTD", &v) == S_OK && v.vt == VT_BOOL && v.boolVal == VARIANT_TRUE);
    CHECK(get_prop(d3, L"AllowDocumentFunction", &v) == S_OK && v.vt == VT_BOOL && v.boolVal == VARIANT_TRUE);
    CHECK(get_prop(d6, L"AllowDocumentFunction", &v) == S_OK && v.vt == VT_BOOL && v.boolVal == VARIANT_FALSE);
    CHECK(get_prop(d6, L"AllowXsltScript", &v) == S_OK && v.vt == VT_BOOL && v.boolVal == VARIANT_FALSE);
    CHECK(get_prop(d3, L"MaxElementDepth", &v) == S_OK && v.vt == VT_I4 && v.lVal == 5000);
    CHECK(get_prop(d6, L"MaxElementDepth", &v) == S_OK && v.vt == VT_I4 && v.lVal == 256);
    CHECK(get_prop(d6, L"NormalizeAttributeValues", &v) == S_OK && v.vt == VT_BOOL && v.boolVal == VARIANT_FALSE);
    CHECK(get_prop(d6, L"maxelementdepth", &v) == E_FAIL);   /* Win11 10.0.26100: MaxElementDepth is case-sensitive */
    /* 4.0+ only */
    CHECK(get_prop(d3, L"ValidateOnParse", &v) == E_FAIL && v.vt == VT_EMPTY);
    CHECK(set_prop(d3, L"ValidateOnParse", vbool(FALSE)) == E_FAIL);
    CHECK(get_prop(d6, L"ValidateOnParse", &v) == S_OK && v.vt == VT_BOOL);
    /* unknown names, NULL out */
    CHECK(get_prop(d6, L"NoSuchProperty", &v) == E_FAIL && v.vt == VT_EMPTY);
    CHECK(set_prop(d6, L"NoSuchProperty", vbool(TRUE)) == E_FAIL);
    BSTR n = SysAllocString(L"ProhibitDTD");
    CHECK(IXMLDOMDocument2_getProperty(d6, n, NULL) == E_INVALIDARG);
    SysFreeString(n);
    /* round trips; values convert through VariantChangeType */
    CHECK(set_prop(d6, L"MaxElementDepth", vi4(32)) == S_OK);
    CHECK(get_prop(d6, L"MaxElementDepth", &v) == S_OK && v.vt == VT_I4 && v.lVal == 32);
    CHECK(set_prop(d6, L"MaxElementDepth", vi4(-1)) == E_INVALIDARG);
    CHECK(get_prop(d6, L"MaxElementDepth", &v) == S_OK && v.lVal == 32);   /* unchanged */
    CHECK(set_prop(d6, L"AllowDocumentFunction", vi4(1)) == S_OK);
    CHECK(get_prop(d6, L"AllowDocumentFunction", &v) == S_OK && v.vt == VT_BOOL && v.boolVal == VARIANT_TRUE);
    /* SelectionNamespaces: malformed values are rejected and leave the old value */
    VARIANT ns; VariantInit(&ns); ns.vt = VT_BSTR;
    ns.bstrVal = SysAllocString(L"xmlns:a='urn:a'  xmlns:b=\"urn:b\"");
    CHECK(set_prop(d6, L"SelectionNamespaces", ns) == S_OK); VariantClear(&ns);
    ns.vt = VT_BSTR; ns.bstrVal = SysAllocString(L"xmlns:c=urn:c");
    CHECK(set_prop(d6, L"SelectionNamespaces", ns) == E_FAIL); VariantClear(&ns);
    ns.vt = VT_BSTR; ns.bstrVal = SysAllocString(L"foo:c='urn:c'");
    CHECK(set_prop(d6, L"SelectionNamespaces", ns) == E_FAIL); VariantClear(&ns);
    CHECK(get_prop(d6, L"SelectionNamespaces", &v) == S_OK && v.vt == VT_BSTR && beq(v.bstrVal, L"xmlns:a='urn:a'  xmlns:b=\"urn:b\"")); VariantClear(&v);
    CHECK(set_prop(d6, L"SelectionLanguage", vi4(1)) == E_FAIL);   /* "1" is no language */

    /* ProhibitDTD: 6.0 refuses a DOCTYPE (also an entity bomb), 3.0 takes it */
    static const WCHAR dtd[] = L"<!DOCTYPE r [<!ELEMENT r (#PCDATA)><!ENTITY e \"x\">]><r>&e;</r>";
    BSTR why = NULL;
    CHECK(load_str(d6, dtd) == S_FALSE);
    CHECK(parse_code(d6, &why) != 0 && why && wcsstr(why, L"DTD is prohibited")); SysFreeString(why);
    CHECK(set_prop(d6, L"ProhibitDTD", vbool(FALSE)) == S_OK && load_str(d6, dtd) == S_OK);
    CHECK(load_str(d3, dtd) == S_OK);
    CHECK(set_prop(d6, L"ProhibitDTD", vbool(TRUE)) == S_OK);

    /* MaxElementDepth: 6.0 allows 256 levels by default; 3.0 has no limit (libxml2's own 256-level
     * default used to reject deeper 3.0 documents - bug) */
    CHECK(set_prop(d6, L"MaxElementDepth", vi4(256)) == S_OK);
    WCHAR *x256 = nested(256), *x257 = nested(257), *x1500 = nested(1500);
    CHECK(load_str(d6, x256) == S_OK);
    CHECK(load_str(d6, x257) == S_FALSE && parse_code(d6, NULL) != 0);
    CHECK(load_str(d3, x1500) == S_OK);
    {   /* deep trees through the recursive paths: xml, deep clone, XPath, import */
        BSTR t = NULL; IXMLDOMNode *cl = NULL; IXMLDOMNodeList *nl = NULL; LONG cnt = 0;
        BSTR q = SysAllocString(L"//a");
        CHECK(IXMLDOMDocument2_get_xml(d3, &t) == S_OK && SysStringLen(t) >= 1500 * 7 - 4); SysFreeString(t);
        CHECK(IXMLDOMDocument2_cloneNode(d3, VARIANT_TRUE, &cl) == S_OK && cl); if (cl) IXMLDOMNode_Release(cl);
        CHECK(IXMLDOMDocument2_selectNodes(d3, q, &nl) == S_OK && IXMLDOMNodeList_get_length(nl, &cnt) == S_OK && cnt == 1500);
        if (nl) IXMLDOMNodeList_Release(nl);
        SysFreeString(q);
    }
    /* malformed input: every truncation and byte flips of a document fail cleanly or load */
    {
        static const WCHAR src[] = L"<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY e \"v\">]><r a=\"1\" b='&amp;'><!--c--><![CDATA[x<y]]><?pi d?><s>&e;&#x41;</s></r>";
        WCHAR buf[sizeof src / sizeof *src];
        int len = (int)wcslen(src), bad = 0;
        unsigned seed = 1;
        for (int i = 0; i < len; i++) { memcpy(buf, src, i * sizeof(WCHAR)); buf[i] = 0; HRESULT h = load_str(d3, buf); bad += h != S_OK && h != S_FALSE; }
        for (int i = 0; i < 3000; i++) {
            memcpy(buf, src, sizeof src);
            for (int k = 0; k < 3; k++) { seed = seed * 1103515245 + 12345; buf[(seed >> 8) % len] = (WCHAR)"<>&;\"'=/!?[]x \x01"[(seed >> 20) % 16]; }
            HRESULT h = load_str(d3, buf); bad += h != S_OK && h != S_FALSE;
        }
        CHECK(bad == 0);
    }
    CHECK(set_prop(d6, L"MaxElementDepth", vi4(0)) == S_OK && load_str(d6, x1500) == S_OK);
    CHECK(set_prop(d6, L"MaxElementDepth", vi4(2)) == S_OK && load_str(d6, L"<a><b/></a>") == S_OK && load_str(d6, L"<a><b><c/></b></a>") == S_FALSE);
    free(x256); free(x257); free(x1500);

    /* billion laughs: 3.0 takes DTDs, so entity expansion must stay bounded (libxml2's amplification
     * limit rejects the document) */
    static const WCHAR lol[] = L"<!DOCTYPE l [<!ENTITY a \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\">"
        L"<!ENTITY b \"&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;\"><!ENTITY c \"&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;\">"
        L"<!ENTITY d \"&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;\"><!ENTITY e \"&d;&d;&d;&d;&d;&d;&d;&d;&d;&d;\">"
        L"<!ENTITY f \"&e;&e;&e;&e;&e;&e;&e;&e;&e;&e;\"><!ENTITY g \"&f;&f;&f;&f;&f;&f;&f;&f;&f;&f;\">"
        L"<!ENTITY h \"&g;&g;&g;&g;&g;&g;&g;&g;&g;&g;\"><!ENTITY i \"&h;&h;&h;&h;&h;&h;&h;&h;&h;&h;\">]><l>&i;</l>";
    CHECK(IXMLDOMDocument2_put_validateOnParse(d3, VARIANT_FALSE) == S_OK);
    HRESULT hr = load_str(d3, lol);
    if (hr == S_OK) {   /* if it loads, reading the text must not expand 4e9 characters */
        BSTR t = NULL;
        IXMLDOMDocument2_get_text(d3, &t);
        CHECK(SysStringLen(t) < 100000000);
        SysFreeString(t);
    } else CHECK(hr == S_FALSE && parse_code(d3, NULL) != 0);
    IXMLDOMDocument2_Release(d3); IXMLDOMDocument2_Release(d6);
}

/* validate/validateNode and validateOnParse against a DTD */
static void test_validate(void)
{
    IXMLDOMDocument2 *d = new_doc(&clsid_doc30);
    IXMLDOMParseError *pe = NULL; LONG code = -1;
    if (!d) return;
    /* empty document: not well-formed */
    CHECK(IXMLDOMDocument2_validate(d, NULL) == S_FALSE);
    CHECK(IXMLDOMDocument2_validate(d, &pe) == S_FALSE && pe && IXMLDOMParseError_get_errorCode(pe, &code) == S_OK && code == (LONG)0xC00CE223);
    if (pe) IXMLDOMParseError_Release(pe); pe = NULL;
    /* no DTD */
    CHECK(load_str(d, L"<a/>") == S_OK);
    CHECK(IXMLDOMDocument2_validate(d, &pe) == S_FALSE && pe && IXMLDOMParseError_get_errorCode(pe, &code) == S_OK && code == (LONG)0xC00CE224);
    if (pe) IXMLDOMParseError_Release(pe); pe = NULL;
    /* valid */
    static const WCHAR good[] = L"<!DOCTYPE a [<!ELEMENT a (b)*><!ELEMENT b EMPTY><!ATTLIST b id CDATA #REQUIRED>]><a><b id=\"1\"/></a>";
    static const WCHAR undeclared[] = L"<!DOCTYPE a [<!ELEMENT a (b)*><!ELEMENT b EMPTY>]><a><c/></a>";
    static const WCHAR noattr[] = L"<!DOCTYPE a [<!ELEMENT a (b)*><!ELEMENT b EMPTY><!ATTLIST b id CDATA #REQUIRED>]><a><b/></a>";
    CHECK(load_str(d, good) == S_OK);
    CHECK(IXMLDOMDocument2_validate(d, &pe) == S_OK && pe && IXMLDOMParseError_get_errorCode(pe, &code) == S_FALSE && code == 0);
    if (pe) IXMLDOMParseError_Release(pe); pe = NULL;
    /* validateOnParse (default on): an invalid document does not load */
    CHECK(load_str(d, undeclared) == S_FALSE && parse_code(d, NULL) == (LONG)0xC00CE00D);
    CHECK(load_str(d, noattr) == S_FALSE && parse_code(d, NULL) == (LONG)0xC00CE020);
    /* a DOCTYPE naming only an external DTD that cannot be read (a web URL) does not stop the load */
    CHECK(load_str(d, L"<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\"><html><body/></html>") == S_OK);
    /* with it off the document loads and validate() reports the problem */
    CHECK(IXMLDOMDocument2_put_validateOnParse(d, VARIANT_FALSE) == S_OK);
    CHECK(load_str(d, undeclared) == S_OK);
    CHECK(IXMLDOMDocument2_validate(d, &pe) == S_FALSE && pe && IXMLDOMParseError_get_errorCode(pe, &code) == S_OK && code == (LONG)0xC00CE00D);
    if (pe) IXMLDOMParseError_Release(pe); pe = NULL;
    {   /* validation reads no external DTD while ResolveExternals is off (bug: xmlValidateDocument loaded it,
         * through libxml2's own loader, from the host path) */
        char win[MAX_PATH], host[MAX_PATH], path[MAX_PATH + 32]; WCHAR xml[MAX_PATH + 128];
        if (host_cwd(win, host)) {
            snprintf(path, sizeof path, "%s\\msx_ext.dtd", win);
            write_file(path, "<!ELEMENT a EMPTY><!ATTLIST a req CDATA #REQUIRED>");
            IXMLDOMDocument2 *d6 = new_doc(&CLSID_DOMDocument60);
            CHECK(set_prop(d6, L"ProhibitDTD", vbool(FALSE)) == S_OK);
            swprintf(xml, MAX_PATH + 128, L"<!DOCTYPE a SYSTEM \"file://%hs/msx_ext.dtd\"><a/>", host);
            CHECK(load_str(d6, xml) == S_OK);
            /* nothing declared without the DTD: "a" is undeclared, not missing the attribute the file requires */
            CHECK(IXMLDOMDocument2_validate(d6, &pe) == S_FALSE && pe && IXMLDOMParseError_get_errorCode(pe, &code) == S_OK && code == (LONG)0xC00CE00D);
            if (pe) IXMLDOMParseError_Release(pe); pe = NULL;
            /* ResolveExternals on: the DTD is read through the drive mapping and applies */
            CHECK(IXMLDOMDocument2_put_resolveExternals(d6, VARIANT_TRUE) == S_OK);
            swprintf(xml, MAX_PATH + 128, L"<!DOCTYPE a SYSTEM \"file:///Z:%hs/msx_ext.dtd\"><a/>", host);
            CHECK(load_str(d6, xml) == S_FALSE && parse_code(d6, NULL) == (LONG)0xC00CE020);
            IXMLDOMDocument2_Release(d6);
            DeleteFileA(path);
        }
    }
    /* Win11 26100 (sweep101 xml_mut3): DOMDocument30 rejects IID_IXMLDOMDocument3; DOMDocument60 supports it */
    IXMLDOMDocument3 *d3 = NULL;
    CHECK(IXMLDOMDocument2_QueryInterface(d, &IID_IXMLDOMDocument3, (void **)&d3) == E_NOINTERFACE && d3 == NULL);
    IXMLDOMDocument2 *d6v = new_doc(&CLSID_DOMDocument60);
    CHECK(IXMLDOMDocument2_QueryInterface(d6v, &IID_IXMLDOMDocument3, (void **)&d3) == S_OK && d3 != NULL);
    /* validateNode: NULL node, a node of another document (Win11 10.0.26100 returns E_INVALIDARG for NULL node/out) */
    CHECK(IXMLDOMDocument3_validateNode(d3, NULL, &pe) == E_INVALIDARG);
    if (pe) IXMLDOMParseError_Release(pe); pe = NULL;
    IXMLDOMDocument2 *other = new_doc(&clsid_doc30);
    IXMLDOMElement *oe = NULL;
    CHECK(load_str(other, L"<z/>") == S_OK && IXMLDOMDocument2_get_documentElement(other, &oe) == S_OK);
    CHECK(IXMLDOMDocument3_validateNode(d3, (IXMLDOMNode *)oe, NULL) == E_INVALIDARG);
    CHECK(IXMLDOMDocument3_validateNode(d3, (IXMLDOMNode *)oe, &pe) == E_FAIL);
    if (pe) IXMLDOMParseError_Release(pe); pe = NULL;
    IXMLDOMElement_Release(oe); IXMLDOMDocument2_Release(other); IXMLDOMDocument3_Release(d3);
    IXMLDOMDocument2_Release(d6v);
    IXMLDOMDocument2_Release(d);
}

/* load(): URL forms, escapes, bad VARIANTs, encodings and error codes */
static void test_load_paths(void)
{
    IXMLDOMDocument2 *d = new_doc(&clsid_doc30);
    char tmp[MAX_PATH], path[MAX_PATH], url[MAX_PATH + 16];
    WCHAR w[MAX_PATH + 16];
    VARIANT v; VARIANT_BOOL ok;
    if (!d) return;
    GetTempPathA(MAX_PATH, tmp);
    snprintf(path, sizeof path, "%smsxml load test.xml", tmp);
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    static const char body[] = "<?xml version=\"1.0\" encoding=\"Windows-1252\"?><r>\xe4</r>";
    DWORD wr; WriteFile(h, body, sizeof body - 1, &wr, NULL); CloseHandle(h);
    const char *forms[] = { "%s", "file://%s", "file:///%s", "file:/%s", "FILE:%s" };
    for (int i = 0; i < 5; i++) {
        snprintf(url, sizeof url, forms[i], path);
        for (int pass = 0; pass < 2; pass++) {   /* backslashes, then forward slashes */
            if (pass) for (char *c = url; *c; c++) if (*c == '\\') *c = '/';
            MultiByteToWideChar(CP_ACP, 0, url, -1, w, MAX_PATH + 16);
            VariantInit(&v); v.vt = VT_BSTR; v.bstrVal = SysAllocString(w); ok = VARIANT_FALSE;
            HRESULT hr = IXMLDOMDocument2_load(d, v, &ok);
            if (hr != S_OK || ok != VARIANT_TRUE) { printf("  load(%s) = %lx\n", url, hr); fails++; }
            BSTR t = NULL;   /* the Windows-1252 byte arrives as U+00E4 */
            CHECK(IXMLDOMDocument2_get_text(d, &t) == S_OK && t && t[0] == 0xe4 && !t[1]); SysFreeString(t);
            VariantClear(&v);
        }
    }
    /* %20 escapes stand for the space in the name */
    snprintf(url, sizeof url, "%smsxml%%20load%%20test.xml", tmp);
    MultiByteToWideChar(CP_ACP, 0, url, -1, w, MAX_PATH + 16);
    VariantInit(&v); v.vt = VT_BSTR; v.bstrVal = SysAllocString(w);
    CHECK(IXMLDOMDocument2_load(d, v, &ok) == S_OK && ok == VARIANT_TRUE);
    /* VT_BSTR|VT_BYREF, and a NULL reference (crashed - bug) */
    VARIANT r; VariantInit(&r); r.vt = VT_BSTR | VT_BYREF; r.pbstrVal = &v.bstrVal;
    CHECK(IXMLDOMDocument2_load(d, r, &ok) == S_OK && ok == VARIANT_TRUE);
    r.pbstrVal = NULL; ok = VARIANT_TRUE;
    CHECK(IXMLDOMDocument2_load(d, r, &ok) == E_INVALIDARG && ok == VARIANT_FALSE);
    VariantClear(&v);
    r.vt = VT_UNKNOWN; r.punkVal = NULL;
    CHECK(IXMLDOMDocument2_load(d, r, &ok) == E_INVALIDARG && ok == VARIANT_FALSE);
    /* a missing file; get_url is S_FALSE/NULL after a failed load */
    VariantInit(&v); v.vt = VT_BSTR; v.bstrVal = SysAllocString(L"C:\\no\\such\\file.xml");
    CHECK(IXMLDOMDocument2_load(d, v, &ok) == S_FALSE && ok == VARIANT_FALSE);
    BSTR u = (BSTR)1;
    CHECK(IXMLDOMDocument2_get_url(d, &u) == S_FALSE && u == NULL);
    VariantClear(&v);
    DeleteFileA(path);
    /* bytes: UTF-16 without a byte order mark is not taken; with one it is */
    static const WCHAR u16[] = L"\xfeff<r>x</r>";
    SAFEARRAY *sa = SafeArrayCreateVector(VT_UI1, 0, sizeof u16 - 2);
    memcpy(sa->pvData, u16, sizeof u16 - 2);
    VariantInit(&v); v.vt = VT_ARRAY | VT_UI1; v.parray = sa;
    CHECK(IXMLDOMDocument2_load(d, v, &ok) == S_OK && ok == VARIANT_TRUE);
    memcpy(sa->pvData, u16 + 1, sizeof u16 - 4); sa->rgsabound[0].cElements = sizeof u16 - 4;
    CHECK(IXMLDOMDocument2_load(d, v, &ok) == S_FALSE && ok == VARIANT_FALSE && parse_code(d, NULL) == (LONG)0xC00CE556);
    VariantClear(&v);
    /* error codes: text at the top level, no root, mismatched end tag, duplicate attribute */
    CHECK(load_str(d, L"no xml content here") == S_FALSE && parse_code(d, NULL) == (LONG)0xC00CE556);
    CHECK(load_str(d, L"") == S_FALSE && parse_code(d, NULL) == (LONG)0xC00CE558);
    CHECK(load_str(d, L"<a></b>") == S_FALSE && parse_code(d, NULL) == (LONG)0xC00CE56D);
    CHECK(load_str(d, L"<a x='1' x='2'/>") == S_FALSE && parse_code(d, NULL) == (LONG)0xC00CE554);
    {   /* getQualifiedItem/removeQualifiedItem: a NULL name is E_INVALIDARG and leaves *out (S_FALSE with NULL before - bug) */
        IXMLDOMElement *e = NULL; IXMLDOMNamedNodeMap *map = NULL; IXMLDOMNode *it = (IXMLDOMNode *)0xdeadbeef;
        BSTR id = SysAllocString(L"id");
        CHECK(load_str(d, L"<a id='1'/>") == S_OK && IXMLDOMDocument2_get_documentElement(d, &e) == S_OK && IXMLDOMElement_get_attributes(e, &map) == S_OK);
        CHECK(IXMLDOMNamedNodeMap_getQualifiedItem(map, NULL, NULL, &it) == E_INVALIDARG && it == (IXMLDOMNode *)0xdeadbeef);
        CHECK(IXMLDOMNamedNodeMap_getQualifiedItem(map, id, NULL, NULL) == E_INVALIDARG);
        CHECK(IXMLDOMNamedNodeMap_removeQualifiedItem(map, NULL, NULL, &it) == E_INVALIDARG && it == (IXMLDOMNode *)0xdeadbeef);
        CHECK(IXMLDOMNamedNodeMap_getQualifiedItem(map, id, NULL, &it) == S_OK && it); if (it && it != (IXMLDOMNode *)0xdeadbeef) IXMLDOMNode_Release(it);
        SysFreeString(id); IXMLDOMNamedNodeMap_Release(map); IXMLDOMElement_Release(e);
    }
    BSTR why = NULL;
    CHECK(load_str(d, L"<a>") == S_FALSE && parse_code(d, &why) != 0 && why && SysStringLen(why) > 2 && why[SysStringLen(why) - 1] == '\n');
    SysFreeString(why);
    IXMLDOMDocument2_Release(d);
}

/* external references resolve against the document's Windows location (bug: the raw path was libxml2's
 * base, so relative DTDs, xsl:import and document() were looked up in the process's host directory) and
 * follow the stylesheet document's switches (bug: imports were always read, with entities and DTDs on) */
static void test_relative_refs(void)
{
    char tmp[MAX_PATH], p[MAX_PATH + 64], fwd[MAX_PATH]; WCHAR w[MAX_PATH + 64], x[1024];
    VARIANT v; VARIANT_BOOL ok; BSTR s = NULL;
    GetTempPathA(MAX_PATH, tmp);
    CHECK(tmp[1] == ':' && tmp[2] == '\\');
    strcpy(fwd, tmp); for (char *c = fwd; *c; c++) if (*c == '\\') *c = '/';
#define TMPF(name) (snprintf(p, sizeof p, "%s%s", tmp, name), p)
    write_file(TMPF("msx_rel.dtd"), "<!ELEMENT a EMPTY><!ATTLIST a req CDATA #REQUIRED>");
    write_file(TMPF("msx_rel.xml"), "<!DOCTYPE a SYSTEM \"msx_rel.dtd\"><a/>");
    write_file(TMPF("msx_side2.xml"), "<s>side</s>");
    write_file(TMPF("msx_imp.xsl"), "<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:output method=\"text\"/>"
        "<xsl:template match=\"/\">imported[<xsl:value-of select=\"document('msx_side2.xml')/s\"/>]</xsl:template></xsl:stylesheet>");
    write_file(TMPF("msx_main.xsl"), "<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:import href=\"msx_imp.xsl\"/></xsl:stylesheet>");
    write_file(TMPF("msx_impdtd.xsl"), "<!DOCTYPE xsl:stylesheet [<!ENTITY e \"ent\">]><xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\">"
        "<xsl:output method=\"text\"/><xsl:template match=\"/\">&e;</xsl:template></xsl:stylesheet>");
    IXMLDOMDocument2 *d3 = new_doc(&clsid_doc30), *d6 = new_doc(&CLSID_DOMDocument60), *in = new_doc(&CLSID_DOMDocument60);
    if (!d3 || !d6 || !in) return;
    CHECK(load_str(in, L"<r/>") == S_OK);
    /* the DTD next to C:\...\msx_rel.xml is found: the document is invalid against it */
    MultiByteToWideChar(CP_ACP, 0, TMPF("msx_rel.xml"), -1, w, MAX_PATH + 64);
    VariantInit(&v); v.vt = VT_BSTR; v.bstrVal = SysAllocString(w);
    CHECK(IXMLDOMDocument2_load(d3, v, &ok) == S_FALSE && parse_code(d3, NULL) == (LONG)0xC00CE020);
    VariantClear(&v);
    /* xsl:import and document() next to the stylesheet; 3.0 reads both */
    MultiByteToWideChar(CP_ACP, 0, TMPF("msx_main.xsl"), -1, w, MAX_PATH + 64);
    VariantInit(&v); v.vt = VT_BSTR; v.bstrVal = SysAllocString(w);
    CHECK(IXMLDOMDocument2_load(d3, v, &ok) == S_OK);
    HRESULT hr = IXMLDOMDocument2_transformNode(in, (IXMLDOMNode *)d3, &s);
    if (hr == E_NOTIMPL) { printf("  (no libxslt on this host: XSLT reference checks skipped)\n"); VariantClear(&v); goto done; }
    CHECK(hr == S_OK && beq(s, L"imported[side]")); SysFreeString(s); s = NULL;
    /* 6.0 resolves no import without ResolveExternals, document() only with AllowDocumentFunction */
    CHECK(IXMLDOMDocument2_load(d6, v, &ok) == S_OK);
    CHECK(IXMLDOMDocument2_transformNode(in, (IXMLDOMNode *)d6, &s) == E_FAIL); SysFreeString(s); s = NULL;
    CHECK(IXMLDOMDocument2_put_resolveExternals(d6, VARIANT_TRUE) == S_OK);
    hr = IXMLDOMDocument2_transformNode(in, (IXMLDOMNode *)d6, &s);   /* imported; document() is an error or empty */
    CHECK(hr == E_FAIL || (hr == S_OK && beq(s, L"imported[]"))); SysFreeString(s); s = NULL;
    CHECK(set_prop(d6, L"AllowDocumentFunction", vbool(TRUE)) == S_OK);
    CHECK(IXMLDOMDocument2_transformNode(in, (IXMLDOMNode *)d6, &s) == S_OK && beq(s, L"imported[side]")); SysFreeString(s); s = NULL;
    VariantClear(&v);
    /* an absolute file: URL is refused the same way */
    swprintf(x, 1024, L"<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:import href=\"file:///%hsmsx_impdtd.xsl\"/></xsl:stylesheet>", fwd);
    IXMLDOMDocument2 *t = new_doc(&CLSID_DOMDocument60);
    CHECK(load_str(t, x) == S_OK);
    CHECK(IXMLDOMDocument2_transformNode(in, (IXMLDOMNode *)t, &s) == E_FAIL); SysFreeString(s); s = NULL;
    /* ProhibitDTD applies to what is imported */
    CHECK(IXMLDOMDocument2_put_resolveExternals(t, VARIANT_TRUE) == S_OK);
    CHECK(IXMLDOMDocument2_transformNode(in, (IXMLDOMNode *)t, &s) == E_FAIL); SysFreeString(s); s = NULL;
    CHECK(set_prop(t, L"ProhibitDTD", vbool(FALSE)) == S_OK);
    CHECK(IXMLDOMDocument2_transformNode(in, (IXMLDOMNode *)t, &s) == S_OK && beq(s, L"ent")); SysFreeString(s); s = NULL;
    IXMLDOMDocument2_Release(t);
done:
    IXMLDOMDocument2_Release(d3); IXMLDOMDocument2_Release(d6); IXMLDOMDocument2_Release(in);
    const char *files[] = { "msx_rel.dtd", "msx_rel.xml", "msx_side2.xml", "msx_imp.xsl", "msx_main.xsl", "msx_impdtd.xsl" };
    for (int i = 0; i < 6; i++) DeleteFileA(TMPF(files[i]));
#undef TMPF
}

/* XSLT: transformNode, transformNodeToObject, XSLTemplate/XSLProcessor */
static const WCHAR xsl_items[] =
    L"<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\">"
    L"<xsl:output method=\"xml\" omit-xml-declaration=\"yes\"/><xsl:param name=\"p\" select=\"'none'\"/>"
    L"<xsl:template match=\"/\"><out p=\"{$p}\"><xsl:for-each select=\"r/i\"><xsl:sort select=\"@k\"/><v><xsl:value-of select=\"@k\"/></v></xsl:for-each></out></xsl:template>"
    L"</xsl:stylesheet>";
static const WCHAR xml_items[] = L"<r><i k=\"b\"/><i k=\"a\"/><i k=\"\x00e4\"/></r>";
static void test_xslt(void)
{
    IXMLDOMDocument2 *xml = new_doc(&CLSID_DOMDocument60), *xsl = new_doc(&CLSID_DOMDocument60), *ft = new_doc(&CLSID_FreeThreadedDOMDocument60);
    BSTR s = NULL;
    if (!xml || !xsl || !ft) return;
    CHECK(load_str(xml, xml_items) == S_OK && load_str(xsl, xsl_items) == S_OK && load_str(ft, xsl_items) == S_OK);
    /* transformNode: sorted, non-ASCII survives, no declaration */
    HRESULT hr = IXMLDOMDocument2_transformNode(xml, (IXMLDOMNode *)xsl, &s);
    if (hr == E_NOTIMPL) { printf("  (no libxslt on this host: XSLT checks skipped)\n"); goto done; }
    CHECK(hr == S_OK && beq(s, L"<out p=\"none\"><v>a</v><v>b</v><v>\x00e4</v></out>")); SysFreeString(s); s = NULL;
    /* failing cases */
    CHECK(IXMLDOMDocument2_transformNode(xml, NULL, &s) == E_INVALIDARG);
    CHECK(IXMLDOMDocument2_transformNode(xml, (IXMLDOMNode *)xsl, NULL) == E_INVALIDARG);
    s = (BSTR)1;
    CHECK(IXMLDOMDocument2_transformNode(xsl, (IXMLDOMNode *)xml, &s) == E_FAIL && s == NULL);   /* <r> is no stylesheet */
    {   /* text output, the default encoding declaration in a stream, msxsl:node-set */
        IXMLDOMDocument2 *t = new_doc(&CLSID_DOMDocument60);
        CHECK(load_str(t, L"<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\" xmlns:msxsl=\"urn:schemas-microsoft-com:xslt\">"
            L"<xsl:output method=\"text\"/><xsl:variable name=\"v\"><x>1</x><x>2</x></xsl:variable>"
            L"<xsl:template match=\"/\">n=<xsl:value-of select=\"count(msxsl:node-set($v)/x)\"/>;<xsl:value-of select=\"r/i[1]/@k\"/></xsl:template></xsl:stylesheet>") == S_OK);
        CHECK(IXMLDOMDocument2_transformNode(xml, (IXMLDOMNode *)t, &s) == S_OK && beq(s, L"n=2;b")); SysFreeString(s); s = NULL;
        IXMLDOMDocument2_Release(t);
        t = new_doc(&CLSID_DOMDocument60);
        CHECK(load_str(t, L"<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:template match=\"/\"><o/></xsl:template></xsl:stylesheet>") == S_OK);
        IStream *st = NULL;
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &st) == S_OK);
        VARIANT o; VariantInit(&o); o.vt = VT_UNKNOWN; o.punkVal = (IUnknown *)st;
        CHECK(IXMLDOMDocument2_transformNodeToObject(xml, (IXMLDOMNode *)t, o) == S_OK);
        HGLOBAL hg; GetHGlobalFromStream(st, &hg);
        STATSTG stat; IStream_Stat(st, &stat, STATFLAG_NONAME);
        const WCHAR *p = GlobalLock(hg);
        /* UTF-16 with a byte order mark and an encoding attribute (MSXML's default output encoding) */
        CHECK(stat.cbSize.QuadPart > 4 && p[0] == 0xfeff && !wcsncmp(p + 1, L"<?xml version=\"1.0\" encoding=\"UTF-16\"?><o/>", 43));
        GlobalUnlock(hg);
        IStream_Release(st);
        /* into a document */
        IXMLDOMDocument2 *dst = new_doc(&CLSID_DOMDocument60);
        o.vt = VT_DISPATCH; o.pdispVal = (IDispatch *)dst;
        CHECK(IXMLDOMDocument2_transformNodeToObject(xml, (IXMLDOMNode *)t, o) == S_OK);
        IXMLDOMElement *e = NULL;
        CHECK(IXMLDOMDocument2_get_documentElement(dst, &e) == S_OK && e && IXMLDOMElement_get_tagName(e, &s) == S_OK && beq(s, L"o"));
        SysFreeString(s); s = NULL; if (e) IXMLDOMElement_Release(e);
        IXMLDOMDocument2_Release(dst);
        /* bad outputs */
        o.vt = VT_UNKNOWN; o.punkVal = NULL;
        CHECK(IXMLDOMDocument2_transformNodeToObject(xml, (IXMLDOMNode *)t, o) == E_INVALIDARG);
        o.vt = VT_BSTR; o.bstrVal = NULL;
        CHECK(IXMLDOMDocument2_transformNodeToObject(xml, (IXMLDOMNode *)t, o) == E_INVALIDARG);
        o.vt = VT_UNKNOWN; o.punkVal = (IUnknown *)xml;
        CHECK(IXMLDOMDocument2_transformNodeToObject(xml, NULL, o) == E_INVALIDARG);
        IXMLDOMDocument2_Release(t);
    }
    {   /* document(): off for 6.0 stylesheets unless AllowDocumentFunction; xsl:document never writes files */
        char tmp[MAX_PATH], side[MAX_PATH], out[MAX_PATH]; WCHAR xslw[2048];
        GetTempPathA(MAX_PATH, tmp);
        snprintf(side, sizeof side, "%smsxml_side.xml", tmp);
        snprintf(out, sizeof out, "%smsxml_written.xml", tmp);
        HANDLE h = CreateFileA(side, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); DWORD w;
        WriteFile(h, "<s>side</s>", 11, &w, NULL); CloseHandle(h);
        DeleteFileA(out);
        for (char *c = side; *c; c++) if (*c == '\\') *c = '/';
        for (char *c = out; *c; c++) if (*c == '\\') *c = '/';
        swprintf(xslw, 2048, L"<xsl:stylesheet version=\"1.1\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:output method=\"text\"/>"
            L"<xsl:template match=\"/\">[<xsl:value-of select=\"document('file:///%hs')/s\"/>]<xsl:document href=\"file:///%hs\">x</xsl:document></xsl:template></xsl:stylesheet>", side, out);
        IXMLDOMDocument2 *t = new_doc(&CLSID_DOMDocument60);
        CHECK(load_str(t, xslw) == S_OK);
        hr = IXMLDOMDocument2_transformNode(xml, (IXMLDOMNode *)t, &s);
        CHECK(FAILED(hr) || (s && !wcsstr(s, L"side"))); SysFreeString(s); s = NULL;
        CHECK(set_prop(t, L"AllowDocumentFunction", vbool(TRUE)) == S_OK);
        hr = IXMLDOMDocument2_transformNode(xml, (IXMLDOMNode *)t, &s);
        CHECK(FAILED(hr) || (s && wcsstr(s, L"[side]"))); SysFreeString(s); s = NULL;
        CHECK(GetFileAttributesA(out) == INVALID_FILE_ATTRIBUTES);   /* nothing written */
        IXMLDOMDocument2_Release(t);
        DeleteFileA(side); DeleteFileA(out);
    }
    {   /* transformNode of an element starts at that element (bug: it transformed the whole document) */
        IXMLDOMDocument2 *t = new_doc(&CLSID_DOMDocument60);
        CHECK(load_str(t, L"<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:output omit-xml-declaration=\"yes\"/>"
            L"<xsl:template match=\"i\"><v><xsl:value-of select=\"@k\"/></v></xsl:template></xsl:stylesheet>") == S_OK);
        BSTR q = SysAllocString(L"r/i[2]");
        IXMLDOMNode *i2 = NULL;
        CHECK(IXMLDOMDocument2_selectSingleNode(xml, q, &i2) == S_OK && i2);
        if (i2) { CHECK(IXMLDOMNode_transformNode(i2, (IXMLDOMNode *)t, &s) == S_OK && beq(s, L"<v>a</v>")); SysFreeString(s); s = NULL; IXMLDOMNode_Release(i2); }
        CHECK(IXMLDOMDocument2_transformNode(xml, (IXMLDOMNode *)t, &s) == S_OK && beq(s, L"<v>b</v><v>a</v><v>\x00e4</v>")); SysFreeString(s); s = NULL;
        SysFreeString(q);
        IXMLDOMDocument2_Release(t);
    }
    {   /* runaway template recursion fails instead of overflowing the stack */
        IXMLDOMDocument2 *t = new_doc(&CLSID_DOMDocument60);
        CHECK(load_str(t, L"<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\">"
            L"<xsl:template name=\"f\"><xsl:param name=\"n\"/><xsl:call-template name=\"f\"><xsl:with-param name=\"n\" select=\"$n+1\"/></xsl:call-template></xsl:template>"
            L"<xsl:template match=\"/\"><xsl:call-template name=\"f\"><xsl:with-param name=\"n\" select=\"0\"/></xsl:call-template></xsl:template></xsl:stylesheet>") == S_OK);
        s = (BSTR)1;
        CHECK(IXMLDOMDocument2_transformNode(xml, (IXMLDOMNode *)t, &s) == E_FAIL && s == NULL);
        IXMLDOMDocument2_Release(t);
    }
    {   /* XSLTemplate + XSLProcessor */
        IXSLTemplate *tpl = NULL; IXSLProcessor *proc = NULL; VARIANT v; VARIANT_BOOL ok;
        CHECK(CoCreateInstance(&CLSID_XSLTemplate60, NULL, CLSCTX_INPROC_SERVER, &IID_IXSLTemplate, (void **)&tpl) == S_OK && tpl);
        if (!tpl) goto done;
        CHECK(IXSLTemplate_putref_stylesheet(tpl, NULL) == S_OK);   /* resets */
        CHECK(IXSLTemplate_putref_stylesheet(tpl, (IXMLDOMNode *)xsl) == E_FAIL);   /* not free-threaded */
        CHECK(IXSLTemplate_putref_stylesheet(tpl, (IXMLDOMNode *)xml) == E_FAIL);
        CHECK(IXSLTemplate_createProcessor(tpl, &proc) != S_OK && !proc);      /* no stylesheet yet */
        CHECK(IXSLTemplate_putref_stylesheet(tpl, (IXMLDOMNode *)ft) == S_OK);
        CHECK(IXSLTemplate_createProcessor(tpl, NULL) == E_INVALIDARG);
        CHECK(IXSLTemplate_createProcessor(tpl, &proc) == S_OK && proc);
        if (!proc) { IXSLTemplate_Release(tpl); goto done; }
        CHECK(IXSLProcessor_get_input(proc, &v) == S_OK && v.vt == VT_EMPTY);
        CHECK(IXSLProcessor_transform(proc, NULL) == E_INVALIDARG);
        CHECK(IXSLProcessor_get_output(proc, NULL) == E_INVALIDARG);
        VariantInit(&v); v.vt = VT_UNKNOWN; v.punkVal = (IUnknown *)xml;
        CHECK(IXSLProcessor_put_input(proc, v) == S_OK);
        BSTR pn = SysAllocString(L"p");
        VARIANT pv; VariantInit(&pv); pv.vt = VT_BSTR; pv.bstrVal = SysAllocString(L"it's \"q\"");
        CHECK(IXSLProcessor_addParameter(proc, pn, pv, NULL) == S_OK); VariantClear(&pv);
        CHECK(IXSLProcessor_transform(proc, &ok) == S_OK && ok == VARIANT_TRUE);
        CHECK(IXSLProcessor_get_output(proc, &v) == S_OK && v.vt == VT_BSTR && beq(v.bstrVal, L"<out p=\"it's &quot;q&quot;\"><v>a</v><v>b</v><v>\x00e4</v></out>"));
        VariantClear(&v);
        LONG rs = 0;
        CHECK(IXSLProcessor_get_readyState(proc, &rs) == S_OK && rs == 4);
        pv = vi4(7);
        CHECK(IXSLProcessor_addParameter(proc, pn, pv, NULL) == S_OK && IXSLProcessor_transform(proc, &ok) == S_OK);
        CHECK(IXSLProcessor_get_output(proc, &v) == S_OK && v.vt == VT_BSTR && wcsstr(v.bstrVal, L"p=\"7\"")); VariantClear(&v);
        VariantInit(&pv);   /* VT_EMPTY removes it */
        CHECK(IXSLProcessor_addParameter(proc, pn, pv, NULL) == S_OK && IXSLProcessor_transform(proc, &ok) == S_OK);
        CHECK(IXSLProcessor_get_output(proc, &v) == S_OK && v.vt == VT_BSTR && wcsstr(v.bstrVal, L"p=\"none\"")); VariantClear(&v);
        SysFreeString(pn);
        /* input from a path that does not exist */
        VariantInit(&v); v.vt = VT_BSTR; v.bstrVal = SysAllocString(L"C:\\no\\such.xml");
        CHECK(FAILED(IXSLProcessor_put_input(proc, v))); VariantClear(&v);
        /* output to a document, then reset to none */
        IXMLDOMDocument2 *dst = new_doc(&CLSID_DOMDocument60);
        VariantInit(&v); v.vt = VT_UNKNOWN; v.punkVal = (IUnknown *)dst;
        CHECK(IXSLProcessor_put_output(proc, v) == S_OK && IXSLProcessor_transform(proc, &ok) == S_OK && ok == VARIANT_TRUE);
        CHECK(IXMLDOMDocument2_get_xml(dst, &s) == S_OK && s && wcsstr(s, L"<out")); SysFreeString(s); s = NULL;
        CHECK(IXSLProcessor_get_output(proc, &v) == S_OK && v.vt == VT_UNKNOWN && v.punkVal == (IUnknown *)dst); VariantClear(&v);
        VariantInit(&v);
        CHECK(IXSLProcessor_put_output(proc, v) == S_OK);
        v.vt = VT_I4; v.lVal = 1;
        CHECK(IXSLProcessor_put_output(proc, v) == E_FAIL);
        IXMLDOMDocument2_Release(dst);
        IXSLTemplate *owner = NULL;
        CHECK(IXSLProcessor_get_ownerTemplate(proc, &owner) == S_OK && owner == tpl); if (owner) IXSLTemplate_Release(owner);
        IXSLProcessor_Release(proc);
        IXSLTemplate_Release(tpl);
    }
done:
    IXMLDOMDocument2_Release(xml); IXMLDOMDocument2_Release(xsl); IXMLDOMDocument2_Release(ft);
}

/* the <?xml?> declaration is the document's first child (a processing instruction "xml"); get_xml keeps
 * its encoding only when it is UTF-16, save() writes in the encoding it names */
static void test_xml_decl(void)
{
    IXMLDOMDocument2 *d = new_doc(&clsid_doc30);
    IXMLDOMNode *first = NULL; BSTR s = NULL; LONG n = 0;
    if (!d) return;
    CHECK(load_str(d, L"<?xml version=\"1.0\" encoding=\"windows-1252\"?><r>\x00e4</r>") == S_OK);
    CHECK(IXMLDOMDocument2_get_firstChild(d, &first) == S_OK && first);
    if (first) {
        DOMNodeType t = 0;
        CHECK(IXMLDOMNode_get_nodeType(first, &t) == S_OK && t == NODE_PROCESSING_INSTRUCTION);
        CHECK(IXMLDOMNode_get_nodeName(first, &s) == S_OK && beq(s, L"xml")); SysFreeString(s);
        CHECK(IXMLDOMNode_get_text(first, &s) == S_OK && beq(s, L"version=\"1.0\" encoding=\"windows-1252\"")); SysFreeString(s);
        IXMLDOMNode_Release(first);
    }
    IXMLDOMNodeList *kids = NULL;
    CHECK(IXMLDOMDocument2_get_childNodes(d, &kids) == S_OK && IXMLDOMNodeList_get_length(kids, &n) == S_OK && n == 2);
    if (kids) IXMLDOMNodeList_Release(kids);
    CHECK(IXMLDOMDocument2_get_xml(d, &s) == S_OK && beq(s, L"<?xml version=\"1.0\"?>\r\n<r>\x00e4</r>\r\n")); SysFreeString(s);
    /* save writes windows-1252 bytes and the declaration as it is */
    IStream *st = NULL; HGLOBAL hg; VARIANT v;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &st) == S_OK);
    VariantInit(&v); v.vt = VT_UNKNOWN; v.punkVal = (IUnknown *)st;
    CHECK(IXMLDOMDocument2_save(d, v) == S_OK);
    GetHGlobalFromStream(st, &hg);
    static const char want[] = "<?xml version=\"1.0\" encoding=\"windows-1252\"?>\r\n<r>\xe4</r>\r\n";
    const char *p = GlobalLock(hg);
    CHECK(GlobalSize(hg) >= sizeof want - 1 && !memcmp(p, want, sizeof want - 1));
    GlobalUnlock(hg); IStream_Release(st);
    /* UTF-16: kept by get_xml, saved with a byte order mark */
    CHECK(load_str(d, L"<?xml version=\"1.0\" encoding=\"UTF-16\"?><r/>") == S_OK);
    CHECK(IXMLDOMDocument2_get_xml(d, &s) == S_OK && beq(s, L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<r/>\r\n")); SysFreeString(s);
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &st) == S_OK);
    v.punkVal = (IUnknown *)st;
    CHECK(IXMLDOMDocument2_save(d, v) == S_OK);
    GetHGlobalFromStream(st, &hg);
    const WCHAR *w = GlobalLock(hg);
    CHECK(w[0] == 0xfeff && !wcsncmp(w + 1, L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<r/>\r\n", 45));
    GlobalUnlock(hg); IStream_Release(st);
    /* no declaration: none is written */
    CHECK(load_str(d, L"<r/>") == S_OK);
    CHECK(IXMLDOMDocument2_get_xml(d, &s) == S_OK && beq(s, L"<r/>\r\n")); SysFreeString(s);
    /* loadXML: the declaration's encoding as written, none when it names none, and the text never re-decoded
     * (bug, libxml2 < 2.14: encoding="UTF-8" added to a declaration without one; ISO-8859-1 switched the decoder) */
    CHECK(load_str(d, L"<?xml version=\"1.0\"?><r/>") == S_OK);
    CHECK(IXMLDOMDocument2_get_firstChild(d, &first) == S_OK && first);
    if (first) { CHECK(IXMLDOMNode_get_text(first, &s) == S_OK && beq(s, L"version=\"1.0\"")); SysFreeString(s); IXMLDOMNode_Release(first); first = NULL; }
    CHECK(load_str(d, L"<?xml version='1.0' encoding='ISO-8859-1'?><r>\x00e4\x00df</r>") == S_OK);
    CHECK(IXMLDOMDocument2_get_firstChild(d, &first) == S_OK && first);
    if (first) { CHECK(IXMLDOMNode_get_text(first, &s) == S_OK && beq(s, L"version=\"1.0\" encoding=\"ISO-8859-1\"")); SysFreeString(s); IXMLDOMNode_Release(first); first = NULL; }
    CHECK(IXMLDOMDocument2_get_xml(d, &s) == S_OK && beq(s, L"<?xml version=\"1.0\"?>\r\n<r>\x00e4\x00df</r>\r\n")); SysFreeString(s);
    /* save to a path given by reference (E_INVALIDARG before - bug), and a NULL reference */
    char tmp[MAX_PATH]; WCHAR wp[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp); strcat(tmp, "msxml_byref.xml");
    MultiByteToWideChar(CP_ACP, 0, tmp, -1, wp, MAX_PATH);
    BSTR path = SysAllocString(wp);
    VariantInit(&v); v.vt = VT_BSTR | VT_BYREF; v.pbstrVal = &path;
    CHECK(IXMLDOMDocument2_save(d, v) == S_OK && GetFileAttributesA(tmp) != INVALID_FILE_ATTRIBUTES);
    v.pbstrVal = NULL;
    CHECK(IXMLDOMDocument2_save(d, v) == E_INVALIDARG);
    DeleteFileA(tmp); SysFreeString(path);
    /* createProcessingInstruction checks an xml declaration's pseudo-attributes */
    IXMLDOMProcessingInstruction *pi = NULL;
    BSTR xt = SysAllocString(L"xml"), bad;
    bad = SysAllocString(L"version=\"1.0\" dummy=\"x\"");
    CHECK(IXMLDOMDocument2_createProcessingInstruction(d, xt, bad, &pi) == (HRESULT)0xC00CE56C && !pi); SysFreeString(bad);
    bad = SysAllocString(L"version=\"1.0\" encoding=UTF-8");
    CHECK(IXMLDOMDocument2_createProcessingInstruction(d, xt, bad, &pi) == (HRESULT)0xC00CE502 && !pi); SysFreeString(bad);
    bad = SysAllocString(L"version=\"1.0\" encoding='UTF-8\"");
    CHECK(IXMLDOMDocument2_createProcessingInstruction(d, xt, bad, &pi) == (HRESULT)0xC00CE506 && !pi); SysFreeString(bad);
    CHECK(IXMLDOMDocument2_createProcessingInstruction(d, xt, NULL, &pi) == (HRESULT)0xC00CE507 && !pi);
    CHECK(IXMLDOMDocument2_createProcessingInstruction(d, NULL, xt, &pi) == E_FAIL && !pi);
    bad = SysAllocString(L"version=\"1.0\" encoding='UTF-8'");
    CHECK(IXMLDOMDocument2_createProcessingInstruction(d, xt, bad, NULL) == E_INVALIDARG);
    CHECK(IXMLDOMDocument2_createProcessingInstruction(d, xt, bad, &pi) == S_OK && pi); SysFreeString(bad);
    if (pi) IXMLDOMProcessingInstruction_Release(pi);
    SysFreeString(xt);
    IXMLDOMDocument2_Release(d);
}

/* XMLHTTP / ServerXMLHTTP against tests/http_server.py (port from the command line) */
static int sink_calls; static LONG sink_states[16]; static HRESULT sink_status_hr[16];
static IXMLHTTPRequest *sink_req;
static BSTR sink_reopen_url;   /* set: the callback at readyState 3 starts a new request on the same object */
static DWORD sink_owner;        /* set: callbacks only on this thread (the one that sent) */
static LONG sink_bad;           /* callbacks on another thread or with other arguments than MSXML's */
static HRESULT WINAPI sink_qi(IDispatch *d, REFIID iid, void **out) { *out = d; return S_OK; }
static ULONG WINAPI sink_ref(IDispatch *d) { return 1; }
static HRESULT WINAPI sink_tic(IDispatch *d, UINT *n) { *n = 0; return S_OK; }
static HRESULT WINAPI sink_ti(IDispatch *d, UINT i, LCID l, ITypeInfo **t) { return E_NOTIMPL; }
static HRESULT WINAPI sink_ids(IDispatch *d, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { return E_NOTIMPL; }
static HRESULT WINAPI sink_invoke(IDispatch *d, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *a)
{
    LONG st = -1;
    IXMLHTTPRequest_get_readyState(sink_req, &st);   /* calling back into the request from the callback */
    if (sink_owner && GetCurrentThreadId() != sink_owner) InterlockedIncrement(&sink_bad);
    /* MSXML calls it as Wine's tests recorded on Windows (bug: lcid 0 and a result VARIANT) */
    if (l != LOCALE_SYSTEM_DEFAULT || f != DISPATCH_METHOD || res || e || a || !p || p->cArgs || p->rgvarg) InterlockedIncrement(&sink_bad);
    LONG status = -1;
    HRESULT shr = IXMLHTTPRequest_get_status(sink_req, &status);
    if (id == 0 && sink_calls < 16) { sink_states[sink_calls] = st; sink_status_hr[sink_calls] = shr; }
    sink_calls++;
    if (st == 3 && sink_reopen_url) {   /* nested open+send from the callback */
        BSTR m = SysAllocString(L"GET"), u = sink_reopen_url;
        VARIANT vt, ve; VariantInit(&vt); vt.vt = VT_BOOL; vt.boolVal = VARIANT_TRUE; VariantInit(&ve);
        sink_reopen_url = NULL;
        if (IXMLHTTPRequest_open(sink_req, m, u, vt, ve, ve) != S_OK || IXMLHTTPRequest_send(sink_req, ve) != S_OK) sink_calls += 100;
        SysFreeString(m); SysFreeString(u);
    }
    return S_OK;
}
static IDispatchVtbl sink_vtbl = { sink_qi, sink_ref, sink_ref, sink_tic, sink_ti, sink_ids, sink_invoke };
static IDispatch sink = { &sink_vtbl };

/* the message loop of an apartment thread, until *v reaches want or ms pass */
static void pump_until(volatile int *v, int want, DWORD ms)
{
    DWORD start = GetTickCount(); MSG msg;
    while (*v < want && GetTickCount() - start < ms) {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
        Sleep(5);
    }
}
static void pump_for(DWORD ms) { int never = 0; pump_until(&never, 1, ms); }

static DWORD WINAPI poll_other_thread(void *arg)
{
    LONG st = -1, max = -1;
    for (int i = 0; i < 60; i++) { IXMLHTTPRequest_get_readyState(sink_req, &st); if (st > max) max = st; Sleep(10); }
    *(LONG *)arg = max;
    return 0;
}
static DWORD WINAPI abort_later(void *arg) { Sleep(200); IXMLHTTPRequest_abort((IXMLHTTPRequest *)arg); return 0; }
static DWORD WINAPI wait_other_thread(void *arg)
{
    VARIANT to; VariantInit(&to); to.vt = VT_I4; to.lVal = 10;
    VARIANT_BOOL ok = VARIANT_FALSE;
    HRESULT hr = IServerXMLHTTPRequest_waitForResponse((IServerXMLHTTPRequest *)arg, to, &ok);
    return hr == S_OK && ok == VARIANT_TRUE;
}
/* asynchronous XMLHTTP: send() returns at once, readyState changes and callbacks come from the message loop */
static void test_xmlhttp_async(const char *port)
{
    IXMLHTTPRequest *x = NULL; IServerXMLHTTPRequest *sx = NULL;
    WCHAR url[128]; BSTR m = SysAllocString(L"GET"), u, s = NULL;
    VARIANT vt, ve; VariantInit(&vt); vt.vt = VT_BOOL; vt.boolVal = VARIANT_TRUE; VariantInit(&ve);
    LONG st = -1;
    CHECK(CoCreateInstance(&CLSID_XMLHTTP60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPRequest, (void **)&x) == S_OK && x);
    if (!x) return;
    swprintf(url, 128, L"http://127.0.0.1:%hs/slow?0.3", port); u = SysAllocString(url);
    /* a sink set after send() fires (bug: the request had completed inside send, nothing was left to report) */
    sink_req = x; sink_calls = 0;
    CHECK(IXMLHTTPRequest_open(x, m, u, vt, ve, ve) == S_OK);
    CHECK(IXMLHTTPRequest_send(x, ve) == S_OK);
    CHECK(IXMLHTTPRequest_put_onreadystatechange(x, &sink) == S_OK);
    CHECK(sink_calls == 0);   /* nothing before the message loop runs */
    pump_until(&sink_calls, 3, 5000);
    CHECK(sink_calls == 3 && sink_states[0] == 2 && sink_states[1] == 3 && sink_states[2] == 4);
    /* status before readyState 4 is 0xc00c023f on MSXML 6.0 (data not yet available) */
    CHECK(sink_status_hr[0] == (HRESULT)0xc00c023f && sink_status_hr[1] == (HRESULT)0xc00c023f && sink_status_hr[2] == S_OK);
    CHECK(IXMLHTTPRequest_get_responseText(x, &s) == S_OK && beq(s, L"slow")); SysFreeString(s); s = NULL;
    /* send() returns before the transfer ends (bug: it ran the whole request) */
    sink_calls = 0;
    CHECK(IXMLHTTPRequest_open(x, m, u, vt, ve, ve) == S_OK && sink_calls == 1 && sink_states[0] == 1);
    DWORD t0 = GetTickCount();
    CHECK(IXMLHTTPRequest_send(x, ve) == S_OK);
    CHECK(GetTickCount() - t0 < 250 && sink_calls == 1);
    CHECK(IXMLHTTPRequest_get_responseText(x, &s) == (HRESULT)0xc00c023f);
    CHECK(IXMLHTTPRequest_send(x, ve) == (HRESULT)0xc00c023e);   /* in flight */
    pump_until(&sink_calls, 4, 5000);
    CHECK(sink_calls == 4 && sink_states[3] == 4);
    CHECK(IXMLHTTPRequest_get_status(x, &st) == S_OK && st == 200);
    /* another thread polling readyState does not take the changes (and callbacks) of the sending thread */
    sink_calls = 0; sink_owner = GetCurrentThreadId();
    CHECK(IXMLHTTPRequest_open(x, m, u, vt, ve, ve) == S_OK && IXMLHTTPRequest_send(x, ve) == S_OK);
    LONG seen = -1;
    HANDLE pt = CreateThread(NULL, 0, poll_other_thread, &seen, 0, NULL);
    WaitForSingleObject(pt, INFINITE); CloseHandle(pt);
    CHECK(seen == 1 && sink_calls == 1);
    pump_until(&sink_calls, 4, 5000);
    CHECK(sink_calls == 4 && sink_bad == 0);
    sink_owner = 0;
    /* abort() cancels: no change is delivered after it, the object is reusable */
    sink_calls = 0;
    CHECK(IXMLHTTPRequest_open(x, m, u, vt, ve, ve) == S_OK && IXMLHTTPRequest_send(x, ve) == S_OK);
    CHECK(IXMLHTTPRequest_abort(x) == S_OK);
    pump_for(600);
    CHECK(sink_calls == 1);   /* only open's readyState 1 */
    CHECK(IXMLHTTPRequest_get_readyState(x, &st) == S_OK && st == 0);
    CHECK(IXMLHTTPRequest_get_status(x, &st) == (HRESULT)0xc00c023f);
    /* a poller without a message loop still sees the request complete */
    CHECK(IXMLHTTPRequest_put_onreadystatechange(x, NULL) == S_OK);
    CHECK(IXMLHTTPRequest_open(x, m, u, vt, ve, ve) == S_OK && IXMLHTTPRequest_send(x, ve) == S_OK);
    for (int i = 0; i < 500 && IXMLHTTPRequest_get_readyState(x, &st) == S_OK && st != 4; i++) Sleep(10);
    CHECK(st == 4);
    /* open+send from inside a callback: the first request is dropped, only the second completes
     * (bug: the outer send overwrote the nested request's body and state) */
    CHECK(IXMLHTTPRequest_put_onreadystatechange(x, &sink) == S_OK);
    swprintf(url, 128, L"http://127.0.0.1:%hs/hello", port); sink_reopen_url = SysAllocString(url);
    sink_calls = 0;
    swprintf(url, 128, L"http://127.0.0.1:%hs/big?n=100000", port); SysFreeString(u); u = SysAllocString(url);
    CHECK(IXMLHTTPRequest_open(x, m, u, vt, ve, ve) == S_OK && IXMLHTTPRequest_send(x, ve) == S_OK);
    pump_until(&sink_calls, 7, 5000);
    pump_for(300);   /* nothing more arrives: open 1, 2, 3 (reopen) 1, 2, 3, 4 */
    CHECK(sink_calls == 7 && sink_states[2] == 3 && sink_states[3] == 1 && sink_states[4] == 2 && sink_states[6] == 4);
    if (sink_calls != 7) { for (int i = 0; i < sink_calls && i < 16; i++) printf(" %ld", sink_states[i]); printf(" (calls %d)\n", sink_calls); }
    CHECK(IXMLHTTPRequest_get_responseText(x, &s) == S_OK && beq(s, L"hello world")); SysFreeString(s); s = NULL;
    CHECK(IXMLHTTPRequest_put_onreadystatechange(x, NULL) == S_OK);
    /* an unreachable host completes with the WinINet error as the status */
    BSTR dead = SysAllocString(L"http://127.0.0.1:1/x");
    CHECK(IXMLHTTPRequest_open(x, m, dead, vt, ve, ve) == S_OK && IXMLHTTPRequest_send(x, ve) == S_OK);
    for (int i = 0; i < 500 && IXMLHTTPRequest_get_readyState(x, &st) == S_OK && st != 4; i++) Sleep(10);
    CHECK(st == 4 && IXMLHTTPRequest_get_status(x, &st) == S_OK && st == 12029);
    SysFreeString(dead);
    IXMLHTTPRequest_Release(x);
    /* abort() from another thread cancels a synchronous send (bug: send ran to the end and then set
     * readyState 4 over the abort) */
    {
        BSTR slow = NULL; VARIANT vf; VariantInit(&vf); vf.vt = VT_BOOL; vf.boolVal = VARIANT_FALSE;
        swprintf(url, 128, L"http://127.0.0.1:%hs/slow?2", port); slow = SysAllocString(url);
        CHECK(IXMLHTTPRequest_open(x, m, slow, vf, ve, ve) == S_OK);
        HANDLE at = CreateThread(NULL, 0, abort_later, x, 0, NULL);
        DWORD t1 = GetTickCount();
        CHECK(FAILED(IXMLHTTPRequest_send(x, ve)));
        CHECK(GetTickCount() - t1 < 1500);
        WaitForSingleObject(at, INFINITE); CloseHandle(at);
        CHECK(IXMLHTTPRequest_get_readyState(x, &st) == S_OK && st == 0);
        CHECK(IXMLHTTPRequest_get_status(x, &st) == (HRESULT)0xc00c023f);
        SysFreeString(slow);
    }
    /* ServerXMLHTTP: waitForResponse with a timeout */
    CHECK(CoCreateInstance(&CLSID_ServerXMLHTTP60, NULL, CLSCTX_INPROC_SERVER, &IID_IServerXMLHTTPRequest, (void **)&sx) == S_OK && sx);
    if (sx) {
        VARIANT_BOOL ok = VARIANT_TRUE;
        VARIANT to; VariantInit(&to); to.vt = VT_I4; to.lVal = 0;
        swprintf(url, 128, L"http://127.0.0.1:%hs/slow?0.5", port); SysFreeString(u); u = SysAllocString(url);
        CHECK(IServerXMLHTTPRequest_open(sx, m, u, vt, ve, ve) == S_OK && IServerXMLHTTPRequest_send(sx, ve) == S_OK);
        CHECK(IServerXMLHTTPRequest_waitForResponse(sx, to, &ok) == S_OK && ok == VARIANT_FALSE);   /* not there yet */
        to.vt = VT_BSTR; to.bstrVal = SysAllocString(L"x");
        CHECK(IServerXMLHTTPRequest_waitForResponse(sx, to, &ok) == E_INVALIDARG); VariantClear(&to);
        to.vt = VT_I4; to.lVal = 10;
        CHECK(IServerXMLHTTPRequest_waitForResponse(sx, to, &ok) == S_OK && ok == VARIANT_TRUE);
        CHECK(IServerXMLHTTPRequest_get_readyState(sx, &st) == S_OK && st == 4);
        CHECK(IServerXMLHTTPRequest_get_status(sx, &st) == S_OK && st == 200);
        CHECK(IServerXMLHTTPRequest_waitForResponse(sx, ve, NULL) == S_OK);   /* done: no wait */
        /* from a thread other than the sender: TRUE once the transfer is done, though the sender has not
         * taken the change yet (bug: FALSE, it looked at the undelivered readyState) */
        swprintf(url, 128, L"http://127.0.0.1:%hs/slow?0.2", port); SysFreeString(u); u = SysAllocString(url);
        CHECK(IServerXMLHTTPRequest_open(sx, m, u, vt, ve, ve) == S_OK && IServerXMLHTTPRequest_send(sx, ve) == S_OK);
        HANDLE wt = CreateThread(NULL, 0, wait_other_thread, sx, 0, NULL);
        DWORD wok = 0;
        CHECK(WaitForSingleObject(wt, 15000) == WAIT_OBJECT_0 && GetExitCodeThread(wt, &wok) && wok == 1);
        CloseHandle(wt);
        IServerXMLHTTPRequest_Release(sx);
    }
    SysFreeString(m); SysFreeString(u);
}

/* SXH_OPTION_IGNORE_SERVER_SSL_CERT_ERROR_FLAGS against tests/tls_echo.py (a self-signed certificate for
 * "localhost", reached as 127.0.0.1: unknown CA and wrong name): each flag drops only its own check
 * (bug: only all of them together, 0x3300, changed anything) */
static void test_xmlhttp_tls(const char *port)
{
    IServerXMLHTTPRequest *sx = NULL;
    WCHAR url[128]; BSTR m = SysAllocString(L"GET"), u;
    VARIANT vf, ve; VariantInit(&vf); vf.vt = VT_BOOL; vf.boolVal = VARIANT_FALSE; VariantInit(&ve);
    swprintf(url, 128, L"https://127.0.0.1:%hs/", port); u = SysAllocString(url);
    CHECK(CoCreateInstance(&CLSID_ServerXMLHTTP60, NULL, CLSCTX_INPROC_SERVER, &IID_IServerXMLHTTPRequest, (void **)&sx) == S_OK && sx);
    if (!sx) return;
    static const LONG flags[] = { 0, 0x100, 0x1000, 0x2000 | 0x200, 0x1100, 0x3300 };
    for (int i = 0; i < 6; i++) {
        VARIANT o = vi4(flags[i]);
        CHECK(IServerXMLHTTPRequest_setOption(sx, SXH_OPTION_IGNORE_SERVER_SSL_CERT_ERROR_FLAGS, o) == S_OK);
        CHECK(IServerXMLHTTPRequest_open(sx, m, u, vf, ve, ve) == S_OK);
        HRESULT hr = IServerXMLHTTPRequest_send(sx, ve);
        /* the echo server answers no HTTP: past the certificate checks the request still fails, differently */
        if (flags[i] != 0x1100 && flags[i] != 0x3300) { if (hr != (HRESULT)0x80072F8F) { printf("  flags %lx: %lx\n", flags[i], hr); fails++; } }   /* ERROR_WINHTTP_SECURE_FAILURE */
        else CHECK(FAILED(hr) && hr != (HRESULT)0x80072F8F);
    }
    VARIANT o;
    CHECK(IServerXMLHTTPRequest_getOption(sx, SXH_OPTION_IGNORE_SERVER_SSL_CERT_ERROR_FLAGS, &o) == S_OK && o.vt == VT_I4 && o.lVal == 0x3300);
    IServerXMLHTTPRequest_Release(sx);
    SysFreeString(m); SysFreeString(u);
}

/* responseXML: the request class's version defaults, nothing outside the response is read, no validation
 * (bug: every class parsed with 3.0's, which loads and validates against an external DTD) */
static void test_response_xml(const char *port)
{
    WCHAR url[128], xml[MAX_PATH + 128]; char win[MAX_PATH], host[MAX_PATH], dtd[MAX_PATH + 32];
    BSTR post = SysAllocString(L"POST"), u;
    VARIANT vf, ve, body; VariantInit(&vf); vf.vt = VT_BOOL; vf.boolVal = VARIANT_FALSE; VariantInit(&ve); VariantInit(&body);
    swprintf(url, 128, L"http://127.0.0.1:%hs/echo", port); u = SysAllocString(url);
    CLSID c30;
    CHECK(CLSIDFromProgID(L"Msxml2.XMLHTTP.3.0", &c30) == S_OK);
    for (int pass = 0; pass < 2; pass++) {
        IXMLHTTPRequest *x = NULL; IDispatch *rx = NULL; IXMLDOMDocument2 *dd = NULL; IXMLDOMElement *e = NULL;
        int have = 1;
        CHECK(CoCreateInstance(pass ? &c30 : &CLSID_XMLHTTP60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPRequest, (void **)&x) == S_OK && x);
        if (!x) continue;
        if (!pass) wcscpy(xml, L"<!DOCTYPE a [<!ELEMENT a ANY>]><a/>");   /* 6.0: ProhibitDTD */
        else if ((have = host_cwd(win, host))) {   /* 3.0: a DTD is fine, but the external one is not read */
            snprintf(dtd, sizeof dtd, "%s\\msx_resp.dtd", win);
            write_file(dtd, "<!ELEMENT a EMPTY>");
            swprintf(xml, MAX_PATH + 128, L"<!DOCTYPE a SYSTEM \"file://%hs/msx_resp.dtd\"><a>t</a>", host);
        }
        if (have) {
            body.vt = VT_BSTR; body.bstrVal = SysAllocString(xml);
            CHECK(IXMLHTTPRequest_open(x, post, u, vf, ve, ve) == S_OK && IXMLHTTPRequest_send(x, body) == S_OK);
            VariantClear(&body);
            CHECK(IXMLHTTPRequest_get_responseXML(x, &rx) == S_OK && rx);
            if (rx) CHECK(IDispatch_QueryInterface(rx, &IID_IXMLDOMDocument2, (void **)&dd) == S_OK);
            if (dd) {
                VARIANT_BOOL b = VARIANT_TRUE; VARIANT pv;
                HRESULT hr = IXMLDOMDocument2_get_documentElement(dd, &e);
                CHECK(pass ? hr == S_OK && e : hr == S_FALSE && !e);
                if (e) IXMLDOMElement_Release(e);
                CHECK(IXMLDOMDocument2_get_resolveExternals(dd, &b) == S_OK && b == VARIANT_FALSE);
                CHECK(IXMLDOMDocument2_get_validateOnParse(dd, &b) == S_OK && b == VARIANT_FALSE);
                CHECK(get_prop(dd, L"ProhibitDTD", &pv) == S_OK && pv.vt == VT_BOOL && pv.boolVal == (pass ? VARIANT_FALSE : VARIANT_TRUE));
                IXMLDOMDocument2_Release(dd); dd = NULL;
            }
            if (rx) IDispatch_Release(rx);
            if (pass) DeleteFileA(dtd);
        }
        IXMLHTTPRequest_Release(x);
    }
    SysFreeString(post); SysFreeString(u);
}

static void test_xmlhttp(const char *port)
{
    IXMLHTTPRequest *x = NULL; IServerXMLHTTPRequest *sx = NULL;
    WCHAR url[128]; BSTR m = SysAllocString(L"GET"), u, s = NULL;
    VARIANT vf, ve; VariantInit(&vf); vf.vt = VT_BOOL; vf.boolVal = VARIANT_FALSE; VariantInit(&ve);
    LONG st = -1;
    CLSID cls;
    CHECK(CLSIDFromProgID(L"Msxml2.XMLHTTP.6.0", &cls) == S_OK && IsEqualCLSID(&cls, &CLSID_XMLHTTP60));
    CHECK(CLSIDFromProgID(L"Microsoft.XMLHTTP", &cls) == S_OK);
    CHECK(CoCreateInstance(&CLSID_XMLHTTP60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPRequest, (void **)&x) == S_OK && x);
    if (!x) return;
    /* XMLHTTP is no ServerXMLHTTP */
    CHECK(IXMLHTTPRequest_QueryInterface(x, &IID_IServerXMLHTTPRequest, (void **)&sx) == E_NOINTERFACE && !sx);
    /* before open */
    CHECK(IXMLHTTPRequest_get_readyState(x, &st) == S_OK && st == 0);
    CHECK(IXMLHTTPRequest_get_readyState(x, NULL) == E_POINTER);
    CHECK(IXMLHTTPRequest_send(x, ve) == (HRESULT)0xc00c023e);
    BSTR hn = SysAllocString(L"X-A"), hv = SysAllocString(L"1");
    CHECK(IXMLHTTPRequest_setRequestHeader(x, hn, hv) == (HRESULT)0xc00c023e);
    CHECK(IXMLHTTPRequest_get_status(x, &st) == (HRESULT)0xc00c023f);
    CHECK(IXMLHTTPRequest_get_responseText(x, &s) == (HRESULT)0xc00c023f);
    /* bad open calls */
    swprintf(url, 128, L"http://127.0.0.1:%hs/hello", port); u = SysAllocString(url);
    CHECK(IXMLHTTPRequest_open(x, NULL, u, vf, ve, ve) == E_INVALIDARG);
    CHECK(IXMLHTTPRequest_open(x, m, NULL, vf, ve, ve) == E_INVALIDARG);
    BSTR ftp = SysAllocString(L"ftp://127.0.0.1/x");
    CHECK(IXMLHTTPRequest_open(x, m, ftp, vf, ve, ve) == (HRESULT)0x80072EE6);   /* ERROR_WINHTTP_UNRECOGNIZED_SCHEME */
    SysFreeString(ftp);
    /* GET with readyState callbacks: synchronous requests complete inside send */
    sink_req = x; sink_calls = 0;
    CHECK(IXMLHTTPRequest_put_onreadystatechange(x, &sink) == S_OK);
    CHECK(IXMLHTTPRequest_open(x, m, u, vf, ve, ve) == S_OK && sink_calls == 1 && sink_states[0] == 1);
    CHECK(IXMLHTTPRequest_setRequestHeader(x, hn, hv) == S_OK);
    CHECK(IXMLHTTPRequest_setRequestHeader(x, NULL, hv) == E_INVALIDARG);
    CHECK(IXMLHTTPRequest_send(x, ve) == S_OK);
    CHECK(sink_calls == 4 && sink_states[1] == 2 && sink_states[2] == 3 && sink_states[3] == 4 && sink_bad == 0);
    CHECK(IXMLHTTPRequest_put_onreadystatechange(x, NULL) == S_OK);
    CHECK(IXMLHTTPRequest_get_readyState(x, &st) == S_OK && st == 4);
    CHECK(IXMLHTTPRequest_get_status(x, &st) == S_OK && st == 200);
    CHECK(IXMLHTTPRequest_get_statusText(x, &s) == S_OK && beq(s, L"OK")); SysFreeString(s);
    CHECK(IXMLHTTPRequest_get_responseText(x, &s) == S_OK && beq(s, L"hello world")); SysFreeString(s);
    BSTR xt = SysAllocString(L"x-test"), none = SysAllocString(L"X-None");
    CHECK(IXMLHTTPRequest_getResponseHeader(x, xt, &s) == S_OK && beq(s, L"abc")); SysFreeString(s);
    CHECK(IXMLHTTPRequest_getResponseHeader(x, none, &s) == S_FALSE); SysFreeString(s);
    CHECK(IXMLHTTPRequest_getResponseHeader(x, xt, NULL) == E_POINTER);
    CHECK(IXMLHTTPRequest_getAllResponseHeaders(x, &s) == S_OK && s && wcsstr(s, L"X-Test: abc\r\n") && !wcsstr(s, L"HTTP/1.1")); SysFreeString(s);
    VARIANT b; VariantInit(&b);
    CHECK(IXMLHTTPRequest_get_responseBody(x, &b) == S_OK && b.vt == (VT_ARRAY | VT_UI1) && b.parray->rgsabound[0].cElements == 11 && !memcmp(b.parray->pvData, "hello world", 11));
    VariantClear(&b);
    CHECK(IXMLHTTPRequest_get_responseStream(x, &b) == S_OK && b.vt == VT_UNKNOWN);
    if (b.vt == VT_UNKNOWN) { char buf[32] = {0}; ULONG got = 0; IStream_Read((IStream *)b.punkVal, buf, 31, &got); CHECK(got == 11 && !strcmp(buf, "hello world")); }
    VariantClear(&b);
    IDispatch *rx = NULL;   /* not XML: an empty document */
    CHECK(IXMLHTTPRequest_get_responseXML(x, &rx) == S_OK && rx);
    if (rx) { IXMLDOMDocument *dd = NULL; IXMLDOMElement *e = (void *)1;
        CHECK(IDispatch_QueryInterface(rx, &IID_IXMLDOMDocument, (void **)&dd) == S_OK && IXMLDOMDocument_get_documentElement(dd, &e) == S_FALSE && !e);
        if (dd) IXMLDOMDocument_Release(dd); IDispatch_Release(rx); }
    CHECK(IXMLHTTPRequest_send(x, ve) == (HRESULT)0xc00c023e);   /* sent already: open again first */
    /* POST a document body, read it back as XML */
    IXMLDOMDocument2 *d = new_doc(&CLSID_DOMDocument60);
    CHECK(load_str(d, L"<?xml version=\"1.0\" encoding=\"UTF-8\"?><p>\x00e4</p>") == S_OK);
    BSTR post = SysAllocString(L"post");
    swprintf(url, 128, L"http://127.0.0.1:%hs/echo", port); SysFreeString(u); u = SysAllocString(url);
    CHECK(IXMLHTTPRequest_open(x, post, u, vf, ve, ve) == S_OK);
    VARIANT body; VariantInit(&body); body.vt = VT_DISPATCH; body.pdispVal = (IDispatch *)d;
    CHECK(IXMLHTTPRequest_send(x, body) == S_OK);
    CHECK(IXMLHTTPRequest_getResponseHeader(x, SysAllocString(L"X-Method"), &s) == S_OK && beq(s, L"POST")); SysFreeString(s);
    CHECK(IXMLHTTPRequest_get_responseXML(x, &rx) == S_OK && rx);
    if (rx) { IXMLDOMDocument *dd = NULL; BSTR t = NULL;
        CHECK(IDispatch_QueryInterface(rx, &IID_IXMLDOMDocument, (void **)&dd) == S_OK && IXMLDOMDocument_get_text(dd, &t) == S_OK && beq(t, L"\x00e4"));
        SysFreeString(t); if (dd) IXMLDOMDocument_Release(dd); IDispatch_Release(rx); }
    /* a string body is sent as UTF-8 */
    CHECK(IXMLHTTPRequest_open(x, post, u, vf, ve, ve) == S_OK);
    body.vt = VT_BSTR; body.bstrVal = SysAllocString(L"\x00e4");
    CHECK(IXMLHTTPRequest_send(x, body) == S_OK); VariantClear(&body);
    CHECK(IXMLHTTPRequest_getResponseHeader(x, SysAllocString(L"X-Len"), &s) == S_OK && beq(s, L"2")); SysFreeString(s);
    /* a program's stream body: all of it, from where it stands, no Read at its end (bug: Reads until one returned
     * nothing); without Seek and with a Stat 10 bytes short, still all of it (bug: Stat's size as a hard stop) */
    for (int how = 0; how < 2; how++) {
        static const char sb[] = "0123456789abcdefghijklmnopqrstuvwxyz";
        strict_stream t; strict_stream_init(&t, sb, sizeof sb - 1);
        if (how == 1) { t.seek_hr = E_NOTIMPL; t.strict_cross = FALSE; t.stat_override = TRUE; t.stat_size = sizeof sb - 1 - 10; }
        CHECK(IXMLHTTPRequest_open(x, post, u, vf, ve, ve) == S_OK);
        body.vt = VT_UNKNOWN; body.punkVal = (IUnknown *)&t.iface;
        CHECK(IXMLHTTPRequest_send(x, body) == S_OK);
        CHECK(IXMLHTTPRequest_getResponseHeader(x, SysAllocString(L"X-Len"), &s) == S_OK && beq(s, L"36")); SysFreeString(s);
        CHECK(strict_stream_ok(&t) && t.pos == sizeof sb - 1 && t.ref == 1);
    }
    IXMLDOMDocument2_Release(d); SysFreeString(post);
    /* 404 is a completed request */
    swprintf(url, 128, L"http://127.0.0.1:%hs/missing", port); SysFreeString(u); u = SysAllocString(url);
    CHECK(IXMLHTTPRequest_open(x, m, u, vf, ve, ve) == S_OK && IXMLHTTPRequest_send(x, ve) == S_OK);
    CHECK(IXMLHTTPRequest_get_status(x, &st) == S_OK && st == 404);
    /* an unreachable host: XMLHTTP reports INET_E_RESOURCE_NOT_FOUND (ServerXMLHTTP: WinHTTP's code, below) */
    BSTR dead = SysAllocString(L"http://127.0.0.1:1/x");
    CHECK(IXMLHTTPRequest_open(x, m, dead, vf, ve, ve) == S_OK && IXMLHTTPRequest_send(x, ve) == (HRESULT)0x800C0005);
    CHECK(IXMLHTTPRequest_get_status(x, &st) == (HRESULT)0xc00c023f);
    SysFreeString(dead);
    /* abort resets */
    CHECK(IXMLHTTPRequest_abort(x) == S_OK && IXMLHTTPRequest_get_readyState(x, &st) == S_OK && st == 0);
    IXMLHTTPRequest_Release(x);

    /* ServerXMLHTTP: options, timeouts, a refused connection */
    CHECK(CoCreateInstance(&CLSID_ServerXMLHTTP60, NULL, CLSCTX_INPROC_SERVER, &IID_IServerXMLHTTPRequest, (void **)&sx) == S_OK && sx);
    if (sx) {
        VARIANT o; VariantInit(&o);
        CHECK(IServerXMLHTTPRequest_getOption(sx, SXH_OPTION_URL_CODEPAGE, &o) == S_OK && o.vt == VT_I4 && o.lVal == 65001);
        CHECK(IServerXMLHTTPRequest_getOption(sx, 99, &o) == E_INVALIDARG);
        CHECK(IServerXMLHTTPRequest_getOption(sx, SXH_OPTION_URL, NULL) == E_INVALIDARG);
        CHECK(IServerXMLHTTPRequest_setTimeouts(sx, -2, 0, 0, 0) == E_INVALIDARG);
        CHECK(IServerXMLHTTPRequest_setTimeouts(sx, 1000, 1000, 1000, 1000) == S_OK);
        VARIANT_BOOL ok = VARIANT_TRUE;
        swprintf(url, 128, L"http://127.0.0.1:%hs/hello", port); SysFreeString(u); u = SysAllocString(url);
        CHECK(IServerXMLHTTPRequest_open(sx, m, u, vf, ve, ve) == S_OK && IServerXMLHTTPRequest_send(sx, ve) == S_OK);
        CHECK(IServerXMLHTTPRequest_waitForResponse(sx, ve, &ok) == S_OK && ok == VARIANT_TRUE);
        CHECK(IServerXMLHTTPRequest_getOption(sx, SXH_OPTION_URL, &o) == S_OK && o.vt == VT_BSTR && beq(o.bstrVal, url)); VariantClear(&o);
        SysFreeString(u); u = SysAllocString(L"http://127.0.0.1:1/x");   /* nothing listens on port 1 */
        CHECK(IServerXMLHTTPRequest_open(sx, m, u, vf, ve, ve) == S_OK && IServerXMLHTTPRequest_send(sx, ve) == (HRESULT)0x80072EFD);
        CHECK(IServerXMLHTTPRequest_get_status(sx, &st) == (HRESULT)0xc00c023f);
        IServerXMLHTTPRequest_Release(sx);
    }
    SysFreeString(m); SysFreeString(u); SysFreeString(hn); SysFreeString(hv); SysFreeString(xt); SysFreeString(none);
}

/* XMLSchemaCache60: XSD schemas for validate() and validateOnParse */
static void test_schema_cache(void)
{
    static const WCHAR xsd[] = L"<xs:schema xmlns:xs=\"http://www.w3.org/2001/XMLSchema\" targetNamespace=\"urn:cfg\" elementFormDefault=\"qualified\">"
        L"<xs:element name=\"cfg\"><xs:complexType><xs:sequence><xs:element name=\"w\" type=\"xs:int\"/></xs:sequence></xs:complexType></xs:element></xs:schema>";
    IXMLDOMSchemaCollection2 *c = NULL;
    IXMLDOMDocument2 *s = new_doc(&CLSID_DOMDocument60), *d = new_doc(&CLSID_DOMDocument60);
    BSTR ns = SysAllocString(L"urn:cfg"), other = SysAllocString(L"urn:other"), b = NULL;
    LONG n = -1;
    CHECK(CoCreateInstance(&CLSID_XMLSchemaCache60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMSchemaCollection2, (void **)&c) == S_OK && c);
    if (!c || !s || !d) return;
    CHECK(load_str(s, xsd) == S_OK);
    VARIANT v; VariantInit(&v); v.vt = VT_DISPATCH; v.pdispVal = (IDispatch *)s;
    CHECK(IXMLDOMSchemaCollection2_add(c, other, v) == E_FAIL);   /* targetNamespace differs */
    CHECK(IXMLDOMSchemaCollection2_add(c, ns, v) == S_OK);
    CHECK(IXMLDOMSchemaCollection2_get_length(c, &n) == S_OK && n == 1);
    CHECK(IXMLDOMSchemaCollection2_get_length(c, NULL) == E_POINTER);
    CHECK(IXMLDOMSchemaCollection2_get_namespaceURI(c, 0, &b) == S_OK && beq(b, L"urn:cfg")); SysFreeString(b);
    b = (BSTR)1;
    CHECK(IXMLDOMSchemaCollection2_get_namespaceURI(c, 1, &b) == E_FAIL && b == (BSTR)1);
    CHECK(IXMLDOMSchemaCollection2_get_namespaceURI(c, 0, NULL) == E_POINTER);
    CHECK(IXMLDOMSchemaCollection2_remove(c, ns) == E_NOTIMPL);   /* 6.0 */
    /* a schema document that is no schema */
    IXMLDOMDocument2 *junk = new_doc(&CLSID_DOMDocument60);
    CHECK(load_str(junk, L"<xs:schema xmlns:xs=\"http://www.w3.org/2001/XMLSchema\" targetNamespace=\"urn:j\"><xs:element/></xs:schema>") == S_OK);
    BSTR jn = SysAllocString(L"urn:j");
    v.pdispVal = (IDispatch *)junk;
    CHECK(IXMLDOMSchemaCollection2_add(c, jn, v) == E_FAIL);
    SysFreeString(jn); IXMLDOMDocument2_Release(junk);
    v.vt = VT_I4; v.lVal = 1;
    CHECK(IXMLDOMSchemaCollection2_add(c, ns, v) == E_INVALIDARG);
    /* the document: schemas round trip, validate against them */
    VARIANT sv; VariantInit(&sv);
    CHECK(IXMLDOMDocument2_get_schemas(d, &sv) == S_FALSE && sv.vt == VT_NULL);
    v.vt = VT_DISPATCH; v.pdispVal = (IDispatch *)c;
    CHECK(IXMLDOMDocument2_putref_schemas(d, v) == S_OK);
    CHECK(IXMLDOMDocument2_get_schemas(d, &sv) == S_OK && sv.vt == VT_DISPATCH && sv.pdispVal == (IDispatch *)c); VariantClear(&sv);
    v.vt = VT_DISPATCH; v.pdispVal = (IDispatch *)s;   /* not a schema cache */
    CHECK(IXMLDOMDocument2_putref_schemas(d, v) == E_FAIL);
    CHECK(load_str(d, L"<cfg xmlns=\"urn:cfg\"><w>12</w></cfg>") == S_OK);
    IXMLDOMParseError *pe = NULL; LONG code = -1;
    CHECK(IXMLDOMDocument2_validate(d, &pe) == S_OK && pe && IXMLDOMParseError_get_errorCode(pe, &code) == S_FALSE && code == 0);
    if (pe) IXMLDOMParseError_Release(pe); pe = NULL;
    /* validateOnParse: an invalid document does not load */
    CHECK(load_str(d, L"<cfg xmlns=\"urn:cfg\"><w>twelve</w></cfg>") == S_FALSE && parse_code(d, NULL) == (LONG)0xC00CE225);
    /* off: it loads and validate() reports it */
    CHECK(IXMLDOMDocument2_put_validateOnParse(d, VARIANT_FALSE) == S_OK);
    CHECK(load_str(d, L"<cfg xmlns=\"urn:cfg\"><w>twelve</w></cfg>") == S_OK);
    CHECK(IXMLDOMDocument2_validate(d, &pe) == S_FALSE && pe && IXMLDOMParseError_get_errorCode(pe, &code) == S_OK && code == (LONG)0xC00CE225);
    if (pe) IXMLDOMParseError_Release(pe); pe = NULL;
    /* a namespace without a schema */
    CHECK(load_str(d, L"<x xmlns=\"urn:none\"/>") == S_OK);
    CHECK(IXMLDOMDocument2_validate(d, &pe) == S_FALSE && pe && IXMLDOMParseError_get_errorCode(pe, &code) == S_OK && code == (LONG)0xC00CE224);
    if (pe) IXMLDOMParseError_Release(pe);
    /* NULL clears; the cache outlives the document's reference */
    VariantInit(&v); v.vt = VT_NULL;
    CHECK(IXMLDOMDocument2_putref_schemas(d, v) == S_OK && IXMLDOMDocument2_get_schemas(d, &sv) == S_FALSE);
    IXMLDOMSchemaCollection2_Release(c);
    IXMLDOMDocument2_Release(s); IXMLDOMDocument2_Release(d);
    SysFreeString(ns); SysFreeString(other);
}

/* documents created and freed on several threads at once (the wrapper registry was updated
 * without the lock in CoCreateInstance - bug) */
static DWORD WINAPI create_thread(void *arg)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    for (int i = 0; i < 2000; i++) {
        IXMLDOMDocument2 *d = NULL;
        if (CoCreateInstance(&CLSID_FreeThreadedDOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&d) != S_OK || !d) { InterlockedIncrement((LONG *)arg); continue; }
        BSTR x = SysAllocString(L"<a><b/></a>"); VARIANT_BOOL ok;
        if (IXMLDOMDocument2_loadXML(d, x, &ok) != S_OK) InterlockedIncrement((LONG *)arg);
        SysFreeString(x);
        IXMLDOMDocument2_Release(d);
    }
    CoUninitialize();
    return 0;
}
/* xs:import reads the imported schema file, but nothing that file references through an entity or DTD
 * (bug: libxml2 parses imports with NOENT, so an imported schema pulled in another host file) */
static void test_schema_imports(void)
{
    char tmp[MAX_PATH], p[MAX_PATH + 64], buf[1024]; WCHAR w[MAX_PATH + 64];
    GetTempPathA(MAX_PATH, tmp);
#define TMPF(name) (snprintf(p, sizeof p, "%s%s", tmp, name), p)
    write_file(TMPF("msx_bad.txt"), "<<< not XML: reading it breaks the schema");
    static const char *imp_fmt = "<!DOCTYPE xs:schema [<!ENTITY e SYSTEM \"msx_bad.txt\">]>"
        "<xs:schema xmlns:xs=\"http://www.w3.org/2001/XMLSchema\" targetNamespace=\"urn:b\">"
        "<xs:annotation><xs:documentation>%s</xs:documentation></xs:annotation>"
        "<xs:simpleType name=\"t\"><xs:restriction base=\"xs:string\"><xs:enumeration value=\"plain\"/></xs:restriction></xs:simpleType></xs:schema>";
    snprintf(buf, sizeof buf, imp_fmt, "&e;"); write_file(TMPF("msx_b.xsd"), buf);
    snprintf(buf, sizeof buf, imp_fmt, "doc"); write_file(TMPF("msx_c.xsd"), buf);   /* a DOCTYPE, no reference */
    static const char *main_fmt = "<xs:schema xmlns:xs=\"http://www.w3.org/2001/XMLSchema\" xmlns:b=\"urn:b\" targetNamespace=\"urn:a\">"
        "<xs:import namespace=\"urn:b\" schemaLocation=\"%s\"/><xs:element name=\"v\" type=\"b:t\"/></xs:schema>";
    snprintf(buf, sizeof buf, main_fmt, "msx_b.xsd"); write_file(TMPF("msx_a.xsd"), buf);
    snprintf(buf, sizeof buf, main_fmt, "msx_c.xsd"); write_file(TMPF("msx_a2.xsd"), buf);
    CLSID c30;
    CHECK(CLSIDFromProgID(L"Msxml2.XMLSchemaCache.3.0", &c30) == S_OK);
    /* 3.0: the import loads, the entity is not read; 6.0: ProhibitDTD rejects the imported schema */
    for (int pass = 0; pass < 2; pass++) {
        IXMLDOMSchemaCollection2 *c = NULL;
        CHECK(CoCreateInstance(pass ? &CLSID_XMLSchemaCache60 : &c30, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMSchemaCollection2, (void **)&c) == S_OK && c);
        if (!c) continue;
        MultiByteToWideChar(CP_ACP, 0, TMPF(pass ? "msx_a2.xsd" : "msx_a.xsd"), -1, w, MAX_PATH + 64);
        BSTR ns = SysAllocString(L"urn:a");
        VARIANT v; VariantInit(&v); v.vt = VT_BSTR; v.bstrVal = SysAllocString(w);
        HRESULT hr = IXMLDOMSchemaCollection2_add(c, ns, v), vr = S_FALSE;
        VariantClear(&v); SysFreeString(ns);
        if (hr == S_OK) {
            IXMLDOMDocument2 *d = new_doc(&CLSID_DOMDocument60);
            VARIANT sc; VariantInit(&sc); sc.vt = VT_DISPATCH; sc.pdispVal = (IDispatch *)c;
            IXMLDOMParseError *pe = NULL;
            CHECK(IXMLDOMDocument2_put_validateOnParse(d, VARIANT_FALSE) == S_OK && IXMLDOMDocument2_putref_schemas(d, sc) == S_OK);
            CHECK(load_str(d, L"<v xmlns=\"urn:a\">plain</v>") == S_OK);
            vr = IXMLDOMDocument2_validate(d, &pe);
            if (pe) IXMLDOMParseError_Release(pe);
            IXMLDOMDocument2_Release(d);
        }
        if (!pass) CHECK(hr == S_OK && vr == S_OK);
        else CHECK(vr != S_OK);
        IXMLDOMSchemaCollection2_Release(c);
    }
    const char *files[] = { "msx_bad.txt", "msx_b.xsd", "msx_c.xsd", "msx_a.xsd", "msx_a2.xsd" };
    for (int i = 0; i < 5; i++) DeleteFileA(TMPF(files[i]));
#undef TMPF
}

/* deep documents on a thread with a 1 MB stack: 3.0 has no MaxElementDepth, libxml2's 2048 levels are the
 * cap (deeper ones fail to load, never crash), and everything that walks the tree works at that depth */
static DWORD WINAPI deep_thread(void *arg)
{
    LONG *errors = arg;
    CoInitialize(NULL);
    IXMLDOMDocument2 *d = new_doc(&clsid_doc30), *t = new_doc(&clsid_doc30);
    WCHAR *x2048 = nested(2048), *x2049 = nested(2049);
    BSTR s = NULL, q = SysAllocString(L"//a");
    IXMLDOMNode *c = NULL; IXMLDOMNodeList *l = NULL; IXMLDOMElement *e = NULL; LONG n = 0;
#define DCHECK(x) do { if (!(x)) { printf("FAIL deep line %d: %s\n", __LINE__, #x); InterlockedIncrement(errors); } } while (0)
    DCHECK(load_str(d, x2049) == S_FALSE && parse_code(d, NULL) != 0);
    DCHECK(load_str(d, x2048) == S_OK);
    DCHECK(IXMLDOMDocument2_get_xml(d, &s) == S_OK && s && SysStringLen(s) >= 2048 * 7 - 8); SysFreeString(s); s = NULL;
    DCHECK(IXMLDOMDocument2_cloneNode(d, VARIANT_TRUE, &c) == S_OK && c); if (c) IXMLDOMNode_Release(c);
    DCHECK(IXMLDOMDocument2_selectNodes(d, q, &l) == S_OK && IXMLDOMNodeList_get_length(l, &n) == S_OK && n == 2048); if (l) IXMLDOMNodeList_Release(l);
    DCHECK(load_str(t, L"<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:template match=\"/\">x</xsl:template>"
        L"<xsl:template name=\"f\"><x><xsl:call-template name=\"f\"/></x></xsl:template></xsl:stylesheet>") == S_OK);
    DCHECK(IXMLDOMDocument2_get_documentElement(d, &e) == S_OK && e);
    if (e) {
        HRESULT hr = IXMLDOMElement_transformNode(e, (IXMLDOMNode *)t, &s);   /* copies the 2048-level subtree */
        DCHECK(hr == S_OK || hr == E_NOTIMPL); SysFreeString(s); s = NULL;
        IXMLDOMElement_Release(e);
    }
    /* unbounded template recursion stops with an error */
    DCHECK(load_str(t, L"<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:template match=\"/\"><xsl:call-template name=\"f\"/></xsl:template>"
        L"<xsl:template name=\"f\"><x><xsl:call-template name=\"f\"/></x></xsl:template></xsl:stylesheet>") == S_OK);
    HRESULT hr = IXMLDOMDocument2_transformNode(d, (IXMLDOMNode *)t, &s);
    DCHECK(hr == E_FAIL || hr == E_NOTIMPL); SysFreeString(s);
#undef DCHECK
    SysFreeString(q); free(x2048); free(x2049);
    IXMLDOMDocument2_Release(t); IXMLDOMDocument2_Release(d);
    CoUninitialize();
    return 0;
}
static void test_deep(void)
{
    LONG errors = 0;
    HANDLE th = CreateThread(NULL, 1 << 20, deep_thread, &errors, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(th && WaitForSingleObject(th, 60000) == WAIT_OBJECT_0);
    if (th) CloseHandle(th);
    CHECK(errors == 0);
}

static void test_threads(void)
{
    LONG errors = 0; HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, create_thread, &errors, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, INFINITE);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CHECK(errors == 0);
}

/* load() from the program's own stream: up to its end position from where it stands, no Read at or past its end (bug:
 * 64 KiB Reads until one returned nothing, a Read at the end; a stream over an array asserts there, the Guild Wars 2
 * class). Without seeking, Stat's size is only a hint and reading goes on until a Read returns nothing or S_FALSE
 * (bug: a Stat understating the length truncated the document). */
static void test_load_strict_stream(void)
{
    static const char xml[] = "<?xml version=\"1.0\"?><r a=\"1\"><c>text</c></r>";
    IXMLDOMDocument2 *d = new_doc(&CLSID_DOMDocument60);
    if (!d) return;
    for (int how = 0; how < 10; how++) {
        /* 0: whole, 1: from 5 bytes in (the stream's position is where the document starts), 2: Stat says 0,
         * 3: Stat fails, 4: Stat says 10 bytes too few (the end position wins), 5: no Seek and Stat says 10 too few
         * (a wrapper passing its container's Stat through: read on past the hint), 6: no Seek, Stat exact (the
         * accepted Read at the end), 7: no Seek, Stat says 2^64-1, 8: no Seek, Stat fails (read to the end),
         * 9: SET Seeks refused (back to the start position relative to the end) */
        strict_stream t; strict_stream_init(&t, xml, sizeof xml - 1);
        static char shifted[sizeof xml + 5];
        if (how == 1) { memcpy(shifted, "junk ", 5); memcpy(shifted + 5, xml, sizeof xml - 1); strict_stream_init(&t, shifted, sizeof xml - 1 + 5); t.pos = 5; }
        if (how == 2) { t.stat_override = TRUE; t.stat_size = 0; t.strict_cross = FALSE; }
        if (how == 3) { t.stat_hr = E_NOTIMPL; t.strict_cross = FALSE; }
        if (how == 4) { t.stat_override = TRUE; t.stat_size = sizeof xml - 1 - 10; }
        if (how >= 5 && how <= 8) { t.seek_hr = E_NOTIMPL; t.strict_cross = FALSE; t.stat_override = TRUE; }
        if (how == 5) t.stat_size = sizeof xml - 1 - 10;
        if (how == 6) t.stat_size = sizeof xml - 1;
        if (how == 7) t.stat_size = ~0ull;
        if (how == 8) t.stat_hr = STG_E_ACCESSDENIED;
        if (how == 9) t.seek_set_hr = STG_E_INVALIDFUNCTION;
        VARIANT v; VariantInit(&v); v.vt = VT_UNKNOWN; v.punkVal = (IUnknown *)&t.iface;
        VARIANT_BOOL ok = VARIANT_FALSE;
        CHECK(IXMLDOMDocument2_load(d, v, &ok) == S_OK && ok == VARIANT_TRUE);
        BSTR s = NULL;
        CHECK(IXMLDOMDocument2_get_xml(d, &s) == S_OK && s && wcsstr(s, L"<c>text</c>")); SysFreeString(s);
        if (how == 6) CHECK(t.bad_reads <= 1 && t.bad_seeks == 0);
        else if (how == 2 || how == 3) CHECK(t.bad_seeks == 0);
        else {
            if (!strict_stream_ok(&t)) printf("load %d: %d bad reads of %d\n", how, t.bad_reads, t.reads);
            CHECK(strict_stream_ok(&t));
        }
        CHECK(t.pos == sizeof xml - 1 + (how == 1 ? 5 : 0));   /* all of it read */
        CHECK(t.ref == 1);
    }
    IXMLDOMDocument2_Release(d);
}
/* regression: detached parent+child double-free on Document::destroy, cross-document adopt
 * wrapper rebinding, and invalid SAFEARRAY bounds validation */
static void test_detached_and_adopt(void)
{
    /* 1. detached parent + child + grandchild destroyed cleanly with document (no double-free) */
    for (int iter = 0; iter < 64; iter++) {
        IXMLDOMDocument2 *d = new_doc(&CLSID_DOMDocument60);
        IXMLDOMElement *p = NULL, *c = NULL, *g = NULL;
        IXMLDOMNode *out = NULL;
        BSTR np = SysAllocString(L"parent"), nc = SysAllocString(L"child"), ng = SysAllocString(L"grand");
        CHECK(IXMLDOMDocument2_createElement(d, np, &p) == S_OK && p);
        CHECK(IXMLDOMDocument2_createElement(d, nc, &c) == S_OK && c);
        CHECK(IXMLDOMDocument2_createElement(d, ng, &g) == S_OK && g);
        CHECK(IXMLDOMElement_appendChild(p, (IXMLDOMNode *)c, &out) == S_OK);
        if (out) { IXMLDOMNode_Release(out); out = NULL; }
        CHECK(IXMLDOMElement_appendChild(c, (IXMLDOMNode *)g, &out) == S_OK);
        if (out) { IXMLDOMNode_Release(out); out = NULL; }
        SysFreeString(np); SysFreeString(nc); SysFreeString(ng);
        IXMLDOMElement_Release(g);
        IXMLDOMElement_Release(c);
        IXMLDOMElement_Release(p);
        IXMLDOMDocument2_Release(d);
    }

    /* 2. cross-document adopt: detached subtree in doc1 adopted into doc2 must rebind ownerDocument
     * and survive releasing doc1, and doc2 releasing before child wrappers */
    {
        IXMLDOMDocument2 *d1 = new_doc(&CLSID_DOMDocument60);
        IXMLDOMDocument2 *d2 = new_doc(&CLSID_DOMDocument60);
        CHECK(load_str(d2, L"<root/>") == S_OK);
        IXMLDOMElement *root2 = NULL, *p = NULL, *c = NULL;
        IXMLDOMNode *out = NULL;
        IXMLDOMNamedNodeMap *attrs = NULL;
        IXMLDOMNodeList *kids = NULL;
        IXMLDOMSelection *kids_sel = NULL, *kids_clone = NULL;
        BSTR np = SysAllocString(L"adopted"), nc = SysAllocString(L"sub"), txt = SysAllocString(L"ok");
        BSTR ak = SysAllocString(L"k");
        VARIANT av; VariantInit(&av); av.vt = VT_BSTR; av.bstrVal = SysAllocString(L"v");
        CHECK(IXMLDOMDocument2_get_documentElement(d2, &root2) == S_OK && root2);
        CHECK(IXMLDOMDocument2_createElement(d1, np, &p) == S_OK && p);
        CHECK(IXMLDOMElement_setAttribute(p, ak, av) == S_OK);
        CHECK(IXMLDOMDocument2_createElement(d1, nc, &c) == S_OK && c);
        CHECK(IXMLDOMElement_put_text(c, txt) == S_OK);
        CHECK(IXMLDOMElement_appendChild(p, (IXMLDOMNode *)c, &out) == S_OK);
        if (out) { IXMLDOMNode_Release(out); out = NULL; }
        /* High #3: obtain AttrMap and live NodeList (plus clone) BEFORE cross-document adoption */
        CHECK(IXMLDOMElement_get_attributes(p, &attrs) == S_OK && attrs);
        CHECK(IXMLDOMElement_get_childNodes(p, &kids) == S_OK && kids);
        if (kids && IXMLDOMNodeList_QueryInterface(kids, &IID_IXMLDOMSelection, (void **)&kids_sel) == S_OK) {
            CHECK(IXMLDOMSelection_clone(kids_sel, &kids_clone) == S_OK && kids_clone);
            IXMLDOMSelection_Release(kids_sel);
        }
        /* adopt detached p->c from d1 into d2's root */
        CHECK(IXMLDOMElement_appendChild(root2, (IXMLDOMNode *)p, &out) == S_OK);
        if (out) { IXMLDOMNode_Release(out); out = NULL; }
        /* destroy d1 completely while p, c, attrs, kids live in d2 */
        IXMLDOMDocument2_Release(d1);
        d1 = NULL;
        IXMLDOMDocument *op = NULL, *oc = NULL, *oa = NULL, *ok1 = NULL;
        CHECK(IXMLDOMElement_get_ownerDocument(p, &op) == S_OK && op != NULL);
        CHECK(IXMLDOMElement_get_ownerDocument(c, &oc) == S_OK && oc != NULL);
        IUnknown *u2 = NULL, *up = NULL, *uc = NULL, *ua = NULL, *uk1 = NULL;
        IXMLDOMDocument2_QueryInterface(d2, &IID_IUnknown, (void **)&u2);
        if (op) IXMLDOMDocument_QueryInterface(op, &IID_IUnknown, (void **)&up);
        if (oc) IXMLDOMDocument_QueryInterface(oc, &IID_IUnknown, (void **)&uc);
        CHECK(u2 && up == u2 && uc == u2);
        /* AttrMap and live NodeList must dynamically see doc2 (never UAF dead doc1) */
        if (attrs) {
            IXMLDOMNode *an = NULL, *rem = NULL;
            CHECK(IXMLDOMNamedNodeMap_getNamedItem(attrs, ak, &an) == S_OK && an);
            if (an) {
                CHECK(IXMLDOMNode_get_ownerDocument(an, &oa) == S_OK && oa);
                if (oa) IXMLDOMDocument_QueryInterface(oa, &IID_IUnknown, (void **)&ua);
                CHECK(ua == u2);
                IXMLDOMNode_Release(an);
            }
            CHECK(IXMLDOMNamedNodeMap_removeNamedItem(attrs, ak, &rem) == S_OK && rem);
            if (rem) IXMLDOMNode_Release(rem);
        }
        if (kids) {
            IXMLDOMNode *kn = NULL;
            CHECK(IXMLDOMNodeList_get_item(kids, 0, &kn) == S_OK && kn);
            if (kn) {
                CHECK(IXMLDOMNode_get_ownerDocument(kn, &ok1) == S_OK && ok1);
                if (ok1) IXMLDOMDocument_QueryInterface(ok1, &IID_IUnknown, (void **)&uk1);
                CHECK(uk1 == u2);
                IXMLDOMNode_Release(kn);
            }
        }
        if (u2) IUnknown_Release(u2);
        if (up) IUnknown_Release(up);
        if (uc) IUnknown_Release(uc);
        if (ua) IUnknown_Release(ua);
        if (uk1) IUnknown_Release(uk1);
        if (op) IXMLDOMDocument_Release(op);
        if (oc) IXMLDOMDocument_Release(oc);
        if (oa) IXMLDOMDocument_Release(oa);
        if (ok1) IXMLDOMDocument_Release(ok1);
        BSTR got = NULL;
        CHECK(IXMLDOMElement_get_text(c, &got) == S_OK && beq(got, L"ok"));
        SysFreeString(got);
        /* release d2, root2, p, c before attrs/kids/kids_clone to verify view objects keep subtree + doc2 alive */
        IXMLDOMDocument2_Release(d2);
        got = NULL;
        CHECK(IXMLDOMElement_get_text(p, &got) == S_OK && beq(got, L"ok"));
        SysFreeString(got);
        VariantClear(&av);
        SysFreeString(ak); SysFreeString(np); SysFreeString(nc); SysFreeString(txt);
        IXMLDOMElement_Release(c);
        IXMLDOMElement_Release(p);
        IXMLDOMElement_Release(root2);
        LONG len_a = -1, len_k = -1, len_kc = -1;
        if (attrs) { CHECK(IXMLDOMNamedNodeMap_get_length(attrs, &len_a) == S_OK && len_a == 0); IXMLDOMNamedNodeMap_Release(attrs); }
        if (kids) { CHECK(IXMLDOMNodeList_get_length(kids, &len_k) == S_OK && len_k == 1); IXMLDOMNodeList_Release(kids); }
        if (kids_clone) { CHECK(IXMLDOMSelection_get_length(kids_clone, &len_kc) == S_OK && len_kc == 1); IXMLDOMSelection_Release(kids_clone); }
    }

    /* 3. invalid SAFEARRAY (cDims == 0, cDims == 2, cbElements != 1, or non-empty with pvData == NULL) rejected safely */
    {
        IXMLDOMDocument2 *d = new_doc(&CLSID_DOMDocument60);
        SAFEARRAY bad0;
        memset(&bad0, 0, sizeof bad0);
        SAFEARRAY bad_null;
        memset(&bad_null, 0, sizeof bad_null);
        bad_null.cDims = 1;
        bad_null.cbElements = 1;
        bad_null.rgsabound[0].cElements = 4;
        bad_null.pvData = NULL;
        BYTE dummy[4] = { '<', 'a', '/', '>' };
        SAFEARRAY bad_cb;
        memset(&bad_cb, 0, sizeof bad_cb);
        bad_cb.cDims = 1;
        bad_cb.cbElements = 0;
        bad_cb.rgsabound[0].cElements = 4;
        bad_cb.pvData = dummy;
        SAFEARRAYBOUND b2d[2] = { { 2, 0 }, { 2, 0 } };
        SAFEARRAY *sa2d = SafeArrayCreate(VT_UI1, 2, b2d);
        VARIANT v; VARIANT_BOOL ok = VARIANT_TRUE;
        VariantInit(&v); v.vt = VT_ARRAY | VT_UI1; v.parray = &bad0;
        CHECK(IXMLDOMDocument2_load(d, v, &ok) != S_OK && ok == VARIANT_FALSE);
        v.parray = &bad_null; ok = VARIANT_TRUE;
        CHECK(IXMLDOMDocument2_load(d, v, &ok) != S_OK && ok == VARIANT_FALSE);
        v.parray = &bad_cb; ok = VARIANT_TRUE;
        CHECK(IXMLDOMDocument2_load(d, v, &ok) != S_OK && ok == VARIANT_FALSE);
        v.parray = sa2d; ok = VARIANT_TRUE;
        CHECK(IXMLDOMDocument2_load(d, v, &ok) != S_OK && ok == VARIANT_FALSE);
        CHECK(load_str(d, L"<r xmlns:dt='urn:schemas-microsoft-com:datatypes' dt:dt='bin.base64'/>") == S_OK);
        IXMLDOMElement *root = NULL;
        CHECK(IXMLDOMDocument2_get_documentElement(d, &root) == S_OK && root);
        if (root) {
            v.parray = &bad0;
            CHECK(IXMLDOMElement_put_nodeTypedValue(root, v) == E_INVALIDARG);
            v.parray = &bad_null;
            CHECK(IXMLDOMElement_put_nodeTypedValue(root, v) == E_INVALIDARG);
            v.parray = &bad_cb;
            CHECK(IXMLDOMElement_put_nodeTypedValue(root, v) == E_INVALIDARG);
            v.parray = sa2d;
            CHECK(IXMLDOMElement_put_nodeTypedValue(root, v) == E_INVALIDARG);
            IXMLDOMElement_Release(root);
        }
        SafeArrayDestroy(sa2d);
        IXMLDOMDocument2_Release(d);
    }
}

/* Regression tests for Topic 401:
 *  - DOMDocument::load(IStream) / save(IStream) / XSLT transform(IStream) release msx_lock before invoking guest IStream
 *  - XMLHTTP send(IStream) / put_onreadystatechange release mu before invoking guest IStream / sink->Release */
static DWORD WINAPI msxml_reent_doc_worker(void *arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IXMLDOMDocument2 *d = new_doc(&CLSID_DOMDocument60);
    DWORD rc = 1;
    if (d) {
        BSTR xml = SysAllocString(L"<probe v=\"ok\"/>");
        VARIANT_BOOL ok = VARIANT_FALSE;
        if (IXMLDOMDocument2_loadXML(d, xml, &ok) == S_OK && ok == VARIANT_TRUE) {
            BSTR out = NULL;
            if (IXMLDOMDocument2_get_xml(d, &out) == S_OK && out && wcsstr(out, L"probe")) rc = 0;
            SysFreeString(out);
        }
        SysFreeString(xml);
        IXMLDOMDocument2_Release(d);
    }
    CoUninitialize();
    return rc;
}

typedef struct {
    IStream iface;
    LONG refs;
    const char *src;
    size_t len, pos;
    char dst[4096];
    size_t dlen;
    int fail_read;
    LONG reenter_read, reenter_write;
    LONG worker_ok;
    DWORD (WINAPI *worker_fn)(void *);
    void *worker_arg;
} reent_msx_stream;

static HRESULT WINAPI rms_qi(IStream *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IStream) || IsEqualIID(iid, &IID_ISequentialStream)) {
        IStream_AddRef(s); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rms_addref(IStream *s) { return (ULONG)InterlockedIncrement(&((reent_msx_stream *)s)->refs); }
static ULONG WINAPI rms_release(IStream *s) { return (ULONG)InterlockedDecrement(&((reent_msx_stream *)s)->refs); }
static void rms_run_worker(reent_msx_stream *a)
{
    HANDLE th = CreateThread(NULL, 0, a->worker_fn, a->worker_arg, 0, NULL);
    if (th) {
        DWORD w = WaitForSingleObject(th, 5000);
        DWORD ec = 99;
        if (w == WAIT_OBJECT_0) GetExitCodeThread(th, &ec);
        CloseHandle(th);
        if (w == WAIT_OBJECT_0 && ec == 0) InterlockedIncrement(&a->worker_ok);
    }
}
static HRESULT WINAPI rms_read(IStream *s, void *p, ULONG n, ULONG *got)
{
    reent_msx_stream *a = (reent_msx_stream *)s;
    if (InterlockedExchange(&a->reenter_read, 0)) rms_run_worker(a);
    if (a->fail_read) { if (got) *got = 0; return E_ABORT; }
    size_t k = a->pos < a->len ? a->len - a->pos : 0;
    if (k > n) k = n;
    if (k) memcpy(p, a->src + a->pos, k);
    a->pos += k;
    if (got) *got = (ULONG)k;
    return k == n ? S_OK : S_FALSE;
}
static HRESULT WINAPI rms_write(IStream *s, const void *p, ULONG n, ULONG *put)
{
    reent_msx_stream *a = (reent_msx_stream *)s;
    if (InterlockedExchange(&a->reenter_write, 0)) rms_run_worker(a);
    size_t k = a->dlen < sizeof a->dst ? sizeof a->dst - a->dlen : 0;
    if (k > n) k = n;
    if (k) { memcpy(a->dst + a->dlen, p, k); a->dlen += k; }
    if (put) *put = n;
    return S_OK;
}
static HRESULT WINAPI rms_seek(IStream *s, LARGE_INTEGER off, DWORD origin, ULARGE_INTEGER *np)
{
    reent_msx_stream *a = (reent_msx_stream *)s;
    LONGLONG base = origin == STREAM_SEEK_SET ? 0 : origin == STREAM_SEEK_CUR ? (LONGLONG)a->pos : (LONGLONG)a->len;
    if (base + off.QuadPart < 0) return STG_E_INVALIDFUNCTION;
    a->pos = (size_t)(base + off.QuadPart);
    if (np) np->QuadPart = a->pos;
    return S_OK;
}
static HRESULT WINAPI rms_notimpl(IStream *s) { (void)s; return E_NOTIMPL; }
static IStreamVtbl rms_vtbl = { rms_qi, rms_addref, rms_release, rms_read, rms_write, rms_seek,
    (void *)rms_notimpl, (void *)rms_notimpl, (void *)rms_notimpl, (void *)rms_notimpl,
    (void *)rms_notimpl, (void *)rms_notimpl, (void *)rms_notimpl, (void *)rms_notimpl };

static DWORD WINAPI xhr_reent_worker(void *arg)
{
    IXMLHTTPRequest *req = (IXMLHTTPRequest *)arg;
    LONG st = -1;
    return (IXMLHTTPRequest_get_readyState(req, &st) == S_OK && st >= 0) ? 0 : 1;
}

typedef struct {
    IDispatch iface;
    LONG refs;
    IXMLHTTPRequest *req;
    LONG reenter_on_release;
    LONG worker_ok;
} reent_sink;
static HRESULT WINAPI rsink_qi(IDispatch *d, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDispatch)) { IDispatch_AddRef(d); *out = d; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rsink_addref(IDispatch *d) { return (ULONG)InterlockedIncrement(&((reent_sink *)d)->refs); }
static ULONG WINAPI rsink_release(IDispatch *d)
{
    reent_sink *s = (reent_sink *)d;
    LONG r = InterlockedDecrement(&s->refs);
    if (InterlockedExchange(&s->reenter_on_release, 0)) {
        HANDLE th = CreateThread(NULL, 0, xhr_reent_worker, s->req, 0, NULL);
        if (th) {
            DWORD w = WaitForSingleObject(th, 5000);
            DWORD ec = 99;
            if (w == WAIT_OBJECT_0) GetExitCodeThread(th, &ec);
            CloseHandle(th);
            if (w == WAIT_OBJECT_0 && ec == 0) InterlockedIncrement(&s->worker_ok);
        }
    }
    return (ULONG)r;
}
static HRESULT WINAPI rsink_gtic(IDispatch *d, UINT *n) { (void)d; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI rsink_gti(IDispatch *d, UINT i, LCID l, ITypeInfo **t) { (void)d; (void)i; (void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI rsink_ids(IDispatch *d, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)d; (void)r; (void)n; (void)c; (void)l; (void)id; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI rsink_inv(IDispatch *d, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *ae)
{
    (void)d; (void)id; (void)r; (void)l; (void)f; (void)p; (void)res; (void)e; (void)ae;
    return S_OK;
}
static IDispatchVtbl rsink_vtbl = { rsink_qi, rsink_addref, rsink_release, rsink_gtic, rsink_gti, rsink_ids, rsink_inv };

/* Regression for Topic 401 H1: same-thread reentrant put_output(VT_EMPTY) inside input->AddRef()
 * during IXSLProcessor::transform must not UAF the old output stream */
typedef struct {
    IStream iface;
    LONG refs;
    LONG *freed_flag;
    LONG *uaf_flag;
} heap_out_stream;
static HRESULT WINAPI hos_qi(IStream *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IStream) || IsEqualIID(iid, &IID_ISequentialStream)) {
        IStream_AddRef(s); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI hos_addref(IStream *s)
{
    heap_out_stream *h = (heap_out_stream *)s;
    LONG r = InterlockedIncrement(&h->refs);
    if (r <= 1 && h->uaf_flag) InterlockedIncrement(h->uaf_flag);
    return (ULONG)r;
}
static ULONG WINAPI hos_release(IStream *s)
{
    heap_out_stream *h = (heap_out_stream *)s;
    LONG r = InterlockedDecrement(&h->refs);
    if (r == 0) {
        if (h->freed_flag) InterlockedIncrement(h->freed_flag);
        memset(h, 0xDD, sizeof *h);
        HeapFree(GetProcessHeap(), 0, h);
    }
    return (ULONG)r;
}
static HRESULT WINAPI hos_write(IStream *s, const void *p, ULONG n, ULONG *put)
{
    (void)s; (void)p;
    if (put) *put = n;
    return S_OK;
}
static IStreamVtbl hos_vtbl = { hos_qi, hos_addref, hos_release, (void *)rms_notimpl, hos_write, (void *)rms_notimpl,
    (void *)rms_notimpl, (void *)rms_notimpl, (void *)rms_notimpl, (void *)rms_notimpl,
    (void *)rms_notimpl, (void *)rms_notimpl, (void *)rms_notimpl, (void *)rms_notimpl };

typedef struct {
    IUnknown iface;
    LONG refs;
    IXMLDOMDocument2 *inner;
    IXSLProcessor *proc;
    LONG return_self_on_qi;
    LONG clear_output_on_addref;
    LONG put_output_hr;
} reent_xsl_input;
static HRESULT WINAPI rxi_qi(IUnknown *u, REFIID iid, void **out)
{
    reent_xsl_input *x = (reent_xsl_input *)u;
    if (IsEqualIID(iid, &IID_IXMLDOMNode)) {
        if (InterlockedExchange(&x->return_self_on_qi, 0)) {
            InterlockedIncrement(&x->refs);
            *out = u;
            return S_OK;
        }
        return IXMLDOMDocument2_QueryInterface(x->inner, iid, out);
    }
    if (IsEqualIID(iid, &IID_IUnknown)) { InterlockedIncrement(&x->refs); *out = u; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rxi_addref(IUnknown *u)
{
    reent_xsl_input *x = (reent_xsl_input *)u;
    LONG r = InterlockedIncrement(&x->refs);
    if (InterlockedExchange(&x->clear_output_on_addref, 0)) {
        VARIANT empty; VariantInit(&empty);
        x->put_output_hr = IXSLProcessor_put_output(x->proc, empty);
    }
    return (ULONG)r;
}
static ULONG WINAPI rxi_release(IUnknown *u) { return (ULONG)InterlockedDecrement(&((reent_xsl_input *)u)->refs); }
static IUnknownVtbl rxi_vtbl = { rxi_qi, rxi_addref, rxi_release };

static void test_reentrant_locks(void)
{
    /* 1. DOMDocument::load(IStream) + DOMDocument::save(IStream) must not hold msx_lock across IStream calls */
    {
        static const char xml[] = "<?xml version=\"1.0\"?><root><item>42</item></root>";
        IXMLDOMDocument2 *d = new_doc(&CLSID_DOMDocument60);
        CHECK(d != NULL);
        if (d) {
            reent_msx_stream st;
            memset(&st, 0, sizeof st);
            st.iface.lpVtbl = &rms_vtbl;
            st.refs = 1;
            st.src = xml; st.len = sizeof xml - 1;
            st.reenter_read = 1;
            st.worker_fn = msxml_reent_doc_worker;
            VARIANT v; VariantInit(&v); v.vt = VT_UNKNOWN; v.punkVal = (IUnknown *)&st.iface;
            VARIANT_BOOL ok = VARIANT_FALSE;
            CHECK(IXMLDOMDocument2_load(d, v, &ok) == S_OK && ok == VARIANT_TRUE);
            CHECK(st.worker_ok == 1);
            CHECK(st.refs == 1);

            st.dlen = 0;
            st.reenter_write = 1;
            CHECK(IXMLDOMDocument2_save(d, v) == S_OK);
            CHECK(st.worker_ok == 2);
            CHECK(st.dlen > 0);
            CHECK(st.refs == 1);

            /* 2. XSLT transformNodeToObject(IStream) must not hold msx_lock across IStream::Write */
            IXMLDOMDocument2 *xsl = new_doc(&CLSID_DOMDocument60);
            if (xsl) {
                BSTR sx = SysAllocString(L"<xsl:stylesheet version='1.0' xmlns:xsl='http://www.w3.org/1999/XSL/Transform'><xsl:template match='/'><out><xsl:value-of select='/root/item'/></out></xsl:template></xsl:stylesheet>");
                VARIANT_BOOL xok = VARIANT_FALSE;
                CHECK(IXMLDOMDocument2_loadXML(xsl, sx, &xok) == S_OK && xok == VARIANT_TRUE);
                SysFreeString(sx);
                st.dlen = 0;
                st.reenter_write = 1;
                HRESULT thr = IXMLDOMDocument2_transformNodeToObject(d, (IXMLDOMNode *)xsl, v);
                if (thr != E_NOTIMPL) {
                    CHECK(thr == S_OK);
                    CHECK(st.worker_ok == 3);
                    CHECK(st.dlen > 0);
                }
                CHECK(st.refs == 1);
                IXMLDOMDocument2_Release(xsl);
            }

            /* 2b. Topic 401 H1: same-thread reentrant put_output(VT_EMPTY) inside input->AddRef() during XslProcessor::transform */
            {
                IXMLDOMDocument2 *ft = new_doc(&CLSID_FreeThreadedDOMDocument60);
                IXSLTemplate *tpl = NULL;
                if (ft && CoCreateInstance(&CLSID_XSLTemplate60, NULL, CLSCTX_INPROC_SERVER, &IID_IXSLTemplate, (void **)&tpl) == S_OK && tpl) {
                    BSTR sx = SysAllocString(L"<xsl:stylesheet version='1.0' xmlns:xsl='http://www.w3.org/1999/XSL/Transform'><xsl:output omit-xml-declaration='yes'/><xsl:template match='/'><out><xsl:value-of select='/root/item'/></out></xsl:template></xsl:stylesheet>");
                    VARIANT_BOOL xok = VARIANT_FALSE;
                    CHECK(IXMLDOMDocument2_loadXML(ft, sx, &xok) == S_OK && xok == VARIANT_TRUE);
                    SysFreeString(sx);
                    HRESULT shr = IXSLTemplate_putref_stylesheet(tpl, (IXMLDOMNode *)ft);
                    if (shr != E_NOTIMPL) {
                        CHECK(shr == S_OK);
                        IXSLProcessor *proc = NULL;
                        CHECK(IXSLTemplate_createProcessor(tpl, &proc) == S_OK && proc);
                        if (proc) {
                            LONG out_freed = 0, out_uaf = 0;
                            heap_out_stream *hs = (heap_out_stream *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *hs);
                            hs->iface.lpVtbl = &hos_vtbl;
                            hs->refs = 1;
                            hs->freed_flag = &out_freed;
                            hs->uaf_flag = &out_uaf;
                            VARIANT ov; VariantInit(&ov); ov.vt = VT_UNKNOWN; ov.punkVal = (IUnknown *)&hs->iface;
                            CHECK(IXSLProcessor_put_output(proc, ov) == S_OK);
                            /* drop our ref so XslProcessor owns the ONLY reference to hs */
                            IStream_Release(&hs->iface);
                            CHECK(out_freed == 0);

                            reent_xsl_input rxi = { { &rxi_vtbl }, 1, d, proc, 1, 0, E_FAIL };
                            VARIANT iv; VariantInit(&iv); iv.vt = VT_UNKNOWN; iv.punkVal = &rxi.iface;
                            CHECK(IXSLProcessor_put_input(proc, iv) == S_OK);
                            rxi.clear_output_on_addref = 1;

                            VARIANT_BOOL tok = VARIANT_FALSE;
                            CHECK(IXSLProcessor_transform(proc, &tok) == S_OK && tok == VARIANT_TRUE);
                            CHECK(rxi.put_output_hr == S_OK);
                            CHECK(out_freed == 1);
                            CHECK(out_uaf == 0);

                            VARIANT res; VariantInit(&res);
                            CHECK(IXSLProcessor_get_output(proc, &res) == S_OK && res.vt == VT_BSTR && beq(res.bstrVal, L"<out>42</out>"));
                            VariantClear(&res);
                            IXSLProcessor_Release(proc);
                            CHECK(rxi.refs == 1);
                        }
                    }
                    IXSLTemplate_Release(tpl);
                }
                if (ft) IXMLDOMDocument2_Release(ft);
            }
            IXMLDOMDocument2_Release(d);
        }
    }

    /* 3. XMLHTTP put_onreadystatechange(sink->Release) and send(IStream->Read) must not hold mu */
    {
        IXMLHTTPRequest *req = NULL;
        CHECK(CoCreateInstance(&CLSID_XMLHTTP60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPRequest, (void **)&req) == S_OK && req);
        if (req) {
            reent_sink sk = { { &rsink_vtbl }, 1, req, 0, 0 };
            CHECK(IXMLHTTPRequest_put_onreadystatechange(req, &sk.iface) == S_OK);
            sk.reenter_on_release = 1;
            CHECK(IXMLHTTPRequest_put_onreadystatechange(req, NULL) == S_OK);
            CHECK(sk.worker_ok == 1);
            CHECK(sk.refs == 1);

            BSTR m = SysAllocString(L"POST"), u = SysAllocString(L"http://127.0.0.1:1/reent");
            VARIANT vf, ve; VariantInit(&vf); vf.vt = VT_BOOL; vf.boolVal = VARIANT_FALSE; VariantInit(&ve);
            CHECK(IXMLHTTPRequest_open(req, m, u, vf, ve, ve) == S_OK);
            reent_msx_stream st;
            memset(&st, 0, sizeof st);
            st.iface.lpVtbl = &rms_vtbl;
            st.refs = 1;
            st.src = "payload"; st.len = 7;
            st.reenter_read = 1;
            st.worker_fn = xhr_reent_worker;
            st.worker_arg = req;
            VARIANT bv; VariantInit(&bv); bv.vt = VT_UNKNOWN; bv.punkVal = (IUnknown *)&st.iface;
            /* Read() spawns worker calling get_readyState() on req, then fails with E_ABORT (no network needed) */
            st.fail_read = 1;
            (void)IXMLHTTPRequest_send(req, bv);
            CHECK(st.worker_ok == 1);
            CHECK(st.refs == 1);
            SysFreeString(m); SysFreeString(u);
            IXMLHTTPRequest_Release(req);
        }
    }
}

/* ---- Regression tests for Wine msxml3/msxml6 conformance crash fixes ---- */

typedef struct {
    ISAXContentHandler iface;
    ISAXLocator *loc;
    int start_doc_calls;
    int start_elem_calls;
    int end_doc_calls;
    int line_ok;
} sax_loc_handler;

static HRESULT WINAPI slh_qi(ISAXContentHandler *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISAXContentHandler)) { *out = iface; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI slh_addref(ISAXContentHandler *iface) { (void)iface; return 2; }
static ULONG WINAPI slh_release(ISAXContentHandler *iface) { (void)iface; return 1; }
static HRESULT WINAPI slh_put_loc(ISAXContentHandler *iface, ISAXLocator *loc)
{
    /* Deliberately store without AddRef (matches standard SAX handler / Wine test). */
    ((sax_loc_handler *)iface)->loc = loc;
    return S_OK;
}
static void slh_check_loc(sax_loc_handler *h)
{
    int line = -1;
    if (h->loc && ISAXLocator_getLineNumber(h->loc, &line) == S_OK && line >= 1) h->line_ok++;
}
static HRESULT WINAPI slh_start_doc(ISAXContentHandler *iface)
{
    sax_loc_handler *h = (sax_loc_handler *)iface;
    h->start_doc_calls++;
    slh_check_loc(h);
    return S_OK;
}
static HRESULT WINAPI slh_end_doc(ISAXContentHandler *iface)
{
    sax_loc_handler *h = (sax_loc_handler *)iface;
    h->end_doc_calls++;
    slh_check_loc(h);
    return S_OK;
}
static HRESULT WINAPI slh_start_pfx(ISAXContentHandler *i, const WCHAR *p, int np, const WCHAR *u, int nu) { (void)i;(void)p;(void)np;(void)u;(void)nu; return S_OK; }
static HRESULT WINAPI slh_end_pfx(ISAXContentHandler *i, const WCHAR *p, int np) { (void)i;(void)p;(void)np; return S_OK; }
static HRESULT WINAPI slh_start_elem(ISAXContentHandler *iface, const WCHAR *u, int nu, const WCHAR *l, int nl, const WCHAR *q, int nq, ISAXAttributes *a)
{
    sax_loc_handler *h = (sax_loc_handler *)iface;
    (void)u;(void)nu;(void)l;(void)nl;(void)q;(void)nq;(void)a;
    h->start_elem_calls++;
    slh_check_loc(h);
    return S_OK;
}
static HRESULT WINAPI slh_end_elem(ISAXContentHandler *i, const WCHAR *u, int nu, const WCHAR *l, int nl, const WCHAR *q, int nq) { (void)i;(void)u;(void)nu;(void)l;(void)nl;(void)q;(void)nq; return S_OK; }
static HRESULT WINAPI slh_chars(ISAXContentHandler *i, const WCHAR *c, int n) { (void)i;(void)c;(void)n; return S_OK; }
static HRESULT WINAPI slh_ws(ISAXContentHandler *i, const WCHAR *c, int n) { (void)i;(void)c;(void)n; return S_OK; }
static HRESULT WINAPI slh_pi(ISAXContentHandler *i, const WCHAR *t, int nt, const WCHAR *d, int nd) { (void)i;(void)t;(void)nt;(void)d;(void)nd; return S_OK; }
static HRESULT WINAPI slh_skip(ISAXContentHandler *i, const WCHAR *n, int nn) { (void)i;(void)n;(void)nn; return S_OK; }
static ISAXContentHandlerVtbl slh_vtbl = {
    slh_qi, slh_addref, slh_release, slh_put_loc, slh_start_doc, slh_end_doc,
    slh_start_pfx, slh_end_pfx, slh_start_elem, slh_end_elem, slh_chars, slh_ws, slh_pi, slh_skip
};

typedef struct { IDispatch iface; int calls; } xmlview_sink;
static HRESULT WINAPI xvs_qi(IDispatch *i, REFIID r, void **o) { if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch)) { *o = i; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI xvs_ar(IDispatch *i) { (void)i; return 2; }
static ULONG WINAPI xvs_rl(IDispatch *i) { (void)i; return 1; }
static HRESULT WINAPI xvs_tic(IDispatch *i, UINT *n) { (void)i; *n = 0; return S_OK; }
static HRESULT WINAPI xvs_ti(IDispatch *i, UINT a, LCID l, ITypeInfo **t) { (void)i;(void)a;(void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI xvs_ids(IDispatch *i, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)i;(void)r;(void)n;(void)c;(void)l;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI xvs_inv(IDispatch *i, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *ae)
{
    (void)r;(void)l;(void)f;(void)p;(void)res;(void)e;(void)ae;
    if (id == -609) ((xmlview_sink *)i)->calls++;
    return S_OK;
}
static IDispatchVtbl xvs_vtbl = { xvs_qi, xvs_ar, xvs_rl, xvs_tic, xvs_ti, xvs_ids, xvs_inv };

typedef struct { IMoniker iface; const WCHAR *url; } xmlview_moniker;
static HRESULT WINAPI xvm_qi(IMoniker *i, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPersist) || IsEqualIID(r, &IID_IPersistStream) || IsEqualIID(r, &IID_IMoniker)) {
        *o = i; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI xvm_ar(IMoniker *i) { (void)i; return 2; }
static ULONG WINAPI xvm_rl(IMoniker *i) { (void)i; return 1; }
static HRESULT WINAPI xvm_gclsid(IMoniker *i, CLSID *c) { (void)i; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI xvm_dirty(IMoniker *i) { (void)i; return S_FALSE; }
static HRESULT WINAPI xvm_load(IMoniker *i, IStream *s) { (void)i; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI xvm_save(IMoniker *i, IStream *s, BOOL c) { (void)i; (void)s; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI xvm_gmax(IMoniker *i, ULARGE_INTEGER *cb) { (void)i; (void)cb; return E_NOTIMPL; }
static HRESULT WINAPI xvm_bto(IMoniker *i, IBindCtx *b, IMoniker *l, REFIID r, void **o) { (void)i;(void)b;(void)l;(void)r;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI xvm_bts(IMoniker *i, IBindCtx *b, IMoniker *l, REFIID r, void **o) { (void)i;(void)b;(void)l;(void)r;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI xvm_red(IMoniker *i, IBindCtx *b, DWORD h, IMoniker **l, IMoniker **o) { (void)i;(void)b;(void)h;(void)l;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI xvm_cw(IMoniker *i, IMoniker *r, BOOL o, IMoniker **c) { (void)i;(void)r;(void)o;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI xvm_en(IMoniker *i, BOOL f, IEnumMoniker **e) { (void)i;(void)f;(void)e; return E_NOTIMPL; }
static HRESULT WINAPI xvm_eq(IMoniker *i, IMoniker *o) { (void)i;(void)o; return S_FALSE; }
static HRESULT WINAPI xvm_hash(IMoniker *i, DWORD *h) { (void)i; *h = 0; return S_OK; }
static HRESULT WINAPI xvm_run(IMoniker *i, IBindCtx *b, IMoniker *l, IMoniker *n) { (void)i;(void)b;(void)l;(void)n; return S_FALSE; }
static HRESULT WINAPI xvm_gtoc(IMoniker *i, IBindCtx *b, IMoniker *l, FILETIME *f) { (void)i;(void)b;(void)l;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI xvm_inv(IMoniker *i, IMoniker **o) { (void)i;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI xvm_cp(IMoniker *i, IMoniker *o, IMoniker **c) { (void)i;(void)o;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI xvm_rel(IMoniker *i, IMoniker *o, IMoniker **r) { (void)i;(void)o;(void)r; return E_NOTIMPL; }
static HRESULT WINAPI xvm_gdn(IMoniker *i, IBindCtx *b, IMoniker *l, LPOLESTR *out)
{
    xmlview_moniker *m = (xmlview_moniker *)i;
    size_t len;
    (void)b; (void)l;
    if (!out) return E_POINTER;
    len = wcslen(m->url) + 1;
    *out = (LPOLESTR)CoTaskMemAlloc(len * sizeof(WCHAR));
    if (!*out) return E_OUTOFMEMORY;
    memcpy(*out, m->url, len * sizeof(WCHAR));
    return S_OK;
}
static HRESULT WINAPI xvm_pdn(IMoniker *i, IBindCtx *b, IMoniker *l, LPOLESTR d, ULONG *e, IMoniker **o) { (void)i;(void)b;(void)l;(void)d;(void)e;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI xvm_iss(IMoniker *i, DWORD *s) { (void)i; *s = MKSYS_NONE; return S_OK; }
static IMonikerVtbl xvm_vtbl = {
    xvm_qi, xvm_ar, xvm_rl, xvm_gclsid, xvm_dirty, xvm_load, xvm_save, xvm_gmax,
    xvm_bto, xvm_bts, xvm_red, xvm_cw, xvm_en, xvm_eq, xvm_hash, xvm_run, xvm_gtoc,
    xvm_inv, xvm_cp, xvm_rel, xvm_gdn, xvm_pdn, xvm_iss
};

typedef struct IXMLAttribute_t IXMLAttribute_t;
typedef struct IXMLElement2_t IXMLElement2_t;
typedef struct IXMLDocument2_t IXMLDocument2_t;
typedef struct IXMLElementCollection_t IXMLElementCollection_t;
struct IXMLAttribute_vt {
    HRESULT (WINAPI *QI)(IXMLAttribute_t *, REFIID, void **);
    ULONG (WINAPI *AR)(IXMLAttribute_t *);
    ULONG (WINAPI *RL)(IXMLAttribute_t *);
    HRESULT (WINAPI *GTIC)(IXMLAttribute_t *, UINT *);
    HRESULT (WINAPI *GTI)(IXMLAttribute_t *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GIDN)(IXMLAttribute_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Inv)(IXMLAttribute_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_name)(IXMLAttribute_t *, BSTR *);
    HRESULT (WINAPI *get_value)(IXMLAttribute_t *, BSTR *);
};
struct IXMLAttribute_t { const struct IXMLAttribute_vt *lpVtbl; };
struct IXMLElementCollection_vt {
    HRESULT (WINAPI *QI)(IXMLElementCollection_t *, REFIID, void **);
    ULONG (WINAPI *AR)(IXMLElementCollection_t *);
    ULONG (WINAPI *RL)(IXMLElementCollection_t *);
    HRESULT (WINAPI *GTIC)(IXMLElementCollection_t *, UINT *);
    HRESULT (WINAPI *GTI)(IXMLElementCollection_t *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GIDN)(IXMLElementCollection_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Inv)(IXMLElementCollection_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *put_length)(IXMLElementCollection_t *, LONG);
    HRESULT (WINAPI *get_length)(IXMLElementCollection_t *, LONG *);
    HRESULT (WINAPI *get__newEnum)(IXMLElementCollection_t *, IUnknown **);
    HRESULT (WINAPI *item)(IXMLElementCollection_t *, VARIANT, VARIANT, IDispatch **);
};
struct IXMLElementCollection_t { const struct IXMLElementCollection_vt *lpVtbl; };
struct IXMLElement2_vt {
    HRESULT (WINAPI *QI)(IXMLElement2_t *, REFIID, void **);
    ULONG (WINAPI *AR)(IXMLElement2_t *);
    ULONG (WINAPI *RL)(IXMLElement2_t *);
    HRESULT (WINAPI *GTIC)(IXMLElement2_t *, UINT *);
    HRESULT (WINAPI *GTI)(IXMLElement2_t *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GIDN)(IXMLElement2_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Inv)(IXMLElement2_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_tagName)(IXMLElement2_t *, BSTR *);
    HRESULT (WINAPI *put_tagName)(IXMLElement2_t *, BSTR);
    HRESULT (WINAPI *get_parent)(IXMLElement2_t *, IXMLElement2_t **);
    HRESULT (WINAPI *setAttribute)(IXMLElement2_t *, BSTR, VARIANT);
    HRESULT (WINAPI *getAttribute)(IXMLElement2_t *, BSTR, VARIANT *);
    HRESULT (WINAPI *removeAttribute)(IXMLElement2_t *, BSTR);
    HRESULT (WINAPI *get_children)(IXMLElement2_t *, IXMLElementCollection_t **);
    HRESULT (WINAPI *get_type)(IXMLElement2_t *, LONG *);
    HRESULT (WINAPI *get_text)(IXMLElement2_t *, BSTR *);
    HRESULT (WINAPI *put_text)(IXMLElement2_t *, BSTR);
    HRESULT (WINAPI *addChild)(IXMLElement2_t *, IXMLElement2_t *, LONG, LONG);
    HRESULT (WINAPI *removeChild)(IXMLElement2_t *, IXMLElement2_t *);
    HRESULT (WINAPI *get_attributes)(IXMLElement2_t *, IXMLElementCollection_t **);
};
struct IXMLElement2_t { const struct IXMLElement2_vt *lpVtbl; };
struct IXMLDocument2_vt {
    HRESULT (WINAPI *QI)(IXMLDocument2_t *, REFIID, void **);
    ULONG (WINAPI *AR)(IXMLDocument2_t *);
    ULONG (WINAPI *RL)(IXMLDocument2_t *);
    HRESULT (WINAPI *GTIC)(IXMLDocument2_t *, UINT *);
    HRESULT (WINAPI *GTI)(IXMLDocument2_t *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GIDN)(IXMLDocument2_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Inv)(IXMLDocument2_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_root)(IXMLDocument2_t *, IXMLElement2_t **);
    HRESULT (WINAPI *get_fileSize)(IXMLDocument2_t *, BSTR *);
    HRESULT (WINAPI *get_fileModifiedDate)(IXMLDocument2_t *, BSTR *);
    HRESULT (WINAPI *get_fileUpdatedDate)(IXMLDocument2_t *, BSTR *);
    HRESULT (WINAPI *get_URL)(IXMLDocument2_t *, BSTR *);
    HRESULT (WINAPI *put_URL)(IXMLDocument2_t *, BSTR);
    HRESULT (WINAPI *get_mimeType)(IXMLDocument2_t *, BSTR *);
    HRESULT (WINAPI *get_readyState)(IXMLDocument2_t *, LONG *);
    HRESULT (WINAPI *get_charset)(IXMLDocument2_t *, BSTR *);
    HRESULT (WINAPI *put_charset)(IXMLDocument2_t *, BSTR);
    HRESULT (WINAPI *get_version)(IXMLDocument2_t *, BSTR *);
    HRESULT (WINAPI *get_doctype)(IXMLDocument2_t *, BSTR *);
    HRESULT (WINAPI *get_dtdURL)(IXMLDocument2_t *, BSTR *);
    HRESULT (WINAPI *createElement)(IXMLDocument2_t *, VARIANT, VARIANT, IXMLElement2_t **);
    HRESULT (WINAPI *get_async)(IXMLDocument2_t *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_async)(IXMLDocument2_t *, VARIANT_BOOL);
};
struct IXMLDocument2_t { const struct IXMLDocument2_vt *lpVtbl; };

static void test_conformance_regressions(void)
{
    /* 1. domdoc: <?xml ...?> PI node get_attributes returns named node map */
    {
        IXMLDOMDocument2 *d = new_doc(&clsid_doc30);
        if (d) {
            IXMLDOMProcessingInstruction *pi = NULL;
            BSTR tgt = SysAllocString(L"xml"), dat = SysAllocString(L"version=\"1.0\" encoding='windows-1252'");
            CHECK(IXMLDOMDocument2_createProcessingInstruction(d, tgt, dat, &pi) == S_OK && pi);
            SysFreeString(tgt); SysFreeString(dat);
            if (pi) {
                IXMLDOMNamedNodeMap *map = NULL;
                CHECK(IXMLDOMProcessingInstruction_get_attributes(pi, &map) == S_OK && map);
                if (map) {
                    IXMLDOMNode *item = (IXMLDOMNode *)(uintptr_t)0xdeadbeef;
                    BSTR q = SysAllocString(L"xml");
                    CHECK(IXMLDOMNamedNodeMap_getNamedItem(map, q, &item) == S_FALSE && item == NULL);
                    SysFreeString(q);
                    q = SysAllocString(L"encoding");
                    CHECK(IXMLDOMNamedNodeMap_getNamedItem(map, q, &item) == S_OK && item != NULL);
                    SysFreeString(q);
                    if (item) {
                        VARIANT v; VariantInit(&v);
                        CHECK(IXMLDOMNode_get_nodeValue(item, &v) == S_OK && v.vt == VT_BSTR && beq(v.bstrVal, L"windows-1252"));
                        VariantClear(&v);
                        /* PiAttrMap identity/reuse: repeated lookups and separate map instances reuse the same node */
                        IXMLDOMNode *item2 = NULL, *item3 = NULL;
                        IUnknown *u1 = NULL, *u2 = NULL, *u3 = NULL;
                        CHECK(IXMLDOMNamedNodeMap_get_item(map, 1, &item2) == S_OK && item2 != NULL);
                        CHECK(IXMLDOMNode_QueryInterface(item, &IID_IUnknown, (void **)&u1) == S_OK && u1);
                        if (item2) {
                            CHECK(IXMLDOMNode_QueryInterface(item2, &IID_IUnknown, (void **)&u2) == S_OK && u2 == u1);
                            if (u2) IUnknown_Release(u2);
                            IXMLDOMNode_Release(item2);
                        }
                        IXMLDOMNamedNodeMap *map2 = NULL;
                        CHECK(IXMLDOMProcessingInstruction_get_attributes(pi, &map2) == S_OK && map2);
                        if (map2) {
                            CHECK(IXMLDOMNamedNodeMap_get_item(map2, 1, &item3) == S_OK && item3 != NULL);
                            if (item3) {
                                CHECK(IXMLDOMNode_QueryInterface(item3, &IID_IUnknown, (void **)&u3) == S_OK && u3 == u1);
                                if (u3) IUnknown_Release(u3);
                                IXMLDOMNode_Release(item3);
                            }
                            IXMLDOMNamedNodeMap_Release(map2);
                        }
                        if (u1) IUnknown_Release(u1);
                        IXMLDOMNode_Release(item);
                    }
                    /* R1: adopting a cached PI pseudo-attribute into another doc and releasing that doc must not UAF */
                    {
                        IXMLDOMNode *vnode = NULL;
                        BSTR vq = SysAllocString(L"version");
                        CHECK(IXMLDOMNamedNodeMap_getNamedItem(map, vq, &vnode) == S_OK && vnode != NULL);
                        if (vnode) {
                            IXMLDOMAttribute *vattr = NULL;
                            CHECK(IXMLDOMNode_QueryInterface(vnode, &IID_IXMLDOMAttribute, (void **)&vattr) == S_OK && vattr != NULL);
                            IXMLDOMDocument2 *d2 = new_doc(&clsid_doc30);
                            if (vattr && d2) {
                                IXMLDOMElement *e2 = NULL;
                                CHECK(load_str(d2, L"<r/>") == S_OK && IXMLDOMDocument2_get_documentElement(d2, &e2) == S_OK && e2 != NULL);
                                if (e2) {
                                    IXMLDOMAttribute *old_a = (IXMLDOMAttribute *)(uintptr_t)0xdeadbeef;
                                    CHECK(IXMLDOMElement_setAttributeNode(e2, vattr, &old_a) == S_OK && old_a == NULL);
                                    if (old_a) IXMLDOMAttribute_Release(old_a);
                                    IXMLDOMElement_Release(e2);
                                }
                            }
                            if (vattr) IXMLDOMAttribute_Release(vattr);
                            IXMLDOMNode_Release(vnode);
                            if (d2) IXMLDOMDocument2_Release(d2);
                            /* doc2 destroyed and freed the adopted xmlAttrPtr; re-querying doc1's PiAttrMap must mint a fresh attr */
                            IXMLDOMNode *vnode2 = NULL;
                            CHECK(IXMLDOMNamedNodeMap_getNamedItem(map, vq, &vnode2) == S_OK && vnode2 != NULL);
                            if (vnode2) {
                                VARIANT vv; VariantInit(&vv);
                                CHECK(IXMLDOMNode_get_nodeValue(vnode2, &vv) == S_OK && vv.vt == VT_BSTR && beq(vv.bstrVal, L"1.0"));
                                VariantClear(&vv);
                                IXMLDOMNode_Release(vnode2);
                            }
                        }
                        SysFreeString(vq);
                    }
                    IXMLDOMNamedNodeMap_Release(map);
                }
                IXMLDOMProcessingInstruction_Release(pi);
            }
            /* empty pseudo-attribute name in <?xml ="1.0"?> is rejected cleanly */
            tgt = SysAllocString(L"xml"); dat = SysAllocString(L"=\"1.0\"");
            CHECK(FAILED(IXMLDOMDocument2_createProcessingInstruction(d, tgt, dat, &pi)) && !pi);
            SysFreeString(dat);
            dat = SysAllocString(L"version=\"1.0\"");
            CHECK(IXMLDOMDocument2_createProcessingInstruction(d, tgt, dat, &pi) == S_OK && pi);
            SysFreeString(tgt); SysFreeString(dat);
            if (pi) {
                /* the <?xml?> declaration's data cannot change (Windows: E_FAIL); it keeps its version */
                BSTR bad_dat = SysAllocString(L"=\"1.0\"");
                CHECK(IXMLDOMProcessingInstruction_put_data(pi, bad_dat) == E_FAIL);
                SysFreeString(bad_dat);
                IXMLDOMNamedNodeMap *map = NULL;
                CHECK(IXMLDOMProcessingInstruction_get_attributes(pi, &map) == S_OK && map);
                if (map) {
                    LONG plen = -1;
                    CHECK(IXMLDOMNamedNodeMap_get_length(map, &plen) == S_OK && plen == 1);
                    IXMLDOMNamedNodeMap_Release(map);
                }
                IXMLDOMProcessingInstruction_Release(pi);
            }
            /* non-xml PI has no attributes */
            tgt = SysAllocString(L"other"); dat = SysAllocString(L"foo=\"bar\"");
            CHECK(IXMLDOMDocument2_createProcessingInstruction(d, tgt, dat, &pi) == S_OK && pi);
            SysFreeString(tgt); SysFreeString(dat);
            if (pi) {
                IXMLDOMNamedNodeMap *map = (IXMLDOMNamedNodeMap *)(uintptr_t)0x1;
                CHECK(IXMLDOMProcessingInstruction_get_attributes(pi, &map) == S_FALSE && map == NULL);
                IXMLDOMProcessingInstruction_Release(pi);
            }
            IXMLDOMDocument2_Release(d);
        }
    }

    /* 2. schema: MSXML3 XMLSchemaCache XDR + NULL uri + get() */
    {
        static const GUID clsid_sc30 = { 0xf5078f34, 0xc551, 0x11d3, { 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21 } };
        IXMLDOMSchemaCollection *sc = NULL;
        IXMLDOMDocument2 *xdr = new_doc(&clsid_doc30);
        CHECK(CoCreateInstance(&clsid_sc30, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMSchemaCollection, (void **)&sc) == S_OK && sc);
        if (sc && xdr) {
            CHECK(load_str(xdr, L"<Schema xmlns=\"urn:schemas-microsoft-com:xml-data\"><ElementType name=\"root\"/></Schema>") == S_OK);
            IXMLDOMNode *nd = (IXMLDOMNode *)(uintptr_t)0xdeadbeef;
            CHECK(IXMLDOMSchemaCollection_get(sc, NULL, &nd) == S_OK && nd == NULL);
            VARIANT v; VariantInit(&v); v.vt = VT_DISPATCH; v.pdispVal = (IDispatch *)xdr;
            CHECK(IXMLDOMSchemaCollection_add(sc, NULL, v) == S_OK);
            LONG len = -1;
            CHECK(IXMLDOMSchemaCollection_get_length(sc, &len) == S_OK && len == 1);
            BSTR uri = NULL;
            CHECK(IXMLDOMSchemaCollection_get_namespaceURI(sc, 0, &uri) == S_OK && uri && *uri == 0);
            SysFreeString(uri);
            CHECK(IXMLDOMSchemaCollection_get(sc, NULL, &nd) == S_OK && nd != NULL);
            if (nd) IXMLDOMNode_Release(nd);
            CHECK(IXMLDOMSchemaCollection_remove(sc, NULL) == S_OK);
            CHECK(IXMLDOMSchemaCollection_get_length(sc, &len) == S_OK && len == 0);
        }
        if (sc) IXMLDOMSchemaCollection_Release(sc);
        if (xdr) IXMLDOMDocument2_Release(xdr);
    }

    /* 3. httpreq: XMLHTTP has IObjectSafety/IObjectWithSite/ISupportErrorInfo; ServerXMLHTTP omits IObjectSafety */
    {
        IXMLHTTPRequest *xhr = NULL;
        IServerXMLHTTPRequest *sxhr = NULL;
        CHECK(CoCreateInstance(&CLSID_XMLHTTP60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPRequest, (void **)&xhr) == S_OK && xhr);
        if (xhr) {
            IObjectSafety *os = NULL; IObjectWithSite *ows = NULL; ISupportErrorInfo *sei1 = NULL, *sei2 = NULL;
            CHECK(IXMLHTTPRequest_QueryInterface(xhr, &IID_IObjectSafety, (void **)&os) == S_OK && os);
            if (os) {
                DWORD sup = 0, en = 0;
                CHECK(IObjectSafety_SetInterfaceSafetyOptions(os, &IID_IDispatch, INTERFACESAFE_FOR_UNTRUSTED_DATA, INTERFACESAFE_FOR_UNTRUSTED_DATA) == S_OK);
                CHECK(IObjectSafety_GetInterfaceSafetyOptions(os, &IID_IDispatch, &sup, &en) == S_OK && (en & INTERFACESAFE_FOR_UNTRUSTED_DATA));
                CHECK(IObjectSafety_SetInterfaceSafetyOptions(os, &IID_IUnknown, INTERFACESAFE_FOR_UNTRUSTED_DATA, 0) == E_NOINTERFACE);
                IObjectSafety_Release(os);
            }
            CHECK(IXMLHTTPRequest_QueryInterface(xhr, &IID_IObjectWithSite, (void **)&ows) == S_OK && ows);
            if (ows) IObjectWithSite_Release(ows);
            CHECK(IXMLHTTPRequest_QueryInterface(xhr, &IID_ISupportErrorInfo, (void **)&sei1) == S_OK && sei1);
            CHECK(IXMLHTTPRequest_QueryInterface(xhr, &IID_ISupportErrorInfo, (void **)&sei2) == S_OK && sei2 == sei1);
            if (sei2) ISupportErrorInfo_Release(sei2);
            if (sei1) ISupportErrorInfo_Release(sei1);
            IXMLHTTPRequest_Release(xhr);
        }
        CHECK(CoCreateInstance(&CLSID_ServerXMLHTTP60, NULL, CLSCTX_INPROC_SERVER, &IID_IServerXMLHTTPRequest, (void **)&sxhr) == S_OK && sxhr);
        if (sxhr) {
            IObjectSafety *os = (IObjectSafety *)(uintptr_t)1;
            IObjectWithSite *ows = NULL; ISupportErrorInfo *sei = NULL;
            CHECK(IServerXMLHTTPRequest_QueryInterface(sxhr, &IID_IObjectSafety, (void **)&os) == E_NOINTERFACE && os == NULL);
            CHECK(IServerXMLHTTPRequest_QueryInterface(sxhr, &IID_IObjectWithSite, (void **)&ows) == S_OK && ows);
            if (ows) IObjectWithSite_Release(ows);
            CHECK(IServerXMLHTTPRequest_QueryInterface(sxhr, &IID_ISupportErrorInfo, (void **)&sei) == S_OK && sei);
            if (sei) ISupportErrorInfo_Release(sei);
            IServerXMLHTTPRequest_Release(sxhr);
        }
    }

    /* 4. saxreader: MXXMLWriter NULL checks + -1 length + self-closing empty element; SAXXMLReader60 locator lifetime */
    {
        IMXWriter *w = NULL;
        ISAXContentHandler *ch = NULL;
        CHECK(CoCreateInstance(&CLSID_MXXMLWriter60, NULL, CLSCTX_INPROC_SERVER, &IID_IMXWriter, (void **)&w) == S_OK && w);
        if (w && IMXWriter_QueryInterface(w, &IID_ISAXContentHandler, (void **)&ch) == S_OK && ch) {
            CHECK(IMXWriter_put_omitXMLDeclaration(w, VARIANT_TRUE) == S_OK);
            CHECK(ISAXContentHandler_startDocument(ch) == S_OK);
            /* Win11 10.0.26100 MXXMLWriter60 accepts NULL/0-len names (writes "<>" / "</>"); MXXMLWriter30 rejects with E_INVALIDARG */
            CHECK(ISAXContentHandler_startElement(ch, NULL, 0, NULL, 0, NULL, 0, NULL) == S_OK);
            CHECK(ISAXContentHandler_startElement(ch, L"u", 1, NULL, 0, L"q", 1, NULL) == S_OK);
            CHECK(ISAXContentHandler_endElement(ch, NULL, 0, NULL, 0, NULL, 0) == S_OK);
            /* Win11 10.0.26100 MXXMLWriter60 rejects negative lengths (-1 included) with E_INVALIDARG */
            CHECK(ISAXContentHandler_startElement(ch, L"", 0, L"", 0, L"a", -1, NULL) == E_INVALIDARG);
            CHECK(ISAXContentHandler_endElement(ch, L"", 0, L"", 0, L"b", -1) == E_INVALIDARG);
            VARIANT out; VariantInit(&out);
            CHECK(IMXWriter_get_output(w, &out) == S_OK && out.vt == VT_BSTR && beq(out.bstrVal, L"<><q/>"));
            VariantClear(&out);
            /* negative lengths other than -1 must be rejected with E_INVALIDARG */
            CHECK(ISAXContentHandler_characters(ch, L"abc", -2) == E_INVALIDARG);
            CHECK(ISAXContentHandler_startElement(ch, L"", 0, L"", 0, L"x", -2, NULL) == E_INVALIDARG);
            ISAXContentHandler_Release(ch);
        }
        if (w) IMXWriter_Release(w);

        ISAXXMLReader *rdr = NULL;
        CHECK(CoCreateInstance(&CLSID_SAXXMLReader60, NULL, CLSCTX_INPROC_SERVER, &IID_ISAXXMLReader, (void **)&rdr) == S_OK && rdr);
        if (rdr) {
            sax_loc_handler h;
            memset(&h, 0, sizeof h);
            h.iface.lpVtbl = &slh_vtbl;
            CHECK(ISAXXMLReader_putContentHandler(rdr, &h.iface) == S_OK);
            VARIANT inp; VariantInit(&inp); inp.vt = VT_BSTR; inp.bstrVal = SysAllocString(L"<root><x/></root>");
            CHECK(ISAXXMLReader_parse(rdr, inp) == S_OK);
            VariantClear(&inp);
            CHECK(h.start_doc_calls == 1 && h.start_elem_calls == 2 && h.end_doc_calls == 1 && h.line_ok == 4);
            ISAXXMLReader_Release(rdr);
        }
    }

    /* 5. xmlview: CLSID_XMLView COM identity + IPersistMoniker/IPersistHistory/IOleCommandTarget/IOleObject/IHTMLDocument2/CPC */
    {
        static const GUID clsid_xmlview = { 0x48123bc4, 0x99d9, 0x11d1, { 0xa6, 0xb3, 0x00, 0xc0, 0x4f, 0xd9, 0x15, 0x55 } };
        static const GUID k_IID_IPersistHistory = { 0x91a565c1, 0xe38f, 0x11d0, { 0x94, 0xbf, 0x00, 0xa0, 0xc9, 0x05, 0x5c, 0xbf } };
        IUnknown *xv = NULL, *u = NULL, *u2 = NULL;
        CHECK(CoCreateInstance(&clsid_xmlview, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&xv) == S_OK && xv);
        if (xv) {
            CHECK(IUnknown_QueryInterface(xv, &IID_IPersistMoniker, (void **)&u) == S_OK && u); if (u) IUnknown_Release(u);
            CHECK(IUnknown_QueryInterface(xv, &k_IID_IPersistHistory, (void **)&u) == S_OK && u);
            if (u) {
                IPersistHistory *ph = (IPersistHistory *)u;
                DWORD cookie = 0;
                CHECK(IPersistHistory_SetPositionCookie(ph, 0x12345678u) == S_OK);
                CHECK(IPersistHistory_GetPositionCookie(ph, &cookie) == S_OK && cookie == 0x12345678u);
                IUnknown_Release(u);
            }
            CHECK(IUnknown_QueryInterface(xv, &IID_IOleCommandTarget, (void **)&u) == S_OK && u); if (u) IUnknown_Release(u);
            CHECK(IUnknown_QueryInterface(xv, &IID_IOleObject, (void **)&u) == S_OK && u); if (u) IUnknown_Release(u);
            IHTMLDocument *hd = NULL;
            CHECK(IUnknown_QueryInterface(xv, &IID_IHTMLDocument, (void **)&hd) == S_OK && hd);
            if (hd) {
                CHECK(IHTMLDocument_QueryInterface(hd, &IID_IUnknown, (void **)&u2) == S_OK && u2 == xv);
                if (u2) IUnknown_Release(u2);
                IHTMLDocument_Release(hd);
            }
            /* XMLView XSLT + normalize_html_tbody on malformed "<table</table>AFTER" (no size_t underflow) */
            {
                WCHAR self_path[MAX_PATH], tmp_dir[MAX_PATH], tmp_dll[MAX_PATH], res_url[MAX_PATH + 64];
                if (GetModuleFileNameW(NULL, self_path, MAX_PATH) && GetTempPathW(MAX_PATH, tmp_dir)) {
                    swprintf(tmp_dll, MAX_PATH, L"%sxmlview_tbody_%lu.dll", tmp_dir, (unsigned long)GetCurrentProcessId());
                    if (CopyFileW(self_path, tmp_dll, FALSE)) {
                        HANDLE hu = BeginUpdateResourceW(tmp_dll, FALSE);
                        if (hu) {
                            static const char xml_res[] = "<?xml version=\"1.0\"?><?xml-stylesheet type=\"text/xsl\" href=\"TESTXSL\"?><r/>";
                            static const char xsl_res[] =
                                "<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\">"
                                "<xsl:output method=\"text\"/>"
                                "<xsl:template match=\"/\">&lt;table&lt;/table&gt;AFTER</xsl:template>"
                                "</xsl:stylesheet>";
                            BOOL ok1 = UpdateResourceW(hu, MAKEINTRESOURCEW(23), L"TESTXML", 0, (void *)xml_res, (DWORD)(sizeof(xml_res) - 1));
                            BOOL ok2 = UpdateResourceW(hu, MAKEINTRESOURCEW(23), L"TESTXSL", 0, (void *)xsl_res, (DWORD)(sizeof(xsl_res) - 1));
                            BOOL ok3 = EndUpdateResourceW(hu, !(ok1 && ok2));
                            CHECK(ok1 && ok2 && ok3);
                            if (ok1 && ok2 && ok3) {
                                swprintf(res_url, MAX_PATH + 64, L"res://%s/TESTXML", tmp_dll);
                                for (WCHAR *p = res_url + 6; *p; p++) if (*p == L'\\') *p = L'/';
                                xmlview_moniker mk = { { &xvm_vtbl }, res_url };
                                IPersistMoniker *pm = NULL;
                                CHECK(IUnknown_QueryInterface(xv, &IID_IPersistMoniker, (void **)&pm) == S_OK && pm);
                                if (pm) {
                                    CHECK(IPersistMoniker_Load(pm, TRUE, &mk.iface, NULL, 0) == S_OK);
                                    IPersistMoniker_Release(pm);
                                }
                                IHTMLDocument2 *hd2 = NULL;
                                CHECK(IUnknown_QueryInterface(xv, &IID_IHTMLDocument2, (void **)&hd2) == S_OK && hd2);
                                if (hd2) {
                                    IHTMLElement *body = NULL;
                                    CHECK(IHTMLDocument2_get_body(hd2, &body) == S_OK && body);
                                    if (body) {
                                        BSTR ih = NULL;
                                        CHECK(IHTMLElement_get_innerHTML(body, &ih) == S_OK && ih != NULL);
                                        if (ih) {
                                            CHECK(wcsstr(ih, L"<TBODY>") == NULL);
                                            /* When libxslt is absent (e.g. i386 host without 32-bit libxslt), XMLView falls back to raw XML */
                                            if (wcsstr(ih, L"<?xml-stylesheet") == NULL)
                                                CHECK(beq(ih, L"<table</table>AFTER"));
                                            SysFreeString(ih);
                                        }
                                        IHTMLElement_Release(body);
                                    }
                                    IHTMLDocument2_Release(hd2);
                                }
                            }
                        }
                        DeleteFileW(tmp_dll);
                    }
                }
            }
            IConnectionPointContainer *cpc = NULL;
            CHECK(IUnknown_QueryInterface(xv, &IID_IConnectionPointContainer, (void **)&cpc) == S_OK && cpc);
            if (cpc) {
                IConnectionPoint *cp = NULL;
                CHECK(IConnectionPointContainer_FindConnectionPoint(cpc, &IID_IDispatch, &cp) == S_OK && cp);
                if (cp) {
                    xmlview_sink sk = { { &xvs_vtbl }, 0 };
                    CHECK(IConnectionPoint_Advise(cp, (IUnknown *)&sk.iface, NULL) == S_OK);
                    IConnectionPoint_Release(cp);
                }
                IConnectionPointContainer_Release(cpc);
            }
            IUnknown_Release(xv);
        }
    }

    /* 6. xmldoc: CLSID_XMLDocument -> IXMLDocument2, IPersistStream, ITypeInfo, live IXMLAttribute collection */
    {
        static const GUID clsid_xmldoc = { 0xcfc399af, 0xd876, 0x11d0, { 0x9c, 0x10, 0x00, 0xc0, 0x4f, 0xc9, 0x9c, 0x8e } };
        static const GUID iid_xmldoc1  = { 0xf52e2b61, 0x18a1, 0x11d1, { 0xb1, 0x05, 0x00, 0x80, 0x5f, 0x49, 0x91, 0x6b } };
        static const GUID iid_xmldoc2  = { 0x2b8de2fe, 0x8d2d, 0x11d1, { 0xb2, 0xfc, 0x00, 0xc0, 0x4f, 0xd9, 0x15, 0xa9 } };
        static const GUID iid_xmlattr  = { 0xd4d4a0fc, 0x3b73, 0x11d1, { 0xb2, 0xb4, 0x00, 0xc0, 0x4f, 0xb9, 0x25, 0x96 } };
        IUnknown *d1 = NULL, *ps = NULL;
        IXMLDocument2_t *d2 = NULL;
        CHECK(CoCreateInstance(&clsid_xmldoc, NULL, CLSCTX_INPROC_SERVER, &iid_xmldoc1, (void **)&d1) == S_OK && d1);
        if (d1) {
            CHECK(IUnknown_QueryInterface(d1, &IID_IPersistStream, (void **)&ps) == S_OK && ps); if (ps) IUnknown_Release(ps);
            CHECK(IUnknown_QueryInterface(d1, &iid_xmldoc2, (void **)&d2) == S_OK && d2);
            if (d2) {
                IDispatch *disp = NULL; ITypeInfo *ti = NULL; TYPEATTR *ta = NULL;
                CHECK(d2->lpVtbl->QI(d2, &IID_IDispatch, (void **)&disp) == S_OK && disp == (IDispatch *)d2);
                if (disp) {
                    CHECK(IDispatch_GetTypeInfo(disp, 0, 0, &ti) == S_OK && ti);
                    if (ti) {
                        CHECK(ITypeInfo_GetTypeAttr(ti, &ta) == S_OK && ta && IsEqualGUID(&ta->guid, &iid_xmldoc2));
                        if (ta) ITypeInfo_ReleaseTypeAttr(ti, ta);
                        BSTR nm = NULL;
                        CHECK(ITypeInfo_GetDocumentation(ti, 0x10065 /* DISPID_XMLDOCUMENT_ROOT */, &nm, NULL, NULL, NULL) == S_OK && beq(nm, L"root"));
                        SysFreeString(nm);
                        BSTR miss = (BSTR)(uintptr_t)0x1234;
                        CHECK(ITypeInfo_GetDocumentation(ti, 0xDEADBEEF, &miss, NULL, NULL, NULL) == (HRESULT)0x8002802B && miss == NULL);
                        ITypeInfo_Release(ti);
                    }
                    IDispatch_Release(disp);
                }
                VARIANT vt, vn; VariantInit(&vt); vt.vt = VT_I4; vt.lVal = 0; VariantInit(&vn); vn.vt = VT_NULL;
                IXMLElement2_t *el = NULL;
                CHECK(d2->lpVtbl->createElement(d2, vt, vn, &el) == S_OK && el);
                if (el) {
                    BSTR a1 = SysAllocString(L"attr1"), a2 = SysAllocString(L"attr2");
                    VARIANT av; VariantInit(&av); av.vt = VT_BSTR; av.bstrVal = SysAllocString(L"v1");
                    CHECK(el->lpVtbl->setAttribute(el, a1, av) == S_OK);
                    VariantClear(&av); av.vt = VT_BSTR; av.bstrVal = SysAllocString(L"v2");
                    CHECK(el->lpVtbl->setAttribute(el, a2, av) == S_OK);
                    VariantClear(&av);
                    IXMLElementCollection_t *ac = NULL;
                    CHECK(el->lpVtbl->get_attributes(el, &ac) == S_OK && ac);
                    if (ac) {
                        VARIANT idx, nil; VariantInit(&idx); idx.vt = VT_I4; idx.lVal = 0; VariantInit(&nil); nil.vt = VT_NULL;
                        IDispatch *ad = NULL; IXMLAttribute_t *at = NULL; BSTR an = NULL;
                        CHECK(ac->lpVtbl->item(ac, idx, nil, &ad) == S_OK && ad);
                        if (ad && IDispatch_QueryInterface(ad, &iid_xmlattr, (void **)&at) == S_OK && at) {
                            CHECK(at->lpVtbl->get_name(at, &an) == S_OK && beq(an, L"ATTR1"));
                            SysFreeString(an); at->lpVtbl->RL(at);
                        }
                        if (ad) IDispatch_Release(ad);
                        BSTR rem = SysAllocString(L"aTtr1");
                        CHECK(el->lpVtbl->removeAttribute(el, rem) == S_OK);
                        SysFreeString(rem);
                        ad = NULL; at = NULL; an = NULL;
                        CHECK(ac->lpVtbl->item(ac, idx, nil, &ad) == S_OK && ad);
                        if (ad && IDispatch_QueryInterface(ad, &iid_xmlattr, (void **)&at) == S_OK && at) {
                            CHECK(at->lpVtbl->get_name(at, &an) == S_OK && beq(an, L"ATTR2"));
                            SysFreeString(an); at->lpVtbl->RL(at);
                        }
                        if (ad) IDispatch_Release(ad);
                        ac->lpVtbl->RL(ac);
                    }
                    /* XmlElemCollectionObj::EnumTearOff::Next/Skip extreme celt overflow checks (x64 & i386) */
                    IXMLElement2_t *ch1 = NULL, *ch2 = NULL;
                    CHECK(d2->lpVtbl->createElement(d2, vt, vn, &ch1) == S_OK && ch1);
                    CHECK(d2->lpVtbl->createElement(d2, vt, vn, &ch2) == S_OK && ch2);
                    if (ch1 && ch2) {
                        CHECK(el->lpVtbl->addChild(el, ch1, -1, -1) == S_OK);
                        CHECK(el->lpVtbl->addChild(el, ch2, -1, -1) == S_OK);
                        IXMLElementCollection_t *kids = NULL;
                        CHECK(el->lpVtbl->get_children(el, &kids) == S_OK && kids);
                        if (kids) {
                            IEnumVARIANT *ev = NULL;
                            CHECK(kids->lpVtbl->QI(kids, &IID_IEnumVARIANT, (void **)&ev) == S_OK && ev);
                            if (ev) {
                                VARIANT var; VariantInit(&var);
                                ULONG fetched = 99;
                                CHECK(IEnumVARIANT_Next(ev, 0x10000001u, &var, &fetched) == E_POINTER && fetched == 0);
                                CHECK(IEnumVARIANT_Next(ev, 2, &var, NULL) == E_INVALIDARG);
                                CHECK(IEnumVARIANT_Skip(ev, 1) == S_OK);
                                CHECK(IEnumVARIANT_Skip(ev, 0xFFFFFFFFu) == S_FALSE);
                                fetched = 99;
                                CHECK(IEnumVARIANT_Next(ev, 1, &var, &fetched) == S_FALSE && fetched == 0);
                                CHECK(IEnumVARIANT_Reset(ev) == S_OK);
                                fetched = 0;
                                CHECK(IEnumVARIANT_Next(ev, 1, &var, &fetched) == S_OK && fetched == 1 && var.vt == VT_DISPATCH);
                                VariantClear(&var);
                                IEnumVARIANT_Release(ev);
                            }
                            kids->lpVtbl->RL(kids);
                        }
                    }
                    if (ch2) ch2->lpVtbl->RL(ch2);
                    if (ch1) ch1->lpVtbl->RL(ch1);
                    SysFreeString(a1); SysFreeString(a2);
                    el->lpVtbl->RL(el);
                }
                d2->lpVtbl->RL(d2);
            }
            IUnknown_Release(d1);
        }
    }
}

int main(int argc, char **argv)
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
    IUnknown *u0 = NULL, *u0again = NULL;
    CHECK(IXMLDOMNodeList_get_item(kids, 0, &k0) == S_OK && IXMLDOMNodeList_get_item(kids, 0, &k0again) == S_OK && k0 && k0again);
    CHECK(IXMLDOMNode_QueryInterface(k0, &IID_IUnknown, (void **)&u0) == S_OK &&
          IXMLDOMNode_QueryInterface(k0again, &IID_IUnknown, (void **)&u0again) == S_OK && u0 == u0again);   /* canonical COM identity per node */
    if (u0) IUnknown_Release(u0);
    if (u0again) IUnknown_Release(u0again);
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

    /* msxml 3.0 documents select with XSLPattern: element names match by qualified name whatever
     * their namespace (WiX Burn reads its manifest, which has a default namespace, that way); 6.0
     * documents use XPath, where they do not */
    {
        static const WCHAR xml[] = L"<BurnManifest xmlns=\"http://schemas.microsoft.com/wix/2008/Burn\"><UX><Payload Id=\"a\"/><Payload Id=\"b\"/></UX><x:Other xmlns:x=\"urn:o\" x:n=\"1\"/></BurnManifest>";
        static const GUID clsid_doc30 = { 0xf5078f32, 0xc551, 0x11d3, { 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21 } };   /* Msxml2.DOMDocument.3.0 */
        IXMLDOMDocument2 *d3 = NULL, *d6 = NULL;
        IXMLDOMNode *nd = NULL;
        IXMLDOMNodeList *nl = NULL;
        VARIANT lang; VariantInit(&lang);
        BSTR x = SysAllocString(xml), sl = SysAllocString(L"SelectionLanguage");
        CHECK(CoCreateInstance(&clsid_doc30, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&d3) == S_OK);
        CHECK(CoCreateInstance(&CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&d6) == S_OK);
        CHECK(IXMLDOMDocument2_getProperty(d3, sl, &lang) == S_OK && lang.vt == VT_BSTR && !wcscmp(lang.bstrVal, L"XSLPattern")); VariantClear(&lang);
        CHECK(IXMLDOMDocument2_getProperty(d6, sl, &lang) == S_OK && lang.vt == VT_BSTR && !wcscmp(lang.bstrVal, L"XPath")); VariantClear(&lang);
        CHECK(IXMLDOMDocument2_loadXML(d3, x, &ok) == S_OK && IXMLDOMDocument2_loadXML(d6, x, &ok) == S_OK);
        BSTR q = SysAllocString(L"/BurnManifest/UX");
        CHECK(IXMLDOMDocument2_selectSingleNode(d3, q, &nd) == S_OK && nd); if (nd) IXMLDOMNode_Release(nd); nd = NULL;
        CHECK(IXMLDOMDocument2_selectSingleNode(d6, q, &nd) == S_FALSE && !nd);
        SysFreeString(q);
        q = SysAllocString(L"BurnManifest/UX/Payload[@Id='b']");
        CHECK(IXMLDOMDocument2_selectSingleNode(d3, q, &nd) == S_OK && nd); if (nd) IXMLDOMNode_Release(nd); nd = NULL;
        SysFreeString(q);
        q = SysAllocString(L"//Payload");
        CHECK(IXMLDOMDocument2_selectNodes(d3, q, &nl) == S_OK && IXMLDOMNodeList_get_length(nl, &n) == S_OK && n == 2); if (nl) IXMLDOMNodeList_Release(nl);
        SysFreeString(q);
        q = SysAllocString(L"//x:Other[@x:n='1']");   /* prefixed names match by their qualified name too */
        CHECK(IXMLDOMDocument2_selectSingleNode(d3, q, &nd) == S_OK && nd); if (nd) IXMLDOMNode_Release(nd); nd = NULL;
        SysFreeString(q);
        VARIANT xp; VariantInit(&xp); xp.vt = VT_BSTR; xp.bstrVal = SysAllocString(L"XPath");
        CHECK(IXMLDOMDocument2_setProperty(d3, sl, xp) == S_OK); VariantClear(&xp);
        q = SysAllocString(L"/BurnManifest/UX");
        CHECK(IXMLDOMDocument2_selectSingleNode(d3, q, &nd) == S_FALSE && !nd);   /* switched to XPath */
        SysFreeString(q);
        SysFreeString(x); SysFreeString(sl);
        IXMLDOMDocument2_Release(d3); IXMLDOMDocument2_Release(d6);
    }

    IXMLDOMElement_Release(root);
    IXMLDOMDocument2_Release(doc);
    test_properties();
    test_validate();
    test_load_paths();
    test_load_strict_stream();
    test_xslt();
    test_relative_refs();
    test_xml_decl();
    test_schema_cache();
    test_schema_imports();
    test_threads();
    test_deep();
    test_detached_and_adopt();
    test_reentrant_locks();
    test_conformance_regressions();
    if (argc > 1) { test_xmlhttp(argv[1]); test_xmlhttp_async(argv[1]); test_response_xml(argv[1]); }
    else printf("  (no HTTP server port: XMLHTTP checks skipped)\n");
    if (argc > 2) test_xmlhttp_tls(argv[2]); else printf("  (no TLS server port: certificate flag checks skipped)\n");
    CoUninitialize();
    if (!fails) printf("MSXML OK\n");
    return fails;
}
