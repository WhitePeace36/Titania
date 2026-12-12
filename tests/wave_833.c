/* Wave 833 regression test (Wine conformance: vbscript, msxml3, dsound):
 *   1. VBScript: a variable argument of a host call is passed by reference (VT_BYREF|VT_VARIANT, the host's change
 *      goes back into the variable; constants, expressions and builtins such as Err by value), the MsgBox/compare
 *      constants, Chr/ChrW (half-to-even rounding, ANSI range errors), Asc, CStr(True), IObjectSafety options of the
 *      script engines, GetIDsOfNames with argument names (DISP_E_UNKNOWNNAME)
 *   2. msxml3: XSLPattern with SelectionNamespaces prefixes; XDR schemas in a schema cache give elements their data type (dt:type) and typed values (date, char,
 *      i8), and validate documents (declared elements, content models, open/closed model, required attributes)
 *   3. dsound: an application's own effect DMO in SetFX (types, in-place processing of the buffer's data,
 *      Discontinuity on Play, a rejected type, no in-place interface, an unknown CLSID, an effect calling DirectSound
 *      on its own buffer from Process: no deadlock) */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <dispex.h>
#include <activscp.h>
#include <objsafe.h>
#include <msxml2.h>
#include <mmreg.h>
#include <dsound.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECK_HR(e, want) do { HRESULT h_ = (e); if (h_ != (HRESULT)(want)) { printf("FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #e, (unsigned long)h_, (unsigned long)(want)); fails++; } } while (0)

/* ================================================================== 1. VBScript */
static const GUID clsid_vbscript = { 0xb54f3741, 0x5b07, 0x11cf, { 0xa4, 0xb0, 0x00, 0xaa, 0x00, 0x4a, 0x55, 0xe8 } };
static const GUID clsid_jscript = { 0xf414c260, 0x6ac0, 0x11cf, { 0xb6, 0xd1, 0x00, 0xaa, 0x00, 0xbb, 0xbb, 0x58 } };

static VARTYPE host_vt, host_inner_vt;   /* what the last host call got */
static int host_calls, script_errors;
static IDispatch *host_script;   /* the script's global dispatch, for cb() */

static HRESULT WINAPI host_QI(IDispatch *d, REFIID riid, void **out)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDispatch)) { *out = d; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI host_AddRef(IDispatch *d) { (void)d; return 2; }
static ULONG WINAPI host_Release(IDispatch *d) { (void)d; return 1; }
static HRESULT WINAPI host_GetTypeInfoCount(IDispatch *d, UINT *n) { (void)d; *n = 0; return S_OK; }
static HRESULT WINAPI host_GetTypeInfo(IDispatch *d, UINT i, LCID l, ITypeInfo **t) { (void)d; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI host_GetIDsOfNames(IDispatch *d, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id)
{
    (void)d; (void)r; (void)c; (void)l;
    if (!_wcsicmp(n[0], L"rec")) { *id = 1; return S_OK; }
    if (!_wcsicmp(n[0], L"cb")) { *id = 2; return S_OK; }
    if (!_wcsicmp(n[0], L"swap")) { *id = 3; return S_OK; }
    *id = DISPID_UNKNOWN;
    return DISP_E_UNKNOWNNAME;
}
/* rec(arg): records the argument's type; a by-reference argument is set to 99 */
static HRESULT WINAPI host_Invoke(IDispatch *d, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *ae)
{
    (void)d; (void)r; (void)l; (void)f; (void)e; (void)ae;
    if (id == 2) {   /* cb(arg): calls the script's SetX back and leaves its argument alone */
        LPOLESTR nm = (LPOLESTR)L"SetX";
        DISPID sid;
        DISPPARAMS none = { NULL, NULL, 0, 0 };
        CHECK(host_script && IDispatch_GetIDsOfNames(host_script, &IID_NULL, &nm, 1, 0, &sid) == S_OK);
        if (host_script) CHECK_HR(IDispatch_Invoke(host_script, sid, &IID_NULL, 0, DISPATCH_METHOD, &none, NULL, NULL, NULL), S_OK);
        if (res) VariantInit(res);
        return S_OK;
    }
    if (id == 3) {   /* swap(s): frees the string and allocates another of the same length (often at the same address) */
        VARIANT *v = p->cArgs && V_VT(&p->rgvarg[0]) == (VT_BYREF | VT_VARIANT) ? V_VARIANTREF(&p->rgvarg[0]) : NULL;
        CHECK(v && V_VT(v) == VT_BSTR);
        if (v && V_VT(v) == VT_BSTR) { SysFreeString(V_BSTR(v)); V_BSTR(v) = SysAllocString(L"new"); }
        if (res) VariantInit(res);
        return S_OK;
    }
    if (id != 1) return DISP_E_MEMBERNOTFOUND;
    host_calls++;
    host_vt = p->cArgs ? V_VT(&p->rgvarg[0]) : VT_EMPTY;
    host_inner_vt = host_vt == (VT_BYREF | VT_VARIANT) ? V_VT(V_VARIANTREF(&p->rgvarg[0])) : VT_EMPTY;
    if (host_vt == (VT_BYREF | VT_VARIANT)) {
        VARIANT *v = V_VARIANTREF(&p->rgvarg[0]);
        VariantClear(v);
        V_VT(v) = VT_I4; V_I4(v) = 99;
    }
    if (res) VariantInit(res);
    return S_OK;
}
static const IDispatchVtbl host_vtbl = { host_QI, host_AddRef, host_Release, host_GetTypeInfoCount, host_GetTypeInfo,
                                         host_GetIDsOfNames, host_Invoke };
static IDispatch host = { (IDispatchVtbl *)&host_vtbl };

static HRESULT WINAPI site_QI(IActiveScriptSite *s, REFIID riid, void **out)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IActiveScriptSite)) { *out = s; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI site_AddRef(IActiveScriptSite *s) { (void)s; return 2; }
static ULONG WINAPI site_Release(IActiveScriptSite *s) { (void)s; return 1; }
static HRESULT WINAPI site_GetLCID(IActiveScriptSite *s, LCID *p) { (void)s; *p = 0x409; return S_OK; }
static HRESULT WINAPI site_GetItemInfo(IActiveScriptSite *s, LPCOLESTR n, DWORD m, IUnknown **u, ITypeInfo **t)
{
    (void)s;
    if (t) *t = NULL;
    if (_wcsicmp(n, L"host") || !(m & SCRIPTINFO_IUNKNOWN)) { if (u) *u = NULL; return TYPE_E_ELEMENTNOTFOUND; }
    *u = (IUnknown *)&host;
    return S_OK;
}
static HRESULT WINAPI site_GetDocVersion(IActiveScriptSite *s, BSTR *v) { (void)s; *v = NULL; return E_NOTIMPL; }
static HRESULT WINAPI site_OnTerminate(IActiveScriptSite *s, const VARIANT *r, const EXCEPINFO *e) { (void)s; (void)r; (void)e; return S_OK; }
static HRESULT WINAPI site_OnStateChange(IActiveScriptSite *s, SCRIPTSTATE st) { (void)s; (void)st; return S_OK; }
static HRESULT WINAPI site_OnScriptError(IActiveScriptSite *s, IActiveScriptError *err) { (void)s; (void)err; script_errors++; return S_OK; }
static HRESULT WINAPI site_OnEnter(IActiveScriptSite *s) { (void)s; return S_OK; }
static HRESULT WINAPI site_OnLeave(IActiveScriptSite *s) { (void)s; return S_OK; }
static const IActiveScriptSiteVtbl site_vtbl = { site_QI, site_AddRef, site_Release, site_GetLCID, site_GetItemInfo,
    site_GetDocVersion, site_OnTerminate, site_OnStateChange, site_OnScriptError, site_OnEnter, site_OnLeave };
static IActiveScriptSite site = { (IActiveScriptSiteVtbl *)&site_vtbl };

/* the mingw headers' IActiveScriptParse differs between 32 and 64 bits only in naming */
#ifdef _WIN64
#define ASP_InitNew IActiveScriptParse64_InitNew
#define ASP_Parse IActiveScriptParse64_ParseScriptText
#define ASP_Release IActiveScriptParse64_Release
#define IID_ASP IID_IActiveScriptParse64
#else
#define ASP_InitNew IActiveScriptParse32_InitNew
#define ASP_Parse IActiveScriptParse32_ParseScriptText
#define ASP_Release IActiveScriptParse32_Release
#define IID_ASP IID_IActiveScriptParse32
#endif

static IActiveScriptParse *vbs_parse;
static HRESULT vbs_run(const WCHAR *code) { return ASP_Parse(vbs_parse, code, NULL, NULL, NULL, 0, 0, 0, NULL, NULL); }
static HRESULT vbs_eval(const WCHAR *expr, VARIANT *out)
{
    VariantInit(out);
    return ASP_Parse(vbs_parse, expr, NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, out, NULL);
}
static void check_i(const WCHAR *expr, VARTYPE vt, LONG val, int line)
{
    VARIANT v;
    HRESULT hr = vbs_eval(expr, &v);
    LONG got = V_VT(&v) == VT_I2 ? V_I2(&v) : V_VT(&v) == VT_I4 ? V_I4(&v) : -12345;
    if (hr != S_OK || V_VT(&v) != vt || got != val) {
        printf("FAIL line %d: %ls = vt %d %ld (hr %#lx), want vt %d %ld\n", line, expr, V_VT(&v), got, (unsigned long)hr, vt, val);
        fails++;
    }
    VariantClear(&v);
}
static void check_s(const WCHAR *expr, const WCHAR *want, int line)
{
    VARIANT v;
    HRESULT hr = vbs_eval(expr, &v);
    if (hr != S_OK || V_VT(&v) != VT_BSTR || wcscmp(V_BSTR(&v), want)) {
        printf("FAIL line %d: %ls = vt %d '%ls' (hr %#lx), want '%ls'\n", line, expr, V_VT(&v),
               V_VT(&v) == VT_BSTR ? V_BSTR(&v) : L"", (unsigned long)hr, want);
        fails++;
    }
    VariantClear(&v);
}

static void test_safety(const GUID *clsid)
{
    IActiveScript *sc = NULL;
    IObjectSafety *os = NULL;
    DWORD sup = 0xdeadbeef, en = 0xdeadbeef;
    CHECK(CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&sc) == S_OK && sc);
    if (!sc) return;
    CHECK(IActiveScript_QueryInterface(sc, &IID_IObjectSafety, (void **)&os) == S_OK && os);
    if (os) {
        const DWORD all = INTERFACESAFE_FOR_UNTRUSTED_DATA | INTERFACE_USES_DISPEX | INTERFACE_USES_SECURITY_MANAGER;
        CHECK_HR(IObjectSafety_GetInterfaceSafetyOptions(os, &IID_NULL, &sup, NULL), E_POINTER);
        CHECK_HR(IObjectSafety_GetInterfaceSafetyOptions(os, &IID_IActiveScript, &sup, &en), S_OK);
        CHECK(sup == all && en == INTERFACE_USES_DISPEX);
        CHECK_HR(IObjectSafety_SetInterfaceSafetyOptions(os, &IID_IActiveScript, all | INTERFACESAFE_FOR_UNTRUSTED_CALLER, all), E_FAIL);
        CHECK_HR(IObjectSafety_SetInterfaceSafetyOptions(os, &IID_IActiveScript, all, all), S_OK);
        CHECK(IObjectSafety_GetInterfaceSafetyOptions(os, &IID_IActiveScript, &sup, &en) == S_OK && en == all);
        CHECK_HR(IObjectSafety_SetInterfaceSafetyOptions(os, &IID_IActiveScript, INTERFACESAFE_FOR_UNTRUSTED_DATA, 0), S_OK);
        CHECK(IObjectSafety_GetInterfaceSafetyOptions(os, &IID_IActiveScript, &sup, &en) == S_OK &&
              en == (INTERFACE_USES_DISPEX | INTERFACE_USES_SECURITY_MANAGER));
        CHECK_HR(IObjectSafety_SetInterfaceSafetyOptions(os, &IID_IActiveScript, all, 0), S_OK);   /* IDispatchEx stays */
        CHECK(IObjectSafety_GetInterfaceSafetyOptions(os, &IID_IActiveScript, &sup, &en) == S_OK && en == INTERFACE_USES_DISPEX);
        IObjectSafety_Release(os);
    }
    IActiveScript_Release(sc);
}

static void test_vbscript(void)
{
    IActiveScript *sc = NULL;
    IDispatch *disp = NULL;
    VARIANT v;
    CHECK(CoCreateInstance(&clsid_vbscript, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&sc) == S_OK && sc);
    if (!sc) return;
    CHECK(IActiveScript_QueryInterface(sc, &IID_ASP, (void **)&vbs_parse) == S_OK && vbs_parse);
    if (!vbs_parse) { IActiveScript_Release(sc); return; }
    CHECK_HR(IActiveScript_SetScriptSite(sc, &site), S_OK);
    CHECK_HR(ASP_InitNew(vbs_parse), S_OK);
    CHECK_HR(IActiveScript_AddNamedItem(sc, L"host", SCRIPTITEM_ISVISIBLE | SCRIPTITEM_GLOBALMEMBERS), S_OK);
    CHECK_HR(IActiveScript_SetScriptState(sc, SCRIPTSTATE_CONNECTED), S_OK);

    /* by reference: a variable (global, local, parameter); by value: a constant, an expression, a literal, Err */
    host_vt = 0;
    CHECK_HR(vbs_run(L"Dim x\nx = 5\nCall rec(x)\n"), S_OK);
    CHECK(host_vt == (VT_BYREF | VT_VARIANT) && host_inner_vt == VT_I2);
    check_i(L"x", VT_I4, 99, __LINE__);   /* the host's change is the variable's */
    CHECK_HR(vbs_run(L"Sub S(a)\nrec a\nEnd Sub\nS vbCritical\n"), S_OK);
    CHECK(host_vt == (VT_BYREF | VT_VARIANT) && host_inner_vt == VT_I2);
    CHECK_HR(vbs_run(L"Sub L\nDim y\ny = \"s\"\nhost.rec y\nEnd Sub\nL\n"), S_OK);
    CHECK(host_vt == (VT_BYREF | VT_VARIANT) && host_inner_vt == VT_BSTR);
    CHECK_HR(vbs_run(L"Call rec(vbCritical)\n"), S_OK);
    CHECK(host_vt == VT_I2);
    CHECK_HR(vbs_run(L"Call rec(x + 1)\n"), S_OK);
    CHECK(host_vt != (VT_BYREF | VT_VARIANT));
    CHECK_HR(vbs_run(L"Call rec(7)\n"), S_OK);
    CHECK(host_vt == VT_I2);
    CHECK_HR(vbs_run(L"Call rec(Err)\n"), S_OK);
    CHECK(host_vt == VT_DISPATCH);
    /* the host left its argument alone: the variable keeps what script it called back set (bug: the value
     * from before the call was written back over it) */
    CHECK(IActiveScript_GetScriptDispatch(sc, NULL, &host_script) == S_OK && host_script);
    CHECK_HR(vbs_run(L"Sub SetX\nx = 42\nEnd Sub\nx = 5\nCall cb(x)\n"), S_OK);
    check_i(L"x", VT_I2, 42, __LINE__);
    /* a new string of the same length goes back too (bug: same bytes in the VARIANT, the old value was kept) */
    CHECK_HR(vbs_run(L"x = \"old\"\nCall swap(x)\n"), S_OK);
    check_s(L"x", L"new", __LINE__);
    if (host_script) IDispatch_Release(host_script);
    host_script = NULL;

    /* constants */
    check_i(L"vbCritical", VT_I2, 16, __LINE__);
    check_i(L"vbExclamation", VT_I2, 48, __LINE__);
    check_i(L"vbDefaultButton3", VT_I2, 512, __LINE__);
    check_i(L"vbSystemModal", VT_I2, 4096, __LINE__);
    check_i(L"vbYesNo", VT_I2, 4, __LINE__);
    check_i(L"vbNo", VT_I2, 7, __LINE__);
    check_i(L"vbDatabaseCompare", VT_I2, 2, __LINE__);
    check_i(L"vbMsgBoxRight", VT_I4, 524288, __LINE__);
    check_i(L"vbMsgBoxRtlReading", VT_I4, 1048576, __LINE__);

    /* Chr / ChrW / Asc / CStr */
    check_s(L"Chr(119.5)", L"x", __LINE__);   /* half to even */
    check_s(L"Chr(120.5)", L"x", __LINE__);
    check_s(L"ChrW(&h263A)", L"\x263a", __LINE__);
    check_i(L"Asc(\"A\")", VT_I2, 65, __LINE__);
    check_i(L"AscW(ChrW(&h263A))", VT_I2, 0x263a, __LINE__);
    check_s(L"CStr(True)", L"True", __LINE__);
    check_s(L"CStr(False)", L"False", __LINE__);
    script_errors = 0;
    CHECK(vbs_eval(L"Chr(256)", &v) != S_OK);   /* the ANSI code page is single-byte here */
    VariantClear(&v);
    CHECK(vbs_eval(L"ChrW(65536)", &v) != S_OK);
    VariantClear(&v);
    CHECK(vbs_eval(L"Asc(\"\")", &v) != S_OK);
    VariantClear(&v);
    CHECK(script_errors == 3);

    /* GetIDsOfNames: no DISPIDs for argument names */
    CHECK_HR(vbs_run(L"Function F(a)\nF = a\nEnd Function\n"), S_OK);
    CHECK(IActiveScript_GetScriptDispatch(sc, NULL, &disp) == S_OK && disp);
    if (disp) {
        LPOLESTR names[2] = { (LPOLESTR)L"F", (LPOLESTR)L"a" };
        DISPID ids[2] = { 0, 0 };
        CHECK_HR(IDispatch_GetIDsOfNames(disp, &IID_NULL, names, 2, 0, ids), DISP_E_UNKNOWNNAME);
        CHECK(ids[0] > 0 && ids[1] == DISPID_UNKNOWN);
        CHECK_HR(IDispatch_GetIDsOfNames(disp, &IID_NULL, names, 1, 0, ids), S_OK);
        names[0] = (LPOLESTR)L"nosuch";
        CHECK_HR(IDispatch_GetIDsOfNames(disp, &IID_NULL, names, 1, 0, ids), DISP_E_UNKNOWNNAME);
        IDispatch_Release(disp);
    }
    IActiveScript_Close(sc);
    ASP_Release(vbs_parse);
    vbs_parse = NULL;
    IActiveScript_Release(sc);
}

/* ================================================================== 2. msxml3 XDR */
static const GUID clsid_doc30 = { 0xf5078f32, 0xc551, 0x11d3, { 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21 } };
static const GUID clsid_cache30 = { 0xf5078f34, 0xc551, 0x11d3, { 0x89, 0xb9, 0x00, 0x00, 0xf8, 0x1f, 0xe2, 0x21 } };

static IXMLDOMDocument2 *doc_from(const WCHAR *xml)
{
    IXMLDOMDocument2 *d = NULL;
    VARIANT_BOOL ok = VARIANT_FALSE;
    BSTR b = SysAllocString(xml);
    CHECK(CoCreateInstance(&clsid_doc30, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument2, (void **)&d) == S_OK && d);
    if (d) { IXMLDOMDocument2_put_async(d, VARIANT_FALSE); CHECK(IXMLDOMDocument2_loadXML(d, b, &ok) == S_OK && ok); }
    SysFreeString(b);
    return d;
}
static void with_schemas(IXMLDOMDocument2 *d, IXMLDOMSchemaCollection *c)
{
    VARIANT v;
    V_VT(&v) = VT_DISPATCH; V_DISPATCH(&v) = (IDispatch *)c;
    CHECK_HR(IXMLDOMDocument2_putref_schemas(d, v), S_OK);
}
static HRESULT validate(const WCHAR *xml, IXMLDOMSchemaCollection *c)
{
    IXMLDOMDocument2 *d = doc_from(xml);
    IXMLDOMParseError *err = NULL;
    HRESULT hr = E_FAIL;
    if (!d) return hr;
    with_schemas(d, c);
    hr = IXMLDOMDocument2_validate(d, &err);
    CHECK(err != NULL);
    if (err) {
        LONG code = 0;
        IXMLDOMParseError_get_errorCode(err, &code);
        CHECK(hr == S_OK ? code == 0 : code != 0);
        IXMLDOMParseError_Release(err);
    }
    IXMLDOMDocument2_Release(d);
    return hr;
}

static const WCHAR xdr_types[] =
    L"<Schema xmlns='urn:schemas-microsoft-com:xml-data' xmlns:dt='urn:schemas-microsoft-com:datatypes'>"
    L"<ElementType name='i' dt:type='i4'/><ElementType name='d' dt:type='date'/>"
    L"<ElementType name='t' content='textOnly'><datatype dt:type='dateTime'/></ElementType>"
    L"<ElementType name='c' dt:type='char'/><ElementType name='l' dt:type='i8'/><ElementType name='s' dt:type='string'/>"
    L"<ElementType name='bad' dt:type='date'/>"
    L"<ElementType name='r' content='eltOnly' order='many'>"
    L"<element type='i'/><element type='d'/><element type='t'/><element type='c'/><element type='l'/><element type='s'/>"
    L"<element type='bad'/></ElementType></Schema>";
static const WCHAR xdr_seq[] =
    L"<Schema xmlns='urn:schemas-microsoft-com:xml-data'>"
    L"<ElementType name='a' content='empty' model='closed'/><ElementType name='b' content='empty' model='closed'/>"
    L"<ElementType name='e' content='empty' model='closed'/>"
    L"<AttributeType name='id'/>"
    L"<ElementType name='top' content='eltOnly' model='open' order='seq'>"
    L"<attribute type='id' required='yes'/><element type='a'/>"
    L"<group order='one'><element type='a'/><element type='b'/></group>"
    L"<element type='b' minOccurs='0' maxOccurs='*'/></ElementType>"
    L"<ElementType name='shut' content='eltOnly' model='closed'><element type='a'/></ElementType></Schema>";

static void typed(IXMLDOMDocument2 *d, const WCHAR *xpath, const WCHAR *dtype, VARTYPE vt, HRESULT want_hr, int line)
{
    IXMLDOMNode *n = NULL;
    BSTR q = SysAllocString(xpath);
    VARIANT t, v;
    HRESULT hr;
    VariantInit(&t); VariantInit(&v);
    if (IXMLDOMDocument2_selectSingleNode(d, q, &n) != S_OK || !n) { printf("FAIL line %d: no %ls\n", line, xpath); fails++; SysFreeString(q); return; }
    SysFreeString(q);
    hr = IXMLDOMNode_get_dataType(n, &t);
    if (dtype ? hr != S_OK || V_VT(&t) != VT_BSTR || wcscmp(V_BSTR(&t), dtype) : hr != S_FALSE || V_VT(&t) != VT_NULL) {
        printf("FAIL line %d: %ls dataType hr %#lx vt %d\n", line, xpath, (unsigned long)hr, V_VT(&t)); fails++;
    }
    hr = IXMLDOMNode_get_nodeTypedValue(n, &v);
    if (hr != want_hr || (hr == S_OK && V_VT(&v) != vt)) {
        printf("FAIL line %d: %ls typed value hr %#lx vt %d, want %#lx vt %d\n", line, xpath, (unsigned long)hr, V_VT(&v),
               (unsigned long)want_hr, vt); fails++;
    }
    if (vt == VT_DATE && hr == S_OK && !wcscmp(xpath, L"//d")) CHECK(V_DATE(&v) == 35827.0);   /* 1998-02-01 */
    if (vt == VT_DATE && hr == S_OK && !wcscmp(xpath, L"//t")) CHECK(V_DATE(&v) > 35827.52 && V_DATE(&v) < 35827.53);   /* 12:34:56 */
    if (vt == VT_I4 && hr == S_OK && !wcscmp(xpath, L"//c")) CHECK(V_I4(&v) == 'u');
    if (vt == VT_I4 && hr == S_OK && !wcscmp(xpath, L"//i")) CHECK(V_I4(&v) == -42);
    VariantClear(&t); VariantClear(&v);
    IXMLDOMNode_Release(n);
}

/* XSLPattern (msxml3's default): a prefix registered in SelectionNamespaces selects by namespace and wins over the
 * document's own prefix; an unregistered one matches the qualified name */
static void test_xslpattern_ns(void)
{
    IXMLDOMDocument2 *d = doc_from(L"<r xmlns:p='urn:1'><p:a/><q:a xmlns:q='urn:2'/><p:b/></r>");
    BSTR sel = SysAllocString(L"SelectionNamespaces");
    VARIANT nsv;
    static const struct { const WCHAR *ns, *query; LONG want; } t[] = {
        { L"", L"//p:a", 1 }, { L"", L"//p:*", 2 }, { L"", L"//q:a", 1 },
        { L"xmlns:p='urn:2'", L"//p:a", 1 },   /* now q:a */
        { L"xmlns:p='urn:2'", L"//p:b", 0 },
        { L"xmlns:p='urn:2'", L"//p:*", 1 },
        { L"xmlns:p='urn:none'", L"//p:a", 0 },
    };
    if (!d) { SysFreeString(sel); return; }
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        IXMLDOMNodeList *l = NULL;
        BSTR q = SysAllocString(t[i].query);
        LONG n = -1;
        V_VT(&nsv) = VT_BSTR; V_BSTR(&nsv) = SysAllocString(t[i].ns);
        CHECK_HR(IXMLDOMDocument2_setProperty(d, sel, nsv), S_OK);
        CHECK_HR(IXMLDOMDocument2_selectNodes(d, q, &l), S_OK);
        if (l) { IXMLDOMNodeList_get_length(l, &n); IXMLDOMNodeList_Release(l); }
        if (n != t[i].want) { printf("FAIL: XSLPattern %ls with '%ls': %ld nodes, want %ld\n", t[i].query, t[i].ns, n, t[i].want); fails++; }
        VariantClear(&nsv);
        SysFreeString(q);
    }
    SysFreeString(sel);
    IXMLDOMDocument2_Release(d);
}

static void test_xdr(void)
{
    IXMLDOMSchemaCollection *c = NULL;
    IXMLDOMDocument2 *s1 = doc_from(xdr_types), *s2 = doc_from(xdr_seq), *d;
    VARIANT v;
    BSTR ns;
    CHECK(CoCreateInstance(&clsid_cache30, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMSchemaCollection, (void **)&c) == S_OK && c);
    if (!c || !s1 || !s2) goto done;
    V_VT(&v) = VT_DISPATCH; V_DISPATCH(&v) = (IDispatch *)s1;
    ns = SysAllocString(L"urn:x-schema:w833");
    CHECK_HR(IXMLDOMSchemaCollection_add(c, ns, v), S_OK);
    SysFreeString(ns);
    V_DISPATCH(&v) = (IDispatch *)s2;
    ns = SysAllocString(L"");
    CHECK_HR(IXMLDOMSchemaCollection_add(c, ns, v), S_OK);
    SysFreeString(ns);

    /* validation against the XDR schema */
    CHECK_HR(validate(L"<top id='1'><a/><b/></top>", c), S_OK);
    CHECK_HR(validate(L"<top id='1'><a/><a/><b/><b/><b/></top>", c), S_OK);
    CHECK_HR(validate(L"<top id='1'><a/><b/><e/></top>", c), S_OK);        /* open model: a declared extra at the end */
    CHECK_HR(validate(L"<top id='1'><e/><a/><b/></top>", c), S_FALSE);     /* ... but only there */
    CHECK_HR(validate(L"<top id='1'><a/><b/><zz/></top>", c), S_FALSE);    /* undeclared element */
    CHECK_HR(validate(L"<top><a/><b/></top>", c), S_FALSE);               /* required attribute missing */
    CHECK_HR(validate(L"<top id='1'><a/></top>", c), S_FALSE);            /* the group needs one element */
    CHECK_HR(validate(L"<top id='1'><a/><b><a/></b></top>", c), S_FALSE); /* b is empty */
    CHECK_HR(validate(L"<shut><a/></shut>", c), S_OK);
    CHECK_HR(validate(L"<shut><a/><e/></shut>", c), S_FALSE);             /* closed model */
    CHECK_HR(validate(L"<shut x='1'><a/></shut>", c), S_FALSE);           /* closed: undeclared attribute */
    CHECK_HR(validate(L"<nope/>", c), S_FALSE);                           /* root not declared */
    {   /* maxOccurs='*' over many children, then a declared extra: linear (bug: quadratic, seconds) */
        enum { N = 50000 };
        WCHAR *big = (WCHAR *)malloc((N * 4 + 64) * sizeof(WCHAR)), *w = big;
        if (big) {
            DWORD t0;
            wcscpy(w, L"<top id='1'><a/><a/>");
            w += wcslen(w);
            for (int i = 0; i < N; i++) { memcpy(w, L"<b/>", 4 * sizeof(WCHAR)); w += 4; }
            wcscpy(w, L"<e/></top>");
            t0 = GetTickCount();
            CHECK_HR(validate(big, c), S_OK);
            CHECK(GetTickCount() - t0 < 3000);
            free(big);
        }
    }
    /* data types and typed values from the schema */
    d = doc_from(L"<r xmlns='urn:x-schema:w833'><i>-42</i><d>1998-02-01</d><t>1998-02-01T12:34:56</t><c>u</c>"
                 L"<l>5</l><s>text</s><bad>1998-13-01</bad></r>");
    if (d) {
        IXMLDOMDocument2 *plain = doc_from(L"<r xmlns='urn:x-schema:w833'><i>-42</i></r>");
        BSTR sel = SysAllocString(L"SelectionNamespaces"), lang = SysAllocString(L"SelectionLanguage");
        VARIANT nsv, xp;
        V_VT(&nsv) = VT_BSTR; V_BSTR(&nsv) = SysAllocString(L"xmlns:x='urn:x-schema:w833'");
        V_VT(&xp) = VT_BSTR; V_BSTR(&xp) = SysAllocString(L"XPath");
        CHECK_HR(IXMLDOMDocument2_setProperty(d, lang, xp), S_OK);
        CHECK_HR(IXMLDOMDocument2_setProperty(d, sel, nsv), S_OK);
        if (plain) {   /* no schema: no data type */
            CHECK_HR(IXMLDOMDocument2_setProperty(plain, sel, nsv), S_OK);
            typed(plain, L"//x:i", NULL, VT_BSTR, S_OK, __LINE__);
            IXMLDOMDocument2_Release(plain);
        }
        VariantClear(&nsv);
        VariantClear(&xp);
        SysFreeString(sel);
        SysFreeString(lang);
        with_schemas(d, c);
        typed(d, L"//x:i", L"i4", VT_I4, S_OK, __LINE__);
        typed(d, L"//x:d", L"date", VT_DATE, S_OK, __LINE__);
        typed(d, L"//x:t", L"dateTime", VT_DATE, S_OK, __LINE__);
        typed(d, L"//x:c", L"char", VT_I4, S_OK, __LINE__);
        typed(d, L"//x:l", L"i8", VT_NULL, S_OK, __LINE__);
        typed(d, L"//x:s", NULL, VT_BSTR, S_OK, __LINE__);   /* string: no data type */
        typed(d, L"//x:bad", L"date", VT_DATE, DISP_E_TYPEMISMATCH, __LINE__);   /* month 13 */
        IXMLDOMDocument2_Release(d);
    }

done:
    if (c) IXMLDOMSchemaCollection_Release(c);
    if (s1) IXMLDOMDocument2_Release(s1);
    if (s2) IXMLDOMDocument2_Release(s2);
}

/* ================================================================== 3. dsound application DMO */
DEFINE_GUID(w833_IID_IMediaObject, 0xd8ad0f58, 0x5494, 0x4102, 0x97, 0xc5, 0xec, 0x79, 0x8e, 0x59, 0xbc, 0xf4);
DEFINE_GUID(w833_IID_IMediaObjectInPlace, 0x651b9ad0, 0x0fc7, 0x4aa9, 0x95, 0x38, 0xd8, 0x99, 0x31, 0x01, 0x07, 0x41);
static const GUID clsid_dmo = { 0x8330001, 0x1234, 0x5678, { 1, 2, 3, 4, 5, 6, 7, 8 } };
static const GUID clsid_dmo_noinplace = { 0x8330002, 0x1234, 0x5678, { 1, 2, 3, 4, 5, 6, 7, 8 } };
static const GUID clsid_unknown = { 0x8330003, 0x1234, 0x5678, { 1, 2, 3, 4, 5, 6, 7, 8 } };

typedef struct { GUID majortype, subtype; BOOL fixed, temporal; ULONG sample; GUID formattype; IUnknown *unk; ULONG cb; BYTE *pb; } MT;
typedef struct DmoObj DmoObj;
typedef struct { HRESULT (WINAPI *QI)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *); void *m[21]; } DmoVtbl;
typedef struct { HRESULT (WINAPI *QI)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *);
                 HRESULT (WINAPI *Process)(void *, ULONG, BYTE *, LONGLONG, DWORD); void *Clone, *GetLatency; } InPlaceVtbl;
struct DmoObj { const DmoVtbl *vt; const InPlaceVtbl *ip; LONG refs; BOOL inplace; };
static WAVEFORMATEX dmo_in;
static ULONG dmo_in_sample, dmo_out_sample;
static int dmo_set_in, dmo_set_out, dmo_discont;
static HANDLE dmo_processed, dmo_reentered;
static IDirectSoundBuffer8 *volatile dmo_reenter;

static HRESULT WINAPI dmo_qi(void *p, REFIID riid, void **out)
{
    DmoObj *o = (DmoObj *)p;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &w833_IID_IMediaObject)) *out = o;
    else if (o->inplace && IsEqualGUID(riid, &w833_IID_IMediaObjectInPlace)) *out = &o->ip;
    else { *out = NULL; return E_NOINTERFACE; }
    InterlockedIncrement(&o->refs);
    return S_OK;
}
static ULONG WINAPI dmo_addref(void *p) { return InterlockedIncrement(&((DmoObj *)p)->refs); }
static ULONG WINAPI dmo_release(void *p) { return InterlockedDecrement(&((DmoObj *)p)->refs); }
static HRESULT WINAPI dmo_notimpl(void) { return E_NOTIMPL; }
static HRESULT WINAPI dmo_setin(void *p, DWORD i, const MT *mt, DWORD f)
{
    (void)p;
    const WAVEFORMATEX *w = (const WAVEFORMATEX *)mt->pb;
    dmo_set_in++;
    CHECK(!i && !f && mt->fixed && !mt->temporal && mt->cb >= sizeof(WAVEFORMATEX));
    if (w->wBitsPerSample != 8) return 0x80040205;   /* DMO_E_TYPE_NOT_ACCEPTED */
    dmo_in = *w;
    dmo_in_sample = mt->sample;
    return S_OK;
}
static HRESULT WINAPI dmo_setout(void *p, DWORD i, const MT *mt, DWORD f)
{
    (void)p; (void)i; (void)f;
    dmo_set_out++;
    dmo_out_sample = mt->sample;
    CHECK(!memcmp(mt->pb, &dmo_in, sizeof dmo_in));
    return S_OK;
}
static HRESULT WINAPI dmo_discontinuity(void *p, DWORD i) { (void)p; (void)i; dmo_discont++; return S_OK; }
static HRESULT WINAPI ip_qi(void *p, REFIID riid, void **out) { return dmo_qi((BYTE *)p - offsetof(DmoObj, ip), riid, out); }
static ULONG WINAPI ip_addref(void *p) { return dmo_addref((BYTE *)p - offsetof(DmoObj, ip)); }
static ULONG WINAPI ip_release(void *p) { return dmo_release((BYTE *)p - offsetof(DmoObj, ip)); }
static HRESULT WINAPI ip_process(void *p, ULONG size, BYTE *data, LONGLONG start, DWORD flags)
{
    (void)p;
    CHECK(!start && !flags);
    for (ULONG i = 0; i + 4 <= size; i++)
        if (!memcmp(data + i, "\xad\x10\xda\x7a", 4)) { SetEvent(dmo_processed); break; }
    IDirectSoundBuffer8 *b = dmo_reenter;
    if (b) {   /* the application's code: DirectSound on the same buffer (bug: deadlock, Process ran under the device lock) */
        DWORD play = ~0u, write = ~0u, st = 0;
        if (IDirectSoundBuffer8_GetCurrentPosition(b, &play, &write) == DS_OK && play != ~0u
            && IDirectSoundBuffer8_GetStatus(b, &st) == DS_OK && (st & DSBSTATUS_PLAYING)
            && IDirectSoundBuffer8_SetVolume(b, -100) == DS_OK
            && IDirectSoundBuffer8_SetFX(b, 0, NULL, NULL) == DSERR_INVALIDCALL)   /* playing */
            SetEvent(dmo_reentered);
    }
    return S_FALSE;
}
static DmoVtbl dmo_vtbl;
static const InPlaceVtbl ip_vtbl = { ip_qi, ip_addref, ip_release, ip_process, (void *)dmo_notimpl, (void *)dmo_notimpl };
static DmoObj dmo_a = { &dmo_vtbl, &ip_vtbl, 1, TRUE }, dmo_b = { &dmo_vtbl, &ip_vtbl, 1, FALSE };

static HRESULT WINAPI cf_qi(IClassFactory *f, REFIID riid, void **out)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IClassFactory)) { *out = f; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cf_addref(IClassFactory *f) { (void)f; return 2; }
static ULONG WINAPI cf_release(IClassFactory *f) { (void)f; return 1; }
static HRESULT WINAPI cf_create_a(IClassFactory *f, IUnknown *o, REFIID riid, void **out) { (void)f; (void)o; return dmo_qi(&dmo_a, riid, out); }
static HRESULT WINAPI cf_create_b(IClassFactory *f, IUnknown *o, REFIID riid, void **out) { (void)f; (void)o; return dmo_qi(&dmo_b, riid, out); }
static HRESULT WINAPI cf_lock(IClassFactory *f, BOOL l) { (void)f; (void)l; return S_OK; }
static const IClassFactoryVtbl cf_vtbl_a = { cf_qi, cf_addref, cf_release, cf_create_a, cf_lock };
static const IClassFactoryVtbl cf_vtbl_b = { cf_qi, cf_addref, cf_release, cf_create_b, cf_lock };
static IClassFactory cf_a = { (IClassFactoryVtbl *)&cf_vtbl_a }, cf_b = { (IClassFactoryVtbl *)&cf_vtbl_b };

static IDirectSoundBuffer8 *fx_buffer(IDirectSound8 *ds, WORD bits)
{
    WAVEFORMATEX w = { WAVE_FORMAT_PCM, 1, 22050, 22050 * bits / 8, (WORD)(bits / 8), bits, 0 };
    DSBUFFERDESC bd = { sizeof bd, DSBCAPS_CTRLFX | DSBCAPS_CTRLVOLUME | DSBCAPS_GLOBALFOCUS, 22050 * bits / 8, 0, &w, { 0 } };
    IDirectSoundBuffer *b = NULL;
    IDirectSoundBuffer8 *b8 = NULL;
    if (IDirectSound8_CreateSoundBuffer(ds, &bd, &b, NULL) != DS_OK || !b) { CHECK(!"CreateSoundBuffer"); return NULL; }
    CHECK(IDirectSoundBuffer_QueryInterface(b, &IID_IDirectSoundBuffer8, (void **)&b8) == S_OK);
    IDirectSoundBuffer_Release(b);
    return b8;
}

static void test_dsound_dmo(void)
{
    IDirectSound8 *ds = NULL;
    IDirectSoundBuffer8 *b;
    DSEFFECTDESC fx = { sizeof fx, 0, clsid_dmo, 0, 0 };
    DWORD res = 0, ca = 0, cb = 0;
    void *p1, *p2;
    DWORD n1, n2;
    for (int i = 0; i < 21; i++) dmo_vtbl.m[i] = (void *)dmo_notimpl;
    dmo_vtbl.QI = dmo_qi; dmo_vtbl.AddRef = dmo_addref; dmo_vtbl.Release = dmo_release;
    dmo_vtbl.m[5] = (void *)dmo_setin; dmo_vtbl.m[6] = (void *)dmo_setout; dmo_vtbl.m[14] = (void *)dmo_discontinuity;
    dmo_processed = CreateEventA(NULL, TRUE, FALSE, NULL);
    dmo_reentered = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(CoRegisterClassObject(&clsid_dmo, (IUnknown *)&cf_a, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &ca) == S_OK);
    CHECK(CoRegisterClassObject(&clsid_dmo_noinplace, (IUnknown *)&cf_b, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cb) == S_OK);
    if (DirectSoundCreate8(NULL, &ds, NULL) != DS_OK || !ds) { CHECK(!"DirectSoundCreate8"); goto done; }
    CHECK(IDirectSound8_SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_PRIORITY) == DS_OK);

    if ((b = fx_buffer(ds, 8))) {
        CHECK(IDirectSoundBuffer8_Lock(b, 0, 0, &p1, &n1, &p2, &n2, DSBLOCK_ENTIREBUFFER) == DS_OK);
        for (DWORD i = 0; i < n1; i++) ((BYTE *)p1)[i] = "\xad\x10\xda\x7a"[i % 4];
        CHECK(IDirectSoundBuffer8_Unlock(b, p1, n1, p2, n2) == DS_OK);
        CHECK_HR(IDirectSoundBuffer8_SetFX(b, 1, &fx, &res), DS_OK);
        CHECK(res == DSFXR_LOCSOFTWARE);
        CHECK(dmo_set_in == 1 && dmo_set_out == 1 && dmo_in.nSamplesPerSec == 22050 && dmo_in.wBitsPerSample == 8);
        CHECK(dmo_in_sample == 1 && dmo_out_sample == 1);   /* block align 1 in, and always 1 out */
        CHECK(dmo_a.refs > 1);
        CHECK_HR(IDirectSoundBuffer8_Play(b, 0, 0, DSBPLAY_LOOPING), DS_OK);
        CHECK(dmo_discont == 1);
        CHECK(WaitForSingleObject(dmo_processed, 2000) == WAIT_OBJECT_0);   /* the buffer's own 8-bit data */
        CHECK_HR(IDirectSoundBuffer8_Play(b, 0, 0, DSBPLAY_LOOPING), DS_OK);   /* already playing: no discontinuity */
        CHECK(dmo_discont == 1);
        CHECK_HR(IDirectSoundBuffer8_Stop(b), DS_OK);
        CHECK_HR(IDirectSoundBuffer8_Play(b, 0, 0, 0), DS_OK);
        CHECK(dmo_discont == 2);
        CHECK_HR(IDirectSoundBuffer8_Stop(b), DS_OK);
        {
            IUnknown *u = NULL;
            CHECK(IDirectSoundBuffer8_GetObjectInPath(b, &GUID_All_Objects, 0, &w833_IID_IMediaObject, (void **)&u) == DS_OK && u == (IUnknown *)&dmo_a);
            if (u) IUnknown_Release(u);
        }
        CHECK_HR(IDirectSoundBuffer8_SetFX(b, 0, NULL, NULL), DS_OK);
        CHECK(dmo_a.refs == 1);   /* released with the effect */
        fx.guidDSFXClass = clsid_dmo_noinplace;   /* DirectSound needs in-place processing */
        CHECK(IDirectSoundBuffer8_SetFX(b, 1, &fx, &res) != DS_OK);
        CHECK(dmo_b.refs == 1);
        fx.guidDSFXClass = clsid_unknown;
        CHECK_HR(IDirectSoundBuffer8_SetFX(b, 1, &fx, &res), REGDB_E_CLASSNOTREG);
        CHECK(res == DSFXR_UNKNOWN);
        IDirectSoundBuffer8_Release(b);
    }
    if ((b = fx_buffer(ds, 16))) {   /* the DMO takes 8 bits only */
        fx.guidDSFXClass = clsid_dmo;
        res = 0;
        CHECK_HR(IDirectSoundBuffer8_SetFX(b, 1, &fx, &res), 0x80040205);
        CHECK(res == DSFXR_UNKNOWN);
        CHECK(dmo_a.refs == 1);
        IDirectSoundBuffer8_Release(b);
    }
    if ((b = fx_buffer(ds, 8))) {
        CHECK_HR(IDirectSoundBuffer8_SetFX(b, 1, &fx, &res), DS_OK);
        dmo_reenter = b;
        CHECK_HR(IDirectSoundBuffer8_Play(b, 0, 0, DSBPLAY_LOOPING), DS_OK);
        CHECK(WaitForSingleObject(dmo_reentered, 2000) == WAIT_OBJECT_0);
        CHECK_HR(IDirectSoundBuffer8_Stop(b), DS_OK);
        dmo_reenter = NULL;
        IDirectSoundBuffer8_Release(b);   /* the mixer may still hold it: it goes when the mixer is done */
    }
    IDirectSound8_Release(ds);
done:
    if (ca) CoRevokeClassObject(ca);
    if (cb) CoRevokeClassObject(cb);
    CloseHandle(dmo_processed);
    CloseHandle(dmo_reentered);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_safety(&clsid_vbscript);
    test_safety(&clsid_jscript);
    test_vbscript();
    test_xslpattern_ns();
    test_xdr();
    test_dsound_dmo();
    CoUninitialize();
    if (fails) { printf("WAVE_833: %d failure(s)\n", fails); return 1; }
    printf("WAVE_833 OK\n");
    return 0;
}
