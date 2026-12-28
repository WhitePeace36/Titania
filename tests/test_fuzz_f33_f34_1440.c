/*
 * Pass-1 Wave F33 + Wave F34 Win11 10.0.26100 parity regression tests (#124-#128, p8s6):
 *   #124 msxml: DOMDocument60 / FTDOMDocument60::loadXML rejects unbound namespace prefixes
 *        and trailing non-whitespace / control chars after root element (even after NS URI warning)
 *   #125 wmi: ExecNotificationQuery bad WQL returns WBEM_E_UNPARSABLE_QUERY (0x80041058);
 *        IWbemClassObject BeginMethodEnumeration / NextMethod / EndMethodEnumeration / PutMethod / DeleteMethod
 *   #126 urlmon: CreateUri rejects C1 controls (0x80..0x9F) and ASCII space/controls in non-ASCII IDN hosts
 *        while preserving pure-ASCII and valid IDN hosts
 *   #127 bcp47langs: Bcp47IsWellFormed / Bcp47Normalize enforce RFC 5646 subtag-position grammar
 *   #128 mshtml: IMarkupServices::ParseGlobal / ParseString reject uninitialized HTMLDocument before InitNew()
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        g_fails++; \
    } \
} while (0)

#define VSLOT(obj, idx, fn_t) ((fn_t)(*(void ***)(obj))[(idx)])

/* =========================================================================
 * #124: MSXML DOMDocument60 / FTDOMDocument60::loadXML
 * ========================================================================= */
static const CLSID CLSID_DOMDoc60_F33   = { 0x88D96A05, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const CLSID CLSID_FTDOMDoc60_F33 = { 0x88D96A06, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };

static int disp_load_xml(IDispatch *disp, const WCHAR *xml, LONG *out_err)
{
    if (out_err) *out_err = 0;
    LPOLESTR name = (LPOLESTR)L"loadXML";
    DISPID did = DISPID_UNKNOWN;
    if (IDispatch_GetIDsOfNames(disp, &IID_NULL, &name, 1, LOCALE_USER_DEFAULT, &did) != S_OK)
        return -1;
    VARIANT arg, res;
    VariantInit(&arg);
    VariantInit(&res);
    arg.vt = VT_BSTR;
    arg.bstrVal = SysAllocString(xml);
    DISPPARAMS dp = { &arg, NULL, 1, 0 };
    HRESULT hr = IDispatch_Invoke(disp, did, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp, &res, NULL, NULL);
    int ok = (hr == S_OK && res.vt == VT_BOOL && res.boolVal == VARIANT_TRUE) ? 1 : 0;
    VariantClear(&arg);
    VariantClear(&res);

    if (out_err && !ok) {
        LPOLESTR pe_name = (LPOLESTR)L"parseError";
        DISPID pe_id = DISPID_UNKNOWN;
        if (IDispatch_GetIDsOfNames(disp, &IID_NULL, &pe_name, 1, LOCALE_USER_DEFAULT, &pe_id) == S_OK) {
            DISPPARAMS empty = { NULL, NULL, 0, 0 };
            VARIANT pe;
            VariantInit(&pe);
            if (IDispatch_Invoke(disp, pe_id, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET, &empty, &pe, NULL, NULL) == S_OK &&
                pe.vt == VT_DISPATCH && pe.pdispVal) {
                LPOLESTR ec_name = (LPOLESTR)L"errorCode";
                DISPID ec_id = DISPID_UNKNOWN;
                if (IDispatch_GetIDsOfNames(pe.pdispVal, &IID_NULL, &ec_name, 1, LOCALE_USER_DEFAULT, &ec_id) == S_OK) {
                    VARIANT ec;
                    VariantInit(&ec);
                    if (IDispatch_Invoke(pe.pdispVal, ec_id, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYGET, &empty, &ec, NULL, NULL) == S_OK &&
                        ec.vt == VT_I4) {
                        *out_err = ec.lVal;
                    }
                    VariantClear(&ec);
                }
            }
            VariantClear(&pe);
        }
    }
    return ok;
}

static void test_msxml_strict(void)
{
    const CLSID *clsids[2] = { &CLSID_DOMDoc60_F33, &CLSID_FTDOMDoc60_F33 };
    const char *names[2] = { "DOMDocument60", "FTDOMDocument60" };

    for (int i = 0; i < 2; i++) {
        IDispatch *doc = NULL;
        HRESULT hr = CoCreateInstance(clsids[i], NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&doc);
        CHECK(hr == S_OK && doc != NULL, "%s CoCreate hr=0x%08lx", names[i], (unsigned long)hr);
        if (!doc) continue;

        LONG ec = 0;
        /* Exact p8s6 s=2 st=3008: unbound xsl: prefix (xmlns:x\xFF\xFF) */
        CHECK(disp_load_xml(doc,
            L"<xsl:stylesheet version='1.0' xmlns:x\x00ff\x00ff='http://www.w3.org/1999/XSL/Transform'>"
            L"<xsl:template match='/'><out/></xsl:template></xsl:stylesheet>", &ec) == 0 &&
            ec == (LONG)0xC00CE01D,
            "%s unbound elem prefix expected 0 / 0xC00CE01D got ec=0x%08lx", names[i], (unsigned long)ec);

        /* Unbound attribute prefix */
        ec = 0;
        CHECK(disp_load_xml(doc, L"<root p:attr='1'/>", &ec) == 0 && ec == (LONG)0xC00CE01D,
            "%s unbound attr prefix expected 0 / 0xC00CE01D got ec=0x%08lx", names[i], (unsigned long)ec);

        /* Predefined xml: prefix remains valid */
        CHECK(disp_load_xml(doc, L"<root xml:lang='en' xml:space='preserve'/>", NULL) == 1,
            "%s predefined xml: prefix must pass", names[i]);

        /* Exact p8s6 s=5 st=3001: NS URI with spaces (no trailing junk) must pass */
        CHECK(disp_load_xml(doc,
            L"<xsl:stylesheet version='1.0' xmlns:xsl='http://www.w3.org/1999/XSL/Transfo  '>"
            L"<xsl:template match='/'><out/></xsl:template></xsl:stylesheet>", NULL) == 1,
            "%s NS URI with spaces must pass", names[i]);

        /* Exact p8s6 s=7 st=3001: NS URI warning + trailing non-ws/control chars must fail */
        ec = 0;
        CHECK(disp_load_xml(doc,
            L"<xsl:stylesheet version='1.0' xmlns:xsl='http://www.w3.o\x0080g/1999/XSL/Transform'>"
            L"<xsl:template match='/'><out/></xsl:template></xsl:stylesheet>#2\x001a*", &ec) == 0 &&
            ec == (LONG)0xC00CE556,
            "%s trailing text+ctrl after NS warning got ec=0x%08lx", names[i], (unsigned long)ec);

        /* Exact p8s6 s=13 st=3008: NS URI space + trailing control char */
        ec = 0;
        CHECK(disp_load_xml(doc,
            L"<xsl:stylesheet version='1.0' xmlns:xsl='http://www.w3.org/1999/XSL/T ansform'>"
            L"<xsl:template match='/'><out/></xsl:template></xsl:stylesheet>\x001a\x00d1", &ec) == 0 &&
            ec == (LONG)0xC00CE556,
            "%s trailing ctrl after NS warning got ec=0x%08lx", names[i], (unsigned long)ec);

        /* Trailing second element after NS URI warning -> XML_E_MULTIPLEROOTS */
        ec = 0;
        CHECK(disp_load_xml(doc,
            L"<xsl:stylesheet xmlns:xsl='http://a b'><out/></xsl:stylesheet><extra/>", &ec) == 0 &&
            ec == (LONG)0xC00CE555,
            "%s trailing second root after NS warning got ec=0x%08lx", names[i], (unsigned long)ec);

        /* Valid trailing whitespace, comment, and PI after NS URI warning must pass */
        CHECK(disp_load_xml(doc,
            L"<xsl:stylesheet xmlns:xsl='http://a b'><out/></xsl:stylesheet> \t\r\n<!-- ok --><?pi ok?> ", NULL) == 1,
            "%s valid trailing Misc after NS warning must pass", names[i]);

        /* Illegal --/---> inside trailing comment, empty/invalid PI targets, and trailing <?xml?> must fail */
        CHECK(disp_load_xml(doc,
            L"<xsl:stylesheet xmlns:xsl='http://a b'><out/></xsl:stylesheet><!-- a--b -->", NULL) == 0,
            "%s illegal -- in trailing comment must fail", names[i]);
        CHECK(disp_load_xml(doc,
            L"<xsl:stylesheet xmlns:xsl='http://a b'><out/></xsl:stylesheet><!--x--->", NULL) == 0,
            "%s illegal ---> in trailing comment must fail", names[i]);
        CHECK(disp_load_xml(doc,
            L"<xsl:stylesheet xmlns:xsl='http://a b'><out/></xsl:stylesheet><!-- --->", NULL) == 0,
            "%s illegal space+---> in trailing comment must fail", names[i]);
        CHECK(disp_load_xml(doc,
            L"<xsl:stylesheet xmlns:xsl='http://a b'><out/></xsl:stylesheet><?" L"?>", NULL) == 0,
            "%s empty trailing PI target must fail", names[i]);
        CHECK(disp_load_xml(doc,
            L"<xsl:stylesheet xmlns:xsl='http://a b'><out/></xsl:stylesheet><? 1?>", NULL) == 0,
            "%s whitespace trailing PI target must fail", names[i]);
        CHECK(disp_load_xml(doc,
            L"<xsl:stylesheet xmlns:xsl='http://a b'><out/></xsl:stylesheet><?1pi?>", NULL) == 0,
            "%s digit-start trailing PI target must fail", names[i]);
        CHECK(disp_load_xml(doc,
            L"<xsl:stylesheet xmlns:xsl='http://a b'><out/></xsl:stylesheet><?xml version='1.0'?>", NULL) == 0,
            "%s trailing xml decl must fail", names[i]);

        /* Review finding #2: XML_WAR_UNDECLARED_ENTITY before unbound prefix must NOT clobber 0xC00CE01D */
        {
            LPOLESTR sp_nm = (LPOLESTR)L"setProperty";
            DISPID sp_id = DISPID_UNKNOWN;
            if (IDispatch_GetIDsOfNames(doc, &IID_NULL, &sp_nm, 1, LOCALE_USER_DEFAULT, &sp_id) == S_OK) {
                VARIANT a[2], r; VariantInit(&a[0]); VariantInit(&a[1]); VariantInit(&r);
                a[1].vt = VT_BSTR; a[1].bstrVal = SysAllocString(L"ProhibitDTD");
                a[0].vt = VT_BOOL; a[0].boolVal = VARIANT_FALSE;
                DISPPARAMS dp = { a, NULL, 2, 0 };
                IDispatch_Invoke(doc, sp_id, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_METHOD, &dp, &r, NULL, NULL);
                VariantClear(&a[1]); VariantClear(&r);
            }
            LPOLESTR re_nm = (LPOLESTR)L"resolveExternals";
            DISPID re_id = DISPID_UNKNOWN;
            if (IDispatch_GetIDsOfNames(doc, &IID_NULL, &re_nm, 1, LOCALE_USER_DEFAULT, &re_id) == S_OK) {
                DISPID put_id = DISPID_PROPERTYPUT;
                VARIANT v; VariantInit(&v); v.vt = VT_BOOL; v.boolVal = VARIANT_FALSE;
                DISPPARAMS dp = { &v, &put_id, 1, 1 };
                IDispatch_Invoke(doc, re_id, &IID_NULL, LOCALE_USER_DEFAULT, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
            }
            ec = 0;
            CHECK(disp_load_xml(doc, L"<!DOCTYPE a SYSTEM \"x.dtd\"><a>&undef;<p:b/></a>", &ec) == 0 &&
                  ec == (LONG)0xC00CE01D,
                  "%s undeclared entity warning + unbound prefix expected 0xC00CE01D got 0x%08lx",
                  names[i], (unsigned long)ec);
        }

        IDispatch_Release(doc);
    }
}

/* =========================================================================
 * #125: WMI ExecNotificationQuery (0x80041058) & ClassObject methods
 * ========================================================================= */
static const CLSID CLSID_WbemLocator_F33 = { 0x4590F811, 0x1D3A, 0x11D0, { 0x89,0x1F,0x00,0xAA,0x00,0x4B,0x2E,0x24 } };
static const IID   IID_IWbemLocator_F33  = { 0xDC12A687, 0x737F, 0x11CF, { 0x88,0x4D,0x00,0xAA,0x00,0x4B,0x2E,0x24 } };

#define F33_WBEM_E_NOT_FOUND         ((HRESULT)0x80041002L)
#define F33_WBEM_E_INVALID_PARAMETER ((HRESULT)0x80041008L)
#define F33_WBEM_E_INVALID_QUERY     ((HRESULT)0x80041017L)
#define F33_WBEM_E_UNEXPECTED        ((HRESULT)0x8004101DL)
#define F33_WBEM_E_ILLEGAL_OPERATION ((HRESULT)0x8004101EL)
#define F33_WBEM_E_UNPARSABLE_QUERY  ((HRESULT)0x80041058L)
#define F33_WBEM_S_NO_MORE_DATA      ((HRESULT)0x00040005L)
#define F33_WBEM_FLAG_LOCAL_ONLY      0x10L
#define F33_WBEM_FLAG_PROPAGATED_ONLY 0x20L
#define F33_WBEM_FLAG_NONSYSTEM_ONLY  0x40L

/* Mock IWbemClassObject whose Next() fails (tests review finding #4: snapshot_param_sig) */
typedef struct {
    void **lpVtbl;
    LONG refs;
    int begin_calls;
    int next_calls;
    int end_calls;
} F33FailNextObj;

static HRESULT WINAPI fn_qi(void *self, const IID *riid, void **ppv) {
    (void)riid; *ppv = self; return S_OK;
}
static ULONG WINAPI fn_addref(void *self) { return (ULONG)InterlockedIncrement(&((F33FailNextObj *)self)->refs); }
static ULONG WINAPI fn_release(void *self) { return (ULONG)InterlockedDecrement(&((F33FailNextObj *)self)->refs); }
static HRESULT WINAPI fn_notimpl(void *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI fn_begin_enum(void *self, LONG flags) {
    (void)flags; ((F33FailNextObj *)self)->begin_calls++; return S_OK;
}
static HRESULT WINAPI fn_next(void *self, LONG flags, BSTR *n, VARIANT *v, LONG *t, LONG *fl) {
    (void)flags; (void)t; (void)fl;
    ((F33FailNextObj *)self)->next_calls++;
    if (n) *n = SysAllocString(L"ShouldNotLeak");
    if (v) VariantInit(v);
    return E_FAIL;
}
static HRESULT WINAPI fn_end_enum(void *self) {
    ((F33FailNextObj *)self)->end_calls++; return S_OK;
}
static void *g_f33_fail_next_vtbl[12] = {
    (void *)fn_qi, (void *)fn_addref, (void *)fn_release,
    (void *)fn_notimpl, (void *)fn_notimpl, (void *)fn_notimpl, (void *)fn_notimpl, (void *)fn_notimpl,
    (void *)fn_begin_enum, (void *)fn_next, (void *)fn_end_enum, (void *)fn_notimpl
};

static void test_wmi_methods_and_enq(void)
{
    void *loc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemLocator_F33, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator_F33, &loc);
    CHECK(hr == S_OK && loc != NULL, "CoCreate WbemLocator hr=0x%08lx", (unsigned long)hr);
    if (!loc) return;

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    void *svc = NULL;
    /* IWbemLocator::ConnectServer is slot 3 */
    hr = VSLOT(loc, 3, HRESULT (WINAPI *)(void *, BSTR, BSTR, BSTR, BSTR, LONG, BSTR, void *, void **))(
        loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    CHECK(hr == S_OK && svc != NULL, "ConnectServer hr=0x%08lx", (unsigned long)hr);
    if (!svc) { ((IUnknown *)loc)->lpVtbl->Release((IUnknown *)loc); return; }

    /* IWbemServices slots: GetObject=6, ExecQuery=20, ExecNotificationQuery=22 */
    BSTR wql = SysAllocString(L"WQL");
    BSTR bad = SysAllocString(L"NOT VALID WQL");
    BSTR qw  = SysAllocString(L"SELECT * FROM Win32_Process WITHIN 1");
    void *en = (void *)(uintptr_t)1;
    hr = VSLOT(svc, 22, HRESULT (WINAPI *)(void *, BSTR, BSTR, LONG, void *, void **))(
        svc, wql, bad, 0x30 /* FORWARD_ONLY|RETURN_IMMEDIATELY */, NULL, &en);
    CHECK(hr == F33_WBEM_E_UNPARSABLE_QUERY && en == NULL,
          "ExecNotificationQuery bad WQL expected 0x80041058 got hr=0x%08lx en=%p", (unsigned long)hr, en);

    en = (void *)(uintptr_t)1;
    hr = VSLOT(svc, 20, HRESULT (WINAPI *)(void *, BSTR, BSTR, LONG, void *, void **))(
        svc, wql, qw, 0, NULL, &en);
    CHECK(hr == F33_WBEM_E_INVALID_QUERY && en == NULL,
          "ExecQuery WITHIN expected 0x80041017 got hr=0x%08lx", (unsigned long)hr);
    SysFreeString(qw);
    SysFreeString(bad);
    SysFreeString(wql);

    /* Win32_Process class object methods */
    BSTR bcls = SysAllocString(L"Win32_Process");
    void *cls = NULL;
    hr = VSLOT(svc, 6, HRESULT (WINAPI *)(void *, BSTR, LONG, void *, void **, void **))(
        svc, bcls, 0, NULL, &cls, NULL);
    SysFreeString(bcls);
    CHECK(hr == S_OK && cls != NULL, "GetObject(Win32_Process) hr=0x%08lx", (unsigned long)hr);
    if (cls) {
        /* IWbemClassObject slots:
         * Put=5, SpawnInstance=15, GetMethod=19, PutMethod=20, DeleteMethod=21,
         * BeginMethodEnumeration=22, NextMethod=23, EndMethodEnumeration=24, GetMethodOrigin=26 */
        BSTR mname = NULL;
        void *minp = NULL, *mout = NULL;

        /* NextMethod before BeginMethodEnumeration -> WBEM_E_UNEXPECTED */
        hr = VSLOT(cls, 23, HRESULT (WINAPI *)(void *, LONG, BSTR *, void **, void **))(cls, 0, &mname, &minp, &mout);
        CHECK(hr == F33_WBEM_E_UNEXPECTED, "NextMethod before Begin hr=0x%08lx", (unsigned long)hr);

        /* Bad flags on BeginMethodEnumeration -> WBEM_E_INVALID_PARAMETER */
        hr = VSLOT(cls, 22, HRESULT (WINAPI *)(void *, LONG))(cls, 0x1234);
        CHECK(hr == F33_WBEM_E_INVALID_PARAMETER, "BeginMethodEnumeration bad flags hr=0x%08lx", (unsigned long)hr);

        /* Enumerate Win32_Process methods */
        hr = VSLOT(cls, 22, HRESULT (WINAPI *)(void *, LONG))(cls, 0);
        CHECK(hr == S_OK, "BeginMethodEnumeration(0) hr=0x%08lx", (unsigned long)hr);
        int count = 0, saw_create = 0, saw_term = 0, saw_owner = 0;
        while (count < 64) {
            mname = NULL; minp = NULL; mout = NULL;
            hr = VSLOT(cls, 23, HRESULT (WINAPI *)(void *, LONG, BSTR *, void **, void **))(cls, 0, &mname, &minp, &mout);
            if (hr == F33_WBEM_S_NO_MORE_DATA) break;
            CHECK(hr == S_OK && mname != NULL, "NextMethod[%d] hr=0x%08lx", count, (unsigned long)hr);
            if (hr != S_OK) break;
            if (mname && _wcsicmp(mname, L"Create") == 0) {
                saw_create = 1;
                CHECK(minp != NULL && mout != NULL, "Create method must have in+out sigs");
            } else if (mname && _wcsicmp(mname, L"Terminate") == 0) {
                saw_term = 1;
                CHECK(minp != NULL && mout != NULL, "Terminate method must have in+out sigs");
            } else if (mname && _wcsicmp(mname, L"GetOwner") == 0) {
                saw_owner = 1;
                CHECK(minp == NULL && mout != NULL, "GetOwner method must have out sig only");
            }
            if (mname) SysFreeString(mname);
            if (minp) ((IUnknown *)minp)->lpVtbl->Release((IUnknown *)minp);
            if (mout) ((IUnknown *)mout)->lpVtbl->Release((IUnknown *)mout);
            count++;
        }
        CHECK(count >= 4 && saw_create && saw_term && saw_owner,
              "Win32_Process methods count=%d create=%d term=%d owner=%d", count, saw_create, saw_term, saw_owner);
        CHECK(VSLOT(cls, 24, HRESULT (WINAPI *)(void *))(cls) == S_OK, "EndMethodEnumeration");

        /* PutMethod(L"P8DummyMethod", 0, NULL, NULL) -> S_OK, visible to GetMethod/GetMethodOrigin/NextMethod */
        hr = VSLOT(cls, 20, HRESULT (WINAPI *)(void *, LPCWSTR, LONG, void *, void *))(cls, L"P8DummyMethod", 0, NULL, NULL);
        CHECK(hr == S_OK, "PutMethod(P8DummyMethod, NULL, NULL) hr=0x%08lx", (unsigned long)hr);

        minp = (void *)(uintptr_t)1; mout = (void *)(uintptr_t)1;
        hr = VSLOT(cls, 19, HRESULT (WINAPI *)(void *, LPCWSTR, LONG, void **, void **))(cls, L"P8DummyMethod", 0, &minp, &mout);
        CHECK(hr == S_OK && minp == NULL && mout == NULL, "GetMethod(P8DummyMethod) hr=0x%08lx", (unsigned long)hr);

        BSTR orig = NULL;
        hr = VSLOT(cls, 26, HRESULT (WINAPI *)(void *, LPCWSTR, BSTR *))(cls, L"P8DummyMethod", &orig);
        CHECK(hr == S_OK && orig != NULL && _wcsicmp(orig, L"Win32_Process") == 0,
              "GetMethodOrigin(P8DummyMethod) hr=0x%08lx orig=%ls", (unsigned long)hr, orig ? orig : L"(null)");
        if (orig) SysFreeString(orig);

        /* PutMethod with custom __PARAMETERS signature (cloned from Terminate's in-sig) */
        void *term_in = NULL;
        hr = VSLOT(cls, 19, HRESULT (WINAPI *)(void *, LPCWSTR, LONG, void **, void **))(cls, L"Terminate", 0, &term_in, NULL);
        CHECK(hr == S_OK && term_in != NULL, "GetMethod(Terminate) in-sig hr=0x%08lx", (unsigned long)hr);
        if (term_in) {
            hr = VSLOT(cls, 20, HRESULT (WINAPI *)(void *, LPCWSTR, LONG, void *, void *))(cls, L"P8DummyMethod", 0, term_in, NULL);
            CHECK(hr == S_OK, "PutMethod replace with in-sig hr=0x%08lx", (unsigned long)hr);
            ((IUnknown *)term_in)->lpVtbl->Release((IUnknown *)term_in);

            void *got_in = NULL;
            hr = VSLOT(cls, 19, HRESULT (WINAPI *)(void *, LPCWSTR, LONG, void **, void **))(cls, L"P8DummyMethod", 0, &got_in, NULL);
            CHECK(hr == S_OK && got_in != NULL, "GetMethod(P8DummyMethod) after replace hr=0x%08lx", (unsigned long)hr);
            if (got_in) {
                /* Verify 'Reason' property was preserved in cloned signature (IWbemClassObject::Get = slot 4) */
                VARIANT rv; VariantInit(&rv);
                LONG cim = 0;
                hr = VSLOT(got_in, 4, HRESULT (WINAPI *)(void *, LPCWSTR, LONG, VARIANT *, LONG *, LONG *))(
                    got_in, L"Reason", 0, &rv, &cim, NULL);
                CHECK(hr == S_OK && cim == 19 /* CIM_UINT32 */, "PutMethod preserved Reason param hr=0x%08lx cim=%ld", (unsigned long)hr, (long)cim);
                VariantClear(&rv);
                ((IUnknown *)got_in)->lpVtbl->Release((IUnknown *)got_in);
            }
        }

        /* DeleteMethod removes custom method */
        CHECK(VSLOT(cls, 21, HRESULT (WINAPI *)(void *, LPCWSTR))(cls, L"P8DummyMethod") == S_OK, "DeleteMethod(P8DummyMethod)");
        CHECK(VSLOT(cls, 21, HRESULT (WINAPI *)(void *, LPCWSTR))(cls, L"P8DummyMethod") == F33_WBEM_E_NOT_FOUND, "DeleteMethod twice -> NOT_FOUND");
        CHECK(VSLOT(cls, 19, HRESULT (WINAPI *)(void *, LPCWSTR, LONG, void **, void **))(cls, L"P8DummyMethod", 0, NULL, NULL) == F33_WBEM_E_NOT_FOUND,
              "GetMethod after DeleteMethod -> NOT_FOUND");

        /* Review finding #4: snapshot_param_sig must reject Next() FAILED(hr) without committing method */
        {
            F33FailNextObj bad_sig = { g_f33_fail_next_vtbl, 1, 0, 0, 0 };
            hr = VSLOT(cls, 20, HRESULT (WINAPI *)(void *, LPCWSTR, LONG, void *, void *))(cls, L"F33BadSig", 0, &bad_sig, NULL);
            CHECK(hr == F33_WBEM_E_INVALID_PARAMETER && bad_sig.begin_calls == 1 && bad_sig.next_calls == 1 && bad_sig.end_calls == 1,
                  "PutMethod with failing Next() hr=0x%08lx calls=%d/%d/%d",
                  (unsigned long)hr, bad_sig.begin_calls, bad_sig.next_calls, bad_sig.end_calls);
            CHECK(VSLOT(cls, 19, HRESULT (WINAPI *)(void *, LPCWSTR, LONG, void **, void **))(cls, L"F33BadSig", 0, NULL, NULL) == F33_WBEM_E_NOT_FOUND,
                  "Failed PutMethod must not commit F33BadSig");
        }

        /* Instance object rejects method enumeration and PutMethod BEFORE touching in/out signatures (finding #3) */
        void *inst = NULL;
        hr = VSLOT(cls, 15, HRESULT (WINAPI *)(void *, LONG, void **))(cls, 0, &inst);
        CHECK(hr == S_OK && inst != NULL, "SpawnInstance hr=0x%08lx", (unsigned long)hr);
        if (inst) {
            CHECK(VSLOT(inst, 22, HRESULT (WINAPI *)(void *, LONG))(inst, 0) == F33_WBEM_E_ILLEGAL_OPERATION,
                  "Instance BeginMethodEnumeration -> ILLEGAL_OPERATION");
            CHECK(VSLOT(inst, 20, HRESULT (WINAPI *)(void *, LPCWSTR, LONG, void *, void *))(inst, L"X", 0, NULL, NULL) == F33_WBEM_E_ILLEGAL_OPERATION,
                  "Instance PutMethod -> ILLEGAL_OPERATION");
            CHECK(VSLOT(inst, 20, HRESULT (WINAPI *)(void *, LPCWSTR, LONG, void *, void *))(inst, L"X", 0, (void *)(uintptr_t)0x1, NULL) == F33_WBEM_E_ILLEGAL_OPERATION,
                  "Instance PutMethod with bad in ptr still -> ILLEGAL_OPERATION");
            /* Verify instance PutMethod does NOT reset active enumeration cursor on in-param */
            void *in_probe = NULL;
            if (VSLOT(cls, 19, HRESULT (WINAPI *)(void *, LPCWSTR, LONG, void **, void **))(cls, L"Create", 0, &in_probe, NULL) == S_OK && in_probe) {
                CHECK(VSLOT(in_probe, 8, HRESULT (WINAPI *)(void *, LONG))(in_probe, F33_WBEM_FLAG_NONSYSTEM_ONLY) == S_OK, "in_probe BeginEnumeration");
                BSTR p1 = NULL; VARIANT v1; VariantInit(&v1);
                CHECK(VSLOT(in_probe, 9, HRESULT (WINAPI *)(void *, LONG, BSTR *, VARIANT *, LONG *, LONG *))(in_probe, 0, &p1, &v1, NULL, NULL) == S_OK && p1 != NULL,
                      "in_probe first Next");
                VariantClear(&v1);
                CHECK(VSLOT(inst, 20, HRESULT (WINAPI *)(void *, LPCWSTR, LONG, void *, void *))(inst, L"X", 0, in_probe, NULL) == F33_WBEM_E_ILLEGAL_OPERATION,
                      "Instance PutMethod with active enum in_probe -> ILLEGAL_OPERATION");
                BSTR p2 = NULL; VARIANT v2; VariantInit(&v2);
                CHECK(VSLOT(in_probe, 9, HRESULT (WINAPI *)(void *, LONG, BSTR *, VARIANT *, LONG *, LONG *))(in_probe, 0, &p2, &v2, NULL, NULL) == S_OK &&
                      p2 != NULL && p1 != NULL && _wcsicmp(p1, p2) != 0,
                      "Instance PutMethod preserved in_probe enumeration cursor (%ls vs %ls)", p1 ? p1 : L"(null)", p2 ? p2 : L"(null)");
                if (p1) SysFreeString(p1);
                if (p2) SysFreeString(p2);
                VariantClear(&v2);
                VSLOT(in_probe, 10, HRESULT (WINAPI *)(void *))(in_probe);
                ((IUnknown *)in_probe)->lpVtbl->Release((IUnknown *)in_probe);
            }
            CHECK(VSLOT(inst, 21, HRESULT (WINAPI *)(void *, LPCWSTR))(inst, L"Create") == F33_WBEM_E_ILLEGAL_OPERATION,
                  "Instance DeleteMethod -> ILLEGAL_OPERATION");
            ((IUnknown *)inst)->lpVtbl->Release((IUnknown *)inst);
        }

        ((IUnknown *)cls)->lpVtbl->Release((IUnknown *)cls);
    }

    /* Review finding #5: SpawnDerivedClass on fresh class preserves lazy builtin methods & LOCAL/PROPAGATED filtering */
    {
        BSTR bcls2 = SysAllocString(L"Win32_Process");
        void *fresh = NULL;
        hr = VSLOT(svc, 6, HRESULT (WINAPI *)(void *, BSTR, LONG, void *, void **, void **))(svc, bcls2, 0, NULL, &fresh, NULL);
        SysFreeString(bcls2);
        CHECK(hr == S_OK && fresh != NULL, "GetObject fresh Win32_Process hr=0x%08lx", (unsigned long)hr);
        if (fresh) {
            void *derived = NULL;
            /* SpawnDerivedClass is slot 14; called BEFORE any GetMethod/BeginMethodEnumeration on fresh! */
            hr = VSLOT(fresh, 14, HRESULT (WINAPI *)(void *, LONG, void **))(fresh, 0, &derived);
            CHECK(hr == S_OK && derived != NULL, "SpawnDerivedClass hr=0x%08lx", (unsigned long)hr);
            if (derived) {
                VARIANT vcn; VariantInit(&vcn); vcn.vt = VT_BSTR; vcn.bstrVal = SysAllocString(L"MyDerivedProc");
                CHECK(VSLOT(derived, 5, HRESULT (WINAPI *)(void *, LPCWSTR, LONG, VARIANT *, LONG))(derived, L"__CLASS", 0, &vcn, 0) == S_OK,
                      "Set derived __CLASS");
                VariantClear(&vcn);
                CHECK(VSLOT(derived, 20, HRESULT (WINAPI *)(void *, LPCWSTR, LONG, void *, void *))(derived, L"MyLocalMethod", 0, NULL, NULL) == S_OK,
                      "PutMethod(MyLocalMethod) on derived");

                void *cin = NULL;
                CHECK(VSLOT(derived, 19, HRESULT (WINAPI *)(void *, LPCWSTR, LONG, void **, void **))(derived, L"Create", 0, &cin, NULL) == S_OK && cin != NULL,
                      "Derived class inherited Create method");
                if (cin) ((IUnknown *)cin)->lpVtbl->Release((IUnknown *)cin);

                BSTR orig_c = NULL, orig_l = NULL;
                CHECK(VSLOT(derived, 26, HRESULT (WINAPI *)(void *, LPCWSTR, BSTR *))(derived, L"Create", &orig_c) == S_OK &&
                      orig_c && _wcsicmp(orig_c, L"Win32_Process") == 0,
                      "Derived Create origin=%ls", orig_c ? orig_c : L"(null)");
                CHECK(VSLOT(derived, 26, HRESULT (WINAPI *)(void *, LPCWSTR, BSTR *))(derived, L"MyLocalMethod", &orig_l) == S_OK &&
                      orig_l && _wcsicmp(orig_l, L"MyDerivedProc") == 0,
                      "Derived MyLocalMethod origin=%ls", orig_l ? orig_l : L"(null)");
                if (orig_c) SysFreeString(orig_c);
                if (orig_l) SysFreeString(orig_l);

                /* WBEM_FLAG_LOCAL_ONLY returns ONLY MyLocalMethod */
                CHECK(VSLOT(derived, 22, HRESULT (WINAPI *)(void *, LONG))(derived, F33_WBEM_FLAG_LOCAL_ONLY) == S_OK, "BeginMethodEnumeration(LOCAL_ONLY)");
                int loc_cnt = 0, loc_saw_local = 0, loc_saw_prop = 0;
                for (int k = 0; k < 32; k++) {
                    BSTR nm = NULL;
                    HRESULT nhr = VSLOT(derived, 23, HRESULT (WINAPI *)(void *, LONG, BSTR *, void **, void **))(derived, 0, &nm, NULL, NULL);
                    if (nhr == F33_WBEM_S_NO_MORE_DATA) break;
                    CHECK(nhr == S_OK && nm != NULL, "LOCAL_ONLY NextMethod hr=0x%08lx", (unsigned long)nhr);
                    if (nm) {
                        if (_wcsicmp(nm, L"MyLocalMethod") == 0) loc_saw_local++;
                        else loc_saw_prop++;
                        SysFreeString(nm);
                    }
                    loc_cnt++;
                }
                VSLOT(derived, 24, HRESULT (WINAPI *)(void *))(derived);
                CHECK(loc_cnt == 1 && loc_saw_local == 1 && loc_saw_prop == 0,
                      "LOCAL_ONLY count=%d local=%d prop=%d", loc_cnt, loc_saw_local, loc_saw_prop);

                /* WBEM_FLAG_PROPAGATED_ONLY returns ONLY inherited methods (not MyLocalMethod) */
                CHECK(VSLOT(derived, 22, HRESULT (WINAPI *)(void *, LONG))(derived, F33_WBEM_FLAG_PROPAGATED_ONLY) == S_OK, "BeginMethodEnumeration(PROPAGATED_ONLY)");
                int prop_cnt = 0, prop_saw_create = 0, prop_saw_local = 0;
                for (int k = 0; k < 32; k++) {
                    BSTR nm = NULL;
                    HRESULT nhr = VSLOT(derived, 23, HRESULT (WINAPI *)(void *, LONG, BSTR *, void **, void **))(derived, 0, &nm, NULL, NULL);
                    if (nhr == F33_WBEM_S_NO_MORE_DATA) break;
                    CHECK(nhr == S_OK && nm != NULL, "PROPAGATED_ONLY NextMethod hr=0x%08lx", (unsigned long)nhr);
                    if (nm) {
                        if (_wcsicmp(nm, L"Create") == 0) prop_saw_create++;
                        if (_wcsicmp(nm, L"MyLocalMethod") == 0) prop_saw_local++;
                        SysFreeString(nm);
                    }
                    prop_cnt++;
                }
                VSLOT(derived, 24, HRESULT (WINAPI *)(void *))(derived);
                CHECK(prop_cnt >= 4 && prop_saw_create == 1 && prop_saw_local == 0,
                      "PROPAGATED_ONLY count=%d create=%d local=%d", prop_cnt, prop_saw_create, prop_saw_local);

                ((IUnknown *)derived)->lpVtbl->Release((IUnknown *)derived);
            }
            ((IUnknown *)fresh)->lpVtbl->Release((IUnknown *)fresh);
        }
    }

    ((IUnknown *)svc)->lpVtbl->Release((IUnknown *)svc);
    ((IUnknown *)loc)->lpVtbl->Release((IUnknown *)loc);
}

/* =========================================================================
 * #126: urlmon!CreateUri host validation
 * ========================================================================= */
static void test_urlmon_host_validation(void)
{
    HMODULE hurl = LoadLibraryW(L"urlmon.dll");
    CHECK(hurl != NULL, "LoadLibraryW(urlmon.dll)");
    if (!hurl) return;

    typedef HRESULT (WINAPI *fn_CreateUri)(LPCWSTR, DWORD, DWORD_PTR, void **);
    fn_CreateUri pCreateUri = (fn_CreateUri)(void *)GetProcAddress(hurl, "CreateUri");
    CHECK(pCreateUri != NULL, "GetProcAddress(CreateUri)");
    if (!pCreateUri) { FreeLibrary(hurl); return; }

    struct {
        const char *tag;
        const WCHAR *uri;
        int expect_ok;
    } cases[] = {
        /* Exact p8s6 failing inputs on Win11 26100 */
        { "c1_0x80_in_host",      L"https://user@sub.example.com\x0080" L"8443/a/../b?q=1#f", 0 },
        { "c1_0x9f_in_host",      L"https://sub.example.com\x009f/path",                      0 },
        { "idn_with_spaces",      L"https://user@s\x00ff\x00ff  xample.com:8443/a/../b?q=1#f", 0 },
        { "idn_with_c0_ctrl",     L"https://s\x00ff\x0001x.example.com/a",                    0 },
        { "idn_with_del",         L"https://s\x00ff\x007fx.example.com/a",                    0 },
        /* Exact p8s6 passing inputs on Win11 26100 (must NOT regress!) */
        { "ascii_space_in_host",  L"https://user@s b.example.com:8443/a/../b?q=1#f",          1 },
        { "ascii_spaces_in_host", L"https://user@sub.ex    e.com:8443/a/../b?q=1#f",          1 },
        { "ascii_c0_in_host",     L"https://user@sub.example\x0001 om:8443/a/../b?q=1#f",     1 },
        { "valid_idn_ff",         L"https://user@sub.exampl\x00ff.com:8443/c/../b?q=1#f",     1 },
        { "valid_idn_fe",         L"https://user@sub.exam\x00fele.com:8443/a/../b?tps#f",     1 },
        { "valid_idn_empty_port", L"https://u\x00ffs://    xample.com:8443/a/../b?q=1#f",     1 },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        void *iu = NULL;
        HRESULT hr = pCreateUri(cases[i].uri, 1 /* Uri_CREATE_CANONICALIZE */, 0, &iu);
        int ok = SUCCEEDED(hr) ? 1 : 0;
        CHECK(ok == cases[i].expect_ok && (ok ? (iu != NULL) : (iu == NULL)),
              "CreateUri(%s) expected ok=%d got hr=0x%08lx iu=%p", cases[i].tag, cases[i].expect_ok, (unsigned long)hr, iu);
        if (iu) ((IUnknown *)iu)->lpVtbl->Release((IUnknown *)iu);
    }
    FreeLibrary(hurl);
}

/* =========================================================================
 * #127: bcp47langs!Bcp47IsWellFormed & Bcp47Normalize (RFC 5646 grammar)
 * ========================================================================= */
static void test_bcp47_rfc5646(void)
{
    HMODULE hbcp = LoadLibraryW(L"bcp47langs.dll");
    HMODULE hcb  = LoadLibraryW(L"combase.dll");
    CHECK(hbcp != NULL && hcb != NULL, "LoadLibraryW(bcp47langs, combase)");
    if (!hbcp || !hcb) { if (hbcp) FreeLibrary(hbcp); if (hcb) FreeLibrary(hcb); return; }

    typedef HRESULT (WINAPI *fn_CreateHStr)(LPCWSTR, UINT32, void **);
    typedef HRESULT (WINAPI *fn_DeleteHStr)(void *);
    typedef LPCWSTR (WINAPI *fn_RawBuf)(void *, UINT32 *);
    typedef HRESULT (WINAPI *fn_IsWellFormed)(void *, BOOL *);
    typedef HRESULT (WINAPI *fn_Normalize)(void *, void **);

    fn_CreateHStr pCreate = (fn_CreateHStr)(void *)GetProcAddress(hcb, "WindowsCreateString");
    fn_DeleteHStr pDelete = (fn_DeleteHStr)(void *)GetProcAddress(hcb, "WindowsDeleteString");
    fn_RawBuf pRaw        = (fn_RawBuf)(void *)GetProcAddress(hcb, "WindowsGetStringRawBuffer");
    fn_IsWellFormed pWf   = (fn_IsWellFormed)(void *)GetProcAddress(hbcp, "Bcp47IsWellFormed");
    fn_Normalize pNorm    = (fn_Normalize)(void *)GetProcAddress(hbcp, "Bcp47Normalize");
    CHECK(pCreate && pDelete && pRaw && pWf && pNorm, "bcp47/combase proc resolution");
    if (!pCreate || !pDelete || !pRaw || !pWf || !pNorm) { FreeLibrary(hbcp); FreeLibrary(hcb); return; }

    struct {
        const WCHAR *tag;
        BOOL expect_wf;
        const WCHAR *expect_norm;
    } cases[] = {
        /* Exact p8s6 failing inputs (must be FALSE) */
        { L"zh-H",                  FALSE, NULL },
        { L"zh-Hans-CNns-Cest",     FALSE, NULL },
        { L"zh-Hans-CN-ans-st",     FALSE, NULL },
        /* Additional RFC 5646 / Win11 invalid cases */
        { L"deadbeef",              FALSE, NULL },
        { L"en-u",                  FALSE, NULL },
        { L"en-x",                  FALSE, NULL },
        { L"x",                     FALSE, NULL },
        { L"en-u-t-de",             FALSE, NULL },
        { L"en-u-ca-gregory-u-nu-latn", FALSE, NULL },
        { L"en-US-ab",              FALSE, NULL },
        { L"en-Latn-Latn",          FALSE, NULL },
        { L"en-US-GB",              FALSE, NULL },
        { L"de-DE-1901-1901",       FALSE, NULL },
        /* Exact p8s6 passing inputs + RFC 5646 valid cases */
        { L"zh-HN-x-tN-x-test",     TRUE,  L"zh-HN-x-tN-x-test" },
        { L"zh-hans-CN-x-test",     TRUE,  L"zh-Hans-CN-x-test" },
        { L"zh-Hajs-CN-x-tewt",     TRUE,  L"zh-Hajs-CN-x-tewt" },
        { L"zh-Hnns",               TRUE,  L"zh-Hnns" },
        { L"zh-cmn-Hans-CN",        TRUE,  L"zh-cmn-Hans-CN" },
        { L"es-419",                TRUE,  L"es-419" },
        { L"de-de-1901",            TRUE,  L"de-DE-1901" },
        { L"en-us-u-ca-gregory-x-ab", TRUE, L"en-US-u-ca-gregory-x-ab" },
        { L"x-custom-tag",          TRUE,  L"x-custom-tag" },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        void *hs = NULL;
        CHECK(pCreate(cases[i].tag, (UINT32)wcslen(cases[i].tag), &hs) == S_OK && hs != NULL,
              "WindowsCreateString(%ls)", cases[i].tag);
        if (!hs) continue;

        BOOL wf = !cases[i].expect_wf;
        HRESULT hr = pWf(hs, &wf);
        CHECK(hr == S_OK && wf == cases[i].expect_wf,
              "Bcp47IsWellFormed(%ls) expected %d got hr=0x%08lx wf=%d",
              cases[i].tag, (int)cases[i].expect_wf, (unsigned long)hr, (int)wf);

        void *nh = NULL;
        hr = pNorm(hs, &nh);
        if (cases[i].expect_wf) {
            LPCWSTR got = nh ? pRaw(nh, NULL) : NULL;
            CHECK(hr == S_OK && got && wcscmp(got, cases[i].expect_norm) == 0,
                  "Bcp47Normalize(%ls) expected %ls got hr=0x%08lx %ls",
                  cases[i].tag, cases[i].expect_norm, (unsigned long)hr, got ? got : L"(null)");
        } else {
            CHECK(hr == E_INVALIDARG && nh == NULL,
                  "Bcp47Normalize(%ls) expected E_INVALIDARG got hr=0x%08lx nh=%p",
                  cases[i].tag, (unsigned long)hr, nh);
        }
        if (nh) pDelete(nh);
        pDelete(hs);
    }

    FreeLibrary(hbcp);
    FreeLibrary(hcb);
}

/* =========================================================================
 * #128: mshtml IMarkupServices::ParseGlobal / ParseString uninitialized doc
 * ========================================================================= */
static const CLSID CLSID_HTMLDoc_F34          = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const IID   IID_IHTMLDoc2_F34          = { 0x332C4425, 0x26CB, 0x11D0, { 0xB4,0x83,0x00,0xC0,0x4F,0xD9,0x01,0x19 } };
static const IID   IID_IMarkupServices_F34    = { 0x3050F4A0, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const IID   IID_IPersistStreamInit_F34 = { 0x7FD52380, 0x4E07, 0x101B, { 0xAE,0x2D,0x08,0x00,0x2B,0x2E,0xC7,0x13 } };

static HGLOBAL make_hglobal_bytes(const void *data, size_t len)
{
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, len);
    if (!hg) return NULL;
    void *p = GlobalLock(hg);
    if (p) { memcpy(p, data, len); GlobalUnlock(hg); }
    return hg;
}

static void test_mshtml_parse_global(void)
{
    void *hdoc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_HTMLDoc_F34, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDoc2_F34, &hdoc);
    CHECK(hr == S_OK && hdoc != NULL, "CoCreate HTMLDocument hr=0x%08lx", (unsigned long)hr);
    if (!hdoc) return;

    void *ms = NULL;
    hr = ((IUnknown *)hdoc)->lpVtbl->QueryInterface((IUnknown *)hdoc, &IID_IMarkupServices_F34, &ms);
    CHECK(hr == S_OK && ms != NULL, "QI IMarkupServices hr=0x%08lx", (unsigned long)hr);
    if (!ms) { ((IUnknown *)hdoc)->lpVtbl->Release((IUnknown *)hdoc); return; }

    static const char kAnsiHtml[] = "<html><body><div id='d'><a href='#x'>t</a></div></body></html>";
    HGLOBAL hg_ansi = make_hglobal_bytes(kAnsiHtml, sizeof(kAnsiHtml));
    CHECK(hg_ansi != NULL, "GlobalAlloc ANSI HTML");

    /* Before InitNew(): ParseGlobal and ParseString must fail (E_UNEXPECTED) */
    void *mc = (void *)(uintptr_t)1;
    /* IMarkupServices: ParseString=13, ParseGlobal=14 */
    hr = VSLOT(ms, 14, HRESULT (WINAPI *)(void *, HGLOBAL, DWORD, void **, void *, void *))(ms, hg_ansi, 0, &mc, NULL, NULL);
    CHECK(FAILED(hr) && mc == NULL, "ParseGlobal before InitNew expected FAILED got hr=0x%08lx mc=%p", (unsigned long)hr, mc);

    mc = (void *)(uintptr_t)1;
    hr = VSLOT(ms, 13, HRESULT (WINAPI *)(void *, WCHAR *, DWORD, void **, void *, void *))(ms, (WCHAR *)L"<p>hi</p>", 0, &mc, NULL, NULL);
    CHECK(FAILED(hr) && mc == NULL, "ParseString before InitNew expected FAILED got hr=0x%08lx mc=%p", (unsigned long)hr, mc);

    /* Pointer validation still takes precedence before InitNew() */
    hr = VSLOT(ms, 14, HRESULT (WINAPI *)(void *, HGLOBAL, DWORD, void **, void *, void *))(ms, hg_ansi, 0, (void **)(uintptr_t)0x1000, NULL, NULL);
    CHECK(hr == E_POINTER, "ParseGlobal unwritable pp expected E_POINTER got 0x%08lx", (unsigned long)hr);
    hr = VSLOT(ms, 14, HRESULT (WINAPI *)(void *, HGLOBAL, DWORD, void **, void *, void *))(ms, NULL, 0, &mc, NULL, NULL);
    CHECK(hr == E_INVALIDARG, "ParseGlobal NULL hg expected E_INVALIDARG got 0x%08lx", (unsigned long)hr);

    /* After InitNew(): ParseGlobal (ANSI and UTF-16LE BOM) and ParseString must succeed */
    void *psi = NULL;
    hr = ((IUnknown *)hdoc)->lpVtbl->QueryInterface((IUnknown *)hdoc, &IID_IPersistStreamInit_F34, &psi);
    CHECK(hr == S_OK && psi != NULL, "QI IPersistStreamInit hr=0x%08lx", (unsigned long)hr);
    if (psi) {
        CHECK(VSLOT(psi, 8, HRESULT (WINAPI *)(void *))(psi) == S_OK, "IPersistStreamInit::InitNew");
        ((IUnknown *)psi)->lpVtbl->Release((IUnknown *)psi);
    }

    mc = NULL;
    hr = VSLOT(ms, 14, HRESULT (WINAPI *)(void *, HGLOBAL, DWORD, void **, void *, void *))(ms, hg_ansi, 0, &mc, NULL, NULL);
    CHECK(hr == S_OK && mc != NULL, "ParseGlobal ANSI after InitNew hr=0x%08lx mc=%p", (unsigned long)hr, mc);
    if (mc) ((IUnknown *)mc)->lpVtbl->Release((IUnknown *)mc);

    static const WCHAR kU16Html[] = L"<html><body><p>F34UTF16</p></body></html>";
    BYTE u16buf[2 + sizeof(kU16Html)];
    u16buf[0] = 0xFF; u16buf[1] = 0xFE;
    memcpy(u16buf + 2, kU16Html, sizeof(kU16Html));
    HGLOBAL hg_u16 = make_hglobal_bytes(u16buf, sizeof(u16buf));
    if (hg_u16) {
        mc = NULL;
        hr = VSLOT(ms, 14, HRESULT (WINAPI *)(void *, HGLOBAL, DWORD, void **, void *, void *))(ms, hg_u16, 0, &mc, NULL, NULL);
        CHECK(hr == S_OK && mc != NULL, "ParseGlobal UTF-16LE BOM after InitNew hr=0x%08lx mc=%p", (unsigned long)hr, mc);
        if (mc) ((IUnknown *)mc)->lpVtbl->Release((IUnknown *)mc);
        GlobalFree(hg_u16);
    }

    mc = NULL;
    hr = VSLOT(ms, 13, HRESULT (WINAPI *)(void *, WCHAR *, DWORD, void **, void *, void *))(ms, (WCHAR *)L"<p>F34STR</p>", 0, &mc, NULL, NULL);
    CHECK(hr == S_OK && mc != NULL, "ParseString after InitNew hr=0x%08lx mc=%p", (unsigned long)hr, mc);
    if (mc) ((IUnknown *)mc)->lpVtbl->Release((IUnknown *)mc);

    if (hg_ansi) GlobalFree(hg_ansi);
    ((IUnknown *)ms)->lpVtbl->Release((IUnknown *)ms);
    ((IUnknown *)hdoc)->lpVtbl->Release((IUnknown *)hdoc);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_msxml_strict();
    test_wmi_methods_and_enq();
    test_urlmon_host_validation();
    test_bcp47_rfc5646();
    test_mshtml_parse_global();

    CoUninitialize();
    if (g_fails == 0) {
        printf("TEST_FUZZ_F33_F34_1440 OK\n");
        return 0;
    }
    printf("TEST_FUZZ_F33_F34_1440 FAILED (%d)\n", g_fails);
    return 1;
}
