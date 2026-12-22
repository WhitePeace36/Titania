/*
 * Regression test for Phase 2 Wave 2A: mshtml Foundation
 *   1. mshtml:protocol     (Res/About/JS ClassFactory IInternetProtocolInfo, COM aggregation,
 *                           UTF-16LE BOM+NUL AboutProtocol, ResProtocol multi-slash/numeric/fallback/error parity,
 *                           IInternetPriority absence, bad-arg probing, off-lock sink callbacks)
 *   2. mshtml:misc         (HTMLLoadOptions, HTMLWindow2/5/6, IHTMLStorage localStorage & sessionStorage
 *                           origin partitioning http/https shared vs ftp/domain isolated, remainingSpace, key ordering,
 *                           NULL key/value, bad-arg probing)
 *   3. mshtml:htmllocation (IHTMLDocument6, IPersistMoniker::Load, IHTMLDocument2::get_location & get_domain,
 *                           IHTMLLocation getters/setters/assign/replace/reload/toString, URL canonicalization,
 *                           default port 80/443/21, IE11 pathname without leading '/', bad-arg probing)
 *   4. mshtml:xmlhttprequest (IPropertyNotifySink async DISPID_READYSTATE delivery,
 *                             IHTMLXMLHttpRequestFactory/IHTMLXMLHttpRequest/IHTMLXMLHttpRequest2,
 *                             IHTMLXDomainRequestFactory/IHTMLXDomainRequest, IDispatchEx/ITypeInfo GUIDs,
 *                             GetIDsOfNames untouched extra dispids, sync & async GET/POST against loopback HTTP server,
 *                             responseText/responseBody/responseXML+IObjectSafety, abort before & after send,
 *                             XDomainRequest urlmon MIME sniffing & nosniff, bad-arg probing & refcounts)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <urlmon.h>
#include <mshtml.h>
#include <mshtmdid.h>
#include <optary.h>
#include <objsafe.h>
#include <dispex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

static const GUID kCLSID_ResProtocol   = { 0x3050F3BC, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kCLSID_AboutProtocol = { 0x3050F406, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kCLSID_JSProtocol    = { 0x3050F3B2, 0x98B5, 0x11CF, { 0xBB,0x82, 0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kCLSID_HTMLDocument  = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0, 0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kCLSID_HTMLLoadOpts  = { 0x18845040, 0x0FA5, 0x11D1, { 0xBA,0x19, 0x00,0xC0,0x4F,0xD9,0x12,0xD0 } };
static const GUID kIID_OuterTest       = { 0xABCABC01, 0x0000, 0x0000, { 0x00,0x00, 0x00,0x00,0x00,0x00,0x00,0x77 } };

/* ================================================================== 1. Protocol Tests */

static int g_bi_calls = 0, g_prog_calls = 0, g_data_calls = 0, g_res_calls = 0;
static HRESULT g_last_res_hr = E_UNEXPECTED;
static int g_outer_qi_calls = 0;

static HRESULT WINAPI test_sink_qi(IInternetProtocolSink *i, REFIID r, void **p)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IInternetProtocolSink)) { *p = i; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI test_sink_ar(IInternetProtocolSink *i) { (void)i; return 2; }
static ULONG WINAPI test_sink_rl(IInternetProtocolSink *i) { (void)i; return 1; }
static HRESULT WINAPI test_sink_sw(IInternetProtocolSink *i, PROTOCOLDATA *d) { (void)i;(void)d; return S_OK; }
static HRESULT WINAPI test_sink_rp(IInternetProtocolSink *i, ULONG code, LPCWSTR txt)
{
    (void)i; (void)code; (void)txt;
    g_prog_calls++;
    return S_OK;
}
static HRESULT WINAPI test_sink_rd(IInternetProtocolSink *i, DWORD fl, ULONG p, ULONG m)
{
    (void)i; (void)fl; (void)p; (void)m;
    g_data_calls++;
    return S_OK;
}
static HRESULT WINAPI test_sink_rr(IInternetProtocolSink *i, HRESULT hr, DWORD err, LPCWSTR txt)
{
    (void)i; (void)err; (void)txt;
    g_res_calls++;
    g_last_res_hr = hr;
    return S_OK;
}
static IInternetProtocolSinkVtbl kSinkVtbl = {
    test_sink_qi, test_sink_ar, test_sink_rl, test_sink_sw, test_sink_rp, test_sink_rd, test_sink_rr
};
static IInternetProtocolSink g_sink = { &kSinkVtbl };

static HRESULT WINAPI test_bi_qi(IInternetBindInfo *i, REFIID r, void **p)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IInternetBindInfo)) { *p = i; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI test_bi_ar(IInternetBindInfo *i) { (void)i; return 2; }
static ULONG WINAPI test_bi_rl(IInternetBindInfo *i) { (void)i; return 1; }
static HRESULT WINAPI test_bi_gbi(IInternetBindInfo *i, DWORD *f, BINDINFO *bi)
{
    (void)i;
    g_bi_calls++;
    CHECK(bi && bi->cbSize == sizeof(BINDINFO), "GetBindInfo cbSize=%lu expected %lu",
          bi ? (unsigned long)bi->cbSize : 0ul, (unsigned long)sizeof(BINDINFO));
    if (f) *f = 0;
    return S_OK;
}
static HRESULT WINAPI test_bi_gbs(IInternetBindInfo *i, ULONG t, LPOLESTR *s, ULONG c, ULONG *f)
{
    (void)i;(void)t;(void)s;(void)c;(void)f; return E_NOTIMPL;
}
static IInternetBindInfoVtbl kBiVtbl = { test_bi_qi, test_bi_ar, test_bi_rl, test_bi_gbi, test_bi_gbs };
static IInternetBindInfo g_bi = { &kBiVtbl };

static HRESULT WINAPI test_outer_qi(IUnknown *i, REFIID r, void **p)
{
    (void)i;
    if (IsEqualGUID(r, &kIID_OuterTest)) {
        g_outer_qi_calls++;
        *p = (void *)(uintptr_t)0xCAFEBABEu;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI test_outer_ar(IUnknown *i) { (void)i; return 2; }
static ULONG WINAPI test_outer_rl(IUnknown *i) { (void)i; return 1; }
static IUnknownVtbl kOuterVtbl = { test_outer_qi, test_outer_ar, test_outer_rl };
static IUnknown g_outer = { &kOuterVtbl };

static void test_protocols(void)
{
    /* ClassFactory exposes IInternetProtocolInfo + supports COM aggregation (E_INVALIDARG on non-IUnknown) */
    const GUID *clsids[3] = { &kCLSID_ResProtocol, &kCLSID_AboutProtocol, &kCLSID_JSProtocol };
    for (int i = 0; i < 3; i++) {
        IUnknown *unk = NULL;
        HRESULT hr = CoGetClassObject(clsids[i], CLSCTX_INPROC_SERVER, NULL, &IID_IUnknown, (void **)&unk);
        CHECK(hr == S_OK && unk != NULL, "CoGetClassObject[%d] hr=0x%08lx", i, (unsigned long)hr);
        if (!unk) continue;

        IInternetProtocolInfo *pi = NULL;
        CHECK(IUnknown_QueryInterface(unk, &IID_IInternetProtocolInfo, (void **)&pi) == S_OK && pi != NULL,
              "CF QI IInternetProtocolInfo[%d]", i);
        if (pi) {
            WCHAR buf[MAX_PATH + 32];
            DWORD sz = 0xdeadbeef;
            CHECK(IInternetProtocolInfo_CombineUrl(pi, NULL, NULL, 0, NULL, 0, &sz, 0) == INET_E_USE_DEFAULT_PROTOCOLHANDLER &&
                  sz == 0xdeadbeef, "CombineUrl[%d]", i);
            CHECK(IInternetProtocolInfo_CompareUrl(pi, NULL, NULL, 0) == E_NOTIMPL, "CompareUrl[%d]", i);
            DWORD qv = 99;
            CHECK(IInternetProtocolInfo_QueryInfo(pi, L"about:blank", QUERY_USES_NETWORK, 0, &qv, sizeof(qv), &sz, 0) == S_OK &&
                  qv == 0 && sz == sizeof(DWORD), "QueryInfo(USES_NETWORK)[%d]", i);
            CHECK(IInternetProtocolInfo_QueryInfo(pi, L"about:blank", QUERY_USES_NETWORK, 0, &qv, 3, &sz, 0) == E_FAIL,
                  "QueryInfo(small buf)[%d]", i);
            CHECK(IInternetProtocolInfo_QueryInfo(pi, L"about:blank", QUERY_USES_NETWORK, 0, NULL, sizeof(qv), &sz, 0) == E_FAIL,
                  "QueryInfo(NULL buf)[%d]", i);
            if (i == 0) {
                /* ResProtocol PARSE_SECURITY_URL -> file://<SearchPathW(mshtml.dll)> */
                WCHAR expect[MAX_PATH + 16] = L"file://";
                DWORD sp = SearchPathW(NULL, L"mshtml.dll", NULL, MAX_PATH, expect + 7, NULL);
                CHECK(sp > 0, "SearchPathW(mshtml.dll)");
                CHECK(IInternetProtocolInfo_ParseUrl(pi, L"res://mshtml.dll/blank.htm", PARSE_SECURITY_URL, 0, buf, ARRAYSIZE(buf), &sz, 0) == S_OK &&
                      wcscmp(buf, expect) == 0 && sz == (DWORD)wcslen(expect) + 1,
                      "Res ParseUrl(SECURITY_URL) got '%ls'", buf);
                CHECK(IInternetProtocolInfo_ParseUrl(pi, L"res://mshtml.dll/blank.htm", PARSE_SECURITY_URL, 0, buf, 3, &sz, 0) == S_FALSE &&
                      sz == (DWORD)wcslen(expect) + 1, "Res ParseUrl short buf -> S_FALSE");
                CHECK(IInternetProtocolInfo_ParseUrl(pi, L"res://no_such_dll_1440.dll/x.htm", PARSE_SECURITY_URL, 0, buf, ARRAYSIZE(buf), &sz, 0) == MK_E_SYNTAX,
                      "Res ParseUrl missing dll -> MK_E_SYNTAX");
            }
            IInternetProtocolInfo_Release(pi);
        }

        IClassFactory *cf = NULL;
        CHECK(IUnknown_QueryInterface(unk, &IID_IClassFactory, (void **)&cf) == S_OK && cf != NULL, "CF QI[%d]", i);
        if (cf) {
            IUnknown *inner = NULL, *proto = NULL, *ext = NULL;
            CHECK(IClassFactory_CreateInstance(cf, &g_outer, &IID_IUnknown, (void **)&inner) == S_OK && inner != NULL,
                  "Agg CreateInstance[%d]", i);
            if (inner) {
                CHECK(IUnknown_QueryInterface(inner, &IID_IInternetProtocol, (void **)&proto) == S_OK && proto != NULL,
                      "Agg inner QI proto[%d]", i);
                if (proto) {
                    int before = g_outer_qi_calls;
                    CHECK(IUnknown_QueryInterface(proto, &kIID_OuterTest, (void **)&ext) == S_OK &&
                          ext == (void *)(uintptr_t)0xCAFEBABEu && g_outer_qi_calls == before + 1,
                          "Agg delegate QI to outer[%d]", i);
                    IUnknown_Release(proto);
                }
                IUnknown_Release(inner);
            }
            void *bad_out = (void *)(uintptr_t)0xdeadbeef;
            CHECK(IClassFactory_CreateInstance(cf, &g_outer, &IID_IInternetProtocol, &bad_out) == E_INVALIDARG &&
                  bad_out == NULL, "Agg non-IUnknown -> E_INVALIDARG + zeroed[%d]", i);
            IClassFactory_Release(cf);
        }
        IUnknown_Release(unk);
    }

    /* AboutProtocol: UTF-16LE BOM+NUL, GetBindInfo/Sink callbacks, no IInternetPriority, res:blank accepted */
    IInternetProtocol *about = NULL;
    CHECK(CoCreateInstance(&kCLSID_AboutProtocol, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocol, (void **)&about) == S_OK && about, "CoCreate About");
    if (about) {
        IInternetPriority *prio = (IInternetPriority *)(uintptr_t)0x1234;
        CHECK(IInternetProtocol_QueryInterface(about, &IID_IInternetPriority, (void **)&prio) == E_NOINTERFACE && prio == NULL,
              "About must not expose IInternetPriority");
        g_bi_calls = g_prog_calls = g_data_calls = g_res_calls = 0;
        CHECK(IInternetProtocol_Start(about, L"about:test", &g_sink, &g_bi, 0, 0) == S_OK, "About Start");
        CHECK(g_bi_calls == 1 && g_prog_calls == 1 && g_data_calls == 1 && g_res_calls == 1 && g_last_res_hr == S_OK,
              "About callbacks bi=%d prog=%d data=%d res=%d", g_bi_calls, g_prog_calls, g_data_calls, g_res_calls);
        static const WCHAR expect_test[] = { 0xfeff,'<','H','T','M','L','>','t','e','s','t','<','/','H','T','M','L','>',0 };
        BYTE buf[128] = { 0 };
        ULONG got = 0;
        CHECK(IInternetProtocol_Read(about, buf, sizeof(buf), &got) == S_OK &&
              got == sizeof(expect_test) && memcmp(buf, expect_test, sizeof(expect_test)) == 0,
              "About Read UTF-16LE BOM+NUL got=%lu", (unsigned long)got);
        CHECK(IInternetProtocol_Start(about, L"res:blank", &g_sink, &g_bi, 0, 0) == S_OK, "About res:blank");
        static const WCHAR expect_blank[] = { 0xfeff,'<','H','T','M','L','>','<','/','H','T','M','L','>',0 };
        CHECK(IInternetProtocol_Read(about, buf, sizeof(buf), &got) == S_OK &&
              got == sizeof(expect_blank) && memcmp(buf, expect_blank, sizeof(expect_blank)) == 0,
              "About res:blank payload");
        /* Bad sink vtable rejected */
        void *bad_sink[4] = { NULL, NULL, NULL, NULL };
        CHECK(IInternetProtocol_Start(about, L"about:blank", (IInternetProtocolSink *)bad_sink, NULL, 0, 0) == E_INVALIDARG,
              "About rejects bad sink vtable");
        CHECK(IInternetProtocol_Release(about) == 0, "About final release == 0");
    }

    /* ResProtocol: Read before Start -> E_FAIL untouched cb; Start blank.htm + bad URLs */
    IInternetProtocol *res = NULL;
    CHECK(CoCreateInstance(&kCLSID_ResProtocol, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocol, (void **)&res) == S_OK && res, "CoCreate Res");
    if (res) {
        BYTE buf[64];
        ULONG cb = 0xdeadbeef;
        CHECK(IInternetProtocol_Read(res, buf, sizeof(buf), &cb) == E_FAIL && cb == 0xdeadbeef,
              "Res Read before Start -> E_FAIL, cb untouched");
        g_bi_calls = g_res_calls = 0;
        CHECK(IInternetProtocol_Start(res, L"res://mshtml.dll", &g_sink, &g_bi, 0, 0) == HRESULT_FROM_WIN32(ERROR_RESOURCE_TYPE_NOT_FOUND) &&
              g_bi_calls == 1 && g_res_calls == 1, "Res missing resource -> ERROR_RESOURCE_TYPE_NOT_FOUND");
        /* Review #5: trailing-slash full-path res:// URL returns ERROR_RESOURCE_TYPE_NOT_FOUND without leaking HMODULE */
        {
            WCHAR full_ms[MAX_PATH] = { 0 }, trail_url[MAX_PATH + 32] = { 0 };
            if (SearchPathW(NULL, L"mshtml.dll", NULL, MAX_PATH, full_ms, NULL) > 0) {
                wsprintfW(trail_url, L"res://%s/", full_ms);
                g_bi_calls = g_res_calls = 0;
                CHECK(IInternetProtocol_Start(res, trail_url, &g_sink, &g_bi, 0, 0) == HRESULT_FROM_WIN32(ERROR_RESOURCE_TYPE_NOT_FOUND) &&
                      g_bi_calls == 1 && g_res_calls == 1, "Res trailing-slash full path -> ERROR_RESOURCE_TYPE_NOT_FOUND");
            }
        }
        g_bi_calls = g_prog_calls = g_data_calls = g_res_calls = 0;
        CHECK(IInternetProtocol_Start(res, L"res://mshtml.dll/blank.htm", &g_sink, &g_bi, 0, 0) == S_OK &&
              g_bi_calls == 1 && g_prog_calls == 1 && g_data_calls == 1 && g_res_calls == 1, "Res blank.htm Start");
        CHECK(IInternetProtocol_Read(res, buf, 2, &cb) == S_OK && cb == 2, "Res partial Read");
        CHECK(IInternetProtocol_Read(res, buf, sizeof(buf), &cb) == S_OK && cb > 0, "Res remainder Read");
        CHECK(IInternetProtocol_Read(res, buf, sizeof(buf), &cb) == S_FALSE && cb == 0, "Res EOF Read");
        CHECK(IInternetProtocol_Release(res) == 0, "Res final release == 0");
    }
}

/* ================================================================== 2. Misc & Storage + 3. Location */

static IHTMLDocument2 *load_doc_url(const WCHAR *url_w)
{
    IHTMLDocument2 *doc = NULL;
    CHECK(CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc) == S_OK && doc, "CoCreate HTMLDocument");
    if (!doc || !url_w) return doc;
    IBindCtx *bc = NULL;
    IMoniker *mk = NULL;
    IPersistMoniker *pm = NULL;
    CHECK(CreateBindCtx(0, &bc) == S_OK, "CreateBindCtx");
    CHECK(CreateURLMoniker(NULL, url_w, &mk) == S_OK, "CreateURLMoniker");
    CHECK(IHTMLDocument2_QueryInterface(doc, &IID_IPersistMoniker, (void **)&pm) == S_OK, "QI IPersistMoniker");
    if (bc && mk && pm) {
        CHECK(IPersistMoniker_Load(pm, FALSE, mk, bc, STGM_SHARE_EXCLUSIVE | STGM_READWRITE) == S_OK, "IPersistMoniker::Load");
    }
    if (pm) IPersistMoniker_Release(pm);
    if (mk) IMoniker_Release(mk);
    if (bc) IBindCtx_Release(bc);
    return doc;
}

static void test_misc_and_location(void)
{
    /* HTMLLoadOptions */
    IHtmlLoadOptions *lo = NULL;
    CHECK(CoCreateInstance(&kCLSID_HTMLLoadOpts, NULL, CLSCTX_INPROC_SERVER, &IID_IHtmlLoadOptions, (void **)&lo) == S_OK && lo, "CoCreate HTMLLoadOptions");
    if (lo) {
        DWORD d = 0x12345678, out = 0;
        ULONG sz = sizeof(out);
        CHECK(IHtmlLoadOptions_SetOption(lo, HTMLLOADOPTION_CODEPAGE, &d, sizeof(d)) == S_OK, "SetOption");
        CHECK(IHtmlLoadOptions_QueryOption(lo, HTMLLOADOPTION_CODEPAGE, &out, &sz) == S_OK && out == d && sz == sizeof(d), "QueryOption");
        CHECK(IHtmlLoadOptions_Release(lo) == 0, "HTMLLoadOptions release");
    }

    /* Unloaded document: IHTMLDocument6 present, get_domain -> E_FAIL, location -> about:blank */
    IHTMLDocument2 *empty_doc = load_doc_url(NULL);
    if (empty_doc) {
        IHTMLDocument6 *doc6 = NULL;
        CHECK(IHTMLDocument2_QueryInterface(empty_doc, &IID_IHTMLDocument6, (void **)&doc6) == S_OK && doc6 != NULL, "QI IHTMLDocument6");
        if (doc6) {
            VARIANT dm; VariantInit(&dm);
            CHECK(IHTMLDocument6_get_documentMode(doc6, &dm) == S_OK && dm.vt == VT_R4 && dm.fltVal >= 8.0f, "documentMode");
            VariantClear(&dm);
            IHTMLDocument6_Release(doc6);
        }
        BSTR dom = (BSTR)(uintptr_t)0xdeadbeef;
        CHECK(IHTMLDocument2_get_domain(empty_doc, &dom) == E_FAIL && dom == NULL, "unloaded get_domain -> E_FAIL + NULL");
        IHTMLLocation *loc = NULL;
        CHECK(IHTMLDocument2_get_location(empty_doc, &loc) == S_OK && loc != NULL, "empty get_location");
        if (loc) {
            BSTR s = NULL;
            CHECK(IHTMLLocation_get_href(loc, NULL) == E_POINTER, "get_href(NULL) -> E_POINTER");
            CHECK(IHTMLLocation_get_href(loc, &s) == S_OK && s && wcscmp(s, L"about:blank") == 0, "empty href");
            SysFreeString(s); s = NULL;
            CHECK(IHTMLLocation_get_protocol(loc, &s) == S_OK && s && wcscmp(s, L"about:") == 0, "empty protocol");
            SysFreeString(s); s = NULL;
            CHECK(IHTMLLocation_get_host(loc, &s) == S_OK && s == NULL, "empty host == NULL");
            CHECK(IHTMLLocation_get_pathname(loc, &s) == S_OK && s && wcscmp(s, L"blank") == 0, "empty pathname");
            SysFreeString(s);
            IHTMLLocation_Release(loc);
        }
        IHTMLDocument2_Release(empty_doc);
    }

    /* Loaded HTTP URL canonicalization + setters */
    IHTMLDocument2 *http_doc = load_doc_url(L"http://www.Example.org?a=1#top");
    if (http_doc) {
        BSTR dom = NULL;
        CHECK(IHTMLDocument2_get_domain(http_doc, &dom) == S_OK && dom && wcscmp(dom, L"www.example.org") == 0, "http domain");
        SysFreeString(dom);
        IHTMLLocation *loc = NULL;
        CHECK(IHTMLDocument2_get_location(http_doc, &loc) == S_OK && loc != NULL, "http get_location");
        if (loc) {
            BSTR s = NULL;
            CHECK(IHTMLLocation_get_href(loc, &s) == S_OK && s && wcscmp(s, L"http://www.example.org/?a=1#top") == 0, "canon href");
            SysFreeString(s); s = NULL;
            CHECK(IHTMLLocation_toString(loc, &s) == S_OK && s && wcscmp(s, L"http://www.example.org/?a=1#top") == 0, "toString");
            SysFreeString(s); s = NULL;
            CHECK(IHTMLLocation_get_host(loc, &s) == S_OK && s && wcscmp(s, L"www.example.org:80") == 0, "http host:80");
            SysFreeString(s); s = NULL;
            CHECK(IHTMLLocation_get_port(loc, &s) == S_OK && s && wcscmp(s, L"80") == 0, "http port 80");
            SysFreeString(s); s = NULL;
            CHECK(IHTMLLocation_get_pathname(loc, &s) == S_OK && s && wcscmp(s, L"") == 0, "IE11 root pathname == empty BSTR");
            SysFreeString(s); s = NULL;
            CHECK(IHTMLLocation_get_search(loc, &s) == S_OK && s && wcscmp(s, L"?a=1") == 0, "search");
            SysFreeString(s); s = NULL;
            CHECK(IHTMLLocation_get_hash(loc, &s) == S_OK && s && wcscmp(s, L"#top") == 0, "hash");
            SysFreeString(s); s = NULL;

            /* Mutators: put_pathname, put_hash, assign */
            BSTR np = SysAllocString(L"/sub/page");
            CHECK(IHTMLLocation_put_pathname(loc, np) == S_OK, "put_pathname");
            SysFreeString(np);
            CHECK(IHTMLLocation_get_pathname(loc, &s) == S_OK && s && wcscmp(s, L"sub/page") == 0, "updated pathname");
            SysFreeString(s); s = NULL;
            BSTR nh = SysAllocString(L"sec2");
            CHECK(IHTMLLocation_put_hash(loc, nh) == S_OK, "put_hash");
            SysFreeString(nh);
            CHECK(IHTMLLocation_get_hash(loc, &s) == S_OK && s && wcscmp(s, L"#sec2") == 0, "updated hash");
            SysFreeString(s); s = NULL;
            /* Review #10: invalid port validation on put_port / put_host */
            BSTR badp1 = SysAllocString(L"abc"), badp2 = SysAllocString(L"99999"), badh = SysAllocString(L"example.org:70000"), goodp = SysAllocString(L"8080");
            CHECK(IHTMLLocation_put_port(loc, badp1) == E_INVALIDARG, "put_port(abc) -> E_INVALIDARG");
            CHECK(IHTMLLocation_put_port(loc, badp2) == E_INVALIDARG, "put_port(99999) -> E_INVALIDARG");
            CHECK(IHTMLLocation_put_host(loc, badh) == E_INVALIDARG, "put_host(bad port) -> E_INVALIDARG");
            CHECK(IHTMLLocation_put_port(loc, goodp) == S_OK, "put_port(8080)");
            CHECK(IHTMLLocation_get_href(loc, &s) == S_OK && s && wcsstr(s, L":8080/") != NULL, "href includes :8080");
            SysFreeString(s); s = NULL;
            SysFreeString(badp1); SysFreeString(badp2); SysFreeString(badh); SysFreeString(goodp);

            BSTR rep = SysAllocString(L"ftp://ftp.example.org/pub");
            CHECK(IHTMLLocation_replace(loc, rep) == S_OK, "replace");
            SysFreeString(rep);
            CHECK(IHTMLLocation_get_port(loc, &s) == S_OK && s && wcscmp(s, L"21") == 0, "ftp port 21");
            SysFreeString(s);
            IHTMLLocation_Release(loc);
        }
        IHTMLDocument2_Release(http_doc);
    }

    /* Review #7: file:/// URL preserves triple slash on hash/search/pathname mutation */
    IHTMLDocument2 *file_doc = load_doc_url(L"file:///C:/dir/index.html");
    if (file_doc) {
        IHTMLLocation *loc = NULL;
        CHECK(IHTMLDocument2_get_location(file_doc, &loc) == S_OK && loc != NULL, "file get_location");
        if (loc) {
            BSTR h = SysAllocString(L"sec"), q = SysAllocString(L"k=v"), np = SysAllocString(L"/C:/dir/next.html"), s = NULL;
            CHECK(IHTMLLocation_put_hash(loc, h) == S_OK, "file put_hash");
            CHECK(IHTMLLocation_put_search(loc, q) == S_OK, "file put_search");
            CHECK(IHTMLLocation_put_pathname(loc, np) == S_OK, "file put_pathname");
            CHECK(IHTMLLocation_get_href(loc, &s) == S_OK && s && wcscmp(s, L"file:///C:/dir/next.html?k=v#sec") == 0,
                  "file:/// preserved after mutation, got '%ls'", s ? s : L"(null)");
            SysFreeString(s); SysFreeString(h); SysFreeString(q); SysFreeString(np);
            IHTMLLocation_Release(loc);
        }
        IHTMLDocument2_Release(file_doc);
    }

    /* IHTMLStorage: http/https shared origin vs ftp & other domain isolated, remainingSpace, NULL key/val */
    IHTMLDocument2 *d_http  = load_doc_url(L"http://Store.Test.Local/");
    IHTMLDocument2 *d_https = load_doc_url(L"https://store.test.local/sub");
    IHTMLDocument2 *d_ftp   = load_doc_url(L"ftp://store.test.local/");
    if (d_http && d_https && d_ftp) {
        IHTMLWindow2 *w1 = NULL, *w2 = NULL, *w3 = NULL;
        IHTMLWindow6 *w6_1 = NULL, *w6_2 = NULL, *w6_3 = NULL;
        IHTMLStorage *s1 = NULL, *s2 = NULL, *s3 = NULL;
        CHECK(IHTMLDocument2_get_parentWindow(d_http, &w1) == S_OK && w1, "w1");
        CHECK(IHTMLDocument2_get_parentWindow(d_https, &w2) == S_OK && w2, "w2");
        CHECK(IHTMLDocument2_get_parentWindow(d_ftp, &w3) == S_OK && w3, "w3");
        if (w1) { IHTMLWindow2_QueryInterface(w1, &IID_IHTMLWindow6, (void **)&w6_1); IHTMLWindow2_Release(w1); }
        if (w2) { IHTMLWindow2_QueryInterface(w2, &IID_IHTMLWindow6, (void **)&w6_2); IHTMLWindow2_Release(w2); }
        if (w3) { IHTMLWindow2_QueryInterface(w3, &IID_IHTMLWindow6, (void **)&w6_3); IHTMLWindow2_Release(w3); }
        if (w6_1) { IHTMLWindow6_get_sessionStorage(w6_1, &s1); IHTMLWindow6_Release(w6_1); }
        if (w6_2) { IHTMLWindow6_get_sessionStorage(w6_2, &s2); IHTMLWindow6_Release(w6_2); }
        if (w6_3) { IHTMLWindow6_get_sessionStorage(w6_3, &s3); IHTMLWindow6_Release(w6_3); }
        CHECK(s1 && s2 && s3, "got sessionStorage instances");
        if (s1 && s2 && s3) {
            LONG sp0 = 0, sp1 = 0, len = -1;
            CHECK(IHTMLStorage_get_remainingSpace(s1, &sp0) == S_OK && sp0 >= 5000000, "initial remainingSpace");
            BSTR k = SysAllocString(L"alpha"), v = SysAllocString(L"1234");
            CHECK(IHTMLStorage_setItem(s1, k, v) == S_OK, "setItem");
            CHECK(IHTMLStorage_get_remainingSpace(s2, &sp1) == S_OK && sp1 == sp0 - 9, "https shares remainingSpace");
            VARIANT var; VariantInit(&var);
            CHECK(IHTMLStorage_getItem(s2, k, &var) == S_OK && var.vt == VT_BSTR && wcscmp(var.bstrVal, L"1234") == 0, "https sees http item");
            VariantClear(&var);
            CHECK(IHTMLStorage_getItem(s3, k, &var) == S_OK && var.vt == VT_NULL, "ftp isolated from http");
            CHECK(IHTMLStorage_setItem(s1, NULL, v) == S_OK, "setItem(NULL key)");
            CHECK(IHTMLStorage_getItem(s2, NULL, &var) == S_OK && var.vt == VT_BSTR && wcscmp(var.bstrVal, L"1234") == 0, "getItem(NULL key)");
            VariantClear(&var);
            CHECK(IHTMLStorage_getItem(s1, k, NULL) == E_POINTER, "getItem(NULL out) -> E_POINTER");
            BSTR k0 = NULL;
            CHECK(IHTMLStorage_key(s1, 0, &k0) == S_OK && k0 && wcscmp(k0, L"alpha") == 0, "key(0)");
            SysFreeString(k0);
            CHECK(IHTMLStorage_key(s1, 99, &k0) == E_INVALIDARG && k0 == NULL, "key(oob) -> E_INVALIDARG");
            CHECK(IHTMLStorage_clear(s1) == S_OK, "clear");
            CHECK(IHTMLStorage_get_length(s2, &len) == S_OK && len == 0, "length == 0 after clear");
            SysFreeString(k); SysFreeString(v);
        }
        if (s1) IHTMLStorage_Release(s1);
        if (s2) IHTMLStorage_Release(s2);
        if (s3) IHTMLStorage_Release(s3);
    }
    if (d_http) IHTMLDocument2_Release(d_http);
    if (d_https) IHTMLDocument2_Release(d_https);
    if (d_ftp) IHTMLDocument2_Release(d_ftp);
}

/* ================================================================== 4. Loopback HTTP Server + XHR/XDR */

static volatile LONG g_srv_stop = 0;
static SOCKET g_srv_sock = INVALID_SOCKET;
static USHORT g_srv_port = 0;

static DWORD WINAPI http_server_thread(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_srv_stop, 0, 0)) {
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(g_srv_sock, &fds);
        struct timeval tv = { 0, 100000 };
        if (select(0, &fds, NULL, NULL, &tv) <= 0) continue;
        SOCKET c = accept(g_srv_sock, NULL, NULL);
        if (c == INVALID_SOCKET) continue;
        char req[4096] = { 0 };
        int n = recv(c, req, sizeof(req) - 1, 0);
        if (n > 0) {
            if (strstr(req, "GET /xml ")) {
                const char *body = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<a>OK</a>";
                char resp[512];
                int len = snprintf(resp, sizeof(resp),
                    "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: %zu\r\nX-Echo: yes\r\nConnection: close\r\n\r\n%s",
                    strlen(body), body);
                send(c, resp, len, 0);
            } else if (strstr(req, "POST /echo ")) {
                const char *sep = strstr(req, "\r\n\r\n");
                const char *body = sep ? sep + 4 : "";
                char resp[512];
                int len = snprintf(resp, sizeof(resp),
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                    strlen(body), body);
                send(c, resp, len, 0);
            } else if (strstr(req, "GET /cors ")) {
                const char *body = "<html><body>xdr</body></html>";
                char resp[512];
                int len = snprintf(resp, sizeof(resp),
                    "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\nContent-Type: text/plain\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                    strlen(body), body);
                send(c, resp, len, 0);
            } else if (strstr(req, "GET /nosniff ")) {
                const char *body = "<html><body>plain</body></html>";
                char resp[512];
                int len = snprintf(resp, sizeof(resp),
                    "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\nX-Content-Type-Options: nosniff\r\nContent-Type: text/plain\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
                    strlen(body), body);
                send(c, resp, len, 0);
            } else if (strstr(req, "GET /slow ")) {
                Sleep(400);
                const char *body = "slow";
                char resp[256];
                int len = snprintf(resp, sizeof(resp),
                    "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n%s", body);
                send(c, resp, len, 0);
            } else if (strstr(req, "GET /slowbody ")) {
                const char *hdr = "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nConnection: close\r\n\r\n";
                send(c, hdr, (int)strlen(hdr), 0);
                Sleep(500);
                send(c, "0123456789", 10, 0);
            }
        }
        closesocket(c);
    }
    return 0;
}

static int g_xhr_states[16];
static int g_xhr_state_n = 0;
static BOOL g_xhr_done = FALSE;
static BOOL g_xdr_loaded = FALSE;
static BOOL g_xdr_timedout = FALSE;
static BOOL g_xdr_errored = FALSE;
static BOOL g_doc_ready = FALSE;
static BOOL g_xhr_release_on_done = FALSE;
static IHTMLXMLHttpRequest *g_cb_xhr = NULL;
static IHTMLDocument2 *g_cb_doc = NULL;

static HRESULT WINAPI pns_qi(IPropertyNotifySink *i, REFIID r, void **p)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IPropertyNotifySink)) { *p = i; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI pns_ar(IPropertyNotifySink *i) { (void)i; return 2; }
static ULONG WINAPI pns_rl(IPropertyNotifySink *i) { (void)i; return 1; }
static HRESULT WINAPI pns_onchanged(IPropertyNotifySink *i, DISPID id)
{
    (void)i;
    if (id == DISPID_READYSTATE && g_cb_doc) {
        BSTR rs = NULL;
        if (IHTMLDocument2_get_readyState(g_cb_doc, &rs) == S_OK && rs) {
            if (wcscmp(rs, L"complete") == 0) g_doc_ready = TRUE;
            SysFreeString(rs);
        }
    }
    return S_OK;
}
static HRESULT WINAPI pns_onreq(IPropertyNotifySink *i, DISPID id) { (void)i;(void)id; return S_OK; }
static IPropertyNotifySinkVtbl kPnsVtbl = { pns_qi, pns_ar, pns_rl, pns_onchanged, pns_onreq };
static IPropertyNotifySink g_pns = { &kPnsVtbl };

static HRESULT WINAPI ev_qi(IDispatchEx *i, REFIID r, void **p)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IDispatch) || IsEqualGUID(r, &IID_IDispatchEx)) { *p = i; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ev_ar(IDispatchEx *i) { (void)i; return 2; }
static ULONG WINAPI ev_rl(IDispatchEx *i) { (void)i; return 1; }
static HRESULT WINAPI ev_gtic(IDispatchEx *i, UINT *n) { (void)i;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI ev_gti(IDispatchEx *i, UINT a, LCID b, ITypeInfo **c) { (void)i;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI ev_gion(IDispatchEx *i, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)i;(void)r;(void)n;(void)c;(void)l;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI ev_inv(IDispatchEx *i, DISPID d, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *v, EXCEPINFO *e, UINT *a) { (void)i;(void)d;(void)r;(void)l;(void)f;(void)p;(void)v;(void)e;(void)a; return E_NOTIMPL; }
static HRESULT WINAPI ev_gdi(IDispatchEx *i, BSTR n, DWORD f, DISPID *d) { (void)i;(void)n;(void)f;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI ev_dmn(IDispatchEx *i, BSTR n, DWORD f) { (void)i;(void)n;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI ev_dmd(IDispatchEx *i, DISPID d) { (void)i;(void)d; return E_NOTIMPL; }
static HRESULT WINAPI ev_gmp(IDispatchEx *i, DISPID d, DWORD f, DWORD *o) { (void)i;(void)d;(void)f;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI ev_gmn(IDispatchEx *i, DISPID d, BSTR *o) { (void)i;(void)d;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI ev_gnd(IDispatchEx *i, DWORD f, DISPID d, DISPID *o) { (void)i;(void)f;(void)d;(void)o; return E_NOTIMPL; }
static HRESULT WINAPI ev_gnp(IDispatchEx *i, IUnknown **o) { (void)i;(void)o; return E_NOTIMPL; }

static HRESULT WINAPI xhr_invex(IDispatchEx *i, DISPID id, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, IServiceProvider *sp)
{
    (void)i; (void)l;
    CHECK(id == DISPID_VALUE && f == DISPATCH_METHOD && dp && dp->cArgs == 1 && dp->cNamedArgs == 1 &&
          dp->rgdispidNamedArgs[0] == DISPID_THIS && dp->rgvarg[0].vt == VT_DISPATCH && vr && ei && !sp,
          "XHR event InvokeEx args");
    if (g_cb_xhr) {
        LONG st = -1;
        IHTMLXMLHttpRequest_get_readyState(g_cb_xhr, &st);
        if (g_xhr_state_n < 16) g_xhr_states[g_xhr_state_n++] = (int)st;
        if (st == 4) {
            g_xhr_done = TRUE;
            if (g_xhr_release_on_done) {
                g_xhr_release_on_done = FALSE;
                IHTMLXMLHttpRequest *tmp = g_cb_xhr;
                g_cb_xhr = NULL;
                IHTMLXMLHttpRequest_Release(tmp);
            }
        }
    }
    return S_OK;
}
static HRESULT WINAPI xdr_invex(IDispatchEx *i, DISPID id, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, IServiceProvider *sp)
{
    (void)i; (void)l;
    CHECK(id == DISPID_VALUE && f == DISPATCH_METHOD && dp && dp->cArgs == 1 && dp->cNamedArgs == 1 &&
          dp->rgdispidNamedArgs[0] == DISPID_THIS && dp->rgvarg[0].vt == VT_DISPATCH && vr && ei && !sp,
          "XDR event InvokeEx args");
    g_xdr_loaded = TRUE;
    return S_OK;
}
static HRESULT WINAPI xdr_to_invex(IDispatchEx *i, DISPID id, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, IServiceProvider *sp)
{
    (void)i;(void)id;(void)l;(void)f;(void)dp;(void)vr;(void)ei;(void)sp;
    g_xdr_timedout = TRUE;
    return S_OK;
}
static HRESULT WINAPI xdr_err_invex(IDispatchEx *i, DISPID id, LCID l, WORD f, DISPPARAMS *dp, VARIANT *vr, EXCEPINFO *ei, IServiceProvider *sp)
{
    (void)i;(void)id;(void)l;(void)f;(void)dp;(void)vr;(void)ei;(void)sp;
    g_xdr_errored = TRUE;
    return S_OK;
}

static IDispatchExVtbl kXhrEvVtbl = { ev_qi, ev_ar, ev_rl, ev_gtic, ev_gti, ev_gion, ev_inv, ev_gdi, xhr_invex, ev_dmn, ev_dmd, ev_gmp, ev_gmn, ev_gnd, ev_gnp };
static IDispatchExVtbl kXdrEvVtbl = { ev_qi, ev_ar, ev_rl, ev_gtic, ev_gti, ev_gion, ev_inv, ev_gdi, xdr_invex, ev_dmn, ev_dmd, ev_gmp, ev_gmn, ev_gnd, ev_gnp };
static IDispatchExVtbl kXdrToVtbl = { ev_qi, ev_ar, ev_rl, ev_gtic, ev_gti, ev_gion, ev_inv, ev_gdi, xdr_to_invex, ev_dmn, ev_dmd, ev_gmp, ev_gmn, ev_gnd, ev_gnp };
static IDispatchExVtbl kXdrErVtbl = { ev_qi, ev_ar, ev_rl, ev_gtic, ev_gti, ev_gion, ev_inv, ev_gdi, xdr_err_invex, ev_dmn, ev_dmd, ev_gmp, ev_gmn, ev_gnd, ev_gnp };
static IDispatchEx g_xhr_ev = { &kXhrEvVtbl };
static IDispatchEx g_xdr_ev = { &kXdrEvVtbl };
static IDispatchEx g_xdr_to = { &kXdrToVtbl };
static IDispatchEx g_xdr_er = { &kXdrErVtbl };

static DWORD WINAPI destroy_drain_thread(LPVOID arg)
{
    const WCHAR *url = (const WCHAR *)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    IHTMLDocument2 *d = load_doc_url(url);
    if (d) {
        /* Destroy thread's hidden TTMSHTMLASYNC window while WM_MSHTML_DOC_READY is still queued;
         * WM_DESTROY must drain and release the queued document reference cleanly. */
        HWND w = FindWindowExW(HWND_MESSAGE, NULL, L"TTMSHTMLASYNC", NULL);
        CHECK(w != NULL, "Review #8: found thread TTMSHTMLASYNC window");
        if (w) DestroyWindow(w);
        ULONG r = IHTMLDocument2_Release(d);
        CHECK(r == 0, "Review #8: queued doc ref drained on WM_DESTROY (rem=%lu)", (unsigned long)r);
    }
    CoUninitialize();
    return 0;
}

static void pump_until(BOOL *flag, DWORD timeout_ms)
{
    DWORD start = GetTickCount();
    MSG msg;
    while (!*flag && (GetTickCount() - start) < timeout_ms) {
        if (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        } else {
            Sleep(5);
        }
    }
}

static void test_xhr_and_xdr(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");
    g_srv_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(g_srv_sock != INVALID_SOCKET, "socket");
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    CHECK(bind(g_srv_sock, (struct sockaddr *)&sin, sizeof(sin)) == 0, "bind");
    int slen = sizeof(sin);
    CHECK(getsockname(g_srv_sock, (struct sockaddr *)&sin, &slen) == 0, "getsockname");
    g_srv_port = ntohs(sin.sin_port);
    CHECK(listen(g_srv_sock, 8) == 0, "listen");
    HANDLE hSrv = CreateThread(NULL, 0, http_server_thread, NULL, 0, NULL);
    CHECK(hSrv != NULL, "CreateThread server");

    WCHAR base_url[128], xml_url[128], echo_url[128], cors_url[128], nosniff_url[128], slow_url[128], slowbody_url[128];
    wsprintfW(base_url,     L"http://127.0.0.1:%u/", (unsigned)g_srv_port);
    wsprintfW(xml_url,      L"http://127.0.0.1:%u/xml", (unsigned)g_srv_port);
    wsprintfW(echo_url,     L"http://127.0.0.1:%u/echo", (unsigned)g_srv_port);
    wsprintfW(cors_url,     L"http://127.0.0.1:%u/cors", (unsigned)g_srv_port);
    wsprintfW(nosniff_url,  L"http://127.0.0.1:%u/nosniff", (unsigned)g_srv_port);
    wsprintfW(slow_url,     L"http://127.0.0.1:%u/slow", (unsigned)g_srv_port);
    wsprintfW(slowbody_url, L"http://127.0.0.1:%u/slowbody", (unsigned)g_srv_port);

    /* Review #8: WM_DESTROY drains queued WM_MSHTML_DOC_READY ref on separate thread */
    {
        HANDLE hDrain = CreateThread(NULL, 0, destroy_drain_thread, (LPVOID)base_url, 0, NULL);
        CHECK(hDrain != NULL, "Review #8: CreateThread destroy_drain_thread");
        if (hDrain) { WaitForSingleObject(hDrain, 3000); CloseHandle(hDrain); }
    }

    /* Document IPersistMoniker::Load + IPropertyNotifySink async DISPID_READYSTATE */
    IHTMLDocument2 *doc = load_doc_url(base_url);
    CHECK(doc != NULL, "load_doc_url");
    if (doc) {
        g_doc_ready = FALSE;
        g_cb_doc = doc;
        IConnectionPointContainer *cpc = NULL;
        IConnectionPoint *cp = NULL;
        DWORD cookie = 0;
        CHECK(IHTMLDocument2_QueryInterface(doc, &IID_IConnectionPointContainer, (void **)&cpc) == S_OK && cpc, "QI CPC");
        if (cpc) {
            CHECK(IConnectionPointContainer_FindConnectionPoint(cpc, &IID_IPropertyNotifySink, &cp) == S_OK && cp, "FindCP(IPropertyNotifySink)");
            if (cp) {
                CHECK(IConnectionPoint_Advise(cp, (IUnknown *)&g_pns, &cookie) == S_OK, "Advise PNS");
                pump_until(&g_doc_ready, 2000);
                CHECK(g_doc_ready == TRUE, "IPropertyNotifySink DISPID_READYSTATE delivered");
                CHECK(IConnectionPoint_Unadvise(cp, cookie) == S_OK, "Unadvise PNS");
                IConnectionPoint_Release(cp);
            }
            IConnectionPointContainer_Release(cpc);
        }

        /* Obtain XHR factory via IHTMLWindow5::get_XMLHttpRequest */
        IHTMLWindow2 *win = NULL;
        IHTMLWindow5 *win5 = NULL;
        IHTMLWindow6 *win6 = NULL;
        CHECK(IHTMLDocument2_get_parentWindow(doc, &win) == S_OK && win, "get_parentWindow");
        if (win) {
            CHECK(IHTMLWindow2_QueryInterface(win, &IID_IHTMLWindow5, (void **)&win5) == S_OK && win5, "QI IHTMLWindow5");
            CHECK(IHTMLWindow2_QueryInterface(win, &IID_IHTMLWindow6, (void **)&win6) == S_OK && win6, "QI IHTMLWindow6");
            IHTMLWindow2_Release(win);
        }

        IHTMLXMLHttpRequestFactory *xfac = NULL;
        if (win5) {
            VARIANT v; VariantInit(&v);
            CHECK(IHTMLWindow5_get_XMLHttpRequest(win5, &v) == S_OK && v.vt == VT_DISPATCH && v.pdispVal, "get_XMLHttpRequest");
            if (v.vt == VT_DISPATCH && v.pdispVal) {
                CHECK(IDispatch_QueryInterface(v.pdispVal, &IID_IHTMLXMLHttpRequestFactory, (void **)&xfac) == S_OK && xfac, "QI XHRFactory");
            }
            VariantClear(&v);
            IHTMLWindow5_Release(win5);
        }

        if (xfac) {
            /* Sync XHR GET + GetIDsOfNames + ITypeInfo + responseText/Body/XML + IObjectSafety */
            IHTMLXMLHttpRequest *xhr = NULL;
            CHECK(IHTMLXMLHttpRequestFactory_create(xfac, &xhr) == S_OK && xhr, "XHRFactory::create");
            if (xhr) {
                /* GetIDsOfNames leaves extra dispids untouched */
                BSTR nms[3] = { SysAllocString(L"open"), SysAllocString(L"a"), SysAllocString(L"b") };
                DISPID dids[3] = { 0, 0xdead, 0xbeef };
                CHECK(IHTMLXMLHttpRequest_GetIDsOfNames(xhr, &IID_NULL, nms, 3, 0, dids) == S_OK &&
                      dids[0] == DISPID_IHTMLXMLHTTPREQUEST_OPEN && dids[1] == 0xdead && dids[2] == 0xbeef,
                      "XHR GetIDsOfNames");
                SysFreeString(nms[0]); SysFreeString(nms[1]); SysFreeString(nms[2]);

                /* ITypeInfo -> DIID_DispHTMLXMLHttpRequest */
                UINT tc = 0;
                ITypeInfo *ti = NULL;
                CHECK(IHTMLXMLHttpRequest_GetTypeInfoCount(xhr, &tc) == S_OK && tc == 1, "XHR GetTypeInfoCount == 1");
                CHECK(IHTMLXMLHttpRequest_GetTypeInfo(xhr, 0, 0, &ti) == S_OK && ti, "XHR GetTypeInfo");
                if (ti) {
                    TYPEATTR *ta = NULL;
                    CHECK(ITypeInfo_GetTypeAttr(ti, &ta) == S_OK && ta && IsEqualGUID(&ta->guid, &DIID_DispHTMLXMLHttpRequest),
                          "XHR TypeAttr == DIID_DispHTMLXMLHttpRequest");
                    if (ta) ITypeInfo_ReleaseTypeAttr(ti, ta);
                    ITypeInfo_Release(ti);
                }

                /* Error codes & probing before open */
                LONG st = 99;
                BSTR b = (BSTR)(uintptr_t)0xdeadbeef;
                CHECK(IHTMLXMLHttpRequest_get_readyState(xhr, NULL) == E_POINTER, "readyState NULL");
                CHECK(IHTMLXMLHttpRequest_get_status(xhr, &st) == E_FAIL && st == 0, "status before open");
                CHECK(IHTMLXMLHttpRequest_get_statusText(xhr, &b) == E_FAIL && b == NULL, "statusText before open");
                CHECK(IHTMLXMLHttpRequest_getResponseHeader(xhr, NULL, NULL) == E_POINTER, "getResponseHeader(NULL,NULL) -> E_POINTER");
                CHECK(IHTMLXMLHttpRequest_getResponseHeader(xhr, NULL, &b) == E_INVALIDARG && b == NULL, "getResponseHeader(NULL,&b) -> E_INVALIDARG");

                /* Review #9: HTTP method injection rejected */
                {
                    BSTR bm1 = SysAllocString(L"GET\r\nEvil: 1"), bm2 = SysAllocString(L"G ET"), bu = SysAllocString(xml_url);
                    VARIANT ve; VariantInit(&ve);
                    CHECK(IHTMLXMLHttpRequest_open(xhr, bm1, bu, ve, ve, ve) == E_INVALIDARG, "XHR open CR/LF method rejected");
                    CHECK(IHTMLXMLHttpRequest_open(xhr, bm2, bu, ve, ve, ve) == E_INVALIDARG, "XHR open space method rejected");
                    SysFreeString(bm1); SysFreeString(bm2); SysFreeString(bu);
                }

                /* Sync GET /xml */
                g_cb_xhr = xhr;
                g_xhr_state_n = 0;
                VARIANT vh; VariantInit(&vh); vh.vt = VT_DISPATCH; vh.pdispVal = (IDispatch *)&g_xhr_ev;
                CHECK(IHTMLXMLHttpRequest_put_onreadystatechange(xhr, vh) == S_OK, "put_onreadystatechange");
                BSTR m = SysAllocString(L"GET"), u = SysAllocString(xml_url);
                VARIANT vfalse, vempty; VariantInit(&vfalse); VariantInit(&vempty);
                vfalse.vt = VT_BOOL; vfalse.boolVal = VARIANT_FALSE;
                CHECK(IHTMLXMLHttpRequest_open(xhr, m, u, vfalse, vempty, vempty) == S_OK, "sync open");
                CHECK(IHTMLXMLHttpRequest_send(xhr, vempty) == S_OK, "sync send");
                SysFreeString(m); SysFreeString(u);
                CHECK(g_xhr_state_n == 5 && g_xhr_states[0] == 1 && g_xhr_states[1] == 1 &&
                      g_xhr_states[2] == 2 && g_xhr_states[3] == 3 && g_xhr_states[4] == 4,
                      "sync state sequence count=%d", g_xhr_state_n);
                CHECK(IHTMLXMLHttpRequest_get_status(xhr, &st) == S_OK && st == 200, "sync status == 200");
                BSTR rt = NULL;
                CHECK(IHTMLXMLHttpRequest_get_responseText(xhr, &rt) == S_OK && rt && wcsstr(rt, L"<a>OK</a>") != NULL, "sync responseText");
                SysFreeString(rt);
                VARIANT rb; VariantInit(&rb);
                CHECK(IHTMLXMLHttpRequest_get_responseBody(xhr, &rb) == S_OK && rb.vt == (VT_ARRAY | VT_UI1) && rb.parray, "sync responseBody");
                VariantClear(&rb);
                BSTR hk = SysAllocString(L"X-Echo"), hv = NULL;
                CHECK(IHTMLXMLHttpRequest_getResponseHeader(xhr, hk, &hv) == S_OK && hv && wcscmp(hv, L"yes") == 0, "getResponseHeader X-Echo");
                SysFreeString(hk); SysFreeString(hv);

                /* responseXML + IObjectSafety */
                IDispatch *xdisp = NULL;
                CHECK(IHTMLXMLHttpRequest_get_responseXML(xhr, &xdisp) == S_OK && xdisp, "get_responseXML");
                if (xdisp) {
                    IObjectSafety *saf = NULL;
                    CHECK(IDispatch_QueryInterface(xdisp, &IID_IObjectSafety, (void **)&saf) == S_OK && saf, "responseXML QI IObjectSafety");
                    if (saf) {
                        DWORD sup = 0, ena = 0;
                        CHECK(IObjectSafety_GetInterfaceSafetyOptions(saf, NULL, &sup, &ena) == S_OK &&
                              sup == 0x0b && ena == 0x0b, "responseXML safety sup=0x%lx ena=0x%lx", (unsigned long)sup, (unsigned long)ena);
                        IObjectSafety_Release(saf);
                    }
                    IDispatch_Release(xdisp);
                }

                /* IHTMLXMLHttpRequest2 timeout */
                IHTMLXMLHttpRequest2 *xhr2 = NULL;
                CHECK(IHTMLXMLHttpRequest_QueryInterface(xhr, &IID_IHTMLXMLHttpRequest2, (void **)&xhr2) == S_OK && xhr2, "QI XHR2");
                if (xhr2) {
                    LONG to = -1;
                    CHECK(IHTMLXMLHttpRequest2_get_timeout(xhr2, NULL) == E_POINTER, "XHR2 get_timeout(NULL)");
                    CHECK(IHTMLXMLHttpRequest2_put_timeout(xhr2, -1) == E_INVALIDARG, "XHR2 put_timeout(-1)");
                    CHECK(IHTMLXMLHttpRequest2_put_timeout(xhr2, 2500) == S_OK, "XHR2 put_timeout(2500)");
                    CHECK(IHTMLXMLHttpRequest2_get_timeout(xhr2, &to) == S_OK && to == 2500, "XHR2 get_timeout == 2500");
                    IHTMLXMLHttpRequest2_Release(xhr2);
                }
                IHTMLXMLHttpRequest_Release(xhr);
            }

            /* Async POST /echo + abort test */
            CHECK(IHTMLXMLHttpRequestFactory_create(xfac, &xhr) == S_OK && xhr, "XHRFactory::create async");
            if (xhr) {
                g_cb_xhr = xhr;
                g_xhr_state_n = 0;
                g_xhr_done = FALSE;
                VARIANT vh; VariantInit(&vh); vh.vt = VT_DISPATCH; vh.pdispVal = (IDispatch *)&g_xhr_ev;
                IHTMLXMLHttpRequest_put_onreadystatechange(xhr, vh);
                BSTR m = SysAllocString(L"POST"), u = SysAllocString(echo_url);
                VARIANT vtrue, vempty, vbody; VariantInit(&vtrue); VariantInit(&vempty); VariantInit(&vbody);
                vtrue.vt = VT_I4; vtrue.lVal = 1;
                vbody.vt = VT_BSTR; vbody.bstrVal = SysAllocString(L"hello=world");
                CHECK(IHTMLXMLHttpRequest_open(xhr, m, u, vtrue, vempty, vempty) == S_OK, "async open");
                CHECK(IHTMLXMLHttpRequest_send(xhr, vbody) == S_OK, "async send");
                pump_until(&g_xhr_done, 3000);
                CHECK(g_xhr_done == TRUE, "async POST completed");
                BSTR rt = NULL;
                CHECK(IHTMLXMLHttpRequest_get_responseText(xhr, &rt) == S_OK && rt && wcscmp(rt, L"hello=world") == 0, "async POST echo");
                SysFreeString(rt);
                SysFreeString(vbody.bstrVal); SysFreeString(m); SysFreeString(u);

                /* Abort after async send -> fires done (4), then resets to UNSENT (0) */
                g_xhr_state_n = 0;
                g_xhr_done = FALSE;
                m = SysAllocString(L"GET"); u = SysAllocString(slow_url);
                CHECK(IHTMLXMLHttpRequest_open(xhr, m, u, vtrue, vempty, vempty) == S_OK, "slow open");
                CHECK(IHTMLXMLHttpRequest_send(xhr, vempty) == S_OK, "slow send");
                CHECK(IHTMLXMLHttpRequest_abort(xhr) == S_OK, "slow abort");
                LONG st = -1;
                CHECK(g_xhr_done == TRUE && IHTMLXMLHttpRequest_get_readyState(xhr, &st) == S_OK && st == 0,
                      "abort fired done then reset readyState=0");
                SysFreeString(m); SysFreeString(u);
                IHTMLXMLHttpRequest_Release(xhr);
            }

            /* Review #1 & #4: release external ref while async XHR in flight + reentrant Release() inside abort() callback */
            CHECK(IHTMLXMLHttpRequestFactory_create(xfac, &xhr) == S_OK && xhr, "Review #1: create fire-and-forget XHR");
            if (xhr) {
                BSTR m = SysAllocString(L"GET"), u = SysAllocString(cors_url);
                VARIANT vtrue, ve; VariantInit(&vtrue); VariantInit(&ve); vtrue.vt = VT_BOOL; vtrue.boolVal = VARIANT_TRUE;
                CHECK(IHTMLXMLHttpRequest_open(xhr, m, u, vtrue, ve, ve) == S_OK, "Review #1: open");
                CHECK(IHTMLXMLHttpRequest_send(xhr, ve) == S_OK, "Review #1: send");
                IHTMLXMLHttpRequest_Release(xhr); /* caller drops last ref while worker is running */
                xhr = NULL;
                Sleep(80);
                MSG msg;
                while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
                SysFreeString(m); SysFreeString(u);
            }
            CHECK(IHTMLXMLHttpRequestFactory_create(xfac, &xhr) == S_OK && xhr, "Review #4: create reentrant-release XHR");
            if (xhr) {
                g_cb_xhr = xhr;
                g_xhr_done = FALSE;
                g_xhr_release_on_done = TRUE;
                VARIANT vh; VariantInit(&vh); vh.vt = VT_DISPATCH; vh.pdispVal = (IDispatch *)&g_xhr_ev;
                IHTMLXMLHttpRequest_put_onreadystatechange(xhr, vh);
                BSTR m = SysAllocString(L"GET"), u = SysAllocString(slow_url);
                VARIANT vtrue, ve; VariantInit(&vtrue); VariantInit(&ve); vtrue.vt = VT_BOOL; vtrue.boolVal = VARIANT_TRUE;
                CHECK(IHTMLXMLHttpRequest_open(xhr, m, u, vtrue, ve, ve) == S_OK, "Review #4: open");
                CHECK(IHTMLXMLHttpRequest_send(xhr, ve) == S_OK, "Review #4: send");
                CHECK(IHTMLXMLHttpRequest_abort(xhr) == S_OK, "Review #4: abort survives reentrant last Release()");
                CHECK(g_xhr_done == TRUE && g_cb_xhr == NULL, "Review #4: callback released xhr cleanly");
                SysFreeString(m); SysFreeString(u);
            }
            IHTMLXMLHttpRequestFactory_Release(xfac);
        }

        /* IHTMLXDomainRequest: urlmon MIME sniffing (text/plain -> text/html) + nosniff preservation */
        if (win6) {
            VARIANT v; VariantInit(&v);
            IHTMLXDomainRequestFactory *dfac = NULL;
            CHECK(IHTMLWindow6_get_XDomainRequest(win6, &v) == S_OK && v.vt == VT_DISPATCH && v.pdispVal, "get_XDomainRequest");
            if (v.vt == VT_DISPATCH && v.pdispVal) {
                CHECK(IDispatch_QueryInterface(v.pdispVal, &IID_IHTMLXDomainRequestFactory, (void **)&dfac) == S_OK && dfac, "QI XDRFactory");
            }
            VariantClear(&v);
            if (dfac) {
                IHTMLXDomainRequest *xdr = NULL;
                CHECK(IHTMLXDomainRequestFactory_create(dfac, &xdr) == S_OK && xdr, "XDRFactory::create");
                if (xdr) {
                    LONG to = 0;
                    CHECK(IHTMLXDomainRequest_get_timeout(xdr, NULL) == E_INVALIDARG, "XDR get_timeout(NULL) -> E_INVALIDARG");
                    CHECK(IHTMLXDomainRequest_get_timeout(xdr, &to) == S_OK && to == -1, "XDR initial timeout == -1");
                    VARIANT vh, ve; VariantInit(&vh); VariantInit(&ve);
                    vh.vt = VT_DISPATCH; vh.pdispVal = (IDispatch *)&g_xdr_ev;
                    CHECK(IHTMLXDomainRequest_put_onload(xdr, vh) == S_OK, "XDR put_onload");

                    /* /cors sends text/plain + <html><body>xdr</body></html> -> sniffed as text/html */
                    g_xdr_loaded = FALSE;
                    BSTR m = SysAllocString(L"GET"), u = SysAllocString(cors_url);
                    CHECK(IHTMLXDomainRequest_open(xdr, m, u) == S_OK && IHTMLXDomainRequest_send(xdr, ve) == S_OK, "XDR send /cors");
                    pump_until(&g_xdr_loaded, 3000);
                    CHECK(g_xdr_loaded == TRUE, "XDR /cors onload");
                    BSTR ct = NULL, body = NULL;
                    CHECK(IHTMLXDomainRequest_get_contentType(xdr, &ct) == S_OK && ct && wcscmp(ct, L"text/html") == 0,
                          "XDR sniffed contentType=%ls", ct ? ct : L"(null)");
                    CHECK(IHTMLXDomainRequest_get_responseText(xdr, &body) == S_OK && body && wcscmp(body, L"<html><body>xdr</body></html>") == 0,
                          "XDR responseText");
                    SysFreeString(ct); SysFreeString(body); SysFreeString(u);

                    /* /nosniff sends X-Content-Type-Options: nosniff + text/plain -> stays text/plain */
                    g_xdr_loaded = FALSE;
                    u = SysAllocString(nosniff_url);
                    CHECK(IHTMLXDomainRequest_open(xdr, m, u) == S_OK && IHTMLXDomainRequest_send(xdr, ve) == S_OK, "XDR send /nosniff");
                    pump_until(&g_xdr_loaded, 3000);
                    CHECK(g_xdr_loaded == TRUE, "XDR /nosniff onload");
                    ct = NULL;
                    CHECK(IHTMLXDomainRequest_get_contentType(xdr, &ct) == S_OK && ct && wcscmp(ct, L"text/plain") == 0,
                          "XDR nosniff preserved text/plain, got %ls", ct ? ct : L"(null)");
                    SysFreeString(ct); SysFreeString(u);

                    /* Review #9: XDR rejects invalid HTTP method */
                    {
                        BSTR bm = SysAllocString(L"GET\r\nX"), bu = SysAllocString(cors_url);
                        CHECK(IHTMLXDomainRequest_open(xdr, bm, bu) == E_INVALIDARG, "XDR open CR/LF method rejected");
                        SysFreeString(bm); SysFreeString(bu);
                    }

                    /* Review #2: stale XDR completion queued before abort()/open() must not fire onload or clobber contentType */
                    g_xdr_loaded = FALSE;
                    u = SysAllocString(cors_url);
                    CHECK(IHTMLXDomainRequest_open(xdr, m, u) == S_OK && IHTMLXDomainRequest_send(xdr, ve) == S_OK, "Review #2: XDR send /cors");
                    Sleep(80); /* allow worker to finish and post WM_MSHTML_XDR_DONE before abort/open */
                    CHECK(IHTMLXDomainRequest_abort(xdr) == S_OK, "Review #2: XDR abort before pump");
                    CHECK(IHTMLXDomainRequest_open(xdr, m, u) == S_OK, "Review #2: XDR re-open resets contentType");
                    {
                        MSG msg;
                        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
                    }
                    ct = (BSTR)(uintptr_t)0x1234;
                    CHECK(g_xdr_loaded == FALSE, "Review #2: stale XDR onload suppressed after abort/open");
                    CHECK(IHTMLXDomainRequest_get_contentType(xdr, &ct) == S_OK && ct == NULL, "Review #2: stale XDR did not clobber contentType");
                    SysFreeString(u);

                    /* Review #3: XDR body-read timeout fires ontimeout (not onerror/onload) */
                    g_xdr_loaded = FALSE;
                    g_xdr_timedout = FALSE;
                    g_xdr_errored = FALSE;
                    VARIANT vto, ver; VariantInit(&vto); VariantInit(&ver);
                    vto.vt = VT_DISPATCH; vto.pdispVal = (IDispatch *)&g_xdr_to;
                    ver.vt = VT_DISPATCH; ver.pdispVal = (IDispatch *)&g_xdr_er;
                    CHECK(IHTMLXDomainRequest_put_ontimeout(xdr, vto) == S_OK, "Review #3: put_ontimeout");
                    CHECK(IHTMLXDomainRequest_put_onerror(xdr, ver) == S_OK, "Review #3: put_onerror");
                    CHECK(IHTMLXDomainRequest_put_timeout(xdr, 120) == S_OK, "Review #3: put_timeout(120)");
                    u = SysAllocString(slowbody_url);
                    CHECK(IHTMLXDomainRequest_open(xdr, m, u) == S_OK && IHTMLXDomainRequest_send(xdr, ve) == S_OK, "Review #3: send /slowbody");
                    pump_until(&g_xdr_timedout, 3000);
                    CHECK(g_xdr_timedout == TRUE && g_xdr_errored == FALSE && g_xdr_loaded == FALSE,
                          "Review #3: XDR body timeout fired ontimeout (to=%d err=%d load=%d)", g_xdr_timedout, g_xdr_errored, g_xdr_loaded);
                    SysFreeString(u); SysFreeString(m);
                    IHTMLXDomainRequest_Release(xdr);
                }
                IHTMLXDomainRequestFactory_Release(dfac);
            }
            IHTMLWindow6_Release(win6);
        }
        IHTMLDocument2_Release(doc);
    }

    InterlockedExchange(&g_srv_stop, 1);
    closesocket(g_srv_sock);
    if (hSrv) { WaitForSingleObject(hSrv, 2000); CloseHandle(hSrv); }
    WSACleanup();
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx 0x%08lx", (unsigned long)hr);

    test_protocols();
    test_misc_and_location();
    test_xhr_and_xdr();

    CoUninitialize();
    if (g_fails == 0) {
        printf("TEST_P2_MSHTML_W1_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_P2_MSHTML_W1_1440 FAILED (%d/%d failures)\n", g_fails, g_checks);
    return 1;
}
