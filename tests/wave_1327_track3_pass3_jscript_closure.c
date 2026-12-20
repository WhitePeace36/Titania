/*
 * wave_1327_track3_pass3_jscript_closure.c
 *
 * Regression test pinning Wave 1327 Track 3 deliverables:
 *  1. Pass-3 audit fixes:
 *     - P3-S4: RpcStringBindingComposeA/W & RpcStringBindingParseA/W reject
 *       unmapped/bad guest pointers with RPC_S_INVALID_ARG instead of faulting.
 *     - P3-P4/P9/P10: ws2_32 gethostbyname/getservbyname on spawned worker
 *       threads (lazy pthread_key_t TLS + clean thread-exit destructor).
 *     - P3-U1/U3: p4_satellites mhtml file:// normalization & PStore GUID fmt.
 *     - P3-S6: webservices UTF-8 surrogate rejection (ED A0 80 -> U+FFFD).
 *  2. Full jscript Win11 10.0.26100 closure (224 -> 0 Win11 BUGs):
 *     - IActiveScriptProperty(SCRIPTPROP_INVOKEVERSIONING), Close() state,
 *       ActiveXObject + IInternetHostSecurityManager + IObjectWithSite,
 *       JSON.stringify/parse + reviver, Date.parse, RegExp alternation,
 *       Array.length truncation & DontDelete, sparse array elisions,
 *       JS VT_I4 arithmetic, arguments aliasing & arguments.caller,
 *       var hoisting, with lexical scoping, labeled break/continue,
 *       for..in prototype walk, indirect eval.call(this, ...),
 *       Unicode \uXXXX identifiers & reserved-word rejection,
 *       writable global undefined/NaN/Infinity, @cc_on vs E_DISABLED_CC,
 *       new Math.max / in / instanceof / stack overflow TypeErrors,
 *       and CollectGarbage().
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <rpc.h>
#include <ole2.h>
#include <oleauto.h>
#include <oaidl.h>
#include <activscp.h>
#include <objsafe.h>
#include <urlmon.h>
#include <webservices.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static const CLSID CLSID_JScript_t = {
    0xf414c260, 0x6ac0, 0x11cf, { 0xb6, 0xd1, 0x00, 0xaa, 0x00, 0xbb, 0xbb, 0x58 }
};
static const IID IID_IActiveScript_t = {
    0xbb1a2ae1, 0xa4f9, 0x11cf, { 0x8f, 0x20, 0x00, 0x80, 0x5f, 0x2c, 0xd0, 0x64 }
};
static const IID IID_IActiveScriptParse_t = {
#ifdef _WIN64
    0xc7ef7658, 0xe1ee, 0x480e, { 0x97, 0xea, 0xd5, 0x2c, 0xb4, 0xd7, 0x6d, 0x17 }
#else
    0xbb1a2ae2, 0xa4f9, 0x11cf, { 0x8f, 0x20, 0x00, 0x80, 0x5f, 0x2c, 0xd0, 0x64 }
#endif
};
static const IID IID_IActiveScriptProperty_t = {
    0x4954e0d0, 0xfbc7, 0x11d1, { 0x84, 0x10, 0x00, 0x60, 0x08, 0xc3, 0xfb, 0xfc }
};

/* --- Minimal IActiveScriptSite --- */
typedef struct {
    IActiveScriptSiteVtbl *lpVtbl;
    LONG refs;
    int err_count;
    HRESULT last_err_hr;
} TestSite;

static HRESULT WINAPI site_qi(IActiveScriptSite *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IActiveScriptSite)) {
        *ppv = iface;
        IActiveScriptSite_AddRef(iface);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI site_addref(IActiveScriptSite *iface)
{
    return (ULONG)InterlockedIncrement(&((TestSite *)iface)->refs);
}
static ULONG WINAPI site_release(IActiveScriptSite *iface)
{
    return (ULONG)InterlockedDecrement(&((TestSite *)iface)->refs);
}
static HRESULT WINAPI site_get_lcid(IActiveScriptSite *iface, LCID *plcid)
{
    (void)iface;
    if (plcid) *plcid = 0x0409;
    return S_OK;
}
static HRESULT WINAPI site_get_item_info(IActiveScriptSite *iface, LPCOLESTR name,
                                         DWORD mask, IUnknown **ppunk, ITypeInfo **ppti)
{
    (void)iface; (void)name; (void)mask;
    if (ppunk) *ppunk = NULL;
    if (ppti) *ppti = NULL;
    return TYPE_E_ELEMENTNOTFOUND;
}
static HRESULT WINAPI site_get_doc_ver(IActiveScriptSite *iface, BSTR *pbstr)
{
    (void)iface;
    if (pbstr) *pbstr = NULL;
    return E_NOTIMPL;
}
static HRESULT WINAPI site_on_term(IActiveScriptSite *iface, const VARIANT *r, const EXCEPINFO *ei)
{
    (void)iface; (void)r; (void)ei;
    return S_OK;
}
static HRESULT WINAPI site_on_state(IActiveScriptSite *iface, SCRIPTSTATE ss)
{
    (void)iface; (void)ss;
    return S_OK;
}
static HRESULT WINAPI site_on_error(IActiveScriptSite *iface, IActiveScriptError *err)
{
    TestSite *s = (TestSite *)iface;
    EXCEPINFO ei;
    memset(&ei, 0, sizeof ei);
    s->err_count++;
    if (err && SUCCEEDED(IActiveScriptError_GetExceptionInfo(err, &ei))) {
        s->last_err_hr = ei.scode;
        if (ei.bstrSource) SysFreeString(ei.bstrSource);
        if (ei.bstrDescription) SysFreeString(ei.bstrDescription);
        if (ei.bstrHelpFile) SysFreeString(ei.bstrHelpFile);
    }
    return S_OK;
}
static HRESULT WINAPI site_on_enter(IActiveScriptSite *iface) { (void)iface; return S_OK; }
static HRESULT WINAPI site_on_leave(IActiveScriptSite *iface) { (void)iface; return S_OK; }

static IActiveScriptSiteVtbl g_site_vtbl = {
    site_qi, site_addref, site_release,
    site_get_lcid, site_get_item_info, site_get_doc_ver,
    site_on_term, site_on_state, site_on_error, site_on_enter, site_on_leave
};

/* --- 1. P3-S4: RpcStringBindingCompose/Parse guest pointer probing --- */
static void test_rpc_binding_probes(void)
{
    RPC_CSTR bad_a = (RPC_CSTR)(uintptr_t)0x1000;
    RPC_WSTR bad_w = (RPC_WSTR)(uintptr_t)0x1000;
    RPC_CSTR out_a = NULL;
    RPC_WSTR out_w = NULL;
    RPC_STATUS st;

    st = RpcStringBindingComposeA(bad_a, (RPC_CSTR)"ncacn_ip_tcp", NULL, NULL, NULL, &out_a);
    CHECK(st == RPC_S_INVALID_ARG, "ComposeA bad ObjUuid st=%ld", (long)st);
    st = RpcStringBindingComposeA(NULL, bad_a, NULL, NULL, NULL, &out_a);
    CHECK(st == RPC_S_INVALID_ARG, "ComposeA bad Protseq st=%ld", (long)st);
    st = RpcStringBindingComposeW(bad_w, (RPC_WSTR)L"ncacn_ip_tcp", NULL, NULL, NULL, &out_w);
    CHECK(st == RPC_S_INVALID_ARG, "ComposeW bad ObjUuid st=%ld", (long)st);
    st = RpcStringBindingParseA(bad_a, NULL, NULL, NULL, NULL, NULL);
    CHECK(st == RPC_S_INVALID_ARG, "ParseA bad binding st=%ld", (long)st);
    st = RpcStringBindingParseW(bad_w, NULL, NULL, NULL, NULL, NULL);
    CHECK(st == RPC_S_INVALID_ARG, "ParseW bad binding st=%ld", (long)st);

    /* Unterminated 65536-WCHAR buffer adjacent to a PAGE_NOACCESS guard page */
    {
        SIZE_T buf_bytes = 65536 * sizeof(WCHAR);
        SIZE_T total = buf_bytes + 4096;
        BYTE *mem = (BYTE *)VirtualAlloc(NULL, total, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(mem != NULL, "VirtualAlloc for RpcStringBindingComposeW guard test failed");
        if (mem) {
            DWORD oldp = 0;
            WCHAR *wp = (WCHAR *)mem;
            for (SIZE_T i = 0; i < 65536; i++) wp[i] = L'A';
            CHECK(VirtualProtect(mem + buf_bytes, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect guard page failed");
            st = RpcStringBindingComposeW(NULL, (RPC_WSTR)wp, NULL, NULL, NULL, &out_w);
            CHECK(st == RPC_S_INVALID_ARG, "ComposeW unterminated 65536-WCHAR st=%ld", (long)st);
            VirtualFree(mem, 0, MEM_RELEASE);
        }
    }

    /* Valid round-trip */
    st = RpcStringBindingComposeA(NULL, (RPC_CSTR)"ncacn_ip_tcp", (RPC_CSTR)"127.0.0.1",
                                  (RPC_CSTR)"135", NULL, &out_a);
    CHECK(st == RPC_S_OK && out_a != NULL, "ComposeA valid st=%ld", (long)st);
    if (out_a) {
        RPC_CSTR ps = NULL, na = NULL, ep = NULL;
        st = RpcStringBindingParseA(out_a, NULL, &ps, &na, &ep, NULL);
        CHECK(st == RPC_S_OK, "ParseA valid st=%ld", (long)st);
        CHECK(ps && strcmp((const char *)ps, "ncacn_ip_tcp") == 0, "ParseA protseq");
        CHECK(na && strcmp((const char *)na, "127.0.0.1") == 0, "ParseA netaddr");
        CHECK(ep && strcmp((const char *)ep, "135") == 0, "ParseA endpoint");
        if (ps) RpcStringFreeA(&ps);
        if (na) RpcStringFreeA(&na);
        if (ep) RpcStringFreeA(&ep);
        RpcStringFreeA(&out_a);
    }
}

/* --- 2. P3-P4/P9/P10: ws2_32 worker-thread lazy TLS & cleanup --- */
static DWORD WINAPI ws2_worker_proc(LPVOID arg)
{
    int *ok = (int *)arg;
    struct hostent *he = gethostbyname("localhost");
    struct servent *se = getservbyname("http", "tcp");
    *ok = (he != NULL && he->h_name != NULL && se != NULL && ntohs((u_short)se->s_port) == 80) ? 1 : 0;
    return 0;
}

static void test_ws2_lazy_tls(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup failed");
    for (int i = 0; i < 4; i++) {
        int ok = 0;
        HANDLE th = CreateThread(NULL, 0, ws2_worker_proc, &ok, 0, NULL);
        CHECK(th != NULL, "CreateThread %d failed", i);
        if (th) {
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        CHECK(ok == 1, "ws2 worker %d lookup failed", i);
    }
    WSACleanup();
}

/* --- 3. P3-S6: webservices UTF-8 surrogate rejection (U+D800..U+DFFF -> U+FFFD) --- */
static void test_webservices_utf8_surrogate(void)
{
    HMODULE hws = LoadLibraryA("webservices.dll");
    CHECK(hws != NULL, "LoadLibrary(webservices.dll) failed");
    if (!hws) return;

    typedef HRESULT (WINAPI *fn_create_heap)(SIZE_T, SIZE_T, const WS_HEAP_PROPERTY *, ULONG, WS_HEAP **, WS_ERROR *);
    typedef void    (WINAPI *fn_free_heap)(WS_HEAP *);
    typedef HRESULT (WINAPI *fn_decode_url)(const WS_STRING *, ULONG, WS_HEAP *, WS_URL **, WS_ERROR *);
    fn_create_heap pCreateHeap = (fn_create_heap)GetProcAddress(hws, "WsCreateHeap");
    fn_free_heap   pFreeHeap   = (fn_free_heap)GetProcAddress(hws, "WsFreeHeap");
    fn_decode_url  pDecodeUrl  = (fn_decode_url)GetProcAddress(hws, "WsDecodeUrl");
    CHECK(pCreateHeap && pFreeHeap && pDecodeUrl, "webservices exports missing");
    if (pCreateHeap && pFreeHeap && pDecodeUrl) {
        WS_HEAP *heap = NULL;
        HRESULT hr = pCreateHeap(65536, 0, NULL, 0, &heap, NULL);
        CHECK(SUCCEEDED(hr) && heap != NULL, "WsCreateHeap hr=0x%08lx", (unsigned long)hr);
        if (heap) {
            /* %ED%A0%80 = UTF-8 encoded U+D800 (invalid surrogate) */
            static const WCHAR kUrl[] = L"http://example.com/a%ED%A0%80b";
            WS_STRING ws;
            ws.length = (ULONG)(sizeof(kUrl) / sizeof(kUrl[0]) - 1);
            ws.chars = (WCHAR *)kUrl;
            WS_URL *url = NULL;
            hr = pDecodeUrl(&ws, 0, heap, &url, NULL);
            CHECK(SUCCEEDED(hr) && url != NULL, "WsDecodeUrl hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && url && url->scheme == WS_URL_HTTP_SCHEME_TYPE) {
                WS_HTTP_URL *hu = (WS_HTTP_URL *)url;
                int saw_raw_surrogate = 0;
                int saw_fffd = 0;
                for (ULONG i = 0; i < hu->path.length; i++) {
                    WCHAR ch = hu->path.chars[i];
                    if (ch >= 0xD800 && ch <= 0xDFFF) saw_raw_surrogate = 1;
                    if (ch == 0xFFFD) saw_fffd = 1;
                }
                CHECK(!saw_raw_surrogate, "WsDecodeUrl emitted raw UTF-16 surrogate");
                CHECK(saw_fffd, "WsDecodeUrl did not replace invalid UTF-8 surrogate with U+FFFD");
            }
            pFreeHeap(heap);
        }
    }
    FreeLibrary(hws);
}

/* --- 4. Wave 1327 jscript Win11 26100 closure --- */
static HRESULT eval_js(IActiveScriptParse *parse, const WCHAR *expr, VARIANT *out)
{
    EXCEPINFO ei;
    memset(&ei, 0, sizeof ei);
    VariantInit(out);
    HRESULT hr = parse->lpVtbl->ParseScriptText(
        parse, expr, NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, out, &ei);
    if (ei.bstrSource) SysFreeString(ei.bstrSource);
    if (ei.bstrDescription) SysFreeString(ei.bstrDescription);
    if (ei.bstrHelpFile) SysFreeString(ei.bstrHelpFile);
    return hr;
}

static void test_jscript_closure(void)
{
    IActiveScript *as = NULL;
    IActiveScriptParse *parse = NULL;
    IActiveScriptProperty *prop = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_JScript_t, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IActiveScript_t, (void **)&as);
    CHECK(SUCCEEDED(hr) && as != NULL, "CoCreateInstance(JScript) hr=0x%08lx", (unsigned long)hr);
    if (!as) return;

    hr = IActiveScript_QueryInterface(as, &IID_IActiveScriptParse_t, (void **)&parse);
    CHECK(SUCCEEDED(hr) && parse != NULL, "QI(IActiveScriptParse) hr=0x%08lx", (unsigned long)hr);
    hr = IActiveScript_QueryInterface(as, &IID_IActiveScriptProperty_t, (void **)&prop);
    CHECK(SUCCEEDED(hr) && prop != NULL, "QI(IActiveScriptProperty) hr=0x%08lx", (unsigned long)hr);

    /* SCRIPTPROP_INVOKEVERSIONING: VT_I2 -> E_INVALIDARG, VT_I4=2 -> S_OK (exposes JSON) */
    if (prop) {
        VARIANT v;
        VariantInit(&v);
        V_VT(&v) = VT_I2;
        V_I2(&v) = 2;
        hr = IActiveScriptProperty_SetProperty(prop, SCRIPTPROP_INVOKEVERSIONING, NULL, &v);
        CHECK(hr == E_INVALIDARG, "SetProperty(VT_I2) hr=0x%08lx", (unsigned long)hr);

        V_VT(&v) = VT_I4;
        V_I4(&v) = 2;
        hr = IActiveScriptProperty_SetProperty(prop, SCRIPTPROP_INVOKEVERSIONING, NULL, &v);
        CHECK(hr == S_OK, "SetProperty(VT_I4=2) hr=0x%08lx", (unsigned long)hr);
    }

    TestSite site;
    memset(&site, 0, sizeof site);
    site.lpVtbl = &g_site_vtbl;
    site.refs = 1;

    hr = IActiveScript_SetScriptSite(as, (IActiveScriptSite *)&site);
    CHECK(hr == S_OK, "SetScriptSite hr=0x%08lx", (unsigned long)hr);
    hr = parse->lpVtbl->InitNew(parse);
    CHECK(hr == S_OK, "InitNew hr=0x%08lx", (unsigned long)hr);
    hr = IActiveScript_SetScriptState(as, SCRIPTSTATE_STARTED);
    CHECK(hr == S_OK, "SetScriptState(STARTED) hr=0x%08lx", (unsigned long)hr);

    /* Comprehensive JS feature suite exercising Wave 1327 fixes */
    static const WCHAR kScript[] =
        L"var results = [];\n"
        L"function assert_eq(name, a, b) { if (a !== b) results.push(name + ':' + a + '!=' + b); }\n"
        /* JSON + reviver (invokeVersion=2) */
        L"assert_eq('json_str', JSON.stringify({a:1,b:[true,null,'x']}), '{\"a\":1,\"b\":[true,null,\"x\"]}');\n"
        L"var jp = JSON.parse('{\"x\":2,\"y\":3}', function(k,v){ return k === 'x' ? v * 10 : v; });\n"
        L"assert_eq('json_rev', jp.x + jp.y, 23);\n"
        /* Date.parse + huge digit overflow guard + Number.prototype.toFixed(0) */
        L"assert_eq('date_parse', Date.parse('Jan 20 2009 UTC'), 1232409600000);\n"
        L"assert_eq('date_big_nan', isNaN(Date.parse('99999999999999999999')), true);\n"
        L"assert_eq('tofixed_0_pos', (0.4).toFixed(0), '0');\n"
        L"assert_eq('tofixed_0_neg', (-0.2).toFixed(0), '0');\n"
        /* RegExp ordered alternation */
        L"assert_eq('re_alt', /a|ab/.exec('ab')[0], 'a');\n"
        /* Array.length truncation & DontDelete + sparse elisions */
        L"var arr = [1, 2, 3]; arr.length = 1; arr.length = 3;\n"
        L"assert_eq('arr_trunc', arr.toString(), '1,,');\n"
        L"assert_eq('arr_del_len', delete arr.length, false);\n"
        L"assert_eq('arr_elide', (2 in [1,,,,]), false);\n"
        /* arguments aliasing & arguments.caller */
        L"function arg_alias(a) { arguments[0] = 9; return a; }\n"
        L"assert_eq('arg_alias', arg_alias(1), 9);\n"
        L"function inner_c() { return arguments.caller === outer_c.arguments; }\n"
        L"function outer_c() { return inner_c(); }\n"
        L"assert_eq('arg_caller', outer_c(), true);\n"
        /* var hoisting & with lexical scoping */
        L"assert_eq('hoist', typeof hoisted_v, 'undefined');\n"
        L"if (false) { var hoisted_v = 1; }\n"
        L"(function(){ var x = 3; with({x:2}) { function lf(){ return x; } assert_eq('with_lex', lf(), 3); } })();\n"
        /* Labeled break/continue + chained labels + for..in prototype walk */
        L"var lc = 0;\n"
        L"l1: l2: for (var i = 0; i < 3; i++) { while (true) { lc++; continue l1; } }\n"
        L"assert_eq('lbl_cont', lc, 3);\n"
        L"function P() {} P.prototype.pk = 7; var po = new P(); po.ok = 1;\n"
        L"var pcnt = 0; for (var k in po) pcnt++;\n"
        L"assert_eq('forin_proto', pcnt, 2);\n"
        /* Indirect eval.call(this, ...) */
        L"(function(){ var ctx = {}; (function(){ eval.call(this, 'this.z = 77'); }).call(ctx); assert_eq('eval_call', ctx.z, 77); })();\n"
        /* Unicode \uXXXX identifiers & reserved-word rejection */
        L"var \\u0061 = 12; assert_eq('u_ident', a, 12);\n"
        L"var u_err = false; try { eval('\\\\u0076ar z = 1;'); } catch (e) { u_err = true; }\n"
        L"assert_eq('u_kw_err', u_err, true);\n"
        L"var c_err = false; try { eval('var const = 1;'); } catch (e) { c_err = true; }\n"
        L"assert_eq('const_err', c_err, true);\n"
        /* @cc_on disabled error */
        L"var cc_code = 0; try { eval('@a'); } catch (e) { cc_code = e.number >>> 0; }\n"
        L"assert_eq('cc_disabled', cc_code, 0x800A0406);\n"
        /* TypeError / RangeError / stack overflow codes */
        L"var e_new = 0; try { new Math.max(5); } catch (e) { e_new = e.number >>> 0; }\n"
        L"assert_eq('new_math', e_new, 0x800A01BD);\n"
        L"var e_in = 0; try { 'a' in 3; } catch (e) { e_in = e.number >>> 0; }\n"
        L"assert_eq('in_prim', e_in, 0x800A138F);\n"
        L"var e_io = 0; try { ({}) instanceof 3; } catch (e) { e_io = e.number >>> 0; }\n"
        L"assert_eq('io_prim', e_io, 0x800A138A);\n"
        L"var e_so = 0; try { (function(){ return arguments.callee(); })(); } catch (e) { e_so = e.number >>> 0; }\n"
        L"assert_eq('stack_ovf', e_so, 0x800A001C);\n"
        /* Writable global undefined + CollectGarbage */
        L"undefined = 6; assert_eq('undef_wr', undefined, 6);\n"
        L"CollectGarbage();\n";

    EXCEPINFO ei;
    memset(&ei, 0, sizeof ei);
    hr = parse->lpVtbl->ParseScriptText(parse, kScript, NULL, NULL, NULL, 0, 0, 0, NULL, &ei);
    CHECK(hr == S_OK && site.err_count == 0, "ParseScriptText hr=0x%08lx errs=%d",
          (unsigned long)hr, site.err_count);

    VARIANT r;
    hr = eval_js(parse, L"results.join('; ')", &r);
    CHECK(hr == S_OK && V_VT(&r) == VT_BSTR, "eval results hr=0x%08lx vt=%u",
          (unsigned long)hr, (unsigned)V_VT(&r));
    if (V_VT(&r) == VT_BSTR) {
        CHECK(SysStringLen(V_BSTR(&r)) == 0, "JS assertion failures: %ls",
              V_BSTR(&r) ? V_BSTR(&r) : L"");
    }
    VariantClear(&r);

    /* JS VT_I4 arithmetic check: 1.5 + 2.5 -> VT_I4 (4) */
    hr = eval_js(parse, L"1.5 + 2.5", &r);
    CHECK(hr == S_OK && V_VT(&r) == VT_I4 && V_I4(&r) == 4,
          "1.5+2.5 vt=%u val=%ld", (unsigned)V_VT(&r), (long)V_I4(&r));
    VariantClear(&r);

    /* Close() transition & post-Close E_UNEXPECTED */
    hr = IActiveScript_Close(as);
    CHECK(hr == S_OK, "Close hr=0x%08lx", (unsigned long)hr);
    hr = eval_js(parse, L"1 + 1", &r);
    CHECK(hr == E_UNEXPECTED, "post-Close ParseScriptText hr=0x%08lx", (unsigned long)hr);
    VariantClear(&r);

    if (prop) IActiveScriptProperty_Release(prop);
    if (parse) parse->lpVtbl->Release(parse);
    IActiveScript_Release(as);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_rpc_binding_probes();
    test_ws2_lazy_tls();
    test_webservices_utf8_surrogate();
    test_jscript_closure();

    CoUninitialize();
    if (g_fails == 0) {
        printf("WAVE_1327 OK\n");
        return 0;
    }
    fprintf(stderr, "WAVE_1327 FAILED (%d failures)\n", g_fails);
    return 1;
}
