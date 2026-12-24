/* JScript and VBScript: no loop, array, text or expression ends silently at a number (SSPD-1 to SSPD-8, RSSP-1, RSSP-2).
 *   test_script_limits_1440 turns | arrays | json | expr | vbs | cells | stop | place
 * and what the review of that found (RSLM-1 to RSLM-5):
 *   test_script_limits_1440 levels | memory | recursion | timeout js|vbs
 *   test_script_limits_1440 levels SHAPE N     (one of the shapes, N levels; the measurement for the table in levels)
 *   test_script_limits_1440 cost put|get N     (for tests/count_instructions.py)
 * and calls and arguments (RSLM-10 to RSLM-14, SCRO-1), objects in cycles (LEAK-1):
 *   test_script_limits_1440 names | variable | depth | lists | cycles | documents (LEAK-2)
 *   test_script_limits_1440 cost calls N */
#define COBJMACROS
#include <windows.h>
#include <psapi.h>
#include <ole2.h>
#include <oleauto.h>
#include <activscp.h>
#include <dispex.h>
#include <ocidl.h>
#include <mshtml.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static const GUID clsid_js = { 0xF414C260, 0x6AC0, 0x11CF, { 0xB6, 0xD1, 0x00, 0xAA, 0x00, 0xBB, 0xBB, 0x58 } };
static const GUID clsid_vbs = { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4, 0xB0, 0x00, 0xAA, 0x00, 0x4A, 0x55, 0xE8 } };
static const GUID iid_script = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
static const GUID iid_property = { 0x4954E0D0, 0xFBC7, 0x11D1, { 0x84, 0x10, 0x00, 0x60, 0x08, 0xC3, 0xFB, 0xFC } };
#ifdef _WIN64
static const GUID iid_parse = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17 } };
#else
static const GUID iid_parse = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#endif

/* the program's own object in the scripts: stop() interrupts the script that calls it, finish() closes its engine, an endless collection */
static IActiveScript *engine; static IActiveScriptParse *parse;
static int asked;   /* of the collection */
static HRESULT WINAPI e_qi(IEnumVARIANT *e, REFIID iid, void **out) { if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IEnumVARIANT)) { *out = e; return S_OK; } *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI e_ref(IEnumVARIANT *e) { (void)e; return 1; }
static HRESULT WINAPI e_next(IEnumVARIANT *e, ULONG n, VARIANT *v, ULONG *got) { (void)e; if (n != 1) return E_INVALIDARG; V_VT(v) = VT_I4; V_I4(v) = ++asked; if (got) *got = 1; return S_OK; }
static HRESULT WINAPI e_skip(IEnumVARIANT *e, ULONG n) { (void)e; (void)n; return S_OK; }
static HRESULT WINAPI e_reset(IEnumVARIANT *e) { (void)e; return S_OK; }
static HRESULT WINAPI e_clone(IEnumVARIANT *e, IEnumVARIANT **o) { (void)e; *o = NULL; return E_NOTIMPL; }
static IEnumVARIANTVtbl enum_vtbl = { e_qi, e_ref, e_ref, e_next, e_skip, e_reset, e_clone };
static IEnumVARIANT endless = { &enum_vtbl };
static HRESULT WINAPI h_qi(IDispatch *d, REFIID iid, void **out) { if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDispatch)) { *out = d; return S_OK; } *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI h_ref(IDispatch *d) { (void)d; return 1; }
static HRESULT WINAPI h_count(IDispatch *d, UINT *n) { (void)d; *n = 0; return S_OK; }
static HRESULT WINAPI h_info(IDispatch *d, UINT i, LCID l, ITypeInfo **t) { (void)d; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI h_names(IDispatch *d, REFIID iid, LPOLESTR *w, UINT n, LCID l, DISPID *id)
{
    (void)d; (void)iid; (void)n; (void)l;
    *id = !lstrcmpiW(*w, L"stop") ? 1 : !lstrcmpiW(*w, L"finish") ? 2 : !lstrcmpiW(*w, L"items") ? 3 : DISPID_UNKNOWN;
    return *id == DISPID_UNKNOWN ? DISP_E_UNKNOWNNAME : S_OK;
}
static IDispatch host;
static HRESULT WINAPI h_invoke(IDispatch *d, DISPID id, REFIID iid, LCID l, WORD fl, DISPPARAMS *p, VARIANT *r, EXCEPINFO *x, UINT *a)
{
    (void)d; (void)iid; (void)l; (void)fl; (void)p; (void)x; (void)a;
    if (id == 1) return IActiveScript_InterruptScriptThread(engine, SCRIPTTHREADID_CURRENT, NULL, 0);
    if (id == 2) return IActiveScript_Close(engine);
    if (id == 3 && r) { V_VT(r) = VT_DISPATCH; V_DISPATCH(r) = &host; return S_OK; }
    if (id == DISPID_NEWENUM && r) { V_VT(r) = VT_UNKNOWN; V_UNKNOWN(r) = (IUnknown *)&endless; return S_OK; }
    return DISP_E_MEMBERNOTFOUND;
}
static IDispatchVtbl host_vtbl = { h_qi, h_ref, h_ref, h_count, h_info, h_names, h_invoke };
static IDispatch host = { &host_vtbl };

static ULONG err_line; static LONG err_col; static HRESULT err_code; static int errors;
static HRESULT WINAPI s_qi(IActiveScriptSite *s, REFIID iid, void **out) { (void)iid; *out = s; return S_OK; }
static ULONG WINAPI s_ref(IActiveScriptSite *s) { (void)s; return 1; }
static HRESULT WINAPI s_lcid(IActiveScriptSite *s, LCID *l) { (void)s; *l = 1033; return S_OK; }
static HRESULT WINAPI s_item(IActiveScriptSite *s, LPCOLESTR n, DWORD m, IUnknown **u, ITypeInfo **t) { (void)s; (void)t; if (lstrcmpW(n, L"host") || !(m & SCRIPTINFO_IUNKNOWN)) return TYPE_E_ELEMENTNOTFOUND; *u = (IUnknown *)&host; return S_OK; }
static HRESULT WINAPI s_ver(IActiveScriptSite *s, BSTR *b) { (void)s; *b = NULL; return E_NOTIMPL; }
static HRESULT WINAPI s_term(IActiveScriptSite *s, const VARIANT *v, const EXCEPINFO *e) { (void)s; (void)v; (void)e; return S_OK; }
static HRESULT WINAPI s_state(IActiveScriptSite *s, SCRIPTSTATE st) { (void)s; (void)st; return S_OK; }
static HRESULT WINAPI s_error(IActiveScriptSite *s, IActiveScriptError *e)
{
    (void)s; DWORD ctx = 0; EXCEPINFO ei;
    errors++; memset(&ei, 0, sizeof ei);
    IActiveScriptError_GetSourcePosition(e, &ctx, &err_line, &err_col);
    if (IActiveScriptError_GetExceptionInfo(e, &ei) == S_OK) { err_code = ei.scode; SysFreeString(ei.bstrSource); SysFreeString(ei.bstrDescription); SysFreeString(ei.bstrHelpFile); }
    return S_OK;
}
static HRESULT WINAPI s_void(IActiveScriptSite *s) { (void)s; return S_OK; }
static IActiveScriptSiteVtbl site_vtbl = { s_qi, s_ref, s_ref, s_lcid, s_item, s_ver, s_term, s_state, s_error, s_void, s_void };
static IActiveScriptSite site = { &site_vtbl };

static void start(BOOL vbs)   /* (JScript as version 5.8, which has JSON and Array.indexOf) */
{
    IActiveScriptProperty *prop = NULL; VARIANT v;
    HRESULT hr = CoCreateInstance(vbs ? &clsid_vbs : &clsid_js, NULL, CLSCTX_INPROC_SERVER, &iid_script, (void **)&engine);
    if (hr == S_OK) hr = IActiveScript_QueryInterface(engine, &iid_parse, (void **)&parse);
    if (hr == S_OK) hr = IActiveScript_QueryInterface(engine, &iid_property, (void **)&prop);
    V_VT(&v) = VT_I4; V_I4(&v) = 2;
    if (hr == S_OK && !vbs) hr = IActiveScriptProperty_SetProperty(prop, 0x4000 /* SCRIPTPROP_INVOKEVERSIONING */, NULL, &v);
    if (prop) IActiveScriptProperty_Release(prop);
    if (hr == S_OK) hr = IActiveScript_SetScriptSite(engine, &site);
    if (hr == S_OK) hr = parse->lpVtbl->InitNew(parse);
    if (hr == S_OK) hr = IActiveScript_AddNamedItem(engine, L"host", SCRIPTITEM_ISVISIBLE);
    if (hr == S_OK) hr = IActiveScript_SetScriptState(engine, SCRIPTSTATE_STARTED);
    if (hr != S_OK) { printf("FAIL no engine: %08lx\n", (unsigned long)hr); exit(1); }
}
static void stop(void) { parse->lpVtbl->Release(parse); IActiveScript_Close(engine); IActiveScript_Release(engine); }
static HRESULT run(const char *code)
{
    int n = MultiByteToWideChar(CP_ACP, 0, code, -1, NULL, 0); WCHAR *w = malloc(n * sizeof *w);
    MultiByteToWideChar(CP_ACP, 0, code, -1, w, n);
    HRESULT hr = parse->lpVtbl->ParseScriptText(parse, w, NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
    free(w); return hr;
}
static const char *value(const char *name)   /* of a variable, as text */
{
    static char text[512]; WCHAR w[64]; VARIANT v, s;
    VariantInit(&v); VariantInit(&s); strcpy(text, "?");
    MultiByteToWideChar(CP_ACP, 0, name, -1, w, 64);
    if (parse->lpVtbl->ParseScriptText(parse, w, NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &v, NULL) == S_OK &&
        VariantChangeType(&s, &v, 0, VT_BSTR) == S_OK) WideCharToMultiByte(CP_ACP, 0, s.bstrVal ? s.bstrVal : L"", -1, text, sizeof text, NULL, NULL);
    VariantClear(&v); VariantClear(&s); return text;
}
#define IS(code, name, want) do { err_code = 0; HRESULT hr_ = run(code); const char *got_ = value(name); CHECK(hr_ == S_OK && !strcmp(got_, want), "%08lx (%08lx, line %lu) \"%s\", not \"%s\": %.120s", (unsigned long)hr_, (unsigned long)err_code, (unsigned long)err_line, got_, want, code); } while (0)

/* the number of the JScript error that `code` ends with, as text in r */
#define JS_ERROR(code) "r = 'none'; try { " code " } catch (e) { r = '' + (e.number & 0xFFFF); }"

static void turns(void)   /* SSPD-1: a loop of JScript ended after 100,000 turns */
{
    start(FALSE);
    IS("var n = 0; while (++n < 100002);", "n", "100002");
    IS("n = 0; do ; while (++n < 100002);", "n", "100002");
    IS("for (n = 0; n < 100002; n++);", "n", "100002");
    /* the body can be empty (the statement behind it was taken for the body: "for (;;) ; next()" called next in the loop) */
    IS("n = 0; var m = 0; while (++n < 3) ; m++; for (; n < 9; n++); m++; if (n == 1) ; else m += 10; do ; while (++n < 12); m++; for (var i in { a: 1, b: 2 }) ; m++; if (n) if (!n) ; else m += 100;", "n + ' ' + m", "12 114");
    stop();
}

static void arrays(void)   /* SSPD-6, SSPD-7, SSPD-8 */
{
    start(FALSE);
    IS("var r, b, s = 'x,'; while (s.length < 140000) s += s; s = s.substr(0, 140000);"
       "function big() { var b = s.split(','); b[69999] = 'y'; return b; } b = big(); r = b.length;", "r", "70001");   /* x, ..., x, y, '' */
    IS("r = b.join().length + ' ' + b.join('').length + ' ' + b.toString().length + ' ' + new Array(70000).toLocaleString().length;", "r", "140000 70000 140000 139998");
    IS("var c = b.slice(5); r = c.length + c[69994];", "r", "69996y");
    IS("c = b.concat(b, 'z'); r = c.length + c[140000] + c[140002];", "r", "140003yz");
    IS("c = big().reverse(); r = c.length + c[1] + c[2] + c[70000] + '.' + c[0];", "r", "70001yxx.");
    IS("c = big(); c.unshift('a', 'b'); r = c.length + c[0] + c[1] + c[2] + c[70000] + c[70001];", "r", "70003abxxy");
    IS("c = big(); var g = c.splice(1, 1, 'p', 'q', 'r'); r = g.length + g[0] + c.length + c[0] + c[1] + c[3] + c[4] + c[70001];", "r", "1x70003xprxy");
    IS("g = c.splice(2, 100000); r = g.length + ' ' + g[69999] + ' ' + c.length + (2 in c);", "r", "70001 y 2false");
    IS("c = big(); delete c[3]; c.shift(); r = c.length + c[69998] + (1 in c) + (2 in c) + (3 in c);", "r", "70000ytruefalsetrue");
    IS("b.push('y'); r = b.indexOf('y') + ' ' + b.lastIndexOf('y') + ' ' + b.lastIndexOf('');", "r", "69999 70001 70000");
    IS("c = s.substr(0, 10000).split(','); c[4500] = 'a'; c[5000] = 'z'; c.sort(); r = c.length + c[0] + c[1] + c[5000];", "r", "5001axz");
    /* a function that is no order: the elements stay all, whatever it says */
    IS("var n = 0; c = []; for (var i = 0; i < 100; i++) c[i] = 100 + i; c.sort(function () { return n++ ? -1 : 1; }); r = c.length + ' ' + c.sort().join('').length + c[0] + c[99];", "r", "100 300100199");
    IS("c.sort(function (a, b) { return b - a; }); r = c[0] + ' ' + c[50] + ' ' + c[99];", "r", "199 149 100");
    /* long, with hardly any element */
    IS("c = []; c[2000000000] = 7; c[3] = 4; c.reverse(); r = c.length + ' ' + c[0] + c[1999999997] + (3 in c);", "r", "2000000001 74false");
    IS("c.unshift(1); c.splice(1, 1); c.sort(); r = c.length + ' ' + c[0] + c[1] + (2 in c) + c.slice(1).length + c.indexOf(4);", "r", "2000000001 14false20000000001");
    IS(JS_ERROR("c.join('--');"), "r", "7");
    IS("r = s.match(/x/g).length + ' ' + s.replace(/x/g, '').length;", "r", "70000 70000");
    IS("var p = '', t = ''; for (i = 0; i < 34; i++) { p += '(.)'; t += String.fromCharCode(65 + i); } c = new RegExp(p).exec(t); r = c.length + c[34];", "r", "35b");
    IS("function count() { return arguments.length + arguments[arguments.length - 1]; } r = count.apply(null, b.slice(69700, 70000));", "r", "300y");
    /* RSLM-2: the elements of arguments are not enumerable */
    IS("function all() { var c = Array.prototype.slice.call(arguments), p = Array.prototype; return [arguments.length, c.length, c[0], c[69999], p.join.call(arguments, '').length, p.indexOf.call(arguments, 'y')].join(); } r = all.apply(null, b);", "r", "70002,70002,x,y,70001,69999");
    IS("s = 'x'; while (s.length < 3000000) s += s; r = s.length + ' ' + (s + 'y').charAt(s.length) + s.indexOf('y');", "r", "4194304 y-1");   /* a text of more than 1,048,576 was empty */
#ifndef _WIN64   /* (much memory: the same code in a 64-bit program) */
    IS("s = 'x'; " JS_ERROR("while (true) s = s + s;"), "r", "7");
#endif
    stop();
}

static void json(void)
{
    start(FALSE);
    IS("var r, i, s = '1,'; while (s.length < 10000) s += s; s = '[' + s + '2]'; var a = JSON.parse(s); r = a.length + ' ' + a[a.length - 1] + ' ' + (JSON.stringify(a) == s);", "r", "8193 2 true");
    IS("var n = 0; JSON.parse(s, function (k, v) { n++; return v; }); r = n;", "r", "8194");
    IS("var o = 1; for (i = 0; i < 60; i++) o = i % 2 ? [o] : { o: o }; s = JSON.stringify(o); n = 0; JSON.parse(s, function (k, v) { n++; return v; }); r = s.length + ' ' + n + ' ' + (JSON.stringify(JSON.parse(s)) == s);", "r", "241 61 true");
    IS("var q = { a: 1 }; r = JSON.stringify([q, q, { q: q }]);", "r", "[{\"a\":1},{\"a\":1},{\"q\":{\"a\":1}}]");
    IS("q.b = [q]; " JS_ERROR("JSON.stringify(q);"), "r", "5034");
    IS("s = '['; while (s.length < 30000) s += s; " JS_ERROR("JSON.parse(s);"), "r", "28");
    /* a list goes at once with its first element */
    IS("var h = null; for (i = 0; i < 20000; i++) h = { n: h }; h = null; r = 'gone';", "r", "gone");
    stop();
}

static void expr(void)
{
    start(FALSE);
    /* SSPD-2 */
    IS("function parts(p, op) { for (var i = 0; i < 11; i++) p = p + op + p; return p; } var r = eval(parts('1', '+')) + ' ' + eval(parts('\"ab\"', ' + ')).length;", "r", "2048 4096");
    IS("r = eval(parts('1', '-')) + ' ' + eval(parts('1', '*')) + ' ' + eval('4096' + '/2/2'.replace(/.*/, '/2/2/2/2/2/2/2/2/2/2/2')) + ' ' + eval('7%5*3*1*1*1*1*1*1*1*1*1*1');", "r", "-2046 1 2 6");
    IS("var n = 0; r = eval(parts('0', '||') + '||(n=3)||(n=4)||0||0') + ' ' + n + ' ' + eval(parts('1', '&&') + '&&(n=0)&&(n=5)') + ' ' + n;", "r", "3 3 0 0");
    /* levels: what the stack has room for, then the error */
    IS("function times(p, n) { for (var o = ''; n--;) o += p; return o; } r = eval(times('(', 100) + '1' + times(')', 100)) + ' ' + eval(times('{', 40) + '3' + times('}', 40));", "r", "1 3");
    IS("n = 59; eval(times('if (n == 0) r = 0; else ', 60) + 'r = 60'); eval('if (n == 1) r = 1; ' + times('else if (n == 5) r = 5; ', 58) + 'else r = \"last\";');", "r", "last");
    IS(JS_ERROR("eval(times('!', 3000) + '1');"), "r", "28");
    IS(JS_ERROR("eval(times('if (1) ', 3000) + 'n = 1;');"), "r", "28");
    IS("function deep(k) { return k ? deep(k - 1) + 1 : 0; } function endless() { return endless() + 1; } r = deep(100); var e2 = 'none'; try { endless(); } catch (e) { e2 = e.number & 0xFFFF; } r += ' ' + e2;", "r", "100 28");
    IS("var c = 'return x;'; for (var i = 0; i < 12; i++) c = 'return (function () { ' + c + ' })();'; r = new Function('x', c)(42);", "r", "42");
    IS("function made(o) { function F() { } F.prototype = o; return new F(); } var o = { v: 9 }, first = o; for (i = 0; i < 20; i++) o = made(o); r = o.v + ' ' + first.isPrototypeOf(o); for (i in o) r += i;", "r", "9 truev");
    /* SSPD-3 */
    IS("var a = 5, b = 2; r = [a++ + b, a, a-- - b, a, a+++b, a, a---b, a, a++ - -b, a, a + ++b, b, a - --b, b, a++\n+ 1, a].join();", "r", "7,6,4,5,7,6,4,5,7,6,9,3,4,2,7,7");
    IS("var l = [3]; r = [l[0]++ + 1, l[0]-- - 1, (a)++ + b, - -a, + +a, a - -1, 1e+2 + 1e-1].join();", "r", "4,3,9,8,8,9,100.1");
    stop();
}

static void vbs(void)
{
    start(TRUE);
    IS("Dim s, r, i, n, a\ns = \"1\"\nFor i = 1 To 11\n s = s & \"+\" & s\nNext\nr = Eval(s) & \" \" & Len(Eval(Replace(s, \"+\", \" & \"))) & \" \" & Eval(Replace(s, \"+\", \" Or \")) & \" \" & Eval(Replace(s, \"+\", \" And \") & \" And 0\")", "r", "2048 2048 1 0");
    IS("r = Eval(\"100 \\ 7*1*1*1*1*1*1*1*1*1*1 Mod 5\") & Eval(\"100 Mod 7 Mod 7 Mod 7 Mod 7 Mod 7 Mod 7 Mod 7 Mod 7 Mod 7 Mod 7*1\")", "r", "42");
    IS("s = String(70000, \",\")\nr = Len(s) & \" \" & Len(Space(70000)) & \" \" & Len(Join(Split(s, \",\"), \"-\")) & \" \" & UBound(Filter(Split(s, \",\"), \"\"))", "r", "70000 70000 70000 70000");
    IS("s = String(3000000, \"a\")\nr = Len(s) & \" \" & Len(Replace(s, \"a\", \"bc\"))", "r", "3000000 6000000");
    IS("n = 0\nFor Each i In Split(String(10500, \",\"), \",\")\n n = n + 1\nNext\nr = n", "r", "10501");
    asked = 0;
    IS("For Each i In host.items\n If i = 3 Then Exit For\nNext\nr = i", "r", "3");
    CHECK(asked == 3, "For Each asked for %d elements and used 3", asked);
    IS("ReDim a(200000)\na(200000) = 1\nDim f(150000)\nf(150000) = 2\nReDim g(1100, 1000)\ng(1100, 1000) = 3\nr = UBound(a) & a(200000) & \" \" & UBound(f) & f(150000) & \" \" & UBound(g, 2) & g(1100, 1000)", "r", "2000001 1500002 10003");
    IS("Class K\n Public z(150000)\n Function U\n  z(150000) = 4\n  U = UBound(z) & z(150000)\n End Function\nEnd Class\nr = (New K).U", "r", "1500004");
    IS("ReDim d(1, 1, 1, 1, 1, 1, 1, 1, 1, 2)\nd(1, 1, 1, 1, 1, 1, 1, 1, 1, 2) = 5\nr = UBound(d, 10) & d(1, 1, 1, 1, 1, 1, 1, 1, 1, 2)", "r", "25");
    /* RSSP-2 and other things that do not fit */
    IS("ReDim p(2)\np(1) = \"k\"\nOn Error Resume Next\nReDim Preserve p(2000000000)\nr = Err.Number & p(1) & UBound(p)\nErr.Clear\nReDim p(60000, 60000)\nr = r & \" \" & Err.Number & UBound(p)\nErr.Clear\ns = Space(2000000000)\nr = r & \" \" & Err.Number\nOn Error GoTo 0", "r", "7k2 72 7");
    /* RSSP-1 */
    IS("Dim [mod], [a-b], [x & y]\n[mod] = 7\n[a-b] = 3\n[x & y] = 2\nr = [mod] + 1 & [a-b] * 2 & [x & y] - 1 & ([mod] mod [a-b])", "r", "8611");
    {
        char code[4096] = "n = 1\n"; for (int i = 0; i < 40; i++) strcat(code, "If n = 1 Then\n");
        strcat(code, "r = \"in\"\n"); for (int i = 0; i < 40; i++) strcat(code, "End If\n");
        IS(code, "r", "in");
    }
    stop();
}

static void cells(void)   /* SSPD-5: a(i) = x is written in place; what else has the array keeps its own */
{
    start(TRUE);
    IS("Dim a(3), b, r, v\na(1) = 1\nb = a\na(1) = 2\nb(2) = 5\nr = a(1) & b(1) & IsEmpty(a(2)) & b(2)", "r", "21True5");
    IS("r = \"\"\na(0) = 0\na(1) = 1\na(2) = 2\na(3) = 3\nFor Each v In a\n a(3) = 9\n r = r & v\nNext\nr = r & a(3)", "r", "01239");
    IS("Sub Inc(ByRef e)\n e = e + 1\nEnd Sub\nSub Fill(ByRef x)\n x(0) = \"f\"\n x(2) = x(2) * 2\nEnd Sub\nSub Own(ByVal x)\n x(0) = \"no\"\nEnd Sub\nInc a(1)\nFill a\nOwn a\nr = a(0) & a(1) & a(2)", "r", "f24");
    IS("Dim n(1)\nn(0) = Array(1, Array(2, 3))\nb = n\nn(0)(1)(0) = 7\nn(0)(0) = 8\nr = n(0)(0) & n(0)(1)(0) & n(0)(1)(1) & b(0)(0) & b(0)(1)(0)", "r", "87312");
    IS("Dim ends\nClass E\n Public w(2)\n Public Sub S(i, x)\n  w(i) = x\n  w(i) = w(i) & \"!\"\n End Sub\n Private Sub Class_Terminate\n  ends = ends + 1\n End Sub\nEnd Class\n"
       "Set a(0) = New E\na(0).S 1, \"q\"\nr = a(0).w(1)\na(0) = 1\nr = r & ends & a(0)", "r", "q!11");
    IS("a(1) = a\na(1)(2) = \"deep\"\nr = a(1)(2) & a(2) & UBound(a(1))", "r", "deep43");
    IS("Dim t(1, 2)\nt(1, 2) = 6\nt(0, 0) = t(1, 2) + 1\nr = t(0, 0) & t(1, 2)\nOn Error Resume Next\na(4) = 1\nr = r & \" \" & Err.Number\nErr.Clear\na(1, 1) = 1\nr = r & \" \" & Err.Number\nErr.Clear\nv = a(-1)\nr = r & \" \" & Err.Number\nOn Error GoTo 0", "r", "76 9 9 9");
    stop();
}

static DWORD WINAPI interrupt_later(void *unused)
{
    (void)unused; Sleep(100);
    HRESULT hr = IActiveScript_InterruptScriptThread(engine, SCRIPTTHREADID_BASE, NULL, 0);
    CHECK(hr == S_OK, "InterruptScriptThread from another thread: %08lx", (unsigned long)hr);
    return 0;
}
static void stopping(void)   /* a loop without an end stops when the host says so, the script does not go on, the next one runs */
{
    static const char *const js[] = {
        "n = 0; while (true) if (++n == 3) host.stop(); after = 1;",
        "n = 0; do { if (++n == 3) host.stop(); } while (true); after = 1;",
        "n = 0; try { for (;;) if (++n == 3) host.stop(); } catch (e) { after = 2; } finally { after = 3; } after = 1;",
        "function f() { for (;;) if (++n == 3) host.stop(); } n = 0; f(); after = 1;" };
    HRESULT hr; HANDLE t;
    start(FALSE);
    IS("var n = 0, after = 0;", "after", "0");
    for (size_t i = 0; i < sizeof js / sizeof *js; i++) {
        errors = 0; hr = run(js[i]);
        CHECK(FAILED(hr) && errors <= 1, "%s: %08lx, errors %d", js[i], (unsigned long)hr, errors);
        IS("n += ''; ", "n + '/' + after", "3/0");
    }
    t = CreateThread(NULL, 0, interrupt_later, NULL, 0, NULL);
    hr = run("for (;;) n = 5; after = 1;");
    WaitForSingleObject(t, INFINITE); CloseHandle(t);
    CHECK(FAILED(hr), "a loop interrupted by another thread: %08lx", (unsigned long)hr);
    IS("n = 6;", "n + '/' + after", "6/0");
    hr = run("for (;;) host.finish(); after = 1;");
    CHECK(FAILED(hr), "a loop whose engine is closed: %08lx", (unsigned long)hr);
    parse->lpVtbl->Release(parse); IActiveScript_Release(engine);

    start(TRUE);
    t = CreateThread(NULL, 0, interrupt_later, NULL, 0, NULL);
    hr = run("Do\n n = 1\nLoop");
    WaitForSingleObject(t, INFINITE); CloseHandle(t);
    CHECK(FAILED(hr), "a VBScript loop interrupted by another thread: %08lx", (unsigned long)hr);
    parse->lpVtbl->Release(parse); IActiveScript_Close(engine); IActiveScript_Release(engine);
}

static void place(void)   /* SSPD-4: an error in a block is at its own line and column */
{
    static const struct { const char *code; ULONG line; LONG col; } t[] = {
        { "var i;\nfor (i = 0; i < 2; i++) {\n  var q = 1;\n    nix + 1;\n}\n", 3, 4 },
        { "if (true) {\n  if (true) {\n    while (true) {\n      nix + 1;\n    }\n  }\n}\n", 3, 6 },
        { "if (true) nix + 1;", 0, 10 },
        { "var z = 1; { z = 2; nix + 1; }", 0, 20 },
        { "do {\n i = 1; if (i)\n   nix + 1;\n} while (true);\n", 2, 3 },
        { "switch (1) {\n case 1:\n   nix + 1;\n}\n", 2, 3 },
        { "try {\n  i = 1;\n} finally {\n   nix + 1;\n}\n", 3, 3 },
        { "try {\n  nix + 1;\n} catch (e) {\n   i = 2;\n     nix + 1;\n}\n", 4, 5 },
        { "function f() {\n  if (true) {\n    nix + 1;\n  }\n}\nf();\n", 2, 4 },
        { "for (i in { a: 1 }) {\n  i = 1;\n  nix + 1;\n}\n", 2, 2 },
        { "i = 0;\nwhile (true) {\n  if (i++) {\n    nix + 1;\n  }\n}\n", 3, 4 } };
    start(FALSE);
    for (size_t k = 0; k < sizeof t / sizeof *t; k++) {
        errors = 0; HRESULT hr = run(t[k].code);
        CHECK(hr == (HRESULT)0x80020101 && errors == 1 && err_line == t[k].line && err_col == t[k].col, "%08lx, errors %d, line %lu, column %ld, not %lu, %ld: %s",
              (unsigned long)hr, errors, (unsigned long)err_line, (long)err_col, (unsigned long)t[k].line, (long)t[k].col, t[k].code);
    }
    stop();
}

/* RSLM-1: at least as many levels as before the end of the stack was looked at, in a thread of 1 MB (the main thread of a program
 * that MSVC has linked). VBScript's Functions did not call themselves at all. */
static const struct { const char *name; BOOL vbs; int n32, n64; const char *code, *run; } shape[] = {
    { "cond", FALSE, 126, 126, "function d(k) { return k ? d(k - 1) + 1 : 0; }", "r = d(%d);" },
    { "block", FALSE, 63, 63, "function d(k) { if (k) { var x = d(k - 1); return x + 1; } return 0; }", "r = d(%d);" },
    { "method", FALSE, 126, 126, "var o = { f: function (k) { return k ? this.f(k - 1) + 1 : 0; } };", "r = o.f(%d);" },
    { "try", FALSE, 49, 49, "function d(k) { for (;;) { try { if (!k) return 0; return 1 + d(k - 1); } finally { n = k; } } }", "r = d(%d);" },
    { "sub", TRUE, 126, 126, "Sub d(k)\n If k > 0 Then\n  r = r + 1\n  d k - 1\n End If\nEnd Sub", "r = 0\nd %d" },
    { "function", TRUE, 80, 80, "Function d(k)\n If k > 0 Then\n  d = d(k - 1) + 1\n Else\n  d = 0\n End If\nEnd Function", "r = d(%d)" } };
static const char *only; static int only_n;
static DWORD WINAPI levels(void *unused)
{
    (void)unused; CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    for (size_t i = 0; i < sizeof shape / sizeof *shape; i++) {
        const int n = only ? only_n : sizeof(void *) == 8 ? shape[i].n64 : shape[i].n32;
        char code[512], want[16];
        if (only && strcmp(only, shape[i].name)) continue;
        start(shape[i].vbs);
        IS(shape[i].vbs ? "Dim r" : "var r;", "0", "0");
        IS(shape[i].code, "0", "0");
        snprintf(code, sizeof code, shape[i].run, n); snprintf(want, sizeof want, "%d", n);
        IS(code, "r", want);
        if (!only) {   /* without an end: the error, and the engine still works */
            snprintf(code, sizeof code, shape[i].run, 1000000);
            errors = 0; HRESULT hr = run(code);
            CHECK(FAILED(hr) && errors == 1 && err_code == (HRESULT)0x800A001C, "%s without an end: %08lx, errors %d, %08lx", shape[i].name, (unsigned long)hr, errors, (unsigned long)err_code);
            snprintf(code, sizeof code, shape[i].run, 3); IS(code, "r", "3");
        }
        stop();
    }
    CoUninitialize(); return 0;
}

static void names(void)   /* RSLM-10, RSLM-11, RSLM-13: VBScript calls a Function whose name stands alone, in a class with its object */
{
    start(TRUE);
    IS("Dim r, i, k, g, o, v\nFunction nm\n nm = \"N\"\nEnd Function\nFunction two\n two = 2\nEnd Function\nFunction add(a, b)\n add = a + b\nEnd Function\nFunction cnt\n k = k + 1\n cnt = k\nEnd Function\n"
       "Function lst\n lst = Array(4, 5)\nEnd Function\nFunction dic\n Set dic = CreateObject(\"Scripting.Dictionary\")\n dic.Add \"a\", 5\nEnd Function\nSub show(x)\n r = r & x\nEnd Sub\nSub chg(ByRef x)\n x = 9\nEnd Sub\n"
       "r = \"a\" & nm", "r", "aN");
    IS("r = (two + two * two) & Len(nm) & LCase(nm) & (nm) & Array(nm)(0) & TypeName(nm) & IsObject(nm) & -two", "r", "61nNNStringFalse-2");
    IS("r = cnt & cnt & k", "r", "122");   /* (once each) */
    IS("r = \"\"\nshow nm\nshow two + 1\nCall show(nm)\nshow cnt\nchg two\nr = r & two", "r", "N3N32");
    IS("r = \"\"\nIf nm = \"N\" And two > 1 Then r = \"if\"\nSelect Case two\n Case 2 r = r & \"case\"\nEnd Select\nFor i = 1 To two\n r = r & i\nNext\nFor Each i In lst\n r = r & i\nNext\nWith dic\n r = r & .Count\nEnd With", "r", "ifcase12451");
    IS("Set o = dic\nv = lst\nr = o.Count & dic.Item(\"a\") & v(1) & UBound(lst) & lst()(0)\nReDim v(3)\nv(two) = nm\nr = r & v(two)", "r", "15514N");
    /* from a procedure; with arguments; local names come first */
    IS("Function out3\n out3 = \"<\" & nm & add(add(1, two), 3) & \">\"\nEnd Function\nFunction local(two)\n Dim nm\n nm = 3\n local = nm & two\nEnd Function\nr = out3 & local(7) & add(two, two)", "r", "<N6>374");
    IS("Function deep(n)\n Execute \"Function made\" & vbLf & \" made = two\" & vbLf & \"End Function\"\n deep = made & Eval(\"nm & two\") & n\nEnd Function\nr = deep(two) & Eval(\"nm\")", "r", "2N22N");
    /* a reference is a value, also as an argument */
    IS("Sub apply(f)\n r = r & f()\nEnd Sub\nr = \"\"\nSet g = GetRef(\"nm\")\napply g\napply GetRef(\"two\")\nr = r & IsObject(g) & g()", "r", "N2TrueN");
    IS("On Error Resume Next\nr = \"-\"\nr = \"a\" & add\nr = r & Err.Number\nOn Error GoTo 0", "r", "-450");
    IS("Dim [a-b]\n[a-b] = Array(6, 7)\nFunction fact(n)\n If n < 2 Then fact = 1 Else fact = n * [fact](n - 1)\nEnd Function\nr = [nm] & [add](1, 2) & [a-b](1) & [fact](4) & add([two], 1)", "r", "N37243");
    /* SCY-1: the name in parentheses with arguments behind it is the Function itself (lang.vbs) */
    IS("r = (add)(1, 2)", "r", "3");
    IS("r = \"\"\ncall (show) (\"z\")", "r", "z");
    IS("Function seta0(a)\n a(0) = 2\n seta0 = 4\nEnd Function\nDim x(3)\nx(0) = 1\ncall (((seta0))) (x)\nr = x(0)", "r", "2");
    IS("x(0) = 1\nk = (seta0)(x)\nr = k & x(0)", "r", "42");
    /* in a class: Function, Property Get and Sub with its object */
    IS("Class Cl\n Private n\n Public Function Inc\n  n = n + 1\n  Inc = n\n End Function\n Public Property Get Size\n  Size = n * 10\n End Property\n Private Sub Five\n  n = n + 5\n End Sub\n Public Function Own(x)\n  Own = \"o\" & x\n End Function\n"
       " Public Function Both\n  Both = \"<\" & Inc & Size & nm & Own(Inc) & Own(Size) & \">\"\n End Function\n Public Function Subs\n  Call Five\n  Five\n  Call Five()\n  Subs = n\n End Function\n Public Function Brk(k)\n  If k > 0 Then Brk = [Brk](k - 1) + 1 Else Brk = [Inc]\n End Function\nEnd Class\n"
       "Set o = New Cl\nr = o.Both & o.Subs & o.Size & o.Brk(2)", "r", "<110No2o20>1717020");
    IS("Class Tree\n Public v\n Public Function Kid\n  Set Kid = New Tree\n  Kid.v = v + 1\n End Function\n Public Function Down\n  Dim t\n  Set t = Kid\n  Down = t.v & Kid.v & Kid.Kid.v\n End Function\nEnd Class\nSet o = New Tree\no.v = 1\nr = o.Down", "r", "223");
    stop();
    start(FALSE);   /* JScript: the function itself */
    IS("function f() { return 1; } function g(h) { return typeof h + h(); } var r = typeof f + g(f) + (f == f) + ('' + f).substr(0, 10);", "r", "functionfunction1truefunction f");
    stop();
}

static void recursion(void)   /* RSLM-4: in a Function its name with parentheses is a call, alone the variable for the result */
{
    start(TRUE);
    IS("Dim r, o\nFunction fact(n)\n If n < 2 Then fact = 1 Else fact = n * fact(n - 1)\nEnd Function\nr = fact(5) & \" \" & fact(1) & \" \" & Fact(10)", "r", "120 1 3628800");
    IS("Function gcd(a, b)\n If b = 0 Then\n  gcd = a\n Else\n  gcd = GCD(b, a Mod b)\n End If\nEnd Function\nFunction fib(n)\n fib = n\n If n > 1 Then fib = fib(n - 1) + fib(n - 2)\nEnd Function\nr = gcd(48, 36) & \" \" & fib(11)", "r", "12 89");
    IS("Function even(n)\n If n = 0 Then even = True Else even = odd(n - 1)\nEnd Function\nFunction odd(n)\n If n = 0 Then odd = False Else odd = even(n - 1)\nEnd Function\nr = even(10) & odd(10) & even(7)", "r", "TrueFalseFalse");
    /* the bare name: its own value */
    IS("Function three\n three = 1\n three = three + 1\n If three = 2 Then three = three * 2 - 1\nEnd Function\nr = three() & three()", "r", "33");
    IS("Dim c\nFunction down()\n c = c - 1\n If c > 0 Then down = \"-\" & down() Else down = \".\"\nEnd Function\nc = 4\nr = down", "r", "---.");
    /* RSL2-3, until Windows has been asked: a result that is an array or an object already is read, as before, also with as many arguments as the Function has */
    IS("Function tbl(n)\n ReDim tbl(3)\n tbl(1) = 7\n q = tbl(1)\nEnd Function\nDim q\ntbl 1\nr = q & UBound(tbl(1))", "r", "73");
    IS("Function dict(k)\n Set dict = CreateObject(\"Scripting.Dictionary\")\n dict.Add \"a\", 5\n q = dict(\"a\")\nEnd Function\ndict \"a\"\nr = q", "r", "5");
    IS("Function lst(n)\n lst = Array(n + 5, n + 6)\n If n > 0 Then lst = lst(n - 1)\nEnd Function\nr = lst(2) & \" \" & UBound(lst(0))", "r", "8 1");
    IS("Sub up(ByRef v)\n v = v + 1\nEnd Sub\nFunction ref(n)\n ReDim ref(3)\n ref(1) = 7\n up ref(1)\n q = ref(1)\nEnd Function\nref 1\nr = q", "r", "8");
    /* a statement reads nothing: a call, whatever the result is; Nothing has no elements either */
    IS("Function stm(n)\n stm = Array(1, 2, 3, 4)\n q = q & n\n If n > 1 Then stm n - 1\nEnd Function\nFunction cal(n)\n cal = Array(1, 2, 3, 4)\n q = q & n\n If n > 1 Then Call cal(n - 1)\nEnd Function\nq = \"\"\nstm 3\ncal 3\nr = q", "r", "321321");
    IS("Class Found\n Public v\nEnd Class\nFunction fnd(n)\n Set fnd = Nothing\n If n > 0 Then\n  Set fnd = fnd(n - 1)\n Else\n  Set fnd = New Found\n  fnd.v = 9\n End If\nEnd Function\nr = fnd(3).v", "r", "9");
    IS("Function arr\n arr = Array(7, 8)\n arr = arr(1)\nEnd Function\nr = arr", "r", "8");   /* (a call with an argument cannot be meant) */
    IS("Function dic\n Set dic = CreateObject(\"Scripting.Dictionary\")\n dic.Add \"a\", 5\n c = dic(\"a\") + dic.Count\nEnd Function\nSet o = dic()\nr = c & o.Count", "r", "61");
    /* as a statement, with Call, by reference, in Eval */
    IS("Dim t\nFunction walk(n)\n t = t & n\n If n > 1 Then walk n - 1\n If n = 3 Then Call walk(n - 1)\n walk = n\nEnd Function\nr = walk(3) & t", "r", "332121");
    IS("Function inc(ByRef n, k)\n Dim x\n n = n + 1\n If k > 0 Then x = inc(n, k - 1)\n inc = n\nEnd Function\nt = 0\nr = inc(t, 3) & t", "r", "44");
    IS("Function viaeval(n)\n If n > 0 Then viaeval = Eval(\"viaeval(n - 1)\") + 1 Else viaeval = 0\nEnd Function\nr = viaeval(4)", "r", "4");
    /* in a class: Function, Property Get, the members of the object stay reachable */
    IS("Class Calc\n Public step\n Public Function Sum(n)\n  If n > 0 Then Sum = Sum(n - 1) + step Else Sum = 0\n End Function\n Public Property Get Fac(n)\n  If n < 2 Then Fac = 1 Else Fac = n * Fac(n - 1)\n End Property\n"
       " Public Property Get Own\n  Own = 4\n  Own = Own + step\n End Property\n Public Function Walk(n)\n  step = step + 1\n  If n > 0 Then Walk n - 1\n  Walk = step\n End Function\nEnd Class\n"
       "Set o = New Calc\no.step = 2\nr = o.Sum(5) & \" \" & o.Fac(5) & \" \" & o.Own & \" \" & o.Walk(3)", "r", "10 120 6 6");
    IS("Class Node\n Public v\nEnd Class\nFunction chain(n)\n Set chain = New Node\n chain.v = n\n If n > 0 Then Set chain = chain(n - 1)\nEnd Function\nr = chain(0).v\nOn Error Resume Next\nr = r & chain(3).v\nr = r & \" \" & Err.Number\nOn Error GoTo 0", "r", "0 424");   /* (an object without a default member) */
    stop();
}

static void memory(void)   /* RSLM-3: no room for a text is error 7. The runner limits the address space (prlimit --as) and this takes it */
{
    static void *held[1 << 16]; size_t n = 0;
    start(FALSE);
    IS("var r, t, s = 'x', a; while (s.length < 16777216) s += s; a = [s, s, s, s]; r = s.length;", "r", "16777216");
    for (size_t mb = 40; mb; mb /= 2)
        while (n < sizeof held / sizeof *held && (held[n] = VirtualAlloc(NULL, mb << 20, MEM_RESERVE, PAGE_NOACCESS))) n++;
    CHECK(n > 3 && n < sizeof held / sizeof *held, "%u pieces of memory", (unsigned)n);
    for (size_t i = 0; i < 3; i++) VirtualFree(held[i], 0, MEM_RELEASE);   /* room for three copies of s, not for its double */
    IS(JS_ERROR("t = s + s;"), "r", "7");
    IS(JS_ERROR("t = s; t += s;"), "r", "7");
    IS(JS_ERROR("t = a.join('');"), "r", "7");
    IS("t = 0;", "t", "0");
    for (size_t i = 0; i < 2; i++) CHECK((held[i] = VirtualAlloc(NULL, 40 << 20, MEM_RESERVE, PAGE_NOACCESS)) != NULL, "piece %u: %lu", (unsigned)i, GetLastError());   /* room for one copy */
    IS(JS_ERROR("t = s.concat(1);"), "r", "7");   /* RSL2-4 */
    IS(JS_ERROR("t = s.replace(/y/, 1);"), "r", "7");
    for (size_t i = 0; i < 2; i++) VirtualFree(held[i], 0, MEM_RELEASE);
    IS("r = ('a' + 1) + [1, 2].join('-');", "r", "a11-2");
    while (n > 3) VirtualFree(held[--n], 0, MEM_RELEASE);
    IS("r = (s + s).length + a.join('').length;", "r", "100663296");
    stop();
}

/* RSLM-12: a variable that is there and has no room for its copy is error 7, not an undefined name. As in memory(), under a limit */
static void variable(void)
{
    static void *held[1 << 16];
    for (int vbs = 0; vbs < 2; vbs++) {
        size_t n = 0;
        start(vbs);
        if (vbs) IS("Dim r, s, t\ns = String(16777216, \"x\")\nFunction whole\n whole = s\nEnd Function\nr = Len(s)", "r", "16777216");
        else IS("var r, t, s = 'x', o; while (s.length < 16777216) s += s; o = { s: s }; function local(k) { var v = k; return typeof v; } r = s.length;", "r", "16777216");
        void *room = VirtualAlloc(NULL, 8 << 20, MEM_RESERVE, PAGE_NOACCESS);   /* for the script itself, not for a copy of 32 MB */
        for (size_t mb = 40; mb; mb /= 2)
            while (n < sizeof held / sizeof *held && (held[n] = VirtualAlloc(NULL, mb << 20, MEM_RESERVE, PAGE_NOACCESS))) n++;
        CHECK(n > 3 && n < sizeof held / sizeof *held, "%u pieces of memory", (unsigned)n);
        CHECK(room && VirtualFree(room, 0, MEM_RELEASE), "room: %lu", GetLastError());
        if (vbs) {
            IS("On Error Resume Next\nt = s\nr = Err.Number\nErr.Clear\nt = whole\nr = r & \" \" & Err.Number\nErr.Clear\nt = missing\nr = r & \" \" & Err.Number\nOn Error GoTo 0", "r", "7 7 0");
        } else {
            IS(JS_ERROR("t = s;"), "r", "7");
            IS(JS_ERROR("t = o.s;"), "r", "7");
            IS(JS_ERROR("(function () { t = s; })();"), "r", "7");
            IS(JS_ERROR("with (o) { t = s; }"), "r", "7");
            IS(JS_ERROR("t = missing;"), "r", "5009");
            IS("t = typeof o.missing;", "t", "undefined");
        }
        while (n) VirtualFree(held[--n], 0, MEM_RELEASE);
        IS(vbs ? "t = s\nr = Len(t) & Len(whole)" : "t = s; r = '' + t.length + o.s.length;", "r", "1677721616777216");
        stop();
    }
}

static DWORD WINAPI depth(void *unused)   /* RSLM-14: the stack is the limit, not 256 calls and blocks */
{
    static const struct { const char *name; int n; } t[] = { { "cond", 600 }, { "block", 300 }, { "method", 600 }, { "try", 200 }, { "sub", 600 }, { "function", 300 } };
    (void)unused; CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        char code[512], want[16];
        size_t k = 0; while (strcmp(shape[k].name, t[i].name)) k++;
        start(shape[k].vbs);
        IS(shape[k].vbs ? "Dim r" : "var r;", "0", "0");
        IS(shape[k].code, "0", "0");
        snprintf(code, sizeof code, shape[k].run, t[i].n); snprintf(want, sizeof want, "%d", t[i].n);
        IS(code, "r", want);
        stop();
    }
    CoUninitialize(); return 0;
}

/* SCRO-1 and its siblings: a property without arguments that gives a list, called with an index, asks the list */
static void lists(void)
{
    static const struct { const char *file, *code, *out; } t[] = {
        { "l1.vbs", "Dim f, d, s, i\nSet f = CreateObject(\"Scripting.FileSystemObject\")\nf.CreateFolder \"dir\"\nf.CreateFolder \"dir\\sub\"\nf.CreateTextFile(\"dir\\x.txt\").Close\nSet d = f.GetFolder(\"dir\")\nSet s = CreateObject(\"WScript.Shell\")\n"
          "WScript.Echo WScript.Arguments(0) & \",\" & WScript.Arguments(1) & \",\" & WScript.Arguments.Item(1) & \",\" & WScript.Arguments.Count & \",\" & TypeName(WScript.Arguments(0))\n"
          "WScript.Echo f.Drives(\"C:\").DriveLetter & d.Files(\"x.txt\").Name & d.SubFolders(\"sub\").Name & d.Files.Count & (s.SpecialFolders(\"Desktop\") = s.SpecialFolders.Item(\"Desktop\")) & TypeName(s.SpecialFolders(\"Desktop\"))\n"
          "On Error Resume Next\ni = WScript.Arguments(2)\nWScript.Echo \"\" & (Err.Number <> 0)\nErr.Clear\nSet i = d.Files(\"none\")\nWScript.Echo Err.Number\n", "one,two 2,two 2,2,String\r\nCx.txtsub1TrueString\r\nTrue\r\n53\r\n" },
        { "l2.js", "var f = new ActiveXObject('Scripting.FileSystemObject'), d = f.GetFolder('dir'), s = new ActiveXObject('WScript.Shell'), e;\n"
          "WScript.Echo([WScript.Arguments(0), WScript.Arguments(1), WScript.Arguments.length, typeof WScript.Arguments].join());\n"
          "WScript.Echo(f.Drives('C:').DriveLetter + d.Files('x.txt').Name + d.SubFolders('sub').Name + (s.SpecialFolders('Desktop') == s.SpecialFolders.Item('Desktop')) + typeof s.SpecialFolders('Desktop'));\n"
          "try { WScript.Arguments(2); e = 'none'; } catch (x) { e = 'error'; } WScript.Echo(e);\n", "one,two 2,2,object\r\nCx.txtsubtruestring\r\nerror\r\n" } };
    char dir[MAX_PATH], cmd[2 * MAX_PATH], out[1024];
    GetTempPathA(sizeof dir, dir); SetCurrentDirectoryA(dir);
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        FILE *f = fopen(t[i].file, "wb"); fputs(t[i].code, f); fclose(f);
        snprintf(cmd, sizeof cmd, "cscript.exe //nologo %s one \"two 2\" 2>&1", t[i].file);
        f = _popen(cmd, "rb"); CHECK(f != NULL, "%s does not start", cmd); if (!f) return;
        size_t n = fread(out, 1, sizeof out - 1, f); out[n] = 0; int rc = _pclose(f);
        CHECK(rc == 0 && !strcmp(out, t[i].out), "%s: exit code %d, \"%s\", not \"%s\"", t[i].file, rc, out, t[i].out);
    }
}

/* LEAK-1: what only has itself is freed while the engine is open, what the program or the script has stays */
static LONG probe_refs; static IDispatch *again; static int again_n;
static ULONG WINAPI p_add(IDispatch *d) { (void)d; return ++probe_refs; }
static ULONG WINAPI p_rel(IDispatch *d) { (void)d; return --probe_refs; }
static HRESULT WINAPI p_qi(IDispatch *d, REFIID iid, void **out) { if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDispatch)) { probe_refs++; *out = d; return S_OK; } *out = NULL; return E_NOINTERFACE; }
static HRESULT call(IDispatch *fn, VARIANT *res)
{
    DISPPARAMS none = { 0 };
    return IDispatch_Invoke(fn, DISPID_VALUE, &IID_NULL, 0, DISPATCH_METHOD, &none, res, NULL, NULL);
}
static HRESULT WINAPI p_names(IDispatch *d, REFIID iid, LPOLESTR *w, UINT n, LCID l, DISPID *id) { (void)d; (void)iid; (void)w; (void)n; (void)l; *id = DISPID_UNKNOWN; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI p_invoke(IDispatch *d, DISPID id, REFIID iid, LCID l, WORD fl, DISPPARAMS *p, VARIANT *r, EXCEPINFO *x, UINT *a)   /* the program calls the script from within a script */
{
    (void)d; (void)id; (void)iid; (void)l; (void)fl; (void)p; (void)x; (void)a;
    for (int i = 0; again && i < again_n; i++) call(again, NULL);
    if (r) { V_VT(r) = VT_I4; V_I4(r) = 1; } return S_OK;
}
static IDispatchVtbl probe_vtbl = { p_qi, p_add, p_rel, h_count, h_info, p_names, p_invoke };
static IDispatch probe = { &probe_vtbl };
static IDispatch *function(const WCHAR *name)
{
    IDispatch *all = NULL; VARIANT v; DISPPARAMS none = { 0 }; DISPID id; LPOLESTR w = (LPOLESTR)name; VariantInit(&v);
    HRESULT hr = IActiveScript_GetScriptDispatch(engine, NULL, &all);
    if (hr == S_OK) hr = IDispatch_GetIDsOfNames(all, &IID_NULL, &w, 1, 0, &id);
    if (hr == S_OK) hr = IDispatch_Invoke(all, id, &IID_NULL, 0, DISPATCH_PROPERTYGET, &none, &v, NULL, NULL);
    if (hr != S_OK || V_VT(&v) != VT_DISPATCH) { printf("FAIL %ls is no function: %08lx\n", name, (unsigned long)hr); exit(1); }
    IDispatch_Release(all); return V_DISPATCH(&v);
}
static size_t memory_used(void) { PROCESS_MEMORY_COUNTERS_EX m = { sizeof m }; GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS *)&m, sizeof m); return m.PrivateUsage; }
#define LOOP "function work() { var all = arguments, o = { a: 1 }, p = { o: o }; o.p = p; return (function () { return o.a + 1; })(); }"
static void cycles(void)
{
    VARIANT v, res; IDispatch *fn, *held; HRESULT hr; size_t was;
    start(FALSE);
    IS(LOOP " var kept = { n: 7 }; kept.self = kept; kept.get = function () { return this.self.n; };"
       "function counter() { var n = 0, o = {}; o.o = o; return function () { o.o.o.n = ++n; return o.n; }; } var c2 = counter(); c2(); var none = 0;", "none", "0");
    again = function(L"work");
    /* the program's own references: a function with its variables, an object of the script in the program's hands only */
    fn = function(L"counter"); hr = call(fn, &res); CHECK(hr == S_OK && V_VT(&res) == VT_DISPATCH, "counter: %08lx", (unsigned long)hr);
    IDispatch_Release(fn); held = V_DISPATCH(&res); hr = call(held, &res); CHECK(hr == S_OK && V_I4(&res) == 1, "%08lx, %ld", (unsigned long)hr, V_I4(&res));
    /* what two objects of a cycle have in common, a prototype */
    IDispatch *proto = NULL;
    IS("function family() { function F() {} F.prototype.p = 5; var a = new F(), b = new F(); a.s = b; b.s = a; return F.prototype; } none = 0;", "none", "0");
    fn = function(L"family"); hr = call(fn, &res); CHECK(hr == S_OK && V_VT(&res) == VT_DISPATCH, "family: %08lx", (unsigned long)hr);
    IDispatch_Release(fn); proto = V_DISPATCH(&res);
    /* an object of the program in a cycle */
    IS("function take(p) { var o = { p: p }; o.o = o; } none = 1;", "none", "1");
    fn = function(L"take"); V_VT(&v) = VT_DISPATCH; V_DISPATCH(&v) = &probe;
    DISPPARAMS one = { &v, NULL, 1, 0 };
    hr = IDispatch_Invoke(fn, DISPID_VALUE, &IID_NULL, 0, DISPATCH_METHOD, &one, NULL, NULL, NULL);
    CHECK(hr == S_OK && probe_refs == 1, "take: %08lx, %ld references", (unsigned long)hr, probe_refs);
    for (int i = 0; i < 1000; i++) if ((hr = call(again, &res)) != S_OK || V_VT(&res) != VT_I4 || V_I4(&res) != 2) { CHECK(0, "call %d: %08lx, %ld", i, (unsigned long)hr, V_I4(&res)); break; }
    was = memory_used();
    for (int i = 0; i < 6000; i++) if ((hr = call(again, &res)) != S_OK || V_VT(&res) != VT_I4 || V_I4(&res) != 2) { CHECK(0, "call %d: %08lx, %ld", i, (unsigned long)hr, V_I4(&res)); break; }
    was = memory_used() - was;
    CHECK((SSIZE_T)was < 5 << 20, "6000 calls keep %ld KB", (long)((SSIZE_T)was / 1024));   /* (without a collection 36 MB, on i386 24 MB) */
    CHECK(!probe_refs, "an object of the program in a cycle has %ld references", probe_refs);
    V_VT(&v) = VT_DISPATCH; V_DISPATCH(&v) = proto;
    IS("function p_of(o) { none = o.p; } none = 0;", "none", "0");
    IDispatch *p_of = function(L"p_of"); hr = IDispatch_Invoke(p_of, DISPID_VALUE, &IID_NULL, 0, DISPATCH_METHOD, &one, NULL, NULL, NULL);
    IS("none += 0;", "none", "5"); IDispatch_Release(p_of); IDispatch_Release(proto); V_DISPATCH(&v) = &probe;
    hr = call(held, &res); CHECK(hr == S_OK && V_VT(&res) == VT_I4 && V_I4(&res) == 2, "the held function: %08lx, %ld", (unsigned long)hr, V_I4(&res));
    IS("none = kept.get() + ' ' + kept.self.self.n + ' ' + c2() + ' ' + work();", "none", "7 7 2 2");
    /* calls of the program within an evaluation: what stands on the script's side of it stays */
    again_n = 1500;
    hr = IDispatch_Invoke(fn, DISPID_VALUE, &IID_NULL, 0, DISPATCH_METHOD, &one, NULL, NULL, NULL);
    IS("function within(p) { var a = [1, { b: 2 }]; a.push(a); return [{ c: 3 }, p(), a, (function () { var q = { q: 4 }; q.me = q; p(); return q; })()]; } none = 2;", "none", "2");
    IDispatch *in = function(L"within");
    hr = IDispatch_Invoke(in, DISPID_VALUE, &IID_NULL, 0, DISPATCH_METHOD, &one, &res, NULL, NULL);
    CHECK(hr == S_OK && V_VT(&res) == VT_DISPATCH, "within: %08lx", (unsigned long)hr);
    for (int i = 0; i < 1500; i++) call(again, NULL);
    IS("function look(r) { none = r[0].c + r[2][1].b + r[2][2][2].length + r[3].me.me.q; }", "none", "2");
    IDispatch *look = function(L"look"); one.rgvarg = &res;
    hr = IDispatch_Invoke(look, DISPID_VALUE, &IID_NULL, 0, DISPATCH_METHOD, &one, NULL, NULL, NULL);
    IS("none += 0;", "none", "12");
    CHECK(hr == S_OK, "look: %08lx", (unsigned long)hr);
    VariantClear(&res); IDispatch_Release(look); IDispatch_Release(in); IDispatch_Release(fn); IDispatch_Release(again); again = NULL;
    stop();
    CHECK(!probe_refs, "after the engine's end %ld references", probe_refs);
    hr = call(held, &res); CHECK(FAILED(hr), "a function of a closed engine: %08lx", (unsigned long)hr);
    IDispatch_Release(held);
}
/* LEAK-2: a page whose elements have handlers and properties of its script goes with its document; an element the program has stays */
static IHTMLDocument3 *page(void)
{
    static const char text[] = "<html><body><div id=\"a\">one</div><div id=\"b\">two</div><script>var e = document.getElementById('a'), q = 5;"
        "e.f = function () { e.className = 'hit' + q; }; e.x = e; e.y = { me: e }; e.n = 7;"
        "(function () { var b = document.getElementById('b'); b.f = function () { b.className = 'hit'; }; b.other = e; e.other = b; })();"
        "</script></body></html>";
    static const GUID clsid = { 0x25336920, 0x03F9, 0x11CF, { 0x8F, 0xD0, 0x00, 0xAA, 0x00, 0x68, 0x6F, 0x13 } };
    IPersistStreamInit *load = NULL; IStream *stm = NULL; IHTMLDocument3 *doc = NULL; MSG m; LARGE_INTEGER zero = { 0 };
    HRESULT hr = CoCreateInstance(&clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStreamInit, (void **)&load);
    if (hr == S_OK) hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    if (hr == S_OK) hr = IStream_Write(stm, text, sizeof text - 1, NULL);
    if (hr == S_OK) hr = IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
    if (hr == S_OK) hr = IPersistStreamInit_Load(load, stm);
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    if (hr == S_OK) hr = IPersistStreamInit_QueryInterface(load, &IID_IHTMLDocument3, (void **)&doc);
    if (hr != S_OK) { printf("FAIL no page: %08lx\n", (unsigned long)hr); exit(1); }
    IStream_Release(stm); IPersistStreamInit_Release(load);
    return doc;
}
static IHTMLElement *element(IHTMLDocument3 *doc, const WCHAR *id)
{
    IHTMLElement *e = NULL; BSTR b = SysAllocString(id); HRESULT hr = IHTMLDocument3_getElementById(doc, b, &e); SysFreeString(b);
    if (hr != S_OK || !e) { printf("FAIL no element %ls: %08lx\n", id, (unsigned long)hr); exit(1); }
    return e;
}
static void handler(IHTMLDocument3 *doc, const WCHAR *id)   /* its function f gets the clicks, as onclick and with attachEvent */
{
    IHTMLElement *e = element(doc, id); IHTMLElement2 *e2 = NULL; VARIANT f; VARIANT_BOOL ok = 0; BSTR n = SysAllocString(L"f"), ev = SysAllocString(L"onclick"); VariantInit(&f);
    HRESULT hr = IHTMLElement_getAttribute(e, n, 0, &f);
    if (hr == S_OK) hr = V_VT(&f) == VT_DISPATCH ? IHTMLElement_put_onclick(e, f) : E_FAIL;
    if (hr == S_OK) hr = IHTMLElement_QueryInterface(e, &IID_IHTMLElement2, (void **)&e2);
    if (hr == S_OK) { hr = IHTMLElement2_attachEvent(e2, ev, V_DISPATCH(&f), &ok); IHTMLElement2_Release(e2); }
    if (hr != S_OK || !ok) { printf("FAIL no handler for %ls: %08lx\n", id, (unsigned long)hr); exit(1); }
    VariantClear(&f); SysFreeString(n); SysFreeString(ev); IHTMLElement_Release(e);
}
static void class_is(IHTMLElement *e, const WCHAR *want)
{
    BSTR b = NULL; HRESULT hr = IHTMLElement_get_className(e, &b);
    CHECK(hr == S_OK && !lstrcmpW(b ? b : L"", want), "the class is \"%ls\", not \"%ls\" (%08lx)", b ? b : L"", want, (unsigned long)hr); SysFreeString(b);
}
static void documents(void)
{
    IHTMLDocument3 *doc = page(); IHTMLElement *a = element(doc, L"a"), *b = element(doc, L"b"); BSTR text = NULL, name = SysAllocString(L"n"); VARIANT v; size_t was = 0;
    handler(doc, L"a"); handler(doc, L"b"); class_is(a, L""); IHTMLElement_click(a); class_is(a, L"hit5"); IHTMLElement_click(b); class_is(b, L"hit");
    IHTMLDocument3_Release(doc);
    HRESULT hr = IHTMLElement_get_innerText(a, &text); CHECK(hr == S_OK && text && !lstrcmpW(text, L"one"), "the held element: %08lx, \"%ls\"", (unsigned long)hr, text ? text : L"none");
    SysFreeString(text); text = SysAllocString(L"new"); CHECK((hr = IHTMLElement_put_className(a, text)) == S_OK, "%08lx", (unsigned long)hr); class_is(a, L"new");
    VariantInit(&v); hr = IHTMLElement_getAttribute(a, name, 0, &v); CHECK(hr == S_OK && V_VT(&v) == VT_I4 && V_I4(&v) == 7, "a number stays: %08lx, type %d", (unsigned long)hr, V_VT(&v));
    IHTMLElement_click(a); class_is(a, L"new");
    SysFreeString(name); SysFreeString(text); IHTMLElement_Release(a); IHTMLElement_Release(b);
    for (int i = 0; i < 220; i++) { if (i == 20) was = memory_used(); doc = page(); handler(doc, L"a"); handler(doc, L"b"); IHTMLDocument3_Release(doc); }
    was = memory_used() - was;
    CHECK((SSIZE_T)was < 1 << 20, "200 documents keep %ld KB", (long)((SSIZE_T)was / 1024));
}
static void cost_calls(int n)   /* the program calls a function that makes one, n times */
{
    VARIANT res; int sum = 0;
    start(FALSE);
    CHECK(run(LOOP) == S_OK, "the function"); again = function(L"work");
    LARGE_INTEGER t0, t1, f; size_t was = memory_used(); QueryPerformanceFrequency(&f); QueryPerformanceCounter(&t0);
    for (int i = 0; i < n; i++) if (call(again, &res) == S_OK) sum += V_I4(&res);
    QueryPerformanceCounter(&t1); was = memory_used() - was;
    CHECK(sum == 2 * n, "%d calls give %d", n, sum);
    printf("%d calls: %ld ms, %ld KB more\n", n, (long)((t1.QuadPart - t0.QuadPart) * 1000 / f.QuadPart), (long)((SSIZE_T)was / 1024));
    IDispatch_Release(again); again = NULL; stop();
}

/* RSLM-5: cscript //T:n and WScript.Timeout end a script that runs longer */
static void timeout(const char *kind)   /* js or vbs */
{
    static const struct { const char *file, *args, *code, *out; } t[] = {
        { "t1.js", "//T:1", "WScript.Echo('on'); for (;;) ;\nWScript.Echo('after');", "on" },
        { "t2.vbs", "//T:1", "On Error Resume Next\nWScript.Echo \"on\"\nDo\nLoop\nWScript.Echo \"after\"", "on" },
        { "t3.js", "", "WScript.Timeout = 1; WScript.Echo('on'); try { for (;;) ;\n } catch (e) { WScript.Echo('caught'); }", "on" },
        { "t4.vbs", "//T:1", "WScript.Echo \"on\"\nWScript.Sleep 60000\nWScript.Echo \"after\"", "on" },
        { "t5.js", "//T:1", "WScript.Timeout = 0; var d = new Date(); while (new Date() - d < 1200) ;\nWScript.Echo('all');", "all" },
        { "t6.js", "//T:60", "WScript.Echo(WScript.Timeout);", "60" } };
    char dir[MAX_PATH], cmd[2 * MAX_PATH], out[1024];
    GetTempPathA(sizeof dir, dir); SetCurrentDirectoryA(dir);
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        if (!strstr(t[i].file, kind)) continue;
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD n, rc = 99, at = 0;
        HANDLE f = CreateFileA(t[i].file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL), r, w;
        WriteFile(f, t[i].code, (DWORD)strlen(t[i].code), &n, NULL); CloseHandle(f);
        CreatePipe(&r, &w, &sa, 0); SetHandleInformation(r, HANDLE_FLAG_INHERIT, 0);
        si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = si.hStdError = w; si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        snprintf(cmd, sizeof cmd, "cscript.exe //nologo %s %s", t[i].args, t[i].file);
        if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "%s: %lu", cmd, GetLastError()); return; }
        CloseHandle(w);
        if (WaitForSingleObject(pi.hProcess, 10000) != WAIT_OBJECT_0) { CHECK(0, "%s runs for ever", cmd); TerminateProcess(pi.hProcess, 98); }
        while (at < sizeof out - 1 && ReadFile(r, out + at, sizeof out - 1 - at, &n, NULL) && n) at += n;
        out[at] = 0; GetExitCodeProcess(pi.hProcess, &rc);
        const BOOL ends = i < 4, said = strstr(out, "Script execution time was exceeded on script \"") && strstr(out, t[i].file) && strstr(out, "\".\r\nScript execution was terminated.");
        CHECK(rc == 0 && !strncmp(out, t[i].out, strlen(t[i].out)) && ends == said && !strstr(out, "after") && !strstr(out, "caught"), "%s: exit code %lu, \"%s\"", cmd, rc, out);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(r); DeleteFileA(t[i].file);
    }
}

static void cost(const char *what, int n)   /* 200 elements of n written or read */
{
    char code[256]; snprintf(code, sizeof code, "Dim a, s, i\nReDim a(%d)\na(7) = 7", n);
    start(TRUE);
    CHECK(run(code) == S_OK && run(!strcmp(what, "put") ? "For i = 1 To 200\n a(i) = i\nNext\ns = a(200)" : "For i = 1 To 200\n s = a(7)\nNext") == S_OK, "%s does not run", what);
    printf("%s %d: %s\n", what, n, value("s"));
    stop();
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "";
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (!strcmp(mode, "turns")) turns();
    else if (!strcmp(mode, "arrays")) arrays();
    else if (!strcmp(mode, "json")) json();
    else if (!strcmp(mode, "expr")) expr();
    else if (!strcmp(mode, "vbs")) vbs();
    else if (!strcmp(mode, "cells")) cells();
    else if (!strcmp(mode, "stop")) stopping();
    else if (!strcmp(mode, "place")) place();
    else if (!strcmp(mode, "recursion")) recursion();
    else if (!strcmp(mode, "memory")) memory();
    else if (!strcmp(mode, "names")) names();
    else if (!strcmp(mode, "cycles")) cycles();
    else if (!strcmp(mode, "documents")) documents();
    else if (!strcmp(mode, "variable")) variable();
    else if (!strcmp(mode, "lists")) lists();
    else if (!strcmp(mode, "depth")) {
        HANDLE t = CreateThread(NULL, 16 << 20, depth, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        WaitForSingleObject(t, INFINITE); CloseHandle(t);
    }
    else if (!strcmp(mode, "timeout") && argc > 2) timeout(argv[2]);
    else if (!strcmp(mode, "levels")) {
        if (argc > 3) { only = argv[2]; only_n = atoi(argv[3]); }
        HANDLE t = CreateThread(NULL, 1 << 20, levels, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        WaitForSingleObject(t, INFINITE); CloseHandle(t);
    }
    else if (!strcmp(mode, "cost") && argc > 3 && !strcmp(argv[2], "calls")) cost_calls(atoi(argv[3]));
    else if (!strcmp(mode, "cost") && argc > 3) cost(argv[2], atoi(argv[3]));
    else CHECK(0, "usage: turns | arrays | json | expr | vbs | cells | stop | place | levels | memory | recursion | timeout js|vbs | names | variable | depth | lists | cycles | documents | cost put|get|calls N");
    CoUninitialize();
    if (!fails) printf("SCRIPT LIMITS %s OK\n", mode);
    return fails != 0;
}
