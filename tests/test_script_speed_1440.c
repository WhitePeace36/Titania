/* JScript and VBScript: dates around a clock change, the speed of loops, Array.shift and ReDim Preserve, code made at run time.
 *   test_script_speed_1440 dates ZONE     (TIME-5; the zone comes from TZ)
 *   test_script_speed_1440 text           (PERF-9: each text is read as what it is, errors keep their line and column)
 *   test_script_speed_1440 values         (CONST-122, CONST-123, RT2-5)
 *   test_script_speed_1440 turns WHAT N   (for tests/count_instructions.py) */
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <activscp.h>
#include <dispex.h>
#include <ocidl.h>
#include <psapi.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static const GUID clsid_js = { 0xF414C260, 0x6AC0, 0x11CF, { 0xB6, 0xD1, 0x00, 0xAA, 0x00, 0xBB, 0xBB, 0x58 } };
static const GUID clsid_vbs = { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4, 0xB0, 0x00, 0xAA, 0x00, 0x4A, 0x55, 0xE8 } };
static const GUID iid_script = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#ifdef _WIN64
static const GUID iid_parse = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17 } };
#else
static const GUID iid_parse = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#endif

static ULONG err_line; static LONG err_col; static HRESULT err_code; static int errors;
static HRESULT WINAPI s_qi(IActiveScriptSite *s, REFIID iid, void **out) { (void)iid; *out = s; return S_OK; }
static ULONG WINAPI s_ref(IActiveScriptSite *s) { (void)s; return 1; }
static HRESULT WINAPI s_lcid(IActiveScriptSite *s, LCID *l) { (void)s; *l = 1033; return S_OK; }
static HRESULT WINAPI s_item(IActiveScriptSite *s, LPCOLESTR n, DWORD m, IUnknown **u, ITypeInfo **t) { (void)s; (void)n; (void)m; (void)u; (void)t; return TYPE_E_ELEMENTNOTFOUND; }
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

static IActiveScript *engine; static IActiveScriptParse *parse;
static void start(BOOL vbs)
{
    HRESULT hr = CoCreateInstance(vbs ? &clsid_vbs : &clsid_js, NULL, CLSCTX_INPROC_SERVER, &iid_script, (void **)&engine);
    if (hr == S_OK) hr = IActiveScript_QueryInterface(engine, &iid_parse, (void **)&parse);
    if (hr == S_OK) hr = IActiveScript_SetScriptSite(engine, &site);
    if (hr == S_OK) hr = parse->lpVtbl->InitNew(parse);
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
#define IS(code, name, want) do { HRESULT hr_ = run(code); const char *got_ = value(name); CHECK(hr_ == S_OK && !strcmp(got_, want), "%08lx \"%s\", not \"%s\": %.120s", (unsigned long)hr_, got_, want, code); } while (0)

static void dates(const char *zone)
{
    /* year, month (from 0), day, hour given in local time, and the same moment in UTC (day, hour) */
    static const struct { const char *zone; int m, d, h, ud, uh; } t[] = {
        { "Vienna", 2, 29, 1, 29, 0 }, { "Vienna", 2, 29, 3, 29, 1 }, { "Vienna", 2, 29, 4, 29, 2 }, { "Vienna", 2, 28, 23, 28, 22 },
        { "Vienna", 9, 25, 0, 24, 22 }, { "Vienna", 9, 25, 1, 24, 23 }, { "Vienna", 9, 25, 3, 25, 2 }, { "Vienna", 9, 25, 4, 25, 3 },
        { "New_York", 2, 8, 1, 8, 6 }, { "New_York", 2, 8, 3, 8, 7 }, { "New_York", 2, 8, 6, 8, 10 }, { "New_York", 2, 8, 7, 8, 11 },
        { "New_York", 10, 1, 0, 1, 4 }, { "New_York", 10, 1, 1, 1, 6 }, { "New_York", 10, 1, 2, 1, 7 }, { "New_York", 10, 1, 5, 1, 10 }, { "New_York", 10, 1, 6, 1, 11 },
        { "Sydney", 3, 5, 1, 4, 14 }, { "Sydney", 3, 5, 4, 4, 18 }, { "Sydney", 3, 5, 12, 5, 2 },      /* April 5: summer time ends */
        { "Sydney", 9, 4, 1, 3, 15 }, { "Sydney", 9, 4, 4, 3, 17 }, { "Sydney", 9, 4, 12, 4, 1 } };    /* October 4: begins */
    char code[512], want[64]; int n = 0;
    start(FALSE);
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        if (strcmp(t[i].zone, zone)) continue;
        n++;
        snprintf(want, sizeof want, "%d %d:30, %d:30", t[i].ud, t[i].uh, t[i].h);
        snprintf(code, sizeof code, "var d = new Date(2026,%d,%d,%d,30); var r = d.getUTCDate() + ' ' + d.getUTCHours() + ':' + d.getUTCMinutes() + ', ' + d.getHours() + ':' + d.getMinutes();", t[i].m, t[i].d, t[i].h);
        IS(code, "r", want);
        snprintf(code, sizeof code, "d = new Date(2026,%d,%d,12,30); d.setHours(%d); r = d.getUTCDate() + ' ' + d.getUTCHours() + ':' + d.getUTCMinutes() + ', ' + d.getHours() + ':' + d.getMinutes();", t[i].m, t[i].d, t[i].h);
        IS(code, "r", want);
    }
    /* the hour that does not exist; the one that comes twice (row 1:30 above) is the second: both recorded for JScript on Windows 11 */
    if (!strcmp(zone, "New_York")) IS("d = new Date(2026,2,8,2,30); r = d.getUTCHours() + ':' + d.getHours();", "r", "6:1");
    CHECK(n, "no rows for %s", zone);
    stop();
}

static SIZE_T private_bytes(void)
{
    PROCESS_MEMORY_COUNTERS_EX m = { .cb = sizeof m };
    GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS *)&m, sizeof m); return m.PrivateUsage;
}
static void text(void)
{
    start(FALSE);
    /* other text of the same length at the same place */
    IS("var s = ['1+2*3','1*2+3','(1+2)*3','\"1+2*3\"','1,2,3','1?2:3','0||7','4&&5','6>5','6<5','7%4','1<<4','typeof 1','a=5','a+=1','a++','a','-a','!a'], o = '';"
       "var a = 0; for (var i = 0; i < 2 * s.length; i++) o += eval(s[i % s.length]) + ';';", "o",
       "7;5;9;1+2*3;3;2;7;5;true;false;3;16;number;5;6;6;7;-7;false;7;5;9;1+2*3;3;2;7;5;true;false;3;16;number;5;6;6;7;-7;false;");
    IS("var o = ''; for (var i = 0; i < 6; i++) o += new Function('x', i % 2 ? 'return x+' + i : 'return x*' + i)(10) + ';';", "o", "0;11;20;13;40;15;");
    /* the same text with other values and other kinds of values, in functions that call themselves */
    IS("function f(a, b) { return a + b; } var o = f(1, 2) + ';' + f('1', 2) + ';' + f(1.5, 2) + ';' + f('a', 'b');", "o", "3;12;3.5;ab");
    IS("function fib(n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); } var o = fib(9);", "o", "34");
    IS("var o = '', x = { f: 1, 'g+h': 2, a: [1, 2, 3] }; for (var i = 0; i < 3; i++) { x.f += x.a[i] * 2; x.a[i] = x.f - 1; o += x.f + '/' + x.a[i] + '/' + x['g+h'] + ' '; }", "o", "3/2/2 7/6/2 13/12/2 ");
    IS("var o = ''; for (var i = 0; i < 3; i++) o += '/*' + /* + */ (i /* * */ + 1) + 'x'.replace(/x/g, '+-') + '*/';", "o", "/*1+-*//*2+-*//*3+-*/");
    /* errors on a later turn: where they are, not where the text was first seen */
    errors = 0;
    CHECK(run("var i, z = { f: function () { return 1; } };\nfor (i = 0; i < 3; i++) {\n  z.f();\n  if (i == 1) z = null;\n}\n") == (HRESULT)0x80020101, "an error in a loop is not reported");
    CHECK(errors == 1, "errors %d", errors);
    errors = 0;
    CHECK(run("i = 1;\n\n   nix + 1;\n") == (HRESULT)0x80020101 && errors == 1 && err_line == 2 && err_col == 3, "errors %d, line %lu, column %ld", errors, (unsigned long)err_line, (long)err_col);
    errors = 0;
    CHECK(run("nix + 1;\n") == (HRESULT)0x80020101 && errors == 1 && err_line == 0 && err_col == 0, "errors %d, line %lu, column %ld", errors, (unsigned long)err_line, (long)err_col);

    /* Array.shift: holes, an object with a length, elements after it, for-in order */
    IS("var a = [1, , 3, 'x', { v: 7 }], o = ''; while (a.length) { var n = a.length, e = a.shift(); o += n + ':' + (typeof e == 'object' ? e.v : e) + ' '; } o += a.shift() + ' ' + a.length;", "o",
       "5:1 4:undefined 3:3 2:x 1:7 undefined 0");
    IS("var a = [1, 2, 3, 4]; a.name = 'n'; a.shift(); a.push(9); a[6] = 8; a.shift(); var o = a.length + ' ' + a.join() + ' ' + a.name + ' ' + (0 in a) + (3 in a) + (5 in a) + (6 in a);", "o",
       "6 3,4,9,,,8 n truefalsetruefalse");
    IS("var q = [], o = 0, h = 0; for (var i = 0; i < 200; i++) { q.push(i); if (i % 3 == 2) { h++; o += q.shift() * h; } } o += '/' + q.length + '/' + q[0] + '/' + q[133];", "o", "95810/134/66/199");
    IS("var a = { length: 3, 0: 'a', 1: 'b', 2: 'c', x: 1 }; var o = Array.prototype.shift.call(a) + a.length + a[0] + a[1] + a[2] + a.x;", "o", "a2bcundefined1");
    IS("var s = 'x,'; while (s.length < 140000) s += s; var b = s.substr(0, 140000).split(','), n = b.length; b[69999] = 'z'; b.shift(); var o = (n - b.length) + b[69998] + (b[69999] === 'z');", "o", "1zfalse");   /* 70,001 elements */

    /* the splits kept have a limit: 4,000 texts of 904 characters, each kept three times, would be 21 MB */
    IS("var p = 'x'; while (p.length < 900) p += 'xxxx'.substr(0, 900 - p.length); var w = 0;", "w", "0");
    SIZE_T before = private_bytes();
    IS("for (var i = 0; i < 4000; i++) w += eval('\"' + (1000 + i) + p + '\"').length;", "w", "3616000");
    SIZE_T after = private_bytes();
    CHECK(after < before + (12 << 20), "4,000 texts keep %ld KB", (long)((SSIZE_T)(after - before) / 1024));
    stop();

    start(TRUE);
    IS("Dim s, a, o, i\ns = Array(\"1+2*3\", \"1*2+3\", \"1 & 2 & 3\", \"7 Mod 4\", \"7\\2\", \"2^3^2\", \"1=2\", \"1<>2\", \"Not 1=2\", \"1 Or 6\", \"5 And 3\", \"\"\"1+2\"\"\", \"&H10+1\", \"a+1\")\na = 4\n"
       "For i = 0 To 27\n o = o & Eval(s(i Mod 14)) & \";\"\nNext", "o", "7;5;123;3;3;64;False;True;True;7;1;1+2;17;5;7;5;123;3;3;64;False;True;True;7;1;1+2;17;5;");
    IS("o = \"\"\nFor i = 1 To 4\n Execute \"o = o & \" & i & \"+\" & (i * i) & \" & \"\";\"\"\"\n ExecuteGlobal \"o = o & \" & i & \"*\" & (i * i) & \" & \"\" \"\"\"\nNext", "o", "2;1 6;8 12;27 20;64 ");
    errors = 0;
    CHECK(run("Dim z\nFor i = 1 To 3\n  a = 10 \\ (2 - i)\nNext\n") == (HRESULT)0x80020101, "an error in a loop is not reported");
    CHECK(errors == 1 && err_code == (HRESULT)0x800A000B && err_line == 2 && err_col == 2, "errors %d, %08lx, line %lu, column %ld", errors, (unsigned long)err_code, (unsigned long)err_line, (long)err_col);

    /* ReDim Preserve: larger, smaller, two dimensions, a variable of the script in a procedure, a copy stays as it was, objects */
    IS("Dim r(), c, k\nReDim r(1)\nr(0) = \"a\"\nr(1) = 2\nc = r\nFor k = 2 To 6\n ReDim Preserve r(k)\n r(k) = k * k\nNext\no = UBound(c) & \" \" & UBound(r) & \" \" & r(0) & r(1) & r(2) & r(6)\n"
       "ReDim Preserve r(2)\no = o & \" \" & UBound(r) & \" \" & r(0) & r(2)\nReDim Preserve r(4)\no = o & \" \" & UBound(r) & IsEmpty(r(3))", "o", "1 6 a2436 2 a4 4True");
    IS("Dim g()\nReDim g(1, 1)\ng(1, 1) = 5\nReDim Preserve g(1, 3)\ng(1, 3) = 6\no = g(1, 1) & g(1, 3) & UBound(g, 1) & UBound(g, 2)\nDim h()\nReDim h(0)\nh(0) = 1\n"
       "Sub Grow\n ReDim Preserve h(UBound(h) + 1)\n h(UBound(h)) = UBound(h)\nEnd Sub\nGrow\nGrow\no = o & \" \" & h(0) & h(1) & h(2) & UBound(h)", "o", "5613 1122");
    IS("Dim ends\nClass E\n Private Sub Class_Terminate\n  ends = ends + 1\n End Sub\nEnd Class\nDim m()\nReDim m(1)\nSet m(0) = New E\nSet m(1) = New E\nReDim Preserve m(2)\no = ends & \"/\"\n"
       "ReDim Preserve m(0)\no = o & ends & \"/\"\nReDim m(0)\no = o & ends", "o", "/1/2");
    IS("Dim fx(2)\nfx(1) = 3\nOn Error Resume Next\nReDim Preserve fx(5)\no = Err.Number & \" \" & UBound(fx) & fx(1)\nErr.Clear\nReDim Preserve g(2, 3)\no = o & \" \" & Err.Number & UBound(g, 1)\nOn Error GoTo 0", "o", "10 23 91");
    stop();
}

static jmp_buf back; static DWORD raised;
static LONG CALLBACK catch_it(EXCEPTION_POINTERS *p) { raised = p->ExceptionRecord->ExceptionCode; longjmp(back, 1); }
static void values(void)
{
    static const GUID clsid_msits = { 0x9D148290, 0xB9C8, 0x11D0, { 0xA4, 0xCC, 0x00, 0x00, 0xF8, 0x01, 0x49, 0xF6 } };
    IParseDisplayName *pdn = NULL; IMoniker *mk = NULL, *whole = (IMoniker *)1; ULONG eaten = 0;
    HRESULT hr = CoCreateInstance(&clsid_msits, NULL, CLSCTX_INPROC_SERVER, &IID_IParseDisplayName, (void **)&pdn);
    CHECK(hr == S_OK, "MSITStore %08lx", (unsigned long)hr);
    if (hr == S_OK) {
        hr = IParseDisplayName_ParseDisplayName(pdn, NULL, (LPOLESTR)L"@MSITStore:C:\\none.chm::/a.htm", &eaten, &mk);
        CHECK(hr == S_OK && mk, "ParseDisplayName %08lx", (unsigned long)hr);
        if (mk) {
            hr = IMoniker_ComposeWith(mk, mk, TRUE, &whole);
            CHECK(hr == MK_E_NEEDGENERIC && !whole, "ComposeWith(only if not generic) %08lx", (unsigned long)hr);
            IMoniker_Release(mk);
        }
        IParseDisplayName_Release(pdn);
    }

    static const char wsc[] = "<component><registration progid=\"TT1440.Speed\" version=\"1\" classid=\"{61440620-1234-4567-89ab-cdef01234567}\"/>\n"
        "<public><method name=\"one\"/><property name=\"two\"><get/></property></public>\n<script language=\"JScript\">function one() { return 1; } function get_two() { return 2; }</script></component>";
    static const GUID clsid_wsc = { 0x61440620, 0x1234, 0x4567, { 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67 } };
    WCHAR path[MAX_PATH]; DWORD n; IDispatchEx *dx = NULL; HRESULT (WINAPI *install)(BOOL, LPCWSTR) = (void *)GetProcAddress(LoadLibraryW(L"scrobj"), "DllInstall");
    GetTempPathW(MAX_PATH, path); lstrcatW(path, L"tt1440speed.wsc");
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(f, wsc, sizeof wsc - 1, &n, NULL); CloseHandle(f);
    hr = install ? install(TRUE, path) : E_FAIL;
    if (hr == S_OK) hr = CoCreateInstance(&clsid_wsc, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatchEx, (void **)&dx);
    CHECK(hr == S_OK && dx, "scripted component %08lx", (unsigned long)hr);
    if (dx) {
        DISPID one = 0, two = 0; DWORD p1 = 0, p2 = 0; BSTR b1 = SysAllocString(L"one"), b2 = SysAllocString(L"two");
        CHECK(IDispatchEx_GetDispID(dx, b1, 0, &one) == S_OK && IDispatchEx_GetDispID(dx, b2, 0, &two) == S_OK, "GetDispID");
        CHECK(IDispatchEx_GetMemberProperties(dx, one, grfdexPropAll, &p1) == S_OK && p1 == fdexPropCanCall, "method: properties %lx", (unsigned long)p1);
        CHECK(IDispatchEx_GetMemberProperties(dx, two, grfdexPropAll, &p2) == S_OK && p2 == fdexPropCanGet, "property: properties %lx", (unsigned long)p2);
        SysFreeString(b1); SysFreeString(b2); IDispatchEx_Release(dx);
    }
    if (install) install(FALSE, path);
    DeleteFileW(path);
#ifndef _WIN64   /* the script control exists for 32-bit programs only; Windows 11: RUN17-ANSWERS.md, push 16 */
    static const GUID clsid_control = { 0x0E59F1D5, 0x1FBE, 0x11D0, { 0x8F, 0xF2, 0x00, 0xA0, 0xD1, 0x00, 0x38, 0xBC } };
    IQuickActivate *qa = NULL; SIZEL size = { 0, 0 };
    hr = CoCreateInstance(&clsid_control, NULL, CLSCTX_INPROC_SERVER, &IID_IQuickActivate, (void **)&qa);
    CHECK(hr == S_OK, "ScriptControl %08lx", (unsigned long)hr);
    if (hr == S_OK) {
        PVOID veh = AddVectoredExceptionHandler(1, catch_it);
        raised = 0; if (!setjmp(back)) hr = IQuickActivate_SetContentExtent(qa, NULL);
        CHECK(raised == EXCEPTION_ACCESS_VIOLATION, "SetContentExtent(NULL): raised %lx, %08lx", (unsigned long)raised, (unsigned long)hr);
        raised = 0; if (!setjmp(back)) hr = IQuickActivate_GetContentExtent(qa, NULL);
        CHECK(raised == EXCEPTION_ACCESS_VIOLATION, "GetContentExtent(NULL): raised %lx, %08lx", (unsigned long)raised, (unsigned long)hr);
        RemoveVectoredExceptionHandler(veh);
        CHECK(IQuickActivate_GetContentExtent(qa, &size) == S_OK && size.cx > 0 && size.cy > 0, "GetContentExtent(valid)");
        IQuickActivate_Release(qa);
    }
#endif
}

static void turns(const char *what, int n)
{
    static const struct { const char *what; BOOL vbs; const char *before, *code, *name; } w[] = {
        { "js", FALSE, "", "var s = 0; for (var i = 0; i < n; i++) { s = s + i * 2; if (i == n) s = 0; }", "s" },
        { "vbs", TRUE, "", "s = 0\nFor i = 0 To n - 1\n s = s + i * 2\n If i = n Then s = 0\nNext", "s" },
        /* n elements, 200 of them taken or added one by one */
        { "shift", FALSE, "var a = []; for (var i = 0; i < n; i++) a[i] = i;", "var s = 0; for (var i = 0; i < 200; i++) s += a.shift();", "s" },
        { "redim", TRUE, "Dim a()\nReDim a(n)\na(0) = 3", "For i = 1 To 200\n ReDim Preserve a(n + i)\nNext\ns = UBound(a) - n", "s" } };
    for (size_t i = 0; i < sizeof w / sizeof *w; i++) {
        if (strcmp(w[i].what, what)) continue;
        char set[32]; snprintf(set, sizeof set, "%sn = %d", w[i].vbs ? "" : "var ", n);
        start(w[i].vbs);
        CHECK(run(set) == S_OK && run(w[i].before) == S_OK && run(w[i].code) == S_OK, "%s does not run", what);
        printf("%s %d: %s\n", what, n, value(w[i].name));
        stop(); return;
    }
    CHECK(0, "no such loop: %s", what);
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "";
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (!strcmp(mode, "dates") && argc > 2) dates(argv[2]);
    else if (!strcmp(mode, "text")) text();
    else if (!strcmp(mode, "values")) values();
    else if (!strcmp(mode, "turns") && argc > 3) turns(argv[2], atoi(argv[3]));
    else CHECK(0, "usage: dates ZONE | text | values | turns WHAT N");
    CoUninitialize();
    if (!fails) printf("SCRIPT SPEED %s OK\n", mode);
    return fails != 0;
}
