/* B08-VBSCRIPT-LOOPS: focused regression tests for SCY-3, SLIMIT-2, SLIMIT-3, SLIMIT-4, RSL2-6, TIME-16. */
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <activscp.h>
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

static IActiveScript *g_engine;
static IActiveScriptParse *g_parse;
static HRESULT g_err_code;
static int g_errors;

static HRESULT WINAPI h_qi(IDispatch *d, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDispatch)) { *out = d; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI h_ref(IDispatch *d) { (void)d; return 1; }
static HRESULT WINAPI h_count(IDispatch *d, UINT *n) { (void)d; *n = 0; return S_OK; }
static HRESULT WINAPI h_info(IDispatch *d, UINT i, LCID l, ITypeInfo **t) { (void)d; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI h_names(IDispatch *d, REFIID iid, LPOLESTR *w, UINT n, LCID l, DISPID *id)
{
    (void)d; (void)iid; (void)n; (void)l;
    *id = !lstrcmpiW(*w, L"reenter") ? 1
        : !lstrcmpiW(*w, L"reenterProp") ? 2
        : !lstrcmpiW(*w, L"reenterJs") ? 3 : DISPID_UNKNOWN;
    return *id == DISPID_UNKNOWN ? DISP_E_UNKNOWNNAME : S_OK;
}
static HRESULT WINAPI h_invoke(IDispatch *d, DISPID id, REFIID iid, LCID l, WORD fl, DISPPARAMS *p, VARIANT *r, EXCEPINFO *x, UINT *a)
{
    (void)d; (void)iid; (void)l; (void)fl; (void)p; (void)r; (void)x; (void)a;
    if (id == 1) return g_parse->lpVtbl->ParseScriptText(g_parse, L"host.reenter", NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
    if (id == 2) return g_parse->lpVtbl->ParseScriptText(g_parse, L"host.reenterProp = 1", NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
    if (id == 3) return g_parse->lpVtbl->ParseScriptText(g_parse, L"host.reenterJs();", NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
    return DISP_E_MEMBERNOTFOUND;
}
static IDispatchVtbl g_host_vtbl = { h_qi, h_ref, h_ref, h_count, h_info, h_names, h_invoke };
static IDispatch g_host = { &g_host_vtbl };

static HRESULT WINAPI s_qi(IActiveScriptSite *s, REFIID iid, void **out) { (void)iid; *out = s; return S_OK; }
static ULONG WINAPI s_ref(IActiveScriptSite *s) { (void)s; return 1; }
static HRESULT WINAPI s_lcid(IActiveScriptSite *s, LCID *l) { (void)s; *l = 1033; return S_OK; }
static HRESULT WINAPI s_item(IActiveScriptSite *s, LPCOLESTR n, DWORD m, IUnknown **u, ITypeInfo **t)
{
    (void)s; (void)t;
    if (lstrcmpW(n, L"host") || !(m & SCRIPTINFO_IUNKNOWN)) return TYPE_E_ELEMENTNOTFOUND;
    *u = (IUnknown *)&g_host;
    return S_OK;
}
static HRESULT WINAPI s_ver(IActiveScriptSite *s, BSTR *b) { (void)s; *b = NULL; return E_NOTIMPL; }
static HRESULT WINAPI s_term(IActiveScriptSite *s, const VARIANT *v, const EXCEPINFO *e) { (void)s; (void)v; (void)e; return S_OK; }
static HRESULT WINAPI s_state(IActiveScriptSite *s, SCRIPTSTATE st) { (void)s; (void)st; return S_OK; }
static HRESULT WINAPI s_error(IActiveScriptSite *s, IActiveScriptError *e)
{
    (void)s;
    EXCEPINFO ei;
    memset(&ei, 0, sizeof ei);
    g_errors++;
    if (IActiveScriptError_GetExceptionInfo(e, &ei) == S_OK) {
        g_err_code = ei.scode;
        SysFreeString(ei.bstrSource);
        SysFreeString(ei.bstrDescription);
        SysFreeString(ei.bstrHelpFile);
    }
    return S_OK;
}
static HRESULT WINAPI s_void(IActiveScriptSite *s) { (void)s; return S_OK; }
static IActiveScriptSiteVtbl g_site_vtbl = { s_qi, s_ref, s_ref, s_lcid, s_item, s_ver, s_term, s_state, s_error, s_void, s_void };
static IActiveScriptSite g_site = { &g_site_vtbl };

static void start_engine(BOOL vbs)
{
    IActiveScriptProperty *prop = NULL;
    VARIANT v;
    HRESULT hr = CoCreateInstance(vbs ? &clsid_vbs : &clsid_js, NULL, CLSCTX_INPROC_SERVER, &iid_script, (void **)&g_engine);
    if (hr == S_OK) hr = IActiveScript_QueryInterface(g_engine, &iid_parse, (void **)&g_parse);
    if (hr == S_OK) hr = IActiveScript_QueryInterface(g_engine, &iid_property, (void **)&prop);
    V_VT(&v) = VT_I4; V_I4(&v) = 2;
    if (hr == S_OK && !vbs) hr = IActiveScriptProperty_SetProperty(prop, 0x4000, NULL, &v);
    if (prop) IActiveScriptProperty_Release(prop);
    if (hr == S_OK) hr = IActiveScript_SetScriptSite(g_engine, &g_site);
    if (hr == S_OK) hr = g_parse->lpVtbl->InitNew(g_parse);
    if (hr == S_OK) hr = IActiveScript_AddNamedItem(g_engine, L"host", SCRIPTITEM_ISVISIBLE);
    if (hr == S_OK) hr = IActiveScript_SetScriptState(g_engine, SCRIPTSTATE_STARTED);
    if (hr != S_OK) { printf("FAIL no engine: %08lx\n", (unsigned long)hr); exit(1); }
}

static void stop_engine(void)
{
    g_parse->lpVtbl->Release(g_parse);
    IActiveScript_Close(g_engine);
    IActiveScript_Release(g_engine);
    g_parse = NULL;
    g_engine = NULL;
}

static HRESULT run_code(const char *code)
{
    int n = MultiByteToWideChar(CP_ACP, 0, code, -1, NULL, 0);
    WCHAR *w = (WCHAR *)malloc((size_t)n * sizeof *w);
    MultiByteToWideChar(CP_ACP, 0, code, -1, w, n);
    HRESULT hr = g_parse->lpVtbl->ParseScriptText(g_parse, w, NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
    free(w);
    return hr;
}

static const char *eval_text(const char *expr)
{
    static char buf[512];
    WCHAR w[128];
    VARIANT v, s;
    VariantInit(&v); VariantInit(&s);
    strcpy(buf, "?");
    MultiByteToWideChar(CP_ACP, 0, expr, -1, w, 128);
    if (g_parse->lpVtbl->ParseScriptText(g_parse, w, NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &v, NULL) == S_OK &&
        VariantChangeType(&s, &v, 0, VT_BSTR) == S_OK)
        WideCharToMultiByte(CP_ACP, 0, s.bstrVal ? s.bstrVal : L"", -1, buf, sizeof buf, NULL, NULL);
    VariantClear(&v); VariantClear(&s);
    return buf;
}

#define IS(code, expr, want) do { \
    g_err_code = 0; g_errors = 0; \
    HRESULT hr_ = run_code(code); \
    const char *got_ = eval_text(expr); \
    CHECK(hr_ == S_OK && !strcmp(got_, want), "hr=%08lx err=%08lx got=\"%s\" want=\"%s\" code=%.100s", \
          (unsigned long)hr_, (unsigned long)g_err_code, got_, want, code); \
} while (0)

#define JS_ERR(code) "r = 'none'; try { " code " } catch (e) { r = '' + (e.number & 0xFFFF); }"

struct Watchdog {
    HANDLE stop_ev;
    DWORD ms;
    BOOL fired;
};

static DWORD WINAPI watchdog_fn(void *arg)
{
    struct Watchdog *wd = (struct Watchdog *)arg;
    if (WaitForSingleObject(wd->stop_ev, wd->ms) == WAIT_TIMEOUT) {
        wd->fired = TRUE;
        IActiveScript_InterruptScriptThread(g_engine, SCRIPTTHREADID_BASE, NULL, 0);
    }
    return 0;
}

/* SCY-3: VBScript Exit Do / Exit For / Exit Sub / Exit Function / Exit Property across nested loops */
static void test_scy3_loops(void)
{
    /* Exact SCY-3 repro: Exit Do inside For inside Do While True must not hang */
    start_engine(TRUE);
    {
        struct Watchdog wd = { CreateEventA(NULL, TRUE, FALSE, NULL), 700, FALSE };
        HANDLE th = CreateThread(NULL, 0, watchdog_fn, &wd, 0, NULL);
        g_err_code = 0; g_errors = 0;
        HRESULT hr = run_code("Dim x, r\nx = 0\nDo While True\n For x = 1 To 100\n  If x = 3 Then Exit Do\n Next\nLoop\nr = x");
        SetEvent(wd.stop_ev);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        CloseHandle(wd.stop_ev);
        CHECK(!wd.fired && hr == S_OK && !strcmp(eval_text("r"), "3"),
              "SCY-3 Do/For/Exit Do: fired=%d hr=%08lx r=%s", (int)wd.fired, (unsigned long)hr, eval_text("r"));
    }
    stop_engine();

    start_engine(TRUE);
    IS("Dim c, x, i, v, s, e1, e2, trace, r", "0", "0");

    /* Bounded Exit Do inside For inside Do */
    IS("c = 0\nDo While c < 10\n c = c + 1\n For x = 1 To 5\n  If x = 2 Then Exit Do\n Next\nLoop\nr = c & \",\" & x",
       "r", "1,2");

    /* Symmetric: Exit For inside Do inside For */
    IS("c = 0\nFor i = 1 To 10\n c = c + 1\n Do While True\n  If i = 4 Then Exit For\n  Exit Do\n Loop\nNext\nr = c & \",\" & i",
       "r", "4,4");

    /* Exit Do inside For Each inside Do */
    IS("c = 0\nDo While c < 5\n c = c + 1\n For Each v In Array(10, 20, 30)\n  If v = 20 Then Exit Do\n Next\nLoop\nr = c & \",\" & v",
       "r", "1,20");

    /* Exit For inside Do inside For Each */
    IS("s = \"\"\nFor Each v In Array(\"a\", \"b\", \"c\")\n s = s & v\n Do While True\n  If v = \"b\" Then Exit For\n  Exit Do\n Loop\nNext\nr = s",
       "r", "ab");

    /* Exit Do and Exit For inside While...Wend (VBScript has no Exit While) */
    IS("c = 0\nDo While c < 5\n c = c + 1\n While True\n  Exit Do\n Wend\nLoop\nr = c\n"
       "c = 0\nFor i = 1 To 5\n c = c + 1\n While True\n  Exit For\n Wend\nNext\nr = r & \",\" & c & \",\" & i",
       "r", "1,1,1");

    /* Control: Exit For inside For inside Do exits only For; Exit Do inside Do inside For exits only Do */
    IS("c = 0\nDo While c < 3\n c = c + 1\n For i = 1 To 10\n  If i = 2 Then Exit For\n Next\nLoop\nr = c & \",\" & i\n"
       "c = 0\nFor i = 1 To 3\n Do While True\n  c = c + 1\n  Exit Do\n Loop\nNext\nr = r & \",\" & c & \",\" & i",
       "r", "3,2,3,4");

    /* Exit Sub / Exit Function / Exit Property across nested Do + For + For Each + While + Select Case */
    IS("trace = \"\"\n"
       "Sub S1()\n Do While True\n  For i = 1 To 5\n   While True\n    trace = trace & \"S\"\n    Exit Sub\n   Wend\n  Next\n Loop\n trace = trace & \"BAD\"\nEnd Sub\n"
       "Function F1()\n F1 = \"F\"\n For Each v In Array(1, 2)\n  Do While True\n   Select Case v\n    Case 1\n     Exit Function\n   End Select\n  Loop\n Next\n F1 = \"BAD\"\nEnd Function\n"
       "Class PCls\n Public Property Get Val()\n  Val = \"P\"\n  Do While True\n   For i = 1 To 3\n    Exit Property\n   Next\n  Loop\n  Val = \"BAD\"\n End Property\nEnd Class\n"
       "S1\nDim o : Set o = New PCls\nr = trace & F1() & o.Val",
       "r", "SFP");

    /* Exit Do inside On Error Resume Next invalid For / For Each headers */
    IS("On Error Resume Next\n"
       "c = 0 : Err.Clear\nDo While c < 3\n c = c + 1\n For Each v In 123\n  Err.Clear\n  Exit Do\n Next\nLoop\ne1 = c & \":\" & Err.Number\n"
       "c = 0 : Err.Clear\nDo While c < 3\n c = c + 1\n For i = 1/0 To 5\n  Err.Clear\n  Exit Do\n Next\nLoop\ne2 = c & \":\" & Err.Number\n"
       "On Error GoTo 0\nr = e1 & \" \" & e2",
       "r", "1:0 1:0");

    stop_engine();
}

/* SLIMIT-2: JScript |, &, ^, compound assignment, and expression siblings must propagate operand errors */
static void test_slimit2_errors(void)
{
    start_engine(FALSE);
    IS("var r, hit = 0; function f() { hit++; return 1; }", "hit", "0");

    /* Bitwise |, &, ^: both LHS and RHS errors propagate, LHS error prevents RHS evaluation */
    IS("hit = 0; " JS_ERR("var x = nix | f();") " r += ',' + hit;", "r", "5009,0");
    IS("hit = 0; " JS_ERR("var x = nix & f();") " r += ',' + hit;", "r", "5009,0");
    IS("hit = 0; " JS_ERR("var x = nix ^ f();") " r += ',' + hit;", "r", "5009,0");
    IS(JS_ERR("var x = 1 | nix;"), "r", "5009");
    IS(JS_ERR("var x = 1 & nix;"), "r", "5009");
    IS(JS_ERR("var x = 1 ^ nix;"), "r", "5009");

    /* Compound assignment a op= b: error reading a stops evaluation and does not define a */
    IS("hit = 0; " JS_ERR("nix1 += f();") " r += ',' + hit + ',' + typeof nix1;", "r", "5009,0,undefined");
    IS(JS_ERR("nix2 -= 1;") " r += ',' + typeof nix2;", "r", "5009,undefined");
    IS(JS_ERR("nix3 *= 2;") " r += ',' + typeof nix3;", "r", "5009,undefined");
    IS(JS_ERR("nix4 |= 1;") " r += ',' + typeof nix4;", "r", "5009,undefined");
    IS(JS_ERR("nix5 &= 1;") " r += ',' + typeof nix5;", "r", "5009,undefined");
    IS(JS_ERR("nix6 ^= 1;") " r += ',' + typeof nix6;", "r", "5009,undefined");
    IS(JS_ERR("nix7 <<= 1;") " r += ',' + typeof nix7;", "r", "5009,undefined");

    /* Siblings in script_eval_expr_impl: relational, ~, ++/--, void, obj literal, new args, for-in, throw */
    IS("hit = 0; " JS_ERR("var x = nix < f();") " r += ',' + hit;", "r", "5009,0");
    IS(JS_ERR("var x = 1 < nix;"), "r", "5009");
    IS(JS_ERR("var x = ~nix;"), "r", "5009");
    IS(JS_ERR("++nix8;") " r += ',' + typeof nix8;", "r", "5009,undefined");
    IS(JS_ERR("nix9++;") " r += ',' + typeof nix9;", "r", "5009,undefined");
    IS(JS_ERR("void nix;"), "r", "5009");
    IS(JS_ERR("var o = { a: nix };"), "r", "5009");
    IS(JS_ERR("var o = new Object(nix);"), "r", "5009");
    IS(JS_ERR("for (var k in nix) {}"), "r", "5009");
    IS(JS_ERR("throw nix;"), "r", "5009");

    stop_engine();
}

/* SLIMIT-3: ['x','y'].toLocaleString() and primitive toLocaleString() */
static void test_slimit3_tolocale(void)
{
    WCHAR slist_w[16] = { 0 };
    char slist[32] = ",";
    char want_xy[64], want_tfz[64];
    if (GetLocaleInfoW(GetUserDefaultLCID(), LOCALE_SLIST, slist_w, 16) > 0 && slist_w[0])
        WideCharToMultiByte(CP_ACP, 0, slist_w, -1, slist, sizeof slist, NULL, NULL);
    snprintf(want_xy, sizeof want_xy, "x%s y", slist);
    snprintf(want_tfz, sizeof want_tfz, "true%s false%s z", slist, slist);

    start_engine(FALSE);
    IS("var r = 'x'.toLocaleString();", "r", "x");
    IS("r = ['x', 'y'].toLocaleString();", "r", want_xy);
    IS("r = true.toLocaleString() + '|' + false.toLocaleString();", "r", "true|false");
    IS("r = [true, false, 'z'].toLocaleString();", "r", want_tfz);
    IS("r = '' + String.prototype.hasOwnProperty('toLocaleString');", "r", "false");
    IS("r = Object.prototype.toLocaleString.call('abc') + '|' + Object.prototype.toLocaleString.call(42);", "r", "abc|42");
    IS("var orig = String.prototype.toString; String.prototype.toString = function() { return '!' + this.valueOf(); };"
       "r = 'a'.toLocaleString() + '|' + ['b'].toLocaleString(); String.prototype.toString = orig;", "r", "!a|!b");
    stop_engine();
}

/* SLIMIT-4: JScript writing a member of undefined or null raises error 5007 */
static void test_slimit4_undef_member(void)
{
    start_engine(FALSE);
    IS("var r, i = 2, u, n = null, o = {};", "i", "2");
    IS(JS_ERR("i.x.y = 1;"), "r", "5007");
    IS(JS_ERR("u.x = 1;"), "r", "5007");
    IS(JS_ERR("n.x = 1;"), "r", "5007");
    IS(JS_ERR("u['x'] = 1;"), "r", "5007");
    IS(JS_ERR("n['x'] = 1;"), "r", "5007");
    IS(JS_ERR("u.x += 1;"), "r", "5007");
    /* Non-strict ES3: writing a property on a primitive number still succeeds */
    IS("i.x = 1; o.x = 9; r = i + ',' + o.x;", "r", "2,9");
    stop_engine();
}

/* RSL2-6: VBScript Execute, ExecuteGlobal, default property, and re-entrant ParseScriptText stack overflow -> 0x800A001C reported to site */
static DWORD WINAPI test_rsl2_6_thread(void *unused)
{
    static const struct { const char *label, *code; } cases[] = {
        { "Execute",         "Sub d1\n Execute \"d1\"\nEnd Sub\nd1" },
        { "ExecuteGlobal",   "Sub d2\n ExecuteGlobal \"d2\"\nEnd Sub\nd2" },
        { "DefaultPropGet",  "Class C1\n Public Default Property Get P\n  P = Me\n End Property\nEnd Class\nDim o1, x1\nSet o1 = New C1\nx1 = o1" },
        { "DefaultFunc",     "Class C2\n Public Default Function F\n  F = Me()\n End Function\nEnd Class\nDim o2, x2\nSet o2 = New C2\nx2 = o2()" },
        { "ReentrantParse",  "host.reenter" },
        { "ReentrantProp",   "host.reenterProp = 1" }
    };
    (void)unused;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    start_engine(TRUE);
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        g_errors = 0; g_err_code = 0;
        HRESULT hr = run_code(cases[i].code);
        CHECK(FAILED(hr) && g_errors == 1 && g_err_code == (HRESULT)0x800A001Cu,
              "RSL2-6 %s: hr=%08lx errors=%d err_code=%08lx",
              cases[i].label, (unsigned long)hr, g_errors, (unsigned long)g_err_code);
        /* Engine stays usable after stack overflow */
        IS("Dim ok_after : ok_after = 7", "ok_after", "7");
    }
    stop_engine();

    start_engine(FALSE);
    g_errors = 0; g_err_code = 0;
    {
        HRESULT hr = run_code("host.reenterJs();");
        CHECK(FAILED(hr) && g_errors == 1 && g_err_code == (HRESULT)0x800A001Cu,
              "RSL2-6 JsReentrantParse: hr=%08lx errors=%d err_code=%08lx",
              (unsigned long)hr, g_errors, (unsigned long)g_err_code);
        IS("var ok_js = 9;", "ok_js", "9");
    }
    stop_engine();
    CoUninitialize();
    return 0;
}

static void test_rsl2_6_vbs_stack(void)
{
    HANDLE th = CreateThread(NULL, 1024 * 1024, test_rsl2_6_thread, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(th != NULL, "CreateThread failed");
    if (th) {
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
    }
}

/* TIME-16: script dates before 1970 and after 2038 preserve daylight saving time */
static void test_time16_dates_dst(void)
{
    TIME_ZONE_INFORMATION est;
    memset(&est, 0, sizeof est);
    est.Bias = 300;
    est.StandardBias = 0;
    est.DaylightBias = -60;
    /* DST starts 2nd Sunday in March at 02:00 */
    est.DaylightDate.wMonth = 3;
    est.DaylightDate.wDayOfWeek = 0;
    est.DaylightDate.wDay = 2;
    est.DaylightDate.wHour = 2;
    /* DST ends 1st Sunday in November at 02:00 */
    est.StandardDate.wMonth = 11;
    est.StandardDate.wDayOfWeek = 0;
    est.StandardDate.wDay = 1;
    est.StandardDate.wHour = 2;
    CHECK(SetTimeZoneInformation(&est) != FALSE, "SetTimeZoneInformation failed: %lu", (unsigned long)GetLastError());

    start_engine(FALSE);
    /* Winter = UTC-5 (300 min), Summer = UTC-4 (240 min) across 1960, 2024, and 2045 */
    IS("var r = [new Date(Date.UTC(1960, 0, 15, 12, 0)).getTimezoneOffset(),"
       " new Date(Date.UTC(1960, 6, 15, 12, 0)).getTimezoneOffset(),"
       " new Date(Date.UTC(2024, 0, 15, 12, 0)).getTimezoneOffset(),"
       " new Date(Date.UTC(2024, 6, 15, 12, 0)).getTimezoneOffset(),"
       " new Date(Date.UTC(2045, 0, 15, 12, 0)).getTimezoneOffset(),"
       " new Date(Date.UTC(2045, 6, 15, 12, 0)).getTimezoneOffset()].join(',');",
       "r", "300,240,300,240,300,240");
    /* Local-to-UTC conversion uses DST for 1960 and 2045 as well */
    IS("r = [new Date(1960, 0, 15, 12, 0).getUTCHours(),"
       " new Date(1960, 6, 15, 12, 0).getUTCHours(),"
       " new Date(2045, 0, 15, 12, 0).getUTCHours(),"
       " new Date(2045, 6, 15, 12, 0).getUTCHours()].join(',');",
       "r", "17,16,17,16");
    stop_engine();
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_scy3_loops();
    test_slimit2_errors();
    test_slimit3_tolocale();
    test_slimit4_undef_member();
    test_rsl2_6_vbs_stack();
    test_time16_dates_dst();
    CoUninitialize();
    if (fails) { printf("TEST_VBSCRIPT_LOOPS_1440 FAIL (%d)\n", fails); return 1; }
    printf("TEST_VBSCRIPT_LOOPS_1440 OK\n");
    return 0;
}
