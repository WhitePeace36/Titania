/*
 * Wave 1322 regression test: vbscript Win11 10.0.26100 conformance closure
 * (vbscript:createobj, vbscript:vbscript, vbscript:run — 349 -> 0 Win11 BUGs).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <activscp.h>
#include <objsafe.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

static const GUID CLSID_VBScript_t = { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4, 0xB0, 0x00, 0xAA, 0x00, 0x4A, 0x55, 0xE8 } };
static const GUID IID_IActiveScript_t = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
static const GUID IID_IActiveScriptSite_t = { 0xDB01A1E3, 0xA42B, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#ifdef _WIN64
static const GUID IID_IActiveScriptParse_t = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17 } };
#else
static const GUID IID_IActiveScriptParse_t = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#endif
static const GUID IID_IObjectSafety_t = { 0xCB5BDC81, 0x93C1, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };

/* ---- Minimal IActiveScriptSite implementation ---- */
typedef struct TestSite {
    IActiveScriptSite iface;
    LONG ref;
    int error_count;
    HRESULT last_scode;
    WCHAR last_source[128];
    WCHAR last_desc[256];
    IDispatch *host_disp;
} TestSite;

static HRESULT WINAPI site_QI(IActiveScriptSite *iface, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IActiveScriptSite_t)) {
        *ppv = iface;
        iface->lpVtbl->AddRef(iface);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI site_AddRef(IActiveScriptSite *iface)
{
    TestSite *s = (TestSite *)iface;
    return (ULONG)InterlockedIncrement(&s->ref);
}
static ULONG WINAPI site_Release(IActiveScriptSite *iface)
{
    TestSite *s = (TestSite *)iface;
    return (ULONG)InterlockedDecrement(&s->ref);
}
static HRESULT WINAPI site_GetLCID(IActiveScriptSite *iface, LCID *plcid)
{
    (void)iface;
    if (!plcid) return E_POINTER;
    *plcid = 1033;
    return S_OK;
}
static HRESULT WINAPI site_GetItemInfo(IActiveScriptSite *iface, LPCOLESTR name, DWORD mask, IUnknown **ppiunk, ITypeInfo **ppti)
{
    TestSite *s = (TestSite *)iface;
    if (ppiunk) *ppiunk = NULL;
    if (ppti) *ppti = NULL;
    if (s->host_disp && name && _wcsicmp(name, L"host") == 0 && (mask & SCRIPTINFO_IUNKNOWN) && ppiunk) {
        s->host_disp->lpVtbl->AddRef(s->host_disp);
        *ppiunk = (IUnknown *)s->host_disp;
        return S_OK;
    }
    return TYPE_E_ELEMENTNOTFOUND;
}
static HRESULT WINAPI site_GetDocVersionString(IActiveScriptSite *iface, BSTR *pbstr)
{
    (void)iface;
    if (pbstr) *pbstr = NULL;
    return E_NOTIMPL;
}
static HRESULT WINAPI site_OnScriptTerminate(IActiveScriptSite *iface, const VARIANT *pvr, const EXCEPINFO *pei)
{
    (void)iface; (void)pvr; (void)pei;
    return S_OK;
}
static HRESULT WINAPI site_OnStateChange(IActiveScriptSite *iface, SCRIPTSTATE ss)
{
    (void)iface; (void)ss;
    return S_OK;
}
static HRESULT WINAPI site_OnScriptError(IActiveScriptSite *iface, IActiveScriptError *pase)
{
    TestSite *s = (TestSite *)iface;
    s->error_count++;
    s->last_scode = S_OK;
    s->last_source[0] = 0;
    s->last_desc[0] = 0;
    if (pase) {
        EXCEPINFO ei;
        memset(&ei, 0, sizeof(ei));
        if (SUCCEEDED(pase->lpVtbl->GetExceptionInfo(pase, &ei))) {
            s->last_scode = ei.scode;
            if (ei.bstrSource) {
                wcsncpy(s->last_source, ei.bstrSource, 127);
                s->last_source[127] = 0;
                SysFreeString(ei.bstrSource);
            }
            if (ei.bstrDescription) {
                wcsncpy(s->last_desc, ei.bstrDescription, 255);
                s->last_desc[255] = 0;
                SysFreeString(ei.bstrDescription);
            }
            if (ei.bstrHelpFile) SysFreeString(ei.bstrHelpFile);
        }
    }
    return S_OK;
}
static HRESULT WINAPI site_OnEnterScript(IActiveScriptSite *iface) { (void)iface; return S_OK; }
static HRESULT WINAPI site_OnLeaveScript(IActiveScriptSite *iface) { (void)iface; return S_OK; }

static IActiveScriptSiteVtbl g_site_vtbl = {
    site_QI, site_AddRef, site_Release,
    site_GetLCID, site_GetItemInfo, site_GetDocVersionString,
    site_OnScriptTerminate, site_OnStateChange, site_OnScriptError,
    site_OnEnterScript, site_OnLeaveScript
};

static void init_site(TestSite *s)
{
    memset(s, 0, sizeof(*s));
    s->iface.lpVtbl = &g_site_vtbl;
    s->ref = 1;
}

static HRESULT eval_expr(IActiveScriptParse *asp, const WCHAR *expr, VARIANT *res)
{
    VariantInit(res);
    return asp->lpVtbl->ParseScriptText(asp, expr, NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, res, NULL);
}

static HRESULT run_code(IActiveScriptParse *asp, const WCHAR *code)
{
    return asp->lpVtbl->ParseScriptText(asp, code, NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
}

static void test_lifecycle_and_safety(void)
{
    IActiveScript *as = NULL;
    IActiveScriptParse *asp = NULL;
    IObjectSafety *os = NULL;
    SCRIPTSTATE st = (SCRIPTSTATE)-1;
    HRESULT hr;

    hr = CoCreateInstance(&CLSID_VBScript_t, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript_t, (void **)&as);
    CHECK(hr == S_OK && as != NULL, "CoCreateInstance VBScript hr=0x%lx", (unsigned long)hr);
    if (!as) return;

    hr = as->lpVtbl->QueryInterface(as, &IID_IActiveScriptParse_t, (void **)&asp);
    CHECK(hr == S_OK && asp != NULL, "QI IActiveScriptParse hr=0x%lx", (unsigned long)hr);
    hr = as->lpVtbl->QueryInterface(as, &IID_IObjectSafety_t, (void **)&os);
    CHECK(hr == S_OK && os != NULL, "QI IObjectSafety hr=0x%lx", (unsigned long)hr);

    if (os) {
        DWORD supp = 0, en = 0;
        CHECK(os->lpVtbl->GetInterfaceSafetyOptions(os, &IID_IActiveScript_t, &supp, &en) == S_OK && supp == 0xe && en == 4,
              "GetInterfaceSafetyOptions supp=0x%lx en=0x%lx", (unsigned long)supp, (unsigned long)en);
        os->lpVtbl->Release(os);
    }

    CHECK(asp->lpVtbl->InitNew(asp) == S_OK, "InitNew");
    CHECK(as->lpVtbl->GetScriptState(as, &st) == S_OK && st == SCRIPTSTATE_UNINITIALIZED,
          "initial state=%d expected 0", (int)st);
    /* Win11 26100: SetScriptState(STARTED) without SetScriptSite returns E_UNEXPECTED */
    hr = as->lpVtbl->SetScriptState(as, SCRIPTSTATE_STARTED);
    CHECK(hr == E_UNEXPECTED, "SetScriptState(STARTED) without site hr=0x%lx expected E_UNEXPECTED", (unsigned long)hr);
    CHECK(as->lpVtbl->GetScriptState(as, &st) == S_OK && st == SCRIPTSTATE_UNINITIALIZED,
          "state unchanged after E_UNEXPECTED: %d", (int)st);

    TestSite site;
    init_site(&site);
    CHECK(as->lpVtbl->SetScriptSite(as, &site.iface) == S_OK, "SetScriptSite");
    CHECK(as->lpVtbl->GetScriptState(as, &st) == S_OK && st == SCRIPTSTATE_INITIALIZED,
          "state after SetScriptSite=%d expected 5", (int)st);
    CHECK(as->lpVtbl->SetScriptState(as, SCRIPTSTATE_STARTED) == S_OK, "SetScriptState(STARTED)");
    CHECK(as->lpVtbl->GetScriptState(as, &st) == S_OK && st == SCRIPTSTATE_STARTED,
          "state after STARTED=%d expected 1", (int)st);

    /* InterruptScriptThread when no script is executing returns E_INVALIDARG */
    CHECK(as->lpVtbl->InterruptScriptThread(as, 0x12345678, NULL, 0) == E_INVALIDARG, "InterruptScriptThread invalid id");
    CHECK(as->lpVtbl->InterruptScriptThread(as, SCRIPTTHREADID_ALL, NULL, 0) == E_INVALIDARG, "InterruptScriptThread ALL when idle");

    /* Persistent script survives UNINITIALIZED -> SetScriptSite -> STARTED */
    hr = asp->lpVtbl->ParseScriptText(asp, L"Function KeepMe() : KeepMe = 321 : End Function",
                                      NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISPERSISTENT, NULL, NULL);
    CHECK(hr == S_OK, "ParseScriptText persistent hr=0x%lx", (unsigned long)hr);
    CHECK(as->lpVtbl->SetScriptState(as, SCRIPTSTATE_UNINITIALIZED) == S_OK, "SetScriptState(UNINITIALIZED)");
    CHECK(as->lpVtbl->SetScriptSite(as, &site.iface) == S_OK, "re-SetScriptSite");
    CHECK(as->lpVtbl->SetScriptState(as, SCRIPTSTATE_STARTED) == S_OK, "re-STARTED");
    VARIANT v;
    hr = eval_expr(asp, L"KeepMe()", &v);
    CHECK(hr == S_OK && v.vt == VT_I2 && v.iVal == 321, "persistent KeepMe() hr=0x%lx vt=%u val=%d",
          (unsigned long)hr, v.vt, v.iVal);
    VariantClear(&v);

    CHECK(as->lpVtbl->Close(as) == S_OK, "Close");
    CHECK(as->lpVtbl->GetScriptState(as, &st) == S_OK && st == SCRIPTSTATE_CLOSED, "state after Close=%d", (int)st);

    asp->lpVtbl->Release(asp);
    as->lpVtbl->Release(as);
}

static void test_vbscript_runtime_features(void)
{
    IActiveScript *as = NULL;
    IActiveScriptParse *asp = NULL;
    TestSite site;
    init_site(&site);

    if (FAILED(CoCreateInstance(&CLSID_VBScript_t, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript_t, (void **)&as))) {
        CHECK(0, "CoCreateInstance VBScript");
        return;
    }
    as->lpVtbl->QueryInterface(as, &IID_IActiveScriptParse_t, (void **)&asp);
    asp->lpVtbl->InitNew(asp);
    as->lpVtbl->SetScriptSite(as, &site.iface);
    as->lpVtbl->SetScriptState(as, SCRIPTSTATE_STARTED);

    const WCHAR *script =
        L"Option Explicit\n"
        L"Dim results(30), idx\n"
        L"idx = 0\n"
        L"Sub Rec(cond)\n"
        L"    results(idx) = cond\n"
        L"    idx = idx + 1\n"
        L"End Sub\n"
        L"\n"
        /* 0-1: Class, Default, Property Get/Let/Set, Class_Terminate, New errors */
        L"Dim termCount : termCount = 0\n"
        L"Class Box\n"
        L"    Private m_val\n"
        L"    Private Sub Class_Initialize() : m_val = 10 : End Sub\n"
        L"    Private Sub Class_Terminate() : termCount = termCount + 1 : End Sub\n"
        L"    Public Default Property Get Val() : Val = m_val : End Property\n"
        L"    Public Property Let Val(x) : m_val = x : Exit Property : m_val = -1 : End Property\n"
        L"End Class\n"
        L"Dim b : Set b = New Box\n"
        L"b.Val = 42\n"
        L"Rec (b = 42)\n"
        L"Set b = Nothing\n"
        L"Rec (termCount = 1)\n"
        L"\n"
        /* 2-3: RegExp literal member access and Execute */
        L"Rec (New RegExp.Global = False)\n"
        L"Dim re : Set re = New RegExp : re.Pattern = \"(\\d+)\" : re.Global = True\n"
        L"Rec (re.Execute(\"a12b34\").Count = 2)\n"
        L"\n"
        /* 4-6: Arrays (fixed, dynamic, ReDim Preserve, Erase, chained indexing) */
        L"Dim fa(2) : fa(1) = 77\n"
        L"On Error Resume Next\n"
        L"Err.Clear : ReDim fa(4) : Rec (Err.Number = 10)\n"
        L"On Error GoTo 0\n"
        L"Erase fa : Rec (IsEmpty(fa(1)) And UBound(fa) = 2)\n"
        L"Dim da() : ReDim da(1) : da(0) = \"ok\" : ReDim Preserve da(3)\n"
        L"Rec (da(0) = \"ok\" And UBound(da) = 3 And Split(\"x,y,z\", \",\")(1) = \"y\")\n"
        L"\n"
        /* 7-9: Dictionary duplicate key (457), CreateObject bad ProgID (429), For Each int (451) */
        L"On Error Resume Next\n"
        L"Dim d : Set d = CreateObject(\"Scripting.Dictionary\")\n"
        L"d.Add \"k\", 1 : Err.Clear : d.Add \"k\", 2 : Rec (Err.Number = 457)\n"
        L"Dim bad : Err.Clear : Set bad = CreateObject(\"No.Such.ProgID.Wave1322\") : Rec (Err.Number = 429)\n"
        L"Dim fv : Err.Clear : For Each fv In 42 : Next : Rec (Err.Number = 451)\n"
        L"\n"
        /* 10-11: New undeclared under Option Explicit -> 500; New declared non-class -> 506 */
        L"Dim tmpObj, notCls : notCls = 1\n"
        L"Err.Clear : Set tmpObj = New UndeclaredClass1322 : Rec (Err.Number = 500)\n"
        L"Err.Clear : Set tmpObj = New notCls : Rec (Err.Number = 506)\n"
        L"\n"
        /* 12-16: Eval / Execute / ExecuteGlobal edge cases & per-unit Option Explicit */
        L"Class NoDef : Public X : End Class\n"
        L"Class HasDef : Public Default Function F() : F = \"True\" : End Function : End Class\n"
        L"Dim nd : Set nd = New NoDef : Dim hd : Set hd = New HasDef\n"
        L"Rec (IsNull(Eval(Null)) And IsEmpty(Eval(Empty)) And Eval(42) = 42 And Eval(hd) = True)\n"
        L"Dim ev : Err.Clear : ev = Eval(Nothing) : Dim e91 : e91 = Err.Number\n"
        L"Err.Clear : ev = Eval(nd) : Dim e438 : e438 = Err.Number\n"
        L"Rec (e91 = 91 And e438 = 438)\n"
        L"Err.Clear : Execute 42 : Dim e13a : e13a = Err.Number\n"
        L"Err.Clear : ExecuteGlobal Null : Dim e13b : e13b = Err.Number\n"
        L"Err.Clear : Execute nd : Dim e438b : e438b = Err.Number\n"
        L"Rec (e13a = 13 And e13b = 13 And e438b = 438)\n"
        L"Err.Clear : Call Eval(\"1 + \") : Dim esyn1 : esyn1 = Err.Number\n"
        L"Dim esrc1 : esrc1 = Err.Source\n"
        L"Err.Clear : Execute \"x = \" : Dim esyn2 : esyn2 = Err.Number\n"
        L"Err.Clear : Eval \"Dim evalD\" : Dim esyn3 : esyn3 = Err.Number\n"
        L"Rec (esyn1 = 1002 And esrc1 = \"Microsoft VBScript compilation error\" And esyn2 = 1002 And esyn3 = 1002)\n"
        L"ExecuteGlobal \"Option Explicit\"\n"
        L"Err.Clear : ExecuteGlobal \"afterOE1322 = 99\" : Rec (Err.Number = 0)\n"
        L"\n"
        /* 17: Execute "Dim x" preserves existing local variable */
        L"Sub CheckExecDim()\n"
        L"    Dim lx : lx = 100 : Execute \"Dim lx\" : Rec (lx = 100)\n"
        L"End Sub\n"
        L"Call CheckExecDim()\n"
        L"\n"
        /* 18: ScriptVbsErrorScope err_seq isolation (callee internal OERN does not taint caller If) */
        L"Function InnerCatch()\n"
        L"    On Error Resume Next\n"
        L"    Dim z : z = 1 \\ 0\n"
        L"    InnerCatch = 2\n"
        L"End Function\n"
        L"Dim branchOk : branchOk = False\n"
        L"If InnerCatch() = 1 Then\n"
        L"    branchOk = False\n"
        L"Else\n"
        L"    branchOk = True\n"
        L"End If\n"
        L"Rec (branchOk)\n"
        L"\n"
        /* 19: Cxxx(Null) -> 94 and Cxxx(Nothing) -> 91 */
        L"Dim nObj : Set nObj = Nothing\n"
        L"Err.Clear : Call CInt(Null) : Dim c94 : c94 = Err.Number\n"
        L"Err.Clear : Call CInt(nObj) : Dim c91a : c91a = Err.Number\n"
        L"Err.Clear : Call CStr(nObj) : Dim c91b : c91b = Err.Number\n"
        L"Err.Clear : Call CDbl(nObj) : Dim c91c : c91c = Err.Number\n"
        L"Rec (c94 = 94 And c91a = 91 And c91b = 91 And c91c = 91)\n"
        L"On Error GoTo 0\n"
        L"\n"
        /* 20-23: SetLocale + FormatNumber / FormatCurrency / FormatPercent / FormatDateTime / CStr / Day */
        L"Dim origLc : origLc = GetLocale()\n"
        L"Call SetLocale(1033)\n"
        L"Rec (FormatNumber(1234567.89) = \"1,234,567.89\" And FormatCurrency(1234567.89) = \"$1,234,567.89\" And FormatPercent(0.1234) = \"12.34%\")\n"
        L"Rec (FormatDateTime(DateSerial(2026, 3, 15), 1) = \"Sunday, March 15, 2026\" And CStr(1.5) = \"1.5\")\n"
        L"Call SetLocale(1031)\n"
        L"Rec (FormatNumber(1234567.89) = \"1.234.567,89\" And FormatPercent(0.1234) = \"12,34%\" And CStr(1.5) = \"1,5\")\n"
        L"Rec (Day(\"15.03.2026\") = 15 And Month(\"15.03.2026\") = 3 And Year(\"15.03.2026\") = 2026)\n"
        L"Call SetLocale(1033)\n"
        L"On Error Resume Next\n"
        L"Err.Clear : Call Day(\"15.03.2026\") : Rec (Err.Number <> 0)\n"
        L"On Error GoTo 0\n"
        L"Call SetLocale(origLc)\n";

    LCID tl_before = GetThreadLocale();
    HRESULT hr = run_code(asp, script);
    LCID tl_after = GetThreadLocale();
    CHECK(hr == S_OK && site.error_count == 0, "main script hr=0x%lx errors=%d last_scode=0x%lx",
          (unsigned long)hr, site.error_count, (unsigned long)site.last_scode);
    CHECK(tl_before == tl_after, "SetLocale must not mutate thread locale: 0x%lx -> 0x%lx",
          (unsigned long)tl_before, (unsigned long)tl_after);

    VARIANT cnt;
    hr = eval_expr(asp, L"idx", &cnt);
    CHECK(hr == S_OK && (cnt.vt == VT_I2 || cnt.vt == VT_I4), "idx eval hr=0x%lx vt=%u", (unsigned long)hr, cnt.vt);
    int n = (cnt.vt == VT_I2) ? cnt.iVal : cnt.lVal;
    VariantClear(&cnt);
    CHECK(n == 25, "recorded check count=%d expected 25", n);

    for (int i = 0; i < n; i++) {
        WCHAR expr[32];
        swprintf(expr, 32, L"results(%d)", i);
        VARIANT rv;
        hr = eval_expr(asp, expr, &rv);
        CHECK(hr == S_OK && rv.vt == VT_BOOL && rv.boolVal == VARIANT_TRUE,
              "results(%d) failed: hr=0x%lx vt=%u bool=%d", i, (unsigned long)hr, rv.vt, (int)rv.boolVal);
        VariantClear(&rv);
    }

    /* Compile-time syntax errors */
    static const struct { const WCHAR *src; HRESULT want; } kBad[] = {
        { L"Dim If\n",                 (HRESULT)0x800A03F2L }, /* 1010 Expected identifier */
        { L"x = @bad\n",               (HRESULT)0x800A0408L }, /* 1032 Invalid character */
        { L"Dim dupA\nDim dupA\n",     (HRESULT)0x800A0411L }, /* 1041 Name redefined */
        { L"Const cBad = 1 + \"a\"\n", (HRESULT)0x800A0415L }, /* 1045 Expected literal constant */
        { L"If True Then\nx = 1\n",    (HRESULT)0x800A03F6L }, /* 1014 Expected 'End' */
        { L"x = &H100000001\n",        (HRESULT)0x800A03EAL }, /* 1002 Hex overflow */
    };
    for (size_t i = 0; i < sizeof(kBad) / sizeof(kBad[0]); i++) {
        site.error_count = 0;
        site.last_scode = S_OK;
        hr = run_code(asp, kBad[i].src);
        CHECK(hr == SCRIPT_E_REPORTED && site.error_count == 1 && site.last_scode == kBad[i].want,
              "parse_error[%u]: hr=0x%lx cnt=%d scode=0x%lx expected=0x%lx",
              (unsigned)i, (unsigned long)hr, site.error_count,
              (unsigned long)site.last_scode, (unsigned long)kBad[i].want);
    }

    as->lpVtbl->Close(as);
    asp->lpVtbl->Release(asp);
    as->lpVtbl->Release(as);
}

/* ---- Minimal host IDispatch for testing ByRef SAFEARRAY mutation & replacement ---- */
typedef struct HostDisp {
    IDispatch iface;
    LONG ref;
    int mutate_calls;
    int replace_calls;
} HostDisp;

static HRESULT WINAPI host_QI(IDispatch *iface, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        *ppv = iface;
        iface->lpVtbl->AddRef(iface);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI host_AddRef(IDispatch *iface) { return (ULONG)InterlockedIncrement(&((HostDisp *)iface)->ref); }
static ULONG WINAPI host_Release(IDispatch *iface) { return (ULONG)InterlockedDecrement(&((HostDisp *)iface)->ref); }
static HRESULT WINAPI host_GetTypeInfoCount(IDispatch *iface, UINT *pct) { (void)iface; *pct = 0; return S_OK; }
static HRESULT WINAPI host_GetTypeInfo(IDispatch *iface, UINT i, LCID l, ITypeInfo **pp) { (void)iface; (void)i; (void)l; *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI host_GetIDsOfNames(IDispatch *iface, REFIID riid, LPOLESTR *names, UINT cnt, LCID lcid, DISPID *ids)
{
    (void)iface; (void)riid; (void)lcid;
    if (cnt == 1 && names && names[0]) {
        if (_wcsicmp(names[0], L"MutateArr") == 0) { ids[0] = 1; return S_OK; }
        if (_wcsicmp(names[0], L"ReplaceArr") == 0) { ids[0] = 2; return S_OK; }
    }
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI host_Invoke(IDispatch *iface, DISPID id, REFIID riid, LCID lcid, WORD flags,
                                  DISPPARAMS *pdp, VARIANT *res, EXCEPINFO *ei, UINT *argerr)
{
    HostDisp *h = (HostDisp *)iface;
    (void)riid; (void)lcid; (void)flags; (void)res; (void)ei; (void)argerr;
    if (!pdp || pdp->cArgs != 1 || !pdp->rgvarg) return DISP_E_BADPARAMCOUNT;
    VARIANT *v = &pdp->rgvarg[0];
    if (v->vt == (VT_BYREF | VT_VARIANT) && v->pvarVal) v = v->pvarVal;
    if (v->vt != (VT_ARRAY | VT_BYREF | VT_VARIANT) || !v->pparray) return DISP_E_TYPEMISMATCH;
    if (id == 1) {
        h->mutate_calls++;
        SAFEARRAY *sa = *v->pparray;
        if (!sa) return E_FAIL;
        LONG idx = 0;
        VARIANT nv; VariantInit(&nv); nv.vt = VT_I4; nv.lVal = 777;
        return SafeArrayPutElement(sa, &idx, &nv);
    }
    if (id == 2) {
        h->replace_calls++;
        if (*v->pparray) {
            HRESULT dhr = SafeArrayDestroy(*v->pparray);
            if (FAILED(dhr)) return dhr;
            *v->pparray = NULL;
        }
        SAFEARRAY *nsa = SafeArrayCreateVector(VT_VARIANT, 0, 2);
        if (!nsa) return E_OUTOFMEMORY;
        LONG i0 = 0, i1 = 1;
        VARIANT v0, v1; VariantInit(&v0); VariantInit(&v1);
        v0.vt = VT_I4; v0.lVal = 888;
        v1.vt = VT_I4; v1.lVal = 999;
        SafeArrayPutElement(nsa, &i0, &v0);
        SafeArrayPutElement(nsa, &i1, &v1);
        *v->pparray = nsa;
        return S_OK;
    }
    return DISP_E_MEMBERNOTFOUND;
}
static IDispatchVtbl g_host_vtbl = {
    host_QI, host_AddRef, host_Release,
    host_GetTypeInfoCount, host_GetTypeInfo, host_GetIDsOfNames, host_Invoke
};

static void test_review_regression_pins(void)
{
    IActiveScript *as = NULL;
    IActiveScriptParse *asp = NULL;
    HostDisp host;
    memset(&host, 0, sizeof(host));
    host.iface.lpVtbl = &g_host_vtbl;
    host.ref = 1;

    TestSite site;
    init_site(&site);
    site.host_disp = &host.iface;

    if (FAILED(CoCreateInstance(&CLSID_VBScript_t, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript_t, (void **)&as))) {
        CHECK(0, "CoCreateInstance VBScript for review pins");
        return;
    }
    as->lpVtbl->QueryInterface(as, &IID_IActiveScriptParse_t, (void **)&asp);
    asp->lpVtbl->InitNew(asp);
    as->lpVtbl->SetScriptSite(as, &site.iface);
    as->lpVtbl->AddNamedItem(as, L"host", SCRIPTITEM_ISVISIBLE | SCRIPTITEM_GLOBALMEMBERS);
    as->lpVtbl->SetScriptState(as, SCRIPTSTATE_STARTED);

    /* Pin #1: Local VBScript function taking fixed Dim a(2) ByRef + host ByRef SAFEARRAY mutate & replace */
    HRESULT hr = run_code(asp,
        L"Dim fixedA(2)\n"
        L"fixedA(0) = 10 : fixedA(1) = 20\n"
        L"Sub LocalMut(ByRef arr)\n"
        L"    arr(1) = 25\n"
        L"End Sub\n"
        L"Call LocalMut(fixedA)\n"
        L"Dim dynA() : ReDim dynA(1) : dynA(0) = 1 : dynA(1) = 2\n"
        L"Call host.MutateArr(dynA)\n"
        L"Dim afterMut : afterMut = dynA(0)\n"
        L"Call host.ReplaceArr(dynA)\n"
        L"Dim afterRep0, afterRep1 : afterRep0 = dynA(0) : afterRep1 = dynA(1)\n");
    CHECK(hr == S_OK && site.error_count == 0, "Pin #1 script hr=0x%lx errs=%d", (unsigned long)hr, site.error_count);
    CHECK(host.mutate_calls == 1 && host.replace_calls == 1, "Pin #1 host calls mut=%d rep=%d", host.mutate_calls, host.replace_calls);

    VARIANT v;
    hr = eval_expr(asp, L"fixedA(1) = 25 And afterMut = 777 And afterRep0 = 888 And afterRep1 = 999", &v);
    CHECK(hr == S_OK && v.vt == VT_BOOL && v.boolVal == VARIANT_TRUE, "Pin #1 array results hr=0x%lx vt=%u b=%d",
          (unsigned long)hr, v.vt, (int)v.boolVal);
    VariantClear(&v);

    /* Pin #2: Bad rgvarg on Default class member -> E_INVALIDARG (no crash) */
    hr = run_code(asp,
        L"Class DefCls\n"
        L"    Public Default Function Echo(x) : Echo = x : End Function\n"
        L"End Class\n"
        L"Dim defInst : Set defInst = New DefCls\n");
    CHECK(hr == S_OK, "Pin #2 class def hr=0x%lx", (unsigned long)hr);
    hr = eval_expr(asp, L"defInst", &v);
    CHECK(hr == S_OK && v.vt == VT_DISPATCH && v.pdispVal != NULL, "Pin #2 get defInst hr=0x%lx vt=%u", (unsigned long)hr, v.vt);
    if (hr == S_OK && v.vt == VT_DISPATCH && v.pdispVal) {
        DISPPARAMS bad_dp = { (VARIANT *)(ULONG_PTR)0x1234, NULL, 1, 0 };
        VARIANT out_v; VariantInit(&out_v);
        HRESULT ihr = v.pdispVal->lpVtbl->Invoke(v.pdispVal, DISPID_VALUE, &IID_NULL, 0, DISPATCH_METHOD, &bad_dp, &out_v, NULL, NULL);
        CHECK(ihr == E_INVALIDARG, "Pin #2 bad rgvarg ptr hr=0x%lx expected E_INVALIDARG", (unsigned long)ihr);
        DISPPARAMS null_dp = { NULL, NULL, 1, 0 };
        ihr = v.pdispVal->lpVtbl->Invoke(v.pdispVal, DISPID_VALUE, &IID_NULL, 0, DISPATCH_METHOD, &null_dp, &out_v, NULL, NULL);
        CHECK(ihr == E_INVALIDARG, "Pin #2 NULL rgvarg with cArgs=1 hr=0x%lx expected E_INVALIDARG", (unsigned long)ihr);
        VariantClear(&out_v);
    }
    VariantClear(&v);

    /* Pin #3: ParseScriptText("x = 42") then ParseScriptText("Dim x") preserves x == 42 */
    CHECK(run_code(asp, L"persistX = 42") == S_OK, "Pin #3 assign persistX");
    CHECK(run_code(asp, L"Dim persistX") == S_OK, "Pin #3 Dim persistX");
    hr = eval_expr(asp, L"persistX", &v);
    CHECK(hr == S_OK && (v.vt == VT_I2 || v.vt == VT_I4) && ((v.vt == VT_I2 ? v.iVal : v.lVal) == 42),
          "Pin #3 persistX preserved hr=0x%lx vt=%u val=%d", (unsigned long)hr, v.vt, v.vt == VT_I2 ? v.iVal : (int)v.lVal);
    VariantClear(&v);

    /* Pin #6: DatePart week-of-year LOCALE_IFIRSTWEEKOFYEAR mapping (0->1 Jan1, 1->3 FullWeek, 2->2 FourDays) */
    hr = eval_expr(asp,
        L"(SetLocale(1031) > 0) And (DatePart(\"ww\", DateSerial(2026, 1, 1), 2, 0) = 1) And "
        L"(DatePart(\"ww\", DateSerial(2027, 1, 1), 2, 0) = 53) And "
        L"(SetLocale(1033) > 0) And (DatePart(\"ww\", DateSerial(2027, 1, 1), 2, 0) = 1)", &v);
    CHECK(hr == S_OK && v.vt == VT_BOOL && v.boolVal == VARIANT_TRUE,
          "Pin #6 DatePart locale fwoy hr=0x%lx vt=%u b=%d", (unsigned long)hr, v.vt, (int)v.boolVal);
    VariantClear(&v);

    as->lpVtbl->Close(as);
    asp->lpVtbl->Release(asp);
    as->lpVtbl->Release(as);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_lifecycle_and_safety();
    test_vbscript_runtime_features();
    test_review_regression_pins();
    CoUninitialize();
    if (g_fail == 0) {
        printf("WAVE_1322 OK (%d passed)\n", g_pass);
        return 0;
    }
    printf("WAVE_1322 FAIL (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
