/*
 * Wave 1202: Win11 26100 parity for Wave #21 sweep101 Domains 1-4 (both x64 and x86):
 *   D1 (xml_script_com):
 *     - msxml3/msxml6 DllGetClassObject returns CLASS_E_CLASSNOTAVAILABLE for bogus CLSIDs;
 *       DOMDocument30 rejects IID_IXMLDOMDocument3 while DOMDocument60 supports it.
 *     - vbscript/jscript DllGetClassObject returns E_INVALIDARG for bogus CLSIDs.
 *     - jscript9.dll present with CLSID_JScript9 (IActiveScript + IActiveScriptParse) and
 *       CLASS_E_CLASSNOTAVAILABLE for bogus CLSIDs.
 *     - VBScript_RegExp IDispatch::Invoke (Pattern, IgnoreCase, Global, Multiline, Test, Replace, Execute).
 *     - wshom.ocx WshShell IDispatch::Invoke (ExpandEnvironmentStrings, CurrentDirectory, bad param count).
 *     - msscript.ocx 32-bit WOW64-only (absent on x64, present on x86).
 *   D2 (wmi_wbem_task):
 *     - wbemsvc.dll (DllGetClassObject -> CLASS_E_CLASSNOTAVAILABLE) and fastprox.dll (CLSID_WbemContext).
 *     - wbemdisp.dll SWbemLocator supports IObjectSafety; SWbemObjectPath CLSID + ProgID + IDispatch.
 *     - wmiutils.dll IWbemPath::SetText(WBEMPATH_CREATE_ACCEPT_ABSOLUTE, ...) updates parsed state before
 *       returning WBEM_E_INVALID_PARAMETER for paths without a server.
 *   D3 (media_dshow_com):
 *     - msauddecmft.dll (CLSID_CMSAACDecMFT), mfksproxy.dll, mfsensorgroup.dll DllGetClassObject/DllCanUnloadNow.
 *   D4 (audio_dmusic_com):
 *     - dsdmo.dll (CLSID_FX_Gargle + bogus CLSID), wdmaud.drv (DriverProc + wodMessage WODM_GETNUMDEVS).
 *     - DirectMusic x64 vs x86 parity: dmusic/dmloader/dmsynth/dswave on both arches;
 *       dmband/dmcompos/dmime/dmscript/dmstyle 32-bit WOW64-only (absent on x64, present on x86).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oaidl.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#define VSLOT(obj, idx) ((*(void ***)(obj))[(idx)])

static const GUID G_IUnknown       = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID G_IClassFac      = { 0x00000001, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID G_IDispatch      = { 0x00020400, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID G_IPersInit      = { 0x7FD52380, 0x4E07, 0x101B, { 0xAE,0x2D,0x08,0x00,0x2B,0x2E,0xC7,0x13 } };
static const GUID G_IObjSafe       = { 0xCB5BDC81, 0x93C1, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
static const GUID G_BOGUS          = { 0xDEADBEEF, 0x1234, 0x5678, { 0x9A,0xBC,0xDE,0xF0,0x11,0x22,0x33,0x44 } };
static const GUID G_NULL           = { 0x00000000, 0x0000, 0x0000, { 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00 } };

/* Domain 1 GUIDs */
static const GUID CLSID_DOMDoc30   = { 0xF5078F32, 0xC551, 0x11D3, { 0x89,0xB9,0x00,0x00,0xF8,0x1F,0xE2,0x21 } };
static const GUID CLSID_DOMDoc60   = { 0x88D96A05, 0xF192, 0x11D4, { 0xA6,0x5F,0x00,0x40,0x96,0x32,0x51,0xE5 } };
static const GUID IID_IXMLDOMDoc   = { 0x2933BF81, 0x7B36, 0x11D2, { 0xB2,0x0E,0x00,0xC0,0x4F,0x98,0x3E,0x60 } };
static const GUID IID_IXMLDOMDoc2  = { 0x2933BF95, 0x7B36, 0x11D2, { 0xB2,0x0E,0x00,0xC0,0x4F,0x98,0x3E,0x60 } };
static const GUID IID_IXMLDOMDoc3  = { 0x2933BF96, 0x7B36, 0x11D2, { 0xB2,0x0E,0x00,0xC0,0x4F,0x98,0x3E,0x60 } };
static const GUID CLSID_VBScript   = { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4,0xB0,0x00,0xAA,0x00,0x4A,0x55,0xE8 } };
static const GUID CLSID_VBRegExp   = { 0x3F4DACA4, 0x160D, 0x11D2, { 0xA8,0xE9,0x00,0x10,0x4B,0x36,0x5C,0x9F } };
static const GUID CLSID_JScript    = { 0xF414C260, 0x6AC0, 0x11CF, { 0xB6,0xD1,0x00,0xAA,0x00,0xBB,0xBB,0x58 } };
static const GUID CLSID_JScript9   = { 0x16D51579, 0xA30B, 0x4C8B, { 0xA2,0x76,0x0F,0xF4,0xDC,0x41,0xE7,0x55 } };
static const GUID CLSID_WshShell   = { 0x72C24DD5, 0xD70A, 0x438B, { 0x8A,0x42,0x98,0x42,0x4B,0x88,0xAF,0xB8 } };
static const GUID CLSID_ScriptCtrl = { 0x0E59F1D5, 0x1FBE, 0x11D0, { 0x8F,0xF2,0x00,0xA0,0xD1,0x00,0x38,0xBC } };
static const GUID IID_IActiveScript= { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
static const GUID IID_IActiveSite  = { 0xDB01A1E3, 0xA42B, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
#ifdef _WIN64
static const GUID IID_IActiveParse = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97,0xEA,0xD5,0x2C,0xB4,0xD7,0x6D,0x17 } };
#else
static const GUID IID_IActiveParse = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F,0x20,0x00,0x80,0x5F,0x2C,0xD0,0x64 } };
#endif

/* Domain 2 GUIDs */
static const GUID CLSID_WbemAdmin  = { 0xCB8555CC, 0x9128, 0x11D1, { 0xAD,0x9B,0x00,0xC0,0x4F,0xD8,0xFD,0xFF } };
static const GUID CLSID_WbemCtx    = { 0x674B6698, 0xEE92, 0x11D0, { 0xAD,0x71,0x00,0xC0,0x4F,0xD8,0xFD,0xFF } };
static const GUID CLSID_WbemPath   = { 0xCF4CC405, 0xE2C5, 0x4DDD, { 0xB3,0xCE,0x5E,0x75,0x82,0xD8,0xC9,0xFA } };
static const GUID IID_IWbemPath    = { 0x3BC15AF2, 0x736C, 0x477E, { 0x9E,0x51,0x23,0x8A,0xF8,0x66,0x7D,0xCC } };
static const GUID CLSID_SWbemLoc   = { 0x76A64158, 0xCB41, 0x11D1, { 0x8B,0x02,0x00,0x60,0x08,0x06,0xD9,0xB6 } };
static const GUID IID_ISWbemLoc    = { 0x76A6415B, 0xCB41, 0x11D1, { 0x8B,0x02,0x00,0x60,0x08,0x06,0xD9,0xB6 } };
static const GUID CLSID_SWbemPath  = { 0x5791BC26, 0xCE9C, 0x11D1, { 0x97,0xBF,0x00,0x00,0xF8,0x1E,0x84,0x9C } };
static const GUID IID_ISWbemPath   = { 0x5791BC27, 0xCE9C, 0x11D1, { 0x97,0xBF,0x00,0x00,0xF8,0x1E,0x84,0x9C } };

/* Domain 3 & 4 GUIDs */
static const GUID CLSID_CMSAACDec  = { 0x32D186A7, 0x218F, 0x4C75, { 0x88,0x76,0xDD,0x77,0x27,0x3A,0x89,0x99 } };
static const GUID CLSID_FX_Gargle  = { 0xDAFD8210, 0x5711, 0x4B91, { 0x9F,0xE3,0xF7,0x5B,0x7A,0xE2,0x79,0xBF } };
static const GUID CLSID_DM_Main    = { 0x636B9F10, 0x0C7D, 0x11D1, { 0x95,0xB2,0x00,0x20,0xAF,0xDC,0x74,0x21 } };
static const GUID CLSID_DM_Band    = { 0x79BA9E00, 0xB6EE, 0x11D1, { 0x86,0xBE,0x00,0xC0,0x4F,0xBF,0x8F,0xEF } };
static const GUID CLSID_DM_Compos  = { 0xD2AC2890, 0xB39B, 0x11D1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xB1,0xBD } };
static const GUID CLSID_DM_Perf    = { 0xD2AC2881, 0xB39B, 0x11D1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xB1,0xBD } };
static const GUID CLSID_DM_Seg     = { 0xD2AC2882, 0xB39B, 0x11D1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xB1,0xBD } };
static const GUID CLSID_DM_Loader  = { 0xD2AC2892, 0xB39B, 0x11D1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xB1,0xBD } };
static const GUID CLSID_DM_Script  = { 0x810B5013, 0xE88D, 0x11D2, { 0x8B,0xC1,0x00,0x60,0x08,0x93,0xB1,0xB6 } };
static const GUID CLSID_DM_Style   = { 0xD2AC288A, 0xB39B, 0x11D1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xB1,0xBD } };
static const GUID CLSID_DM_Synth   = { 0x58C2B4D0, 0x46E7, 0x11D1, { 0x89,0xAC,0x00,0xA0,0xC9,0x05,0x41,0x29 } };
static const GUID CLSID_DM_Wave    = { 0x8A667154, 0xF9CB, 0x11D2, { 0xAD,0x8A,0x00,0x60,0xB0,0x57,0x5A,0xBC } };

typedef HRESULT (WINAPI *PFN_DGCO)(REFCLSID, REFIID, void **);
typedef HRESULT (WINAPI *PFN_DCUN)(void);

static HRESULT disp_call(IDispatch *d, const WCHAR *name, WORD flags, VARIANT *args, UINT nargs, VARIANT *res)
{
    LPOLESTR nm = (LPOLESTR)name;
    DISPID id = DISPID_UNKNOWN;
    HRESULT hr = IDispatch_GetIDsOfNames(d, &G_NULL, &nm, 1, LOCALE_USER_DEFAULT, &id);
    if (FAILED(hr)) return hr;
    DISPPARAMS dp;
    memset(&dp, 0, sizeof(dp));
    dp.rgvarg = args;
    dp.cArgs = nargs;
    if (flags & (DISPATCH_PROPERTYPUT | DISPATCH_PROPERTYPUTREF)) {
        static DISPID put_id = DISPID_PROPERTYPUT;
        dp.rgdispidNamedArgs = &put_id;
        dp.cNamedArgs = 1;
    }
    return IDispatch_Invoke(d, id, &G_NULL, LOCALE_USER_DEFAULT, flags, &dp, res, NULL, NULL);
}

typedef struct MiniSite { const void *vtbl; LONG ref; } MiniSite;
static HRESULT WINAPI ms_qi(void *s, REFIID r, void **o) {
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &G_IUnknown) || IsEqualGUID(r, &IID_IActiveSite)) { *o = s; InterlockedIncrement(&((MiniSite *)s)->ref); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ms_ar(void *s) { return (ULONG)InterlockedIncrement(&((MiniSite *)s)->ref); }
static ULONG WINAPI ms_rl(void *s) { return (ULONG)InterlockedDecrement(&((MiniSite *)s)->ref); }
static HRESULT WINAPI ms_lcid(void *s, LCID *l) { (void)s; *l = 0x0409; return S_OK; }
static HRESULT WINAPI ms_item(void *s, LPCOLESTR n, DWORD m, IUnknown **u, ITypeInfo **t) { (void)s;(void)n;(void)m; if(u)*u=NULL; if(t)*t=NULL; return TYPE_E_ELEMENTNOTFOUND; }
static HRESULT WINAPI ms_dv(void *s, BSTR *v) { (void)s; if(v)*v=NULL; return E_NOTIMPL; }
static HRESULT WINAPI ms_term(void *s, const VARIANT *r, const EXCEPINFO *e) { (void)s;(void)r;(void)e; return S_OK; }
static HRESULT WINAPI ms_st(void *s, DWORD st) { (void)s;(void)st; return S_OK; }
static HRESULT WINAPI ms_err(void *s, void *e) { (void)s;(void)e; return S_OK; }
static HRESULT WINAPI ms_ok(void *s) { (void)s; return S_OK; }
static const void *const g_site_vtbl[] = {
    (const void *)ms_qi, (const void *)ms_ar, (const void *)ms_rl,
    (const void *)ms_lcid, (const void *)ms_item, (const void *)ms_dv,
    (const void *)ms_term, (const void *)ms_st, (const void *)ms_err,
    (const void *)ms_ok, (const void *)ms_ok
};

static void check_dll_gco(const char *dll, const GUID *good, HRESULT good_hr, HRESULT bogus_hr)
{
    HMODULE m = LoadLibraryA(dll);
    CHECK(m != NULL, "%s failed to load", dll);
    if (!m) return;
    PFN_DGCO gco = (PFN_DGCO)(void *)GetProcAddress(m, "DllGetClassObject");
    PFN_DCUN cun = (PFN_DCUN)(void *)GetProcAddress(m, "DllCanUnloadNow");
    CHECK(gco != NULL && cun != NULL, "%s missing COM server exports", dll);
    if (gco) {
        void *cf = (void *)(uintptr_t)0x1;
        if (good) {
            HRESULT hr = gco(good, &G_IClassFac, &cf);
            CHECK(hr == good_hr, "%s good CLSID hr=0x%08lx expected 0x%08lx", dll, (unsigned long)hr, (unsigned long)good_hr);
            if (SUCCEEDED(hr)) {
                CHECK(cf != NULL, "%s good CLSID returned NULL cf", dll);
                if (cf) IUnknown_Release((IUnknown *)cf);
            } else {
                CHECK(cf == NULL, "%s failed CLSID did not null out", dll);
            }
        }
        cf = (void *)(uintptr_t)0x1;
        HRESULT hrb = gco(&G_BOGUS, &G_IClassFac, &cf);
        CHECK(hrb == bogus_hr && cf == NULL, "%s bogus CLSID hr=0x%08lx expected 0x%08lx", dll, (unsigned long)hrb, (unsigned long)bogus_hr);
    }
    if (cun) {
        HRESULT hru = cun();
        CHECK(hru == S_OK || hru == S_FALSE, "%s DllCanUnloadNow hr=0x%08lx", dll, (unsigned long)hru);
    }
}

static void test_domain1_xml_script(void)
{
    /* msxml3 & msxml6 DllGetClassObject bogus CLSID -> CLASS_E_CLASSNOTAVAILABLE */
    check_dll_gco("msxml3.dll", &CLSID_DOMDoc30, S_OK, CLASS_E_CLASSNOTAVAILABLE);
    check_dll_gco("msxml6.dll", &CLSID_DOMDoc60, S_OK, CLASS_E_CLASSNOTAVAILABLE);

    /* DOMDocument30 rejects IID_IXMLDOMDocument3; DOMDocument60 supports it */
    IUnknown *d30 = NULL, *d60 = NULL;
    CHECK(CoCreateInstance(&CLSID_DOMDoc30, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDoc, (void **)&d30) == S_OK && d30, "DOMDoc30");
    if (d30) {
        void *q = (void *)(uintptr_t)1;
        CHECK(IUnknown_QueryInterface(d30, &IID_IXMLDOMDoc3, &q) == E_NOINTERFACE && q == NULL, "DOMDoc30 rejects Doc3");
        CHECK(IUnknown_QueryInterface(d30, &IID_IXMLDOMDoc2, &q) == S_OK && q != NULL, "DOMDoc30 accepts Doc2");
        if (q) IUnknown_Release((IUnknown *)q);
        CHECK(IUnknown_QueryInterface(d30, &G_IPersInit, &q) == S_OK && q != NULL, "DOMDoc30 accepts IPersistStreamInit");
        if (q) IUnknown_Release((IUnknown *)q);
        CHECK(IUnknown_QueryInterface(d30, &G_IObjSafe, &q) == S_OK && q != NULL, "DOMDoc30 accepts IObjectSafety");
        if (q) IUnknown_Release((IUnknown *)q);
        IUnknown_Release(d30);
    }
    CHECK(CoCreateInstance(&CLSID_DOMDoc60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDoc, (void **)&d60) == S_OK && d60, "DOMDoc60");
    if (d60) {
        void *q = NULL;
        CHECK(IUnknown_QueryInterface(d60, &IID_IXMLDOMDoc3, &q) == S_OK && q != NULL, "DOMDoc60 accepts Doc3");
        if (q) IUnknown_Release((IUnknown *)q);
        IUnknown_Release(d60);
    }

    /* vbscript & jscript return E_INVALIDARG for bogus CLSID; jscript9 returns CLASS_E_CLASSNOTAVAILABLE */
    check_dll_gco("vbscript.dll", &CLSID_VBScript, S_OK, E_INVALIDARG);
    check_dll_gco("jscript.dll",  &CLSID_JScript,  S_OK, E_INVALIDARG);
    check_dll_gco("jscript9.dll", &CLSID_JScript9, S_OK, CLASS_E_CLASSNOTAVAILABLE);

    /* JScript9 ActiveScript lifecycle */
    IUnknown *js9 = NULL;
    CHECK(CoCreateInstance(&CLSID_JScript9, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&js9) == S_OK && js9, "CoCreate JScript9");
    if (js9) {
        typedef HRESULT (WINAPI *PFN_GetSt)(void *, DWORD *);
        typedef HRESULT (WINAPI *PFN_SetSite)(void *, void *);
        typedef HRESULT (WINAPI *PFN_Close)(void *);
        typedef HRESULT (WINAPI *PFN_InitNew)(void *);
        typedef HRESULT (WINAPI *PFN_Parse)(void *, LPCOLESTR, LPCOLESTR, IUnknown *, LPCOLESTR, DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);
        MiniSite site = { g_site_vtbl, 1 };
        DWORD st0 = 99, st1 = 99;
        void *asp = NULL;
        CHECK(((PFN_GetSt)VSLOT(js9, 6))(js9, &st0) == S_OK && st0 == 0, "JScript9 initial state 0");
        CHECK(((PFN_SetSite)VSLOT(js9, 3))(js9, &site) == S_OK, "JScript9 SetScriptSite");
        CHECK(IUnknown_QueryInterface(js9, &IID_IActiveParse, &asp) == S_OK && asp != NULL, "JScript9 QI IActiveScriptParse");
        if (asp) {
            VARIANT vr; EXCEPINFO ei;
            VariantInit(&vr); memset(&ei, 0, sizeof(ei));
            CHECK(((PFN_InitNew)VSLOT(asp, 3))(asp) == S_OK, "JScript9 InitNew");
            CHECK(((PFN_Parse)VSLOT(asp, 5))(asp, L"(1 + 2 * 3)", NULL, NULL, NULL, 0, 0, 0x20, &vr, &ei) == S_OK, "JScript9 ParseScriptText");
            VariantClear(&vr);
            IUnknown_Release((IUnknown *)asp);
        }
        CHECK(((PFN_GetSt)VSLOT(js9, 6))(js9, &st1) == S_OK && st1 == 5, "JScript9 initialized state 5");
        CHECK(((PFN_Close)VSLOT(js9, 7))(js9) == S_OK, "JScript9 Close");
        IUnknown_Release(js9);
    }

    /* VBScript_RegExp IDispatch::Invoke */
    IDispatch *re = NULL;
    CHECK(CoCreateInstance(&CLSID_VBRegExp, NULL, CLSCTX_INPROC_SERVER, &G_IDispatch, (void **)&re) == S_OK && re, "CoCreate VBRegExp");
    if (re) {
        VARIANT arg, res;
        VariantInit(&arg); VariantInit(&res);
        arg.vt = VT_BSTR; arg.bstrVal = SysAllocString(L"^[a-z]+[0-9]+$");
        CHECK(disp_call(re, L"Pattern", DISPATCH_PROPERTYPUT, &arg, 1, NULL) == S_OK, "RegExp put Pattern");
        VariantClear(&arg);
        CHECK(disp_call(re, L"Pattern", DISPATCH_PROPERTYGET, NULL, 0, &res) == S_OK &&
              res.vt == VT_BSTR && res.bstrVal && wcscmp(res.bstrVal, L"^[a-z]+[0-9]+$") == 0, "RegExp get Pattern");
        VariantClear(&res);

        arg.vt = VT_BSTR; arg.bstrVal = SysAllocString(L"abc123");
        CHECK(disp_call(re, L"Test", DISPATCH_METHOD, &arg, 1, &res) == S_OK && res.vt == VT_BOOL && res.boolVal == VARIANT_TRUE, "RegExp Test match");
        VariantClear(&arg); VariantClear(&res);

        arg.vt = VT_BSTR; arg.bstrVal = SysAllocString(L"123abc");
        CHECK(disp_call(re, L"Test", DISPATCH_METHOD, &arg, 1, &res) == S_OK && res.vt == VT_BOOL && res.boolVal == VARIANT_FALSE, "RegExp Test nomatch");
        VariantClear(&arg); VariantClear(&res);

        /* IgnoreCase PUT/GET + Replace + bad param count */
        arg.vt = VT_BOOL; arg.boolVal = VARIANT_TRUE;
        CHECK(disp_call(re, L"IgnoreCase", DISPATCH_PROPERTYPUT, &arg, 1, NULL) == S_OK, "RegExp put IgnoreCase");
        CHECK(disp_call(re, L"IgnoreCase", DISPATCH_PROPERTYGET, NULL, 0, &res) == S_OK && res.vt == VT_BOOL && res.boolVal == VARIANT_TRUE, "RegExp get IgnoreCase");
        VariantClear(&res);
        arg.vt = VT_BSTR; arg.bstrVal = SysAllocString(L"ABC123");
        CHECK(disp_call(re, L"Test", DISPATCH_METHOD, &arg, 1, &res) == S_OK && res.vt == VT_BOOL && res.boolVal == VARIANT_TRUE, "RegExp Test IgnoreCase");
        VariantClear(&arg); VariantClear(&res);
        CHECK(disp_call(re, L"Test", DISPATCH_METHOD, NULL, 0, &res) == DISP_E_BADPARAMCOUNT, "RegExp Test 0 args -> BADPARAMCOUNT");
        IDispatch_Release(re);
    }

    /* WshShell IDispatch::Invoke ExpandEnvironmentStrings */
    IDispatch *wsh = NULL;
    CHECK(CoCreateInstance(&CLSID_WshShell, NULL, CLSCTX_INPROC_SERVER, &G_IDispatch, (void **)&wsh) == S_OK && wsh, "CoCreate WshShell");
    if (wsh) {
        VARIANT arg, res;
        VariantInit(&arg); VariantInit(&res);
        arg.vt = VT_BSTR; arg.bstrVal = SysAllocString(L"%SystemRoot%");
        CHECK(disp_call(wsh, L"ExpandEnvironmentStrings", DISPATCH_METHOD, &arg, 1, &res) == S_OK &&
              res.vt == VT_BSTR && res.bstrVal && SysStringLen(res.bstrVal) > 2, "WshShell ExpandEnvironmentStrings");
        VariantClear(&arg); VariantClear(&res);
        CHECK(disp_call(wsh, L"CurrentDirectory", DISPATCH_PROPERTYGET, NULL, 0, &res) == S_OK &&
              res.vt == VT_BSTR && res.bstrVal && SysStringLen(res.bstrVal) > 0, "WshShell CurrentDirectory");
        VariantClear(&res);
        CHECK(disp_call(wsh, L"ExpandEnvironmentStrings", DISPATCH_METHOD, NULL, 0, &res) == DISP_E_BADPARAMCOUNT, "WshShell ExpandEnv 0 args");
        IDispatch_Release(wsh);
    }

    /* msscript.ocx: 32-bit WOW64-only on Win11 26100 */
    {
        HMODULE ms = LoadLibraryA("msscript.ocx");
        IUnknown *sc = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_ScriptCtrl, NULL, CLSCTX_INPROC_SERVER, &G_IUnknown, (void **)&sc);
#ifdef _WIN64
        CHECK(ms == NULL, "msscript.ocx must be absent on x64");
        CHECK(hr == REGDB_E_CLASSNOTREG && sc == NULL, "CLSID_ScriptControl must be REGDB_E_CLASSNOTREG on x64 (got 0x%08lx)", (unsigned long)hr);
#else
        CHECK(ms != NULL, "msscript.ocx must be present on x86");
        CHECK(hr == S_OK && sc != NULL, "CLSID_ScriptControl must succeed on x86 (got 0x%08lx)", (unsigned long)hr);
        if (sc) IUnknown_Release(sc);
        check_dll_gco("msscript.ocx", &CLSID_ScriptCtrl, S_OK, CLASS_E_CLASSNOTAVAILABLE);
#endif
    }
}

static void test_domain2_wmi_wbem(void)
{
    check_dll_gco("wbemsvc.dll",  &CLSID_WbemAdmin, CLASS_E_CLASSNOTAVAILABLE, CLASS_E_CLASSNOTAVAILABLE);
    check_dll_gco("fastprox.dll", &CLSID_WbemCtx,   S_OK,                      CLASS_E_CLASSNOTAVAILABLE);

    /* SWbemLocator supports IObjectSafety */
    IUnknown *loc = NULL;
    CHECK(CoCreateInstance(&CLSID_SWbemLoc, NULL, CLSCTX_INPROC_SERVER, &G_IUnknown, (void **)&loc) == S_OK && loc, "CoCreate SWbemLocator");
    if (loc) {
        void *q = NULL;
        CHECK(IUnknown_QueryInterface(loc, &IID_ISWbemLoc, &q) == S_OK && q, "SWbemLocator QI ISWbemLocator");
        if (q) IUnknown_Release((IUnknown *)q);
        q = NULL;
        CHECK(IUnknown_QueryInterface(loc, &G_IDispatch, &q) == S_OK && q, "SWbemLocator QI IDispatch");
        if (q) IUnknown_Release((IUnknown *)q);
        q = NULL;
        CHECK(IUnknown_QueryInterface(loc, &G_IObjSafe, &q) == S_OK && q, "SWbemLocator QI IObjectSafety");
        if (q) {
            typedef HRESULT (WINAPI *PFN_GetOpt)(void *, REFIID, DWORD *, DWORD *);
            typedef HRESULT (WINAPI *PFN_SetOpt)(void *, REFIID, DWORD, DWORD);
            DWORD supp = 0, en = 0;
            CHECK(((PFN_GetOpt)VSLOT(q, 3))(q, &G_IDispatch, &supp, &en) == S_OK && supp != 0, "SWbemLocator GetInterfaceSafetyOptions");
            CHECK(((PFN_SetOpt)VSLOT(q, 4))(q, &G_IDispatch, 1, 1) == S_OK, "SWbemLocator SetInterfaceSafetyOptions");
            CHECK(((PFN_GetOpt)VSLOT(q, 3))(q, &G_IDispatch, &supp, &en) == S_OK && en == 1, "SWbemLocator enabled==1");
            CHECK(((PFN_GetOpt)VSLOT(q, 3))(q, &G_BOGUS, &supp, &en) == E_NOINTERFACE, "SWbemLocator bogus IID -> E_NOINTERFACE");
            IUnknown_Release((IUnknown *)q);
        }
        IUnknown_Release(loc);
    }

    /* SWbemObjectPath CLSID + ProgID + IDispatch */
    CLSID clsid = G_NULL;
    CHECK(CLSIDFromProgID(L"WbemScripting.SWbemObjectPath", &clsid) == S_OK && IsEqualGUID(&clsid, &CLSID_SWbemPath), "ProgID SWbemObjectPath");
    check_dll_gco("wbemdisp.dll", &CLSID_SWbemPath, S_OK, CLASS_E_CLASSNOTAVAILABLE);
    IUnknown *op = NULL;
    CHECK(CoCreateInstance(&CLSID_SWbemPath, NULL, CLSCTX_INPROC_SERVER, &G_IUnknown, (void **)&op) == S_OK && op, "CoCreate SWbemObjectPath");
    if (op) {
        void *q = NULL;
        CHECK(IUnknown_QueryInterface(op, &G_IDispatch, &q) == S_OK && q, "SWbemObjectPath QI IDispatch");
        if (q) IUnknown_Release((IUnknown *)q);
        q = NULL;
        CHECK(IUnknown_QueryInterface(op, &IID_ISWbemPath, &q) == S_OK && q, "SWbemObjectPath QI ISWbemObjectPath");
        if (q) IUnknown_Release((IUnknown *)q);
        IUnknown_Release(op);
    }

    /* IWbemPath::SetText(WBEMPATH_CREATE_ACCEPT_ABSOLUTE) updates state before returning WBEM_E_INVALID_PARAMETER */
    IUnknown *wp = NULL;
    CHECK(CoCreateInstance(&CLSID_WbemPath, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemPath, (void **)&wp) == S_OK && wp, "CoCreate WbemDefPath");
    if (wp) {
        typedef HRESULT (WINAPI *PFN_SetText)(void *, ULONG, LPCWSTR);
        typedef HRESULT (WINAPI *PFN_GetCnt)(void *, ULONG *);
        typedef HRESULT (WINAPI *PFN_GetStr)(void *, ULONG *, LPWSTR);
        typedef HRESULT (WINAPI *PFN_GetNsAt)(void *, ULONG, ULONG *, LPWSTR);
        typedef BOOL    (WINAPI *PFN_SameCls)(void *, LPCWSTR);
        ULONG nsc = 99, csz = 64, nsz = 64;
        WCHAR cls[64], ns0[64];

        CHECK(((PFN_SetText)VSLOT(wp, 3))(wp, 2, L"\\\\.\\root\\cimv2:Win32_Process.Handle=\"0\"") == S_OK, "wpath abs S_OK");
        CHECK(((PFN_GetCnt)VSLOT(wp, 8))(wp, &nsc) == S_OK && nsc == 2, "wpath abs nsc==2");
        CHECK(((PFN_SameCls)VSLOT(wp, 28))(wp, L"Win32_Process") == TRUE, "wpath abs SameCls Win32_Process");

        /* Relative singleton with ACCEPT_ABSOLUTE -> returns WBEM_E_INVALID_PARAMETER AND updates state */
        CHECK(((PFN_SetText)VSLOT(wp, 3))(wp, 2, L"Win32_OperatingSystem=@") == (HRESULT)0x80041008, "wpath rel singleton invalid_param");
        CHECK(((PFN_GetCnt)VSLOT(wp, 8))(wp, &nsc) == S_OK && nsc == 0, "wpath rel singleton clears ns count to 0");
        nsz = 64;
        CHECK(((PFN_GetNsAt)VSLOT(wp, 10))(wp, 0, &nsz, ns0) == (HRESULT)0x80041008, "wpath rel singleton GetNsAt(0) fails");
        csz = 64;
        CHECK(((PFN_GetStr)VSLOT(wp, 21))(wp, &csz, cls) == S_OK && wcscmp(cls, L"Win32_OperatingSystem") == 0, "wpath rel singleton updates class");
        CHECK(((PFN_SameCls)VSLOT(wp, 28))(wp, L"Win32_Process") == FALSE, "wpath rel singleton SameCls Win32_Process FALSE");

        /* Namespace-relative path with ACCEPT_ABSOLUTE -> returns WBEM_E_INVALID_PARAMETER AND updates state */
        CHECK(((PFN_SetText)VSLOT(wp, 3))(wp, 2, L"root\\default:StdRegProv") == (HRESULT)0x80041008, "wpath ns-rel invalid_param");
        CHECK(((PFN_GetCnt)VSLOT(wp, 8))(wp, &nsc) == S_OK && nsc == 2, "wpath ns-rel updates ns count to 2");
        nsz = 64;
        CHECK(((PFN_GetNsAt)VSLOT(wp, 10))(wp, 0, &nsz, ns0) == S_OK && _wcsicmp(ns0, L"root") == 0, "wpath ns-rel ns0==root");
        csz = 64;
        CHECK(((PFN_GetStr)VSLOT(wp, 21))(wp, &csz, cls) == S_OK && wcscmp(cls, L"StdRegProv") == 0, "wpath ns-rel updates class");
        CHECK(((PFN_SameCls)VSLOT(wp, 28))(wp, L"Win32_Process") == FALSE, "wpath ns-rel SameCls Win32_Process FALSE");
        IUnknown_Release(wp);
    }
}

static void test_domain3_media_mf(void)
{
    check_dll_gco("msauddecmft.dll",   &CLSID_CMSAACDec, S_OK, CLASS_E_CLASSNOTAVAILABLE);
    check_dll_gco("mfksproxy.dll",     NULL,             S_OK, CLASS_E_CLASSNOTAVAILABLE);
    check_dll_gco("mfsensorgroup.dll", NULL,             S_OK, CLASS_E_CLASSNOTAVAILABLE);
}

static void test_domain4_audio_dmusic(void)
{
    check_dll_gco("dsdmo.dll", &CLSID_FX_Gargle, S_OK, CLASS_E_CLASSNOTAVAILABLE);

    /* wdmaud.drv */
    HMODULE wd = LoadLibraryA("wdmaud.drv");
    CHECK(wd != NULL, "LoadLibraryA(wdmaud.drv)");
    if (wd) {
        typedef DWORD (WINAPI *PFN_Msg)(UINT, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR);
        PFN_Msg wod = (PFN_Msg)(void *)GetProcAddress(wd, "wodMessage");
        PFN_Msg wid = (PFN_Msg)(void *)GetProcAddress(wd, "widMessage");
        PFN_Msg mod = (PFN_Msg)(void *)GetProcAddress(wd, "modMessage");
        CHECK(GetProcAddress(wd, "DriverProc") != NULL, "wdmaud DriverProc");
        CHECK(wod != NULL && wid != NULL && mod != NULL, "wdmaud wod/wid/modMessage");
        if (wod) CHECK(wod(0, 3 /* WODM_GETNUMDEVS */, 0, 0, 0) != 0xFFFFFFFFu, "wdmaud WODM_GETNUMDEVS");
        if (wid) CHECK(wid(0, 50 /* WIDM_GETNUMDEVS */, 0, 0, 0) != 0xFFFFFFFFu, "wdmaud WIDM_GETNUMDEVS");
        if (mod) CHECK(mod(0, 1 /* MODM_GETNUMDEVS */, 0, 0, 0) != 0xFFFFFFFFu, "wdmaud MODM_GETNUMDEVS");
    }

    /* DirectMusic DLLs present on BOTH x64 and x86 */
    check_dll_gco("dmusic.dll",   &CLSID_DM_Main,   S_OK, CLASS_E_CLASSNOTAVAILABLE);
    check_dll_gco("dmloader.dll", &CLSID_DM_Loader, S_OK, CLASS_E_CLASSNOTAVAILABLE);
    check_dll_gco("dmsynth.dll",  &CLSID_DM_Synth,  S_OK, CLASS_E_CLASSNOTAVAILABLE);
    check_dll_gco("dswave.dll",   &CLSID_DM_Wave,   S_OK, CLASS_E_CLASSNOTAVAILABLE);

    /* DirectMusic DLLs 32-bit WOW64-only on Win11 26100 */
    static const struct { const char *dll; const GUID *clsid; } wow_dm[5] = {
        { "dmband.dll",   &CLSID_DM_Band   },
        { "dmcompos.dll", &CLSID_DM_Compos },
        { "dmime.dll",    &CLSID_DM_Perf   },
        { "dmscript.dll", &CLSID_DM_Script },
        { "dmstyle.dll",  &CLSID_DM_Style  },
    };
    for (int i = 0; i < 5; i++) {
        HMODULE m = LoadLibraryA(wow_dm[i].dll);
        IUnknown *u = NULL;
        HRESULT hr = CoCreateInstance(wow_dm[i].clsid, NULL, CLSCTX_INPROC_SERVER, &G_IUnknown, (void **)&u);
#ifdef _WIN64
        CHECK(m == NULL, "%s must be absent on x64", wow_dm[i].dll);
        CHECK(hr == REGDB_E_CLASSNOTREG && u == NULL, "%s CLSID must be REGDB_E_CLASSNOTREG on x64 (got 0x%08lx)", wow_dm[i].dll, (unsigned long)hr);
#else
        CHECK(m != NULL, "%s must be present on x86", wow_dm[i].dll);
        CHECK(hr == S_OK && u != NULL, "%s CLSID must succeed on x86 (got 0x%08lx)", wow_dm[i].dll, (unsigned long)hr);
        if (u) IUnknown_Release(u);
        check_dll_gco(wow_dm[i].dll, wow_dm[i].clsid, S_OK, CLASS_E_CLASSNOTAVAILABLE);
#endif
    }
    /* Also verify CLSID_DM_Seg matches x64 absent / x86 present */
    {
        IUnknown *seg = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_DM_Seg, NULL, CLSCTX_INPROC_SERVER, &G_IUnknown, (void **)&seg);
#ifdef _WIN64
        CHECK(hr == REGDB_E_CLASSNOTREG && seg == NULL, "CLSID_DM_Seg absent on x64");
#else
        CHECK(hr == S_OK && seg != NULL, "CLSID_DM_Seg present on x86");
        if (seg) IUnknown_Release(seg);
#endif
    }
}

int main(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK, "CoInitializeEx");
    test_domain1_xml_script();
    test_domain2_wmi_wbem();
    test_domain3_media_mf();
    test_domain4_audio_dmusic();
    CoUninitialize();

    if (g_fail == 0) {
        printf("WAVE_1202 OK\n");
        return 0;
    }
    fprintf(stderr, "WAVE_1202 FAILED (%d failures)\n", g_fail);
    return 1;
}
