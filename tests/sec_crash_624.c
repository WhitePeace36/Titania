/*
 * Wave 624 regression tests:
 *  1. jscript:caller   (IID_IVariantChangeType, IDispatchEx host calls, ScriptCallerSP, ChangeType)
 *  2. jscript:jscript  (SetScriptSite after Close -> SCRIPTSTATE_INITIALIZED -> CONNECTED -> GetScriptDispatch)
 *  3. jscript:run & vbscript:run (ParseScriptText with SCRIPTTEXT_ISEXPRESSION and NULL pvarResult)
 *  4. vbscript:vbscript (AddNamedItem pre-site E_UNEXPECTED, GLOBALMEMBERS GetItemInfo, GetScriptDispatch parity)
 *  5. scrrun:filesystem (CoCreateInstance loads scrrun.dll -> GetModuleHandleA + DoOpenPipeStream)
 *  6. dxdiagn:container (GetChildContainer(L"") E_INVALIDARG on root, S_OK + distinct instance on child)
 *  7. dmime:dmime      (QI IID_IDirectMusicPerformance2, track IID_IDirectMusicObject/Track8 parity)
 *  8. devenum:devenum  (IFilterMapper::RegisterFilter + ParseDisplayName @device:cm: -> PropertyBag FriendlyName/CLSID)
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <dispex.h>
#include <activscp.h>
#include <servprov.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- GUIDs ---- */
static const GUID T_GUID_NULL       = { 0, 0, 0, { 0,0,0,0,0,0,0,0 } };
static const GUID T_CLSID_JScript   = { 0xf414c260, 0x6ac0, 0x11cf, { 0xb6,0xd1,0x00,0xaa,0x00,0xbb,0xbb,0x58 } };
static const GUID T_CLSID_VBScript  = { 0xb54f3741, 0x5b07, 0x11cf, { 0xa4,0xb0,0x00,0xaa,0x00,0x4a,0x55,0xe8 } };
static const GUID T_CLSID_FileSystemObject = { 0x0d43fe01, 0xf093, 0x11cf, { 0x89,0x40,0x00,0xa0,0xc9,0x05,0x42,0x28 } };
static const GUID T_CLSID_DxDiagProvider   = { 0xa65b8071, 0x3bfe, 0x4213, { 0x9a,0x5b,0x49,0x1d,0xa4,0x46,0x1c,0xa7 } };
static const GUID T_IID_IDxDiagProvider    = { 0x9c6b4cb0, 0x23f8, 0x49cc, { 0xa3,0xed,0x45,0xa5,0x50,0x00,0xa6,0xd2 } };
static const GUID T_CLSID_DirectMusicPerformance = { 0xd2ac2881, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };
static const GUID T_IID_IDirectMusicPerformance  = { 0x07d43d03, 0x6523, 0x11d2, { 0x87,0x1d,0x00,0x60,0x08,0x93,0xb1,0xbd } };
static const GUID T_IID_IDirectMusicPerformance2 = { 0x6fc2cae0, 0xbc78, 0x11d2, { 0xaf,0xa6,0x00,0xaa,0x00,0x24,0xd8,0xb6 } };
static const GUID T_IID_IDirectMusicPerformance8 = { 0x679c4137, 0xc62e, 0x4147, { 0xb2,0xb4,0x9d,0x56,0x9a,0xcb,0x25,0x4c } };
static const GUID T_CLSID_DirectMusicWaveTrack   = { 0xeed36461, 0x9ea5, 0x11d3, { 0x9b,0xd1,0x00,0x80,0xc7,0x15,0x0a,0x74 } };
static const GUID T_CLSID_DirectMusicMarkerTrack = { 0x55a8fd00, 0x4288, 0x11d3, { 0x9b,0xd1,0x8a,0x0d,0x61,0xc8,0x88,0x35 } };
static const GUID T_CLSID_DirectMusicTimeSigTrack= { 0xd2ac2888, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };
static const GUID T_IID_IDirectMusicTrack        = { 0xf96029a1, 0x4282, 0x11d2, { 0x87,0x17,0x00,0x60,0x08,0x93,0xb1,0xbd } };
static const GUID T_IID_IDirectMusicTrack8       = { 0x0e674304, 0x3b05, 0x11d3, { 0x9b,0xd1,0xf9,0xe7,0xf0,0xa0,0x15,0x36 } };
static const GUID T_IID_IDirectMusicObject       = { 0xd2ac28b5, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };
static const GUID T_CLSID_CDeviceMoniker         = { 0x4315d437, 0x5b8c, 0x11d0, { 0xbd,0x3b,0x00,0xa0,0xc9,0x11,0xce,0x86 } };
static const GUID T_CLSID_FilterMapper2          = { 0xcda42200, 0xbd88, 0x11d0, { 0xbd,0x4e,0x00,0xa0,0xc9,0x11,0xce,0x86 } };
static const GUID T_IID_IFilterMapper            = { 0x56a868a3, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID T_CLSID_LegacyAmFilterCategory = { 0x083863f1, 0x70de, 0x11d0, { 0xbd,0x40,0x00,0xa0,0xc9,0x11,0xce,0x86 } };
static const GUID T_CLSID_TestFilter624          = { 0x62400001, 0x1234, 0x5678, { 0xab,0xcd,0x01,0x02,0x03,0x04,0x05,0x06 } };

/* =========================================================================
 * 1-4. ActiveScript (jscript & vbscript) tests
 * ========================================================================= */

static IVariantChangeType *g_script_vct = NULL;
static IDispatch *g_stored_obj = NULL;
static int g_got_argconv = 0, g_got_callerjs = 0, g_got_caller = 0, g_got_getitem_global = 0;
static int g_enter_cnt = 0, g_leave_cnt = 0;
static LONG g_host_refs = 1;

static HRESULT WINAPI host_qi(IDispatchEx *iface, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch) || IsEqualIID(riid, &IID_IDispatchEx)) {
        *ppv = iface;
        IDispatchEx_AddRef(iface);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI host_addref(IDispatchEx *iface) { (void)iface; return (ULONG)InterlockedIncrement(&g_host_refs); }
static ULONG WINAPI host_release(IDispatchEx *iface) { (void)iface; return (ULONG)InterlockedDecrement(&g_host_refs); }
static HRESULT WINAPI host_gtic(IDispatchEx *iface, UINT *n) { (void)iface; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI host_gti(IDispatchEx *iface, UINT i, LCID l, ITypeInfo **t) { (void)iface; (void)i; (void)l; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI host_gion(IDispatchEx *iface, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id)
{
    (void)iface; (void)r; (void)n; (void)c; (void)l; (void)id;
    CHECK(0, "unexpected IDispatch::GetIDsOfNames on IDispatchEx host object");
    return E_NOTIMPL;
}
static HRESULT WINAPI host_inv(IDispatchEx *iface, DISPID id, REFIID r, LCID l, WORD w, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)iface; (void)id; (void)r; (void)l; (void)w; (void)dp; (void)res; (void)ei; (void)ae;
    CHECK(0, "unexpected IDispatch::Invoke on IDispatchEx host object");
    return E_NOTIMPL;
}
static HRESULT WINAPI host_gdispid(IDispatchEx *iface, BSTR name, DWORD grfdex, DISPID *pid)
{
    (void)iface; (void)grfdex;
    if (!lstrcmpW(name, L"testArgConv")) { *pid = 1; return S_OK; }
    if (!lstrcmpW(name, L"testGetCallerJS")) { *pid = 2; return S_OK; }
    if (!lstrcmpW(name, L"testGetCaller")) { *pid = 3; return S_OK; }
    if (!lstrcmpW(name, L"reportSuccess")) { *pid = 4; return S_OK; }
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI host_invex(IDispatchEx *iface, DISPID id, LCID lcid, WORD wFlags, DISPPARAMS *pdp,
                                 VARIANT *pvarRes, EXCEPINFO *pei, IServiceProvider *pspCaller)
{
    (void)iface; (void)lcid; (void)wFlags; (void)pei;
    if (id == 1) {
        g_got_argconv++;
        CHECK(pvarRes == NULL, "testArgConv expected NULL pvarRes");
        CHECK(pspCaller != NULL, "testArgConv expected non-NULL pspCaller");
        CHECK(pdp && pdp->cArgs == 1 && V_VT(&pdp->rgvarg[0]) == VT_DISPATCH && V_DISPATCH(&pdp->rgvarg[0]), "testArgConv arg");
        if (pdp && pdp->cArgs == 1 && V_VT(&pdp->rgvarg[0]) == VT_DISPATCH) {
            g_stored_obj = V_DISPATCH(&pdp->rgvarg[0]);
            IDispatch_AddRef(g_stored_obj);
        }
        if (pspCaller) {
            IVariantChangeType *vct = NULL;
            HRESULT hr = IServiceProvider_QueryService(pspCaller, &SID_VariantConversion, &IID_IVariantChangeType, (void **)&vct);
            CHECK(hr == S_OK && vct == g_script_vct, "QueryService(SID_VariantConversion) hr=0x%08lx eq=%d", (unsigned long)hr, vct == g_script_vct);
            if (vct) IVariantChangeType_Release(vct);
            IUnknown *unk = (IUnknown *)(ULONG_PTR)0xdeadbeef;
            hr = IServiceProvider_QueryService(pspCaller, &IID_IActiveScriptSite, &T_GUID_NULL, (void **)&unk);
            CHECK(hr == E_NOINTERFACE && unk == NULL, "QueryService(IActiveScriptSite->NULL) hr=0x%08lx", (unsigned long)hr);
        }
        return S_OK;
    }
    if (id == 2) {
        g_got_callerjs++;
        CHECK(pvarRes == NULL, "testGetCallerJS expected NULL pvarRes");
        CHECK(pspCaller != NULL, "testGetCallerJS expected non-NULL pspCaller");
        if (pspCaller) {
            IServiceProvider *caller = (IServiceProvider *)(ULONG_PTR)0xdeadbeef;
            HRESULT hr = IServiceProvider_QueryService(pspCaller, &SID_GetCaller, &IID_IServiceProvider, (void **)&caller);
            CHECK(hr == E_NOINTERFACE && caller == NULL, "testGetCallerJS SID_GetCaller hr=0x%08lx", (unsigned long)hr);
        }
        return S_OK;
    }
    if (id == 3) {
        g_got_caller++;
        if (pspCaller) {
            IServiceProvider *caller = (IServiceProvider *)(ULONG_PTR)0xdeadbeef;
            HRESULT hr = IServiceProvider_QueryService(pspCaller, &SID_GetCaller, &IID_IServiceProvider, (void **)&caller);
            CHECK(hr == S_OK && caller == NULL, "testGetCaller(NULL ext) hr=0x%08lx caller=%p", (unsigned long)hr, caller);
        }
        return S_OK;
    }
    if (id == 4) return S_OK;
    return DISP_E_MEMBERNOTFOUND;
}
static HRESULT WINAPI host_deln(IDispatchEx *i, BSTR n, DWORD f) { (void)i; (void)n; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI host_deli(IDispatchEx *i, DISPID d) { (void)i; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI host_gmp(IDispatchEx *i, DISPID d, DWORD f, DWORD *p) { (void)i; (void)d; (void)f; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI host_gmn(IDispatchEx *i, DISPID d, BSTR *n) { (void)i; (void)d; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI host_gnd(IDispatchEx *i, DWORD f, DISPID d, DISPID *p) { (void)i; (void)f; (void)d; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI host_gnsp(IDispatchEx *i, IUnknown **u) { (void)i; (void)u; return E_NOTIMPL; }

static IDispatchExVtbl g_host_vtbl = {
    host_qi, host_addref, host_release, host_gtic, host_gti, host_gion, host_inv,
    host_gdispid, host_invex, host_deln, host_deli, host_gmp, host_gmn, host_gnd, host_gnsp
};
static IDispatchEx g_host_obj = { &g_host_vtbl };

static HRESULT WINAPI site_qi(IActiveScriptSite *i, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IActiveScriptSite)) { *p = i; return S_OK; }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI site_ar(IActiveScriptSite *i) { (void)i; return 2; }
static ULONG WINAPI site_rel(IActiveScriptSite *i) { (void)i; return 1; }
static HRESULT WINAPI site_lcid(IActiveScriptSite *i, LCID *l) { (void)i; *l = 0x409; return S_OK; }
static HRESULT WINAPI site_gii(IActiveScriptSite *i, LPCOLESTR name, DWORD mask, IUnknown **unk, ITypeInfo **ti)
{
    (void)i; (void)mask; (void)ti;
    if (name && (!lstrcmpW(name, L"test") || !lstrcmpW(name, L"globalItem") || !lstrcmpW(name, L"globalCodeItem"))) {
        g_got_getitem_global++;
        *unk = (IUnknown *)&g_host_obj;
        IDispatchEx_AddRef(&g_host_obj);
        return S_OK;
    }
    return TYPE_E_ELEMENTNOTFOUND;
}
static HRESULT WINAPI site_dvs(IActiveScriptSite *i, BSTR *v) { (void)i; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI site_term(IActiveScriptSite *i, const VARIANT *r, const EXCEPINFO *e) { (void)i; (void)r; (void)e; return S_OK; }
static HRESULT WINAPI site_sc(IActiveScriptSite *i, SCRIPTSTATE s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI site_err(IActiveScriptSite *i, IActiveScriptError *e) { (void)i; (void)e; return S_OK; }
static HRESULT WINAPI site_enter(IActiveScriptSite *i) { (void)i; g_enter_cnt++; return S_OK; }
static HRESULT WINAPI site_leave(IActiveScriptSite *i) { (void)i; g_leave_cnt++; return S_OK; }
static IActiveScriptSiteVtbl g_site_vtbl = {
    site_qi, site_ar, site_rel, site_lcid, site_gii, site_dvs, site_term, site_sc, site_err, site_enter, site_leave
};
static IActiveScriptSite g_site = { &g_site_vtbl };

static void test_jscript_and_vbscript(void)
{
    /* 1. jscript:caller + IVariantChangeType + IDispatchEx host + ScriptCallerSP */
    IActiveScript *as = NULL;
    IActiveScriptParse *asp = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_JScript, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&as);
    CHECK(hr == S_OK && as, "CoCreateInstance(JScript) hr=0x%08lx", (unsigned long)hr);
    if (as) {
        CHECK(IActiveScript_QueryInterface(as, &IID_IActiveScriptParse, (void **)&asp) == S_OK && asp, "QI IActiveScriptParse");
        CHECK(asp->lpVtbl->QueryInterface(asp, &IID_IVariantChangeType, (void **)&g_script_vct) == S_OK && g_script_vct,
              "QI IID_IVariantChangeType failed");
        CHECK(asp->lpVtbl->InitNew(asp) == S_OK, "InitNew");
        CHECK(IActiveScript_SetScriptSite(as, &g_site) == S_OK, "SetScriptSite");
        CHECK(IActiveScript_AddNamedItem(as, L"test", SCRIPTITEM_ISVISIBLE | SCRIPTITEM_GLOBALMEMBERS) == S_OK, "AddNamedItem(test)");
        CHECK(IActiveScript_SetScriptState(as, SCRIPTSTATE_STARTED) == S_OK, "SetScriptState(STARTED)");

        g_enter_cnt = g_leave_cnt = g_got_argconv = g_got_callerjs = g_got_caller = 0;
        hr = asp->lpVtbl->ParseScriptText(asp,
            L"var obj = { toString: function() { return 'strval'; }, valueOf: function() { return 10; } };"
            L"testArgConv(obj);"
            L"function testGetCallerFunc() { testGetCaller(); };"
            L"testGetCallerJS(42);",
            NULL, NULL, NULL, 0, 0, 0, NULL, NULL);
        CHECK(hr == S_OK, "ParseScriptText caller hr=0x%08lx", (unsigned long)hr);
        CHECK(g_got_argconv == 1 && g_got_callerjs == 1, "host callbacks argconv=%d callerjs=%d", g_got_argconv, g_got_callerjs);
        CHECK(g_enter_cnt >= 1 && g_enter_cnt == g_leave_cnt, "enter=%d leave=%d", g_enter_cnt, g_leave_cnt);
        CHECK(g_stored_obj != NULL, "stored_obj is NULL");

        if (g_script_vct && g_stored_obj) {
            VARIANT src, dst;
            VariantInit(&src); VariantInit(&dst);
            V_VT(&src) = VT_DISPATCH; V_DISPATCH(&src) = g_stored_obj;
            hr = IVariantChangeType_ChangeType(g_script_vct, &dst, &src, 0, VT_BSTR);
            CHECK(hr == S_OK && V_VT(&dst) == VT_BSTR && !lstrcmpW(V_BSTR(&dst), L"strval"), "ChangeType(obj->BSTR) hr=0x%08lx", (unsigned long)hr);
            VariantClear(&dst);
            hr = IVariantChangeType_ChangeType(g_script_vct, &dst, &src, 0, VT_I4);
            CHECK(hr == S_OK && V_VT(&dst) == VT_I4 && V_I4(&dst) == 10, "ChangeType(obj->I4) hr=0x%08lx val=%ld", (unsigned long)hr, (long)V_I4(&dst));
            VariantClear(&dst);

            /* Win11 26100 jscript9legacy (windows-26100-x86_64.tsv jscript:caller 241/242): pvarDst is [out] */
            V_VT(&src) = VT_BOOL; V_BOOL(&src) = VARIANT_FALSE;
            V_VT(&dst) = 0xdead;
            hr = IVariantChangeType_ChangeType(g_script_vct, &dst, &src, 0, VT_I4);
            CHECK(hr == S_OK && V_VT(&dst) == VT_I4 && V_I4(&dst) == 0, "ChangeType(0xdead) hr=0x%08lx vt=0x%x", (unsigned long)hr, V_VT(&dst));

            /* Win11 26100 jscript9legacy (jscript:caller 250): in-place same-type BSTR is a no-op */
            BSTR orig = SysAllocString(L"test");
            V_VT(&src) = VT_BSTR; V_BSTR(&src) = orig;
            hr = IVariantChangeType_ChangeType(g_script_vct, &src, &src, 0, VT_BSTR);
            CHECK(hr == S_OK && V_VT(&src) == VT_BSTR && V_BSTR(&src) == orig && !lstrcmpW(V_BSTR(&src), L"test"), "in-place BSTR");
            VariantClear(&src);
        }
        if (g_stored_obj) { IDispatch_Release(g_stored_obj); g_stored_obj = NULL; }

        /* 3a. jscript:run SCRIPTTEXT_ISEXPRESSION with pvarResult == NULL (no NULL write fault) */
        hr = asp->lpVtbl->ParseScriptText(asp, L"reportSuccess(); true", NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, NULL, NULL);
        CHECK(hr == S_OK, "JS ISEXPRESSION NULL out hr=0x%08lx", (unsigned long)hr);

        /* 2. jscript:jscript Close -> SetScriptSite -> CONNECTED -> GetScriptDispatch */
        CHECK(asp->lpVtbl->ParseScriptText(asp, L"y = 2;\n", NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISPERSISTENT, NULL, NULL) == S_OK, "parse y=2");
        CHECK(IActiveScript_Close(as) == S_OK, "Close");
        SCRIPTSTATE ss = SCRIPTSTATE_UNINITIALIZED;
        CHECK(IActiveScript_GetScriptState(as, &ss) == S_OK && ss == SCRIPTSTATE_CLOSED, "state after Close=%d", (int)ss);
        CHECK(IActiveScript_SetScriptSite(as, &g_site) == S_OK, "SetScriptSite after Close");
        CHECK(IActiveScript_GetScriptState(as, &ss) == S_OK && ss == SCRIPTSTATE_INITIALIZED, "state after reopen=%d", (int)ss);
        CHECK(IActiveScript_SetScriptState(as, SCRIPTSTATE_CONNECTED) == S_OK, "SetScriptState(CONNECTED) after reopen");
        IDispatch *disp = NULL;
        CHECK(IActiveScript_GetScriptDispatch(as, NULL, &disp) == S_OK && disp != NULL, "GetScriptDispatch after reopen");
        if (disp) {
            IDispatchEx *dex = NULL;
            if (IDispatch_QueryInterface(disp, &IID_IDispatchEx, (void **)&dex) == S_OK && dex) {
                BSTR by = SysAllocString(L"y");
                DISPID id = 0;
                CHECK(IDispatchEx_GetDispID(dex, by, 0, &id) == DISP_E_UNKNOWNNAME, "y should be cleared after Close");
                SysFreeString(by);
                IDispatchEx_Release(dex);
            }
            IDispatch_Release(disp);
        }

        if (g_script_vct) {
            /* H3: BSTR -> BSTR ChangeType preserves embedded NULs (both in-place no-op and out-of-place copy) */
            const WCHAR emb[3] = { L'a', 0, L'b' };
            VARIANT v, vout;
            VariantInit(&v); VariantInit(&vout);
            V_VT(&v) = VT_BSTR;
            V_BSTR(&v) = SysAllocStringLen(emb, 3);
            BSTR orig = V_BSTR(&v);
            hr = IVariantChangeType_ChangeType(g_script_vct, &v, &v, 0, VT_BSTR);
            CHECK(hr == S_OK && V_VT(&v) == VT_BSTR && V_BSTR(&v) == orig &&
                  SysStringLen(V_BSTR(&v)) == 3 && memcmp(V_BSTR(&v), emb, sizeof(emb)) == 0,
                  "VCT in-place BSTR embedded NUL preserved hr=0x%08lx len=%u", (unsigned long)hr,
                  V_BSTR(&v) ? (unsigned)SysStringLen(V_BSTR(&v)) : 0u);
            hr = IVariantChangeType_ChangeType(g_script_vct, &vout, &v, 0, VT_BSTR);
            CHECK(hr == S_OK && V_VT(&vout) == VT_BSTR && V_BSTR(&vout) && V_BSTR(&vout) != orig &&
                  SysStringLen(V_BSTR(&vout)) == 3 && memcmp(V_BSTR(&vout), emb, sizeof(emb)) == 0,
                  "VCT out-of-place BSTR embedded NUL preserved hr=0x%08lx len=%u", (unsigned long)hr,
                  V_BSTR(&vout) ? (unsigned)SysStringLen(V_BSTR(&vout)) : 0u);
            VariantClear(&vout);
            VariantClear(&v);
            IVariantChangeType_Release(g_script_vct);
            g_script_vct = NULL;
        }
        asp->lpVtbl->Release(asp);
        IActiveScript_Close(as);
        IActiveScript_Release(as);
    }

    /* 3b & 4. vbscript:run (NULL out) + vbscript:vbscript (AddNamedItem & GetScriptDispatch) */
    as = NULL; asp = NULL;
    hr = CoCreateInstance(&T_CLSID_VBScript, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&as);
    CHECK(hr == S_OK && as, "CoCreateInstance(VBScript) hr=0x%08lx", (unsigned long)hr);
    if (as) {
        CHECK(IActiveScript_QueryInterface(as, &IID_IActiveScriptParse, (void **)&asp) == S_OK && asp, "VBS QI Parse");
        /* Pre-site AddNamedItem -> E_UNEXPECTED */
        CHECK(IActiveScript_AddNamedItem(as, L"codeOnlyItem", SCRIPTITEM_CODEONLY) == E_UNEXPECTED, "VBS pre-site AddNamedItem");

        CHECK(IActiveScript_SetScriptSite(as, &g_site) == S_OK, "VBS SetScriptSite");
        g_got_getitem_global = 0;
        CHECK(IActiveScript_AddNamedItem(as, L"globalItem", SCRIPTITEM_GLOBALMEMBERS) == S_OK, "VBS AddNamedItem(globalItem)");
        CHECK(g_got_getitem_global == 1, "VBS GLOBALMEMBERS GetItemInfo=%d", g_got_getitem_global);
        CHECK(IActiveScript_AddNamedItem(as, L"codeOnlyItem", SCRIPTITEM_CODEONLY) == S_OK, "VBS AddNamedItem(codeOnlyItem)");
        CHECK(IActiveScript_AddNamedItem(as, L"globalCodeItem", SCRIPTITEM_GLOBALMEMBERS | SCRIPTITEM_CODEONLY) == S_OK, "VBS AddNamedItem(globalCodeItem)");

        IDispatch *d0 = NULL, *d1 = NULL, *d2 = NULL, *d3 = NULL, *d4 = NULL;
        CHECK(IActiveScript_GetScriptDispatch(as, L"noContext", &d0) == E_INVALIDARG && !d0, "VBS GetScriptDispatch(noContext)");
        CHECK(IActiveScript_GetScriptDispatch(as, NULL, &d0) == S_OK && d0, "VBS GetScriptDispatch(NULL)");
        CHECK(IActiveScript_GetScriptDispatch(as, L"", &d1) == S_OK && d1 == d0, "VBS GetScriptDispatch(L\"\") == NULL");
        CHECK(IActiveScript_GetScriptDispatch(as, L"globalItem", &d2) == S_OK && d2 == d0, "VBS GetScriptDispatch(globalItem) == NULL");
        CHECK(IActiveScript_GetScriptDispatch(as, L"globalCodeItem", &d3) == S_OK && d3 == d0, "VBS GetScriptDispatch(globalCodeItem) == NULL");
        CHECK(IActiveScript_GetScriptDispatch(as, L"codeONLYitem", &d4) == S_OK && d4 && d4 != d0, "VBS GetScriptDispatch(codeONLYitem) distinct");
        if (d4) IDispatch_Release(d4);
        if (d3) IDispatch_Release(d3);
        if (d2) IDispatch_Release(d2);
        if (d1) IDispatch_Release(d1);
        if (d0) IDispatch_Release(d0);

        CHECK(asp->lpVtbl->InitNew(asp) == S_OK, "VBS InitNew");
        CHECK(IActiveScript_SetScriptState(as, SCRIPTSTATE_STARTED) == S_OK, "VBS STARTED");
        hr = asp->lpVtbl->ParseScriptText(asp, L"(1 + 7) * 2 - 3", NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, NULL, NULL);
        CHECK(hr == S_OK, "VBS ISEXPRESSION NULL out hr=0x%08lx", (unsigned long)hr);

        asp->lpVtbl->Release(asp);
        IActiveScript_Close(as);
        IActiveScript_Release(as);
    }
}

/* =========================================================================
 * 5. scrrun:filesystem (CoCreateInstance loads scrrun.dll -> DoOpenPipeStream)
 * ========================================================================= */

typedef struct T_ITextStream T_ITextStream;
typedef struct T_ITextStreamVtbl {
    HRESULT (WINAPI *QueryInterface)(T_ITextStream *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_ITextStream *);
    ULONG   (WINAPI *Release)(T_ITextStream *);
    HRESULT (WINAPI *GetTypeInfoCount)(T_ITextStream *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(T_ITextStream *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(T_ITextStream *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(T_ITextStream *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Line)(T_ITextStream *, LONG *);
    HRESULT (WINAPI *get_Column)(T_ITextStream *, LONG *);
    HRESULT (WINAPI *get_AtEndOfStream)(T_ITextStream *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_AtEndOfLine)(T_ITextStream *, VARIANT_BOOL *);
    HRESULT (WINAPI *Read)(T_ITextStream *, LONG, BSTR *);
} T_ITextStreamVtbl;
struct T_ITextStream { T_ITextStreamVtbl *lpVtbl; };

static void test_scrrun_pipe(void)
{
    IUnknown *fso = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_FileSystemObject, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&fso);
    CHECK(hr == S_OK && fso, "CoCreateInstance(FileSystemObject) hr=0x%08lx", (unsigned long)hr);
    HMODULE hm = GetModuleHandleA("scrrun.dll");
    CHECK(hm != NULL, "GetModuleHandleA(scrrun.dll) NULL after CoCreateInstance");
    typedef HRESULT (WINAPI *DoOpenPipeStream_t)(HANDLE, LONG, T_ITextStream **);
    DoOpenPipeStream_t pDoOpen = hm ? (DoOpenPipeStream_t)(void *)GetProcAddress(hm, "DoOpenPipeStream") : NULL;
    CHECK(pDoOpen != NULL, "GetProcAddress(DoOpenPipeStream) NULL");
    if (pDoOpen) {
        HANDLE pr = NULL, pw = NULL;
        SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
        if (CreatePipe(&pr, &pw, &sa, 0)) {
            T_ITextStream *ts = NULL;
            hr = pDoOpen(pr, 1 /* ForReading */, &ts);
            CHECK(hr == S_OK && ts != NULL, "DoOpenPipeStream hr=0x%08lx", (unsigned long)hr);
            if (ts) {
                DWORD wr = 0;
                WriteFile(pw, "test", 4, &wr, NULL);
                BSTR s = NULL;
                hr = ts->lpVtbl->Read(ts, 4, &s);
                CHECK(hr == S_OK && s && !lstrcmpW(s, L"test"), "PipeTextStream Read hr=0x%08lx", (unsigned long)hr);
                if (s) SysFreeString(s);
                ts->lpVtbl->Release(ts);
            }
            CloseHandle(pw);
        }
    }
    if (fso) IUnknown_Release(fso);
}

/* =========================================================================
 * 6. dxdiagn:container (GetChildContainer(L"") on root vs non-root)
 * ========================================================================= */

typedef struct T_IDxDiagContainer T_IDxDiagContainer;
typedef struct T_IDxDiagContainerVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IDxDiagContainer *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IDxDiagContainer *);
    ULONG   (WINAPI *Release)(T_IDxDiagContainer *);
    HRESULT (WINAPI *GetNumberOfChildContainers)(T_IDxDiagContainer *, DWORD *);
    HRESULT (WINAPI *EnumChildContainerNames)(T_IDxDiagContainer *, DWORD, WCHAR *, DWORD);
    HRESULT (WINAPI *GetChildContainer)(T_IDxDiagContainer *, LPCWSTR, T_IDxDiagContainer **);
} T_IDxDiagContainerVtbl;
struct T_IDxDiagContainer { T_IDxDiagContainerVtbl *lpVtbl; };

typedef struct T_DXDIAG_INIT_PARAMS { DWORD dwSize, dwDxDiagHeaderVersion; BOOL bAllowWHQLChecks; void *pReserved; } T_DXDIAG_INIT_PARAMS;
typedef struct T_IDxDiagProvider T_IDxDiagProvider;
typedef struct T_IDxDiagProviderVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IDxDiagProvider *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IDxDiagProvider *);
    ULONG   (WINAPI *Release)(T_IDxDiagProvider *);
    HRESULT (WINAPI *Initialize)(T_IDxDiagProvider *, T_DXDIAG_INIT_PARAMS *);
    HRESULT (WINAPI *GetRootContainer)(T_IDxDiagProvider *, T_IDxDiagContainer **);
} T_IDxDiagProviderVtbl;
struct T_IDxDiagProvider { T_IDxDiagProviderVtbl *lpVtbl; };

static void test_dxdiag_empty_child(void)
{
    T_IDxDiagProvider *prov = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_DxDiagProvider, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDxDiagProvider, (void **)&prov);
    CHECK(hr == S_OK && prov, "CoCreateInstance(DxDiagProvider) hr=0x%08lx", (unsigned long)hr);
    if (!prov) return;
    T_DXDIAG_INIT_PARAMS ip = { sizeof(ip), 111, FALSE, NULL };
    CHECK(prov->lpVtbl->Initialize(prov, &ip) == S_OK, "DxDiag Initialize");
    T_IDxDiagContainer *root = NULL;
    CHECK(prov->lpVtbl->GetRootContainer(prov, &root) == S_OK && root, "GetRootContainer");
    if (root) {
        T_IDxDiagContainer *c = (T_IDxDiagContainer *)(ULONG_PTR)0xdeadbeef;
        CHECK(root->lpVtbl->GetChildContainer(root, NULL, &c) == E_INVALIDARG && c == (T_IDxDiagContainer *)(ULONG_PTR)0xdeadbeef,
              "root GetChildContainer(NULL) preserves out");
        c = (T_IDxDiagContainer *)(ULONG_PTR)0xdeadbeef;
        CHECK(root->lpVtbl->GetChildContainer(root, L"", &c) == E_INVALIDARG && !c, "root GetChildContainer(L\"\")");
        T_IDxDiagContainer *sys = NULL;
        CHECK(root->lpVtbl->GetChildContainer(root, L"DxDiag_SystemInfo", &sys) == S_OK && sys, "GetChildContainer(DxDiag_SystemInfo)");
        if (sys) {
            T_IDxDiagContainer *self_copy = NULL;
            hr = sys->lpVtbl->GetChildContainer(sys, L"", &self_copy);
            CHECK(hr == S_OK && self_copy != NULL && self_copy != sys, "child GetChildContainer(L\"\") hr=0x%08lx eq=%d", (unsigned long)hr, self_copy == sys);
            if (self_copy) self_copy->lpVtbl->Release(self_copy);
            sys->lpVtbl->Release(sys);
        }
        root->lpVtbl->Release(root);
    }
    prov->lpVtbl->Release(prov);
}

/* =========================================================================
 * 7. dmime:dmime (IID_IDirectMusicPerformance2 + track QI parity)
 * ========================================================================= */

static void test_dmime_perf2_and_tracks(void)
{
    IUnknown *p = NULL, *p2 = NULL, *p8 = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_DirectMusicPerformance, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDirectMusicPerformance, (void **)&p);
#ifdef _WIN64
    /* Win11 26100 (sweep101 d4_dll:3 / dmusic:4): dmime.dll is 32-bit WOW64-only */
    CHECK(hr == REGDB_E_CLASSNOTREG && !p, "CoCreateInstance(DMPerf) x64 absent hr=0x%08lx", (unsigned long)hr);
    (void)p2; (void)p8;
    return;
#else
    CHECK(hr == S_OK && p, "CoCreateInstance(DMPerf) hr=0x%08lx", (unsigned long)hr);
#endif
    if (p) {
        hr = IUnknown_QueryInterface(p, &T_IID_IDirectMusicPerformance2, (void **)&p2);
        CHECK(hr == S_OK && p2 != NULL, "QI IID_IDirectMusicPerformance2 hr=0x%08lx", (unsigned long)hr);
        hr = IUnknown_QueryInterface(p, &T_IID_IDirectMusicPerformance8, (void **)&p8);
        CHECK(hr == S_OK && p8 != NULL, "QI IID_IDirectMusicPerformance8 hr=0x%08lx", (unsigned long)hr);
        if (p8) CHECK(IUnknown_Release(p8) == 2, "DMPerf8 release refcount");
        if (p2) CHECK(IUnknown_Release(p2) == 1, "DMPerf2 release refcount");
        CHECK(IUnknown_Release(p) == 0, "DMPerf release refcount");
    }

    /* Tracks reject IID_IDirectMusicObject; Marker/TimeSig reject Track8 */
    IUnknown *t = (IUnknown *)(ULONG_PTR)0xdeadbeef;
    CHECK(CoCreateInstance(&T_CLSID_DirectMusicWaveTrack, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDirectMusicObject, (void **)&t) == E_NOINTERFACE && !t,
          "WaveTrack rejects IDirectMusicObject");
    CHECK(CoCreateInstance(&T_CLSID_DirectMusicWaveTrack, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDirectMusicTrack8, (void **)&t) == S_OK && t,
          "WaveTrack accepts Track8");
    if (t) IUnknown_Release(t);

    t = (IUnknown *)(ULONG_PTR)0xdeadbeef;
    CHECK(CoCreateInstance(&T_CLSID_DirectMusicMarkerTrack, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDirectMusicTrack8, (void **)&t) == E_NOINTERFACE && !t,
          "MarkerTrack rejects Track8");
    CHECK(CoCreateInstance(&T_CLSID_DirectMusicTimeSigTrack, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDirectMusicTrack, (void **)&t) == S_OK && t,
          "TimeSigTrack accepts Track");
    if (t) IUnknown_Release(t);
}

/* =========================================================================
 * 8. devenum:devenum (IFilterMapper::RegisterFilter + ParseDisplayName @device:cm:)
 * ========================================================================= */

typedef struct T_IFilterMapper T_IFilterMapper;
typedef struct T_IFilterMapperVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IFilterMapper *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IFilterMapper *);
    ULONG   (WINAPI *Release)(T_IFilterMapper *);
    HRESULT (WINAPI *RegisterFilter)(T_IFilterMapper *, CLSID, LPCWSTR, DWORD);
    HRESULT (WINAPI *RegisterFilterInstance)(T_IFilterMapper *, CLSID, LPCWSTR, CLSID *);
    HRESULT (WINAPI *RegisterPin)(T_IFilterMapper *, CLSID, LPCWSTR, BOOL, BOOL, BOOL, BOOL, CLSID, LPCWSTR);
    HRESULT (WINAPI *RegisterPinType)(T_IFilterMapper *, CLSID, LPCWSTR, CLSID, CLSID);
    HRESULT (WINAPI *UnregisterFilter)(T_IFilterMapper *, CLSID);
} T_IFilterMapperVtbl;
struct T_IFilterMapper { T_IFilterMapperVtbl *lpVtbl; };

static void test_devenum_legacy_filter(void)
{
    IParseDisplayName *parser = NULL;
    T_IFilterMapper *mapper = NULL;
    CHECK(CoCreateInstance(&T_CLSID_CDeviceMoniker, NULL, CLSCTX_INPROC_SERVER, &IID_IParseDisplayName, (void **)&parser) == S_OK && parser, "CoCreate CDeviceMoniker");
    CHECK(CoCreateInstance(&T_CLSID_FilterMapper2, NULL, CLSCTX_INPROC_SERVER, &T_IID_IFilterMapper, (void **)&mapper) == S_OK && mapper, "CoCreate FilterMapper");
    if (parser && mapper) {
        CHECK(mapper->lpVtbl->RegisterFilter(mapper, T_CLSID_TestFilter624, L"test", 0xdeadbeef) == S_OK, "RegisterFilter");
        WCHAR buf[200], expected[64];
        lstrcpyW(buf, L"@device:cm:");
        StringFromGUID2(&T_CLSID_LegacyAmFilterCategory, buf + lstrlenW(buf), 40);
        lstrcatW(buf, L"\\");
        StringFromGUID2(&T_CLSID_TestFilter624, buf + lstrlenW(buf), 40);
        StringFromGUID2(&T_CLSID_TestFilter624, expected, 40);

        ULONG eaten = 0;
        IMoniker *mon = NULL;
        HRESULT hr = IParseDisplayName_ParseDisplayName(parser, NULL, buf, &eaten, &mon);
        CHECK(hr == S_OK && mon != NULL, "ParseDisplayName hr=0x%08lx", (unsigned long)hr);
        if (mon) {
            IPropertyBag *bag = NULL;
            hr = IMoniker_BindToStorage(mon, NULL, NULL, &IID_IPropertyBag, (void **)&bag);
            CHECK(hr == S_OK && bag != NULL, "BindToStorage(IPropertyBag) hr=0x%08lx", (unsigned long)hr);
            if (bag) {
                VARIANT v;
                VariantInit(&v);
                hr = IPropertyBag_Read(bag, L"FriendlyName", &v, NULL);
                CHECK(hr == S_OK && V_VT(&v) == VT_BSTR && V_BSTR(&v) && !lstrcmpW(V_BSTR(&v), expected),
                      "PropertyBag FriendlyName hr=0x%08lx", (unsigned long)hr);
                VariantClear(&v);
                hr = IPropertyBag_Read(bag, L"CLSID", &v, NULL);
                CHECK(hr == S_OK && V_VT(&v) == VT_BSTR && V_BSTR(&v) && !lstrcmpW(V_BSTR(&v), expected),
                      "PropertyBag CLSID hr=0x%08lx", (unsigned long)hr);
                VariantClear(&v);
                IPropertyBag_Release(bag);
            }
            IMoniker_Release(mon);
        }
        CHECK(mapper->lpVtbl->UnregisterFilter(mapper, T_CLSID_TestFilter624) == S_OK, "UnregisterFilter");

        /* H4: unregistered @device:cm: / @device:sw: must NOT fabricate FriendlyName */
        WCHAR unreg[200];
        lstrcpyW(unreg, L"@device:sw:");
        StringFromGUID2(&T_CLSID_LegacyAmFilterCategory, unreg + lstrlenW(unreg), 40);
        lstrcatW(unreg, L"\\test");
        mon = NULL;
        hr = IParseDisplayName_ParseDisplayName(parser, NULL, unreg, &eaten, &mon);
        CHECK(hr == S_OK && mon != NULL, "ParseDisplayName unreg sw hr=0x%08lx", (unsigned long)hr);
        if (mon) {
            IPropertyBag *bag = NULL;
            if (IMoniker_BindToStorage(mon, NULL, NULL, &IID_IPropertyBag, (void **)&bag) == S_OK && bag) {
                VARIANT v;
                VariantInit(&v);
                hr = IPropertyBag_Read(bag, L"FriendlyName", &v, NULL);
                CHECK(hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND), "unreg sw FriendlyName hr=0x%08lx", (unsigned long)hr);
                VariantClear(&v);
                IPropertyBag_Release(bag);
            }
            IMoniker_Release(mon);
        }
    }
    if (mapper) mapper->lpVtbl->Release(mapper);
    if (parser) IParseDisplayName_Release(parser);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_jscript_and_vbscript();
    test_scrrun_pipe();
    test_dxdiag_empty_child();
    test_dmime_perf2_and_tracks();
    test_devenum_legacy_filter();
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "SEC_CRASH_624 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("SEC_CRASH_624 OK\n");
    return 0;
}
