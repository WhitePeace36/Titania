/*
 * Dual-arch regression test for SIB-DISP-BYREF Batch 3:
 *  - SIB-DISP-BYREF-2 (src/cli_wscript_exe.cpp): WshHostObj / WshArguments / WshTextStream
 *    DISPPARAMS / rgvarg / res probing + fault-safe VT_BYREF unwrapping in var_to_ws/i4/bool.
 *  - SIB-DISP-BYREF-3 (src/p2_web_script_classes.cpp): ScriptDispatchObj property/array put &
 *    ScriptletObj property put deep-copy VT_BYREF via VariantCopyInd (no dangling stack/freed
 *    VT_BYREF UAF), plus VBScript comparison deref_byref handling all VT_BYREF safely.
 *  - SIB-DISP-BYREF-10 (src/p2_web_script_classes.cpp): ScriptDispatchObj::InvokeEx unwraps
 *    VT_BYREF | VT_DISPATCH / VT_BYREF | VT_VARIANT on DISPATCH_PROPERTYPUTREF & Let/Set choice.
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <dispex.h>
#include <activscp.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static const CLSID CLSID_VBScript_ = { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4, 0xB0, 0x00, 0xAA, 0x00, 0x4A, 0x55, 0xE8 } };
static const CLSID CLSID_JScript_  = { 0xF414C260, 0x6AC0, 0x11CF, { 0xB6, 0xD1, 0x00, 0xAA, 0x00, 0xBB, 0xBB, 0x58 } };
static const CLSID CLSID_WscB3_    = { 0x71b3c412, 0x5d1e, 0x4b99, { 0x91, 0x22, 0x48, 0x71, 0x14, 0x40, 0xb3, 0x01 } };
static const CLSID CLSID_WshProbe_ = { 0x71b3c412, 0x5d1e, 0x4b99, { 0x91, 0x22, 0x48, 0x71, 0x14, 0x40, 0xb3, 0x02 } };
#ifdef _WIN64
static const GUID IID_IActiveScriptParse_ = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17 } };
#else
static const GUID IID_IActiveScriptParse_ = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#endif

/* ---- Minimal IDispatchEx object returning default value "def_ok" ---- */
typedef struct {
    const IDispatchExVtbl *lpVtbl;
    LONG ref;
    int tag;
    void *unmap_on_def;
} DummyDispEx;

static HRESULT WINAPI dde_qi(IDispatchEx *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch) || IsEqualIID(riid, &IID_IDispatchEx)) {
        *ppv = iface;
        IDispatchEx_AddRef(iface);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dde_addref(IDispatchEx *iface) { return InterlockedIncrement(&((DummyDispEx *)iface)->ref); }
static ULONG WINAPI dde_release(IDispatchEx *iface) { return InterlockedDecrement(&((DummyDispEx *)iface)->ref); }
static HRESULT WINAPI dde_gtic(IDispatchEx *iface, UINT *p) { (void)iface; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI dde_gti(IDispatchEx *iface, UINT i, LCID l, ITypeInfo **p) { (void)iface; (void)i; (void)l; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dde_gion(IDispatchEx *iface, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *ids) { (void)iface; (void)r; (void)n; (void)c; (void)l; (void)ids; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI dde_inv(IDispatchEx *iface, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)r; (void)ae;
    return IDispatchEx_InvokeEx(iface, id, l, f, dp, res, ei, NULL);
}
static HRESULT WINAPI dde_gdid(IDispatchEx *iface, BSTR n, DWORD f, DISPID *id) { (void)iface; (void)n; (void)f; (void)id; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI dde_invex(IDispatchEx *iface, DISPID id, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, IServiceProvider *sp)
{
    DummyDispEx *d = (DummyDispEx *)iface;
    (void)l; (void)dp; (void)ei; (void)sp;
    if (id == DISPID_VALUE && (f & DISPATCH_PROPERTYGET)) {
        if (d->unmap_on_def) {
            VirtualFree(d->unmap_on_def, 0, MEM_RELEASE);
            d->unmap_on_def = NULL;
            return E_FAIL;
        }
        if (res) {
            res->vt = VT_BSTR;
            res->bstrVal = SysAllocString(L"def_ok");
        }
        return S_OK;
    }
    return DISP_E_MEMBERNOTFOUND;
}
static HRESULT WINAPI dde_deln(IDispatchEx *iface, BSTR n, DWORD f) { (void)iface; (void)n; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI dde_delid(IDispatchEx *iface, DISPID id) { (void)iface; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI dde_gmp(IDispatchEx *iface, DISPID id, DWORD f, DWORD *p) { (void)iface; (void)id; (void)f; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI dde_gmn(IDispatchEx *iface, DISPID id, BSTR *n) { (void)iface; (void)id; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI dde_gnid(IDispatchEx *iface, DWORD f, DISPID id, DISPID *p) { (void)iface; (void)f; (void)id; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI dde_gnsp(IDispatchEx *iface, IUnknown **p) { (void)iface; (void)p; return E_NOTIMPL; }

static const IDispatchExVtbl kDummyDispExVtbl = {
    dde_qi, dde_addref, dde_release, dde_gtic, dde_gti, dde_gion, dde_inv,
    dde_gdid, dde_invex, dde_deln, dde_delid, dde_gmp, dde_gmn, dde_gnid, dde_gnsp
};

/* ---- Minimal IActiveScriptSite with optional named host object ---- */
typedef struct {
    const IActiveScriptSiteVtbl *lpVtbl;
    LONG ref;
    const WCHAR *item_name;
    IUnknown *item_unk;
} SimpleSite;

static HRESULT WINAPI ss_qi(IActiveScriptSite *iface, REFIID riid, void **ppv)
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
static ULONG WINAPI ss_addref(IActiveScriptSite *iface) { return InterlockedIncrement(&((SimpleSite *)iface)->ref); }
static ULONG WINAPI ss_release(IActiveScriptSite *iface) { return InterlockedDecrement(&((SimpleSite *)iface)->ref); }
static HRESULT WINAPI ss_lcid(IActiveScriptSite *iface, LCID *p) { (void)iface; if (p) *p = 0x0409; return S_OK; }
static HRESULT WINAPI ss_item(IActiveScriptSite *iface, LPCOLESTR name, DWORD mask, IUnknown **ppunk, ITypeInfo **ppti)
{
    SimpleSite *s = (SimpleSite *)iface;
    if (ppti) *ppti = NULL;
    if (ppunk) *ppunk = NULL;
    if (s->item_name && s->item_unk && name && _wcsicmp(name, s->item_name) == 0) {
        if ((mask & SCRIPTINFO_IUNKNOWN) && ppunk) {
            *ppunk = s->item_unk;
            IUnknown_AddRef(s->item_unk);
        }
        return S_OK;
    }
    return TYPE_E_ELEMENTNOTFOUND;
}
static HRESULT WINAPI ss_ver(IActiveScriptSite *iface, BSTR *p) { (void)iface; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ss_term(IActiveScriptSite *iface, const VARIANT *v, const EXCEPINFO *e) { (void)iface; (void)v; (void)e; return S_OK; }
static HRESULT WINAPI ss_state(IActiveScriptSite *iface, SCRIPTSTATE st) { (void)iface; (void)st; return S_OK; }
static HRESULT WINAPI ss_err(IActiveScriptSite *iface, IActiveScriptError *e) { (void)iface; (void)e; return S_OK; }
static HRESULT WINAPI ss_enter(IActiveScriptSite *iface) { (void)iface; return S_OK; }
static HRESULT WINAPI ss_leave(IActiveScriptSite *iface) { (void)iface; return S_OK; }

static const IActiveScriptSiteVtbl kSimpleSiteVtbl = {
    ss_qi, ss_addref, ss_release, ss_lcid, ss_item, ss_ver, ss_term, ss_state, ss_err, ss_enter, ss_leave
};

static DISPID get_dispid(IDispatch *d, const WCHAR *name)
{
    LPOLESTR nm = (LPOLESTR)name;
    DISPID id = DISPID_UNKNOWN;
    if (SUCCEEDED(IDispatch_GetIDsOfNames(d, &IID_NULL, &nm, 1, 0, &id))) return id;
    return DISPID_UNKNOWN;
}

/* ---- Host object returning VT_BYREF variants for VBScript comparison test ---- */
typedef struct {
    const IDispatchVtbl *lpVtbl;
    LONG ref;
    LONG i4_val;
    BSTR bstr_val;
    IDispatch *disp_val;
    SAFEARRAY *var_arr;
    int results[8];
} CmpHost;

static HRESULT WINAPI ch_qi(IDispatch *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        *ppv = iface;
        IDispatch_AddRef(iface);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ch_addref(IDispatch *iface) { return InterlockedIncrement(&((CmpHost *)iface)->ref); }
static ULONG WINAPI ch_release(IDispatch *iface) { return InterlockedDecrement(&((CmpHost *)iface)->ref); }
static HRESULT WINAPI ch_gtic(IDispatch *iface, UINT *p) { (void)iface; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI ch_gti(IDispatch *iface, UINT i, LCID l, ITypeInfo **p) { (void)iface; (void)i; (void)l; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ch_gion(IDispatch *iface, REFIID r, LPOLESTR *names, UINT c, LCID l, DISPID *ids)
{
    (void)iface; (void)r; (void)l;
    if (!names || !ids || !c) return E_INVALIDARG;
    if (_wcsicmp(names[0], L"ByrefI4") == 0)     { ids[0] = 1; return S_OK; }
    if (_wcsicmp(names[0], L"ByrefBstr") == 0)   { ids[0] = 2; return S_OK; }
    if (_wcsicmp(names[0], L"ByrefDisp") == 0)   { ids[0] = 3; return S_OK; }
    if (_wcsicmp(names[0], L"RawDisp") == 0)     { ids[0] = 4; return S_OK; }
    if (_wcsicmp(names[0], L"BadByrefVar") == 0) { ids[0] = 5; return S_OK; }
    if (_wcsicmp(names[0], L"BadByrefI4") == 0)  { ids[0] = 6; return S_OK; }
    if (_wcsicmp(names[0], L"Record") == 0)      { ids[0] = 7; return S_OK; }
    if (_wcsicmp(names[0], L"ByrefVarArr") == 0) { ids[0] = 8; return S_OK; }
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI ch_inv(IDispatch *iface, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    CmpHost *h = (CmpHost *)iface;
    (void)r; (void)l; (void)f; (void)ei; (void)ae;
    switch (id) {
    case 1: if (res) { res->vt = VT_BYREF | VT_I4; res->plVal = &h->i4_val; } return S_OK;
    case 2: if (res) { res->vt = VT_BYREF | VT_BSTR; res->pbstrVal = &h->bstr_val; } return S_OK;
    case 3: if (res) { res->vt = VT_BYREF | VT_DISPATCH; res->ppdispVal = &h->disp_val; } return S_OK;
    case 4: if (res) { res->vt = VT_DISPATCH; res->pdispVal = h->disp_val; IDispatch_AddRef(h->disp_val); } return S_OK;
    case 5: if (res) { res->vt = VT_BYREF | VT_VARIANT; res->pvarVal = (VARIANT *)(uintptr_t)0x1000; } return S_OK;
    case 6: if (res) { res->vt = VT_BYREF | VT_I4; res->plVal = (LONG *)(uintptr_t)0x1000; } return S_OK;
    case 7:
        if (dp && dp->cArgs == 2) {
            VARIANT i0, v0; VariantInit(&i0); VariantInit(&v0);
            if (SUCCEEDED(VariantChangeType(&i0, &dp->rgvarg[1], 0, VT_I4)) &&
                SUCCEEDED(VariantChangeType(&v0, &dp->rgvarg[0], 0, VT_I4))) {
                if (i0.lVal >= 0 && i0.lVal < 8) h->results[i0.lVal] = (int)v0.lVal;
            }
            VariantClear(&i0); VariantClear(&v0);
        }
        return S_OK;
    case 8: if (res) { res->vt = VT_BYREF | VT_ARRAY | VT_VARIANT; res->pparray = &h->var_arr; } return S_OK;
    default: return DISP_E_MEMBERNOTFOUND;
    }
}
static const IDispatchVtbl kCmpHostVtbl = { ch_qi, ch_addref, ch_release, ch_gtic, ch_gti, ch_gion, ch_inv };

/* ---- Test 1 & 2: ScriptDispatchObj (SIB-DISP-BYREF-3 & SIB-DISP-BYREF-10) ---- */
static void test_script_dispatch_byref(void)
{
    /* 1. VBScript Class: property put/putref, array element put, Let/Set selection, bad ptrs */
    IActiveScript *as = NULL;
    IActiveScriptParse *asp = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_VBScript_, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&as);
    CHECK(hr == S_OK && as != NULL, "CoCreateInstance(VBScript) hr=0x%08lx", hr);
    if (!as) return;
    hr = IActiveScript_QueryInterface(as, &IID_IActiveScriptParse_, (void **)&asp);
    CHECK(hr == S_OK && asp != NULL, "QI IActiveScriptParse hr=0x%08lx", hr);

    SimpleSite site = { &kSimpleSiteVtbl, 1, NULL, NULL };
    CHECK(IActiveScript_SetScriptSite(as, (IActiveScriptSite *)&site) == S_OK, "SetScriptSite");
    CHECK(asp->lpVtbl->InitNew(asp) == S_OK, "InitNew");

    const WCHAR *vbs =
        L"Class Box\r\n"
        L"  Public val\r\n"
        L"  Public objProp\r\n"
        L"  Public arr(2)\r\n"
        L"  Public lastMode\r\n"
        L"  Public Property Let bothProp(v)\r\n"
        L"    lastMode = \"let\"\r\n"
        L"    val = v\r\n"
        L"  End Property\r\n"
        L"  Public Property Set bothProp(v)\r\n"
        L"    lastMode = \"set\"\r\n"
        L"    Set objProp = v\r\n"
        L"  End Property\r\n"
        L"  Public Function echoVal(v)\r\n"
        L"    echoVal = v\r\n"
        L"  End Function\r\n"
        L"End Class\r\n"
        L"Dim gBox\r\n"
        L"Set gBox = New Box\r\n";
    EXCEPINFO ei; memset(&ei, 0, sizeof(ei));
    hr = asp->lpVtbl->ParseScriptText(asp, vbs, NULL, NULL, NULL, 0, 0, 0, NULL, &ei);
    CHECK(hr == S_OK, "ParseScriptText VBS hr=0x%08lx", hr);
    CHECK(IActiveScript_SetScriptState(as, SCRIPTSTATE_CONNECTED) == S_OK, "SetScriptState");

    IDispatch *root = NULL;
    CHECK(IActiveScript_GetScriptDispatch(as, NULL, &root) == S_OK && root != NULL, "GetScriptDispatch");
    DISPID idBox = get_dispid(root, L"gBox");
    CHECK(idBox != DISPID_UNKNOWN, "GetDispID(gBox)");

    DISPPARAMS dp0 = { NULL, NULL, 0, 0 };
    VARIANT vBox; VariantInit(&vBox);
    hr = IDispatch_Invoke(root, idBox, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &vBox, NULL, NULL);
    CHECK(hr == S_OK && vBox.vt == VT_DISPATCH && vBox.pdispVal != NULL, "get gBox hr=0x%08lx vt=%u", hr, vBox.vt);
    IDispatch *box = vBox.pdispVal;
    if (box) {
        DISPID idVal  = get_dispid(box, L"val");
        DISPID idObj  = get_dispid(box, L"objProp");
        DISPID idArr  = get_dispid(box, L"arr");
        DISPID idBoth = get_dispid(box, L"bothProp");
        DISPID idMode = get_dispid(box, L"lastMode");
        DISPID idEcho = get_dispid(box, L"echoVal");
        CHECK(idVal != DISPID_UNKNOWN && idObj != DISPID_UNKNOWN && idArr != DISPID_UNKNOWN &&
              idBoth != DISPID_UNKNOWN && idMode != DISPID_UNKNOWN && idEcho != DISPID_UNKNOWN, "Box member dispids");

        DISPID pidPut = DISPID_PROPERTYPUT;

        /* 1a. SIB-DISP-BYREF-3: Put VT_BYREF|VT_VARIANT backed by a VirtualFree'd page -> must deep-copy */
        VARIANT *pageVar = (VARIANT *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pageVar != NULL, "VirtualAlloc pageVar");
        if (pageVar) {
            VariantInit(pageVar);
            pageVar->vt = VT_BSTR;
            pageVar->bstrVal = SysAllocString(L"vb_byref_var_copied");
            VARIANT arg; VariantInit(&arg);
            arg.vt = VT_BYREF | VT_VARIANT;
            arg.pvarVal = pageVar;
            DISPPARAMS dpPut = { &arg, &pidPut, 1, 1 };
            hr = IDispatch_Invoke(box, idVal, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dpPut, NULL, NULL, NULL);
            CHECK(hr == S_OK, "Box.val put(VT_BYREF|VT_VARIANT) hr=0x%08lx", hr);
            SysFreeString(pageVar->bstrVal);
            VirtualFree(pageVar, 0, MEM_RELEASE);

            VARIANT res; VariantInit(&res);
            hr = IDispatch_Invoke(box, idVal, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &res, NULL, NULL);
            CHECK(hr == S_OK && res.vt == VT_BSTR && res.bstrVal && wcscmp(res.bstrVal, L"vb_byref_var_copied") == 0,
                  "Box.val get after free hr=0x%08lx vt=%u", hr, res.vt);
            VariantClear(&res);
        }

        /* 1b. SIB-DISP-BYREF-3: Put VBScript Class array element arr(1) via VT_BYREF|VT_VARIANT + VT_BYREF|VT_I4 index */
        VARIANT *pageElem = (VARIANT *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pageElem != NULL, "VirtualAlloc pageElem");
        if (pageElem) {
            VariantInit(pageElem);
            pageElem->vt = VT_BSTR;
            pageElem->bstrVal = SysAllocString(L"arr_elem_copied");
            LONG idxVal = 1;
            VARIANT args[2];
            VariantInit(&args[0]); VariantInit(&args[1]);
            args[0].vt = VT_BYREF | VT_VARIANT; args[0].pvarVal = pageElem;
            args[1].vt = VT_BYREF | VT_I4;      args[1].plVal = &idxVal;
            DISPPARAMS dpArrPut = { args, &pidPut, 2, 1 };
            hr = IDispatch_Invoke(box, idArr, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dpArrPut, NULL, NULL, NULL);
            CHECK(hr == S_OK, "Box.arr(1) put(VT_BYREF) hr=0x%08lx", hr);
            SysFreeString(pageElem->bstrVal);
            VirtualFree(pageElem, 0, MEM_RELEASE);

            VARIANT idxArg; VariantInit(&idxArg);
            idxArg.vt = VT_BYREF | VT_I4; idxArg.plVal = &idxVal;
            DISPPARAMS dpArrGet = { &idxArg, NULL, 1, 0 };
            VARIANT res; VariantInit(&res);
            hr = IDispatch_Invoke(box, idArr, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dpArrGet, &res, NULL, NULL);
            CHECK(hr == S_OK && res.vt == VT_BSTR && res.bstrVal && wcscmp(res.bstrVal, L"arr_elem_copied") == 0,
                  "Box.arr(1) get after free hr=0x%08lx vt=%u", hr, res.vt);
            VariantClear(&res);
        }

        /* R1-3: bad VT_BYREF array index must return E_INVALIDARG and NOT clobber/read arr(0) */
        {
            LONG zeroIdx = 0;
            VARIANT a0[2]; VariantInit(&a0[0]); VariantInit(&a0[1]);
            a0[0].vt = VT_BSTR; a0[0].bstrVal = SysAllocString(L"keep_zero");
            a0[1].vt = VT_I4;   a0[1].lVal = zeroIdx;
            DISPPARAMS dpSet0 = { a0, &pidPut, 2, 1 };
            CHECK(IDispatch_Invoke(box, idArr, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dpSet0, NULL, NULL, NULL) == S_OK, "Box.arr(0) seed");
            VariantClear(&a0[0]);

            VARIANT aBad[2]; VariantInit(&aBad[0]); VariantInit(&aBad[1]);
            aBad[0].vt = VT_BSTR; aBad[0].bstrVal = SysAllocString(L"clobber");
            aBad[1].vt = VT_BYREF | VT_I4; aBad[1].plVal = (LONG *)(uintptr_t)0x1000;
            DISPPARAMS dpBadIdxPut = { aBad, &pidPut, 2, 1 };
            CHECK(IDispatch_Invoke(box, idArr, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dpBadIdxPut, NULL, NULL, NULL) == E_INVALIDARG,
                  "Box.arr(bad byref idx) PUT -> E_INVALIDARG");
            VariantClear(&aBad[0]);

            VARIANT badIdxGet; VariantInit(&badIdxGet);
            badIdxGet.vt = VT_BYREF | VT_I4; badIdxGet.plVal = (LONG *)(uintptr_t)0x1000;
            DISPPARAMS dpBadIdxGet = { &badIdxGet, NULL, 1, 0 };
            VARIANT res; VariantInit(&res);
            CHECK(IDispatch_Invoke(box, idArr, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dpBadIdxGet, &res, NULL, NULL) == E_INVALIDARG,
                  "Box.arr(bad byref idx) GET -> E_INVALIDARG");

            VARIANT okIdx; VariantInit(&okIdx); okIdx.vt = VT_I4; okIdx.lVal = 0;
            DISPPARAMS dpGet0 = { &okIdx, NULL, 1, 0 };
            VariantInit(&res);
            hr = IDispatch_Invoke(box, idArr, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dpGet0, &res, NULL, NULL);
            CHECK(hr == S_OK && res.vt == VT_BSTR && res.bstrVal && wcscmp(res.bstrVal, L"keep_zero") == 0,
                  "Box.arr(0) intact after bad-index PUT");
            VariantClear(&res);
        }

        /* 1c. SIB-DISP-BYREF-10: DISPATCH_PROPERTYPUTREF with VT_BYREF|VT_DISPATCH and VT_BYREF|VT_VARIANT(obj) */
        DummyDispEx dummy = { &kDummyDispExVtbl, 1, 77, NULL };
        IDispatch *dPtr = (IDispatch *)&dummy;
        VARIANT arg; VariantInit(&arg);
        arg.vt = VT_BYREF | VT_DISPATCH;
        arg.ppdispVal = &dPtr;
        DISPPARAMS dpSet = { &arg, &pidPut, 1, 1 };
        hr = IDispatch_Invoke(box, idObj, &IID_NULL, 0, DISPATCH_PROPERTYPUTREF, &dpSet, NULL, &ei, NULL);
        CHECK(hr == S_OK, "Box.objProp PUTREF(VT_BYREF|VT_DISPATCH) hr=0x%08lx", hr);
        VARIANT res; VariantInit(&res);
        hr = IDispatch_Invoke(box, idObj, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &res, NULL, NULL);
        CHECK(hr == S_OK && res.vt == VT_DISPATCH && res.pdispVal == dPtr,
              "Box.objProp get after PUTREF(BYREF|DISPATCH) hr=0x%08lx vt=%u", hr, res.vt);
        VariantClear(&res);

        VARIANT innerObj; VariantInit(&innerObj);
        innerObj.vt = VT_DISPATCH; innerObj.pdispVal = dPtr;
        arg.vt = VT_BYREF | VT_VARIANT; arg.pvarVal = &innerObj;
        hr = IDispatch_Invoke(box, idObj, &IID_NULL, 0, DISPATCH_PROPERTYPUTREF, &dpSet, NULL, &ei, NULL);
        CHECK(hr == S_OK, "Box.objProp PUTREF(VT_BYREF|VT_VARIANT->DISPATCH) hr=0x%08lx", hr);

        /* Non-object inside VT_BYREF|VT_VARIANT must still fail Object required (0x800A01A8) */
        VARIANT innerInt; VariantInit(&innerInt);
        innerInt.vt = VT_I4; innerInt.lVal = 99;
        arg.vt = VT_BYREF | VT_VARIANT; arg.pvarVal = &innerInt;
        memset(&ei, 0, sizeof(ei));
        hr = IDispatch_Invoke(box, idObj, &IID_NULL, 0, DISPATCH_PROPERTYPUTREF, &dpSet, NULL, &ei, NULL);
        CHECK(hr == DISP_E_EXCEPTION && ei.scode == (HRESULT)0x800A01A8u,
              "Box.objProp PUTREF(VT_BYREF|VT_VARIANT->I4) hr=0x%08lx scode=0x%08lx", hr, ei.scode);

        /* Bad byref pointer & self-referential cycle on PUTREF must fail cleanly (no SIGSEGV) */
        arg.vt = VT_BYREF | VT_DISPATCH; arg.ppdispVal = (IDispatch **)(uintptr_t)0x1000;
        hr = IDispatch_Invoke(box, idObj, &IID_NULL, 0, DISPATCH_PROPERTYPUTREF, &dpSet, NULL, &ei, NULL);
        CHECK(hr == E_INVALIDARG, "Box.objProp PUTREF(bad ptr) hr=0x%08lx", hr);
        VARIANT cyc; VariantInit(&cyc); cyc.vt = VT_BYREF | VT_VARIANT; cyc.pvarVal = &cyc;
        DISPPARAMS dpCyc = { &cyc, &pidPut, 1, 1 };
        CHECK(IDispatch_Invoke(box, idObj, &IID_NULL, 0, DISPATCH_PROPERTYPUTREF, &dpCyc, NULL, &ei, NULL) == E_INVALIDARG,
              "Box.objProp PUTREF(cycle VT_BYREF|VT_VARIANT) -> E_INVALIDARG");

        /* Combined PUT|PUTREF with VT_BYREF|VT_DISPATCH picks Property Set & deep-copies v (R1-1) */
        IDispatch **pageDisp = (IDispatch **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pageDisp != NULL, "VirtualAlloc pageDisp");
        if (pageDisp) {
            *pageDisp = dPtr;
            arg.vt = VT_BYREF | VT_DISPATCH; arg.ppdispVal = pageDisp;
            hr = IDispatch_Invoke(box, idBoth, &IID_NULL, 0, DISPATCH_PROPERTYPUT | DISPATCH_PROPERTYPUTREF, &dpSet, NULL, NULL, NULL);
            CHECK(hr == S_OK, "Box.bothProp PUT|PUTREF(BYREF|DISPATCH) hr=0x%08lx", hr);
            VirtualFree(pageDisp, 0, MEM_RELEASE);
            VariantInit(&res);
            hr = IDispatch_Invoke(box, idMode, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &res, NULL, NULL);
            CHECK(hr == S_OK && res.vt == VT_BSTR && res.bstrVal && wcscmp(res.bstrVal, L"set") == 0,
                  "Box.bothProp BYREF|DISPATCH picked '%ls' expected 'set'", res.vt == VT_BSTR && res.bstrVal ? res.bstrVal : L"<non-bstr>");
            VariantClear(&res);
            VariantInit(&res);
            hr = IDispatch_Invoke(box, idObj, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &res, NULL, NULL);
            CHECK(hr == S_OK && res.vt == VT_DISPATCH && res.pdispVal == dPtr,
                  "Box.objProp stored by Property Set after free hr=0x%08lx vt=%u", hr, res.vt);
            VariantClear(&res);
        }

        /* R1-1: Property Let with VirtualFree'd VT_BYREF|VT_BSTR deep-copies into Box.val */
        BSTR *pageLetBstr = (BSTR *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pageLetBstr != NULL, "VirtualAlloc pageLetBstr");
        if (pageLetBstr) {
            *pageLetBstr = SysAllocString(L"prop_let_copied");
            arg.vt = VT_BYREF | VT_BSTR; arg.pbstrVal = pageLetBstr;
            hr = IDispatch_Invoke(box, idBoth, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dpSet, NULL, NULL, NULL);
            CHECK(hr == S_OK, "Box.bothProp Property Let(BYREF|BSTR) hr=0x%08lx", hr);
            SysFreeString(*pageLetBstr);
            VirtualFree(pageLetBstr, 0, MEM_RELEASE);
            VariantInit(&res);
            hr = IDispatch_Invoke(box, idVal, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &res, NULL, NULL);
            CHECK(hr == S_OK && res.vt == VT_BSTR && res.bstrVal && wcscmp(res.bstrVal, L"prop_let_copied") == 0,
                  "Box.val from Property Let after free hr=0x%08lx vt=%u", hr, res.vt);
            VariantClear(&res);
        }

        /* R1-1: Property Let & method call reject invalid VT_BYREF with E_INVALIDARG */
        arg.vt = VT_BYREF | VT_BSTR; arg.pbstrVal = (BSTR *)(uintptr_t)0x1000;
        CHECK(IDispatch_Invoke(box, idBoth, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dpSet, NULL, NULL, NULL) == E_INVALIDARG,
              "Box.bothProp Property Let(bad BYREF) -> E_INVALIDARG");
        DISPPARAMS dpBadMeth = { &arg, NULL, 1, 0 };
        CHECK(IDispatch_Invoke(box, idEcho, &IID_NULL, 0, DISPATCH_METHOD, &dpBadMeth, &res, NULL, NULL) == E_INVALIDARG,
              "Box.echoVal(bad BYREF) -> E_INVALIDARG");

        BSTR bMeth = SysAllocString(L"meth_byref_ok");
        arg.vt = VT_BYREF | VT_BSTR; arg.pbstrVal = &bMeth;
        DISPPARAMS dpOkMeth = { &arg, NULL, 1, 0 };
        VariantInit(&res);
        hr = IDispatch_Invoke(box, idEcho, &IID_NULL, 0, DISPATCH_METHOD, &dpOkMeth, &res, NULL, NULL);
        CHECK(hr == S_OK && res.vt == VT_BSTR && res.bstrVal && wcscmp(res.bstrVal, L"meth_byref_ok") == 0,
              "Box.echoVal(BYREF|BSTR) hr=0x%08lx vt=%u", hr, res.vt);
        VariantClear(&res);
        SysFreeString(bMeth);

        /* R1-2: VT_BYREF|VT_ARRAY|VT_VARIANT stored cleanly without corrupting SAFEARRAY** */
        SAFEARRAY *saV = SafeArrayCreateVector(VT_VARIANT, 0, 2);
        CHECK(saV != NULL, "SafeArrayCreateVector");
        if (saV) {
            LONG i0 = 0; VARIANT el0; VariantInit(&el0); el0.vt = VT_I4; el0.lVal = 1234;
            SafeArrayPutElement(saV, &i0, &el0);
            arg.vt = VT_BYREF | VT_ARRAY | VT_VARIANT; arg.pparray = &saV;
            hr = IDispatch_Invoke(box, idVal, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dpSet, NULL, NULL, NULL);
            CHECK(hr == S_OK, "Box.val PUT(VT_BYREF|VT_ARRAY|VT_VARIANT) hr=0x%08lx", hr);
            VariantInit(&res);
            hr = IDispatch_Invoke(box, idVal, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &res, NULL, NULL);
            CHECK(hr == S_OK && res.vt == (VT_ARRAY | VT_VARIANT) && res.parray != NULL,
                  "Box.val GET(VT_ARRAY|VT_VARIANT) hr=0x%08lx vt=0x%x", hr, res.vt);
            VariantClear(&res);
            SafeArrayDestroy(saV);
        }

        /* Combined PUT|PUTREF with VT_BYREF|VT_VARIANT(obj) picks Property Set */
        arg.vt = VT_BYREF | VT_VARIANT; arg.pvarVal = &innerObj;
        hr = IDispatch_Invoke(box, idBoth, &IID_NULL, 0, DISPATCH_PROPERTYPUT | DISPATCH_PROPERTYPUTREF, &dpSet, NULL, NULL, NULL);
        CHECK(hr == S_OK, "Box.bothProp PUT|PUTREF(BYREF|VAR->DISPATCH) hr=0x%08lx", hr);
        VariantInit(&res);
        hr = IDispatch_Invoke(box, idMode, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &res, NULL, NULL);
        CHECK(hr == S_OK && res.vt == VT_BSTR && res.bstrVal && wcscmp(res.bstrVal, L"set") == 0,
              "Box.bothProp BYREF|VAR->DISPATCH picked '%ls'", res.vt == VT_BSTR && res.bstrVal ? res.bstrVal : L"<non-bstr>");
        VariantClear(&res);

        /* Combined PUT|PUTREF with VT_BYREF|VT_I4 picks Property Let */
        LONG num = 5;
        arg.vt = VT_BYREF | VT_I4; arg.plVal = &num;
        hr = IDispatch_Invoke(box, idBoth, &IID_NULL, 0, DISPATCH_PROPERTYPUT | DISPATCH_PROPERTYPUTREF, &dpSet, NULL, NULL, NULL);
        CHECK(hr == S_OK, "Box.bothProp PUT|PUTREF(BYREF|I4) hr=0x%08lx", hr);
        VariantInit(&res);
        hr = IDispatch_Invoke(box, idMode, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &res, NULL, NULL);
        CHECK(hr == S_OK && res.vt == VT_BSTR && res.bstrVal && wcscmp(res.bstrVal, L"let") == 0,
              "Box.bothProp BYREF|I4 picked '%ls'", res.vt == VT_BSTR && res.bstrVal ? res.bstrVal : L"<non-bstr>");
        VariantClear(&res);

        /* Bad pointers on ScriptDispatchObj::InvokeEx */
        DISPPARAMS badRg = { (VARIANT *)(uintptr_t)0x1000, NULL, 1, 0 };
        DISPPARAMS badNamed = { &arg, &pidPut, 1, 2 };
        CHECK(IDispatch_Invoke(box, idVal, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, (VARIANT *)(uintptr_t)0x1000, NULL, NULL) == E_POINTER,
              "ScriptDispatchObj bad pvarRes -> E_POINTER");
        CHECK(IDispatch_Invoke(box, idVal, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &res, (EXCEPINFO *)(uintptr_t)0x1000, NULL) == E_POINTER,
              "ScriptDispatchObj bad pei -> E_POINTER");
        CHECK(IDispatch_Invoke(box, idVal, &IID_NULL, 0, DISPATCH_PROPERTYGET, (DISPPARAMS *)(uintptr_t)0x1000, &res, NULL, NULL) == E_INVALIDARG,
              "ScriptDispatchObj bad pdp -> E_INVALIDARG");
        CHECK(IDispatch_Invoke(box, idVal, &IID_NULL, 0, DISPATCH_PROPERTYGET, &badNamed, &res, NULL, NULL) == E_INVALIDARG,
              "ScriptDispatchObj cNamedArgs>cArgs -> E_INVALIDARG");
        CHECK(IDispatch_Invoke(box, idVal, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &badRg, NULL, NULL, NULL) == DISP_E_BADPARAMCOUNT,
              "ScriptDispatchObj bad rgvarg on PUT -> DISP_E_BADPARAMCOUNT");
    }
    VariantClear(&vBox);
    IDispatch_Release(root);
    IActiveScript_Close(as);
    asp->lpVtbl->Release(asp);
    IActiveScript_Release(as);

    /* 2. JScript object: PUT with VT_BYREF|VT_BSTR backed by freed page + VT_BYREF|VT_DISPATCH default prop */
    as = NULL; asp = NULL;
    hr = CoCreateInstance(&CLSID_JScript_, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&as);
    CHECK(hr == S_OK && as != NULL, "CoCreateInstance(JScript) hr=0x%08lx", hr);
    if (as) {
        IActiveScript_QueryInterface(as, &IID_IActiveScriptParse_, (void **)&asp);
        IActiveScript_SetScriptSite(as, (IActiveScriptSite *)&site);
        asp->lpVtbl->InitNew(asp);
        asp->lpVtbl->ParseScriptText(asp, L"var o = { a: '', b: '' };", NULL, NULL, NULL, 0, 0, 0, NULL, &ei);
        IActiveScript_SetScriptState(as, SCRIPTSTATE_CONNECTED);

        IDispatch *jroot = NULL;
        IActiveScript_GetScriptDispatch(as, NULL, &jroot);
        VARIANT vo; VariantInit(&vo);
        IDispatch_Invoke(jroot, get_dispid(jroot, L"o"), &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &vo, NULL, NULL);
        CHECK(vo.vt == VT_DISPATCH && vo.pdispVal != NULL, "JScript get o");
        if (vo.vt == VT_DISPATCH && vo.pdispVal) {
            IDispatch *jo = vo.pdispVal;
            DISPID idA = get_dispid(jo, L"a");
            DISPID idB = get_dispid(jo, L"b");
            BSTR *pageBstr = (BSTR *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (pageBstr) {
                *pageBstr = SysAllocString(L"js_byref_bstr_copied");
                VARIANT arg; VariantInit(&arg);
                arg.vt = VT_BYREF | VT_BSTR; arg.pbstrVal = pageBstr;
                DISPID pidPut = DISPID_PROPERTYPUT;
                DISPPARAMS dpPut = { &arg, &pidPut, 1, 1 };
                hr = IDispatch_Invoke(jo, idA, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dpPut, NULL, NULL, NULL);
                CHECK(hr == S_OK, "JScript o.a put(VT_BYREF|VT_BSTR) hr=0x%08lx", hr);
                SysFreeString(*pageBstr);
                VirtualFree(pageBstr, 0, MEM_RELEASE);

                VARIANT res; VariantInit(&res);
                hr = IDispatch_Invoke(jo, idA, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &res, NULL, NULL);
                CHECK(hr == S_OK && res.vt == VT_BSTR && res.bstrVal && wcscmp(res.bstrVal, L"js_byref_bstr_copied") == 0,
                      "JScript o.a get after free hr=0x%08lx vt=%u", hr, res.vt);
                VariantClear(&res);
            }
            /* JScript PUT with VT_BYREF|VT_DISPATCH pointing to external IDispatchEx default property */
            DummyDispEx dummy = { &kDummyDispExVtbl, 1, 88, NULL };
            IDispatch *dPtr = (IDispatch *)&dummy;
            VARIANT arg; VariantInit(&arg);
            arg.vt = VT_BYREF | VT_DISPATCH; arg.ppdispVal = &dPtr;
            DISPID pidPut = DISPID_PROPERTYPUT;
            DISPPARAMS dpPut = { &arg, &pidPut, 1, 1 };
            hr = IDispatch_Invoke(jo, idB, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dpPut, NULL, NULL, NULL);
            CHECK(hr == S_OK, "JScript o.b put(VT_BYREF|VT_DISPATCH) hr=0x%08lx", hr);
            VARIANT res; VariantInit(&res);
            hr = IDispatch_Invoke(jo, idB, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &res, NULL, NULL);
            CHECK(hr == S_OK && res.vt == VT_BSTR && res.bstrVal && wcscmp(res.bstrVal, L"def_ok") == 0,
                  "JScript o.b default-prop hr=0x%08lx vt=%u", hr, res.vt);
            VariantClear(&res);

            /* R1-5: Re-entrant unmap of rgvarg during guest_dex_invoke fallback must NOT fault (uses arg0_snap) */
            VARIANT *rgPage = (VARIANT *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(rgPage != NULL, "VirtualAlloc rgPage");
            if (rgPage) {
                DummyDispEx evil = { &kDummyDispExVtbl, 1, 89, rgPage };
                VariantInit(rgPage);
                rgPage->vt = VT_DISPATCH; rgPage->pdispVal = (IDispatch *)&evil;
                DISPPARAMS dpEvil = { rgPage, &pidPut, 1, 1 };
                hr = IDispatch_Invoke(jo, idB, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dpEvil, NULL, NULL, NULL);
                CHECK(hr == S_OK && evil.unmap_on_def == NULL, "JScript o.b re-entrant rgvarg unmap hr=0x%08lx", hr);
                VariantInit(&res);
                hr = IDispatch_Invoke(jo, idB, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &res, NULL, NULL);
                CHECK(hr == S_OK && res.vt == VT_DISPATCH && res.pdispVal == (IDispatch *)&evil,
                      "JScript o.b kept snapshotted dispatch hr=0x%08lx vt=%u", hr, res.vt);
                VariantClear(&res);
            }
        }
        VariantClear(&vo);
        if (jroot) IDispatch_Release(jroot);
        IActiveScript_Close(as);
        asp->lpVtbl->Release(asp);
        IActiveScript_Release(as);
    }
}

/* ---- Test 2: VBScript comparison deref_byref (SIB-DISP-BYREF-3:19651) ---- */
static void test_vbs_cmp_deref_byref(void)
{
    IActiveScript *as = NULL;
    IActiveScriptParse *asp = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_VBScript_, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&as);
    CHECK(hr == S_OK && as != NULL, "VBScript cmp CoCreateInstance hr=0x%08lx", hr);
    if (!as) return;
    IActiveScript_QueryInterface(as, &IID_IActiveScriptParse_, (void **)&asp);

    DummyDispEx dummy = { &kDummyDispExVtbl, 1, 55, NULL };
    CmpHost host;
    memset(&host, 0, sizeof(host));
    host.lpVtbl = &kCmpHostVtbl;
    host.ref = 1;
    host.i4_val = 42;
    host.bstr_val = SysAllocString(L"hello");
    host.disp_val = (IDispatch *)&dummy;
    host.var_arr = SafeArrayCreateVector(VT_VARIANT, 0, 3);

    SimpleSite site = { &kSimpleSiteVtbl, 1, L"host", (IUnknown *)&host };
    IActiveScript_SetScriptSite(as, (IActiveScriptSite *)&site);
    asp->lpVtbl->InitNew(asp);
    IActiveScript_AddNamedItem(as, L"host", SCRIPTITEM_ISVISIBLE);

    const WCHAR *vbs =
        L"If host.ByrefI4 = 42 Then host.Record 0, 1\r\n"
        L"If host.ByrefBstr = \"hello\" Then host.Record 1, 1\r\n"
        L"If host.ByrefDisp Is host.RawDisp Then host.Record 2, 1\r\n"
        L"If UBound(host.ByrefVarArr) = 2 Then host.Record 6, 1\r\n"
        L"On Error Resume Next\r\n"
        L"Err.Clear\r\n"
        L"Dim bad1 : bad1 = (host.BadByrefVar = 1)\r\n"
        L"If Err.Number <> 0 Then host.Record 3, 1\r\n"
        L"Err.Clear\r\n"
        L"Dim bad2 : bad2 = (host.BadByrefI4 = 1)\r\n"
        L"If Err.Number <> 0 Then host.Record 4, 1\r\n"
        L"Err.Clear\r\n"
        L"Dim bad3 : bad3 = (host.BadByrefI4 = \"\")\r\n"
        L"If Err.Number <> 0 Then host.Record 5, 1\r\n";
    EXCEPINFO ei; memset(&ei, 0, sizeof(ei));
    hr = asp->lpVtbl->ParseScriptText(asp, vbs, NULL, NULL, NULL, 0, 0, 0, NULL, &ei);
    CHECK(hr == S_OK, "VBScript cmp ParseScriptText hr=0x%08lx", hr);
    hr = IActiveScript_SetScriptState(as, SCRIPTSTATE_CONNECTED);
    CHECK(hr == S_OK, "VBScript cmp SetScriptState hr=0x%08lx", hr);

    CHECK(host.results[0] == 1, "VBScript VT_BYREF|VT_I4 = 42 failed (got %d)", host.results[0]);
    CHECK(host.results[1] == 1, "VBScript VT_BYREF|VT_BSTR = \"hello\" failed (got %d)", host.results[1]);
    CHECK(host.results[2] == 1, "VBScript VT_BYREF|VT_DISPATCH Is obj failed (got %d)", host.results[2]);
    CHECK(host.results[3] == 1, "VBScript bad VT_BYREF|VT_VARIANT = 1 must raise Err (got %d)", host.results[3]);
    CHECK(host.results[4] == 1, "VBScript bad VT_BYREF|VT_I4 = 1 must raise Err (got %d)", host.results[4]);
    CHECK(host.results[5] == 1, "VBScript bad VT_BYREF|VT_I4 = \"\" must raise Err (got %d)", host.results[5]);
    CHECK(host.results[6] == 1, "VBScript UBound(VT_BYREF|VT_ARRAY|VT_VARIANT) == 2 (got %d)", host.results[6]);

    IActiveScript_Close(as);
    asp->lpVtbl->Release(asp);
    IActiveScript_Release(as);
    if (host.var_arr) SafeArrayDestroy(host.var_arr);
    SysFreeString(host.bstr_val);
}

/* ---- Test 3: ScriptletObj::InvokeEx WSC plain property put (SIB-DISP-BYREF-3:39388) ---- */
static void test_scriptlet_byref(void)
{
    HMODULE hScrobj = LoadLibraryW(L"scrobj.dll");
    CHECK(hScrobj != NULL, "LoadLibraryW(scrobj.dll)");
    if (!hScrobj) return;
    typedef HRESULT (WINAPI *fn_DllInstall)(BOOL, LPCWSTR);
    fn_DllInstall pDllInstall = (fn_DllInstall)(void *)GetProcAddress(hScrobj, "DllInstall");
    CHECK(pDllInstall != NULL, "GetProcAddress(DllInstall)");
    if (!pDllInstall) { FreeLibrary(hScrobj); return; }

    const char *wsc_xml =
        "<?xml version=\"1.0\"?>\r\n"
        "<component>\r\n"
        "  <registration description=\"SIB B3 WSC\" progid=\"Titania.SibB3Wsc\" version=\"1.0\" "
        "classid=\"{71b3c412-5d1e-4b99-9122-48711440b301}\"/>\r\n"
        "  <public>\r\n"
        "    <property name=\"plainProp\"/>\r\n"
        "  </public>\r\n"
        "</component>\r\n";

    WCHAR tmpDir[MAX_PATH], wscPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpDir);
    wsprintfW(wscPath, L"%ssib_b3_%lu.wsc", tmpDir, GetCurrentProcessId());
    HANDLE hf = CreateFileW(wscPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "Create temp .wsc");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, wsc_xml, (DWORD)strlen(wsc_xml), &wr, NULL);
        CloseHandle(hf);
    }

    HRESULT hr = pDllInstall(TRUE, wscPath);
    CHECK(hr == S_OK, "scrobj!DllInstall(TRUE) hr=0x%08lx", hr);

    IClassFactory *cf = NULL;
    hr = CoGetClassObject(&CLSID_WscB3_, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf);
    CHECK(hr == S_OK && cf != NULL, "CoGetClassObject(WSC) hr=0x%08lx", hr);
    if (cf) {
        IDispatchEx *dex = NULL;
        hr = IClassFactory_CreateInstance(cf, NULL, &IID_IDispatchEx, (void **)&dex);
        CHECK(hr == S_OK && dex != NULL, "WSC CreateInstance hr=0x%08lx", hr);
        if (dex) {
            DISPID idProp = -1;
            BSTR bProp = SysAllocString(L"plainProp");
            CHECK(IDispatchEx_GetDispID(dex, bProp, fdexNameCaseSensitive, &idProp) == S_OK, "GetDispID(plainProp)");
            SysFreeString(bProp);

            DISPID pidPut = DISPID_PROPERTYPUT;
            DISPPARAMS dp0 = { NULL, NULL, 0, 0 };
            EXCEPINFO ei; memset(&ei, 0, sizeof(ei));

            /* Put VT_BYREF|VT_VARIANT backed by freed VirtualAlloc page */
            VARIANT *pageVar = (VARIANT *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (pageVar) {
                VariantInit(pageVar);
                pageVar->vt = VT_BSTR;
                pageVar->bstrVal = SysAllocString(L"wsc_copied_ok");
                VARIANT arg; VariantInit(&arg);
                arg.vt = VT_BYREF | VT_VARIANT; arg.pvarVal = pageVar;
                DISPPARAMS dpPut = { &arg, &pidPut, 1, 1 };
                hr = IDispatchEx_InvokeEx(dex, idProp, 0, DISPATCH_PROPERTYPUT, &dpPut, NULL, &ei, NULL);
                CHECK(hr == S_OK, "WSC plainProp put(VT_BYREF|VT_VARIANT) hr=0x%08lx", hr);
                SysFreeString(pageVar->bstrVal);
                VirtualFree(pageVar, 0, MEM_RELEASE);

                VARIANT res; VariantInit(&res);
                hr = IDispatchEx_InvokeEx(dex, idProp, 0, DISPATCH_PROPERTYGET, &dp0, &res, &ei, NULL);
                CHECK(hr == S_OK && res.vt == VT_BSTR && res.bstrVal && wcscmp(res.bstrVal, L"wsc_copied_ok") == 0,
                      "WSC plainProp get after free hr=0x%08lx vt=%u", hr, res.vt);
                VariantClear(&res);
            }

            /* Bad VT_BYREF pointer and cNamedArgs > cArgs */
            VARIANT badArg; VariantInit(&badArg);
            badArg.vt = VT_BYREF | VT_VARIANT; badArg.pvarVal = (VARIANT *)(uintptr_t)0x1000;
            DISPPARAMS dpBad = { &badArg, &pidPut, 1, 1 };
            CHECK(IDispatchEx_InvokeEx(dex, idProp, 0, DISPATCH_PROPERTYPUT, &dpBad, NULL, &ei, NULL) == E_INVALIDARG,
                  "WSC plainProp bad VT_BYREF -> E_INVALIDARG");
            DISPPARAMS dpNamed = { &badArg, &pidPut, 1, 2 };
            CHECK(IDispatchEx_InvokeEx(dex, idProp, 0, DISPATCH_PROPERTYGET, &dpNamed, NULL, &ei, NULL) == E_INVALIDARG,
                  "WSC cNamedArgs>cArgs -> E_INVALIDARG");

            IDispatchEx_Release(dex);
        }
        IClassFactory_Release(cf);
    }

    pDllInstall(FALSE, wscPath);
    DeleteFileW(wscPath);
    FreeLibrary(hScrobj);
}

/* ---- Test 4: In-process COM helper loaded by cscript.exe to probe SIB-DISP-BYREF-2 ----
 * Because LoadLibraryW on a non-IMAGE_FILE_DLL .exe does not bind IAT imports, everything
 * invoked inside cscript.exe uses zero Win32/CRT imports (pure inline C + COM vtable calls). */
typedef struct {
    const IDispatchVtbl *lpVtbl;
    LONG ref;
} WshProbeObj;

static int wsh_guid_eq(const GUID *a, const GUID *b)
{
    const DWORD *pa = (const DWORD *)a, *pb = (const DWORD *)b;
    return pa[0] == pb[0] && pa[1] == pb[1] && pa[2] == pb[2] && pa[3] == pb[3];
}
static int wsh_wcs_ieq(const WCHAR *a, const WCHAR *b)
{
    if (!a || !b) return 0;
    while (*a && *b) {
        WCHAR ca = (*a >= 'A' && *a <= 'Z') ? (WCHAR)(*a + 32) : *a;
        WCHAR cb = (*b >= 'A' && *b <= 'Z') ? (WCHAR)(*b + 32) : *b;
        if (ca != cb) return 0;
        a++; b++;
    }
    return *a == *b;
}
static int wsh_wcs_eq(const WCHAR *a, const WCHAR *b)
{
    if (!a || !b) return 0;
    while (*a && *b && *a == *b) { a++; b++; }
    return *a == *b;
}
static void wsh_var_init(VARIANT *v)
{
    unsigned char *p = (unsigned char *)v;
    for (size_t i = 0; i < sizeof(*v); i++) p[i] = 0;
}
static DISPID wsh_get_dispid(IDispatch *d, const WCHAR *name)
{
    static const GUID kNull = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };
    LPOLESTR nm = (LPOLESTR)name;
    DISPID id = DISPID_UNKNOWN;
    if (d->lpVtbl->GetIDsOfNames(d, &kNull, &nm, 1, 0, &id) >= 0) return id;
    return DISPID_UNKNOWN;
}

static int probe_wsh_objects(IDispatch *wscript, IDispatch *wargs, IDispatch *wout)
{
    static const GUID kNull = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };
    int fail_mask = 0, bit = 0;
#define WCHECK(cond) do { if (!(cond)) fail_mask |= (1 << (bit < 30 ? bit : 30)); bit++; } while (0)
    DISPID idName = wsh_get_dispid(wscript, L"Name");
    DISPID idEcho = wsh_get_dispid(wscript, L"Echo");
    DISPID idTmo  = wsh_get_dispid(wscript, L"Timeout");
    DISPID idInt  = wsh_get_dispid(wscript, L"Interactive");
    DISPID idItem = wsh_get_dispid(wargs, L"Item");
    DISPID idWr   = wsh_get_dispid(wout, L"Write");
    DISPID idWbl  = wsh_get_dispid(wout, L"WriteBlankLines");
    WCHECK(idName != DISPID_UNKNOWN && idEcho != DISPID_UNKNOWN && idTmo != DISPID_UNKNOWN &&
           idInt != DISPID_UNKNOWN && idItem != DISPID_UNKNOWN && idWr != DISPID_UNKNOWN && idWbl != DISPID_UNKNOWN);

    DISPID pidPut = DISPID_PROPERTYPUT;
    DISPPARAMS dp0 = { NULL, NULL, 0, 0 };
    VARIANT res; wsh_var_init(&res);
    VARIANT badVar; wsh_var_init(&badVar);
    badVar.vt = VT_BYREF | VT_VARIANT; badVar.pvarVal = (VARIANT *)(uintptr_t)0x1000;
    VARIANT nullByref; wsh_var_init(&nullByref);
    nullByref.vt = VT_BYREF | VT_VARIANT; nullByref.pvarVal = NULL;
    VARIANT badBstr; wsh_var_init(&badBstr);
    badBstr.vt = VT_BSTR; badBstr.bstrVal = (BSTR)(uintptr_t)0x1000;

    DISPPARAMS dpBadRg = { (VARIANT *)(uintptr_t)0x1000, NULL, 1, 0 };
    DISPPARAMS dpNamed = { &badVar, &pidPut, 1, 2 };
    DISPPARAMS dpBadVar = { &badVar, NULL, 1, 0 };
    DISPPARAMS dpBadPut = { &badVar, &pidPut, 1, 1 };
    DISPPARAMS dpNullPut = { &nullByref, &pidPut, 1, 1 };
    DISPPARAMS dpBadBstr = { &badBstr, NULL, 1, 0 };

    /* WshHostObj: bad dp / rgvarg / res / cNamedArgs>cArgs */
    WCHECK(wscript->lpVtbl->Invoke(wscript, idName, &kNull, 0, DISPATCH_PROPERTYGET, (DISPPARAMS *)(uintptr_t)0x1000, &res, NULL, NULL) == E_POINTER);
    WCHECK(wscript->lpVtbl->Invoke(wscript, idName, &kNull, 0, DISPATCH_PROPERTYGET, &dp0, (VARIANT *)(uintptr_t)0x1000, NULL, NULL) == E_POINTER);
    WCHECK(wscript->lpVtbl->Invoke(wscript, idEcho, &kNull, 0, DISPATCH_METHOD, &dpBadRg, &res, NULL, NULL) == E_POINTER);
    WCHECK(wscript->lpVtbl->Invoke(wscript, idEcho, &kNull, 0, DISPATCH_METHOD, &dpNamed, &res, NULL, NULL) == E_INVALIDARG);

    /* WshHostObj: bad VT_BYREF & bad BSTR in var_to_ws/i4/bool */
    WCHECK(wscript->lpVtbl->Invoke(wscript, idEcho, &kNull, 0, DISPATCH_METHOD, &dpBadVar, &res, NULL, NULL) == DISP_E_TYPEMISMATCH);
    WCHECK(wscript->lpVtbl->Invoke(wscript, idEcho, &kNull, 0, DISPATCH_METHOD, &dpBadBstr, &res, NULL, NULL) == DISP_E_TYPEMISMATCH);
    WCHECK(wscript->lpVtbl->Invoke(wscript, idTmo,  &kNull, 0, DISPATCH_PROPERTYPUT, &dpBadPut, NULL, NULL, NULL) == DISP_E_TYPEMISMATCH);
    WCHECK(wscript->lpVtbl->Invoke(wscript, idTmo,  &kNull, 0, DISPATCH_PROPERTYPUT, &dpNullPut, NULL, NULL, NULL) == DISP_E_TYPEMISMATCH);
    WCHECK(wscript->lpVtbl->Invoke(wscript, idInt,  &kNull, 0, DISPATCH_PROPERTYPUT, &dpBadPut, NULL, NULL, NULL) == DISP_E_TYPEMISMATCH);

    /* WshHostObj: valid scalar/BSTR VT_BYREF */
    LONG tmoVal = 30;
    VARIANT vTmo; wsh_var_init(&vTmo); vTmo.vt = VT_BYREF | VT_I4; vTmo.plVal = &tmoVal;
    DISPPARAMS dpTmo = { &vTmo, &pidPut, 1, 1 };
    WCHECK(wscript->lpVtbl->Invoke(wscript, idTmo, &kNull, 0, DISPATCH_PROPERTYPUT, &dpTmo, NULL, NULL, NULL) == S_OK);
    wsh_var_init(&res);
    WCHECK(wscript->lpVtbl->Invoke(wscript, idTmo, &kNull, 0, DISPATCH_PROPERTYGET, &dp0, &res, NULL, NULL) == S_OK && res.vt == VT_I4 && res.lVal == 30);
    tmoVal = 0; /* disarm timer */
    wscript->lpVtbl->Invoke(wscript, idTmo, &kNull, 0, DISPATCH_PROPERTYPUT, &dpTmo, NULL, NULL, NULL);

    VARIANT_BOOL vbFalse = VARIANT_FALSE;
    VARIANT vInt; wsh_var_init(&vInt); vInt.vt = VT_BYREF | VT_BOOL; vInt.pboolVal = &vbFalse;
    DISPPARAMS dpInt = { &vInt, &pidPut, 1, 1 };
    WCHECK(wscript->lpVtbl->Invoke(wscript, idInt, &kNull, 0, DISPATCH_PROPERTYPUT, &dpInt, NULL, NULL, NULL) == S_OK);
    wsh_var_init(&res);
    WCHECK(wscript->lpVtbl->Invoke(wscript, idInt, &kNull, 0, DISPATCH_PROPERTYGET, &dp0, &res, NULL, NULL) == S_OK && res.vt == VT_BOOL && res.boolVal == VARIANT_FALSE);

    struct { DWORD cb; WCHAR s[20]; } fakeEcho = { 14 * 2, L"WSH_BYREF_ECHO" };
    BSTR bEcho = fakeEcho.s;
    VARIANT vEcho; wsh_var_init(&vEcho); vEcho.vt = VT_BYREF | VT_BSTR; vEcho.pbstrVal = &bEcho;
    DISPPARAMS dpEcho = { &vEcho, NULL, 1, 0 };
    WCHECK(wscript->lpVtbl->Invoke(wscript, idEcho, &kNull, 0, DISPATCH_METHOD, &dpEcho, &res, NULL, NULL) == S_OK);

    /* WshArguments: bad pointers + valid VT_BYREF|VT_I4 */
    WCHECK(wargs->lpVtbl->Invoke(wargs, idItem, &kNull, 0, DISPATCH_PROPERTYGET, (DISPPARAMS *)(uintptr_t)0x1000, &res, NULL, NULL) == E_POINTER);
    WCHECK(wargs->lpVtbl->Invoke(wargs, 1, &kNull, 0, DISPATCH_PROPERTYGET, &dp0, (VARIANT *)(uintptr_t)0x1000, NULL, NULL) == E_POINTER);
    WCHECK(wargs->lpVtbl->Invoke(wargs, idItem, &kNull, 0, DISPATCH_PROPERTYGET, &dpBadRg, &res, NULL, NULL) == E_POINTER);
    WCHECK(wargs->lpVtbl->Invoke(wargs, idItem, &kNull, 0, DISPATCH_PROPERTYGET, &dpNamed, &res, NULL, NULL) == E_INVALIDARG);
    WCHECK(wargs->lpVtbl->Invoke(wargs, idItem, &kNull, 0, DISPATCH_PROPERTYGET, &dpBadVar, &res, NULL, NULL) == DISP_E_TYPEMISMATCH);
    LONG zero = 0;
    VARIANT vIdx; wsh_var_init(&vIdx); vIdx.vt = VT_BYREF | VT_I4; vIdx.plVal = &zero;
    DISPPARAMS dpIdx = { &vIdx, NULL, 1, 0 };
    wsh_var_init(&res);
    WCHECK(wargs->lpVtbl->Invoke(wargs, idItem, &kNull, 0, DISPATCH_PROPERTYGET, &dpIdx, &res, NULL, NULL) == S_OK &&
           res.vt == VT_BSTR && wsh_wcs_eq(res.bstrVal, L"arg0"));

    /* WshTextStream: bad pointers + valid VT_BYREF */
    WCHECK(wout->lpVtbl->Invoke(wout, idWr, &kNull, 0, DISPATCH_METHOD, (DISPPARAMS *)(uintptr_t)0x1000, &res, NULL, NULL) == E_POINTER);
    WCHECK(wout->lpVtbl->Invoke(wout, 7, &kNull, 0, DISPATCH_METHOD, &dp0, (VARIANT *)(uintptr_t)0x1000, NULL, NULL) == E_POINTER);
    WCHECK(wout->lpVtbl->Invoke(wout, idWr, &kNull, 0, DISPATCH_METHOD, &dpBadRg, &res, NULL, NULL) == E_POINTER);
    WCHECK(wout->lpVtbl->Invoke(wout, idWr, &kNull, 0, DISPATCH_METHOD, &dpNamed, &res, NULL, NULL) == E_INVALIDARG);
    WCHECK(wout->lpVtbl->Invoke(wout, idWr, &kNull, 0, DISPATCH_METHOD, &dpBadVar, &res, NULL, NULL) == DISP_E_TYPEMISMATCH);
    WCHECK(wout->lpVtbl->Invoke(wout, idWbl, &kNull, 0, DISPATCH_METHOD, &dpBadVar, &res, NULL, NULL) == DISP_E_TYPEMISMATCH);

    struct { DWORD cb; WCHAR s[20]; } fakeOk = { 14 * 2, L"WSH_STREAM_OK\n" };
    BSTR bOk = fakeOk.s;
    VARIANT vOk; wsh_var_init(&vOk); vOk.vt = VT_BYREF | VT_BSTR; vOk.pbstrVal = &bOk;
    DISPPARAMS dpOk = { &vOk, NULL, 1, 0 };
    WCHECK(wout->lpVtbl->Invoke(wout, idWr, &kNull, 0, DISPATCH_METHOD, &dpOk, &res, NULL, NULL) == S_OK);
    WCHECK(wout->lpVtbl->Invoke(wout, idWbl, &kNull, 0, DISPATCH_METHOD, &dpIdx, &res, NULL, NULL) == S_OK);
#undef WCHECK
    return fail_mask;
}

static HRESULT WINAPI wp_qi(IDispatch *iface, REFIID riid, void **ppv)
{
    static const GUID kUnk  = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    static const GUID kDisp = { 0x00020400, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    if (!ppv) return E_POINTER;
    if (wsh_guid_eq(riid, &kUnk) || wsh_guid_eq(riid, &kDisp)) {
        *ppv = iface; iface->lpVtbl->AddRef(iface); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI wp_addref(IDispatch *iface) { return (ULONG)__sync_add_and_fetch(&((WshProbeObj *)iface)->ref, 1); }
static ULONG WINAPI wp_release(IDispatch *iface) { return (ULONG)__sync_sub_and_fetch(&((WshProbeObj *)iface)->ref, 1); }
static HRESULT WINAPI wp_gtic(IDispatch *iface, UINT *p) { (void)iface; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI wp_gti(IDispatch *iface, UINT i, LCID l, ITypeInfo **p) { (void)iface; (void)i; (void)l; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI wp_gion(IDispatch *iface, REFIID r, LPOLESTR *names, UINT c, LCID l, DISPID *ids)
{
    (void)iface; (void)r; (void)l;
    if (!names || !ids || !c) return E_INVALIDARG;
    if (wsh_wcs_ieq(names[0], L"RunChecks")) { ids[0] = 1; return S_OK; }
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI wp_inv(IDispatch *iface, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)iface; (void)r; (void)l; (void)f; (void)ei; (void)ae;
    if (id == 1 && dp && dp->cArgs == 3 &&
        dp->rgvarg[2].vt == VT_DISPATCH && dp->rgvarg[1].vt == VT_DISPATCH && dp->rgvarg[0].vt == VT_DISPATCH) {
        int fails = probe_wsh_objects(dp->rgvarg[2].pdispVal, dp->rgvarg[1].pdispVal, dp->rgvarg[0].pdispVal);
        if (res) { res->vt = VT_I4; res->lVal = fails; }
        return S_OK;
    }
    return DISP_E_MEMBERNOTFOUND;
}
static const IDispatchVtbl kWshProbeVtbl = { wp_qi, wp_addref, wp_release, wp_gtic, wp_gti, wp_gion, wp_inv };
static WshProbeObj g_wsh_probe = { &kWshProbeVtbl, 1 };

typedef struct {
    const IClassFactoryVtbl *lpVtbl;
    LONG ref;
} WshProbeCF;

static HRESULT WINAPI cf_qi(IClassFactory *iface, REFIID riid, void **ppv)
{
    static const GUID kUnk = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    static const GUID kCF  = { 0x00000001, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    if (!ppv) return E_POINTER;
    if (wsh_guid_eq(riid, &kUnk) || wsh_guid_eq(riid, &kCF)) {
        *ppv = iface; iface->lpVtbl->AddRef(iface); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cf_addref(IClassFactory *iface) { return (ULONG)__sync_add_and_fetch(&((WshProbeCF *)iface)->ref, 1); }
static ULONG WINAPI cf_release(IClassFactory *iface) { return (ULONG)__sync_sub_and_fetch(&((WshProbeCF *)iface)->ref, 1); }
static HRESULT WINAPI cf_create(IClassFactory *iface, IUnknown *outer, REFIID riid, void **ppv)
{
    (void)iface;
    if (outer) return CLASS_E_NOAGGREGATION;
    return g_wsh_probe.lpVtbl->QueryInterface((IDispatch *)&g_wsh_probe, riid, ppv);
}
static HRESULT WINAPI cf_lock(IClassFactory *iface, BOOL f) { (void)iface; (void)f; return S_OK; }
static const IClassFactoryVtbl kWshProbeCFVtbl = { cf_qi, cf_addref, cf_release, cf_create, cf_lock };
static WshProbeCF g_wsh_cf = { &kWshProbeCFVtbl, 1 };

__declspec(dllexport) HRESULT WINAPI DllGetClassObject(REFCLSID rclsid, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (wsh_guid_eq(rclsid, &CLSID_WshProbe_))
        return g_wsh_cf.lpVtbl->QueryInterface((IClassFactory *)&g_wsh_cf, riid, ppv);
    *ppv = NULL;
    return CLASS_E_CLASSNOTAVAILABLE;
}

static void reg_set_default(HKEY root, const WCHAR *subkey, const WCHAR *val)
{
    HKEY hk = NULL;
    if (RegCreateKeyExW(root, subkey, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
        RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)val, (DWORD)((wcslen(val) + 1) * sizeof(WCHAR)));
        RegCloseKey(hk);
    }
}

static void test_wscript_byref_inproc(void)
{
    WCHAR exePath[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, exePath, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameW");
    if (!n) return;

    const WCHAR *clsidStr = L"{71B3C412-5D1E-4B99-9122-48711440B302}";
    reg_set_default(HKEY_CURRENT_USER, L"Software\\Classes\\Titania.TestWshByref1440\\CLSID", clsidStr);
    reg_set_default(HKEY_CURRENT_USER, L"Software\\Classes\\CLSID\\{71B3C412-5D1E-4B99-9122-48711440B302}\\InprocServer32", exePath);

    WCHAR tmpDir[MAX_PATH], jsPath[MAX_PATH], cmd[MAX_PATH * 2];
    GetTempPathW(MAX_PATH, tmpDir);
    wsprintfW(jsPath, L"%swsh_probe_%lu.js", tmpDir, GetCurrentProcessId());
    const char *js =
        "var p = WScript.CreateObject('Titania.TestWshByref1440');\r\n"
        "var rc = p.RunChecks(WScript, WScript.Arguments, WScript.StdOut);\r\n"
        "WScript.Quit(rc);\r\n";
    HANDLE hf = CreateFileW(jsPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create probe js");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, js, (DWORD)strlen(js), &wr, NULL);
        CloseHandle(hf);
    }

    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE hRd = NULL, hWr = NULL;
    CHECK(CreatePipe(&hRd, &hWr, &sa, 0), "CreatePipe");
    SetHandleInformation(hRd, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si; memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = hWr;
    si.hStdError = hWr;
    PROCESS_INFORMATION pi; memset(&pi, 0, sizeof(pi));
    wsprintfW(cmd, L"C:\\Windows\\System32\\cscript.exe //Nologo \"%s\" arg0 arg1", jsPath);

    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(hWr);
    CHECK(ok, "CreateProcessW(cscript.exe) gle=%lu", GetLastError());
    char outBuf[4096];
    DWORD total = 0;
    if (ok) {
        DWORD nr = 0;
        while (total + 1 < sizeof(outBuf) && ReadFile(hRd, outBuf + total, sizeof(outBuf) - 1 - total, &nr, NULL) && nr > 0)
            total += nr;
        outBuf[total] = 0;
        WaitForSingleObject(pi.hProcess, 15000);
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "cscript probe exit=%lu out='%s'", (unsigned long)ec, outBuf);
        CHECK(strstr(outBuf, "WSH_BYREF_ECHO") != NULL && strstr(outBuf, "WSH_STREAM_OK") != NULL,
              "cscript probe output='%s'", outBuf);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(hRd);
    DeleteFileW(jsPath);
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Classes\\Titania.TestWshByref1440");
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Classes\\CLSID\\{71B3C412-5D1E-4B99-9122-48711440B302}");
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_script_dispatch_byref();
    test_vbs_cmp_deref_byref();
    test_scriptlet_byref();
    test_wscript_byref_inproc();
    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_SIB_DISP_BYREF_B3_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_SIB_DISP_BYREF_B3_1440 OK\n");
    return 0;
}
