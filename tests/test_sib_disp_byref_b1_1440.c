/*
 * Regression test for SIB-DISP-BYREF Batch 1 (SIB-DISP-BYREF-1, -5, -15 oleaut)
 * and SIB-ELIDED-MALLOC-19 (src/profile.cpp WritePrivateProfileStructW).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <olectl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stdout); } \
} while (0)

static void *g_noacc = NULL;
static void *g_ro = NULL;

/* =========================================================================
 * Dummy COM target object for TypeInfoImpl::Invoke & CreateDispTypeInfo::Invoke
 * ========================================================================= */
typedef struct B1Target {
    void **vtbl;
    int var_byval_calls;
    VARTYPE last_byval_vt;
    LONG last_byval_i4;
    int var_byref_calls;
    int last_byref_was_null;
    LONG last_prop;
} B1Target;

static HRESULT WINAPI b1_add(B1Target *self, LONG a, LONG b, LONG *ret)
{
    (void)self;
    if (ret) *ret = a + b;
    return S_OK;
}

static HRESULT WINAPI b1_var_byval(B1Target *self, VARIANT v, LONG *ret)
{
    self->var_byval_calls++;
    self->last_byval_vt = V_VT(&v);
    self->last_byval_i4 = (V_VT(&v) == VT_I4) ? V_I4(&v) : -999;
    if (ret) *ret = self->last_byval_i4;
    return S_OK;
}

static HRESULT WINAPI b1_var_byref(B1Target *self, VARIANT *p, LONG *ret)
{
    self->var_byref_calls++;
    self->last_byref_was_null = (p == NULL) ? 1 : 0;
    if (ret) *ret = p ? (V_VT(p) == VT_I4 ? V_I4(p) : -2) : 777;
    return S_OK;
}

static HRESULT WINAPI b1_put_prop(B1Target *self, LONG x)
{
    self->last_prop = x;
    return S_OK;
}

static HRESULT WINAPI b1_fail(B1Target *self)
{
    (void)self;
    return E_FAIL;
}

static LONG WINAPI b1_disp_var_byval(B1Target *self, VARIANT v)
{
    self->var_byval_calls++;
    self->last_byval_vt = V_VT(&v);
    self->last_byval_i4 = (V_VT(&v) == VT_I4) ? V_I4(&v) : -999;
    return self->last_byval_i4;
}

static LONG WINAPI b1_disp_var_byref(B1Target *self, VARIANT *p)
{
    self->var_byref_calls++;
    self->last_byref_was_null = (p == NULL) ? 1 : 0;
    return p ? (V_VT(p) == VT_I4 ? V_I4(p) : -2) : 777;
}

static LONG WINAPI b1_disp_i4(B1Target *self, LONG x)
{
    (void)self;
    return x * 3;
}

static void *g_tlb_vtbl[5] = {
    (void *)b1_add,
    (void *)b1_var_byval,
    (void *)b1_var_byref,
    (void *)b1_put_prop,
    (void *)b1_fail
};

static void *g_dti_vtbl[3] = {
    (void *)b1_disp_var_byval,
    (void *)b1_disp_var_byref,
    (void *)b1_disp_i4
};

static const GUID kB1LibGuid = { 0x1440B101, 0x2222, 0x3333, { 0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0x01 } };
static const GUID kB1IfGuid  = { 0x1440B102, 0x2222, 0x3333, { 0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0x02 } };

/* =========================================================================
 * 1. SIB-DISP-BYREF-1 + SIB-DISP-BYREF-15: TypeInfoImpl::invoke
 * ========================================================================= */
static void test_typelib_invoke(void)
{
    WCHAR tmp_dir[MAX_PATH], tlb_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(tlb_path, L"%ssib_disp_byref_b1_%lu.tlb", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(tlb_path);

    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = CreateTypeLib2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, tlb_path, &ctl);
    CHECK(SUCCEEDED(hr) && ctl != NULL, "CreateTypeLib2 hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !ctl) return;

    ICreateTypeLib2_SetGuid(ctl, &kB1LibGuid);
    ICreateTypeLib2_SetName(ctl, L"B1DispLib");

    ICreateTypeInfo *cti = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, L"IB1Test", TKIND_INTERFACE, &cti);
    CHECK(SUCCEEDED(hr) && cti != NULL, "CreateTypeInfo hr=0x%08lx", (unsigned long)hr);
    if (cti) {
        ICreateTypeInfo_SetGuid(cti, &kB1IfGuid);

        /* Method 0 (dispid 100): HRESULT Add([in] LONG a, [in] LONG b, [out, retval] LONG *ret) */
        TYPEDESC td_i4; memset(&td_i4, 0, sizeof(td_i4)); td_i4.vt = VT_I4;
        ELEMDESC p_add[3]; memset(p_add, 0, sizeof(p_add));
        p_add[0].tdesc.vt = VT_I4; p_add[0].paramdesc.wParamFlags = PARAMFLAG_FIN;
        p_add[1].tdesc.vt = VT_I4; p_add[1].paramdesc.wParamFlags = PARAMFLAG_FIN;
        p_add[2].tdesc.vt = VT_PTR; p_add[2].tdesc.lptdesc = &td_i4; p_add[2].paramdesc.wParamFlags = PARAMFLAG_FOUT | PARAMFLAG_FRETVAL;
        FUNCDESC fd; memset(&fd, 0, sizeof(fd));
        fd.memid = 100; fd.funckind = FUNC_PUREVIRTUAL; fd.invkind = INVOKE_FUNC; fd.callconv = CC_STDCALL;
        fd.cParams = 3; fd.lprgelemdescParam = p_add; fd.elemdescFunc.tdesc.vt = VT_HRESULT;
        CHECK(SUCCEEDED(ICreateTypeInfo_AddFuncDesc(cti, 0, &fd)), "AddFuncDesc(Add)");
        WCHAR *n_add[] = { L"Add", L"a", L"b", L"ret" };
        ICreateTypeInfo_SetFuncAndParamNames(cti, 0, n_add, 4);

        /* Method 1 (dispid 101): HRESULT VarByVal([in] VARIANT v, [out, retval] LONG *ret) */
        ELEMDESC p_vv[2]; memset(p_vv, 0, sizeof(p_vv));
        p_vv[0].tdesc.vt = VT_VARIANT; p_vv[0].paramdesc.wParamFlags = PARAMFLAG_FIN;
        p_vv[1].tdesc.vt = VT_PTR; p_vv[1].tdesc.lptdesc = &td_i4; p_vv[1].paramdesc.wParamFlags = PARAMFLAG_FOUT | PARAMFLAG_FRETVAL;
        fd.memid = 101; fd.cParams = 2; fd.lprgelemdescParam = p_vv;
        CHECK(SUCCEEDED(ICreateTypeInfo_AddFuncDesc(cti, 1, &fd)), "AddFuncDesc(VarByVal)");
        WCHAR *n_vv[] = { L"VarByVal", L"v", L"ret" };
        ICreateTypeInfo_SetFuncAndParamNames(cti, 1, n_vv, 3);

        /* Method 2 (dispid 102): HRESULT VarByRef([in] VARIANT *p, [out, retval] LONG *ret) */
        TYPEDESC td_var; memset(&td_var, 0, sizeof(td_var)); td_var.vt = VT_VARIANT;
        ELEMDESC p_vr[2]; memset(p_vr, 0, sizeof(p_vr));
        p_vr[0].tdesc.vt = VT_PTR; p_vr[0].tdesc.lptdesc = &td_var; p_vr[0].paramdesc.wParamFlags = PARAMFLAG_FIN;
        p_vr[1].tdesc.vt = VT_PTR; p_vr[1].tdesc.lptdesc = &td_i4; p_vr[1].paramdesc.wParamFlags = PARAMFLAG_FOUT | PARAMFLAG_FRETVAL;
        fd.memid = 102; fd.cParams = 2; fd.lprgelemdescParam = p_vr;
        CHECK(SUCCEEDED(ICreateTypeInfo_AddFuncDesc(cti, 2, &fd)), "AddFuncDesc(VarByRef)");
        WCHAR *n_vr[] = { L"VarByRef", L"p", L"ret" };
        ICreateTypeInfo_SetFuncAndParamNames(cti, 2, n_vr, 3);

        /* Method 3 (dispid 103): [propput] HRESULT Prop([in] LONG x) */
        ELEMDESC p_prop[1]; memset(p_prop, 0, sizeof(p_prop));
        p_prop[0].tdesc.vt = VT_I4; p_prop[0].paramdesc.wParamFlags = PARAMFLAG_FIN;
        fd.memid = 103; fd.invkind = INVOKE_PROPERTYPUT; fd.cParams = 1; fd.lprgelemdescParam = p_prop;
        CHECK(SUCCEEDED(ICreateTypeInfo_AddFuncDesc(cti, 3, &fd)), "AddFuncDesc(Prop)");
        WCHAR *n_prop[] = { L"Prop", L"x" };
        ICreateTypeInfo_SetFuncAndParamNames(cti, 3, n_prop, 2);

        /* Method 4 (dispid 104): HRESULT Fail() */
        fd.memid = 104; fd.invkind = INVOKE_FUNC; fd.cParams = 0; fd.lprgelemdescParam = NULL;
        CHECK(SUCCEEDED(ICreateTypeInfo_AddFuncDesc(cti, 4, &fd)), "AddFuncDesc(Fail)");
        WCHAR *n_fail[] = { L"Fail" };
        ICreateTypeInfo_SetFuncAndParamNames(cti, 4, n_fail, 1);

        ICreateTypeInfo_LayOut(cti);
        ICreateTypeInfo_Release(cti);
    }

    CHECK(SUCCEEDED(ICreateTypeLib2_SaveAllChanges(ctl)), "SaveAllChanges");
    ICreateTypeLib2_Release(ctl);

    ITypeLib *tl = NULL;
    hr = LoadTypeLibEx(tlb_path, REGKIND_NONE, &tl);
    CHECK(SUCCEEDED(hr) && tl != NULL, "LoadTypeLibEx hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !tl) { DeleteFileW(tlb_path); return; }

    ITypeInfo *ti = NULL;
    hr = ITypeLib_GetTypeInfoOfGuid(tl, &kB1IfGuid, &ti);
    CHECK(SUCCEEDED(hr) && ti != NULL, "GetTypeInfoOfGuid hr=0x%08lx", (unsigned long)hr);
    if (ti) {
        B1Target obj;
        memset(&obj, 0, sizeof(obj));
        obj.vtbl = g_tlb_vtbl;

        VARIANT args2[2], res;
        VariantInit(&args2[0]); V_VT(&args2[0]) = VT_I4; V_I4(&args2[0]) = 20;
        VariantInit(&args2[1]); V_VT(&args2[1]) = VT_I4; V_I4(&args2[1]) = 22;
        DISPPARAMS dp_ok = { args2, NULL, 2, 0 };
        EXCEPINFO ei;
        UINT argerr = 99;

        /* Baseline valid Invoke */
        VariantInit(&res);
        hr = ITypeInfo_Invoke(ti, &obj, 100, DISPATCH_METHOD, &dp_ok, &res, &ei, &argerr);
        CHECK(hr == S_OK && V_VT(&res) == VT_I4 && V_I4(&res) == 42,
              "TLB baseline Add hr=0x%08lx vt=%u val=%ld", (unsigned long)hr, (unsigned)V_VT(&res), (long)V_I4(&res));

        /* Baseline Fail populates EXCEPINFO */
        DISPPARAMS dp_empty = { NULL, NULL, 0, 0 };
        memset(&ei, 0x55, sizeof(ei));
        hr = ITypeInfo_Invoke(ti, &obj, 104, DISPATCH_METHOD, &dp_empty, NULL, &ei, NULL);
        CHECK(hr == DISP_E_EXCEPTION && ei.scode == E_FAIL,
              "TLB baseline Fail hr=0x%08lx scode=0x%08lx", (unsigned long)hr, (unsigned long)ei.scode);

        /* SIB-DISP-BYREF-1: unprobed dp, rgvarg, rgdispidNamedArgs, res, ei, argerr */
        hr = ITypeInfo_Invoke(ti, &obj, 100, DISPATCH_METHOD, (DISPPARAMS *)g_noacc, &res, NULL, NULL);
        CHECK(hr == E_INVALIDARG, "TLB Invoke unmapped dp hr=0x%08lx", (unsigned long)hr);

        DISPPARAMS dp_bad_rgv = { (VARIANT *)g_noacc, NULL, 2, 0 };
        hr = ITypeInfo_Invoke(ti, &obj, 100, DISPATCH_METHOD, &dp_bad_rgv, &res, NULL, NULL);
        CHECK(hr == E_INVALIDARG, "TLB Invoke unmapped rgvarg hr=0x%08lx", (unsigned long)hr);

        DISPPARAMS dp_bad_named = { args2, (DISPID *)g_noacc, 2, 1 };
        hr = ITypeInfo_Invoke(ti, &obj, 100, DISPATCH_METHOD, &dp_bad_named, &res, NULL, NULL);
        CHECK(hr == E_INVALIDARG, "TLB Invoke unmapped rgdispidNamedArgs hr=0x%08lx", (unsigned long)hr);

        DISPPARAMS dp_bad_propput = { args2, (DISPID *)g_noacc, 1, 1 };
        hr = ITypeInfo_Invoke(ti, &obj, 103, DISPATCH_PROPERTYPUT, &dp_bad_propput, NULL, NULL, NULL);
        CHECK(hr == E_INVALIDARG, "TLB Invoke propput unmapped rgdispidNamedArgs hr=0x%08lx", (unsigned long)hr);

        DISPPARAMS dp_null_named = { args2, NULL, 2, 1 };
        hr = ITypeInfo_Invoke(ti, &obj, 100, DISPATCH_METHOD, &dp_null_named, &res, NULL, NULL);
        CHECK(hr == E_INVALIDARG, "TLB Invoke cNamedArgs>0 NULL rgdispidNamedArgs hr=0x%08lx", (unsigned long)hr);

        DISPPARAMS dp_gt_named = { args2, NULL, 1, 2 };
        hr = ITypeInfo_Invoke(ti, &obj, 100, DISPATCH_METHOD, &dp_gt_named, &res, NULL, NULL);
        CHECK(hr == E_INVALIDARG, "TLB Invoke cNamedArgs>cArgs hr=0x%08lx", (unsigned long)hr);

        hr = ITypeInfo_Invoke(ti, &obj, 100, DISPATCH_METHOD, &dp_ok, (VARIANT *)g_noacc, NULL, NULL);
        CHECK(FAILED(hr), "TLB Invoke unmapped res hr=0x%08lx", (unsigned long)hr);

        hr = ITypeInfo_Invoke(ti, &obj, 100, DISPATCH_METHOD, &dp_ok, (VARIANT *)g_ro, NULL, NULL);
        CHECK(FAILED(hr), "TLB Invoke RO res hr=0x%08lx", (unsigned long)hr);

        hr = ITypeInfo_Invoke(ti, &obj, 100, DISPATCH_METHOD, &dp_ok, &res, (EXCEPINFO *)g_noacc, NULL);
        CHECK(FAILED(hr), "TLB Invoke unmapped ei hr=0x%08lx", (unsigned long)hr);

        hr = ITypeInfo_Invoke(ti, &obj, 104, DISPATCH_METHOD, &dp_empty, NULL, (EXCEPINFO *)g_ro, NULL);
        CHECK(FAILED(hr), "TLB Invoke Fail RO ei hr=0x%08lx", (unsigned long)hr);

        DISPID bad_dispid = 999;
        DISPPARAMS dp_unknown_named = { args2, &bad_dispid, 2, 1 };
        hr = ITypeInfo_Invoke(ti, &obj, 100, DISPATCH_METHOD, &dp_unknown_named, &res, NULL, (UINT *)g_noacc);
        CHECK(FAILED(hr), "TLB Invoke unmapped argerr hr=0x%08lx", (unsigned long)hr);

        hr = ITypeInfo_Invoke(ti, &obj, 100, DISPATCH_METHOD, &dp_unknown_named, &res, NULL, (UINT *)g_ro);
        CHECK(FAILED(hr), "TLB Invoke RO argerr hr=0x%08lx", (unsigned long)hr);

        /* SIB-DISP-BYREF-15: by-value VT_VARIANT receiving {VT_BYREF|VT_VARIANT, pvarVal=NULL} & cycle */
        VARIANT arg1;
        DISPPARAMS dp1 = { &arg1, NULL, 1, 0 };

        VariantInit(&arg1);
        V_VT(&arg1) = VT_BYREF | VT_VARIANT;
        V_VARIANTREF(&arg1) = NULL;
        obj.var_byval_calls = 0;
        argerr = 99;
        VariantInit(&res);
        hr = ITypeInfo_Invoke(ti, &obj, 101, DISPATCH_METHOD, &dp1, &res, NULL, &argerr);
        CHECK(hr == E_INVALIDARG && obj.var_byval_calls == 0 && argerr == 0,
              "TLB VarByVal NULL VT_BYREF|VT_VARIANT hr=0x%08lx calls=%d argerr=%u",
              (unsigned long)hr, obj.var_byval_calls, argerr);

        /* Cyclic VT_BYREF|VT_VARIANT -> itself into by-value VT_VARIANT */
        VariantInit(&arg1);
        V_VT(&arg1) = VT_BYREF | VT_VARIANT;
        V_VARIANTREF(&arg1) = &arg1;
        obj.var_byval_calls = 0;
        argerr = 99;
        hr = ITypeInfo_Invoke(ti, &obj, 101, DISPATCH_METHOD, &dp1, &res, NULL, &argerr);
        CHECK(hr == E_INVALIDARG && obj.var_byval_calls == 0 && argerr == 0,
              "TLB VarByVal cyclic VT_BYREF|VT_VARIANT hr=0x%08lx calls=%d argerr=%u",
              (unsigned long)hr, obj.var_byval_calls, argerr);

        /* Valid VT_BYREF|VT_VARIANT -> VT_I4(123) into by-value VT_VARIANT */
        VARIANT inner;
        VariantInit(&inner); V_VT(&inner) = VT_I4; V_I4(&inner) = 123;
        VariantInit(&arg1); V_VT(&arg1) = VT_BYREF | VT_VARIANT; V_VARIANTREF(&arg1) = &inner;
        obj.var_byval_calls = 0;
        VariantInit(&res);
        hr = ITypeInfo_Invoke(ti, &obj, 101, DISPATCH_METHOD, &dp1, &res, NULL, NULL);
        CHECK(hr == S_OK && obj.var_byval_calls == 1 && obj.last_byval_vt == VT_I4 && V_I4(&res) == 123,
              "TLB VarByVal valid VT_BYREF|VT_VARIANT hr=0x%08lx calls=%d vt=%u val=%ld",
              (unsigned long)hr, obj.var_byval_calls, (unsigned)obj.last_byval_vt, (long)V_I4(&res));

        /* MFC VTS_PVARIANT parity: [in] VARIANT* (VT_PTR->VT_VARIANT) with {VT_BYREF|VT_VARIANT, NULL} -> S_OK, NULL */
        VariantInit(&arg1);
        V_VT(&arg1) = VT_BYREF | VT_VARIANT;
        V_VARIANTREF(&arg1) = NULL;
        obj.var_byref_calls = 0;
        obj.last_byref_was_null = 0;
        VariantInit(&res);
        hr = ITypeInfo_Invoke(ti, &obj, 102, DISPATCH_METHOD, &dp1, &res, NULL, NULL);
        CHECK(hr == S_OK && obj.var_byref_calls == 1 && obj.last_byref_was_null == 1 && V_I4(&res) == 777,
              "TLB VarByRef NULL VT_BYREF|VT_VARIANT hr=0x%08lx calls=%d null=%d val=%ld",
              (unsigned long)hr, obj.var_byref_calls, obj.last_byref_was_null, (long)V_I4(&res));

        ITypeInfo_Release(ti);
    }

    ITypeLib_Release(tl);
    DeleteFileW(tlb_path);
}

/* =========================================================================
 * 2. SIB-DISP-BYREF-1: DispGetParam
 * ========================================================================= */
static void test_dispgetparam(void)
{
    VARIANT args[2], res;
    VariantInit(&args[0]); V_VT(&args[0]) = VT_I4; V_I4(&args[0]) = 10;
    VariantInit(&args[1]); V_VT(&args[1]) = VT_I4; V_I4(&args[1]) = 20;
    DISPID named = 7;
    UINT argerr = 99;

    VariantInit(&res);
    HRESULT hr = DispGetParam((DISPPARAMS *)g_noacc, 0, VT_I4, &res, &argerr);
    CHECK(hr == E_INVALIDARG, "DispGetParam unmapped dp hr=0x%08lx", (unsigned long)hr);

    /* cNamedArgs > 0 with rgdispidNamedArgs == NULL MUST return E_INVALIDARG */
    DISPPARAMS dp_null_named = { args, NULL, 2, 1 };
    argerr = 99;
    hr = DispGetParam(&dp_null_named, 0, VT_I4, &res, &argerr);
    CHECK(hr == E_INVALIDARG && argerr == 0,
          "DispGetParam cNamedArgs>0 NULL rgdispidNamedArgs hr=0x%08lx argerr=%u", (unsigned long)hr, argerr);

    /* cNamedArgs > 0 with unmapped rgdispidNamedArgs */
    DISPPARAMS dp_bad_named = { args, (DISPID *)g_noacc, 2, 1 };
    argerr = 99;
    hr = DispGetParam(&dp_bad_named, 7, VT_I4, &res, &argerr);
    CHECK(hr == E_INVALIDARG, "DispGetParam unmapped rgdispidNamedArgs hr=0x%08lx", (unsigned long)hr);

    /* cArgs > 0 with unmapped rgvarg */
    DISPPARAMS dp_bad_rgv = { (VARIANT *)g_noacc, &named, 2, 1 };
    hr = DispGetParam(&dp_bad_rgv, 7, VT_I4, &res, &argerr);
    CHECK(hr == E_INVALIDARG, "DispGetParam unmapped rgvarg hr=0x%08lx", (unsigned long)hr);

    /* Unmapped / RO res and argerr */
    DISPPARAMS dp_ok = { args, &named, 2, 1 };
    hr = DispGetParam(&dp_ok, 0, VT_I4, (VARIANT *)g_noacc, &argerr);
    CHECK(FAILED(hr), "DispGetParam unmapped res hr=0x%08lx", (unsigned long)hr);

    hr = DispGetParam(&dp_ok, 0, VT_I4, (VARIANT *)g_ro, &argerr);
    CHECK(FAILED(hr), "DispGetParam RO res hr=0x%08lx", (unsigned long)hr);

    hr = DispGetParam(&dp_ok, 0, VT_I4, &res, (UINT *)g_noacc);
    CHECK(FAILED(hr), "DispGetParam unmapped argerr hr=0x%08lx", (unsigned long)hr);

    hr = DispGetParam(&dp_ok, 0, VT_I4, &res, (UINT *)g_ro);
    CHECK(FAILED(hr), "DispGetParam RO argerr hr=0x%08lx", (unsigned long)hr);

    /* Valid named & positional lookups still work */
    VariantInit(&res);
    hr = DispGetParam(&dp_ok, 7, VT_I4, &res, &argerr);
    CHECK(hr == S_OK && V_VT(&res) == VT_I4 && V_I4(&res) == 10,
          "DispGetParam valid named hr=0x%08lx val=%ld", (unsigned long)hr, (long)V_I4(&res));

    VariantInit(&res);
    hr = DispGetParam(&dp_ok, 0, VT_I4, &res, &argerr);
    CHECK(hr == S_OK && V_VT(&res) == VT_I4 && V_I4(&res) == 20,
          "DispGetParam valid pos hr=0x%08lx val=%ld", (unsigned long)hr, (long)V_I4(&res));
}

/* =========================================================================
 * 3. SIB-DISP-BYREF-1: OleFontDispTearOff::Invoke
 * ========================================================================= */
static void test_olefont_disp(void)
{
    IDispatch *fd = NULL;
    HRESULT hr = OleCreateFontIndirect(NULL, &IID_IFontDisp, (void **)&fd);
    CHECK(hr == S_OK && fd != NULL, "OleCreateFontIndirect(IFontDisp) hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !fd) return;

    VARIANT res, arg;
    DISPPARAMS dp_empty = { NULL, NULL, 0, 0 };
    DISPPARAMS dp_one = { &arg, NULL, 1, 0 };

    /* Unmapped riid, dp, rgvarg, rgdispidNamedArgs, res, ei, argerr */
    hr = IDispatch_Invoke(fd, DISPID_FONT_NAME, (REFIID)g_noacc, 0, DISPATCH_PROPERTYGET, &dp_empty, &res, NULL, NULL);
    CHECK(FAILED(hr), "OleFont Invoke unmapped riid hr=0x%08lx", (unsigned long)hr);

    hr = IDispatch_Invoke(fd, DISPID_FONT_NAME, &IID_NULL, 0, DISPATCH_PROPERTYGET, (DISPPARAMS *)g_noacc, &res, NULL, NULL);
    CHECK(hr == E_INVALIDARG, "OleFont GET unmapped dp hr=0x%08lx", (unsigned long)hr);

    hr = IDispatch_Invoke(fd, DISPID_FONT_NAME, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_empty, (VARIANT *)g_noacc, NULL, NULL);
    CHECK(FAILED(hr), "OleFont GET unmapped res hr=0x%08lx", (unsigned long)hr);

    hr = IDispatch_Invoke(fd, DISPID_FONT_NAME, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_empty, (VARIANT *)g_ro, NULL, NULL);
    CHECK(FAILED(hr), "OleFont GET RO res hr=0x%08lx", (unsigned long)hr);

    hr = IDispatch_Invoke(fd, DISPID_FONT_NAME, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_empty, &res, (EXCEPINFO *)g_ro, NULL);
    CHECK(FAILED(hr), "OleFont GET RO ei hr=0x%08lx", (unsigned long)hr);

    hr = IDispatch_Invoke(fd, DISPID_FONT_NAME, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_empty, &res, NULL, (UINT *)g_ro);
    CHECK(FAILED(hr), "OleFont GET RO argerr hr=0x%08lx", (unsigned long)hr);

    hr = IDispatch_Invoke(fd, DISPID_FONT_BOLD, &IID_NULL, 0, DISPATCH_PROPERTYPUT, (DISPPARAMS *)g_noacc, NULL, NULL, NULL);
    CHECK(hr == E_INVALIDARG, "OleFont PUT unmapped dp hr=0x%08lx", (unsigned long)hr);

    DISPPARAMS dp_bad_rgv = { (VARIANT *)g_noacc, NULL, 1, 0 };
    hr = IDispatch_Invoke(fd, DISPID_FONT_BOLD, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp_bad_rgv, NULL, NULL, NULL);
    CHECK(hr == E_INVALIDARG, "OleFont PUT unmapped rgvarg hr=0x%08lx", (unsigned long)hr);

    DISPPARAMS dp_null_named = { &arg, NULL, 1, 1 };
    VariantInit(&arg); V_VT(&arg) = VT_BOOL; V_BOOL(&arg) = VARIANT_TRUE;
    hr = IDispatch_Invoke(fd, DISPID_FONT_BOLD, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp_null_named, NULL, NULL, NULL);
    CHECK(hr == E_INVALIDARG, "OleFont PUT cNamedArgs>0 NULL rgdispidNamedArgs hr=0x%08lx", (unsigned long)hr);

    DISPPARAMS dp_bad_named = { &arg, (DISPID *)g_noacc, 1, 1 };
    hr = IDispatch_Invoke(fd, DISPID_FONT_BOLD, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp_bad_named, NULL, NULL, NULL);
    CHECK(hr == E_INVALIDARG, "OleFont PUT unmapped rgdispidNamedArgs hr=0x%08lx", (unsigned long)hr);

    /* Valid VT_BYREF|VT_VARIANT property put & get roundtrip */
    VARIANT inner;
    VariantInit(&inner); V_VT(&inner) = VT_BOOL; V_BOOL(&inner) = VARIANT_TRUE;
    VariantInit(&arg); V_VT(&arg) = VT_BYREF | VT_VARIANT; V_VARIANTREF(&arg) = &inner;
    hr = IDispatch_Invoke(fd, DISPID_FONT_BOLD, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp_one, NULL, NULL, NULL);
    CHECK(hr == S_OK, "OleFont PUT Bold VT_BYREF|VT_VARIANT hr=0x%08lx", (unsigned long)hr);

    VariantInit(&res);
    hr = IDispatch_Invoke(fd, DISPID_FONT_BOLD, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_empty, &res, NULL, NULL);
    CHECK(hr == S_OK && V_VT(&res) == VT_BOOL && V_BOOL(&res) == VARIANT_TRUE,
          "OleFont GET Bold hr=0x%08lx vt=%u val=%d", (unsigned long)hr, (unsigned)V_VT(&res), (int)V_BOOL(&res));

    IDispatch_Release(fd);
}

/* =========================================================================
 * 4. SIB-DISP-BYREF-1 + SIB-DISP-BYREF-5: OlePicDispTearOff::Invoke
 * ========================================================================= */
static void test_olepic_disp(void)
{
    HDC scr = CreateCompatibleDC(NULL);
    HBITMAP hbm = CreateCompatibleBitmap(scr, 4, 4);
    HBITMAP dst_bm = CreateCompatibleBitmap(scr, 8, 8);
    HDC dst_dc = CreateCompatibleDC(NULL);
    HGDIOBJ old_bm = SelectObject(dst_dc, dst_bm);

    PICTDESC pd;
    memset(&pd, 0, sizeof(pd));
    pd.cbSizeofstruct = sizeof(pd);
    pd.picType = PICTYPE_BITMAP;
    pd.bmp.hbitmap = hbm;

    IDispatch *pic = NULL;
    HRESULT hr = OleCreatePictureIndirect(&pd, &IID_IPictureDisp, TRUE, (void **)&pic);
    CHECK(hr == S_OK && pic != NULL, "OleCreatePictureIndirect(IPictureDisp) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && pic) {
        VARIANT res, wv, hv;
        DISPPARAMS dp_empty = { NULL, NULL, 0, 0 };

        /* SIB-DISP-BYREF-1: unprobed riid, dp, rgvarg, rgdispidNamedArgs, res, ei, argerr */
        hr = IDispatch_Invoke(pic, DISPID_PICT_WIDTH, (REFIID)g_noacc, 0, DISPATCH_PROPERTYGET, &dp_empty, &res, NULL, NULL);
        CHECK(FAILED(hr), "OlePic Invoke unmapped riid hr=0x%08lx", (unsigned long)hr);

        hr = IDispatch_Invoke(pic, DISPID_PICT_WIDTH, &IID_NULL, 0, DISPATCH_PROPERTYGET, (DISPPARAMS *)g_noacc, &res, NULL, NULL);
        CHECK(hr == E_INVALIDARG, "OlePic GET unmapped dp hr=0x%08lx", (unsigned long)hr);

        hr = IDispatch_Invoke(pic, DISPID_PICT_WIDTH, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_empty, (VARIANT *)g_noacc, NULL, NULL);
        CHECK(FAILED(hr), "OlePic GET unmapped res hr=0x%08lx", (unsigned long)hr);

        hr = IDispatch_Invoke(pic, DISPID_PICT_WIDTH, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_empty, (VARIANT *)g_ro, NULL, NULL);
        CHECK(FAILED(hr), "OlePic GET RO res hr=0x%08lx", (unsigned long)hr);

        hr = IDispatch_Invoke(pic, DISPID_PICT_WIDTH, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_empty, &res, (EXCEPINFO *)g_ro, NULL);
        CHECK(FAILED(hr), "OlePic GET RO ei hr=0x%08lx", (unsigned long)hr);

        hr = IDispatch_Invoke(pic, DISPID_PICT_WIDTH, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_empty, &res, NULL, (UINT *)g_ro);
        CHECK(FAILED(hr), "OlePic GET RO argerr hr=0x%08lx", (unsigned long)hr);

        DISPPARAMS dp_bad_rgv = { (VARIANT *)g_noacc, NULL, 10, 0 };
        hr = IDispatch_Invoke(pic, DISPID_PICT_RENDER, &IID_NULL, 0, DISPATCH_METHOD, &dp_bad_rgv, NULL, NULL, NULL);
        CHECK(hr == E_INVALIDARG, "OlePic Render unmapped rgvarg hr=0x%08lx", (unsigned long)hr);

        DISPPARAMS dp_null_named = { &res, NULL, 1, 1 };
        VariantInit(&res); V_VT(&res) = VT_I4; V_I4(&res) = 0;
        hr = IDispatch_Invoke(pic, DISPID_PICT_HPAL, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp_null_named, NULL, NULL, NULL);
        CHECK(hr == E_INVALIDARG, "OlePic PUT cNamedArgs>0 NULL rgdispidNamedArgs hr=0x%08lx", (unsigned long)hr);

        DISPPARAMS dp_bad_named = { &res, (DISPID *)g_noacc, 1, 1 };
        hr = IDispatch_Invoke(pic, DISPID_PICT_HPAL, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp_bad_named, NULL, NULL, NULL);
        CHECK(hr == E_INVALIDARG, "OlePic PUT unmapped rgdispidNamedArgs hr=0x%08lx", (unsigned long)hr);

        /* Query width & height for Render */
        VariantInit(&wv); VariantInit(&hv);
        CHECK(IDispatch_Invoke(pic, DISPID_PICT_WIDTH, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_empty, &wv, NULL, NULL) == S_OK && V_VT(&wv) == VT_I4,
              "OlePic GET Width");
        CHECK(IDispatch_Invoke(pic, DISPID_PICT_HEIGHT, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_empty, &hv, NULL, NULL) == S_OK && V_VT(&hv) == VT_I4,
              "OlePic GET Height");

        /* SIB-DISP-BYREF-5: DISPID_PICT_RENDER with VT_BYREF|VT_I4 */
        LONG vals[10] = {
            0,             /* a[0] = bounds */
            -V_I4(&hv),    /* a[1] = cySrc */
            V_I4(&wv),     /* a[2] = cxSrc */
            V_I4(&hv),     /* a[3] = ySrc */
            0,             /* a[4] = xSrc */
            4,             /* a[5] = cy */
            4,             /* a[6] = cx */
            0,             /* a[7] = y */
            0,             /* a[8] = x */
            (LONG)(intptr_t)dst_dc /* a[9] = hdc */
        };
        VARIANT rargs[10];
        for (int i = 0; i < 10; i++) {
            VariantInit(&rargs[i]);
            V_VT(&rargs[i]) = VT_BYREF | VT_I4;
            V_I4REF(&rargs[i]) = &vals[i];
        }
        DISPPARAMS dp_render = { rargs, NULL, 10, 0 };
        hr = IDispatch_Invoke(pic, DISPID_PICT_RENDER, &IID_NULL, 0, DISPATCH_METHOD, &dp_render, NULL, NULL, NULL);
        CHECK(hr == S_OK, "SIB-DISP-BYREF-5 OlePic Render VT_BYREF|VT_I4 hr=0x%08lx", (unsigned long)hr);

        /* SIB-DISP-BYREF-5: DISPID_PICT_RENDER with VT_BYREF|VT_VARIANT + VT_I2 + VT_EMPTY */
        VARIANT inners[10];
        for (int i = 0; i < 10; i++) {
            VariantInit(&inners[i]);
            if (i == 0) {
                V_VT(&inners[i]) = VT_EMPTY; /* bounds */
            } else if (i >= 5 && i <= 8) {
                V_VT(&inners[i]) = VT_I2;
                V_I2(&inners[i]) = (SHORT)vals[i];
            } else {
                V_VT(&inners[i]) = VT_I4;
                V_I4(&inners[i]) = vals[i];
            }
            VariantInit(&rargs[i]);
            V_VT(&rargs[i]) = VT_BYREF | VT_VARIANT;
            V_VARIANTREF(&rargs[i]) = &inners[i];
        }
        hr = IDispatch_Invoke(pic, DISPID_PICT_RENDER, &IID_NULL, 0, DISPATCH_METHOD, &dp_render, NULL, NULL, NULL);
        CHECK(hr == S_OK, "SIB-DISP-BYREF-5 OlePic Render VT_BYREF|VT_VARIANT + VT_I2 hr=0x%08lx", (unsigned long)hr);

        /* Non-convertible string arg -> DISP_E_TYPEMISMATCH + argerr */
        VARIANT bad_str;
        VariantInit(&bad_str); V_VT(&bad_str) = VT_BSTR; V_BSTR(&bad_str) = SysAllocString(L"not-a-number");
        rargs[3] = bad_str;
        UINT argerr = 99;
        hr = IDispatch_Invoke(pic, DISPID_PICT_RENDER, &IID_NULL, 0, DISPATCH_METHOD, &dp_render, NULL, NULL, &argerr);
        CHECK(hr == DISP_E_TYPEMISMATCH && argerr == 3,
              "OlePic Render bad string hr=0x%08lx argerr=%u", (unsigned long)hr, argerr);
        SysFreeString(V_BSTR(&bad_str));

        /* Unreadable VT_BYREF|VT_I4 in Render -> FAILED, no crash */
        VariantInit(&rargs[3]);
        V_VT(&rargs[3]) = VT_BYREF | VT_I4;
        V_I4REF(&rargs[3]) = (LONG *)g_noacc;
        hr = IDispatch_Invoke(pic, DISPID_PICT_RENDER, &IID_NULL, 0, DISPATCH_METHOD, &dp_render, NULL, NULL, NULL);
        CHECK(FAILED(hr), "OlePic Render unmapped VT_BYREF|VT_I4 hr=0x%08lx", (unsigned long)hr);

        IDispatch_Release(pic);
    }

    SelectObject(dst_dc, old_bm);
    DeleteDC(dst_dc);
    DeleteObject(dst_bm);
    DeleteDC(scr);
}

/* =========================================================================
 * 5. SIB-DISP-BYREF-1 + SIB-DISP-BYREF-15: CreateDispTypeInfo::Invoke
 * ========================================================================= */
static void test_create_disp_typeinfo(void)
{
    PARAMDATA p_vv = { L"v", VT_VARIANT };
    PARAMDATA p_vr = { L"p", VT_BYREF | VT_VARIANT };
    PARAMDATA p_i4 = { L"x", VT_I4 };
    METHODDATA mds[3] = {
        { L"VarByVal", &p_vv, 1, 0, CC_STDCALL, 1, DISPATCH_METHOD, VT_I4 },
        { L"VarByRef", &p_vr, 2, 1, CC_STDCALL, 1, DISPATCH_METHOD, VT_I4 },
        { L"Mul3",     &p_i4, 3, 2, CC_STDCALL, 1, DISPATCH_METHOD, VT_I4 },
    };
    INTERFACEDATA idata = { mds, 3 };
    ITypeInfo *dti = NULL;
    HRESULT hr = CreateDispTypeInfo(&idata, 0x409, &dti);
    CHECK(hr == S_OK && dti != NULL, "CreateDispTypeInfo hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !dti) return;

    B1Target obj;
    memset(&obj, 0, sizeof(obj));
    obj.vtbl = g_dti_vtbl;

    VARIANT arg, res;
    VariantInit(&arg); V_VT(&arg) = VT_I4; V_I4(&arg) = 14;
    DISPPARAMS dp_ok = { &arg, NULL, 1, 0 };

    /* Baseline valid call */
    VariantInit(&res);
    hr = ITypeInfo_Invoke(dti, &obj, 3, DISPATCH_METHOD, &dp_ok, &res, NULL, NULL);
    CHECK(hr == S_OK && V_VT(&res) == VT_I4 && V_I4(&res) == 42,
          "DTI baseline Mul3 hr=0x%08lx val=%ld", (unsigned long)hr, (long)V_I4(&res));

    /* SIB-DISP-BYREF-1: unprobed pDispParams, rgvarg, rgdispidNamedArgs, pVarResult, ei, puArgErr */
    hr = ITypeInfo_Invoke(dti, &obj, 3, DISPATCH_METHOD, (DISPPARAMS *)g_noacc, &res, NULL, NULL);
    CHECK(hr == E_INVALIDARG, "DTI unmapped dp hr=0x%08lx", (unsigned long)hr);

    DISPPARAMS dp_bad_rgv = { (VARIANT *)g_noacc, NULL, 1, 0 };
    hr = ITypeInfo_Invoke(dti, &obj, 3, DISPATCH_METHOD, &dp_bad_rgv, &res, NULL, NULL);
    CHECK(hr == E_INVALIDARG, "DTI unmapped rgvarg hr=0x%08lx", (unsigned long)hr);

    DISPPARAMS dp_null_named = { &arg, NULL, 1, 1 };
    hr = ITypeInfo_Invoke(dti, &obj, 3, DISPATCH_METHOD, &dp_null_named, &res, NULL, NULL);
    CHECK(hr == E_INVALIDARG, "DTI cNamedArgs>0 NULL rgdispidNamedArgs hr=0x%08lx", (unsigned long)hr);

    DISPPARAMS dp_gt_named = { &arg, NULL, 1, 2 };
    hr = ITypeInfo_Invoke(dti, &obj, 3, DISPATCH_METHOD, &dp_gt_named, &res, NULL, NULL);
    CHECK(hr == E_INVALIDARG, "DTI cNamedArgs>cArgs hr=0x%08lx", (unsigned long)hr);

    DISPPARAMS dp_bad_named = { &arg, (DISPID *)g_noacc, 1, 1 };
    hr = ITypeInfo_Invoke(dti, &obj, 3, DISPATCH_METHOD, &dp_bad_named, &res, NULL, NULL);
    CHECK(hr == E_INVALIDARG, "DTI unmapped rgdispidNamedArgs hr=0x%08lx", (unsigned long)hr);

    hr = ITypeInfo_Invoke(dti, &obj, 3, DISPATCH_METHOD, &dp_ok, (VARIANT *)g_ro, NULL, NULL);
    CHECK(FAILED(hr), "DTI RO res hr=0x%08lx", (unsigned long)hr);

    hr = ITypeInfo_Invoke(dti, &obj, 3, DISPATCH_METHOD, &dp_ok, &res, (EXCEPINFO *)g_noacc, NULL);
    CHECK(FAILED(hr), "DTI unmapped ei hr=0x%08lx", (unsigned long)hr);

    hr = ITypeInfo_Invoke(dti, &obj, 3, DISPATCH_METHOD, &dp_ok, &res, (EXCEPINFO *)g_ro, NULL);
    CHECK(FAILED(hr), "DTI RO ei hr=0x%08lx", (unsigned long)hr);

    hr = ITypeInfo_Invoke(dti, &obj, 3, DISPATCH_METHOD, &dp_ok, &res, NULL, (UINT *)g_noacc);
    CHECK(FAILED(hr), "DTI unmapped argerr hr=0x%08lx", (unsigned long)hr);

    hr = ITypeInfo_Invoke(dti, &obj, 3, DISPATCH_METHOD, &dp_ok, &res, NULL, (UINT *)g_ro);
    CHECK(FAILED(hr), "DTI RO argerr hr=0x%08lx", (unsigned long)hr);

    /* SIB-DISP-BYREF-15: by-value VT_VARIANT receiving {VT_BYREF|VT_VARIANT, pvarVal=NULL} & cycle */
    VariantInit(&arg);
    V_VT(&arg) = VT_BYREF | VT_VARIANT;
    V_VARIANTREF(&arg) = NULL;
    obj.var_byval_calls = 0;
    UINT argerr = 99;
    VariantInit(&res);
    hr = ITypeInfo_Invoke(dti, &obj, 1, DISPATCH_METHOD, &dp_ok, &res, NULL, &argerr);
    CHECK(hr == E_INVALIDARG && obj.var_byval_calls == 0 && argerr == 0,
          "DTI VarByVal NULL VT_BYREF|VT_VARIANT hr=0x%08lx calls=%d argerr=%u",
          (unsigned long)hr, obj.var_byval_calls, argerr);

    /* Cyclic VT_BYREF|VT_VARIANT -> itself into by-value VT_VARIANT */
    VariantInit(&arg);
    V_VT(&arg) = VT_BYREF | VT_VARIANT;
    V_VARIANTREF(&arg) = &arg;
    obj.var_byval_calls = 0;
    argerr = 99;
    hr = ITypeInfo_Invoke(dti, &obj, 1, DISPATCH_METHOD, &dp_ok, &res, NULL, &argerr);
    CHECK(hr == E_INVALIDARG && obj.var_byval_calls == 0 && argerr == 0,
          "DTI VarByVal cyclic VT_BYREF|VT_VARIANT hr=0x%08lx calls=%d argerr=%u",
          (unsigned long)hr, obj.var_byval_calls, argerr);

    /* Valid VT_BYREF|VT_VARIANT -> VT_I4(55) into by-value VT_VARIANT */
    VARIANT inner;
    VariantInit(&inner); V_VT(&inner) = VT_I4; V_I4(&inner) = 55;
    VariantInit(&arg); V_VT(&arg) = VT_BYREF | VT_VARIANT; V_VARIANTREF(&arg) = &inner;
    obj.var_byval_calls = 0;
    VariantInit(&res);
    hr = ITypeInfo_Invoke(dti, &obj, 1, DISPATCH_METHOD, &dp_ok, &res, NULL, NULL);
    CHECK(hr == S_OK && obj.var_byval_calls == 1 && obj.last_byval_vt == VT_I4 && V_I4(&res) == 55,
          "DTI VarByVal valid VT_BYREF|VT_VARIANT hr=0x%08lx calls=%d vt=%u val=%ld",
          (unsigned long)hr, obj.var_byval_calls, (unsigned)obj.last_byval_vt, (long)V_I4(&res));

    /* MFC VTS_PVARIANT parity: VT_BYREF|VT_VARIANT target with NULL pvarVal -> S_OK, NULL */
    VariantInit(&arg);
    V_VT(&arg) = VT_BYREF | VT_VARIANT;
    V_VARIANTREF(&arg) = NULL;
    obj.var_byref_calls = 0;
    obj.last_byref_was_null = 0;
    VariantInit(&res);
    hr = ITypeInfo_Invoke(dti, &obj, 2, DISPATCH_METHOD, &dp_ok, &res, NULL, NULL);
    CHECK(hr == S_OK && obj.var_byref_calls == 1 && obj.last_byref_was_null == 1 && V_I4(&res) == 777,
          "DTI VarByRef NULL VT_BYREF|VT_VARIANT hr=0x%08lx calls=%d null=%d val=%ld",
          (unsigned long)hr, obj.var_byref_calls, obj.last_byref_was_null, (long)V_I4(&res));

    ITypeInfo_Release(dti);
}

/* =========================================================================
 * 6. SIB-ELIDED-MALLOC-19: WritePrivateProfileStructW
 * ========================================================================= */
static void test_profile_struct(void)
{
    WCHAR tmp_dir[MAX_PATH], ini_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(ini_path, L"%ssib_elided_malloc_19_%lu.ini", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(ini_path);

    BYTE payload[32], got[32];
    for (int i = 0; i < 32; i++) payload[i] = (BYTE)(i * 7 + 3);
    memset(got, 0, sizeof(got));

    BOOL ok = WritePrivateProfileStructW(L"Sec", L"Key", payload, sizeof(payload), ini_path);
    CHECK(ok == TRUE, "WritePrivateProfileStructW normal ok=%d err=%lu", (int)ok, (unsigned long)GetLastError());

    ok = GetPrivateProfileStructW(L"Sec", L"Key", got, sizeof(got), ini_path);
    CHECK(ok == TRUE && memcmp(payload, got, sizeof(payload)) == 0,
          "GetPrivateProfileStructW roundtrip ok=%d", (int)ok);

    /* Unmapped data buffer -> FALSE + ERROR_NOACCESS */
    SetLastError(0);
    ok = WritePrivateProfileStructW(L"Sec", L"Bad", g_noacc, 16, ini_path);
    CHECK(ok == FALSE && GetLastError() == ERROR_NOACCESS,
          "WritePrivateProfileStructW unmapped ok=%d err=%lu", (int)ok, (unsigned long)GetLastError());

    /* Huge size beyond limit -> FALSE (no abort) */
    SetLastError(0);
    ok = WritePrivateProfileStructW(L"Sec", L"Huge", payload, 0x7FFFFFFFu, ini_path);
    CHECK(ok == FALSE && GetLastError() == ERROR_BAD_LENGTH,
          "WritePrivateProfileStructW huge size ok=%d err=%lu", (int)ok, (unsigned long)GetLastError());

    DeleteFileW(ini_path);
}

int main(void)
{
    CoInitialize(NULL);

    g_noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    if (g_ro) VirtualProtect(g_ro, 4096, PAGE_READONLY, &oldp);
    CHECK(g_noacc != NULL && g_ro != NULL, "VirtualAlloc guard pages");

    test_typelib_invoke();
    test_dispgetparam();
    test_olefont_disp();
    test_olepic_disp();
    test_create_disp_typeinfo();
    test_profile_struct();

    if (g_noacc) VirtualFree(g_noacc, 0, MEM_RELEASE);
    if (g_ro) VirtualFree(g_ro, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail == 0) {
        printf("TEST_SIB_DISP_BYREF_B1_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("TEST_SIB_DISP_BYREF_B1_1440 FAILED (%d failed, %d passed)\n", g_fail, g_pass);
    return 1;
}
