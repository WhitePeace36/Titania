/*
 * Wave BI Phase-1 tail-2 regression test (Win11 10.0.26100):
 *  - oleaut32!CreateStdDispatch always returns a separate inner IUnknown
 *    (distinct from IDispatch: (IUnknown *)disp != unk) even when outer == NULL,
 *    while preserving COM identity (disp->QI(IID_IUnknown) == unk), NULL-REFIID
 *    and NULL-ppv E_POINTER guards, IDispatch Invoke, and aggregated outer
 *    delegation.
 */
#define COBJMACROS
#include <windows.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    int qi_calls;
    int addref_calls;
    int release_calls;
} OuterUnk;

static HRESULT STDMETHODCALLTYPE outer_qi(IUnknown *iface, REFIID riid, void **ppv)
{
    OuterUnk *o = (OuterUnk *)iface;
    o->qi_calls++;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        o->refs++;
        *ppv = iface;
        return S_OK;
    }
    return 0x80010003;
}
static ULONG STDMETHODCALLTYPE outer_addref(IUnknown *iface)
{
    OuterUnk *o = (OuterUnk *)iface;
    o->addref_calls++;
    return (ULONG)++o->refs;
}
static ULONG STDMETHODCALLTYPE outer_release(IUnknown *iface)
{
    OuterUnk *o = (OuterUnk *)iface;
    o->release_calls++;
    return (ULONG)--o->refs;
}
static const IUnknownVtbl g_outer_vtbl = { outer_qi, outer_addref, outer_release };

typedef struct TargetObj TargetObj;
typedef struct {
    LONG (STDMETHODCALLTYPE *Add42)(TargetObj *self, LONG x);
} TargetVtbl;
struct TargetObj {
    const TargetVtbl *lpVtbl;
    int calls;
};
static LONG STDMETHODCALLTYPE target_add42(TargetObj *self, LONG x)
{
    self->calls++;
    return x + 42;
}
static const TargetVtbl g_target_vtbl = { target_add42 };

static const IID IID_Bogus_1439 =
    { 0x77b11439, 0x41a2, 0x4d3c, { 0x91, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } };

int main(void)
{
    static PARAMDATA pdata[1] = { { L"x", VT_I4 } };
    static METHODDATA mdata[1] = {
        { L"Add42", pdata, 100, 0, CC_STDCALL, 1, DISPATCH_METHOD, VT_I4 }
    };
    static INTERFACEDATA idata = { mdata, 1 };

    ITypeInfo *ti = NULL;
    HRESULT hr = CreateDispTypeInfo(&idata, LOCALE_NEUTRAL, &ti);
    CHECK(hr == S_OK && ti != NULL, "CreateDispTypeInfo hr=%#lx", (unsigned long)hr);
    if (!ti) return 1;

    TargetObj target = { &g_target_vtbl, 0 };

    /* 1. Invalid args; *out is left alone (Windows 11, test_wave_bi_p1_tail2:94/96) */
    IUnknown *unk = (IUnknown *)(ULONG_PTR)0xdead;
    CHECK(CreateStdDispatch(NULL, NULL, NULL, NULL) == E_INVALIDARG, "all-NULL");
    CHECK(CreateStdDispatch(NULL, &target, NULL, &unk) == E_INVALIDARG && unk == (IUnknown *)(ULONG_PTR)0xdead, "NULL ti");
    unk = (IUnknown *)(ULONG_PTR)0xdead;
    CHECK(CreateStdDispatch(NULL, NULL, ti, &unk) == E_INVALIDARG && unk == (IUnknown *)(ULONG_PTR)0xdead, "NULL self");

    /* 2. Non-aggregated: separate inner IUnknown, distinct from IDispatch, COM identity intact */
    hr = CreateStdDispatch(NULL, &target, ti, &unk);
    CHECK(hr == S_OK && unk != NULL, "CreateStdDispatch(NULL) hr=%#lx", (unsigned long)hr);

    IDispatch *disp = NULL;
    hr = IUnknown_QueryInterface(unk, &IID_IDispatch, (void **)&disp);
    CHECK(hr == S_OK && disp != NULL, "unk->QI(IDispatch) hr=%#lx", (unsigned long)hr);
    CHECK((IUnknown *)disp != unk, "non-agg IDispatch (%p) must differ from inner IUnknown (%p)",
          (void *)disp, (void *)unk);

    IUnknown *u1 = NULL, *u2 = NULL;
    CHECK(IUnknown_QueryInterface(unk, &IID_IUnknown, (void **)&u1) == S_OK && u1 == unk,
          "unk->QI(IUnknown) u1=%p unk=%p", (void *)u1, (void *)unk);
    CHECK(IDispatch_QueryInterface(disp, &IID_IUnknown, (void **)&u2) == S_OK && u2 == unk,
          "disp->QI(IUnknown) COM identity u2=%p unk=%p", (void *)u2, (void *)unk);

    IDispatch *disp2 = NULL;
    CHECK(IDispatch_QueryInterface(disp, &IID_IDispatch, (void **)&disp2) == S_OK && disp2 == disp,
          "disp->QI(IDispatch) disp2=%p disp=%p", (void *)disp2, (void *)disp);

    /* Unknown IID + NULL REFIID / NULL ppv guards on both interfaces */
    void *pv = (void *)(ULONG_PTR)0x1;
    CHECK(IDispatch_QueryInterface(disp, &IID_Bogus_1439, &pv) == E_NOINTERFACE && pv == NULL,
          "disp->QI(bogus)");
    pv = (void *)(ULONG_PTR)0x1;
    CHECK(IUnknown_QueryInterface(unk, &IID_Bogus_1439, &pv) == E_NOINTERFACE && pv == NULL,
          "unk->QI(bogus)");
    pv = (void *)(ULONG_PTR)0x1;
    CHECK(IDispatch_QueryInterface(disp, (REFIID)NULL, &pv) == E_POINTER && pv == NULL,
          "disp->QI(NULL iid)");
    pv = (void *)(ULONG_PTR)0x1;
    CHECK(IUnknown_QueryInterface(unk, (REFIID)NULL, &pv) == E_POINTER && pv == NULL,
          "unk->QI(NULL iid)");
    CHECK(IDispatch_QueryInterface(disp, &IID_IUnknown, NULL) == E_POINTER, "disp->QI(NULL out)");
    CHECK(IUnknown_QueryInterface(unk, &IID_IUnknown, NULL) == E_POINTER, "unk->QI(NULL out)");

    /* IDispatch functionality via Invoke */
    UINT tic = 99;
    CHECK(IDispatch_GetTypeInfoCount(disp, &tic) == S_OK && tic == 1, "GetTypeInfoCount=%u", tic);
    LPOLESTR name = L"Add42";
    DISPID did = -1;
    hr = IDispatch_GetIDsOfNames(disp, &IID_NULL, &name, 1, LOCALE_NEUTRAL, &did);
    CHECK(hr == S_OK && did == 100, "GetIDsOfNames hr=%#lx did=%ld", (unsigned long)hr, (long)did);
    VARIANT arg, res;
    VariantInit(&arg);
    VariantInit(&res);
    V_VT(&arg) = VT_I4;
    V_I4(&arg) = 8;
    DISPPARAMS dp = { &arg, NULL, 1, 0 };
    hr = IDispatch_Invoke(disp, did, &IID_NULL, LOCALE_NEUTRAL, DISPATCH_METHOD, &dp, &res, NULL, NULL);
    CHECK(hr == S_OK && V_VT(&res) == VT_I4 && V_I4(&res) == 50 && target.calls == 1,
          "Invoke hr=%#lx vt=%u val=%ld calls=%d", (unsigned long)hr, V_VT(&res), (long)V_I4(&res), target.calls);

    IDispatch_Release(disp2);
    IUnknown_Release(u2);
    IUnknown_Release(u1);
    IDispatch_Release(disp);
    CHECK(IUnknown_Release(unk) == 0, "final non-agg Release");

    /* 3. Aggregated: outer delegation & separate inner IUnknown */
    OuterUnk outer = { &g_outer_vtbl, 1, 0, 0, 0 };
    unk = NULL;
    hr = CreateStdDispatch((IUnknown *)&outer, &target, ti, &unk);
    CHECK(hr == S_OK && unk != NULL, "CreateStdDispatch(outer) hr=%#lx", (unsigned long)hr);

    disp = NULL;
    hr = IUnknown_QueryInterface(unk, &IID_IDispatch, (void **)&disp);
    CHECK(hr == S_OK && disp != NULL && (IUnknown *)disp != unk, "agg unk->QI(IDispatch)");
    CHECK(outer.addref_calls == 1, "agg outer AddRef=%d", outer.addref_calls);

    disp2 = (IDispatch *)(ULONG_PTR)0x1;
    hr = IDispatch_QueryInterface(disp, &IID_IDispatch, (void **)&disp2);
    CHECK(hr == (HRESULT)0x80010003 && disp2 == NULL, "agg disp->QI(IDispatch) hr=%#lx", (unsigned long)hr);

    u2 = NULL;
    hr = IDispatch_QueryInterface(disp, &IID_IUnknown, (void **)&u2);
    CHECK(hr == S_OK && u2 == (IUnknown *)&outer, "agg disp->QI(IUnknown) u2=%p", (void *)u2);
    IUnknown_Release(u2);

    IDispatch_Release(disp);
    CHECK(outer.release_calls == 2 && outer.refs == 1,
          "agg outer release=%d refs=%ld", outer.release_calls, (long)outer.refs);
    CHECK(IUnknown_Release(unk) == 0, "final agg Release");

    ITypeInfo_Release(ti);
    if (g_fail) return 1;
    printf("TEST_WAVE_BI_P1_TAIL2_1439 OK\n");
    return 0;
}
