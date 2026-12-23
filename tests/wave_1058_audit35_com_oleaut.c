/* Wave 1058: Deep Audit #35 (COM activation, OLE Automation, type libraries):
 *   - CoCreateInstance(Ex): a class factory's success code (S_FALSE) with an object is success; the object was
 *     dropped unreleased (leak) and S_FALSE returned with a NULL pointer. Success without an object fails.
 *   - ITypeInfo::Invoke: an interface argument in a VT_VARIANT | VT_BYREF that points at itself (or a cycle)
 *     recursed until the stack overflowed; one level is followed, as VariantCopyInd.
 *   - SafeArrayGetUBound wraps like Windows' LONG + ULONG (was a signed overflow).
 *   - RegisterActiveObject / GetActiveObject / RevokeActiveObject still work (their name allocation is checked).
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <olectl.h>
#include <oleauto.h>
#include <stdio.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)

/* ---- an object and a class factory whose CreateInstance returns g_cf_hr */
static LONG g_live;
typedef struct { IUnknown IUnknown_iface; LONG ref; } Obj;
static HRESULT WINAPI obj_qi(IUnknown *i, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = i; IUnknown_AddRef(i); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI obj_addref(IUnknown *i) { return InterlockedIncrement(&((Obj *)i)->ref); }
static ULONG WINAPI obj_release(IUnknown *i)
{
    Obj *o = (Obj *)i;
    LONG r = InterlockedDecrement(&o->ref);
    if (!r) { HeapFree(GetProcessHeap(), 0, o); InterlockedDecrement(&g_live); }
    return r;
}
static IUnknownVtbl obj_vtbl = { obj_qi, obj_addref, obj_release };

static HRESULT g_cf_hr;
static BOOL g_cf_null;
static HRESULT WINAPI cf_qi(IClassFactory *i, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IClassFactory)) { *out = i; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cf_addref(IClassFactory *i) { return 2; }
static ULONG WINAPI cf_release(IClassFactory *i) { return 1; }
static HRESULT WINAPI cf_create(IClassFactory *i, IUnknown *outer, REFIID iid, void **out)
{
    if (g_cf_null || FAILED(g_cf_hr)) { *out = NULL; return g_cf_hr; }
    Obj *o = HeapAlloc(GetProcessHeap(), 0, sizeof *o);
    o->IUnknown_iface.lpVtbl = &obj_vtbl;
    o->ref = 1;
    InterlockedIncrement(&g_live);
    HRESULT hr = IUnknown_QueryInterface(&o->IUnknown_iface, iid, out);
    IUnknown_Release(&o->IUnknown_iface);
    return FAILED(hr) ? hr : g_cf_hr;
}
static HRESULT WINAPI cf_lock(IClassFactory *i, BOOL l) { return S_OK; }
static IClassFactoryVtbl cf_vtbl = { cf_qi, cf_addref, cf_release, cf_create, cf_lock };
static IClassFactory g_cf = { &cf_vtbl };
static const CLSID CLSID_A35 = { 0x7a35c0de, 0x1058, 0x4a35, { 0x9e, 0x10, 0x58, 0x00, 0x00, 0x00, 0x00, 0x35 } };

static void test_create_success_codes(void)
{
    DWORD cookie = 0;
    HRESULT hr = CoRegisterClassObject(&CLSID_A35, (IUnknown *)&g_cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(hr == S_OK, "CoRegisterClassObject %#lx", hr);
    if (hr != S_OK) return;

    g_cf_hr = S_FALSE; g_cf_null = FALSE;
    IUnknown *u = NULL;
    hr = CoCreateInstance(&CLSID_A35, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u);
    CHECK(SUCCEEDED(hr) && u, "S_FALSE factory: CoCreateInstance %#lx %p", hr, u);
    if (u) IUnknown_Release(u);
    CHECK(g_live == 0, "S_FALSE factory: %ld objects left", g_live);

    MULTI_QI mq[2] = { { &IID_IUnknown, NULL, E_FAIL }, { &IID_IUnknown, NULL, E_FAIL } };
    hr = CoCreateInstanceEx(&CLSID_A35, NULL, CLSCTX_INPROC_SERVER, NULL, 1, mq);
    CHECK(SUCCEEDED(hr) && mq[0].pItf && mq[0].hr == S_OK, "S_FALSE factory: CoCreateInstanceEx(1) %#lx %p %#lx", hr, mq[0].pItf, mq[0].hr);
    if (mq[0].pItf) IUnknown_Release(mq[0].pItf);
    mq[0].pItf = NULL;
    hr = CoCreateInstanceEx(&CLSID_A35, NULL, CLSCTX_INPROC_SERVER, NULL, 2, mq);
    CHECK(hr == S_OK && mq[0].pItf && mq[1].pItf, "S_FALSE factory: CoCreateInstanceEx(2) %#lx", hr);
    for (int i = 0; i < 2; i++) if (mq[i].pItf) IUnknown_Release(mq[i].pItf);
    CHECK(g_live == 0, "S_FALSE factory, Ex: %ld objects left", g_live);

    g_cf_null = TRUE;   /* success without an object: a failure, never S_OK with NULL */
    u = (IUnknown *)(ULONG_PTR)1;
    hr = CoCreateInstance(&CLSID_A35, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u);
    CHECK(FAILED(hr) && !u, "NULL object: CoCreateInstance %#lx %p", hr, u);

    g_cf_null = FALSE; g_cf_hr = E_OUTOFMEMORY;
    u = (IUnknown *)(ULONG_PTR)1;
    hr = CoCreateInstance(&CLSID_A35, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u);
    CHECK(hr == E_OUTOFMEMORY && !u, "failing factory: CoCreateInstance %#lx %p", hr, u);

    g_cf_hr = S_OK;
    hr = CoCreateInstance(&CLSID_A35, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u);
    CHECK(hr == S_OK && u, "S_OK factory: %#lx", hr);
    if (u) IUnknown_Release(u);
    CHECK(g_live == 0, "S_OK factory: %ld objects left", g_live);
    CHECK(CoRevokeClassObject(cookie) == S_OK, "revoke");
}

/* ---- ITypeInfo::Invoke of IFont::IsEqual([in] IFont *) with by-reference variant cycles */
static void test_invoke_byref_cycle(void)
{
    ITypeLib *tl = NULL;
    ITypeInfo *ti = NULL;
    IFont *font = NULL;
    HRESULT hr = LoadTypeLibEx(L"stdole2.tlb", REGKIND_NONE, &tl);
    CHECK(hr == S_OK && tl, "LoadTypeLibEx(stdole2) %#lx", hr);
    if (!tl) return;
    hr = ITypeLib_GetTypeInfoOfGuid(tl, &IID_IFont, &ti);
    CHECK(hr == S_OK && ti, "IFont type info %#lx", hr);
    CHECK(OleCreateFontIndirect(NULL, &IID_IFont, (void **)&font) == S_OK && font, "OleCreateFontIndirect");
    if (!ti || !font) goto done;
    WCHAR name[] = L"IsEqual";
    LPOLESTR names[1] = { name };
    MEMBERID id = MEMBERID_NIL;
    CHECK(ITypeInfo_GetIDsOfNames(ti, names, 1, &id) == S_OK, "GetIDsOfNames(IsEqual)");

    VARIANT a, b, res;
    DISPPARAMS dp = { &a, NULL, 1, 0 };
    UINT argerr = 0;
    /* a variant that refers to itself */
    V_VT(&a) = VT_VARIANT | VT_BYREF; V_VARIANTREF(&a) = &a;
    VariantInit(&res);
    hr = ITypeInfo_Invoke(ti, font, id, DISPATCH_METHOD, &dp, &res, NULL, &argerr);
    CHECK(hr == DISP_E_TYPEMISMATCH, "self-referencing VT_VARIANT|VT_BYREF: %#lx", hr);
    /* a cycle of two */
    V_VT(&a) = VT_VARIANT | VT_BYREF; V_VARIANTREF(&a) = &b;
    V_VT(&b) = VT_VARIANT | VT_BYREF; V_VARIANTREF(&b) = &a;
    hr = ITypeInfo_Invoke(ti, font, id, DISPATCH_METHOD, &dp, &res, NULL, &argerr);
    CHECK(hr == DISP_E_TYPEMISMATCH, "VT_VARIANT|VT_BYREF cycle: %#lx", hr);
    /* one level still works: a by-reference variant holding the font */
    V_VT(&b) = VT_UNKNOWN; V_UNKNOWN(&b) = (IUnknown *)font;
    hr = ITypeInfo_Invoke(ti, font, id, DISPATCH_METHOD, &dp, &res, NULL, &argerr);
    CHECK(SUCCEEDED(hr), "one level of VT_VARIANT|VT_BYREF: %#lx", hr);
    VariantClear(&res);
done:
    if (font) IFont_Release(font);
    if (ti) ITypeInfo_Release(ti);
    ITypeLib_Release(tl);
}

static void test_ubound_wrap(void)
{
    LONG ub = 0;
    SAFEARRAY *sa = SafeArrayCreateVector(VT_UI1, 0x7FFFFFFF, 2);
    CHECK(sa != NULL, "SafeArrayCreateVector(lbound INT_MAX)");
    if (sa) {
        /* outside a LONG: an error, not a wrapped bound (Windows 11, wave_1058:157/163) */
        CHECK(SafeArrayGetUBound(sa, 1, &ub) == DISP_E_OVERFLOW, "UBound past INT_MAX: %ld", ub);
        SafeArrayDestroy(sa);
    }
    sa = SafeArrayCreateVector(VT_UI1, (LONG)0x80000000, 0);
    CHECK(sa != NULL, "SafeArrayCreateVector(lbound INT_MIN, 0)");
    if (sa) {
        CHECK(SafeArrayGetUBound(sa, 1, &ub) == DISP_E_OVERFLOW, "UBound below INT_MIN: %ld", ub);
        CHECK(SafeArrayGetUBound(sa, 2, &ub) == DISP_E_BADINDEX, "dimension 2");
        CHECK(SafeArrayGetUBound(sa, 1, NULL) == E_INVALIDARG, "NULL out");
        SafeArrayDestroy(sa);
    }
    CHECK(SafeArrayGetUBound(NULL, 1, &ub) == E_INVALIDARG, "NULL array");
}

static void test_active_object(void)
{
    DWORD reg = 0;
    Obj *o = HeapAlloc(GetProcessHeap(), 0, sizeof *o);
    o->IUnknown_iface.lpVtbl = &obj_vtbl; o->ref = 1;
    InterlockedIncrement(&g_live);
    CHECK(RegisterActiveObject(&o->IUnknown_iface, &CLSID_A35, ACTIVEOBJECT_STRONG, &reg) == S_OK && reg, "RegisterActiveObject");
    IUnknown *u = NULL;
    CHECK(GetActiveObject(&CLSID_A35, NULL, &u) == S_OK && u == &o->IUnknown_iface, "GetActiveObject %p", u);
    if (u) IUnknown_Release(u);
    CHECK(RevokeActiveObject(reg, NULL) == S_OK, "RevokeActiveObject");
    u = (IUnknown *)(ULONG_PTR)1;
    CHECK(GetActiveObject(&CLSID_A35, NULL, &u) == MK_E_UNAVAILABLE && !u, "revoked: GetActiveObject");
    IUnknown_Release(&o->IUnknown_iface);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_create_success_codes();
    test_invoke_byref_cycle();
    test_ubound_wrap();
    test_active_object();
    CoUninitialize();
    if (g_fail) { printf("WAVE_1058 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1058 OK\n");
    return 0;
}
