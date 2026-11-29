/* An in-process COM server for tests/comrt.c: one class whose ITestAdd interface adds two numbers,
 * with aggregation support, DllGetClassObject and DllCanUnloadNow. */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <stddef.h>

/* {6D1F4A60-3C2B-4E59-9A1E-2B7C5D9E0F11} */
static const GUID CLSID_TestAdd = { 0x6d1f4a60, 0x3c2b, 0x4e59, { 0x9a, 0x1e, 0x2b, 0x7c, 0x5d, 0x9e, 0x0f, 0x11 } };
/* {6D1F4A61-3C2B-4E59-9A1E-2B7C5D9E0F11} */
static const GUID IID_ITestAdd = { 0x6d1f4a61, 0x3c2b, 0x4e59, { 0x9a, 0x1e, 0x2b, 0x7c, 0x5d, 0x9e, 0x0f, 0x11 } };

static LONG objects, locks;

typedef struct obj obj;
typedef struct { HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *);
                 int (WINAPI *Add)(void *, int, int); } add_vtbl;
struct obj {
    const IUnknownVtbl *inner_vtbl;        /* the non-delegating IUnknown */
    const add_vtbl *add;                   /* ITestAdd, delegating to the controlling unknown */
    IUnknown *outer;                       /* the controlling unknown: the outer object or the inner one */
    LONG refs;
};
#define FROM_INNER(p) ((obj *)(p))
#define FROM_ADD(p) ((obj *)((char *)(p) - offsetof(obj, add)))

static HRESULT WINAPI inner_qi(IUnknown *u, REFIID iid, void **out)
{
    obj *o = FROM_INNER(u);
    if (IsEqualGUID(iid, &IID_IUnknown)) *out = &o->inner_vtbl;
    else if (IsEqualGUID(iid, &IID_ITestAdd)) *out = &o->add;
    else { *out = NULL; return E_NOINTERFACE; }
    IUnknown_AddRef((IUnknown *)*out);
    return S_OK;
}
static ULONG WINAPI inner_addref(IUnknown *u) { return InterlockedIncrement(&FROM_INNER(u)->refs); }
static ULONG WINAPI inner_release(IUnknown *u)
{
    obj *o = FROM_INNER(u);
    LONG r = InterlockedDecrement(&o->refs);
    if (!r) { HeapFree(GetProcessHeap(), 0, o); InterlockedDecrement(&objects); }
    return r;
}
static const IUnknownVtbl inner_vt = { inner_qi, inner_addref, inner_release };
static HRESULT WINAPI add_qi(void *p, REFIID iid, void **out) { return IUnknown_QueryInterface(FROM_ADD(p)->outer, iid, out); }
static ULONG WINAPI add_addref(void *p) { return IUnknown_AddRef(FROM_ADD(p)->outer); }
static ULONG WINAPI add_release(void *p) { return IUnknown_Release(FROM_ADD(p)->outer); }
static int WINAPI add_add(void *p, int a, int b) { (void)p; return a + b; }
static const add_vtbl add_vt = { add_qi, add_addref, add_release, add_add };

static HRESULT WINAPI cf_qi(IClassFactory *f, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IClassFactory)) { *out = f; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cf_addref(IClassFactory *f) { (void)f; InterlockedIncrement(&locks); return 2; }
static ULONG WINAPI cf_release(IClassFactory *f) { (void)f; InterlockedDecrement(&locks); return 1; }
static HRESULT WINAPI cf_create(IClassFactory *f, IUnknown *outer, REFIID iid, void **out)
{
    (void)f;
    *out = NULL;
    if (outer && !IsEqualGUID(iid, &IID_IUnknown)) return CLASS_E_NOAGGREGATION;
    obj *o = HeapAlloc(GetProcessHeap(), 0, sizeof *o);
    if (!o) return E_OUTOFMEMORY;
    o->inner_vtbl = &inner_vt; o->add = &add_vt; o->refs = 1;
    o->outer = outer ? outer : (IUnknown *)&o->inner_vtbl;
    InterlockedIncrement(&objects);
    HRESULT hr = inner_qi((IUnknown *)o, iid, out);
    inner_release((IUnknown *)o);
    return hr;
}
static HRESULT WINAPI cf_lock(IClassFactory *f, BOOL lock) { (void)f; if (lock) InterlockedIncrement(&locks); else InterlockedDecrement(&locks); return S_OK; }
static const IClassFactoryVtbl cf_vt = { cf_qi, cf_addref, cf_release, cf_create, cf_lock };
static IClassFactory factory = { (IClassFactoryVtbl *)&cf_vt };

__declspec(dllexport) HRESULT WINAPI DllGetClassObject(REFCLSID clsid, REFIID iid, void **out)
{
    if (!IsEqualGUID(clsid, &CLSID_TestAdd)) { *out = NULL; return CLASS_E_CLASSNOTAVAILABLE; }
    HRESULT hr = cf_qi(&factory, iid, out);
    if (hr == S_OK) cf_addref(&factory);
    return hr;
}
__declspec(dllexport) HRESULT WINAPI DllCanUnloadNow(void) { return objects || locks ? S_FALSE : S_OK; }
__declspec(dllexport) LONG WINAPI TestServerObjects(void) { return objects; }
