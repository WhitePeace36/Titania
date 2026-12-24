/* com27.c - com27.dll of sweep425: a class factory for every CLSID, objects count for DllCanUnloadNow, com27_asked says how often that was called */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
static LONG objects, asked;
typedef struct { IPersistVtbl *v; LONG n; } Ob;
static HRESULT STDMETHODCALLTYPE qi(IPersist *t, REFIID r, void **o) { static const GUID u = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } }, p = { 0x10C, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } }; if (memcmp(r, &u, 16) && memcmp(r, &p, 16)) { *o = NULL; return E_NOINTERFACE; } *o = t; t->lpVtbl->AddRef(t); return 0; }
static ULONG STDMETHODCALLTYPE add(IPersist *t) { return InterlockedIncrement(&((Ob *)t)->n); }
static ULONG STDMETHODCALLTYPE rel(IPersist *t) { LONG n = InterlockedDecrement(&((Ob *)t)->n); if (!n) { HeapFree(GetProcessHeap(), 0, t); InterlockedDecrement(&objects); } return n; }
static HRESULT STDMETHODCALLTYPE cls(IPersist *t, CLSID *c) { (void)t; memset(c, 0x27, 16); return 0; }
static IPersistVtbl ov = { qi, add, rel, cls };
static HRESULT STDMETHODCALLTYPE fqi(IClassFactory *t, REFIID r, void **o) { static const GUID m = { 3, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } }; if (r->Data1 > 1 || !memcmp(r, &m, 16)) { *o = NULL; return E_NOINTERFACE; } *o = t; return 0; }
static ULONG STDMETHODCALLTYPE two(IClassFactory *t) { (void)t; return 2; }
static HRESULT STDMETHODCALLTYPE make(IClassFactory *t, IUnknown *u, REFIID r, void **o) { Ob *b; HRESULT h; (void)t; if (u) return CLASS_E_NOAGGREGATION; b = HeapAlloc(GetProcessHeap(), 0, sizeof *b); b->v = &ov; b->n = 1; InterlockedIncrement(&objects); h = qi((IPersist *)b, r, o); rel((IPersist *)b); return h; }
static HRESULT STDMETHODCALLTYPE lock(IClassFactory *t, BOOL b) { (void)t; (void)b; return 0; }
static IClassFactoryVtbl fv = { fqi, two, two, make, lock }; static IClassFactory f = { &fv };
HRESULT WINAPI DllGetClassObject(REFCLSID c, REFIID r, void **o) { (void)c; return fqi(&f, r, o); }
HRESULT WINAPI DllCanUnloadNow(void) { InterlockedIncrement(&asked); return objects ? S_FALSE : S_OK; }
LONG WINAPI com27_asked(void) { return asked; }
