/* A stand-in msxml4.dll for tests/redist_msxml.sh: a COM server whose class factory answers every
 * CreateInstance with 0x8004DEAD, so the test sees whether activation reached the registered server
 * (and not Titania's builtin DOMDocument40). */
#define COBJMACROS
#include <windows.h>
#include <unknwn.h>

static HRESULT WINAPI cf_qi(IClassFactory *This, REFIID iid, void **out) { *out = This; return S_OK; }
static ULONG WINAPI cf_addref(IClassFactory *This) { (void)This; return 2; }
static ULONG WINAPI cf_release(IClassFactory *This) { (void)This; return 1; }
static HRESULT WINAPI cf_create(IClassFactory *This, IUnknown *outer, REFIID iid, void **out) { (void)This; (void)outer; (void)iid; *out = NULL; return (HRESULT)0x8004DEADL; }
static HRESULT WINAPI cf_lock(IClassFactory *This, BOOL lock) { (void)This; (void)lock; return S_OK; }
static IClassFactoryVtbl cf_vtbl = { cf_qi, cf_addref, cf_release, cf_create, cf_lock };
static IClassFactory cf = { &cf_vtbl };

__declspec(dllexport) HRESULT WINAPI DllGetClassObject(REFCLSID clsid, REFIID iid, void **out) { (void)clsid; (void)iid; *out = &cf; return S_OK; }
__declspec(dllexport) HRESULT WINAPI DllCanUnloadNow(void) { return S_FALSE; }
