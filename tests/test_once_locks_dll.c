/* A dxgi.dll for test_once_locks_1440: a factory whose creation calls back into the test, as a wrapper or an overlay may
 * call anything from there. */
#include <windows.h>

__declspec(dllexport) void (*in_factory)(void);
static HRESULT WINAPI fac_qi(void *f, const GUID *iid, void **out) { (void)iid; *out = f; return S_OK; }
static ULONG WINAPI fac_ref(void *f) { (void)f; return 1; }
static HRESULT WINAPI fac_none(void) { return E_NOTIMPL; }
static HRESULT WINAPI fac_composition(void *f, void *dev, const void *desc, void *output, void **out)
{
    (void)f; (void)dev; (void)desc; (void)output; *out = NULL;
    return (HRESULT)0x8AAA1440;
}
static const void *const vtbl[32] = { (void *)fac_qi, (void *)fac_ref, (void *)fac_ref, (void *)fac_none, (void *)fac_none,
    [24] = (void *)fac_composition };   /* IDXGIFactory2::CreateSwapChainForComposition */
__declspec(dllexport) const void *const *factory[1] = { vtbl };
__declspec(dllexport) const void *own_composition(void) { return (const void *)fac_composition; }
__declspec(dllexport) HRESULT WINAPI CreateDXGIFactory1(const GUID *iid, void **out)
{
    (void)iid;
    if (in_factory) in_factory();
    *out = factory;
    return S_OK;
}
BOOL WINAPI DllMain(HINSTANCE h, DWORD why, void *p) { (void)h; (void)why; (void)p; return TRUE; }
