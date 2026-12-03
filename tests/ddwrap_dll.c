/* A native ddraw.dll that wraps the builtin DirectDraw the way d7vk does (tests/ddraw.c "wrap"): DirectDraw* go to
 * ddraw_.dll (the builtin), and WrapQI asks for an interface from inside this module, where the builtin answers
 * Direct3D shell interfaces. Built with -fno-optimize-sibling-calls: the call must come from this module. */
#include <windows.h>
#include <objbase.h>

static FARPROC real(const char *name)
{
    static HMODULE m;
    if (!m) m = LoadLibraryA("ddraw_.dll");
    return m ? GetProcAddress(m, name) : NULL;
}
#define FWD(name, params, args) \
    __declspec(dllexport) HRESULT WINAPI name params { return ((HRESULT (WINAPI *) params)real(#name)) args; }
FWD(DirectDrawCreate, (GUID *g, void **o, IUnknown *u), (g, o, u))
FWD(DirectDrawCreateEx, (GUID *g, void **o, REFIID i, IUnknown *u), (g, o, i, u))
FWD(DirectDrawCreateClipper, (DWORD f, void **o, IUnknown *u), (f, o, u))
FWD(DirectDrawEnumerateA, (void *cb, void *ctx), (cb, ctx))
FWD(DirectDrawEnumerateW, (void *cb, void *ctx), (cb, ctx))
FWD(DirectDrawEnumerateExA, (void *cb, void *ctx, DWORD f), (cb, ctx, f))

__declspec(dllexport) HRESULT WINAPI WrapQI(IUnknown *o, REFIID iid, void **out)
{
    HRESULT hr = o->lpVtbl->QueryInterface(o, iid, out);
    __asm__ volatile("" ::: "memory");
    return hr;
}
