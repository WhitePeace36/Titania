/* tests/gameinput_os.c: a stand-in for the GameInput redistributable's GameInputRedist.dll (its two entry points) */
#include <windows.h>
__declspec(dllexport) HRESULT WINAPI GameInputCreate(void **out)
{
    if (!out) return E_POINTER;
    *out = (void *)0x1234;
    return S_OK;
}
__declspec(dllexport) HRESULT WINAPI GameInputInitialize(const GUID *iid, void **out)
{
    if (!iid || !out) return E_INVALIDARG;
    *out = (void *)iid;
    return S_OK;
}
