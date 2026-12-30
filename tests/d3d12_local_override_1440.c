/* Tiny local PE DLL placed next to .exe to verify .exe-directory override wins over TITANIA_NATIVE_VKD3D=1. */
#include <windows.h>

__declspec(dllexport) HRESULT WINAPI D3D12CreateDevice(void *pAdapter, UINT minFeatureLevel, const void *riid, void **ppDevice)
{
    (void)pAdapter; (void)minFeatureLevel; (void)riid;
    if (ppDevice) *ppDevice = NULL;
    return (HRESULT)0x000010CA;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, void *res)
{
    (void)h; (void)reason; (void)res;
    return TRUE;
}
