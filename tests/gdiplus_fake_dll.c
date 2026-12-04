/* stands for Wine's/Proton's PE gdiplus.dll in the loader-order test (tests/gdiplus_order.c): GdiplusStartup answers 42 */
#include <windows.h>
__declspec(dllexport) int WINAPI GdiplusStartup(ULONG_PTR *token, const void *in, void *out)
{
    (void)in; (void)out;
    if (token) *token = 1;
    return 42;
}
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, void *p) { (void)h; (void)r; (void)p; return TRUE; }
