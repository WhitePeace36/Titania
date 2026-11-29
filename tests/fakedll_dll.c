/* an empty DLL that tests copy under the names of system DLLs (d3d11.dll, d3d9.dll, ...) */
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, void *r) { return TRUE; }
__declspec(dllexport) int fakedll_marker(void) { return 42; }
