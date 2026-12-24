/* test_loader_2_dll.dll: imports one function of test_loader_2_dep.dll and has thread-local data (the C runtime's TLS
 * directory; the test writes other values into copies of the file) */
#include <windows.h>
__declspec(dllimport) int l2_present(void);
extern ULONG _tls_index;
__declspec(dllexport) ULONG l2_index(void) { return _tls_index; }
__declspec(dllexport) int l2_call(void) { return l2_present(); }
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) { (void)h; (void)reason; (void)r; return TRUE; }
