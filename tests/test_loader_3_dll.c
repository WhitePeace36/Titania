/* test_loader_3_dll.dll: a DLL with MinGW's TLS directory. It frees itself while it is loaded when L3_FREE is set */
#include <windows.h>
__declspec(dllexport) void (*l3_note)(int id, DWORD reason);
__declspec(dllexport) int l3_fn(void) { return 1440; }
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r)
{
    (void)r;
    if (l3_note) l3_note(3, reason);
    if (reason == DLL_PROCESS_ATTACH && GetEnvironmentVariableA("L3_FREE", NULL, 0)) SetEnvironmentVariableA("L3_FREED", FreeLibrary(h) ? "yes" : "no");
    return TRUE;
}
