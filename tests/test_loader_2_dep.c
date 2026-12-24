/* test_loader_2_dep.dll: a DLL of a few KB without the C runtime; the test makes up to 200 copies of it */
#include <windows.h>
__declspec(dllexport) int l2_id;
__declspec(dllexport) void (*l2_note)(int id, DWORD reason);
__declspec(dllexport) BOOL l2_fails;   /* DllMain(PROCESS_ATTACH) returns FALSE */
__declspec(dllexport) int l2_present(void) { return 77; }
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r)
{
    (void)h; (void)r;
    if (l2_note) l2_note(l2_id, reason);
    return !(l2_fails && reason == DLL_PROCESS_ATTACH);
}
