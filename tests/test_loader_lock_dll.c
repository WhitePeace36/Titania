/* test_loader_lock_dll.dll: tells test_loader_lock_1440.exe of each call of its DllMain, which says what it does then; imports version.dll;
 * without the C runtime, whose entry point calls DllMain with DLL_PROCESS_DETACH itself when the attach fails */
#include <windows.h>
__declspec(dllexport) DWORD llk_version(void) { return GetFileVersionInfoSizeA("no such file", NULL); }
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r)
{
    BOOL (*note)(HMODULE, DWORD) = (void *)GetProcAddress(GetModuleHandleA(NULL), "llk_note");
    (void)r;
    return note ? note(h, reason) : TRUE;
}
