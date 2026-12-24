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
/* for regsvr32 /i:"bits N" and rundll32 DLL,llk_run bits N: which program has loaded the DLL, and whether its arguments came whole */
__declspec(dllexport) HRESULT WINAPI DllRegisterServer(void) { return S_OK; }
__declspec(dllexport) HRESULT WINAPI DllInstall(BOOL install, LPCWSTR args) { return install && !lstrcmpW(args, sizeof(void *) == 8 ? L"bits \"8\" " : L"bits \"4\" ") ? S_OK : E_FAIL; }
__declspec(dllexport) void CALLBACK llk_run(HWND w, HINSTANCE h, LPSTR args, int show)
{
    (void)w; (void)h; (void)show;
    ExitProcess(lstrcmpA(args, "one  \"two 2\" 3") ? 99 : 40 + sizeof(void *));
}
