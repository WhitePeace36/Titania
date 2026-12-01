/* A stand-in for Valve's Windows steamclient(64).dll (tests/steamclient.c). The 64-bit build imports
 * tier0_s64.dll like the real one, which Proton's loader redirects to ntdll, and imagehlp.dll, which Titania
 * does not have (bug: the real steamclient64.dll failed to load on that import, so SteamAPI_Init failed). */
#include <windows.h>
#ifdef _WIN64
#include <imagehlp.h>
__declspec(dllimport) void Plat_DebugString(const char *);
#endif
__declspec(dllexport) int CreateInterface(void) { return 1; }
__declspec(dllexport) int Steam_BGetCallback(void) { return 1; }
__declspec(dllexport) int OnlyInWindowsClient(void) { return 7; }
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, void *r)
{
    (void)h; (void)r;
#ifdef _WIN64
    if (reason == 0xdead) { DWORD n; Plat_DebugString("never"); ImageEnumerateCertificates(NULL, 0, &n, NULL, 0); }   /* keeps the imports */
#endif
    if (reason == DLL_PROCESS_ATTACH) SetEnvironmentVariableA("TT_STEAMCLIENT_DLLMAIN", "1");
    return TRUE;
}
