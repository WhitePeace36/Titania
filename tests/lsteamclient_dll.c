/* A stand-in for Proton's lsteamclient.dll (tests/steamclient.c): verifies DllMain runs on
 * steam_redirect attach and PROCESS_DETACH runs when the redirected client is freed. */
#include <windows.h>

static int attached;

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, void *reserved)
{
    (void)inst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        attached = 1;
        SetEnvironmentVariableA("TT_LSTEAMCLIENT_DLLMAIN", "attached");
    } else if (reason == DLL_PROCESS_DETACH) {
        attached = 0;
        SetEnvironmentVariableA("TT_LSTEAMCLIENT_DLLMAIN", "detached");
    }
    return TRUE;
}

__declspec(dllexport) int CreateInterface(void) { return attached ? 2 : -2; }
__declspec(dllexport) int Steam_BGetCallback(void) { return attached ? 2 : -2; }
