/* a DLL whose entry point faults in DLL_PROCESS_ATTACH (tests/k32conf_584.c: the load fails, the process lives) */
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, void *r)
{
    if (reason == DLL_PROCESS_ATTACH) *(volatile int *)0 = 1;
    return TRUE;
}
