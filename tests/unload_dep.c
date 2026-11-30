/* A dependency of unload_dll.dll (tests/unload.c): reports attach/detach in the environment. */
#include <windows.h>

__declspec(dllexport) int dep_value(void) { return 7; }

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, void *reserved)
{
    (void)inst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) SetEnvironmentVariableA("TT_UNLOAD_DEP", "attached");
    if (reason == DLL_PROCESS_DETACH) {
        SetEnvironmentVariableA("TT_UNLOAD_DEP", "detached");
        DWORD n;   /* TT_UNLOAD_REPORT (tests/process.c "detach" child): report on stdout */
        if (GetEnvironmentVariableA("TT_UNLOAD_REPORT", NULL, 0)) WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), reserved ? "[dep detach exit]" : "[dep detach free]", 17, &n, NULL);
    }
    return TRUE;
}
