/* Helper DLL B for tests/loader_reentrant.c:
 * Statically imports reent_a.dll (just like DXVK's d3d9.dll imports ucrtbase.dll).
 * Verifies reent_a.dll's DllMain COMPLETELY finished before reent_b.dll's DllMain runs. */
#include <windows.h>

__declspec(dllimport) int reent_a_is_ready(void);
__declspec(dllimport) int reent_a_called_load(void);

static int saw_a_ready = -1;
static int saw_a_called_load = -1;

__declspec(dllexport) int reent_b_saw_a_ready(void) { return saw_a_ready; }
__declspec(dllexport) int reent_b_saw_a_called_load(void) { return saw_a_called_load; }

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, void *reserved)
{
    (void)inst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        saw_a_ready = reent_a_is_ready();
        saw_a_called_load = reent_a_called_load();
    }
    return TRUE;
}
