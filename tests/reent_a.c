/* Helper DLL A for tests/loader_reentrant.c:
 * Mimics ucrtbase.dll's DllMain(DLL_PROCESS_ATTACH) calling LoadLibraryExW on an API set
 * (and LoadLibraryA+FreeLibrary on another DLL) BEFORE finishing its own initialization. */
#include <windows.h>

static volatile LONG a_ready;
static volatile LONG a_called_load;

__declspec(dllexport) int reent_a_is_ready(void) { return (int)a_ready; }
__declspec(dllexport) int reent_a_called_load(void) { return (int)a_called_load; }

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, void *reserved)
{
    (void)inst; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        /* Exact pattern from ucrtbase.dll!__vcrt_initialize(): */
        HMODULE h1 = LoadLibraryExW(L"api-ms-win-core-synch-l1-2-0", NULL, 0x800 /* LOAD_LIBRARY_SEARCH_SYSTEM32 */);
        if (h1) GetProcAddress(h1, "WaitOnAddress");
        HMODULE h2 = LoadLibraryA("unload_dep.dll");
        if (h2) FreeLibrary(h2);
        InterlockedExchange(&a_called_load, 1);
        /* Only AFTER re-entrant LoadLibraryExW returns is A initialized: */
        InterlockedExchange(&a_ready, 1);
    }
    return TRUE;
}
