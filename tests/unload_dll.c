/* A DLL for tests/unload.c: imports unload_dep.dll, reports DllMain, an atexit handler of its own CRT
 * and a TLS callback through environment variables. */
#include <stdlib.h>
#include <windows.h>

__declspec(dllimport) int dep_value(void);
static int counter;

__declspec(dllexport) int main_value(void) { return dep_value() * 6 + counter++; }

static void on_exit_handler(void) { SetEnvironmentVariableA("TT_UNLOAD_ATEXIT", "ran"); }

static void NTAPI tls_callback(void *h, DWORD reason, void *reserved)
{
    (void)h; (void)reserved;
    if (reason == DLL_PROCESS_DETACH) SetEnvironmentVariableA("TT_UNLOAD_TLS", "detached");
}
#ifdef _WIN64
#pragma comment(linker, "/INCLUDE:_tls_used")
#endif
__attribute__((section(".CRT$XLF"), used)) PIMAGE_TLS_CALLBACK unload_tls_cb = tls_callback;

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, void *reserved)
{
    (void)inst; (void)reserved;
    /* TT_UNLOAD_FAIL set: DllMain fails its attach (LoadLibrary must fail with ERROR_DLL_INIT_FAILED) */
    if (reason == DLL_PROCESS_ATTACH && GetEnvironmentVariableA("TT_UNLOAD_FAIL", NULL, 0)) { SetEnvironmentVariableA("TT_UNLOAD_MAIN", "failed"); return FALSE; }
    if (reason == DLL_PROCESS_ATTACH) { SetEnvironmentVariableA("TT_UNLOAD_MAIN", "attached"); atexit(on_exit_handler); }
    if (reason == DLL_PROCESS_DETACH) SetEnvironmentVariableA("TT_UNLOAD_MAIN", "detached");
    return TRUE;
}
