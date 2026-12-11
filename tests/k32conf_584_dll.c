/* DLLs for tests/k32conf_584.c whose entry points fault.
 * default: DllMain faults in DLL_PROCESS_ATTACH (the load fails with ERROR_DLL_INIT_FAILED; a program that imports
 *          it does not start).
 * -DK32CONF_THREAD: k32conf_mode 1: DllMain faults in DLL_THREAD_ATTACH, 2: the TLS callback does (the thread runs
 *          on either way); k32conf_seen counts the DLL_THREAD_ATTACH calls that got past the fault. */
#include <windows.h>
#ifdef K32CONF_THREAD
__declspec(dllexport) volatile int k32conf_mode, k32conf_seen;
static void NTAPI tls_cb(void *h, DWORD reason, void *r)
{
    if (reason == DLL_THREAD_ATTACH && k32conf_mode == 2) *(volatile int *)0 = 1;
}
__attribute__((section(".CRT$XLB"), used)) PIMAGE_TLS_CALLBACK k32conf_tls = tls_cb;
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, void *r)
{
    if (reason == DLL_THREAD_ATTACH) {
        if (k32conf_mode == 1) *(volatile int *)0 = 1;
        k32conf_seen++;
    }
    return TRUE;
}
#else
__declspec(dllexport) int k32conf_fault_marker(void) { return 0; }
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, void *r)
{
    if (reason == DLL_PROCESS_ATTACH) *(volatile int *)0 = 1;
    return TRUE;
}
#endif
