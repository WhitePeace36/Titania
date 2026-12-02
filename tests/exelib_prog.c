/* tests/exelib.c: a program file that tests/exelib.exe loads as a library. It imports a DLL that does not exist,
 * has a TLS callback and an export; neither its entry point nor the callback may run when it is a library. */
#include <windows.h>

__declspec(dllimport) int exelib_none_fn(void);
__declspec(dllexport) int exelib_answer(void) { return 42; }

static void NTAPI tls_cb(void *h, DWORD reason, void *r) { (void)h; (void)r; if (reason == DLL_PROCESS_ATTACH) SetEnvironmentVariableA("EXELIB_TLS", "1"); }
__attribute__((section(".CRT$XLB"), used)) PIMAGE_TLS_CALLBACK exelib_tls = tls_cb;

int main(int argc, char **argv)
{
    (void)argv;
    SetEnvironmentVariableA("EXELIB_MAIN", "1");
    if (argc > 5) return exelib_none_fn();   /* never: only for the import */
    ExitProcess(87);
}
