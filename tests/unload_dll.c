/* A DLL for tests/unload.c: imports unload_dep.dll, reports DllMain, an atexit handler of its own CRT
 * and a TLS callback through environment variables. */
#include <stdlib.h>
#include <windows.h>

__declspec(dllimport) int dep_value(void);
static int counter;

__declspec(dllexport) int main_value(void) { return dep_value() * 6 + counter++; }

static void on_exit_handler(void) { SetEnvironmentVariableA("TT_UNLOAD_ATEXIT", "ran"); }

/* TT_UNLOAD_REPORT set (tests/process.c "detach" child): process detach steps are written to stdout */
static void report(const char *s)
{
    DWORD n;
    if (GetEnvironmentVariableA("TT_UNLOAD_REPORT", NULL, 0)) WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, lstrlenA(s), &n, NULL);
}
/* tests/process.c "detachjoin"/"detachhang" children: a worker that owns a mutex and never ends */
static HANDLE worker, worker_mutex;
static DWORD WINAPI worker_main(void *p) { (void)p; WaitForSingleObject(worker_mutex, INFINITE); for (;;) Sleep(1); }
__declspec(dllexport) void start_worker(void)
{
    worker_mutex = CreateMutexA(NULL, FALSE, NULL);
    worker = CreateThread(NULL, 0, worker_main, NULL, 0, NULL);
    while (WaitForSingleObject(worker_mutex, 0) != WAIT_TIMEOUT) { ReleaseMutex(worker_mutex); Sleep(1); }   /* until the worker owns it */
}
static void NTAPI tls_callback(void *h, DWORD reason, void *reserved)
{
    (void)h; (void)reserved;
    if (reason == DLL_PROCESS_DETACH) { SetEnvironmentVariableA("TT_UNLOAD_TLS", "detached"); report("[tls detach]"); }
}
#ifdef _WIN64
#pragma comment(linker, "/INCLUDE:_tls_used")
#endif
__attribute__((section(".CRT$XLF"), used)) PIMAGE_TLS_CALLBACK unload_tls_cb = tls_callback;

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, void *reserved)
{
    (void)inst; (void)reserved;
    /* TT_UNLOAD_STACK set (tests/process.c, initial context): a thread attach that uses a lot of stack */
    if (reason == DLL_THREAD_ATTACH && GetEnvironmentVariableA("TT_UNLOAD_STACK", NULL, 0)) {
        volatile char deep[48000];
        for (unsigned i = 0; i < sizeof deep; i++) deep[i] = (char)0xCC;
    }
    /* TT_UNLOAD_FAIL set: DllMain fails its attach (LoadLibrary must fail with ERROR_DLL_INIT_FAILED) */
    if (reason == DLL_PROCESS_ATTACH && GetEnvironmentVariableA("TT_UNLOAD_FAIL", NULL, 0)) { SetEnvironmentVariableA("TT_UNLOAD_MAIN", "failed"); return FALSE; }
    if (reason == DLL_PROCESS_ATTACH) { SetEnvironmentVariableA("TT_UNLOAD_MAIN", "attached"); atexit(on_exit_handler); }
    if (reason == DLL_PROCESS_DETACH) {
        SetEnvironmentVariableA("TT_UNLOAD_MAIN", "detached");
        report(reserved ? "[dll detach exit]" : "[dll detach free]");
        {   /* ntdll's RtlDllShutdownInProgress: TRUE while ExitProcess detaches, FALSE for FreeLibrary
             * (DXVK skips its waits on its own threads when it is TRUE) */
            BOOLEAN (WINAPI *sdip)(void) = (BOOLEAN (WINAPI *)(void))GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlDllShutdownInProgress");
            report(!sdip ? "[shutdown ?]" : sdip() ? "[shutdown 1]" : "[shutdown 0]");
        }
        if (reserved && worker && GetEnvironmentVariableA("TT_UNLOAD_JOIN", NULL, 0)) {
            /* ExitProcess terminated the worker: joining it returns at once with the process exit code,
             * its mutex is abandoned (Windows) */
            char b[96]; DWORD c = 0;
            DWORD w = WaitForSingleObject(worker, 10000);
            GetExitCodeThread(worker, &c);
            DWORD m = WaitForSingleObject(worker_mutex, 0);
            wsprintfA(b, "[join %lu code %lu mutex %#lx]", w, c, m);
            report(b);
        }
        if (reserved && GetEnvironmentVariableA("TT_UNLOAD_HANG", NULL, 0)) {   /* a detach that never returns */
            report("[dll detach hang]");
            WaitForSingleObject(CreateEventA(NULL, TRUE, FALSE, NULL), INFINITE);
        }
        if (reserved) { Sleep(100); report("[dll detach end]"); }   /* the other threads stay stopped meanwhile */
    }
    return TRUE;
}
