/* dbg27.c - the programs and DLLs of sweep418 (another process works on one that starts) and sweep419 (a thread ended inside a DLL's detach).
 * dbg27.exe: DllMain of a.dll, a TLS callback and main write a line each. -DIS_DLL=NAME: the DLL. What it does stands in the environment: Q27_NAME=attach_wait ... */
#include <windows.h>
#include <stdlib.h>
static void say(const char *f, ...) { char b[300]; DWORD w; va_list a; int n; if (GetEnvironmentVariableA("Q27_quiet", b, 9)) return; va_start(a, f); n = wvsprintfA(b, f, a); va_end(a); WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), b, n, &w, NULL); }
#ifdef IS_DLL
#define T2(x) #x
#define T1(x) T2(x)
static HANDLE here, go;     /* made by the program: Q27here, Q27go with its process id */
__declspec(dllexport) int q27(void) { return 27; }
__declspec(dllexport) DWORD CALLBACK q27_thread(void *x) { (void)x; say(" exported_thread<%lu>", GetCurrentThreadId()); return 5; }
BOOL WINAPI DllMain(HINSTANCE h, DWORD why, void *x)
{
    static const char *const wn[] = { "detach", "attach", "thread_attach", "thread_detach" }; char how[40] = "", n[40]; (void)h; (void)x;
    GetEnvironmentVariableA("Q27_" T1(IS_DLL), how, 40);
    if (how[0] != 'q') say(" %s.%s<%lu>", T1(IS_DLL), wn[why], GetCurrentThreadId());
    if (why == 1 && !lstrcmpA(how, "attach_wait")) Sleep(INFINITE);
    if (why == 1 && !lstrcmpA(how, "attach_500")) Sleep(500);
    if (why == 1) { wsprintfA(n, "Q27here%lu", GetCurrentProcessId()); here = OpenEventA(EVENT_ALL_ACCESS, FALSE, n); wsprintfA(n, "Q27go%lu", GetCurrentProcessId()); go = OpenEventA(EVENT_ALL_ACCESS, FALSE, n); }
    if (((why == 3 && how[1] == 'd') || (why == 2 && how[1] == 'a')) && here && WaitForSingleObject(go, 0)) { SetEvent(here); Sleep(INFINITE); }
    return TRUE;
}
#else
#ifdef WITH_A
__declspec(dllimport) int q27(void);
#else
static int q27(void) { return 27; }
#endif
static void NTAPI tls(void *h, DWORD why, void *x) { (void)h; (void)x; if (why == 1 || why == 0) say(" tls_callback.%s<%lu>", why ? "attach" : "detach", GetCurrentThreadId()); }
__attribute__((section(".CRT$XLM"), used)) PIMAGE_TLS_CALLBACK ptls = tls;
int main(int argc, char **argv) { (void)argv; say(" main<%lu>", GetCurrentThreadId()); if (argc > 1) Sleep(atoi(argv[1])); return q27() + 0x50; }
#endif
