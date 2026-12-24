/* act27.c - the DLL of sweep422: writes at each notification which activation context is active, and may load a private DLL (names stand in the environment). */
#include <windows.h>
#include <stdlib.h>
#include <string.h>
static void add(const char *s) { char b[32]; char *log; if (!GetEnvironmentVariableA("Q27_LOG", b, 32)) return; log = (char *)(ULONG_PTR)strtoull(b, NULL, 10); strcat(log, s); }
static void see(const char *what)
{
    HANDLE h = NULL; static ULONG_PTR b[500]; SIZE_T n; char t[200]; char dll[60]; ACTIVATION_CONTEXT_ASSEMBLY_DETAILED_INFORMATION *d = (void *)b; add(what);
    if (!GetCurrentActCtx(&h)) add(":failed"); else { add(h ? ":handle," : ":NULL,"); ReleaseActCtx(h); }
    { ULONG ix = 1; if (QueryActCtxW(QUERY_ACTCTX_FLAG_USE_ACTIVE_ACTCTX, NULL, &ix, AssemblyDetailedInformationInActivationContext, b, sizeof b, &n) && d->lpAssemblyEncodedAssemblyIdentity) { wsprintfA(t, "%.30ls", d->lpAssemblyEncodedAssemblyIdentity); t[strcspn(t, ",")] = 0; add(t); } else add("no_assembly"); }
    if (GetEnvironmentVariableA("Q27_LOAD", dll, 60)) { HMODULE m = LoadLibraryA(dll); add(m ? ",loads" : ",does_not_load"); if (m) FreeLibrary(m); } add(";");
}
static void NTAPI tls(void *h, DWORD why, void *x) { static const char *const n[] = { " TLS.detach", " TLS.attach", " TLS.thread_attach", " TLS.thread_detach" }; (void)h; (void)x; if (why < 4) see(n[why]); }
__attribute__((section(".CRT$XLM"), used)) PIMAGE_TLS_CALLBACK ptls = tls;
BOOL WINAPI DllMain(HINSTANCE h, DWORD why, void *x) { static const char *const n[] = { " DllMain.detach", " DllMain.attach", " DllMain.thread_attach", " DllMain.thread_detach" }; (void)h; (void)x; see(n[why]); return TRUE; }
__declspec(dllexport) void act27(void) { see(" exported_function"); }
