/* a30.c - a DLL without a C runtime that writes which activation context it sees and does what the variable A30_<first letter of its name> says:
 * s writes the context in ATTACH  d in DETACH  y in THREAD_ATTACH  1 activates A30_C in ATTACH  2 A30_C and A30_D  3 A30_C in THREAD_ATTACH  4 A30_C in the TLS callback  E ExitProcess(9) in ATTACH  F ATTACH fails  Q queues a pool callback whose library it is */
#include <windows.h>
#include "a30.h"
static ULONG_PTR ck[2]; static int nck; static char me_ = '?'; static HMODULE hme;
static int opt(char c) { char n[6] = "A30_?", v[20]; DWORD i, k; n[4] = me_; k = GetEnvironmentVariableA(n, v, 20); for (i = 0; i < k && i < 20; i++) if (v[i] == c) return 1; return 0; }
static HANDLE hx(const char *n) { char v[20]; DWORD i, k = GetEnvironmentVariableA(n, v, 20); ULONG_PTR x = 0; for (i = 0; i < k; i++) x = x * 16 + (v[i] <= '9' ? v[i] - '0' : v[i] - 'A' + 10); return (HANDLE)x; }
static void on(const char *n) { ck[nck] = 0; if (ActivateActCtx(hx(n), &ck[nck])) nck++; }
static void tell(const char *what) { char t[80], *p = t; *p++ = ' '; *p++ = me_; *p++ = '.'; while (*what) *p++ = *what++; *p++ = '='; p = seen(p); out(t, p); }
static void CALLBACK work(PTP_CALLBACK_INSTANCE i, void *c) { (void)i; (void)c; out(" pool_callback_called", NULL); }
__declspec(dllexport) int WINAPI back(void) { int r = 0; while (nck) if (DeactivateActCtx(0, ck[--nck])) r++; return r; }
static void NTAPI tls(void *m, DWORD why, void *r) { (void)m; (void)r; if (why == DLL_PROCESS_ATTACH) { WCHAR f[MAX_PATH]; DWORD k = GetModuleFileNameW(m, f, MAX_PATH); while (k && f[k - 1] != L'\\') k--; me_ = (char)f[k]; hme = m; if (opt('4')) on("A30_C"); } }
static PIMAGE_TLS_CALLBACK cbs[2] = { tls, NULL }; static ULONG tidx; static char tdata[8];
const IMAGE_TLS_DIRECTORY _tls_used = { (ULONG_PTR)tdata, (ULONG_PTR)tdata + 8, (ULONG_PTR)&tidx, (ULONG_PTR)cbs, 0, 0 };
BOOL WINAPI DllMain(HINSTANCE m, DWORD why, void *r)
{
    (void)r;
    if (why == DLL_PROCESS_ATTACH) {
        tls(m, 99, NULL); if (opt('s')) tell("attach"); if (opt('1') || opt('2')) on("A30_C"); if (opt('2')) on("A30_D");
        if (opt('Q')) { TP_CALLBACK_ENVIRON e; { volatile char *z = (volatile char *)&e; unsigned q; for (q = 0; q < sizeof e; q++) z[q] = 0; } e.Version = 1; e.RaceDll = hme; out(TrySubmitThreadpoolCallback(work, NULL, &e) ? " queued" : " not_queued", NULL); }
        if (opt('E')) ExitProcess(9);
        if (opt('F')) return FALSE;
    } else if (why == DLL_PROCESS_DETACH) { if (opt('d')) tell("detach"); }
    else if (why == DLL_THREAD_ATTACH) { if (opt('y')) tell("thread_attach"); if (opt('3')) on("A30_C"); }
    return TRUE;
}
