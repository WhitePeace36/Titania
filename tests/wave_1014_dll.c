/* Helper DLLs for wave_1014_abi_loader, built CRT-free (DllMain is the entry point, so a failing DllMain gets no
   CRT-made DETACH). W names the DLL; DllMain logs "<W>.dm<reason> " through the exe's exported w1014_log. */
#include <windows.h>

#define S2(x) #x
#define S(x) S2(x)

BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID res)
{
    void (*log)(const char *) = (void (*)(const char *))(void *)GetProcAddress(GetModuleHandleA(NULL), "w1014_log");
    char b[] = S(W) ".dm0 ";
    (void)h;
    (void)res;
    b[sizeof S(W) + 2] = (char)('0' + r);
    if (log)
        log(b);
#ifdef FAIL_INIT
    return r != DLL_PROCESS_ATTACH;
#else
    return TRUE;
#endif
}

#ifdef DST
__declspec(dllexport) int dst_fn(void) { return 1; }
__declspec(dllexport) int dst_fn2(void) { return 2; }
#endif
#ifdef EXP
__declspec(dllexport) int EXP(void) { return 3; }
#endif
#ifdef PAR
__declspec(dllimport) int dep_fn(void);
__declspec(dllimport) int init_fn(void);
__declspec(dllexport) int par_fn(void) { return dep_fn() + init_fn(); }
#endif
