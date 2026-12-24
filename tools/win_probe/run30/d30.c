/* d30.dll - DLL_THREAD_DETACH of one thread takes 500 ms */
#include "rmt.h"
__declspec(dllexport) Rmt *d_sh;
BOOL WINAPI DllMain(HINSTANCE h, DWORD why, void *x) { (void)h; (void)x; if (why == DLL_THREAD_DETACH && d_sh && d_sh->tid == (LONG)GetCurrentThreadId()) { d_sh->t_detach = now_(); Sleep(500); d_sh->t_detached = now_(); } return TRUE; }
