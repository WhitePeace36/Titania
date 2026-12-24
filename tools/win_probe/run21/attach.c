/* attach.c - DLL whose DLL_THREAD_ATTACH starts an overlapped read and stays there (NEW-2 of scans/wave4-new-code.md) */
#include <windows.h>
__declspec(dllexport) volatile HANDLE a_pipe, a_ready; __declspec(dllexport) OVERLAPPED a_ov; __declspec(dllexport) char a_buf[16]; __declspec(dllexport) volatile DWORD a_err;
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, void *p) { (void)h; (void)p; if (r == DLL_THREAD_ATTACH && a_pipe) { HANDLE q = a_pipe; a_pipe = 0; a_err = ReadFile(q, a_buf, 16, NULL, &a_ov) ? 0 : GetLastError(); SetEvent(a_ready); Sleep(INFINITE); } return TRUE; }
