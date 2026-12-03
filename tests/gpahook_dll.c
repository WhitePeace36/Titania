/* rtl.c (wine names behind a GetProcAddress hook): loaded twice, as itself (a program's DLL, standing for an overlay's
 * GetProcAddress hook) and as a copy in a Wine-layout directory (an allowed module). Frame pointers kept (Makefile):
 * the i386 walk follows the EBP chain. */
#include <windows.h>

typedef FARPROC (WINAPI *gpa_t)(HMODULE, const char *);
volatile int gpahook_sink;   /* work after each call: no tail calls, the return address stays in this DLL */

__declspec(dllexport) __attribute__((noinline)) FARPROC WINAPI hook_gpa(HMODULE h, const char *name)
{
    FARPROC p = GetProcAddress(h, name);
    gpahook_sink++;
    return p;
}
__declspec(dllexport) __attribute__((noinline)) FARPROC WINAPI via(gpa_t f, HMODULE h, const char *name)
{
    FARPROC p = f(h, name);
    gpahook_sink++;
    return p;
}
BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, void *reserved) { (void)inst; (void)reason; (void)reserved; return TRUE; }
