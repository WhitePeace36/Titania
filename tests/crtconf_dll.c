/* A DLL whose thread outlives its owner's FreeLibrary (tests/crtconf.c test_thread_module). */
#include <windows.h>

struct args { HANDLE in, out; void (__cdecl *end)(unsigned); };
__declspec(dllexport) unsigned __stdcall run(struct args *a)
{
    void (__cdecl *end)(unsigned) = a->end;
    SetEvent(a->in);
    WaitForSingleObject(a->out, 10000);
    if (end) end(587);
    return 587;
}
