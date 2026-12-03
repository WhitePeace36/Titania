/* Review S2 (process.exe stubpage): a DLL with an import no DLL exports, so the loader gives it an
 * unimplemented-import stub; stub_addr returns that stub (the IAT entry). */
#include <windows.h>
__declspec(dllimport) DWORD __cdecl TtNoSuchExportS2(DWORD a);   /* cdecl: the 32-bit stub of an unknown function pops nothing */
__declspec(dllexport) void *stub_addr(void) { return (void *)TtNoSuchExportS2; }
__declspec(dllexport) DWORD call_stub(void) { return TtNoSuchExportS2(7); }
#ifndef _WIN64
/* review 141 M3: a stdcall import with a decorated name ("TtNoSuchStdcallS2@8", as DLLs built without a .def export
 * them): its stub must pop the 8 bytes (bug: plain `ret`, ESP 8 off in the caller) */
__declspec(dllimport) DWORD WINAPI TtNoSuchStdcallS2(DWORD a, DWORD b);
__declspec(dllexport) DWORD call_stdcall_stub(void)
{
    volatile DWORD guard = 0x5a5a5a5a;
    DWORD r = TtNoSuchStdcallS2(1, 2);
    return guard == 0x5a5a5a5a ? r : 0xbad;
}
#endif
