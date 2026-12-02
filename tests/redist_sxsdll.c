/* tests/redist_ui.sh: a program without a manifest importing rvsxs.dll, a DLL beside it whose own manifest (resource 2)
 * binds msvcr90.dll from a private Microsoft.VC90.CRT folder (py2exe programs, plugins). Windows loads that private
 * copy: no VC++ 2008 runtime is missing (review 120 M2: the start scan applied the program's manifest instead and
 * installed it). */
#include <windows.h>
#include <stdio.h>

__declspec(dllimport) int rvdep_x(void);

int main(void)
{
    char path[MAX_PATH] = "";
    HMODULE m = GetModuleHandleA("msvcr90.dll");
    if (m) GetModuleFileNameA(m, path, MAX_PATH);
    int x = rvdep_x();
    printf("x=%d msvcr90=%s\n", x, path);
    if (x == 100 && strstr(path, "Microsoft.VC90.CRT")) printf("REDIST SXSDLL OK\n");
    return 0;
}
