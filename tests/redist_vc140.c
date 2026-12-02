/* tests/redist_ui.sh: a program built like an MSVC one, importing vcruntime140.dll (Titania has no builtin of it: the
 * VC++ 2015-2022 runtime must be installed first) and a DLL of its own, rvdep.dll, which imports d3dx9_43.dll (the
 * DirectX runtime). Both runtimes install before it starts, in one window. The installed DLLs are the stand-in
 * tests/redist_fix.c under those names. */
#include <windows.h>
#include <stdio.h>

__declspec(dllimport) int redist_r(void);
__declspec(dllimport) int rvdep_x(void);

int main(void)
{
    char path[MAX_PATH] = "";
    HMODULE m = GetModuleHandleA("vcruntime140.dll");
    if (m) GetModuleFileNameA(m, path, MAX_PATH);
    int r = redist_r(), x = rvdep_x();
    printf("r=%d x=%d vcruntime140=%s\n", r, x, path);
    if (r == 100 && x == 100 && m && GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES) printf("REDIST VC140 OK\n");
    return 0;
}
