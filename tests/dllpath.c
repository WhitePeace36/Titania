/* Which file a DLL name loads from (tests/install.sh: Titania's own DXVK/VKD3D-Proton come after
 * TITANIA_DLL_PATH and before Proton's). Prints "LOADED <path>" or "FAILED <error>". */
#include <windows.h>
#include <stdio.h>

int main(int argc, char **argv)
{
    if (argc < 2) { printf("usage: dllpath name.dll\n"); return 2; }
    HMODULE m = LoadLibraryA(argv[1]);
    if (!m) { printf("FAILED %lu\n", GetLastError()); return 1; }
    char path[MAX_PATH];
    DWORD n = GetModuleFileNameA(m, path, sizeof path);
    printf("LOADED %s\n", n ? path : "?");
    return 0;
}
