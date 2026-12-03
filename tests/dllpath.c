/* Which file a DLL name loads from (tests/install.sh: Titania's own DXVK/VKD3D-Proton come after
 * TITANIA_DLL_PATH and before Proton's). Prints "LOADED <path>" or "FAILED <error>" per name, in order.
 * -x FLAGS (hex): LoadLibraryExA with these flags (LOAD_WITH_ALTERED_SEARCH_PATH: 8). */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv)
{
    DWORD flags = 0;
    int i = 1, rc = 0;
    if (argc > 2 && !strcmp(argv[1], "-x")) { flags = (DWORD)strtoul(argv[2], NULL, 16); i = 3; }
    if (i >= argc) { printf("usage: dllpath [-x flags] name.dll...\n"); return 2; }
    for (; i < argc; i++) {
        HMODULE m = flags ? LoadLibraryExA(argv[i], NULL, flags) : LoadLibraryA(argv[i]);
        if (!m) { printf("FAILED %lu\n", GetLastError()); rc = 1; continue; }
        char path[MAX_PATH];
        DWORD n = GetModuleFileNameA(m, path, sizeof path);
        printf("LOADED %s\n", n ? path : "?");
    }
    return rc;
}
