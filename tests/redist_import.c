/* tests/vcredist.sh: a program that imports msvcr100.dll (Titania has a builtin under that name) and msvcp100.dll
 * (it has none) the way an MSVC 2010 program does. It can only start once the VC++ 2010 runtime is in the prefix;
 * both DLLs must then be the installed files, not the builtin for one of them. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

__declspec(dllimport) int redist_r(void);
__declspec(dllimport) int redist_p(void);

static int native(const char *dll)
{
    char path[MAX_PATH] = "";
    HMODULE m = GetModuleHandleA(dll);
    return m && GetModuleFileNameA(m, path, MAX_PATH) && GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES;
}

int main(void)
{
    int r = redist_r(), p = redist_p();
    printf("r=%d p=%d msvcr100=%s msvcp100=%s\n", r, p, native("msvcr100.dll") ? "native" : "builtin", native("msvcp100.dll") ? "native" : "builtin");
    if (r == 100 && p == 101 && native("msvcr100.dll") && native("msvcp100.dll")) printf("REDIST IMPORT OK\n");
    return 0;
}
