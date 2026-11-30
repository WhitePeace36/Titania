/* msvcp140 is a fallback builtin: a msvcp140.dll next to the program is loaded instead of Titania's
 * (run from a directory holding the stand-in built from tests/msvcp_native_dll.c).
 * "builtin": run with TITANIA_DLLOVERRIDES=msvcp140=b, which forces the builtin over that copy. */
#include <stdio.h>
#include <string.h>
#include <windows.h>

int main(int argc, char **argv)
{
    int fails = 0;
    if (argc > 1 && !strcmp(argv[1], "builtin")) {
        HMODULE b = LoadLibraryA("msvcp140.dll");
        char bp[MAX_PATH] = "";
        if (!b || !GetModuleFileNameA(b, bp, sizeof bp) || strstr(bp, "msvcp_native")) { printf("FAIL: loaded %p from '%s'\n", (void *)b, bp); fails++; }
        if (b && !GetProcAddress(b, "?_Xbad_alloc@std@@YAXXZ")) { printf("FAIL: not the builtin\n"); fails++; }
        if (fails) return 1;
        printf("MSVCP OVERRIDE OK\n");
        return 0;
    }
    HMODULE h = LoadLibraryA("msvcp140.dll");
    char path[MAX_PATH] = "";
    if (!h || !GetModuleFileNameA(h, path, sizeof path) || !strstr(path, "msvcp_native")) { printf("FAIL: loaded %p from '%s'\n", (void *)h, path); fails++; }
    unsigned (__cdecl *rd)(void) = h ? (void *)GetProcAddress(h, "?_Random_device@std@@YAIXZ") : NULL;
    if (!rd || rd() != 42) { printf("FAIL: _Random_device is not the program's\n"); fails++; }
    /* a name the stand-in lacks does not fall back to the builtin */
    if (h && GetProcAddress(h, "?_Xbad_alloc@std@@YAXXZ")) { printf("FAIL: builtin export mixed in\n"); fails++; }
    if (fails) return 1;
    printf("MSVCP NATIVE OK\n");
    return 0;
}
