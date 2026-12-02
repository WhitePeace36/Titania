/* A msvcp140.dll next to the program is loaded (run from a directory holding the stand-in built from
 * tests/msvcp_native_dll.c); Titania has no builtin of it (the VC++ runtime is Microsoft's, src/redist.cpp).
 * "builtin": run with TITANIA_DLLOVERRIDES=msvcp140=b, which asks for a builtin there is none of: the program's
 * copy loads all the same (nothing to force), and no builtin export is mixed in. */
#include <stdio.h>
#include <string.h>
#include <windows.h>

int main(int argc, char **argv)
{
    int fails = 0;
    if (argc > 1 && !strcmp(argv[1], "builtin")) {
        HMODULE b = LoadLibraryA("msvcp140.dll");
        char bp[MAX_PATH] = "";
        if (!b || !GetModuleFileNameA(b, bp, sizeof bp) || !strstr(bp, "msvcp_native")) { printf("FAIL: loaded %p from '%s'\n", (void *)b, bp); fails++; }
        if (b && GetProcAddress(b, "?_Xbad_alloc@std@@YAXXZ")) { printf("FAIL: builtin export mixed in\n"); fails++; }
        if (fails) return 1;
        printf("MSVCP OVERRIDE OK\n");
        return 0;
    }
    HMODULE h = LoadLibraryA("msvcp140.dll");
    char path[MAX_PATH] = "";
    if (!h || !GetModuleFileNameA(h, path, sizeof path) || !strstr(path, "msvcp_native")) { printf("FAIL: loaded %p from '%s'\n", (void *)h, path); fails++; }
    unsigned (__cdecl *rd)(void) = h ? (void *)GetProcAddress(h, "?_Random_device@std@@YAIXZ") : NULL;
    if (!rd || rd() != 42) { printf("FAIL: _Random_device is not the program's\n"); fails++; }
    /* a name the stand-in lacks is not found (bug guard: no builtin export mixed in) */
    if (h && GetProcAddress(h, "?_Xbad_alloc@std@@YAXXZ")) { printf("FAIL: builtin export mixed in\n"); fails++; }
    if (fails) return 1;
    printf("MSVCP NATIVE OK\n");
    return 0;
}
