/* msvcp140 is a fallback builtin: a msvcp140.dll next to the program is loaded instead of Titania's
 * (run from a directory holding the stand-in built from tests/msvcp_native_dll.c) */
#include <stdio.h>
#include <string.h>
#include <windows.h>

int main(void)
{
    int fails = 0;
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
