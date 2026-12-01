/* tests/vcredist.sh: LoadLibrary(argv[1]) and say what came back: "LOADED <dll> native <path>" for a file of the
 * prefix, "LOADED <dll> builtin" for Titania's builtin (its path is not in the Windows directory's system
 * directories as a file), "FAILED <dll> <error>" otherwise. With a second argument the DLL's export of that name
 * is called and its result printed (tests/redist_fix.c). argv[1] may be "first.dll|second.dll": first.dll is loaded
 * before (a load on the same thread whose search state must not leak into the second). */
#include <windows.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
    if (argc < 2) return 2;
    /* "a.dll|b.dll": a.dll is loaded first (reported too), b.dll is the one the rest is about */
    char *name = argv[1], *bar;
    HMODULE m;
    while ((bar = strchr(name, '|'))) {
        *bar = 0;
        m = LoadLibraryA(name);
        printf("%s %s\n", m ? "LOADED" : "FAILED", name);
        name = bar + 1;
    }
    SetLastError(0xdeadbeef);
    m = LoadLibraryA(name);
    if (!m) { printf("FAILED %s %lu\n", name, GetLastError()); return 1; }
    char path[MAX_PATH] = "";
    GetModuleFileNameA(m, path, MAX_PATH);
    int native = GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES;
    printf("LOADED %s %s %s\n", name, native ? "native" : "builtin", native ? path : "");
    if (argc > 2) {
        int (*fn)(void) = (int (*)(void))GetProcAddress(m, argv[2]);
        printf("%s=%d\n", argv[2], fn ? fn() : -1);
    }
    return 0;
}
