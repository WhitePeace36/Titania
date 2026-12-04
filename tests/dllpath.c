/* Which file a DLL name loads from (tests/install.sh: Titania's own DXVK/VKD3D-Proton come after
 * TITANIA_DLL_PATH and before Proton's). Prints "LOADED <path>" or "FAILED <error>" per name, in order.
 * -x FLAGS (hex): LoadLibraryExA with these flags (LOAD_WITH_ALTERED_SEARCH_PATH: 8).
 * -p PROC: after each LOADED line "PROC 1" or "PROC 0", whether the module exports PROC (builtin or a file of that name).
 *
 * dllpath.exe proxy NAME...: each NAME.dll next to this program is a wrapper's copy (tests/fakedll_dll.c);
 * loading <system directory>\NAME.dll by path must not give that copy back (bug: loads by path matched loaded
 * modules by name only, so DDrawCompat/dxwrapper-style wrappers and dinput8 proxies got themselves back and
 * recursed). Prints "PROXY OK". */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;
#define ok(c, ...) do { if (!(c)) { failures++; printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static void proxy(const char *name)
{
    char dll[64], own[MAX_PATH], sys[MAX_PATH], file[MAX_PATH];
    snprintf(dll, sizeof dll, "%s.dll", name);
    GetModuleFileNameA(NULL, own, sizeof own);
    char *sl = strrchr(own, '\\');
    if (sl) sl[1] = 0;
    strncat(own, dll, sizeof own - strlen(own) - 1);
    UINT n = GetSystemDirectoryA(sys, sizeof sys);
    snprintf(sys + n, sizeof sys - n, "\\%s", dll);

    SetLastError(0xdeadbeef);
    ok(GetModuleHandleA(sys) == NULL && GetLastError() == ERROR_MOD_NOT_FOUND, "%s: GetModuleHandle(system path) before any load: %lu", name, GetLastError());
    HMODULE p = LoadLibraryA(dll);   /* the search order: the program's directory first, the wrapper */
    ok(p && GetProcAddress(p, "fakedll_marker"), "%s: the copy next to the program: %p", name, (void *)p);
    if (!p) return;
    ok(GetModuleHandleA(dll) == p, "%s: GetModuleHandle by name", name);
    ok(GetModuleHandleA(own) == p, "%s: GetModuleHandle by the copy's full path", name);
    ok(GetModuleHandleA(sys) == NULL, "%s: GetModuleHandle(system path) is not the copy", name);
    HMODULE again = LoadLibraryA(own);   /* the same file by its path: the same module */
    ok(again == p, "%s: LoadLibrary of the copy's path: %p, want %p", name, (void *)again, (void *)p);
    if (again) FreeLibrary(again);
    /* repeated loads by path: in-memory hits that count references (review 138 F1: they ran the redist scan first) */
    for (int i = 0; i < 3; i++) ok(LoadLibraryA(own) == p, "%s: load %d by path", name, i);
    for (int i = 0; i < 3; i++) ok(FreeLibrary(p), "%s: free %d", name, i);
    ok(GetModuleHandleA(own) == p, "%s: still loaded after the balanced frees", name);
    /* AS_DATAFILE: the copy's path gives its image; the system path never the copy's (review 138 L: matched by name) */
    HMODULE df = LoadLibraryExA(own, NULL, LOAD_LIBRARY_AS_DATAFILE);
    ok(df == p, "%s: datafile of the copy's path: %p, want %p", name, (void *)df, (void *)p);
    if (df) FreeLibrary(df);
    df = LoadLibraryExA(sys, NULL, LOAD_LIBRARY_AS_DATAFILE);
    ok((HMODULE)((ULONG_PTR)df & ~(ULONG_PTR)3) != p, "%s: datafile of the system path is the copy", name);
    if (df) FreeLibrary(df);

    /* what the wrapper does: the real DLL by its system path */
    SetLastError(0xdeadbeef);
    HMODULE s = LoadLibraryA(sys);
    DWORD err = GetLastError();
    ok(s != p, "%s: LoadLibrary(%s) gave the wrapper back", name, sys);
    if (s && s != p) {
        ok(!GetProcAddress(s, "fakedll_marker"), "%s: system module exports the wrapper's marker", name);
        ok(GetModuleFileNameA(s, file, sizeof file) && _stricmp(file, own), "%s: system module file %s", name, file);
        ok(GetModuleHandleA(sys) == s, "%s: GetModuleHandle(system path) after the load", name);
        ok(GetModuleHandleA(dll) == p, "%s: GetModuleHandle by name stays the first loaded", name);
        HMODULE s2 = LoadLibraryA(sys);
        ok(s2 == s, "%s: a second load by the system path: the same module", name);
        if (s2) FreeLibrary(s2);
        FreeLibrary(s);
    } else if (!s) {
        ok(err == ERROR_MOD_NOT_FOUND, "%s: no system DLL: %lu", name, err);   /* d3d9 without a DXVK */
    }
    FreeLibrary(p);
}

int main(int argc, char **argv)
{
    if (argc < 2) { printf("usage: dllpath [-x flags] name.dll... | proxy NAME...\n"); return 2; }
    if (!strcmp(argv[1], "proxy")) {
        for (int i = 2; i < argc; i++) proxy(argv[i]);
        /* a system path without a file and without a builtin: not found, not a search by name */
        char sys[MAX_PATH]; UINT n = GetSystemDirectoryA(sys, sizeof sys);
        snprintf(sys + n, sizeof sys - n, "\\tt_no_such_dll.dll");
        SetLastError(0xdeadbeef);
        ok(!LoadLibraryA(sys) && GetLastError() == ERROR_MOD_NOT_FOUND, "missing system DLL: %lu", GetLastError());
        /* a builtin-only DLL by its system path: the loaded one */
        snprintf(sys + n, sizeof sys - n, "\\kernel32.dll");
        ok(LoadLibraryA(sys) == GetModuleHandleA("kernel32.dll"), "kernel32 by path");
        ok(GetModuleHandleA(sys) == GetModuleHandleA("kernel32.dll"), "GetModuleHandle(kernel32 by path)");
        if (failures) { printf("%d failures\n", failures); return 1; }
        printf("PROXY OK\n");
        return 0;
    }
    DWORD flags = 0;
    const char *proc = NULL;
    int i = 1, rc = 0;
    if (i + 1 < argc && !strcmp(argv[i], "-x")) { flags = (DWORD)strtoul(argv[i + 1], NULL, 16); i += 2; }
    if (i + 1 < argc && !strcmp(argv[i], "-p")) { proc = argv[i + 1]; i += 2; }
    if (i >= argc) { printf("usage: dllpath [-x flags] name.dll...\n"); return 2; }
    for (; i < argc; i++) {
        HMODULE m = flags ? LoadLibraryExA(argv[i], NULL, flags) : LoadLibraryA(argv[i]);
        if (!m) { printf("FAILED %lu\n", GetLastError()); rc = 1; continue; }
        char path[MAX_PATH];
        DWORD n = GetModuleFileNameA(m, path, sizeof path);
        printf("LOADED %s\n", n ? path : "?");
        if (proc) printf("PROC %d\n", GetProcAddress(m, proc) != NULL);
    }
    return rc;
}
