/* test_loader_search_1440: where LoadLibrary looks for a DLL, and what that costs.
 *   reads  R1: a folder of the search is read once and again only when it changed. dir_reads.so (LD_PRELOAD) adds a byte to
 *          $TT_DIR_READS for every reading of a folder with "tt_reads" in its path
 *   cost   (under tests/step_count.py) LDRSP-11: LoadLibrary of a loaded DLL of the program does not compare its name with all built-in ones
 *   subsystem  DH-3: the Subsystem in the header of the system DLLs, in memory and in the file
 *   fresh  a DLL that came just now, by this or by another process, is found at once, in any letters, and not when it is gone */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { DWORD e_ = GetLastError(); fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf(" (error %lu)\n", e_); fflush(stdout); } } while (0)
#define DLL "test_loader_2_dep.dll"
static char root[MAX_PATH], dir[3][MAX_PATH], self[MAX_PATH];
static const char *in(int d, const char *n) { static char b[4][MAX_PATH * 2]; static int i; char *r = b[i++ & 3]; snprintf(r, sizeof b[0], "%s\\%s", dir[d], n); return r; }
static long reads(void)
{
    char p[MAX_PATH] = "Z:"; WIN32_FILE_ATTRIBUTE_DATA a;
    GetEnvironmentVariableA("TT_DIR_READS", p + 2, sizeof p - 2);
    return GetFileAttributesExA(p, GetFileExInfoStandard, &a) ? (long)a.nFileSizeLow : -1;
}
static void set_up(void)   /* PATH: three folders of 60 files */
{
    char path[MAX_PATH * 4];
    GetTempPathA(MAX_PATH, root);
    strcat(root, "tt_reads_search");
    CreateDirectoryA(root, NULL);
    for (int d = 0; d < 3; d++) {
        snprintf(dir[d], MAX_PATH, "%s\\Folder%d", root, d);
        CHECK(CreateDirectoryA(dir[d], NULL), "folder %d", d);
        for (int i = 0; i < 60; i++) {
            char n[32]; snprintf(n, sizeof n, "Other%02d.txt", i);
            CloseHandle(CreateFileA(in(d, n), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
        }
    }
    snprintf(path, sizeof path, "%s;%s;%s", dir[0], dir[1], dir[2]);
    SetEnvironmentVariableA("PATH", path);
}
static void clean_up(void)
{
    for (int d = 0; d < 3; d++) {
        for (int i = 0; i < 60; i++) { char n[32]; snprintf(n, sizeof n, "Other%02d.txt", i); DeleteFileA(in(d, n)); }
        RemoveDirectoryA(dir[d]);
    }
    RemoveDirectoryA(root);
}
static HMODULE load(const char *name, const char *where)   /* where: the file that has to be it, NULL: none */
{
    char got[MAX_PATH] = "";
    SetLastError(0xdead);
    HMODULE m = LoadLibraryA(name);
    if (m) GetModuleFileNameA(m, got, MAX_PATH);
    CHECK(where ? m && !lstrcmpiA(got, where) : !m && GetLastError() == ERROR_MOD_NOT_FOUND, "%s: %s, not %s", name, got, where ? where : "(none)");
    return m;
}
static void reads_mode(void)
{
    CHECK(CopyFileA(DLL, in(2, "Lse_Last.dll"), FALSE), "copy");
    Sleep(100);   /* a folder that changed just now may change again with the same time stamp */
    long a = reads();
    for (int i = 0; i < 50; i++) { char n[32]; snprintf(n, sizeof n, "lse_none_%d.dll", i); load(n, NULL); }
    long b = reads();
    for (int i = 0; i < 50; i++) FreeLibrary(load("LSE_LAST.DLL", in(2, "Lse_Last.dll")));
    long c = reads();
    printf("readings of three folders: %ld for 50 names that are not there, %ld more for 50 loads from the last one\n", b - a, c - b);
    CHECK(a >= 0 && b - a == 3 && c == b, "read again though nothing changed");
    CHECK(DeleteFileA(in(2, "Lse_Last.dll")), "delete");
}
static void other_process(const char *what, const char *to)
{
    char cmd[MAX_PATH * 3]; STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    snprintf(cmd, sizeof cmd, "\"%s\" %s \"%s\"", self, what, to);
    if (!CreateProcessA(self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "%s", cmd); return; }
    DWORD code = 99;
    CHECK(!WaitForSingleObject(pi.hProcess, 10000) && GetExitCodeProcess(pi.hProcess, &code) && !code, "%s: %lu", what, code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}
static void fresh_mode(void)
{
    for (int i = 0; i < 20; i++) {   /* faster than the time stamps of the folder */
        const int d = i % 3;
        load("lse_fresh.dll", NULL);
        CHECK(CopyFileA(DLL, in(d, "Lse_Fresh.dll"), FALSE), "copy %d", i);
        FreeLibrary(load("LSE_fresh.dll", in(d, "Lse_Fresh.dll")));
        CHECK(DeleteFileA(in(d, "Lse_Fresh.dll")), "delete %d", i);
    }
    load("lse_other.dll", NULL);
    other_process("copy", in(1, "Lse_Other.dll"));
    FreeLibrary(load("lse_OTHER.dll", in(1, "Lse_Other.dll")));
    FreeLibrary(load("Lse_Other", in(1, "Lse_Other.dll")));
    other_process("delete", in(1, "Lse_Other.dll"));
    load("lse_other.dll", NULL);
}
static void cost_mode(void)
{
    unsigned n = 0, locked = 0;
    HMODULE m = LoadLibraryA(DLL);
    CHECK(m != NULL, "load");
    FreeLibrary(LoadLibraryA(DLL));   /* what only the first one does */
    __asm__ volatile("int3; jmp 1f; .ascii \"STEP\"; 1:" ::: "memory");
    HMODULE again = LoadLibraryA(DLL);
    FreeLibrary(again);
    __asm__ volatile("int3; jmp 1f; .ascii \"DONE\"; 1:" : "=a"(n), "=d"(locked) :: "memory");
    printf("LoadLibrary and FreeLibrary of a loaded DLL: %u instructions\n", n);
    CHECK(again == m && n && n < 10000, "%u instructions", n);
}
static int subsystem(const void *b, DWORD n)
{
    const IMAGE_DOS_HEADER *d = b;
    return n < 0x400 || d->e_magic != IMAGE_DOS_SIGNATURE || d->e_lfanew > 0x300 ? -1 : ((const IMAGE_NT_HEADERS *)((const char *)b + d->e_lfanew))->OptionalHeader.Subsystem;
}
static void subsystem_mode(void)   /* RUN18 CE b 5 */
{
    static const struct { const char *dll; int want; } rows[] = { { "ntdll", 3 }, { "kernel32", 3 }, { "kernelbase", 3 }, { "advapi32", 3 }, { "gdi32", 3 },
        { "combase", 3 }, { "ws2_32", 3 }, { "ucrtbase", 3 }, { "user32", 2 }, { "win32u", 2 }, { "shlwapi", 2 }, { "crypt32", 2 }, { "wintrust", 2 }, { "msvcrt", 2 } };
    for (size_t i = 0; i < sizeof rows / sizeof *rows; i++) {
        static char head[0x1000];
        char p[MAX_PATH]; DWORD n = 0;
        HMODULE m = LoadLibraryA(rows[i].dll);
        CHECK(m && subsystem(m, 0x1000) == rows[i].want, "%s: subsystem %d, not %d", rows[i].dll, m ? subsystem(m, 0x1000) : -1, rows[i].want);
        GetSystemDirectoryA(p, sizeof p);
        snprintf(p + strlen(p), sizeof p - strlen(p), "\\%s.dll", rows[i].dll);
        HANDLE f = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(ReadFile(f, head, sizeof head, &n, NULL) && subsystem(head, n) == rows[i].want, "%s: subsystem %d, not %d", p, subsystem(head, n), rows[i].want);
        CloseHandle(f);
    }
}
int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "";
    if (argc > 2 && !strcmp(mode, "copy")) return !CopyFileA(DLL, argv[2], FALSE);
    if (argc > 2 && !strcmp(mode, "delete")) return !DeleteFileA(argv[2]);
    GetModuleFileNameA(NULL, self, MAX_PATH);
    if (!strcmp(mode, "start")) { printf("LOADER SEARCH start OK\n"); return 0; }   /* what a start costs is counted outside */
    if (!strcmp(mode, "cost") || !strcmp(mode, "subsystem")) {
        if (mode[0] == 'c') cost_mode(); else subsystem_mode();
        if (!fails) printf("LOADER SEARCH %s OK\n", mode);
        return fails != 0;
    }
    set_up();
    if (!strcmp(mode, "reads")) reads_mode();
    else if (!strcmp(mode, "fresh")) fresh_mode();
    else fails++;
    clean_up();
    if (!fails) printf("LOADER SEARCH %s OK\n", mode);
    return fails != 0;
}
