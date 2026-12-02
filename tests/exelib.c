/* LoadLibrary of a program file, and a DLL that wipes its own header (review 76 F1/F2):
 *   - an EXE loaded as a library: its entry point (the program's start) does not run, its imports are not
 *     resolved (one names a DLL that does not exist: the load still succeeds, as on Windows), its TLS callback
 *     does not run, its exports are there; FreeLibrary works
 *   - a DLL that zeroes its DOS/NT header in DLL_PROCESS_ATTACH (anti-dump) still gets DLL_THREAD_ATTACH,
 *     DLL_THREAD_DETACH and DLL_PROCESS_DETACH: the loader decided "DLL or EXE" once, at load
 * Prints EXELIB OK. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

static DWORD WINAPI thread(void *p) { (void)p; return 0; }

static void dir_of_self(char *out, const char *file)
{
    GetModuleFileNameA(NULL, out, MAX_PATH);
    char *s = strrchr(out, '\\');
    strcpy(s ? s + 1 : out, file);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    char path[MAX_PATH], v[16];

    /* an EXE as a library */
    dir_of_self(path, "exelib_prog.exe");
    SetLastError(0xdeadbeef);
    HMODULE m = LoadLibraryA(path);
    CHECK(m != NULL, "LoadLibrary(exelib_prog.exe) failed: %lu (its missing import must not count)", GetLastError());
    if (m) {
        CHECK(!GetEnvironmentVariableA("EXELIB_MAIN", v, sizeof v), "the EXE's entry point ran");
        CHECK(!GetEnvironmentVariableA("EXELIB_TLS", v, sizeof v), "the EXE's TLS callback ran");
        CHECK(GetProcAddress(m, "exelib_answer") != NULL, "the EXE's export is missing");
        CHECK(!GetModuleHandleA("exelib_none.dll"), "its import was loaded");
        CHECK(FreeLibrary(m), "FreeLibrary(EXE) failed: %lu", GetLastError());
    }
    /* a missing file stays a failure */
    dir_of_self(path, "exelib_nosuch.exe");
    SetLastError(0xdeadbeef);
    CHECK(!LoadLibraryA(path) && GetLastError() == ERROR_MOD_NOT_FOUND, "missing file: %lu", GetLastError());

    /* a DLL that wipes its header */
    dir_of_self(path, "exelib_wipe.dll");
    m = LoadLibraryA(path);
    CHECK(m != NULL, "LoadLibrary(exelib_wipe.dll) failed: %lu", GetLastError());
    if (m) {
        CHECK(*(WORD *)m != IMAGE_DOS_SIGNATURE, "the header was not wiped (test setup)");
        HANDLE t = CreateThread(NULL, 0, thread, NULL, 0, NULL);
        WaitForSingleObject(t, INFINITE);
        CloseHandle(t);
        CHECK(GetEnvironmentVariableA("EXELIB_TA", v, sizeof v) && !strcmp(v, "1"), "no DLL_THREAD_ATTACH after the wipe");
        CHECK(GetEnvironmentVariableA("EXELIB_TD", v, sizeof v) && !strcmp(v, "1"), "no DLL_THREAD_DETACH after the wipe");
        CHECK(FreeLibrary(m), "FreeLibrary failed");
        CHECK(GetEnvironmentVariableA("EXELIB_PD", v, sizeof v) && !strcmp(v, "1"), "no DLL_PROCESS_DETACH after the wipe");
    }
    if (!fails) printf("EXELIB OK\n");
    return fails != 0;
}
