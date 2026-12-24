/*
 * What the names of files and modules cost, and that searches for one full name answer as before (DEAR-2 to DEAR-5).
 * argv: cost        instructions, counted by tests/step_count.py, so no result depends on the load of the PC: how much each further
 *                   character of a name costs, LoadLibrary of a loaded DLL, and GetFileSizeEx
 *       threads N   starts N threads, one after the other
 *       names       names with other letters than ASCII, up to every length, in files and modules
 *       find DIR    FindFirstFile of one full name in DIR\dir, a folder that did not change for two seconds, while tests/run_tests.sh
 *                   counts how often it is opened (tests/dir_opens.py): hardly ever, not each time. Then after changes: a new file, a
 *                   deleted one, a file replaced by a folder, the folder itself replaced by another, one that may be entered but no
 *                   longer read (run_tests.sh takes that right away at DIR\go and makes DIR\went)
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)

static WCHAR name[300];
static int steps(void (*fn)(void))   /* the first call is not counted */
{
    int n = 0, locked = 0;
    fn();
    __asm__ volatile("int3; jmp 1f; .ascii \"STEP\"; 1:" ::: "memory");
    fn();
    __asm__ volatile("int3; jmp 1f; .ascii \"DONE\"; 1:" : "=a"(n), "=d"(locked) :: "memory");
    return n;
}
static DWORD attrs;
static HMODULE mod;
static void attr(void) { attrs = GetFileAttributesW(name); }
static void handle(void) { mod = GetModuleHandleW(name); }
static void load(void) { mod = LoadLibraryW(L"kernel32.dll"); }
static HANDLE file;
static LARGE_INTEGER size;
static void file_size(void) { size.QuadPart = -1; GetFileSizeEx(file, &size); }
static void full(const WCHAR *front, int n)   /* front, then n letters */
{
    int k = lstrlenW(lstrcpyW(name, front));
    while (n--) name[k++] = L'q';
    name[k] = 0;
}
static void cost(void)
{
    int c[2];
    CreateDirectoryW(L"C:\\ttnames", NULL);
    for (int i = 0; i < 2; i++) {
        full(L"C:\\ttnames\\", 8 + i * 100);
        CloseHandle(CreateFileW(name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
        c[i] = steps(attr);
        CHECK(attrs == FILE_ATTRIBUTE_ARCHIVE, "%#lx, error %lu", attrs, GetLastError());
        DeleteFileW(name);
    }
    printf("GetFileAttributesW: %d instructions, %d with 100 characters more\n", c[0], c[1]);
    CHECK(c[1] - c[0] < 6500, "%d instructions for a character", (c[1] - c[0]) / 100);   /* 45; was 79, on i386 83 */
    for (int i = 0; i < 2; i++) { full(L"", 8 + i * 48); c[i] = steps(handle); CHECK(!mod && GetLastError() == ERROR_MOD_NOT_FOUND, "%p, error %lu", (void *)mod, GetLastError()); }
    printf("GetModuleHandleW: %d instructions, %d with 48 characters more\n", c[0], c[1]);
    CHECK(c[1] - c[0] < 48 * 70, "%d instructions for a character", (c[1] - c[0]) / 48);   /* 49, on i386 56; was 85 and 100 */
    c[0] = steps(load);
    printf("LoadLibraryW of a loaded DLL: %d instructions\n", c[0]);
    CHECK(mod == GetModuleHandleW(L"KERNEL32"), "%p", (void *)mod);
    CHECK(c[0] < (sizeof(void *) == 8 ? 3400 : 4300), "%d instructions", c[0]);   /* 2741, on i386 3797; was 3525 and 4804. With the string functions of glibc: 3159 on a processor without AVX and BMI2 */
    file = CreateFileW(L"C:\\ttnames\\size", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    c[0] = steps(file_size);
    printf("GetFileSizeEx: %d instructions\n", c[0]);
    CHECK(size.QuadPart == 0, "%lld, error %lu", size.QuadPart, GetLastError());
    CHECK(c[0] > 20 && c[0] < (sizeof(void *) == 8 ? 275 : 601), "%d instructions", c[0]);   /* 253, on i386 574; was 602 there (DEAR-8) */
    CloseHandle(file);
}

static void names(void)
{
    static const WCHAR other[] = { 0x7F, 0xE4, 0x3B1, 0x4E2D, 0xD83D, 0xDE00, 0xFFFD };   /* (halves of a pair, too) */
    CreateDirectoryW(L"C:\\ttnames2", NULL);
    for (int n = 1; n <= 20; n++) for (int at = 0; at < n; at++) {
        full(L"C:\\ttnames2\\", n);
        name[12 + at] = other[(n + at) % 7];
        HANDLE h = CreateFileW(name, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "%d, %d: error %lu", n, at, GetLastError());
        CloseHandle(h);
        WIN32_FIND_DATAW d;
        h = FindFirstFileW(L"C:\\ttnames2\\*q*", &d);
        if (n == 1) h = FindFirstFileW(name, &d);
        CHECK(h != INVALID_HANDLE_VALUE && !lstrcmpW(d.cFileName, name + 12), "%d, %d: error %lu, unit %#x", n, at, GetLastError(), d.cFileName[at]);
        if (h != INVALID_HANDLE_VALUE) FindClose(h);
        CHECK(DeleteFileW(name), "%d, %d: error %lu", n, at, GetLastError());
    }
    CHECK(RemoveDirectoryW(L"C:\\ttnames2"), "error %lu", GetLastError());
    /* modules: any case, a path in front, letters beyond ASCII */
    WCHAR self[MAX_PATH], to[MAX_PATH];
    HMODULE k = GetModuleHandleW(L"kernel32.dll");
    CHECK(k && k == GetModuleHandleW(L"KeRnEl32") && k == GetModuleHandleA("KERNEL32.DLL") && k == LoadLibraryW(L"KERNEL32.dLL"), "%p", (void *)k);
    CHECK(!GetModuleHandleW(L"kernel32.dl") && GetLastError() == ERROR_MOD_NOT_FOUND, "error %lu", GetLastError());
    GetModuleFileNameW(NULL, self, MAX_PATH);
    GetTempPathW(MAX_PATH - 20, to); lstrcatW(to, L"TT\xC4\xD6\x416 Mod.dll");
    CHECK(CopyFileW(self, to, FALSE), "error %lu", GetLastError());
    HMODULE m = LoadLibraryExW(to, NULL, DONT_RESOLVE_DLL_REFERENCES);
    CHECK(m, "error %lu", GetLastError());
    CHECK(GetModuleHandleW(L"tt\xE4\xF6\x436 mOD") == m && GetModuleHandleW(L"TT\xC4\xD6\x416 MOD.DLL") == m, "%p %p", (void *)m, (void *)GetModuleHandleW(L"tt\xE4\xF6\x436 mod"));
    CHECK(LoadLibraryW(L"tt\xE4\xF6\x436 mod.dll") == m, "error %lu", GetLastError());
    FreeLibrary(m); FreeLibrary(m);
    DeleteFileW(to);
}

static WCHAR dir[300];
static const WCHAR *in(const WCHAR *file) { static WCHAR p[2][400]; static int i; i ^= 1; swprintf(p[i], 400, L"%ls%ls", dir, file); return p[i]; }
static void make(const WCHAR *p, DWORD size)
{
    DWORD n;
    HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, dir, size, &n, NULL), "%ls: error %lu", p, GetLastError());
    CloseHandle(h);
}
/* the error of a search for file below dir; found: the name must be as (in this case), its size size, and there is no second one */
static DWORD search(const WCHAR *file, const WCHAR *as, DWORD size)
{
    WIN32_FIND_DATAW d;
    HANDLE h = FindFirstFileW(in(file), &d);
    if (h == INVALID_HANDLE_VALUE) return GetLastError();
    CHECK(!lstrcmpW(d.cFileName, as) && d.nFileSizeLow == size, "%ls: %ls, %lu bytes", file, d.cFileName, d.nFileSizeLow);
    CHECK(!FindNextFileW(h, &d) && GetLastError() == ERROR_NO_MORE_FILES, "%ls: error %lu", file, GetLastError());
    FindClose(h);
    return 0;
}
static void find(void)
{
    Sleep(2100);   /* until the last change of the folder is two seconds old */
    for (int i = 0; i < 20; i++) {
        DWORD e = search(L"\\dir\\Some File.dat", L"Some File.dat", 3); CHECK(!e, "error %lu", e);
        e = search(L"\\dir\\sOME fILE.DAT", L"Some File.dat", 3); CHECK(!e, "error %lu", e);
        e = search(L"\\dir\\none", L"", 0); CHECK(e == ERROR_FILE_NOT_FOUND, "error %lu", e);
    }
    DWORD e = search(L"\\dir\\Some File.dat.", L"Some File.dat", 3); CHECK(!e, "error %lu", e);
    e = search(L"\\dir\\new", L"", 0); CHECK(e == ERROR_FILE_NOT_FOUND, "error %lu", e);
    make(in(L"\\dir\\new"), 7);
    e = search(L"\\dir\\NEW", L"new", 7); CHECK(!e, "error %lu", e);
    CHECK(DeleteFileW(in(L"\\dir\\new")), "error %lu", GetLastError());
    e = search(L"\\dir\\new", L"", 0); CHECK(e == ERROR_FILE_NOT_FOUND, "deleted: error %lu", e);
    CHECK(CreateDirectoryW(in(L"\\dir\\New"), NULL), "error %lu", GetLastError());
    e = search(L"\\dir\\new", L"New", 0); CHECK(!e, "a folder: error %lu", e);
    /* another folder under the name */
    CHECK(MoveFileW(in(L"\\dir"), in(L"\\old")) && CreateDirectoryW(in(L"\\dir"), NULL), "error %lu", GetLastError());
    e = search(L"\\dir\\Some File.dat", L"", 0); CHECK(e == ERROR_FILE_NOT_FOUND, "the new folder: error %lu", e);
    e = search(L"\\old\\Some File.dat", L"Some File.dat", 3); CHECK(!e, "the old one: error %lu", e);
    CHECK(RemoveDirectoryW(in(L"\\dir")), "error %lu", GetLastError());
    e = search(L"\\dir\\Some File.dat", L"", 0); CHECK(e == ERROR_PATH_NOT_FOUND, "no folder: error %lu", e);
    e = search(L"\\file\\x", L"", 0); CHECK(e == ERROR_DIRECTORY, "a file as the folder: error %lu", e);
    /* a folder that may be entered but not read: access denied, also for a name in it */
    e = search(L"\\shut\\in it", L"in it", 0); CHECK(!e, "error %lu", e);
    make(in(L"\\go"), 0);
    for (int i = 0; i < 400 && GetFileAttributesW(in(L"\\went")) == INVALID_FILE_ATTRIBUTES; i++) Sleep(10);
    CHECK(GetFileAttributesW(in(L"\\went")) != INVALID_FILE_ATTRIBUTES, "run_tests.sh did not answer");
    DWORD all = search(L"\\shut\\*", L"", 0);
    e = search(L"\\shut\\in it", L"in it", 0);
    printf("a folder without the right to read: error %lu, listed %lu\n", e, all);
    CHECK(e == all && e == ERROR_ACCESS_DENIED, "error %lu, listed %lu", e, all);
}

static DWORD WINAPI thread(void *p) { return p == NULL; }
static void threads(int n)   /* tests/run_tests.sh counts what each start asks the kernel for */
{
    while (n--) {
        HANDLE t = CreateThread(NULL, 0, thread, &fails, 0, NULL);
        CHECK(t && WaitForSingleObject(t, 20000) == WAIT_OBJECT_0, "error %lu", GetLastError());
        CloseHandle(t);
    }
}

int main(int c, char **v)
{
    const char *m = c > 1 ? v[1] : "";
    setvbuf(stdout, NULL, _IONBF, 0);
    if (c > 2) MultiByteToWideChar(CP_UTF8, 0, v[2], -1, dir, 300);
    if (!strcmp(m, "cost")) cost();
    else if (!strcmp(m, "names")) names();
    else if (!strcmp(m, "find") && c > 2) find();
    else if (!strcmp(m, "threads") && c > 2) threads(wcstol(dir, NULL, 10));
    else return 2;
    if (!fails) printf("NAME CALLS %s OK\n", m);
    return fails != 0;
}
