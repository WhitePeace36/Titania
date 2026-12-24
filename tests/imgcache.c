/* PE images mapped from the image cache (src/loader.cpp): contents, relocation, copy-on-write
 * isolation between processes, protections, invalidation when the file changes. The runner also
 * runs it with TITANIA_IMAGE_CACHE=0 (the copying path).
 *   changed  a file changed with its size and date kept, and one changed just now, never give the old copy
 *   kept     a copy gets its lasting name (.img), and the next process uses it
 *   refused  (syncfail.so, a cache folder with tt_syncfail_full in its name) not while the disk does not have it: after a power
 *            loss it could be zeros. All three with a cache folder of their own */
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef unsigned int (WINAPI *value_t)(int);
typedef const unsigned int *(WINAPI *ptr_t)(int);
typedef const unsigned int *(WINAPI *table_t)(void);
typedef int (WINAPI *bump_t)(void);
typedef unsigned int (WINAPI *sum_t)(void);
#define N (1 << 19)
static unsigned int expected(int i) { return i < 256 ? 0x1000u + i : i < 512 ? 0x2000u + (i - 256) : 0; }

static void check_module(HMODULE m, unsigned int first)
{
    value_t value = (value_t)GetProcAddress(m, "img_value@4");
    if (!value) value = (value_t)GetProcAddress(m, "img_value");
    ptr_t ptr = (ptr_t)GetProcAddress(m, "img_pointer"); if (!ptr) ptr = (ptr_t)GetProcAddress(m, "img_pointer@4");
    table_t table = (table_t)GetProcAddress(m, "img_table"); if (!table) table = (table_t)GetProcAddress(m, "img_table@0");
    sum_t sum = (sum_t)GetProcAddress(m, "img_checksum"); if (!sum) sum = (sum_t)GetProcAddress(m, "img_checksum@0");
    CHECK(value && ptr && table && sum);
    if (!value || !ptr || !table || !sum) return;
    CHECK(value(0) == first && value(1) == 0x1001 && value(300) == 0x2000 + 44 && value(600) == 0 && value(N - 1) == 0);
    unsigned int s = 0;
    for (int i = 0; i < N; i++) s = s * 31 + (i == 0 ? first : expected(i));
    CHECK(sum() == s);
    const unsigned int *t = table();
    CHECK((const BYTE *)t > (const BYTE *)m && (const BYTE *)t < (const BYTE *)m + 0x1000000);
    CHECK(ptr(0) == t && ptr(1) == t + 100 && ptr(2) == t + 300 && ptr(3) == t + N - 1);   /* relocated pointers */
    MEMORY_BASIC_INFORMATION mi;
    CHECK(VirtualQuery(t + 1000, &mi, sizeof mi) && mi.Type == MEM_IMAGE && mi.Protect == PAGE_READONLY && mi.AllocationBase == (void *)m);
    CHECK(VirtualQuery((void *)value, &mi, sizeof mi) && mi.Type == MEM_IMAGE && mi.Protect == PAGE_EXECUTE_READ);
    CHECK(VirtualQuery(m, &mi, sizeof mi) && mi.Protect == PAGE_READONLY);   /* headers */
    CHECK(((IMAGE_DOS_HEADER *)m)->e_magic == IMAGE_DOS_SIGNATURE);
}

static int bump(HMODULE m) { bump_t b = (bump_t)GetProcAddress(m, "img_bump"); if (!b) b = (bump_t)GetProcAddress(m, "img_bump@0"); return b ? b() : -1; }

/* rewrite the first table value in a DLL file in place */
static BOOL patch_first(const char *path, unsigned int from, unsigned int to)
{
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    DWORD size = GetFileSize(f, NULL), got;
    static BYTE buf[8 << 20];
    BOOL ok = size <= sizeof buf && ReadFile(f, buf, size, &got, NULL) && got == size, done = FALSE;
    unsigned int pat[2] = { from, 0x1001 };
    for (DWORD i = 0; ok && i + 8 <= size; i += 4)
        if (!memcmp(buf + i, pat, 8)) {
            SetFilePointer(f, (LONG)i, NULL, FILE_BEGIN);
            done = WriteFile(f, &to, 4, &got, NULL) && got == 4;
            break;
        }
    CloseHandle(f);
    return done;
}

/* how many copies the cache has (.img: for good, .new: until the disk has it) */
static int copies(const char *kind)
{
    char dir[MAX_PATH], pat[MAX_PATH + 40];
    if (!GetEnvironmentVariableA("XDG_CACHE_HOME", dir, sizeof dir)) return -1;
    snprintf(pat, sizeof pat, "Z:%s/titania/images/*%s", dir, kind);
    WIN32_FIND_DATAA d; int n = 0;
    HANDLE h = FindFirstFileA(pat, &d);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do n += !(d.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY); while (FindNextFileA(h, &d));
    FindClose(h);
    return n;
}
static unsigned int first_value(const char *dll)
{
    HMODULE m = LoadLibraryA(dll);
    value_t v = m ? (value_t)GetProcAddress(m, "img_value@4") : NULL;
    if (m && !v) v = (value_t)GetProcAddress(m, "img_value");
    unsigned int r = v ? v(0) : 0;
    if (m) FreeLibrary(m);
    return r;
}
static DWORD run_self(const char *args)
{
    char self[MAX_PATH], cmd[2 * MAX_PATH]; DWORD code = ~0u;
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, args);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return code;
    WaitForSingleObject(pi.hProcess, 20000);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return code;
}
static void file_facts(const char *path, FILETIME *write, DWORD *size, LONGLONG *change)
{
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    FILE_BASIC_INFO b = { 0 };
    CHECK(f != INVALID_HANDLE_VALUE && GetFileTime(f, NULL, NULL, write) && GetFileInformationByHandleEx(f, FileBasicInfo, &b, sizeof b));
    *size = GetFileSize(f, NULL); *change = b.ChangeTime.QuadPart;
    CloseHandle(f);
}
static void set_write_time(const char *path, const FILETIME *t)
{
    HANDLE f = CreateFileA(path, FILE_WRITE_ATTRIBUTES, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE && SetFileTime(f, NULL, NULL, t));
    CloseHandle(f);
}
#define SETTLE() Sleep(150)   /* a file changed less than 100 ms ago is not kept */

static void test_changed(void)
{
    static const char dll[] = "imgcache_chg.dll";
    FILETIME t0, t1; DWORD n0, n1; LONGLONG c;
    CHECK(CopyFileA("imgcache_dll.dll", dll, FALSE));
    file_facts(dll, &t0, &n0, &c);
    set_write_time(dll, &t0);   /* an updater gives its files the date of its list, before and after */
    SETTLE();
    int n = copies("");
    CHECK(first_value(dll) == 0x1000);
    CHECK(copies("") == n + 1);   /* the case is really one of the cache */
    CHECK(patch_first(dll, 0x1000, 0x5555));
    set_write_time(dll, &t0);
    file_facts(dll, &t1, &n1, &c);
    CHECK(n0 == n1 && !CompareFileTime(&t0, &t1));
    CHECK(first_value(dll) == 0x5555);
    CHECK(run_self("value imgcache_chg.dll") == 0x5555);
    SETTLE();
    n = copies("");
    CHECK(first_value(dll) == 0x5555 && first_value(dll) == 0x5555);
    CHECK(copies("") == n + 1);

    /* changed just now: it can change again without a new time, so no copy is kept. A try that took too long decides nothing */
    BOOL seen = FALSE;
    for (unsigned int v = 0x6000; !seen && v < 0x6020; v++) {
        CHECK(patch_first(dll, v == 0x6000 ? 0x5555 : v - 1, v));
        n = copies("");
        CHECK(first_value(dll) == v);
        FILETIME now; GetSystemTimeAsFileTime(&now);
        int after = copies("");
        file_facts(dll, &t1, &n1, &c);
        if (((LONGLONG)now.dwHighDateTime << 32 | now.dwLowDateTime) - c < 800000) { CHECK(after == n); seen = TRUE; }
    }
    CHECK(seen);
    DeleteFileA(dll);
}
static void test_kept(BOOL refused)
{
    HMODULE m = LoadLibraryA("imgcache_dll.dll");
    CHECK(m != NULL);
    if (m) check_module(m, 0x1000);
    CHECK(run_self("child") == 42);   /* a second process while the disk is still at work */
    if (refused) {
        DWORD t = GetTickCount();
        while (copies(".new") && GetTickCount() - t < 4000) Sleep(20);
        CHECK(copies(".new") == 0 && copies(".img") == 0);
        CHECK(run_self("child") == 42);
        return;
    }
    DWORD t = GetTickCount();
    while ((copies(".new") || copies(".img") < 2) && GetTickCount() - t < 4000) Sleep(20);
    CHECK(copies(".new") == 0 && copies(".img") == 2);   /* the DLL and this program */
    CHECK(run_self("child") == 42 && run_self("value imgcache_dll.dll") == 0x1000);
    CHECK(copies("") == 2);
}

int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "value")) return (int)first_value(argv[2]);
    if (argc > 1 && strcmp(argv[1], "child")) {
        if (!strcmp(argv[1], "changed")) test_changed();
        else if (!strcmp(argv[1], "kept")) test_kept(FALSE);
        else if (!strcmp(argv[1], "refused")) test_kept(TRUE);
        else fails++;
        printf("%s\n", fails ? "IMGCACHE FAIL" : "IMGCACHE OK");
        return fails != 0;
    }
    if (argc > 1 && !strcmp(argv[1], "child")) {   /* a second process: the cached image is pristine */
        HMODULE m = LoadLibraryA("imgcache_dll.dll");
        int r = m ? bump(m) : -2;
        return r;
    }
    HMODULE m = LoadLibraryA("imgcache_dll.dll");
    CHECK(m != NULL);
    if (!m) { printf("IMGCACHE FAIL\n"); return 1; }
    check_module(m, 0x1000);
    CHECK(bump(m) == 42 && bump(m) == 43);   /* writable data: copy-on-write */

    /* the cache entry is not changed by this process's writes: another process starts at 42 */
    char self[MAX_PATH], cmd[MAX_PATH + 16]; GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" child", self);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    WaitForSingleObject(pi.hProcess, 20000);
    DWORD code = 0; GetExitCodeProcess(pi.hProcess, &code);
    CHECK(code == 42);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);

    /* a copy under another name: same preferred base, so it is relocated */
    CHECK(CopyFileA("imgcache_dll.dll", "imgcache_dll2.dll", FALSE));
    SETTLE();
    HMODULE m2 = LoadLibraryA("imgcache_dll2.dll");
    CHECK(m2 != NULL && m2 != m);
    if (m2) { check_module(m2, 0x1000); CHECK(bump(m2) == 42); FreeLibrary(m2); }

    /* the same path changed in place: the new contents load, not the old cache entry */
    CHECK(CopyFileA("imgcache_dll.dll", "imgcache_dll3.dll", FALSE));
    CHECK(patch_first("imgcache_dll3.dll", 0x1000, 0x7777));
    SETTLE();
    HMODULE m3 = LoadLibraryA("imgcache_dll3.dll");
    CHECK(m3 != NULL);
    if (m3) { check_module(m3, 0x7777); CHECK(FreeLibrary(m3)); }
    Sleep(20);   /* a later modification time */
    CHECK(patch_first("imgcache_dll3.dll", 0x7777, 0x8888));
    SETTLE();
    m3 = LoadLibraryA("imgcache_dll3.dll");
    CHECK(m3 != NULL);
    if (m3) { check_module(m3, 0x8888); FreeLibrary(m3); }
    DeleteFileA("imgcache_dll2.dll"); DeleteFileA("imgcache_dll3.dll");

    /* failures: a missing file, a file that is not an image */
    SetLastError(0xdeadbeef);
    CHECK(!LoadLibraryA("imgcache_missing.dll") && GetLastError() == ERROR_MOD_NOT_FOUND);
    HANDLE f = CreateFileA("imgcache_bad.dll", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    static char junk[2 << 20]; DWORD w; WriteFile(f, junk, sizeof junk, &w, NULL); CloseHandle(f);
    SetLastError(0xdeadbeef);
    CHECK(!LoadLibraryA("imgcache_bad.dll") && GetLastError() == ERROR_BAD_EXE_FORMAT);
    DeleteFileA("imgcache_bad.dll");
    FreeLibrary(m);
    printf("%s\n", fails ? "IMGCACHE FAIL" : "IMGCACHE OK");
    return fails != 0;
}
