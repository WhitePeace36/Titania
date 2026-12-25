/* Wave 837 regression test (Black Desert's XignCode, error E019100B): every loaded builtin's FullDllName is a
 * readable PE file of the process's architecture on disk (xinput1_3, winevulkan, atiadlxx were missing; WMI's
 * wbemprox is named system32\wbem as on Windows), and NtCreateFile/NtOpenFile of the volume "\??\C:" with
 * FILE_NON_DIRECTORY_FILE reach the volume device (bug: STATUS_FILE_IS_A_DIRECTORY from the root's attributes); so do
 * "\??\Volume{G}" and "\??\PhysicalDrive0". */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s (err %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

typedef NTSTATUS (NTAPI *NtCreateFile_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, LARGE_INTEGER *,
                                         ULONG, ULONG, ULONG, ULONG, void *, ULONG);
typedef NTSTATUS (NTAPI *NtOpenFile_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, ULONG, ULONG);
static NtCreateFile_t pNtCreateFile;
static NtOpenFile_t pNtOpenFile;
static NTSTATUS (NTAPI *pNtClose)(HANDLE);

#define ST_ACCESS_DENIED ((NTSTATUS)0xC0000022)
#define ST_NAME_NOT_FOUND ((NTSTATUS)0xC0000034)
#define ST_FILE_IS_A_DIRECTORY ((NTSTATUS)0xC00000BA)
#define OPT_NONDIR_SYNC (0x40 /* FILE_NON_DIRECTORY_FILE */ | 0x20 /* FILE_SYNCHRONOUS_IO_NONALERT */)

static NTSTATUS nt_open(const WCHAR *nt_path, ACCESS_MASK acc, ULONG opts, BOOL create, HANDLE *h)
{
    UNICODE_STRING us = { (USHORT)(wcslen(nt_path) * 2), (USHORT)(wcslen(nt_path) * 2 + 2), (WCHAR *)nt_path };
    OBJECT_ATTRIBUTES oa = { .Length = sizeof oa, .ObjectName = &us, .Attributes = 0x40 /* OBJ_CASE_INSENSITIVE */ };
    IO_STATUS_BLOCK io;
    *h = NULL;
    return create ? pNtCreateFile(h, acc, &oa, &io, NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, 1 /* FILE_OPEN */, opts, NULL, 0)
                  : pNtOpenFile(h, acc, &oa, &io, FILE_SHARE_READ | FILE_SHARE_WRITE, opts);
}

/* the module's file: named by GetModuleFileName, there, a PE image of this process's machine */
static void check_backing_file(const char *dll, const WCHAR *want_tail)
{
    HMODULE m = LoadLibraryA(dll);
    if (!m) {   /* atiadlxx exists only where an AMD GPU is, as on Windows */
        CHECK(GetLastError() == ERROR_MOD_NOT_FOUND);
        printf("%s: not available here (err %lu), skipped\n", dll, GetLastError());
        return;
    }
    WCHAR path[MAX_PATH];
    DWORD n = GetModuleFileNameW(m, path, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH);
    size_t tl = wcslen(want_tail);
    CHECK(n > tl && !_wcsicmp(path + n - tl, want_tail));
    CHECK(GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES);

    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    if (f != INVALID_HANDLE_VALUE) {
        BYTE b[0x400];
        DWORD got = 0;
        CHECK(ReadFile(f, b, sizeof b, &got, NULL) && got == sizeof b);
        LONG lf = 0;
        memcpy(&lf, b + 0x3C, 4);
        WORD mach = 0;
        if (got == sizeof b && lf > 0 && lf + 6 <= (LONG)sizeof b) memcpy(&mach, b + lf + 4, 2);
        CHECK(b[0] == 'M' && b[1] == 'Z');
        CHECK(lf > 0 && lf + 6 <= (LONG)sizeof b && !memcmp(b + lf, "PE\0\0", 4));
#ifdef _WIN64
        CHECK(mach == IMAGE_FILE_MACHINE_AMD64);
#else
        CHECK(mach == IMAGE_FILE_MACHINE_I386);
#endif
        CloseHandle(f);
    }
    /* as XignCode opens it */
    WCHAR nt[MAX_PATH + 8] = L"\\??\\";
    wcscat(nt, path);
    HANDLE h;
    NTSTATUS st = nt_open(nt, GENERIC_READ | SYNCHRONIZE, OPT_NONDIR_SYNC, TRUE, &h);
    CHECK(st == 0);
    if (!st) pNtClose(h);
    printf("%s: %ls\n", dll, path);
}

static void test_backing_files(void)
{
#ifdef _WIN64
    check_backing_file("xinput1_3.dll", L"\\system32\\xinput1_3.dll");
    check_backing_file("winevulkan.dll", L"\\system32\\winevulkan.dll");
    check_backing_file("atiadlxx.dll", L"\\system32\\atiadlxx.dll");
    check_backing_file("wbemprox.dll", L"\\system32\\wbem\\wbemprox.dll");
#else
    /* Win11 26100 WoW64 GetModuleFileNameW reports \system32\ (run17/p16_sweep209:141-155, table.tsv wave_837.c:52);
     * CreateFileW/NtCreateFile still open the redirected SysWOW64 i386 PE image (verified by IMAGE_FILE_MACHINE_I386). */
    check_backing_file("xinput1_3.dll", L"\\system32\\xinput1_3.dll");
    check_backing_file("winevulkan.dll", L"\\system32\\winevulkan.dll");
    check_backing_file("atiadlxy.dll", L"\\system32\\atiadlxy.dll");
    check_backing_file("wbemprox.dll", L"\\system32\\wbem\\wbemprox.dll");
#endif
    /* failure: a DLL that does not exist stays missing and gets no file */
    SetLastError(0);
    CHECK(!LoadLibraryA("wave837_nosuch.dll") && GetLastError() == ERROR_MOD_NOT_FOUND);
    WCHAR sys[MAX_PATH];
    UINT sl = GetSystemDirectoryW(sys, MAX_PATH);
    CHECK(sl > 0 && sl < MAX_PATH - 32);
    wcscat(sys, L"\\wave837_nosuch.dll");
    CHECK(GetFileAttributesW(sys) == INVALID_FILE_ATTRIBUTES);
}

/* a damaged image of ours is written again by the next process that loads its builtin (rev-837): an empty one (a crash
 * while writing) and a cut one older than the images' stamp (one an earlier runtime wrote) */
static void test_image_repair(void)
{
    WCHAR path[MAX_PATH], cmd[MAX_PATH + 16] = L"\"";
    HMODULE m = GetModuleHandleA("xinput1_3.dll");
    if (!m || !GetModuleFileNameW(m, path, MAX_PATH)) { CHECK(!"xinput1_3 loaded"); return; }
    GetModuleFileNameW(NULL, cmd + 1, MAX_PATH);
    wcscat(cmd, L"\" child");
    BYTE head[0x400];
    DWORD got = 0;
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE && ReadFile(f, head, sizeof head, &got, NULL) && got == sizeof head);
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    if (got != sizeof head) return;
    for (int cut = 0; cut < 2; cut++) {
        f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CHECK(f != INVALID_HANDLE_VALUE);
        if (f == INVALID_HANDLE_VALUE) return;
        if (cut) {
            FILETIME old = { 0, 0x01C0E8C4 };   /* 2001 */
            DWORD w = 0;
            CHECK(WriteFile(f, head, sizeof head, &w, NULL) && w == sizeof head);
            CHECK(SetFileTime(f, NULL, NULL, &old));
        }
        CloseHandle(f);
        STARTUPINFOW si = { .cb = sizeof si };
        PROCESS_INFORMATION pi;
        DWORD code = 1;
        CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
        if (pi.hProcess) {
            WaitForSingleObject(pi.hProcess, 30000);
            GetExitCodeProcess(pi.hProcess, &code);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
        CHECK(code == 0);
        WIN32_FILE_ATTRIBUTE_DATA fa;
        CHECK(GetFileAttributesExW(path, GetFileExInfoStandard, &fa) && fa.nFileSizeLow > sizeof head);
        f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        BYTE b[2] = { 0 };
        CHECK(f != INVALID_HANDLE_VALUE && ReadFile(f, b, 2, &got, NULL) && b[0] == 'M' && b[1] == 'Z');
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    }
}

/* "\??\C:": the volume device, never a directory (BDO: access 0x80100080, FILE_OPEN, FILE_NON_DIRECTORY_FILE) */
static void test_volume_open(void)
{
    HANDLE h;
    for (int open = 0; open < 2; open++) {
        BOOL create = !open;
        NTSTATUS st = nt_open(L"\\??\\C:", GENERIC_READ | SYNCHRONIZE | FILE_READ_ATTRIBUTES, OPT_NONDIR_SYNC, create, &h);
        CHECK(st != ST_FILE_IS_A_DIRECTORY);
        CHECK(st == ST_ACCESS_DENIED || st == 0);   /* data access: an administrator only (Titania: never) */
        if (!st) pNtClose(h);
        st = nt_open(L"\\??\\C:", SYNCHRONIZE | FILE_READ_ATTRIBUTES, OPT_NONDIR_SYNC, create, &h);
        CHECK(st == 0 && h != NULL);
        if (!st) pNtClose(h);
        /* a drive letter nobody has: no such device */
        DWORD drives = GetLogicalDrives();
        WCHAR free_vol[] = L"\\??\\Q:";
        for (WCHAR l = L'Q'; l <= L'Y'; l++) if (!(drives & (1u << (l - L'A')))) { free_vol[4] = l; break; }
        if (!(drives & (1u << (free_vol[4] - L'A')))) {
            st = nt_open(free_vol, SYNCHRONIZE | FILE_READ_ATTRIBUTES, OPT_NONDIR_SYNC, create, &h);
            CHECK(st == ST_NAME_NOT_FOUND);
            if (!st) pNtClose(h);
        }
    }
    /* the drive's root directory is still a directory */
    NTSTATUS st = nt_open(L"\\??\\C:\\", SYNCHRONIZE | FILE_READ_ATTRIBUTES, OPT_NONDIR_SYNC, TRUE, &h);
    CHECK(st == ST_FILE_IS_A_DIRECTORY);
    if (!st) pNtClose(h);
    /* Win11 26100: direct device open (SYNCHRONIZE|FILE_READ_ATTRIBUTES) with FILE_DIRECTORY_FILE succeeds */
    st = nt_open(L"\\??\\C:", SYNCHRONIZE | FILE_READ_ATTRIBUTES, 0x1 /* FILE_DIRECTORY_FILE */ | 0x20, TRUE, &h);
    CHECK(st == 0 && h != NULL);
    if (!st) pNtClose(h);
    /* "\??\Volume{G}" (GetVolumeNameForVolumeMountPoint's "\\?\Volume{G}\"): the volume device without the '\', its
     * root directory with it */
    WCHAR vol[64];
    CHECK(GetVolumeNameForVolumeMountPointW(L"C:\\", vol, 64));
    if (!wcsncmp(vol, L"\\\\?\\Volume{", 11) && wcslen(vol) == 49) {
        vol[1] = L'?';   /* "\\?\" -> "\??\" */
        st = nt_open(vol, SYNCHRONIZE | FILE_READ_ATTRIBUTES, OPT_NONDIR_SYNC, TRUE, &h);
        CHECK(st == ST_FILE_IS_A_DIRECTORY);
        if (!st) pNtClose(h);
        vol[48] = 0;
        st = nt_open(vol, GENERIC_READ | SYNCHRONIZE | FILE_READ_ATTRIBUTES, OPT_NONDIR_SYNC, TRUE, &h);
        CHECK(st == ST_ACCESS_DENIED || st == 0);
        if (!st) pNtClose(h);
        st = nt_open(vol, SYNCHRONIZE | FILE_READ_ATTRIBUTES, OPT_NONDIR_SYNC, TRUE, &h);
        CHECK(st == 0 && h != NULL);
        if (!st) pNtClose(h);
    } else CHECK(!"volume name of C:");
    /* "\??\PhysicalDrive0": the disk device, never a file or directory */
    st = nt_open(L"\\??\\PhysicalDrive0", GENERIC_READ | SYNCHRONIZE | FILE_READ_ATTRIBUTES, OPT_NONDIR_SYNC, TRUE, &h);
    CHECK(st == ST_ACCESS_DENIED || st == 0);
    if (!st) pNtClose(h);
    st = nt_open(L"\\??\\PhysicalDrive0", SYNCHRONIZE | FILE_READ_ATTRIBUTES, OPT_NONDIR_SYNC, TRUE, &h);
    CHECK(st == 0 && h != NULL);
    if (!st) pNtClose(h);
    /* Win32: the volume through CreateFileW, as before */
    HANDLE v = CreateFileW(L"\\\\.\\C:", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(v != INVALID_HANDLE_VALUE);
    if (v != INVALID_HANDLE_VALUE) CloseHandle(v);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "child")) return LoadLibraryA("xinput1_3.dll") ? 0 : 1;   /* test_image_repair */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtCreateFile = (NtCreateFile_t)GetProcAddress(nt, "NtCreateFile");
    pNtOpenFile = (NtOpenFile_t)GetProcAddress(nt, "NtOpenFile");
    pNtClose = (NTSTATUS (NTAPI *)(HANDLE))GetProcAddress(nt, "NtClose");
    CHECK(pNtCreateFile && pNtOpenFile && pNtClose);
    if (!pNtCreateFile || !pNtOpenFile || !pNtClose) return 1;
    test_backing_files();
    test_image_repair();
    test_volume_open();
    if (fails) { printf("WAVE_837 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_837 OK\n");
    return 0;
}
