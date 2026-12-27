/* Regression test for Sweep-121 Wave 1 FS/Reg/Kernel32/Env Win11 26100 parity fixes:
 *   S121-OPEN-15 (LC-03): trailing '\' on regular file -> ERROR_DIRECTORY (267) across FS APIs
 *   S121-OPEN-16 (LC-09): LockFile / LockFileEx / NtLockFile >2^64 overflow -> ERROR_INVALID_LOCK_RANGE (307) / STATUS_INVALID_LOCK_RANGE
 *   S121-OPEN-18 (LC-19): RegGetValueW odd-byte REG_SZ / REG_MULTI_SZ -> truncate odd byte + WCHAR NUL (5B -> 6B)
 *   S121-OPEN-19 (LC-27): lstrcpynW/A n<0 -> NULL, NULL/bad src -> NULL without clobbering LastError
 *   S121-OPEN-20 (LC-30): SetEnvironmentVariableW/A("=", val) succeeds and round-trips (while "A=B" / "==" fail 87)
 *   S121-OPEN-39 (LC-02): \\?\C:/... (fwd slash right after drive) -> ERROR_FILE_NOT_FOUND (2), \\?\C:\dir/f -> 123
 *   S121-OPEN-44 (OSS-24): GetFinalPathNameByHandleA short buffer returns la with LastError == 0 (W stays 8)
 *   S121-OPEN-45 (OSS-27): copied/renamed builtin cmd.exe stub dispatches tt_cmd_main (exit 7)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#ifndef ERROR_INVALID_LOCK_RANGE
#define ERROR_INVALID_LOCK_RANGE 307
#endif

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR_ *ObjectName; ULONG Attributes; PVOID SecurityDescriptor, SecurityQualityOfService; } OA_;
typedef struct { union { NTSTATUS Status; PVOID Pointer; }; ULONG_PTR Information; } IOSB_;

typedef NTSTATUS (WINAPI *fn_NtOpenFile)(PHANDLE, ACCESS_MASK, OA_ *, IOSB_ *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *fn_NtClose)(HANDLE);
typedef NTSTATUS (WINAPI *fn_NtLockFile)(HANDLE, HANDLE, PVOID, PVOID, IOSB_ *, PLARGE_INTEGER, PLARGE_INTEGER, ULONG, BOOLEAN, BOOLEAN);

static void make_dir_base(WCHAR *out, size_t cap)
{
    WCHAR tmp[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    while (n > 0 && (tmp[n - 1] == L'\\' || tmp[n - 1] == L'/')) tmp[--n] = 0;
    swprintf(out, cap, L"%ls\\s121_fs_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(out, NULL);
}

static void write_small(const WCHAR *path, const char *data)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "create %ls (%lu)", path, GetLastError());
    if (h != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        WriteFile(h, data, (DWORD)strlen(data), &nw, NULL);
        CloseHandle(h);
    }
}

/* S121-OPEN-39 (LC-02) & S121-OPEN-15 (LC-03) */
static void test_file_paths(const WCHAR *base)
{
    WCHAR sub[MAX_PATH], f[MAX_PATH], p[MAX_PATH + 64], dst[MAX_PATH];
    swprintf(sub, MAX_PATH, L"%ls\\sub", base);
    swprintf(f, MAX_PATH, L"%ls\\f.txt", sub);
    swprintf(dst, MAX_PATH, L"%ls\\dst.txt", base);
    CHECK(CreateDirectoryW(sub, NULL), "CreateDirectoryW sub");
    write_small(f, "hi");

    /* S121-OPEN-39: \\?\C:/... (forward slash immediately after drive) -> ERROR_FILE_NOT_FOUND (2) */
    swprintf(p, MAX_PATH + 64, L"\\\\?\\%ls/sub/f.txt", base);
    for (WCHAR *c = p + 4; *c; c++) if (*c == L'\\') *c = L'/';
    SetLastError(0);
    HANDLE h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND,
          "OPEN-39 CreateFileW(\\\\?\\C:/...) gle=%lu (want 2)", GetLastError());
    SetLastError(0);
    CHECK(GetFileAttributesW(p) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND,
          "OPEN-39 GetFileAttributesW(\\\\?\\C:/...) gle=%lu (want 2)", GetLastError());

    /* \\?\C:\...\sub/f.txt (backslash after drive, '/' later) -> ERROR_INVALID_NAME (123) */
    swprintf(p, MAX_PATH + 64, L"\\\\?\\%ls/f.txt", sub);
    SetLastError(0);
    h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME,
          "OPEN-39 CreateFileW(\\\\?\\C:\\.../f.txt) gle=%lu (want 123)", GetLastError());

    /* \\?\ with '..' and empty '\\' stay ERROR_INVALID_NAME (123) */
    swprintf(p, MAX_PATH + 64, L"\\\\?\\%ls\\sub\\..\\sub\\f.txt", base);
    SetLastError(0);
    h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME,
          "OPEN-39 verb_dot gle=%lu (want 123)", GetLastError());

    swprintf(p, MAX_PATH + 64, L"\\\\?\\%ls\\\\sub\\f.txt", base);
    SetLastError(0);
    h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME,
          "OPEN-39 verb_dbl gle=%lu (want 123)", GetLastError());

    /* NtOpenFile \??\C:/... -> STATUS_OBJECT_NAME_NOT_FOUND (0xC0000034); \??\C:\.../f.txt -> 0xC0000033 */
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    fn_NtOpenFile pNtOpenFile = (fn_NtOpenFile)GetProcAddress(nt, "NtOpenFile");
    fn_NtClose pNtClose = (fn_NtClose)GetProcAddress(nt, "NtClose");
    if (pNtOpenFile && pNtClose) {
        swprintf(p, MAX_PATH + 64, L"\\??\\%ls/sub/f.txt", base);
        for (WCHAR *c = p + 4; *c; c++) if (*c == L'\\') *c = L'/';
        USTR_ us = { (USHORT)(wcslen(p) * 2), (USHORT)(wcslen(p) * 2 + 2), p };
        OA_ oa = { sizeof oa, NULL, &us, 0x40, NULL, NULL };
        IOSB_ io = { {0}, 0 };
        HANDLE nh = NULL;
        NTSTATUS st = pNtOpenFile(&nh, FILE_GENERIC_READ, &oa, &io, FILE_SHARE_READ, 0x60);
        CHECK(st == (NTSTATUS)0xC0000034, "OPEN-39 NtOpenFile(\\??\\C:/...) st=0x%08lx (want C0000034)", (unsigned long)st);
        if (nh) pNtClose(nh);

        swprintf(p, MAX_PATH + 64, L"\\??\\%ls/f.txt", sub);
        us.Length = (USHORT)(wcslen(p) * 2);
        us.MaximumLength = (USHORT)(us.Length + 2);
        nh = NULL;
        st = pNtOpenFile(&nh, FILE_GENERIC_READ, &oa, &io, FILE_SHARE_READ, 0x60);
        CHECK(st == (NTSTATUS)0xC0000033, "OPEN-39 NtOpenFile(\\??\\C:\\.../f.txt) st=0x%08lx (want C0000033)", (unsigned long)st);
        if (nh) pNtClose(nh);
    }

    /* S121-OPEN-15: trailing backslash on regular file -> ERROR_DIRECTORY (267) across all FS APIs */
    swprintf(p, MAX_PATH + 64, L"%ls\\", f);
    SetLastError(0);
    CHECK(GetFileAttributesW(p) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_DIRECTORY,
          "OPEN-15 GetFileAttributesW(file\\) gle=%lu (want 267)", GetLastError());

    WIN32_FILE_ATTRIBUTE_DATA fad;
    SetLastError(0);
    CHECK(!GetFileAttributesExW(p, GetFileExInfoStandard, &fad) && GetLastError() == ERROR_DIRECTORY,
          "OPEN-15 GetFileAttributesExW(file\\) gle=%lu (want 267)", GetLastError());

    SetLastError(0);
    CHECK(!SetFileAttributesW(p, FILE_ATTRIBUTE_NORMAL) && GetLastError() == ERROR_DIRECTORY,
          "OPEN-15 SetFileAttributesW(file\\) gle=%lu (want 267)", GetLastError());

    SetLastError(0);
    h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_DIRECTORY,
          "OPEN-15 CreateFileW(file\\) gle=%lu (want 267)", GetLastError());

    SetLastError(0);
    CHECK(!DeleteFileW(p) && GetLastError() == ERROR_DIRECTORY,
          "OPEN-15 DeleteFileW(file\\) gle=%lu (want 267)", GetLastError());

    SetLastError(0);
    CHECK(!MoveFileExW(p, dst, 0) && GetLastError() == ERROR_DIRECTORY,
          "OPEN-15 MoveFileExW(file\\) gle=%lu (want 267)", GetLastError());

    WIN32_FIND_DATAW wfd;
    SetLastError(0);
    HANDLE ff = FindFirstFileW(p, &wfd);
    CHECK(ff == INVALID_HANDLE_VALUE && GetLastError() == ERROR_DIRECTORY,
          "OPEN-15 FindFirstFileW(file\\) gle=%lu (want 267)", GetLastError());

    /* Trailing backslash on directory still works for GetFileAttributesW and fails 2 on FindFirstFileW */
    swprintf(p, MAX_PATH + 64, L"%ls\\", sub);
    DWORD da = GetFileAttributesW(p);
    CHECK(da != INVALID_FILE_ATTRIBUTES && (da & FILE_ATTRIBUTE_DIRECTORY), "OPEN-15 dir\\ attrs=0x%lx", da);
    SetLastError(0);
    ff = FindFirstFileW(p, &wfd);
    CHECK(ff == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND,
          "OPEN-15 FindFirstFileW(dir\\) gle=%lu (want 2)", GetLastError());

    DeleteFileW(f);
    RemoveDirectoryW(sub);
}

/* S121-OPEN-16 (LC-09): LockFile / LockFileEx / NtLockFile > 2^64 overflow -> 307 / 0xC00001A1 */
static void test_lock_overflow(const WCHAR *base)
{
    WCHAR f[MAX_PATH];
    swprintf(f, MAX_PATH, L"%ls\\lock.bin", base);
    HANDLE h = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "create lock.bin");
    if (h == INVALID_HANDLE_VALUE) return;

    /* Exact 2^64 top boundary succeeds */
    CHECK(LockFile(h, 0xFFFFFFFFu, 0xFFFFFFFFu, 1, 0), "OPEN-16 top boundary lock failed (%lu)", GetLastError());
    CHECK(UnlockFile(h, 0xFFFFFFFFu, 0xFFFFFFFFu, 1, 0), "OPEN-16 top boundary unlock failed (%lu)", GetLastError());

    /* Overflow > 2^64 fails ERROR_INVALID_LOCK_RANGE (307) */
    SetLastError(0);
    CHECK(!LockFile(h, 0xFFFFFFFFu, 0xFFFFFFFFu, 2, 0) && GetLastError() == ERROR_INVALID_LOCK_RANGE,
          "OPEN-16 LockFile(~0, 2) gle=%lu (want 307)", GetLastError());

    SetLastError(0);
    CHECK(!LockFile(h, 0, 0x10000000u, 1, 0xF0000000u) && GetLastError() == ERROR_INVALID_LOCK_RANGE,
          "OPEN-16 LockFile(0x10000000<<32, +1) gle=%lu (want 307)", GetLastError());

    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.Offset = 0xFFFFFFFFu;
    ov.OffsetHigh = 0xFFFFFFFFu;
    SetLastError(0);
    CHECK(!LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 2, 0, &ov) &&
          GetLastError() == ERROR_INVALID_LOCK_RANGE,
          "OPEN-16 LockFileEx(~0, 2) gle=%lu (want 307)", GetLastError());

    fn_NtLockFile pNtLockFile = (fn_NtLockFile)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtLockFile");
    if (pNtLockFile) {
        IOSB_ io = { {0}, 0 };
        LARGE_INTEGER off, len;
        off.QuadPart = -1LL;
        len.QuadPart = 2LL;
        NTSTATUS st = pNtLockFile(h, NULL, NULL, NULL, &io, &off, &len, 0, TRUE, TRUE);
        CHECK(st == (NTSTATUS)0xC00001A1, "OPEN-16 NtLockFile overflow st=0x%08lx (want C00001A1)", (unsigned long)st);
    }

    CloseHandle(h);
    DeleteFileW(f);
}

/* S121-OPEN-18 (LC-19): RegGetValueW odd-byte REG_SZ / REG_MULTI_SZ */
static void test_reg_odd_sz(void)
{
    WCHAR kname[128];
    swprintf(kname, 128, L"Software\\TitaniaS121_%lu", (unsigned long)GetCurrentProcessId());
    HKEY hk = NULL;
    LONG r = RegCreateKeyExW(HKEY_CURRENT_USER, kname, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(r == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW (%ld)", r);
    if (r != ERROR_SUCCESS || !hk) return;

    /* 5-byte odd REG_SZ: {'A',0,'B',0,'C'} */
    BYTE odd5[5] = { 'A', 0, 'B', 0, 'C' };
    CHECK(RegSetValueExW(hk, L"v5", 0, REG_SZ, odd5, 5) == ERROR_SUCCESS, "OPEN-18 set odd5");

    BYTE qbuf[32];
    DWORD cb = sizeof qbuf;
    r = RegQueryValueExW(hk, L"v5", NULL, NULL, qbuf, &cb);
    CHECK(r == ERROR_SUCCESS && cb == 5 && memcmp(qbuf, odd5, 5) == 0,
          "OPEN-18 RegQueryValueExW odd5 r=%ld cb=%lu", r, cb);

    WCHAR gbuf[16];
    memset(gbuf, 0xCC, sizeof gbuf);
    cb = sizeof gbuf;
    r = RegGetValueW(hk, NULL, L"v5", RRF_RT_REG_SZ, NULL, gbuf, &cb);
    CHECK(r == ERROR_SUCCESS && cb == 6 && gbuf[0] == L'A' && gbuf[1] == L'B' && gbuf[2] == 0,
          "OPEN-18 RegGetValueW odd5 r=%ld cb=%lu (want 6, 'AB')", r, cb);

    /* Size query (data == NULL) returns 6, not 7 */
    cb = 0;
    r = RegGetValueW(hk, NULL, L"v5", RRF_RT_REG_SZ, NULL, NULL, &cb);
    CHECK(r == ERROR_SUCCESS && cb == 6, "OPEN-18 RegGetValueW odd5 NULL query r=%ld cb=%lu (want 6)", r, cb);

    /* Small buffer (4 and 5 bytes) returns ERROR_MORE_DATA with cb == 6 */
    cb = 4;
    r = RegGetValueW(hk, NULL, L"v5", RRF_RT_REG_SZ, NULL, gbuf, &cb);
    CHECK(r == ERROR_MORE_DATA && cb == 6, "OPEN-18 RegGetValueW odd5 small4 r=%ld cb=%lu", r, cb);
    cb = 5;
    r = RegGetValueW(hk, NULL, L"v5", RRF_RT_REG_SZ, NULL, gbuf, &cb);
    CHECK(r == ERROR_MORE_DATA && cb == 6, "OPEN-18 RegGetValueW odd5 small5 r=%ld cb=%lu", r, cb);

    /* 1-byte odd REG_SZ -> 2 bytes L"" */
    BYTE odd1[1] = { 'Z' };
    CHECK(RegSetValueExW(hk, L"v1", 0, REG_SZ, odd1, 1) == ERROR_SUCCESS, "OPEN-18 set odd1");
    cb = sizeof gbuf;
    gbuf[0] = 0x5555;
    r = RegGetValueW(hk, NULL, L"v1", RRF_RT_REG_SZ, NULL, gbuf, &cb);
    CHECK(r == ERROR_SUCCESS && cb == 2 && gbuf[0] == 0, "OPEN-18 RegGetValueW odd1 r=%ld cb=%lu", r, cb);

    /* Heap-path (>512B) odd 515-byte REG_SZ -> 516 bytes (257 WCHARs + NUL) */
    BYTE big515[515];
    for (int i = 0; i < 257; i++) { big515[2 * i] = 'X'; big515[2 * i + 1] = 0; }
    big515[514] = 'Y';
    CHECK(RegSetValueExW(hk, L"v515", 0, REG_SZ, big515, sizeof big515) == ERROR_SUCCESS, "OPEN-18 set big515");
    WCHAR bigout[300];
    memset(bigout, 0xCC, sizeof bigout);
    cb = sizeof bigout;
    r = RegGetValueW(hk, NULL, L"v515", RRF_RT_REG_SZ, NULL, bigout, &cb);
    CHECK(r == ERROR_SUCCESS && cb == 516 && bigout[0] == L'X' && bigout[256] == L'X' && bigout[257] == 0,
          "OPEN-18 RegGetValueW big515 r=%ld cb=%lu (want 516)", r, cb);

    /* Odd 5-byte REG_MULTI_SZ -> 8 bytes (L"AB\0\0") */
    CHECK(RegSetValueExW(hk, L"vm5", 0, REG_MULTI_SZ, odd5, 5) == ERROR_SUCCESS, "OPEN-18 set vm5");
    cb = sizeof gbuf;
    memset(gbuf, 0xCC, sizeof gbuf);
    r = RegGetValueW(hk, NULL, L"vm5", RRF_RT_REG_MULTI_SZ, NULL, gbuf, &cb);
    CHECK(r == ERROR_SUCCESS && cb == 8 && gbuf[0] == L'A' && gbuf[1] == L'B' && gbuf[2] == 0 && gbuf[3] == 0,
          "OPEN-18 RegGetValueW multi5 r=%ld cb=%lu (want 8)", r, cb);

    RegCloseKey(hk);
    RegDeleteKeyW(HKEY_CURRENT_USER, kname);
}

/* S121-OPEN-19 (LC-27): lstrcpynW / lstrcpynA leniency */
static void test_lstrcpyn(void)
{
    WCHAR dw[16] = L"ORIG";
    SetLastError(0xBEEF);
    CHECK(lstrcpynW(dw, L"NEW", 0) == dw && wcscmp(dw, L"ORIG") == 0 && GetLastError() == 0xBEEF,
          "OPEN-19 lstrcpynW n=0");

    SetLastError(0xBEEF);
    CHECK(lstrcpynW(dw, NULL, -1) == NULL && wcscmp(dw, L"ORIG") == 0 && GetLastError() == 0xBEEF,
          "OPEN-19 lstrcpynW(d, NULL, -1) gle=%lu", GetLastError());

    SetLastError(0xBEEF);
    CHECK(lstrcpynW(dw, L"NEW", -5) == NULL && wcscmp(dw, L"ORIG") == 0 && GetLastError() == 0xBEEF,
          "OPEN-19 lstrcpynW(d, NEW, -5) gle=%lu", GetLastError());

    SetLastError(0xBEEF);
    CHECK(lstrcpynW(dw, NULL, 5) == NULL && wcscmp(dw, L"ORIG") == 0 && GetLastError() == 0xBEEF,
          "OPEN-19 lstrcpynW(d, NULL, 5) gle=%lu (want kept 0xBEEF)", GetLastError());

    SetLastError(0xBEEF);
    CHECK(lstrcpynW(dw, L"NEW", 1) == dw && dw[0] == 0 && dw[1] == L'R', "OPEN-19 lstrcpynW n=1");

    char da[16] = "ORIG";
    SetLastError(0xBEEF);
    CHECK(lstrcpynA(da, "NEW", 0) == da && strcmp(da, "ORIG") == 0 && GetLastError() == 0xBEEF,
          "OPEN-19 lstrcpynA n=0");

    SetLastError(0xBEEF);
    CHECK(lstrcpynA(da, NULL, -1) == NULL && strcmp(da, "ORIG") == 0 && GetLastError() == 0xBEEF,
          "OPEN-19 lstrcpynA(d, NULL, -1) gle=%lu", GetLastError());

    SetLastError(0xBEEF);
    CHECK(lstrcpynA(da, "NEW", -5) == NULL && strcmp(da, "ORIG") == 0 && GetLastError() == 0xBEEF,
          "OPEN-19 lstrcpynA(d, NEW, -5) gle=%lu", GetLastError());

    SetLastError(0xBEEF);
    CHECK(lstrcpynA(da, NULL, 5) == NULL && strcmp(da, "ORIG") == 0 && GetLastError() == 0xBEEF,
          "OPEN-19 lstrcpynA(d, NULL, 5) gle=%lu (want kept 0xBEEF)", GetLastError());

    SetLastError(0xBEEF);
    CHECK(lstrcpynA(da, "NEW", 1) == da && da[0] == 0 && da[1] == 'R', "OPEN-19 lstrcpynA n=1");

    /* Unreadable src does not clobber LastError */
    void *na = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    if (na) {
        SetLastError(0xBEEF);
        CHECK(lstrcpynW(dw, (LPCWSTR)na, 4) == NULL && GetLastError() == 0xBEEF,
              "OPEN-19 lstrcpynW unreadable gle=%lu", GetLastError());
        SetLastError(0xBEEF);
        CHECK(lstrcpynA(da, (LPCSTR)na, 4) == NULL && GetLastError() == 0xBEEF,
              "OPEN-19 lstrcpynA unreadable gle=%lu", GetLastError());
        VirtualFree(na, 0, MEM_RELEASE);
    }
}

/* S121-OPEN-20 (LC-30): SetEnvironmentVariableW/A("=", val) */
static void test_env_eq(void)
{
    WCHAR wb[32];
    char ab[32];

    SetLastError(0);
    CHECK(SetEnvironmentVariableW(L"=", L"x") && GetLastError() == 0,
          "OPEN-20 SetEnvironmentVariableW(=, x) gle=%lu", GetLastError());
    CHECK(GetEnvironmentVariableW(L"=", wb, 32) == 1 && wcscmp(wb, L"x") == 0,
          "OPEN-20 GetEnvironmentVariableW(=)");
    CHECK(SetEnvironmentVariableW(L"=", NULL), "OPEN-20 unset = W");
    SetLastError(0);
    CHECK(GetEnvironmentVariableW(L"=", wb, 32) == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND,
          "OPEN-20 GetEnvironmentVariableW(=) after unset gle=%lu", GetLastError());

    SetLastError(0);
    CHECK(SetEnvironmentVariableA("=", "yz") && GetLastError() == 0,
          "OPEN-20 SetEnvironmentVariableA(=, yz) gle=%lu", GetLastError());
    CHECK(GetEnvironmentVariableA("=", ab, 32) == 2 && strcmp(ab, "yz") == 0,
          "OPEN-20 GetEnvironmentVariableA(=)");
    CHECK(SetEnvironmentVariableA("=", NULL), "OPEN-20 unset = A");

    /* '=' at index >= 1 still fails ERROR_INVALID_PARAMETER (87) */
    SetLastError(0);
    CHECK(!SetEnvironmentVariableW(L"A=B", L"x") && GetLastError() == ERROR_INVALID_PARAMETER, "OPEN-20 W A=B");
    SetLastError(0);
    CHECK(!SetEnvironmentVariableW(L"==", L"x") && GetLastError() == ERROR_INVALID_PARAMETER, "OPEN-20 W ==");
    SetLastError(0);
    CHECK(!SetEnvironmentVariableA("A=B", "x") && GetLastError() == ERROR_INVALID_PARAMETER, "OPEN-20 A A=B");
    SetLastError(0);
    CHECK(!SetEnvironmentVariableA("==", "x") && GetLastError() == ERROR_INVALID_PARAMETER, "OPEN-20 A ==");

    /* Hidden =Q: var still round-trips */
    CHECK(SetEnvironmentVariableW(L"=Q:", L"Q:\\dir"), "OPEN-20 set =Q:");
    CHECK(GetEnvironmentVariableW(L"=Q:", wb, 32) == 6 && wcscmp(wb, L"Q:\\dir") == 0, "OPEN-20 get =Q:");
    SetEnvironmentVariableW(L"=Q:", NULL);
}

/* S121-OPEN-44 (OSS-24): GetFinalPathNameByHandleA short-buffer LastError == 0 */
static void test_final_path_a(const WCHAR *base)
{
    WCHAR f[MAX_PATH];
    swprintf(f, MAX_PATH, L"%ls\\final.txt", base);
    write_small(f, "fp");
    HANDLE h = CreateFileW(f, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "open final.txt");
    if (h == INVALID_HANDLE_VALUE) { DeleteFileW(f); return; }

    WCHAR wfull[512];
    char afull[512];
    DWORD lw = GetFinalPathNameByHandleW(h, wfull, 512, 0);
    DWORD la = GetFinalPathNameByHandleA(h, afull, 512, 0);
    CHECK(lw > 4 && la > 4, "full final paths lw=%lu la=%lu", lw, la);

    WCHAR smw[4] = L"ZZZ";
    SetLastError(0xBEEF);
    DWORD rw = GetFinalPathNameByHandleW(h, smw, 4, 0);
    DWORD ew = GetLastError();
    CHECK(rw == lw + 1 && ew == ERROR_NOT_ENOUGH_MEMORY && smw[0] == L'Z',
          "OPEN-44 W short rw=%lu lw=%lu ew=%lu", rw, lw, ew);

    char sma[4] = "ZZZ";
    SetLastError(0xBEEF);
    DWORD ra = GetFinalPathNameByHandleA(h, sma, 4, 0);
    DWORD ea = GetLastError();
    CHECK(ra == la && ea == 0 && sma[0] == 'Z',
          "OPEN-44 A short ra=%lu la=%lu ea=%lu (want 0)", ra, la, ea);

    SetLastError(0xBEEF);
    DWORD ra0 = GetFinalPathNameByHandleA(h, NULL, 0, 0);
    DWORD ea0 = GetLastError();
    CHECK(ra0 == la && ea0 == 0, "OPEN-44 A NULL/0 ra0=%lu la=%lu ea0=%lu (want 0)", ra0, la, ea0);

    CloseHandle(h);
    DeleteFileW(f);
}

/* S121-OPEN-45 (OSS-27): copied/renamed builtin cmd.exe stub dispatches tt_cmd_main */
static void test_copied_builtin_cmd(const WCHAR *base)
{
    WCHAR spdir[MAX_PATH], src[MAX_PATH], dst_exe[MAX_PATH], dst_bin[MAX_PATH], cmd[512];
    swprintf(spdir, MAX_PATH, L"%ls\\s121 sp", base);
    CHECK(CreateDirectoryW(spdir, NULL), "mkdir s121 sp");

    UINT sysn = GetSystemDirectoryW(src, MAX_PATH);
    CHECK(sysn > 0 && sysn < MAX_PATH - 16, "GetSystemDirectoryW");
    wcscat(src, L"\\cmd.exe");
    swprintf(dst_exe, MAX_PATH, L"%ls\\s121child.exe", spdir);
    swprintf(dst_bin, MAX_PATH, L"%ls\\s121child.bin", spdir);
    CHECK(CopyFileW(src, dst_exe, FALSE), "CopyFileW cmd.exe -> s121child.exe (%lu)", GetLastError());
    CHECK(CopyFileW(src, dst_bin, FALSE), "CopyFileW cmd.exe -> s121child.bin (%lu)", GetLastError());

    /* Unquoted path with space and no .exe suffix */
    swprintf(cmd, 512, L"%ls\\s121child /c exit 7", spdir);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    DWORD ec = 0xFFFFFFFFu;
    if (ok) {
        WaitForSingleObject(pi.hProcess, 10000);
        GetExitCodeProcess(pi.hProcess, &ec);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    CHECK(ok && ec == 7, "OPEN-45 copied cmd.exe unquoted space ok=%d ec=%lu (want 7)", ok, ec);

    /* Non-.exe renamed copy via explicit lpApplicationName */
    wcscpy(cmd, L"s121child.bin /c exit 9");
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    ok = CreateProcessW(dst_bin, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    ec = 0xFFFFFFFFu;
    if (ok) {
        WaitForSingleObject(pi.hProcess, 10000);
        GetExitCodeProcess(pi.hProcess, &ec);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    CHECK(ok && ec == 9, "OPEN-45 copied cmd.exe as .bin ok=%d ec=%lu (want 9)", ok, ec);

    /* Copied console builtin (cmd.exe) under a GUI builtin's name (notepad.exe) falls through to OriginalFilename */
    WCHAR dst_np[MAX_PATH];
    swprintf(dst_np, MAX_PATH, L"%ls\\notepad.exe", spdir);
    CHECK(CopyFileW(src, dst_np, FALSE), "CopyFileW cmd.exe -> notepad.exe (%lu)", GetLastError());
    wcscpy(cmd, L"notepad.exe /c exit 11");
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    ok = CreateProcessW(dst_np, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    ec = 0xFFFFFFFFu;
    if (ok) {
        WaitForSingleObject(pi.hProcess, 10000);
        GetExitCodeProcess(pi.hProcess, &ec);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    CHECK(ok && ec == 11, "OPEN-45 cmd.exe copied as notepad.exe ok=%d ec=%lu (want 11)", ok, ec);
    DeleteFileW(dst_np);

    /* Leading space & conflicting creation flags stay ERROR_INVALID_PARAMETER (87) */
    wcscpy(cmd, L" cmd.exe /c exit 0");
    SetLastError(0);
    ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "OPEN-45 leading space gle=%lu", GetLastError());

    wcscpy(cmd, L"cmd.exe /c exit 0");
    SetLastError(0);
    ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, DETACHED_PROCESS | CREATE_NEW_CONSOLE, NULL, NULL, &si, &pi);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "OPEN-45 conflict flags gle=%lu", GetLastError());

    DeleteFileW(dst_exe);
    DeleteFileW(dst_bin);
    RemoveDirectoryW(spdir);
}

int main(void)
{
    WCHAR base[MAX_PATH];
    make_dir_base(base, MAX_PATH);
    test_file_paths(base);
    test_lock_overflow(base);
    test_reg_odd_sz();
    test_lstrcpyn();
    test_env_eq();
    test_final_path_a(base);
    test_copied_builtin_cmd(base);
    RemoveDirectoryW(base);
    if (g_fails) {
        printf("TEST_S121_FS_REG_ENV_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_S121_FS_REG_ENV_1440 OK\n");
    return 0;
}
