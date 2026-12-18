/* Wave 1246: NtQueryObject(ObjectNameInformation) on FILE_OBJECT returns
 * STATUS_BUFFER_OVERFLOW when buf != NULL && sizeof(UNICODE_STRING) <= len < required
 * on both x86-64 and i386 (matching Win11 26100 IopQueryNameInternal), while
 * preserving STATUS_INFO_LENGTH_MISMATCH for short lengths and non-file objects,
 * and STATUS_ACCESS_VIOLATION for NULL/unmapped non-zero len on x64. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef NTSTATUS (WINAPI *NtQueryObject_t)(HANDLE, ULONG, PVOID, ULONG, ULONG *);

#define ST_SUCCESS              ((NTSTATUS)0x00000000)
#define ST_BUFFER_OVERFLOW      ((NTSTATUS)0x80000005)
#define ST_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004)
#define ST_ACCESS_VIOLATION     ((NTSTATUS)0xC0000005)

static int fails;
#define CHECK(c, fmt, ...) do { if (!(c)) { \
    fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
    fails++; \
} } while (0)

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NtQueryObject_t pQO = nt ? (NtQueryObject_t)(void *)GetProcAddress(nt, "NtQueryObject") : NULL;
    CHECK(pQO != NULL, "NtQueryObject missing");
    if (!pQO) return 1;

    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0, "GetTempPathW");
    CHECK(GetTempFileNameW(tmp_dir, L"w12", 0, tmp_file) != 0, "GetTempFileNameW");

    HANDLE hf = CreateFileW(tmp_file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW failed gle=%lu", GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        BYTE buf[2048];
        ULONG ret = 0, expected = 0;
        NTSTATUS st;

        /* 1. Exact full query to determine expected length and verify \Device\... name */
        memset(buf, 0, sizeof buf);
        st = pQO(hf, 1 /* ObjectNameInformation */, buf, sizeof buf, &ret);
        CHECK(st == ST_SUCCESS, "full query st=0x%08lx", (unsigned long)st);
        USTR *u = (USTR *)buf;
        expected = (ULONG)(sizeof(USTR) + u->Length + sizeof(WCHAR));
        CHECK(ret == expected, "full ret=%lu expected=%lu", (unsigned long)ret, (unsigned long)expected);
        CHECK(u->Length >= 16 && u->Buffer != NULL && wcsncmp(u->Buffer, L"\\Device\\", 8) == 0,
              "unexpected file name len=%u buf='%ls'", (unsigned)u->Length, u->Buffer ? u->Buffer : L"(null)");

        /* 2. len = 0 -> STATUS_INFO_LENGTH_MISMATCH, *ret == expected */
        ret = 0xDEADBEEFu;
        st = pQO(hf, 1, buf, 0, &ret);
        CHECK(st == ST_INFO_LENGTH_MISMATCH && ret == expected,
              "len=0: st=0x%08lx ret=%lu exp=%lu", (unsigned long)st, (unsigned long)ret, (unsigned long)expected);

        /* 3. len = sizeof(UNICODE_STRING) - 1 -> STATUS_INFO_LENGTH_MISMATCH */
        ret = 0xDEADBEEFu;
        st = pQO(hf, 1, buf, (ULONG)sizeof(USTR) - 1, &ret);
        CHECK(st == ST_INFO_LENGTH_MISMATCH && ret == expected,
              "len=sizeof(USTR)-1: st=0x%08lx ret=%lu exp=%lu", (unsigned long)st, (unsigned long)ret, (unsigned long)expected);

        /* 4. len = sizeof(UNICODE_STRING) -> STATUS_BUFFER_OVERFLOW, *ret == expected */
        ret = 0xDEADBEEFu;
        st = pQO(hf, 1, buf, (ULONG)sizeof(USTR), &ret);
        CHECK(st == ST_BUFFER_OVERFLOW && ret == expected,
              "len=sizeof(USTR): st=0x%08lx ret=%lu exp=%lu", (unsigned long)st, (unsigned long)ret, (unsigned long)expected);

        /* 5. len = expected - sizeof(WCHAR) -> STATUS_BUFFER_OVERFLOW, *ret == expected */
        ret = 0xDEADBEEFu;
        st = pQO(hf, 1, buf, expected - (ULONG)sizeof(WCHAR), &ret);
        CHECK(st == ST_BUFFER_OVERFLOW && ret == expected,
              "len=exp-2: st=0x%08lx ret=%lu exp=%lu", (unsigned long)st, (unsigned long)ret, (unsigned long)expected);

        /* 6. len = expected -> STATUS_SUCCESS, non-empty \Device\... name */
        memset(buf, 0, sizeof buf);
        ret = 0xDEADBEEFu;
        st = pQO(hf, 1, buf, expected, &ret);
        CHECK(st == ST_SUCCESS && ret == expected,
              "len=exp: st=0x%08lx ret=%lu exp=%lu", (unsigned long)st, (unsigned long)ret, (unsigned long)expected);
        CHECK(u->Length > 0 && u->Buffer != NULL && wcsncmp(u->Buffer, L"\\Device\\", 8) == 0,
              "exact name invalid");

        /* 7. buf = NULL, len = 64 -> STATUS_ACCESS_VIOLATION on x64 (WoW64 thunks before probe) */
        ret = 0xDEADBEEFu;
        st = pQO(hf, 1, NULL, 64, &ret);
#ifdef _WIN64
        CHECK(st == ST_ACCESS_VIOLATION, "NULL len=64 x64: st=0x%08lx", (unsigned long)st);
#else
        CHECK(st == ST_INFO_LENGTH_MISMATCH && ret == expected,
              "NULL len=64 i386: st=0x%08lx ret=%lu", (unsigned long)st, (unsigned long)ret);
#endif

        CloseHandle(hf);
    }
    DeleteFileW(tmp_file);

    /* 8. Non-file object (named Event) with len = sizeof(UNICODE_STRING) -> STATUS_INFO_LENGTH_MISMATCH */
    HANDLE hev = CreateEventW(NULL, TRUE, FALSE, L"Local\\Wave1246NamedEventTest");
    CHECK(hev != NULL, "CreateEventW failed gle=%lu", GetLastError());
    if (hev) {
        BYTE buf[512];
        ULONG ret = 0, full_ret = 0;
        NTSTATUS st = pQO(hev, 1, buf, sizeof buf, &full_ret);
        CHECK(st == ST_SUCCESS && full_ret > sizeof(USTR),
              "event full query st=0x%08lx ret=%lu", (unsigned long)st, (unsigned long)full_ret);

        ret = 0xDEADBEEFu;
        st = pQO(hev, 1, buf, (ULONG)sizeof(USTR), &ret);
        CHECK(st == ST_INFO_LENGTH_MISMATCH && ret == full_ret,
              "event len=sizeof(USTR): st=0x%08lx ret=%lu exp=%lu",
              (unsigned long)st, (unsigned long)ret, (unsigned long)full_ret);

        CloseHandle(hev);
    }

    if (fails) {
        fprintf(stderr, "WAVE_1246 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_1246 OK\n");
    return 0;
}
