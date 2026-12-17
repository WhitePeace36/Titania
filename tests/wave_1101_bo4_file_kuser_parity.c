/*
 * Wave 1101 (Black Ops 4 live run, 2026-12-17):
 *   1. KUSER_SHARED_DATA MitigationPolicies (0x7FFE02D5): NXSupportPolicy (bits 0-1) = GetSystemDEPPolicy(),
 *      SEHValidationPolicy (bits 2-3) = SEH_VALIDATION_POLICY_ON (0), as ProcessSEHOPPolicy reports it.
 *   2. A regular file's ReadFile/NtReadFile (file pointer, explicit ByteOffset, across the end, overlapped) and
 *      WriteFile/NtWriteFile move the whole length in one call (bug: one pread/read, a short one returned as is;
 *      the integrity thread reads its whole executable with one NtReadFile). Run under TITANIA_TEST_SHORT_READ=1 +
 *      TITANIA_TEST_HOOKS=1 the first part of every synchronous read comes back half. A pipe read still returns
 *      what is there at once.
 *   3. NtSetInformationThread(ThreadHideFromDebugger) / NtQueryInformationThread(ThreadHideFromDebugger, len 1)
 *      round trip, and their length checks.
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <windows.h>
#include <winternl.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef LONG (WINAPI *NtReadFile_t)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, void *, ULONG, LARGE_INTEGER *, ULONG *);
typedef LONG (WINAPI *NtWriteFile_t)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, const void *, ULONG, LARGE_INTEGER *, ULONG *);
typedef LONG (WINAPI *NtQIT_t)(HANDLE, int, void *, ULONG, ULONG *);
typedef LONG (WINAPI *NtSIT_t)(HANDLE, int, void *, ULONG);
typedef int (WINAPI *GetSystemDEPPolicy_t)(void);
typedef BOOL (WINAPI *GetProcessMitigationPolicy_t)(HANDLE, int, void *, SIZE_T);

#define ST_END_OF_FILE ((LONG)0xC0000011)
#define ST_INFO_LENGTH_MISMATCH ((LONG)0xC0000004)

static void *nt(const char *name) { return (void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), name); }

static void test_kuser(void)
{
    BYTE mp = *(const volatile BYTE *)0x7FFE02D5;
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    GetSystemDEPPolicy_t gsdp = (GetSystemDEPPolicy_t)(void *)GetProcAddress(k32, "GetSystemDEPPolicy");
    GetProcessMitigationPolicy_t gpmp = (GetProcessMitigationPolicy_t)(void *)GetProcAddress(k32, "GetProcessMitigationPolicy");
    CHECK(gsdp && (mp & 3) == (BYTE)gsdp());   /* NXSupportPolicy */
    CHECK(((mp >> 2) & 3) == 0);               /* SEHValidationPolicy: SEH_VALIDATION_POLICY_ON */
    if (gpmp) {
        DWORD f = 0;
        CHECK(gpmp(GetCurrentProcess(), 18 /* ProcessSEHOPPolicy */, &f, sizeof f));
        CHECK(f & 1);                          /* EnableSehop, as the system policy */
    }
    if (fails) printf("  MitigationPolicies 0x%02x\n", mp);
}

#define N (8u * 1024 * 1024 + 123)   /* odd: neither page nor sector sized */

static void fill(BYTE *b, DWORD n, DWORD seed) { for (DWORD i = 0; i < n; i++) b[i] = (BYTE)((i + seed) * 2654435761u >> 24); }

static void test_files(void)
{
    NtReadFile_t ntrf = (NtReadFile_t)nt("NtReadFile");
    NtWriteFile_t ntwf = (NtWriteFile_t)nt("NtWriteFile");
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    GetTempFileNameW(dir, L"w11", 0, path);
    BYTE *src = malloc(N), *dst = malloc(N);
    CHECK(ntrf && ntwf && src && dst);
    if (!ntrf || !ntwf || !src || !dst) return;
    fill(src, N, 1);

    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD got = 0;
    CHECK(WriteFile(h, src, N, &got, NULL) && got == N);
    LARGE_INTEGER sz; CHECK(GetFileSizeEx(h, &sz) && sz.QuadPart == N);

    /* ReadFile at the file pointer: the whole file */
    CHECK(SetFilePointer(h, 0, NULL, FILE_BEGIN) == 0);
    memset(dst, 0, N);
    CHECK(ReadFile(h, dst, N, &got, NULL) && got == N && !memcmp(src, dst, N));
    CHECK(ReadFile(h, dst, 16, &got, NULL) && got == 0);   /* at the end: TRUE, nothing */

    /* NtReadFile without ByteOffset, then with one, then across the end */
    IO_STATUS_BLOCK io;
    CHECK(SetFilePointer(h, 0, NULL, FILE_BEGIN) == 0);
    memset(dst, 0, N);
    LONG st = ntrf(h, NULL, NULL, NULL, &io, dst, N, NULL, NULL);
    CHECK(st == 0 && io.Information == N && !memcmp(src, dst, N));
    LARGE_INTEGER off; off.QuadPart = 0;
    memset(dst, 0, N);
    st = ntrf(h, NULL, NULL, NULL, &io, dst, N, &off, NULL);
    CHECK(st == 0 && io.Information == N && !memcmp(src, dst, N));
    off.QuadPart = 1000;
    memset(dst, 0, N);
    st = ntrf(h, NULL, NULL, NULL, &io, dst, N, &off, NULL);
    CHECK(st == 0 && io.Information == N - 1000 && !memcmp(src + 1000, dst, N - 1000));
    CHECK(SetFilePointer(h, 0, NULL, FILE_CURRENT) == N);   /* the file pointer follows the transfer */
    off.QuadPart = N;
    st = ntrf(h, NULL, NULL, NULL, &io, dst, 16, &off, NULL);
    CHECK(st == ST_END_OF_FILE && io.Information == 0);

    /* NtWriteFile with ByteOffset, then without: the whole length goes in */
    fill(src, N, 7);
    off.QuadPart = 0;
    st = ntwf(h, NULL, NULL, NULL, &io, src, N, &off, NULL);
    CHECK(st == 0 && io.Information == N);
    CHECK(SetFilePointer(h, 0, NULL, FILE_BEGIN) == 0);
    st = ntwf(h, NULL, NULL, NULL, &io, src, N / 2, NULL, NULL);
    CHECK(st == 0 && io.Information == N / 2);
    st = ntwf(h, NULL, NULL, NULL, &io, src + N / 2, N - N / 2, NULL, NULL);
    CHECK(st == 0 && io.Information == N - N / 2);
    CHECK(SetFilePointer(h, 0, NULL, FILE_BEGIN) == 0);
    memset(dst, 0, N);
    CHECK(ReadFile(h, dst, N, &got, NULL) && got == N && !memcmp(src, dst, N));
    CloseHandle(h);

    /* an overlapped handle: ReadFile at an offset across the end */
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        OVERLAPPED ov = {0};
        ov.Offset = 5;
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        memset(dst, 0, N);
        BOOL ok = ReadFile(h, dst, N, NULL, &ov);
        CHECK(ok || GetLastError() == ERROR_IO_PENDING);
        CHECK(GetOverlappedResult(h, &ov, &got, TRUE) && got == N - 5 && !memcmp(src + 5, dst, N - 5));
        CloseHandle(ov.hEvent);
        CloseHandle(h);
    }
    CHECK(DeleteFileW(path));

    /* a pipe: what is there comes back at once, no wait for the rest */
    HANDLE r, w;
    CHECK(CreatePipe(&r, &w, NULL, 0));
    CHECK(WriteFile(w, "0123456789", 10, &got, NULL) && got == 10);
    CHECK(ReadFile(r, dst, 100, &got, NULL) && got == 10 && !memcmp(dst, "0123456789", 10));
    CHECK(WriteFile(w, "abc", 3, &got, NULL) && got == 3);
    st = ntrf(r, NULL, NULL, NULL, &io, dst, 100, NULL, NULL);
    CHECK(st == 0 && io.Information == 3 && !memcmp(dst, "abc", 3));
    CloseHandle(w);
    CHECK(!ReadFile(r, dst, 100, &got, NULL) && GetLastError() == ERROR_BROKEN_PIPE && got == 0);
    CloseHandle(r);
    free(src); free(dst);
}

static DWORD WINAPI parked(void *ev) { WaitForSingleObject((HANDLE)ev, INFINITE); return 0; }

static void test_hide_from_debugger(void)
{
    NtQIT_t qit = (NtQIT_t)nt("NtQueryInformationThread");
    NtSIT_t sit = (NtSIT_t)nt("NtSetInformationThread");
    CHECK(qit && sit);
    if (!qit || !sit) return;
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, parked, ev, 0, NULL);
    CHECK(t != NULL);
    if (!t) return;
    BYTE b = 0xCC; ULONG ret = 0;
    CHECK(qit(t, 17, &b, 1, &ret) == 0 && b == 0 && ret == 1);   /* a new thread is not hidden */
    BOOLEAN one = TRUE;
    CHECK(sit(t, 17, &one, 1) == ST_INFO_LENGTH_MISMATCH);   /* the set takes no data */
    CHECK(qit(t, 17, &b, 1, &ret) == 0 && b == 0);
    CHECK(sit(t, 17, NULL, 0) == 0);
    b = 0xCC; ret = 0;
    CHECK(qit(t, 17, &b, 1, &ret) == 0 && b == 1 && ret == 1);
    DWORD d = 0;
    CHECK(qit(t, 17, &d, 4, &ret) == ST_INFO_LENGTH_MISMATCH);   /* exactly a BOOLEAN */
    CHECK(qit(t, 17, &b, 0, &ret) == ST_INFO_LENGTH_MISMATCH);
    b = 0xCC;
    CHECK(qit((HANDLE)-2, 17, &b, 1, NULL) == 0 && b == 0);   /* this thread: still not hidden */
    SetEvent(ev);
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
    CloseHandle(ev);
}

int main(void)
{
    test_kuser();
    test_files();
    test_hide_from_debugger();
    if (fails) { printf("WAVE_1101 FAIL (%d)\n", fails); return 1; }
    printf("WAVE_1101 OK\n");
    return 0;
}
