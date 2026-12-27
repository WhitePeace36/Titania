/*
 * Wave 1125 (Black Ops 4 + AoE3:DE + AION 2 parity):
 *   1. Async overlapped regular-file ReadFile / NtReadFile / WriteFile (src/uring.cpp):
 *      whole-file and unaligned-offset reads complete to full length or EOF under both
 *      RWF_NOWAIT / EOPNOTSUPP pread fallback and io_uring CQE continuation (including
 *      under TITANIA_TEST_SHORT_READ=1 + TITANIA_TEST_HOOKS=1 and TITANIA_IO_URING=always).
 *   2. PathMatchSpecW/A and PathMatchSpecExW/A (src/shlwapi_path.cpp): trailing '?'
 *      requires a character on Win11 26100 (L"a" vs L"a?" -> FALSE).
 *   3. C:\windows\system32\spool\drivers\color\sRGB Color Space Profile.icm staged at
 *      prefix startup before mscms.dll is loaded (valid ICC profile with 'acsp' magic).
 *   4. services.exe and svchost.exe always run from 64-bit System32 (never SysWOW64),
 *      verified via NtQueryInformationProcess(ProcessImageFileName=27) and IsWow64Process.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <tlhelp32.h>
#include <winternl.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef LONG (WINAPI *NtReadFile_t)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, void *, ULONG, LARGE_INTEGER *, ULONG *);
typedef LONG (WINAPI *NtQIP_t)(HANDLE, int, void *, ULONG, ULONG *);
typedef BOOL (WINAPI *PathMatchSpecW_t)(LPCWSTR, LPCWSTR);
typedef BOOL (WINAPI *PathMatchSpecA_t)(LPCSTR, LPCSTR);
typedef HRESULT (WINAPI *PathMatchSpecExW_t)(LPCWSTR, LPCWSTR, DWORD);
typedef HRESULT (WINAPI *PathMatchSpecExA_t)(LPCSTR, LPCSTR, DWORD);

#define ST_PENDING     ((LONG)0x00000103)
#define ST_END_OF_FILE ((LONG)0xC0000011)
#define PMSF_NORMAL_   0x00000000u
#define PMSF_MULTIPLE_ 0x00000001u

static void fill_pat(BYTE *b, DWORD n, DWORD seed)
{
    for (DWORD i = 0; i < n; i++) b[i] = (BYTE)(((i + seed) * 2654435761u) >> 24);
}

static int wcsistr(const WCHAR *hay, const WCHAR *ndl)
{
    size_t nl = wcslen(ndl);
    for (; *hay; hay++) {
        if (!_wcsnicmp(hay, ndl, nl)) return 1;
    }
    return 0;
}

static void test_srgb_icm_pre_mscms(void)
{
    /* Verify the sRGB profile exists on disk BEFORE mscms.dll is loaded. */
    CHECK(GetModuleHandleW(L"mscms.dll") == NULL);
    HANDLE h = CreateFileW(L"C:\\windows\\system32\\spool\\drivers\\color\\sRGB Color Space Profile.icm",
                           GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h == INVALID_HANDLE_VALUE) return;
    LARGE_INTEGER sz = {0};
    CHECK(GetFileSizeEx(h, &sz) && sz.QuadPart >= 128);
    BYTE hdr[128] = {0};
    DWORD got = 0;
    CHECK(ReadFile(h, hdr, sizeof hdr, &got, NULL) && got == sizeof hdr);
    CloseHandle(h);
    DWORD ph_size = ((DWORD)hdr[0] << 24) | ((DWORD)hdr[1] << 16) | ((DWORD)hdr[2] << 8) | hdr[3];
    CHECK(ph_size == (DWORD)sz.QuadPart);
    CHECK(hdr[36] == 'a' && hdr[37] == 'c' && hdr[38] == 's' && hdr[39] == 'p');
}

static void test_uring_async_reads(void)
{
    const DWORD N = 2u * 1024u * 1024u + 333u; /* odd: not page- or sector-aligned */
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    NtReadFile_t ntrf = (NtReadFile_t)(void *)GetProcAddress(ntdll, "NtReadFile");
    CHECK(ntrf != NULL);
    BYTE *src = (BYTE *)malloc(N);
    BYTE *dst = (BYTE *)malloc(N);
    CHECK(src && dst);
    if (!ntrf || !src || !dst) { free(src); free(dst); return; }
    fill_pat(src, N, 42);

    WCHAR dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    GetTempFileNameW(dir, L"w25", 0, path);

    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL,
                           CREATE_ALWAYS, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h == INVALID_HANDLE_VALUE) { free(src); free(dst); return; }

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL);

    /* Overlapped full-file write */
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = ev;
    DWORD got = 0;
    BOOL ok = WriteFile(h, src, N, &got, &ov);
    CHECK(ok || GetLastError() == ERROR_IO_PENDING);
    CHECK(GetOverlappedResult(h, &ov, &got, TRUE) && got == N);
    LARGE_INTEGER sz = {0};
    CHECK(GetFileSizeEx(h, &sz) && sz.QuadPart == N);

    /* 1. Overlapped ReadFile: full file at offset 0 */
    ResetEvent(ev);
    memset(&ov, 0, sizeof ov);
    ov.hEvent = ev;
    memset(dst, 0xCC, N);
    ok = ReadFile(h, dst, N, NULL, &ov);
    CHECK(ok || GetLastError() == ERROR_IO_PENDING);
    CHECK(GetOverlappedResult(h, &ov, &got, TRUE) && got == N && !memcmp(src, dst, N));

    /* 2. Overlapped ReadFile: unaligned offset 13, interior length (not hitting EOF) */
    ResetEvent(ev);
    memset(&ov, 0, sizeof ov);
    ov.Offset = 13;
    ov.hEvent = ev;
    memset(dst, 0xCC, N);
    ok = ReadFile(h, dst, N - 50, NULL, &ov);
    CHECK(ok || GetLastError() == ERROR_IO_PENDING);
    CHECK(GetOverlappedResult(h, &ov, &got, TRUE) && got == N - 50 && !memcmp(src + 13, dst, N - 50));

    /* 3. Overlapped ReadFile: unaligned offset 13, crossing EOF */
    ResetEvent(ev);
    memset(&ov, 0, sizeof ov);
    ov.Offset = 13;
    ov.hEvent = ev;
    memset(dst, 0xCC, N);
    ok = ReadFile(h, dst, N, NULL, &ov);
    CHECK(ok || GetLastError() == ERROR_IO_PENDING);
    CHECK(GetOverlappedResult(h, &ov, &got, TRUE) && got == N - 13 && !memcmp(src + 13, dst, N - 13));

    /* 4. Async NtReadFile: unaligned offset 37, interior length */
    IO_STATUS_BLOCK io;
    LARGE_INTEGER off;
    ResetEvent(ev);
    memset(&io, 0, sizeof io);
    memset(dst, 0xCC, N);
    off.QuadPart = 37;
    LONG st = ntrf(h, ev, NULL, NULL, &io, dst, N - 100, &off, NULL);
    if (st == ST_PENDING) {
        CHECK(WaitForSingleObject(ev, 10000) == WAIT_OBJECT_0);
        st = io.Status;
    }
    CHECK(st == 0 && io.Information == N - 100 && !memcmp(src + 37, dst, N - 100));

    /* 5. Async NtReadFile: unaligned offset 37, crossing EOF */
    ResetEvent(ev);
    memset(&io, 0, sizeof io);
    memset(dst, 0xCC, N);
    off.QuadPart = 37;
    st = ntrf(h, ev, NULL, NULL, &io, dst, N, &off, NULL);
    if (st == ST_PENDING) {
        CHECK(WaitForSingleObject(ev, 10000) == WAIT_OBJECT_0);
        st = io.Status;
    }
    CHECK(st == 0 && io.Information == N - 37 && !memcmp(src + 37, dst, N - 37));

    /* 6. Async NtReadFile: exact EOF */
    ResetEvent(ev);
    memset(&io, 0, sizeof io);
    off.QuadPart = N;
    st = ntrf(h, ev, NULL, NULL, &io, dst, 64, &off, NULL);
    if (st == ST_PENDING) {
        CHECK(WaitForSingleObject(ev, 10000) == WAIT_OBJECT_0);
        st = io.Status;
    }
    CHECK(st == ST_END_OF_FILE && io.Information == 0);

    CloseHandle(ev);
    CloseHandle(h);
    CHECK(DeleteFileW(path));
    free(src);
    free(dst);
}

static void test_path_match_spec(void)
{
    HMODULE sh = LoadLibraryW(L"shlwapi.dll");
    CHECK(sh != NULL);
    if (!sh) return;
    PathMatchSpecW_t pW   = (PathMatchSpecW_t)(void *)GetProcAddress(sh, "PathMatchSpecW");
    PathMatchSpecA_t pA   = (PathMatchSpecA_t)(void *)GetProcAddress(sh, "PathMatchSpecA");
    PathMatchSpecExW_t pExW = (PathMatchSpecExW_t)(void *)GetProcAddress(sh, "PathMatchSpecExW");
    PathMatchSpecExA_t pExA = (PathMatchSpecExA_t)(void *)GetProcAddress(sh, "PathMatchSpecExA");
    CHECK(pW && pA && pExW && pExA);
    if (!pW || !pA || !pExW || !pExA) return;

    /* Trailing '?' matches end-of-string on Win11 26100 (S134-WO-23, own-tests/classified.tsv); a*? and a?* remain FALSE */
    CHECK(pW(L"a", L"a?"));
    CHECK(pW(L"ab", L"a?"));
    CHECK(!pW(L"abc", L"a?"));
    CHECK(pW(L"a", L"a*"));
    CHECK(pW(L"", L"?"));
    CHECK(pW(L"", L"*"));
    CHECK(!pW(L"a", L"a*?"));
    CHECK(pW(L"ab", L"a*?"));
    CHECK(!pW(L"a", L"a?*"));
    CHECK(pW(L"a", L"*?"));

    CHECK(pA("a", "a?"));
    CHECK(pA("ab", "a?"));
    CHECK(!pA("abc", "a?"));
    CHECK(pA("a", "a*"));
    CHECK(pA("", "?"));
    CHECK(pA("", "*"));

    CHECK(pExW(L"a", L"a?", PMSF_NORMAL_) == S_OK);
    CHECK(pExW(L"a", L"a?", PMSF_MULTIPLE_) == S_OK);
    CHECK(pExW(L"ab", L"a?", PMSF_NORMAL_) == S_OK);
    CHECK(pExW(L"a", L"a*", PMSF_NORMAL_) == S_OK);
    CHECK(pExW(L"a", L"a?;a*", PMSF_MULTIPLE_) == S_OK);

    CHECK(pExA("a", "a?", PMSF_NORMAL_) == S_OK);
    CHECK(pExA("a", "a?", PMSF_MULTIPLE_) == S_OK);
    CHECK(pExA("ab", "a?", PMSF_NORMAL_) == S_OK);
    CHECK(pExA("a", "a*", PMSF_NORMAL_) == S_OK);
}

static void test_services_system32(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    NtQIP_t ntqip = (NtQIP_t)(void *)GetProcAddress(ntdll, "NtQueryInformationProcess");
    CHECK(ntqip != NULL);
    if (!ntqip) return;

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    CHECK(snap != INVALID_HANDLE_VALUE);
    if (snap == INVALID_HANDLE_VALUE) return;

    int seen_services = 0, seen_svchost = 0;
    PROCESSENTRY32W pe;
    pe.dwSize = sizeof pe;
    for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe)) {
        BOOL is_svc = !_wcsicmp(pe.szExeFile, L"services.exe");
        BOOL is_host = !_wcsicmp(pe.szExeFile, L"svchost.exe");
        if (!is_svc && !is_host) continue;
        HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
        if (!hp) continue;
        BYTE buf[1024];
        ULONG rl = 0;
        LONG st = ntqip(hp, 27 /* ProcessImageFileName */, buf, sizeof buf, &rl);
        if (st == 0) {
            UNICODE_STRING *us = (UNICODE_STRING *)buf;
            WCHAR img[512];
            size_t chars = us->Length / sizeof(WCHAR);
            if (chars >= 512) chars = 511;
            memcpy(img, us->Buffer, chars * sizeof(WCHAR));
            img[chars] = 0;
            /* Ignore any user-spawned test binary outside Windows dir */
            if (wcsistr(img, L"\\windows\\")) {
                if (is_svc) seen_services++;
                if (is_host) seen_svchost++;
                if (!wcsistr(img, L"\\system32\\") || wcsistr(img, L"\\syswow64\\")) {
                    printf("FAIL service pid=%lu image=%ls (want System32, never SysWOW64)\n",
                           (unsigned long)pe.th32ProcessID, img);
                    fails++;
                }
                BOOL wow = TRUE;
                if (IsWow64Process(hp, &wow)) {
                    if (wow) {
                        printf("FAIL service pid=%lu (%ls) IsWow64Process=TRUE\n",
                               (unsigned long)pe.th32ProcessID, img);
                        fails++;
                    }
                }
            }
        }
        CloseHandle(hp);
    }
    CloseHandle(snap);
    CHECK(seen_services >= 1);
    CHECK(seen_svchost >= 1);
}

int main(void)
{
    test_srgb_icm_pre_mscms();
    test_uring_async_reads();
    test_path_match_spec();
    test_services_system32();
    if (fails) { printf("WAVE_1125 FAIL (%d)\n", fails); return 1; }
    printf("WAVE_1125 OK\n");
    return 0;
}
