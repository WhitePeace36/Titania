/* wave_1128: short-write/short-read siblings (file.cpp write_at_end, ntdll_syscalls_ext.cpp nt_scatter_gather +
 * read_mem64), rtl_path.cpp UNC unc_root/collapse (CPython test_ntpath.test_abspath + ReactOS), and Win11 26100
 * FSCTL_GET_REPARSE_POINT < 24 byte buffer parity (wave_1032:436). */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { if (!(cond)) { printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); g_fail++; } } while (0)

typedef union { ULONGLONG Buffer; ULONGLONG Alignment; } FILE_SEG_ELEM;
typedef NTSTATUS (WINAPI *pNtWriteFileGather_t)(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, FILE_SEG_ELEM *, ULONG, PLARGE_INTEGER, PULONG);
typedef NTSTATUS (WINAPI *pNtReadFileScatter_t)(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, FILE_SEG_ELEM *, ULONG, PLARGE_INTEGER, PULONG);
typedef ULONG (WINAPI *pRtlGetFullPathName_U_t)(PCWSTR, ULONG, PWSTR, PWSTR *);
typedef BOOLEAN (WINAPI *pRtlDosPathNameToNtPathName_U_t)(PCWSTR, PUNICODE_STRING, PWSTR *, PVOID);
typedef VOID (WINAPI *pRtlFreeUnicodeString_t)(PUNICODE_STRING);
typedef NTSTATUS (WINAPI *pNtWow64ReadVirtualMemory64_t)(HANDLE, ULONGLONG, PVOID, ULONGLONG, PULONGLONG);

static volatile DWORD g_apc_calls, g_apc_err, g_apc_bytes;
static VOID WINAPI io_apc(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    (void)ov;
    g_apc_calls++;
    g_apc_err = err;
    g_apc_bytes = bytes;
}

static void make_temp_path(WCHAR *out, const WCHAR *tag)
{
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(out, MAX_PATH, L"%lstt_w1128_%lu_%ls", tmp, GetCurrentProcessId(), tag);
}

static void test_write_at_end(int wfail_mode)
{
    WCHAR path[MAX_PATH];
    make_temp_path(path, wfail_mode ? L"wfail.bin" : L"append.bin");
    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "create %ls err=%lu", path, GetLastError());
    if (h == INVALID_HANDLE_VALUE) return;

    if (wfail_mode) {
        BYTE buf[16];
        memset(buf, 'W', sizeof buf);
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.Offset = 0xFFFFFFFFu;
        ov.OffsetHigh = 0xFFFFFFFFu;
        g_apc_calls = 0;
        SetLastError(0xdeadbeef);
        BOOL ok = WriteFileEx(h, buf, sizeof buf, &ov, io_apc);
        DWORD e = GetLastError();
        CHECK(!ok && e == ERROR_DISK_FULL, "WriteFileEx Offset=-1 wfail: ok=%d err=%lu", ok, e);
        SleepEx(0, TRUE);
        CHECK(g_apc_calls == 0, "WriteFileEx wfail should not queue APC: calls=%lu", g_apc_calls);
        DWORD sz1 = GetFileSize(h, NULL);
        CHECK(sz1 == 8, "WriteFileEx wfail partial bytes=%lu want 8", sz1);

        DWORD wr = 99;
        memset(&ov, 0, sizeof ov);
        ov.Offset = 0xFFFFFFFFu;
        ov.OffsetHigh = 0xFFFFFFFFu;
        SetLastError(0xdeadbeef);
        ok = WriteFile(h, buf, sizeof buf, &wr, &ov);
        e = GetLastError();
        CHECK(!ok && e == ERROR_DISK_FULL && wr == 0, "WriteFile Offset=-1 wfail: ok=%d err=%lu wr=%lu", ok, e, wr);
        DWORD sz2 = GetFileSize(h, NULL);
        CHECK(sz2 == 16, "WriteFile wfail partial bytes total=%lu want 16 (no double-halving)", sz2);
        CloseHandle(h);
        DeleteFileW(path);
        return;
    }

    DWORD wr = 0;
    CHECK(WriteFile(h, "HEAD", 4, &wr, NULL) && wr == 4, "write HEAD err=%lu", GetLastError());
    CHECK(SetFilePointer(h, 0, NULL, FILE_BEGIN) == 0, "seek 0 err=%lu", GetLastError());

    const DWORD chunk = 131072;
    BYTE *data = (BYTE *)malloc(chunk);
    CHECK(data != NULL, "malloc");
    if (data) {
        for (DWORD i = 0; i < chunk; i++) data[i] = (BYTE)((i * 37u + 11u) & 0xFFu);
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.Offset = 0xFFFFFFFFu;
        ov.OffsetHigh = 0xFFFFFFFFu;
        g_apc_calls = 0; g_apc_err = 0xdeadbeef; g_apc_bytes = 0;
        CHECK(WriteFileEx(h, data, chunk, &ov, io_apc), "WriteFileEx Offset=-1 err=%lu", GetLastError());
        SleepEx(1000, TRUE);
        CHECK(g_apc_calls == 1 && g_apc_err == 0 && g_apc_bytes == chunk,
              "WriteFileEx Offset=-1 APC: calls=%lu err=%lu bytes=%lu", g_apc_calls, g_apc_err, g_apc_bytes);

        /* WriteFile with Offset=-1 appends after WriteFileEx's data */
        memset(&ov, 0, sizeof ov);
        ov.Offset = 0xFFFFFFFFu;
        ov.OffsetHigh = 0xFFFFFFFFu;
        wr = 0;
        CHECK(WriteFile(h, "TAIL", 4, &wr, &ov) && wr == 4, "WriteFile Offset=-1 err=%lu", GetLastError());

        DWORD total = GetFileSize(h, NULL);
        CHECK(total == 4 + chunk + 4, "file size=%lu want %lu", total, (unsigned long)(4 + chunk + 4));
        BYTE *rb = (BYTE *)malloc(total);
        if (rb && total == 4 + chunk + 4) {
            DWORD rd = 0;
            CHECK(SetFilePointer(h, 0, NULL, FILE_BEGIN) == 0, "seek back");
            CHECK(ReadFile(h, rb, total, &rd, NULL) && rd == total, "read back rd=%lu err=%lu", rd, GetLastError());
            CHECK(!memcmp(rb, "HEAD", 4) && !memcmp(rb + 4, data, chunk) && !memcmp(rb + 4 + chunk, "TAIL", 4),
                  "appended content mismatch");
        }
        free(rb);
        free(data);
    }
    CloseHandle(h);
    DeleteFileW(path);
}

static void test_nt_scatter_gather_and_mem64(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtWriteFileGather_t pWriteGather = (pNtWriteFileGather_t)(void *)GetProcAddress(nt, "NtWriteFileGather");
    pNtReadFileScatter_t pReadScatter = (pNtReadFileScatter_t)(void *)GetProcAddress(nt, "NtReadFileScatter");
    CHECK(pWriteGather && pReadScatter, "NtWriteFileGather/NtReadFileScatter exports");
    if (pWriteGather && pReadScatter) {
        WCHAR path[MAX_PATH];
        make_temp_path(path, L"sg.bin");
        HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                               FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "create sg err=%lu", GetLastError());
        if (h != INVALID_HANDLE_VALUE) {
            BYTE *p0 = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            BYTE *p1 = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            BYTE *r0 = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            BYTE *r1 = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(p0 && p1 && r0 && r1, "VirtualAlloc pages");
            if (p0 && p1 && r0 && r1) {
                memset(p0, 0xA5, 4096);
                memset(p1, 0x5A, 4096);
                FILE_SEG_ELEM wseg[3] = { { (ULONGLONG)(uintptr_t)p0 }, { (ULONGLONG)(uintptr_t)p1 }, { 0 } };
                FILE_SEG_ELEM rseg[3] = { { (ULONGLONG)(uintptr_t)r0 }, { (ULONGLONG)(uintptr_t)r1 }, { 0 } };
                IO_STATUS_BLOCK iosb;
                LARGE_INTEGER off;
                off.QuadPart = -1; /* FILE_WRITE_TO_END_OF_FILE */
                memset(&iosb, 0, sizeof iosb);
                NTSTATUS st = pWriteGather(h, NULL, NULL, NULL, &iosb, wseg, 8192, &off, NULL);
                CHECK(st == 0 && iosb.Information == 8192, "NtWriteFileGather(-1) st=%#lx info=%lu", (unsigned long)st, (unsigned long)iosb.Information);

                off.QuadPart = 0;
                memset(&iosb, 0, sizeof iosb);
                st = pReadScatter(h, NULL, NULL, NULL, &iosb, rseg, 8192, &off, NULL);
                CHECK(st == 0 && iosb.Information == 8192, "NtReadFileScatter st=%#lx info=%lu", (unsigned long)st, (unsigned long)iosb.Information);
                CHECK(!memcmp(r0, p0, 4096) && !memcmp(r1, p1, 4096), "scatter/gather roundtrip data");
            }
            if (p0) VirtualFree(p0, 0, MEM_RELEASE);
            if (p1) VirtualFree(p1, 0, MEM_RELEASE);
            if (r0) VirtualFree(r0, 0, MEM_RELEASE);
            if (r1) VirtualFree(r1, 0, MEM_RELEASE);
            CloseHandle(h);
            DeleteFileW(path);
        }
    }

#ifndef _WIN64
    pNtWow64ReadVirtualMemory64_t pRead64 = (pNtWow64ReadVirtualMemory64_t)(void *)GetProcAddress(nt, "NtWow64ReadVirtualMemory64");
    if (pRead64) {
        const BYTE src[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
        BYTE dst[16] = { 0 };
        ULONGLONG got = 99;
        NTSTATUS st = pRead64(GetCurrentProcess(), (ULONGLONG)(uintptr_t)src, dst, sizeof src, &got);
        CHECK(st == 0 && got == sizeof src && !memcmp(src, dst, sizeof src),
              "NtWow64ReadVirtualMemory64 low: st=%#lx got=%llu", (unsigned long)st, (unsigned long long)got);
        got = 99;
        st = pRead64(GetCurrentProcess(), 0x0000123400000000ULL, dst, sizeof dst, &got);
        CHECK(st == (NTSTATUS)0x8000000D && got == 0,
              "NtWow64ReadVirtualMemory64 unmapped high: st=%#lx got=%llu", (unsigned long)st, (unsigned long long)got);
    }
#endif
}

static void test_rtl_unc_abspath(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pRtlGetFullPathName_U_t pFull = (pRtlGetFullPathName_U_t)(void *)GetProcAddress(nt, "RtlGetFullPathName_U");
    pRtlDosPathNameToNtPathName_U_t pDos2Nt = (pRtlDosPathNameToNtPathName_U_t)(void *)GetProcAddress(nt, "RtlDosPathNameToNtPathName_U");
    pRtlFreeUnicodeString_t pFreeU = (pRtlFreeUnicodeString_t)(void *)GetProcAddress(nt, "RtlFreeUnicodeString");
    CHECK(pFull && pDos2Nt && pFreeU, "RtlGetFullPathName_U/RtlDosPathNameToNtPathName_U/RtlFreeUnicodeString");
    if (!pFull || !pDos2Nt || !pFreeU) return;

    static const struct { const WCHAR *in, *want, *fpart; } cases[] = {
        { L"\\\\?\\C:////spam////eggs. . .", L"\\\\?\\C:\\spam\\eggs", L"eggs" },
        { L"\\\\.\\C:////spam////eggs. . .", L"\\\\.\\C:\\spam\\eggs", L"eggs" },
        { L"//spam//eggs. . .",              L"\\\\spam\\eggs",        NULL },
        { L"\\\\spam\\\\eggs. . .",          L"\\\\spam\\eggs",        NULL },
        { L"//..",                           L"\\\\",                  NULL },
        { L"//../",                          L"\\\\..\\",              NULL },
        { L"//../..",                        L"\\\\..\\",              NULL },
        { L"//../../",                       L"\\\\..\\..\\",          NULL },
        { L"//../../../",                    L"\\\\..\\..\\",          NULL },
        { L"//server",                       L"\\\\server",            NULL },
        { L"//server/",                      L"\\\\server\\",          NULL },
        { L"//server/..",                    L"\\\\server\\",          NULL },
        { L"//server/../",                   L"\\\\server\\..\\",      NULL },
        { L"//server/../../",                L"\\\\server\\..\\",      NULL },
        { L"//server/share",                 L"\\\\server\\share",     NULL },
        { L"//server/share/",                L"\\\\server\\share\\",   NULL },
        { L"//server/share/../",             L"\\\\server\\share\\",   NULL },
        { L"//server/share/../x",            L"\\\\server\\share\\x",  L"x" },
        { L"\\\\f\\b\\..",                   L"\\\\f\\b",              NULL },
        { L"//... . .",                      L"\\\\",                  NULL },
        { L"//.. . . .",                     L"\\\\",                  NULL },
        { L"//../... . .",                   L"\\\\..\\",              NULL },
        { L"//../.. . . .",                  L"\\\\..\\",              NULL },
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        WCHAR buf[MAX_PATH] = { 0 };
        WCHAR *fp = (WCHAR *)0xdeadbeef;
        ULONG r = pFull(cases[i].in, sizeof buf, buf, &fp);
        int fok = cases[i].fpart ? (fp && fp != (WCHAR *)0xdeadbeef && !wcscmp(fp, cases[i].fpart)) : (fp == NULL);
        CHECK(r == wcslen(cases[i].want) * sizeof(WCHAR) && !wcscmp(buf, cases[i].want) && fok,
              "RtlGetFullPathName_U(%ls) -> '%ls' (fp=%ls), want '%ls' (fp=%ls)",
              cases[i].in, buf, (fp && fp != (WCHAR *)0xdeadbeef) ? fp : L"(null)",
              cases[i].want, cases[i].fpart ? cases[i].fpart : L"(null)");
    }

    /* ReactOS RtlDosPathNameToNtPathName_U UNC cases must remain intact */
    static const struct { const WCHAR *in, *want; } ntcases[] = {
        { L"\\\\foo\\..", L"\\??\\UNC\\foo\\" },
        { L"\\\\f\\b\\..", L"\\??\\UNC\\f\\b" },
        { L"//..", L"\\??\\UNC\\" },
    };
    for (size_t i = 0; i < 3; i++) {
        UNICODE_STRING u;
        memset(&u, 0, sizeof u);
        CHECK(pDos2Nt(ntcases[i].in, &u, NULL, NULL), "Dos2Nt(%ls)", ntcases[i].in);
        CHECK(u.Length == wcslen(ntcases[i].want) * 2 && !memcmp(u.Buffer, ntcases[i].want, u.Length),
              "Dos2Nt(%ls) mismatch", ntcases[i].in);
        pFreeU(&u);
    }
}

static void test_reparse_get_short_buffers(void)
{
    WCHAR tgt[MAX_PATH], lnk[MAX_PATH];
    make_temp_path(tgt, L"rp_tgt.txt");
    make_temp_path(lnk, L"rp_lnk");
    HANDLE f = CreateFileW(tgt, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "create target err=%lu", GetLastError());
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);

    if (!CreateSymbolicLinkW(lnk, tgt, 0)) {
        CHECK(0, "CreateSymbolicLinkW err=%lu", GetLastError());
        DeleteFileW(tgt);
        return;
    }
    HANDLE h = CreateFileW(lnk, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "open symlink err=%lu", GetLastError());
    if (h != INVALID_HANDLE_VALUE) {
        DWORD got = 0;
        BYTE buf[28];
        const DWORD small_lens[] = { 7, 8, 23, 27 };
        for (size_t i = 0; i < 4; i++) {
            got = 0xdeadbeef;
            SetLastError(0xdeadbeef);
            CHECK(!DeviceIoControl(h, 0x900A8 /* FSCTL_GET_REPARSE_POINT */, NULL, 0, buf, small_lens[i], &got, NULL) &&
                  GetLastError() == ERROR_INSUFFICIENT_BUFFER,
                  "FSCTL_GET %lu bytes: err=%lu got=%lu", (unsigned long)small_lens[i], GetLastError(), got);
        }
        memset(buf, 0, sizeof buf);
        got = 0;
        SetLastError(0xdeadbeef);
        CHECK(!DeviceIoControl(h, 0x900A8, NULL, 0, buf, 28, &got, NULL) &&
              GetLastError() == ERROR_MORE_DATA && got == 28 && *(DWORD *)buf == 0xA000000Cu,
              "FSCTL_GET 28 bytes: err=%lu got=%lu tag=%#lx", GetLastError(), got, (unsigned long)*(DWORD *)buf);
        CloseHandle(h);
    }
    DeleteFileW(lnk);
    DeleteFileW(tgt);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "wfail")) {
        test_write_at_end(1);
        if (g_fail) { printf("WAVE_1128 WFAIL FAILED (%d)\n", g_fail); return 1; }
        printf("WAVE_1128 WFAIL OK\n");
        return 0;
    }
    test_write_at_end(0);
    test_nt_scatter_gather_and_mem64();
    test_rtl_unc_abspath();
    test_reparse_get_short_buffers();
    if (g_fail) { printf("WAVE_1128 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1128 OK\n");
    return 0;
}
