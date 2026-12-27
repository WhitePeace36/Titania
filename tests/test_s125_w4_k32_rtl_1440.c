/* Sweep 125 Wave 4 regression test (S125-OPEN-10, 11, 17, 33 — real Win11 26100 parity):
 *  - S125-OPEN-10 (WO-21): RtlCaptureStackBackTrace preserves *BackTraceHash when 0 frames captured
 *  - S125-OPEN-11 (WO-24): RtlIpv4AddressToStringExW/A updates *len = need when buf == NULL
 *  - S125-OPEN-17 (WO-45): SetConsoleCP / SetConsoleOutputCP accept 65000 (CP_UTF7)
 *  - S125-OPEN-33 (WO-79): GetLogicalProcessorInformationEx x64 probes (buf, *len) before rel check
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s (gle=%lu)\n", __FILE__, __LINE__, #cond, (unsigned long)GetLastError()); \
        fails++; \
    } \
} while (0)

typedef USHORT (WINAPI *pRtlCaptureStackBackTrace_t)(ULONG, ULONG, PVOID *, PULONG);
typedef LONG (WINAPI *pRtlIpv4AddressToStringExW_t)(const BYTE *, USHORT, WCHAR *, ULONG *);
typedef LONG (WINAPI *pRtlIpv4AddressToStringExA_t)(const BYTE *, USHORT, char *, ULONG *);
typedef WCHAR *(WINAPI *pRtlIpv4AddressToStringW_t)(const BYTE *, WCHAR *);
typedef char *(WINAPI *pRtlIpv4AddressToStringA_t)(const BYTE *, char *);

static void test_open10_backtrace(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL);
    pRtlCaptureStackBackTrace_t fn = (pRtlCaptureStackBackTrace_t)GetProcAddress(nt, "RtlCaptureStackBackTrace");
    CHECK(fn != NULL);
    if (!fn) return;

    void *bt[8];
    ULONG h;

    /* FramesToCapture == 0: returns 0 and leaves *hash untouched */
    h = 0xDEADBEEFu;
    CHECK(fn(0, 0, bt, &h) == 0 && h == 0xDEADBEEFu);

    /* FramesToSkip past stack depth: returns 0 and leaves *hash untouched */
    h = 0xDEADBEEFu;
    CHECK(fn(500, 4, bt, &h) == 0 && h == 0xDEADBEEFu);

    /* frames == NULL: 0 frames captured, leaves *hash untouched */
    h = 0xDEADBEEFu;
    CHECK(fn(0, 4, NULL, &h) == 0 && h == 0xDEADBEEFu);

    /* Unwritable frames buffer: 0 frames captured, leaves *hash untouched */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL);
    if (ro) {
        h = 0xDEADBEEFu;
        CHECK(fn(0, 2, (PVOID *)ro, &h) == 0 && h == 0xDEADBEEFu);
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* Normal captures still update *hash and return frames */
    memset(bt, 0, sizeof bt);
    h = 0xDEADBEEFu;
    USHORT n1 = fn(0, 1, bt, &h);
    CHECK(n1 == 1 && bt[0] != NULL && h != 0);

    memset(bt, 0, sizeof bt);
    h = 0xDEADBEEFu;
    USHORT n8 = fn(0, 8, bt, &h);
    CHECK(n8 >= 1 && n8 <= 8 && bt[0] != NULL && h != 0);

    /* NULL hash pointer */
    CHECK(fn(0, 2, bt, NULL) >= 1);
}

static void test_open11_ipv4_to_string_ex(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL);
    pRtlIpv4AddressToStringExW_t exW = (pRtlIpv4AddressToStringExW_t)GetProcAddress(nt, "RtlIpv4AddressToStringExW");
    pRtlIpv4AddressToStringExA_t exA = (pRtlIpv4AddressToStringExA_t)GetProcAddress(nt, "RtlIpv4AddressToStringExA");
    pRtlIpv4AddressToStringW_t toW = (pRtlIpv4AddressToStringW_t)GetProcAddress(nt, "RtlIpv4AddressToStringW");
    pRtlIpv4AddressToStringA_t toA = (pRtlIpv4AddressToStringA_t)GetProcAddress(nt, "RtlIpv4AddressToStringA");
    CHECK(exW && exA && toW && toA);
    if (!exW || !exA || !toW || !toA) return;

    const LONG ST_OK = 0;
    const LONG ST_INVALID = (LONG)0xC000000Du;
    const BYTE ip[4] = { 1, 2, 3, 4 };
    ULONG len;

    /* NULL buffer with *len == 0: must return STATUS_INVALID_PARAMETER AND update *len = need */
    len = 0;
    CHECK(exW(ip, 0, NULL, &len) == ST_INVALID && len == 8);
    len = 0;
    CHECK(exA(ip, 0, NULL, &len) == ST_INVALID && len == 8);

    /* NULL buffer with port (htons(80) == 0x5000): "1.2.3.4:80" -> need 11 */
    len = 0;
    CHECK(exW(ip, 0x5000, NULL, &len) == ST_INVALID && len == 11);
    len = 0;
    CHECK(exA(ip, 0x5000, NULL, &len) == ST_INVALID && len == 11);

    /* NULL buffer with *len >= need: still fails with ST_INVALID and updates *len = need */
    len = 64;
    CHECK(exW(ip, 0, NULL, &len) == ST_INVALID && len == 8);
    len = 64;
    CHECK(exA(ip, 0, NULL, &len) == ST_INVALID && len == 8);

    /* Short non-NULL buffer */
    WCHAR wbuf[16];
    char abuf[16];
    len = 4;
    CHECK(exW(ip, 0, wbuf, &len) == ST_INVALID && len == 8);
    len = 4;
    CHECK(exA(ip, 0, abuf, &len) == ST_INVALID && len == 8);

    /* Exact non-NULL buffer */
    len = 8;
    CHECK(exW(ip, 0, wbuf, &len) == ST_OK && len == 8 && wcscmp(wbuf, L"1.2.3.4") == 0);
    len = 8;
    CHECK(exA(ip, 0, abuf, &len) == ST_OK && len == 8 && strcmp(abuf, "1.2.3.4") == 0);

    /* NULL addr / NULL len */
    len = 33;
    CHECK(exW(NULL, 0, NULL, &len) == ST_INVALID && len == 33);
    CHECK(exA(NULL, 0, NULL, &len) == ST_INVALID && len == 33);
    CHECK(exW(ip, 0, wbuf, NULL) == ST_INVALID);
    CHECK(exA(ip, 0, abuf, NULL) == ST_INVALID);

    /* Non-Ex helpers with NULL buf must keep returning buf - 1 */
    CHECK(toA(ip, NULL) == (char *)~(ULONG_PTR)0);
    CHECK(toW(ip, NULL) == (WCHAR *)((ULONG_PTR)0 - sizeof(WCHAR)));
}

static void test_open17_console_cp_utf7(void)
{
    CHECK(!IsValidCodePage(0));
    CHECK(!IsValidCodePage(1));
    CHECK(!IsValidCodePage(42));
    CHECK(!IsValidCodePage(1200));
    CHECK(!IsValidCodePage(1201));
    CHECK(IsValidCodePage(1252));
    CHECK(IsValidCodePage(65000));
    CHECK(IsValidCodePage(65001));
    CHECK(!IsValidCodePage(99999));

    UINT orig_in = GetConsoleCP();
    UINT orig_out = GetConsoleOutputCP();
    CHECK(orig_in != 0 && orig_out != 0);
    if (!orig_in || !orig_out) return;

    /* 65000 (CP_UTF7) accepted by both SetConsoleCP and SetConsoleOutputCP, preserving LastError */
    SetLastError(0x5A5A5A5Au);
    CHECK(SetConsoleCP(65000) && GetLastError() == 0x5A5A5A5Au && GetConsoleCP() == 65000);
    SetLastError(0x5A5A5A5Au);
    CHECK(SetConsoleOutputCP(65000) && GetLastError() == 0x5A5A5A5Au && GetConsoleOutputCP() == 65000);

    /* Invalid code pages still rejected with ERROR_INVALID_PARAMETER without changing active CP */
    static const UINT bad[] = { 0, 1, 42, 1200, 1201, 99999 };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        SetLastError(0);
        CHECK(!SetConsoleCP(bad[i]) && GetLastError() == ERROR_INVALID_PARAMETER && GetConsoleCP() == 65000);
        SetLastError(0);
        CHECK(!SetConsoleOutputCP(bad[i]) && GetLastError() == ERROR_INVALID_PARAMETER && GetConsoleOutputCP() == 65000);
    }

    /* 65001 (CP_UTF8) accepted and preserves LastError */
    SetLastError(0x5A5A5A5Au);
    CHECK(SetConsoleCP(65001) && GetLastError() == 0x5A5A5A5Au && GetConsoleCP() == 65001);
    SetLastError(0x5A5A5A5Au);
    CHECK(SetConsoleOutputCP(65001) && GetLastError() == 0x5A5A5A5Au && GetConsoleOutputCP() == 65001);

    /* Restore original console code pages */
    CHECK(SetConsoleCP(orig_in));
    CHECK(SetConsoleOutputCP(orig_out));
}

static void test_open33_lpiex_probe(void)
{
    const int is64 = (sizeof(void *) == 8);
    DWORD len;

    /* Bad relationship (99) + NULL buf + *len > 0:
     * x64 Win11 26100 probes buf first -> ERROR_NOACCESS (998), *len preserved (77);
     * x86 Win11 26100 checks rel -> ERROR_GEN_FAILURE (31), *len preserved (77). */
    len = 77;
    SetLastError(0);
    CHECK(!GetLogicalProcessorInformationEx((LOGICAL_PROCESSOR_RELATIONSHIP)99, NULL, &len));
    CHECK(GetLastError() == (DWORD)(is64 ? ERROR_NOACCESS : ERROR_GEN_FAILURE) && len == 77);

    /* Bad relationship + NULL buf + *len == 0: both arches ERROR_GEN_FAILURE, len == 0 */
    len = 0;
    SetLastError(0);
    CHECK(!GetLogicalProcessorInformationEx((LOGICAL_PROCESSOR_RELATIONSHIP)99, NULL, &len));
    CHECK(GetLastError() == ERROR_GEN_FAILURE && len == 0);

    /* Bad relationship + valid writable buf + *len > 0: ERROR_GEN_FAILURE, x64 zeroes *len, x86 keeps *len */
    BYTE scratch[16];
    len = 16;
    SetLastError(0);
    CHECK(!GetLogicalProcessorInformationEx((LOGICAL_PROCESSOR_RELATIONSHIP)99, (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)scratch, &len));
    CHECK(GetLastError() == ERROR_GEN_FAILURE && len == (DWORD)(is64 ? 0 : 16));

    /* Bad relationship + read-only buf + *len > 0: x64 ERROR_NOACCESS + len kept, x86 ERROR_GEN_FAILURE + len kept */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL);
    if (ro) {
        len = 16;
        SetLastError(0);
        CHECK(!GetLogicalProcessorInformationEx((LOGICAL_PROCESSOR_RELATIONSHIP)99, (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)ro, &len));
        CHECK(GetLastError() == (DWORD)(is64 ? ERROR_NOACCESS : ERROR_GEN_FAILURE) && len == 16);
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* Valid relationship + NULL buf + *len > 0: x64 probes buf first -> ERROR_NOACCESS + len kept; x86 -> ERROR_INSUFFICIENT_BUFFER */
    len = 77;
    SetLastError(0);
    CHECK(!GetLogicalProcessorInformationEx(RelationProcessorCore, NULL, &len));
    if (is64)
        CHECK(GetLastError() == ERROR_NOACCESS && len == 77);
    else
        CHECK(GetLastError() == ERROR_INSUFFICIENT_BUFFER && len > 0);

    /* Standard size-query idiom (NULL buf, *len == 0) still works on both arches */
    len = 0;
    SetLastError(0);
    CHECK(!GetLogicalProcessorInformationEx(RelationProcessorCore, NULL, &len) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && len > 0);
    BYTE *buf = (BYTE *)malloc(len);
    CHECK(buf != NULL);
    if (buf) {
        CHECK(GetLogicalProcessorInformationEx(RelationProcessorCore, (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)buf, &len));
        free(buf);
    }

    /* NULL len -> ERROR_INVALID_PARAMETER on both arches */
    SetLastError(0);
    CHECK(!GetLogicalProcessorInformationEx(RelationProcessorCore, NULL, NULL) &&
          GetLastError() == ERROR_INVALID_PARAMETER);
}

int main(void)
{
    test_open10_backtrace();
    test_open11_ipv4_to_string_ex();
    test_open17_console_cp_utf7();
    test_open33_lpiex_probe();
    if (fails) {
        fprintf(stderr, "TEST_S125_W4_K32_RTL_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_S125_W4_K32_RTL_1440 OK\n");
    return 0;
}
