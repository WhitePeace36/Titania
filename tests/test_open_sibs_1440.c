/* Regression test for w1440-fix-open-sibs: kernel32_more.cpp TT_LEAF() pure-leaf exports
 * (RtlSetLastWin32Error, RtlGetLastWin32Error, RtlGetLastNtStatus, RtlInitString,
 * NtQueryDebugFilterState, NtSetDebugFilterState, SetSystemTime, SetLocalTime). */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s (err=%lu)\n", __LINE__, msg, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    char *Buffer;
} TT_ANSI_STRING;

typedef void (WINAPI *fn_RtlSetLastWin32Error)(DWORD);
typedef DWORD (WINAPI *fn_RtlGetLastWin32Error)(void);
typedef LONG (WINAPI *fn_RtlGetLastNtStatus)(void);
typedef ULONG (WINAPI *fn_RtlSetLastWin32ErrorAndNtStatusFromNtStatus)(LONG);
typedef void (WINAPI *fn_RtlInitString)(TT_ANSI_STRING *, const char *);
typedef LONG (WINAPI *fn_NtQueryDebugFilterState)(ULONG, ULONG);
typedef LONG (WINAPI *fn_NtSetDebugFilterState)(ULONG, ULONG, BOOLEAN);

static void test_last_error_and_status(HMODULE nt)
{
    fn_RtlSetLastWin32Error pSetErr = (fn_RtlSetLastWin32Error)GetProcAddress(nt, "RtlSetLastWin32Error");
    fn_RtlGetLastWin32Error pGetErr = (fn_RtlGetLastWin32Error)GetProcAddress(nt, "RtlGetLastWin32Error");
    fn_RtlGetLastNtStatus pGetSt = (fn_RtlGetLastNtStatus)GetProcAddress(nt, "RtlGetLastNtStatus");
    fn_RtlSetLastWin32ErrorAndNtStatusFromNtStatus pSetBoth =
        (fn_RtlSetLastWin32ErrorAndNtStatusFromNtStatus)GetProcAddress(nt, "RtlSetLastWin32ErrorAndNtStatusFromNtStatus");

    CHECK(pSetErr && pGetErr && pGetSt && pSetBoth, "ntdll last-error/status exports present");
    if (!pSetErr || !pGetErr || !pGetSt || !pSetBoth) return;

    const DWORD vals[] = { 0u, ERROR_FILE_NOT_FOUND, ERROR_ACCESS_DENIED, 0x12345678u, 0xFFFFFFFFu, 0u };
    for (size_t i = 0; i < sizeof(vals) / sizeof(vals[0]); i++) {
        pSetErr(vals[i]);
        CHECK(pGetErr() == vals[i], "RtlGetLastWin32Error matches RtlSetLastWin32Error");
        CHECK(GetLastError() == vals[i], "GetLastError matches RtlSetLastWin32Error");
    }

    SetLastError(0x00C0FFEEu);
    CHECK(pGetErr() == 0x00C0FFEEu, "RtlGetLastWin32Error sees SetLastError");

    ULONG dos = pSetBoth((LONG)0xC0000034L /* STATUS_OBJECT_NAME_NOT_FOUND */);
    CHECK(dos == ERROR_FILE_NOT_FOUND, "SetBoth STATUS_OBJECT_NAME_NOT_FOUND -> ERROR_FILE_NOT_FOUND");
    CHECK(pGetSt() == (LONG)0xC0000034L, "RtlGetLastNtStatus == STATUS_OBJECT_NAME_NOT_FOUND");
    CHECK(pGetErr() == ERROR_FILE_NOT_FOUND, "RtlGetLastWin32Error == ERROR_FILE_NOT_FOUND");

    dos = pSetBoth((LONG)0xC0000022L /* STATUS_ACCESS_DENIED */);
    CHECK(dos == ERROR_ACCESS_DENIED, "SetBoth STATUS_ACCESS_DENIED -> ERROR_ACCESS_DENIED");
    CHECK(pGetSt() == (LONG)0xC0000022L, "RtlGetLastNtStatus == STATUS_ACCESS_DENIED");
    CHECK(pGetErr() == ERROR_ACCESS_DENIED, "RtlGetLastWin32Error == ERROR_ACCESS_DENIED");

    dos = pSetBoth(0);
    CHECK(dos == 0, "SetBoth STATUS_SUCCESS -> 0");
    CHECK(pGetSt() == 0, "RtlGetLastNtStatus == 0");
    CHECK(pGetErr() == 0, "RtlGetLastWin32Error == 0");

    /* Tight loop verifies leaf ABI preserves registers/stack across repeated calls. */
    for (DWORD k = 0; k < 1000; k++) {
        pSetErr(k ^ 0xA5A5A5A5u);
        if (pGetErr() != (k ^ 0xA5A5A5A5u)) {
            CHECK(0, "RtlSet/GetLastWin32Error loop mismatch");
            break;
        }
    }
    pSetErr(0);
}

static void test_rtl_init_string(HMODULE nt)
{
    fn_RtlInitString pInit = (fn_RtlInitString)GetProcAddress(nt, "RtlInitString");
    CHECK(pInit != NULL, "RtlInitString export present");
    if (!pInit) return;

    pInit(NULL, "ignored");

    TT_ANSI_STRING s;
    s.Length = 77; s.MaximumLength = 88; s.Buffer = (char *)(uintptr_t)0x1234;
    pInit(&s, NULL);
    CHECK(s.Length == 0 && s.MaximumLength == 0 && s.Buffer == NULL, "RtlInitString(NULL)");

    const char *empty = "";
    pInit(&s, empty);
    CHECK(s.Length == 0 && s.MaximumLength == 1 && s.Buffer == empty, "RtlInitString(\"\")");

    const char *hello = "titania-leaf";
    pInit(&s, hello);
    CHECK(s.Length == 12 && s.MaximumLength == 13 && s.Buffer == hello, "RtlInitString(\"titania-leaf\")");
}

static void test_debug_filter_state(HMODULE nt)
{
    fn_NtQueryDebugFilterState pQuery = (fn_NtQueryDebugFilterState)GetProcAddress(nt, "NtQueryDebugFilterState");
    fn_NtSetDebugFilterState pSet = (fn_NtSetDebugFilterState)GetProcAddress(nt, "NtSetDebugFilterState");
    CHECK(pQuery && pSet, "NtQuery/SetDebugFilterState exports present");
    if (!pQuery || !pSet) return;

    CHECK(pQuery(160u, 0u) == (LONG)0xC00000EFL, "NtQueryDebugFilterState OOB -> STATUS_INVALID_PARAMETER_1");
    CHECK(pSet(160u, 0u, TRUE) == (LONG)0xC00000EFL, "NtSetDebugFilterState OOB -> STATUS_INVALID_PARAMETER_1");

    LONG orig = pQuery(101u, 3u);
    CHECK(orig == 0 || orig == 1, "NtQueryDebugFilterState valid bool");
    CHECK(pQuery(101u, 0u) == 1, "DPFLTR_ERROR_LEVEL enabled by default");

    CHECK(pSet(101u, 3u, TRUE) == 0, "NtSetDebugFilterState(101, 3, TRUE) == 0");
    CHECK(pQuery(101u, 3u) == 1, "NtQueryDebugFilterState(101, 3) == 1");
    CHECK(pQuery(~0u, 3u) == 1, "NtQueryDebugFilterState(-1, 3) aliases default 101");

    CHECK(pSet(~0u, 3u, FALSE) == 0, "NtSetDebugFilterState(-1, 3, FALSE) == 0");
    CHECK(pQuery(101u, 3u) == 0, "NtQueryDebugFilterState(101, 3) == 0 after clear");
    CHECK(pQuery(101u, 0u) == 1, "DPFLTR_ERROR_LEVEL remains enabled");

    if (orig == 1) CHECK(pSet(101u, 3u, TRUE) == 0, "restore debug filter state");
}

static void test_set_system_local_time(void)
{
    SetLastError(0);
    CHECK(!SetSystemTime(NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "SetSystemTime(NULL) -> ERROR_INVALID_PARAMETER");
    SetLastError(0);
    CHECK(!SetLocalTime(NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "SetLocalTime(NULL) -> ERROR_INVALID_PARAMETER");

    SYSTEMTIME st;
    memset(&st, 0, sizeof(st));
    st.wYear = 2026; st.wMonth = 12; st.wDay = 26; st.wHour = 12;

    SetLastError(0);
    CHECK(!SetSystemTime(&st) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
          "SetSystemTime(&st) -> ERROR_PRIVILEGE_NOT_HELD");
    SetLastError(0);
    CHECK(!SetLocalTime(&st) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
          "SetLocalTime(&st) -> ERROR_PRIVILEGE_NOT_HELD");
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll.dll)");
    if (nt) {
        test_last_error_and_status(nt);
        test_rtl_init_string(nt);
        test_debug_filter_state(nt);
    }
    test_set_system_local_time();

    if (g_fail == 0) {
        printf("TEST_OPEN_SIBS_1440 OK\n");
        return 0;
    }
    printf("TEST_OPEN_SIBS_1440 FAILED (%d)\n", g_fail);
    return 1;
}
