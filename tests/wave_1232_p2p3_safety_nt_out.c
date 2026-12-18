#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL [%d]: %s\n", __LINE__, (msg)); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    US_ *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OA_;
typedef struct { HANDLE UniqueProcess; HANDLE UniqueThread; } CID_;

static void init_us(US_ *u, const WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = (WCHAR *)s;
}

/* ---- Part 1: All 14 Nt* syscalls match Win11 26100 (sweep110) *out zeroing/preservation & error precedence ---- */
static void test_nt_out_sentinel(void *noaccess)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandle(ntdll)");
    if (!nt) return;

    const HANDLE SENTINEL = (HANDLE)(uintptr_t)0xdeadbeefu;
    const NTSTATUS_ ST_AV = (NTSTATUS_)0xC0000005u;
    const NTSTATUS_ ST_INVALID_PARAM = (NTSTATUS_)0xC000000Du;
    const NTSTATUS_ ST_INVALID_HANDLE = (NTSTATUS_)0xC0000008u;
    const NTSTATUS_ ST_NAME_NOT_FOUND = (NTSTATUS_)0xC0000034u;
    const NTSTATUS_ ST_PRIV_NOT_HELD = (NTSTATUS_)0xC0000061u;
    const NTSTATUS_ ST_INVALID_PARAM_2 = (NTSTATUS_)0xC00000F0u;
    const NTSTATUS_ ST_INVALID_PARAM_4 = (NTSTATUS_)0xC00000F2u;
    const NTSTATUS_ ST_INVALID_PARAM_5 = (NTSTATUS_)0xC00000F3u;

    US_ missing_us;
    init_us(&missing_us, L"\\BaseNamedObjects\\tt_wave_1232_no_such_object_xyz");
    OA_ missing_oa = { sizeof(OA_), NULL, &missing_us, 0x40, NULL, NULL };
    OA_ bad_oa = { 0, NULL, NULL, 0, NULL, NULL };

    /* 1. NtOpenSection: Win11 26100 x64 & x86 zero *out on failure, AV on bad out */
    {
        typedef NTSTATUS_ (WINAPI *fn_t)(HANDLE *, DWORD, const OA_ *);
        fn_t fn = (fn_t)GetProcAddress(nt, "NtOpenSection");
        CHECK(fn != NULL, "NtOpenSection resolved");
        if (fn) {
            HANDLE h = SENTINEL;
            CHECK(fn(&h, SECTION_MAP_READ, &missing_oa) == ST_NAME_NOT_FOUND && h == NULL, "NtOpenSection zeroes out");
            CHECK(fn((HANDLE *)noaccess, SECTION_MAP_READ, &missing_oa) == ST_AV, "NtOpenSection bad out -> AV");
        }
    }

    /* 2. NtCreateJobObject: Win11 26100 x64 zeroes *out before OA check; WoW64 validates OA32 first */
    {
        typedef NTSTATUS_ (WINAPI *fn_t)(HANDLE *, DWORD, const OA_ *);
        fn_t fn = (fn_t)GetProcAddress(nt, "NtCreateJobObject");
        CHECK(fn != NULL, "NtCreateJobObject resolved");
        if (fn) {
            HANDLE h = SENTINEL;
#ifdef _WIN64
            CHECK(fn(&h, MAXIMUM_ALLOWED, &bad_oa) == ST_INVALID_PARAM && h == NULL, "NtCreateJobObject x64 zeroes out");
            CHECK(fn((HANDLE *)noaccess, MAXIMUM_ALLOWED, &bad_oa) == ST_AV, "NtCreateJobObject x64 bad out -> AV");
#else
            CHECK(fn(&h, MAXIMUM_ALLOWED, &bad_oa) == ST_INVALID_PARAM && h == SENTINEL, "NtCreateJobObject x86 preserves out on bad_oa");
            CHECK(fn((HANDLE *)noaccess, MAXIMUM_ALLOWED, &bad_oa) == ST_INVALID_PARAM, "NtCreateJobObject x86 bad_oa before out");
#endif
        }
    }

    /* 3. NtCreateDirectoryObjectEx: Win11 26100 -> STATUS_INVALID_PARAMETER_5 (0xC00000F3); x64 preserves out, x86 zeroes non-NULL out */
    {
        typedef NTSTATUS_ (WINAPI *fn_t)(HANDLE *, DWORD, const OA_ *, HANDLE, ULONG);
        fn_t fn = (fn_t)GetProcAddress(nt, "NtCreateDirectoryObjectEx");
        CHECK(fn != NULL, "NtCreateDirectoryObjectEx resolved");
        if (fn) {
            HANDLE h = SENTINEL;
#ifdef _WIN64
            CHECK(fn(&h, 0xF000Fu, NULL, NULL, 0x10u) == ST_INVALID_PARAM_5 && h == SENTINEL, "NtCreateDirectoryObjectEx x64 preserves sentinel");
            CHECK(fn((HANDLE *)noaccess, 0xF000Fu, NULL, NULL, 0x10u) == ST_INVALID_PARAM_5, "NtCreateDirectoryObjectEx x64 flags before out");
#else
            CHECK(fn(&h, 0xF000Fu, NULL, NULL, 0x10u) == ST_INVALID_PARAM_5 && h == NULL, "NtCreateDirectoryObjectEx x86 zeroes out");
            CHECK(fn((HANDLE *)noaccess, 0xF000Fu, NULL, NULL, 0x10u) == ST_AV, "NtCreateDirectoryObjectEx x86 bad out -> AV");
#endif
        }
    }

    /* 4. NtOpenDirectoryObject: Win11 26100 zeroes *out on failure */
    {
        typedef NTSTATUS_ (WINAPI *fn_t)(HANDLE *, DWORD, const OA_ *);
        fn_t fn = (fn_t)GetProcAddress(nt, "NtOpenDirectoryObject");
        CHECK(fn != NULL, "NtOpenDirectoryObject resolved");
        if (fn) {
            HANDLE h = SENTINEL;
            CHECK(fn(&h, 0x0001u, &missing_oa) == ST_NAME_NOT_FOUND && h == NULL, "NtOpenDirectoryObject zeroes out");
            CHECK(fn((HANDLE *)noaccess, 0x0001u, &missing_oa) == ST_AV, "NtOpenDirectoryObject bad out -> AV");
        }
    }

    /* 5. NtOpenSymbolicLinkObject: Win11 26100 zeroes *out on failure */
    {
        typedef NTSTATUS_ (WINAPI *fn_t)(HANDLE *, DWORD, const OA_ *);
        fn_t fn = (fn_t)GetProcAddress(nt, "NtOpenSymbolicLinkObject");
        CHECK(fn != NULL, "NtOpenSymbolicLinkObject resolved");
        if (fn) {
            HANDLE h = SENTINEL;
            CHECK(fn(&h, 0x0001u, &missing_oa) == ST_NAME_NOT_FOUND && h == NULL, "NtOpenSymbolicLinkObject zeroes out");
            CHECK(fn((HANDLE *)noaccess, 0x0001u, &missing_oa) == ST_AV, "NtOpenSymbolicLinkObject bad out -> AV");
        }
    }

    /* 6. NtCreateTimer2: Win11 26100 -> STATUS_INVALID_PARAMETER_2 (0xC00000F0); x64 preserves out, x86 zeroes non-NULL out */
    {
        typedef NTSTATUS_ (WINAPI *fn_t)(HANDLE *, void *, const OA_ *, ULONG, DWORD);
        fn_t fn = (fn_t)GetProcAddress(nt, "NtCreateTimer2");
        CHECK(fn != NULL, "NtCreateTimer2 resolved");
        if (fn) {
            HANDLE h = SENTINEL;
#ifdef _WIN64
            CHECK(fn(&h, (void *)(uintptr_t)1u, NULL, 0, TIMER_ALL_ACCESS) == ST_INVALID_PARAM_2 && h == SENTINEL, "NtCreateTimer2 x64 preserves sentinel");
            CHECK(fn((HANDLE *)noaccess, (void *)(uintptr_t)1u, NULL, 0, TIMER_ALL_ACCESS) == ST_INVALID_PARAM_2, "NtCreateTimer2 x64 reserved1 before out");
#else
            CHECK(fn(&h, (void *)(uintptr_t)1u, NULL, 0, TIMER_ALL_ACCESS) == ST_INVALID_PARAM_2 && h == NULL, "NtCreateTimer2 x86 zeroes out");
            CHECK(fn((HANDLE *)noaccess, (void *)(uintptr_t)1u, NULL, 0, TIMER_ALL_ACCESS) == ST_AV, "NtCreateTimer2 x86 bad out -> AV");
#endif
        }
    }

    /* 7. NtCreateKeyedEvent: Win11 26100 zeroes *out on failure */
    {
        typedef NTSTATUS_ (WINAPI *fn_t)(HANDLE *, DWORD, const OA_ *, ULONG);
        fn_t fn = (fn_t)GetProcAddress(nt, "NtCreateKeyedEvent");
        CHECK(fn != NULL, "NtCreateKeyedEvent resolved");
        if (fn) {
            HANDLE h = SENTINEL;
            CHECK(fn(&h, 0x001F0003u, NULL, 1u) == ST_INVALID_PARAM_4 && h == NULL, "NtCreateKeyedEvent zeroes out");
            CHECK(fn((HANDLE *)noaccess, 0x001F0003u, NULL, 1u) == ST_AV, "NtCreateKeyedEvent bad out -> AV");
        }
    }

    /* 8. NtOpenKeyedEvent: Win11 26100 zeroes *out on failure */
    {
        typedef NTSTATUS_ (WINAPI *fn_t)(HANDLE *, DWORD, const OA_ *);
        fn_t fn = (fn_t)GetProcAddress(nt, "NtOpenKeyedEvent");
        CHECK(fn != NULL, "NtOpenKeyedEvent resolved");
        if (fn) {
            HANDLE h = SENTINEL;
            CHECK(fn(&h, 0x001F0003u, &missing_oa) == ST_NAME_NOT_FOUND && h == NULL, "NtOpenKeyedEvent zeroes out");
            CHECK(fn((HANDLE *)noaccess, 0x001F0003u, &missing_oa) == ST_AV, "NtOpenKeyedEvent bad out -> AV");
        }
    }

    /* 9. NtOpenSession: Win11 26100 zeroes *out on failure */
    {
        typedef NTSTATUS_ (WINAPI *fn_t)(HANDLE *, DWORD, const OA_ *);
        fn_t fn = (fn_t)GetProcAddress(nt, "NtOpenSession");
        CHECK(fn != NULL, "NtOpenSession resolved");
        if (fn) {
            HANDLE h = SENTINEL;
            CHECK(fn(&h, 0x0001u, NULL) == ST_INVALID_PARAM && h == NULL, "NtOpenSession zeroes out");
            CHECK(fn((HANDLE *)noaccess, 0x0001u, NULL) == ST_AV, "NtOpenSession bad out -> AV");
        }
    }

    /* 10. NtOpenThread(NULL, NULL): Win11 26100 -> STATUS_ACCESS_VIOLATION; x64 preserves out, x86 zeroes out */
    {
        typedef NTSTATUS_ (WINAPI *fn_t)(HANDLE *, DWORD, const OA_ *, const CID_ *);
        fn_t fn = (fn_t)GetProcAddress(nt, "NtOpenThread");
        CHECK(fn != NULL, "NtOpenThread resolved");
        if (fn) {
            HANDLE h = SENTINEL;
#ifdef _WIN64
            CHECK(fn(&h, THREAD_QUERY_LIMITED_INFORMATION, NULL, NULL) == ST_AV && h == SENTINEL, "NtOpenThread x64 preserves sentinel");
#else
            CHECK(fn(&h, THREAD_QUERY_LIMITED_INFORMATION, NULL, NULL) == ST_AV && h == NULL, "NtOpenThread x86 zeroes out");
#endif
            CHECK(fn((HANDLE *)noaccess, THREAD_QUERY_LIMITED_INFORMATION, NULL, NULL) == ST_AV, "NtOpenThread bad out -> AV");
        }
    }

    /* 11. NtGetNextThread: Win11 26100 zeroes *out on failure */
    {
        typedef NTSTATUS_ (WINAPI *fn_t)(HANDLE, HANDLE, DWORD, ULONG, ULONG, HANDLE *);
        fn_t fn = (fn_t)GetProcAddress(nt, "NtGetNextThread");
        CHECK(fn != NULL, "NtGetNextThread resolved");
        if (fn) {
            HANDLE h = SENTINEL;
            CHECK(fn(GetCurrentProcess(), NULL, THREAD_QUERY_LIMITED_INFORMATION, 0, 0x10u, &h) == ST_INVALID_PARAM && h == NULL, "NtGetNextThread zeroes out");
            CHECK(fn(GetCurrentProcess(), NULL, THREAD_QUERY_LIMITED_INFORMATION, 0, 0x10u, (HANDLE *)noaccess) == ST_AV, "NtGetNextThread bad out -> AV");
        }
    }

    /* 12. NtGetNextProcess: Win11 26100 zeroes *out on failure */
    {
        typedef NTSTATUS_ (WINAPI *fn_t)(HANDLE, DWORD, ULONG, ULONG, HANDLE *);
        fn_t fn = (fn_t)GetProcAddress(nt, "NtGetNextProcess");
        CHECK(fn != NULL, "NtGetNextProcess resolved");
        if (fn) {
            HANDLE h = SENTINEL;
            CHECK(fn(NULL, PROCESS_QUERY_LIMITED_INFORMATION, 0, 0x10u, &h) == ST_INVALID_PARAM && h == NULL, "NtGetNextProcess zeroes out");
            CHECK(fn(NULL, PROCESS_QUERY_LIMITED_INFORMATION, 0, 0x10u, (HANDLE *)noaccess) == ST_AV, "NtGetNextProcess bad out -> AV");
        }
    }

    /* 13. NtDuplicateObject: Win11 26100 zeroes non-NULL *dst on failure */
    {
        typedef NTSTATUS_ (WINAPI *fn_t)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, ULONG, ULONG);
        fn_t fn = (fn_t)GetProcAddress(nt, "NtDuplicateObject");
        CHECK(fn != NULL, "NtDuplicateObject resolved");
        if (fn) {
            HANDLE h = SENTINEL;
            CHECK(fn(GetCurrentProcess(), (HANDLE)(uintptr_t)0x77770u, GetCurrentProcess(), &h, 0, 0, 0) == ST_INVALID_HANDLE && h == NULL, "NtDuplicateObject zeroes dst");
            CHECK(fn(GetCurrentProcess(), (HANDLE)(uintptr_t)0x77770u, GetCurrentProcess(), (HANDLE *)noaccess, 0, 0, 0) == ST_AV, "NtDuplicateObject bad out -> AV");
        }
    }

    /* 14. NtLoadKeyEx: Win11 26100 x64 checks SeRestorePrivilege first (0xC0000061); WoW64 validates OA32 first (0xC000000D) */
    {
        typedef NTSTATUS_ (WINAPI *fn_t)(OA_ *, OA_ *, ULONG, HANDLE, HANDLE, DWORD, HANDLE *, void *);
        fn_t fn = (fn_t)GetProcAddress(nt, "NtLoadKeyEx");
        CHECK(fn != NULL, "NtLoadKeyEx resolved");
        if (fn) {
            HANDLE h = SENTINEL;
#ifdef _WIN64
            CHECK(fn(&bad_oa, &bad_oa, 0, NULL, NULL, 0, &h, NULL) == ST_PRIV_NOT_HELD && h == SENTINEL, "NtLoadKeyEx x64 privilege before out");
            CHECK(fn(&bad_oa, &bad_oa, 0, NULL, NULL, 0, (HANDLE *)noaccess, NULL) == ST_PRIV_NOT_HELD, "NtLoadKeyEx x64 bad out -> PRIV_NOT_HELD");
#else
            CHECK(fn(&bad_oa, &bad_oa, 0, NULL, NULL, 0, &h, NULL) == ST_INVALID_PARAM && h == SENTINEL, "NtLoadKeyEx x86 OA32 before out");
            CHECK(fn(&bad_oa, &bad_oa, 0, NULL, NULL, 0, (HANDLE *)noaccess, NULL) == ST_INVALID_PARAM, "NtLoadKeyEx x86 bad out -> INVALID_PARAM");
#endif
        }
    }
}

/* ---- Part 2: P0 Lock-held guest memory probes/writes must not deadlock on bad pointers ---- */
static void test_lock_held_probes(void *noaccess)
{
    /* odbc32 */
    HMODULE odbc = LoadLibraryA("odbc32.dll");
    CHECK(odbc != NULL, "LoadLibrary(odbc32)");
    if (odbc) {
        typedef short (WINAPI *fn_alloc_t)(short, void *, void **);
        typedef short (WINAPI *fn_free_t)(short, void *);
        typedef short (WINAPI *fn_setenv_t)(void *, int, void *, int);
        typedef short (WINAPI *fn_getenv_t)(void *, int, void *, int, int *);
        typedef short (WINAPI *fn_setconn_t)(void *, int, void *, int);
        typedef short (WINAPI *fn_getconn_t)(void *, int, void *, int, int *);
        typedef short (WINAPI *fn_diagrec_t)(short, void *, short, WCHAR *, int *, WCHAR *, short, short *);
        typedef short (WINAPI *fn_diagfld_t)(short, void *, short, short, void *, short, short *);
        typedef short (WINAPI *fn_getinfo_t)(void *, unsigned short, void *, short, short *);
        fn_alloc_t pAlloc = (fn_alloc_t)GetProcAddress(odbc, "SQLAllocHandle");
        fn_free_t pFree = (fn_free_t)GetProcAddress(odbc, "SQLFreeHandle");
        fn_setenv_t pSetEnv = (fn_setenv_t)GetProcAddress(odbc, "SQLSetEnvAttr");
        fn_getenv_t pGetEnv = (fn_getenv_t)GetProcAddress(odbc, "SQLGetEnvAttr");
        fn_setconn_t pSetConn = (fn_setconn_t)GetProcAddress(odbc, "SQLSetConnectAttrW");
        fn_getconn_t pGetConn = (fn_getconn_t)GetProcAddress(odbc, "SQLGetConnectAttrW");
        fn_diagrec_t pDiagRec = (fn_diagrec_t)GetProcAddress(odbc, "SQLGetDiagRecW");
        fn_diagfld_t pDiagFld = (fn_diagfld_t)GetProcAddress(odbc, "SQLGetDiagFieldW");
        fn_getinfo_t pGetInfo = (fn_getinfo_t)GetProcAddress(odbc, "SQLGetInfoW");
        if (pAlloc && pFree && pSetEnv && pGetEnv && pSetConn && pGetConn && pDiagRec && pDiagFld && pGetInfo) {
            CHECK(pAlloc(1 /* ENV */, NULL, (void **)noaccess) == -1 /* SQL_ERROR */, "SQLAllocHandle(ENV, bad out)");
            void *henv = NULL;
            CHECK(pAlloc(1, NULL, &henv) == 0 && henv != NULL, "SQLAllocHandle(ENV) works after bad out");
            CHECK(pSetEnv(henv, 200 /* ODBC_VERSION */, (void *)(uintptr_t)3, 0) == 0, "SQLSetEnvAttr");
            CHECK(pGetEnv(henv, 200, noaccess, 0, NULL) == -1, "SQLGetEnvAttr(bad out)");
            unsigned int ver = 0;
            CHECK(pGetEnv(henv, 200, &ver, 0, NULL) == 0 && ver == 3, "SQLGetEnvAttr works after bad out");

            void *hdbc = NULL;
            CHECK(pAlloc(2 /* DBC */, henv, (void **)noaccess) == -1, "SQLAllocHandle(DBC, bad out)");
            CHECK(pAlloc(2, henv, &hdbc) == 0 && hdbc != NULL, "SQLAllocHandle(DBC) works after bad out");
            CHECK(pSetConn(hdbc, 105 /* TRACEFILE */, noaccess, -3 /* SQL_NTS */) == -1, "SQLSetConnectAttrW(bad str)");
            CHECK(pGetConn(hdbc, 105, noaccess, 64, NULL) == -1, "SQLGetConnectAttrW(bad out)");
            CHECK(pDiagRec(2, hdbc, 1, (WCHAR *)noaccess, NULL, NULL, 0, NULL) == -1, "SQLGetDiagRecW(bad out)");
            CHECK(pDiagFld(2, hdbc, 0, 2 /* NUMBER */, noaccess, 0, NULL) == -1, "SQLGetDiagFieldW(bad out)");
            CHECK(pGetInfo(hdbc, 10 /* SQL_ODBC_VER */, noaccess, 32, NULL) == -1, "SQLGetInfoW(bad out)");
            WCHAR ver_buf[32] = {0};
            short ver_len = 0;
            CHECK(pGetInfo(hdbc, 10, ver_buf, sizeof(ver_buf), &ver_len) == 0 && ver_len > 0, "SQLGetInfoW works after bad out");
            CHECK(pFree(2, hdbc) == 0, "SQLFreeHandle(DBC)");
            CHECK(pFree(1, henv) == 0, "SQLFreeHandle(ENV)");
        }
        FreeLibrary(odbc);
    }

    /* msports (snmp_net_ext.cpp) */
    HMODULE msp = LoadLibraryA("msports.dll");
    CHECK(msp != NULL, "LoadLibrary(msports)");
    if (msp) {
        typedef LONG (WINAPI *fn_open_t)(HANDLE *);
        typedef LONG (WINAPI *fn_close_t)(HANDLE);
        typedef LONG (WINAPI *fn_usage_t)(HANDLE, BYTE *, DWORD, ULONG, DWORD *);
        fn_open_t pOpen = (fn_open_t)GetProcAddress(msp, "ComDBOpen");
        fn_close_t pClose = (fn_close_t)GetProcAddress(msp, "ComDBClose");
        fn_usage_t pUsage = (fn_usage_t)GetProcAddress(msp, "ComDBGetCurrentPortUsage");
        if (pOpen && pClose && pUsage) {
            HANDLE hdb = NULL;
            CHECK(pOpen(&hdb) == ERROR_SUCCESS && hdb != NULL, "ComDBOpen");
            DWORD maxp = 0;
            CHECK(pUsage(hdb, (BYTE *)noaccess, 32, 0 /* CDB_REPORT_BITS */, &maxp) == (LONG)ERROR_INVALID_PARAMETER, "ComDBGetCurrentPortUsage(bad buf)");
            BYTE bits[32] = {0};
            CHECK(pUsage(hdb, bits, sizeof(bits), 0, &maxp) == ERROR_SUCCESS && maxp > 0, "ComDBGetCurrentPortUsage works after bad buf");
            CHECK(pClose(hdb) == ERROR_SUCCESS, "ComDBClose");
        }
        FreeLibrary(msp);
    }

    /* mscms */
    HMODULE cms = LoadLibraryA("mscms.dll");
    CHECK(cms != NULL, "LoadLibrary(mscms)");
    if (cms) {
        typedef BOOL (WINAPI *fn_pu_t)(LPCWSTR, DWORD, BOOL *);
        typedef BOOL (WINAPI *fn_ri_t)(DWORD, DWORD *);
        typedef BOOL (WINAPI *fn_cm_t)(BOOL *);
        fn_pu_t pPU = (fn_pu_t)GetProcAddress(cms, "WcsGetUsePerUserProfiles");
        fn_ri_t pRI = (fn_ri_t)GetProcAddress(cms, "WcsGetDefaultRenderingIntent");
        fn_cm_t pCM = (fn_cm_t)GetProcAddress(cms, "WcsGetCalibrationManagementState");
        if (pPU && pRI && pCM) {
            CHECK(!pPU(L"DISPLAY1", 0x6D6E7472u, (BOOL *)noaccess) && GetLastError() == ERROR_INVALID_PARAMETER, "WcsGetUsePerUserProfiles(bad out)");
            CHECK(!pRI(0, (DWORD *)noaccess) && GetLastError() == ERROR_INVALID_PARAMETER, "WcsGetDefaultRenderingIntent(bad out)");
            CHECK(!pCM((BOOL *)noaccess) && GetLastError() == ERROR_INVALID_PARAMETER, "WcsGetCalibrationManagementState(bad out)");
            DWORD intent = 99;
            BOOL cal = 99;
            CHECK(pRI(0, &intent) == TRUE, "WcsGetDefaultRenderingIntent works after bad out");
            CHECK(pCM(&cal) == TRUE, "WcsGetCalibrationManagementState works after bad out");
        }
        FreeLibrary(cms);
    }

    /* rasapi32 */
    HMODULE ras = LoadLibraryA("rasapi32.dll");
    CHECK(ras != NULL, "LoadLibrary(rasapi32)");
    if (ras) {
        typedef DWORD (WINAPI *fn_ras_t)(const WCHAR *, const WCHAR *, HANDLE *);
        fn_ras_t pRas = (fn_ras_t)GetProcAddress(ras, "RasGetEntryHrasconnW");
        if (pRas) {
            HANDLE rh = (HANDLE)(uintptr_t)0x1234u;
            CHECK(pRas(NULL, (const WCHAR *)noaccess, &rh) == ERROR_INVALID_PARAMETER, "RasGetEntryHrasconnW(bad entry)");
            CHECK(pRas(NULL, L"TestEntry", (HANDLE *)noaccess) == ERROR_INVALID_PARAMETER, "RasGetEntryHrasconnW(bad out)");
            CHECK(pRas(NULL, L"TestEntry", &rh) == 0 && rh == NULL, "RasGetEntryHrasconnW works after bad ptrs");
        }
        FreeLibrary(ras);
    }

    /* tapi32 */
    HMODULE tapi = LoadLibraryA("tapi32.dll");
    CHECK(tapi != NULL, "LoadLibrary(tapi32)");
    if (tapi) {
        typedef LONG (WINAPI *fn_init_t)(const WCHAR *, DWORD *, void *, void *);
        typedef LONG (WINAPI *fn_shut_t)(DWORD);
        fn_init_t pInit = (fn_init_t)GetProcAddress(tapi, "MMCInitialize");
        fn_shut_t pShut = (fn_shut_t)GetProcAddress(tapi, "MMCShutdown");
        if (pInit && pShut) {
            CHECK(pInit(NULL, (DWORD *)noaccess, NULL, NULL) != 0, "MMCInitialize(bad out)");
            DWORD hmmc = 0;
            CHECK(pInit(NULL, &hmmc, NULL, NULL) == 0 && hmmc != 0, "MMCInitialize works after bad out");
            CHECK(pShut(hmmc) == 0, "MMCShutdown");
        }
        FreeLibrary(tapi);
    }
}

/* ---- Part 3: P1 Guest callbacks wrapped in tt::AppCall ---- */
static int g_bt_cb_calls = 0;
static USHORT g_bt_last_attr = 0;
static BOOL WINAPI bt_sdp_cb(ULONG uAttribId, BYTE *pValueStream, ULONG cbStreamSize, void *pvParam)
{
    (void)pValueStream; (void)cbStreamSize;
    int *tag = (int *)pvParam;
    if (tag && *tag == 0x5150) {
        /* Exercise re-entering Win32 runtime from inside AppCall callback */
        if (GetCurrentThreadId() != 0) {
            g_bt_cb_calls++;
            g_bt_last_attr = (USHORT)uAttribId;
        }
    }
    return TRUE;
}

static int g_pwr_cb_calls = 0;
static BOOLEAN WINAPI pwr_enum_cb(UINT idx, DWORD name_sz, WCHAR *name, DWORD desc_sz, WCHAR *desc, void *pol, LPARAM lp)
{
    (void)idx; (void)name_sz; (void)name; (void)desc_sz; (void)desc; (void)pol;
    if (lp == 0x1234 && GetCurrentThreadId() != 0) g_pwr_cb_calls++;
    return TRUE;
}

static int g_rm_cb_calls = 0;
static UINT g_rm_last_pct = 999;
static void __cdecl rm_status_cb(UINT pct)
{
    if (GetCurrentThreadId() != 0) {
        g_rm_cb_calls++;
        g_rm_last_pct = pct;
    }
}

static int g_mapi_alloc_calls = 0;
static int g_mapi_free_calls = 0;
static LONG WINAPI guest_mapi_alloc(ULONG cb, void **out)
{
    g_mapi_alloc_calls++;
    *out = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cb ? cb : 8);
    return *out ? 0 : (LONG)0x8007000Eu;
}
static LONG WINAPI guest_mapi_alloc_more(ULONG cb, void *obj, void **out)
{
    (void)obj;
    g_mapi_alloc_calls++;
    *out = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cb ? cb : 8);
    return *out ? 0 : (LONG)0x8007000Eu;
}
static ULONG WINAPI guest_mapi_free(void *p)
{
    g_mapi_free_calls++;
    if (p) HeapFree(GetProcessHeap(), 0, p);
    return 0;
}

static void test_appcall_callbacks(void)
{
    /* BluetoothSdpEnumAttributes */
    HMODULE bt = LoadLibraryA("bluetoothapis.dll");
    CHECK(bt != NULL, "LoadLibrary(bluetoothapis)");
    if (bt) {
        typedef BOOL (WINAPI *fn_enum_t)(const BYTE *, ULONG, BOOL (WINAPI *)(ULONG, BYTE *, ULONG, void *), void *);
        fn_enum_t pEnum = (fn_enum_t)GetProcAddress(bt, "BluetoothSdpEnumAttributes");
        CHECK(pEnum != NULL, "BluetoothSdpEnumAttributes resolved");
        if (pEnum) {
            /* SDP sequence (0x35, len 6): uint16 attr 0x0001 (0x09 0x00 0x01), uint16 val 0x1234 (0x09 0x12 0x34) */
            static const BYTE sdp[] = { 0x35, 0x06, 0x09, 0x00, 0x01, 0x09, 0x12, 0x34 };
            int tag = 0x5150;
            g_bt_cb_calls = 0; g_bt_last_attr = 0;
            CHECK(pEnum(sdp, sizeof(sdp), bt_sdp_cb, &tag) == TRUE, "BluetoothSdpEnumAttributes succeeded");
            CHECK(g_bt_cb_calls == 1 && g_bt_last_attr == 0x0001u, "BluetoothSdpEnumAttributes invoked guest cb");
        }
        FreeLibrary(bt);
    }

    /* powrprof EnumPwrSchemes */
    HMODULE pwr = LoadLibraryA("powrprof.dll");
    CHECK(pwr != NULL, "LoadLibrary(powrprof)");
    if (pwr) {
        typedef BOOLEAN (WINAPI *fn_enum_t)(BOOLEAN (WINAPI *)(UINT, DWORD, WCHAR *, DWORD, WCHAR *, void *, LPARAM), LPARAM);
        fn_enum_t pEnum = (fn_enum_t)GetProcAddress(pwr, "EnumPwrSchemes");
        CHECK(pEnum != NULL, "EnumPwrSchemes resolved");
        if (pEnum) {
            g_pwr_cb_calls = 0;
            CHECK(pEnum(pwr_enum_cb, 0x1234) == TRUE, "EnumPwrSchemes succeeded");
            CHECK(g_pwr_cb_calls >= 1, "EnumPwrSchemes invoked guest cb");
        }
        FreeLibrary(pwr);
    }

    /* rstrtmgr RmShutdown / RmRestart */
    HMODULE rm = LoadLibraryA("rstrtmgr.dll");
    CHECK(rm != NULL, "LoadLibrary(rstrtmgr)");
    if (rm) {
        typedef DWORD (WINAPI *fn_start_t)(DWORD *, DWORD, WCHAR *);
        typedef DWORD (WINAPI *fn_shut_t)(DWORD, ULONG, void (__cdecl *)(UINT));
        typedef DWORD (WINAPI *fn_rest_t)(DWORD, DWORD, void (__cdecl *)(UINT));
        typedef DWORD (WINAPI *fn_end_t)(DWORD);
        fn_start_t pStart = (fn_start_t)GetProcAddress(rm, "RmStartSession");
        fn_shut_t pShut = (fn_shut_t)GetProcAddress(rm, "RmShutdown");
        fn_rest_t pRest = (fn_rest_t)GetProcAddress(rm, "RmRestart");
        fn_end_t pEnd = (fn_end_t)GetProcAddress(rm, "RmEndSession");
        if (pStart && pShut && pRest && pEnd) {
            DWORD sess = 0;
            WCHAR key[64] = {0};
            CHECK(pStart(&sess, 0, key) == 0, "RmStartSession");
            g_rm_cb_calls = 0; g_rm_last_pct = 999;
            CHECK(pShut(sess, 0, rm_status_cb) == 0, "RmShutdown");
            CHECK(g_rm_cb_calls >= 2 && g_rm_last_pct == 100, "RmShutdown invoked guest cb");
            g_rm_cb_calls = 0; g_rm_last_pct = 999;
            CHECK(pRest(sess, 0, rm_status_cb) == 0, "RmRestart");
            CHECK(g_rm_cb_calls >= 2 && g_rm_last_pct == 100, "RmRestart invoked guest cb");
            CHECK(pEnd(sess) == 0, "RmEndSession");
        }
        FreeLibrary(rm);
    }

    /* mapi32 ScDupPropset with custom guest allocator */
    HMODULE mapi = LoadLibraryA("mapi32.dll");
    CHECK(mapi != NULL, "LoadLibrary(mapi32)");
    if (mapi) {
        typedef struct { ULONG ulPropTag; ULONG dwAlignPad; union { LONG l; void *pv; } Value; } SPropValue_;
        typedef LONG (WINAPI *fn_dup_t)(INT, SPropValue_ *, LONG (WINAPI *)(ULONG, void **), SPropValue_ **);
        typedef LONG (WINAPI *fn_create_t)(const void *, LONG (WINAPI *)(ULONG, void **),
                                           LONG (WINAPI *)(ULONG, void *, void **),
                                           ULONG (WINAPI *)(void *), void *, void **);
        fn_dup_t pDup = (fn_dup_t)GetProcAddress(mapi, "ScDupPropset@16");
        fn_create_t pCreate = (fn_create_t)GetProcAddress(mapi, "CreateIProp@24");
        CHECK(pDup != NULL && pCreate != NULL, "mapi32 ScDupPropset/CreateIProp resolved");
        if (pDup) {
            SPropValue_ src = { 0x00010003u /* PT_LONG */, 0, { 42 } };
            SPropValue_ *dst = NULL;
            g_mapi_alloc_calls = 0;
            CHECK(pDup(1, &src, guest_mapi_alloc, &dst) == 0 && dst != NULL && dst->Value.l == 42, "ScDupPropset with guest alloc");
            CHECK(g_mapi_alloc_calls >= 1, "ScDupPropset invoked guest alloc cb");
            if (dst) HeapFree(GetProcessHeap(), 0, dst);
        }
        if (pCreate) {
            void *iprop = NULL;
            CHECK(pCreate(NULL, guest_mapi_alloc, guest_mapi_alloc_more, guest_mapi_free, NULL, &iprop) == 0 && iprop != NULL, "CreateIProp with guest allocators");
            if (iprop) {
                /* Call IPropData::GetPropList (vtable slot 6) -> invokes guest_mapi_alloc, then Release (slot 2) */
                typedef ULONG (WINAPI *fn_rel_t)(void *);
                typedef HRESULT (WINAPI *fn_gpl_t)(void *, ULONG, void **);
                void **vt = *(void ***)iprop;
                void *tags = NULL;
                g_mapi_alloc_calls = 0;
                CHECK(((fn_gpl_t)vt[6])(iprop, 0, &tags) == 0 && tags != NULL, "IPropData::GetPropList with guest alloc");
                CHECK(g_mapi_alloc_calls >= 1, "IPropData::GetPropList invoked guest alloc cb");
                if (tags) guest_mapi_free(tags);
                ((fn_rel_t)vt[2])(iprop);
            }
        }
        FreeLibrary(mapi);
    }
}

int main(void)
{
    void *noaccess = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(noaccess != NULL, "VirtualAlloc(PAGE_NOACCESS)");
    if (noaccess) {
        test_nt_out_sentinel(noaccess);
        test_lock_held_probes(noaccess);
        VirtualFree(noaccess, 0, MEM_RELEASE);
    }
    test_appcall_callbacks();

    if (g_fails) {
        printf("WAVE_1232 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_1232 OK\n");
    return 0;
}
