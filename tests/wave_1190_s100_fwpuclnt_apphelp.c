/* Wave 1190: Sweep100 Domain 1 (fwpuclnt.dll) & Domain 2 (apphelp.dll) Win11 26100 parity */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL line %d: " #cond " -- ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
    } \
} while (0)

static jmp_buf g_jmp;
static volatile int g_armed = 0;
static volatile DWORD g_exc = 0;

static LONG CALLBACK w1190_veh(EXCEPTION_POINTERS *ep)
{
    if (g_armed) {
        g_exc = ep->ExceptionRecord->ExceptionCode;
        g_armed = 0;
        longjmp(g_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define EXPECT_AV(label, call_expr) do { \
    g_exc = 0; \
    if (setjmp(g_jmp) == 0) { \
        g_armed = 1; \
        (void)(call_expr); \
        g_armed = 0; \
    } \
    CHECK(g_exc == 0xC0000005u, "%s: got exc=0x%08lx (want 0xC0000005)", (label), (unsigned long)g_exc); \
} while (0)

/* ---- Domain 1: fwpuclnt.dll ---- */
typedef struct {
    UINT32 type;
    union { UINT32 uint32; void *ptr; };
} T_FWP_VALUE0;

typedef struct {
    GUID providerKey;
    WCHAR *name;
    WCHAR *description;
    UINT32 flags;
    UINT32 pd_size;
    BYTE *pd_data;
    WCHAR *serviceName;
} T_FWPM_PROVIDER0;

static void test_fwpuclnt(void)
{
    HMODULE m = LoadLibraryA("fwpuclnt.dll");
    CHECK(m != NULL, "LoadLibraryA(fwpuclnt.dll)");
    if (!m) return;

    DWORD (WINAPI *pOpen)(const WCHAR *, UINT32, void *, const void *, HANDLE *) = (void *)GetProcAddress(m, "FwpmEngineOpen0");
    DWORD (WINAPI *pClose)(HANDLE) = (void *)GetProcAddress(m, "FwpmEngineClose0");
    void  (WINAPI *pFree)(void **) = (void *)GetProcAddress(m, "FwpmFreeMemory0");
    DWORD (WINAPI *pTxnBegin)(HANDLE, UINT32) = (void *)GetProcAddress(m, "FwpmTransactionBegin0");
    DWORD (WINAPI *pTxnCommit)(HANDLE) = (void *)GetProcAddress(m, "FwpmTransactionCommit0");
    DWORD (WINAPI *pTxnAbort)(HANDLE) = (void *)GetProcAddress(m, "FwpmTransactionAbort0");
    DWORD (WINAPI *pGetOpt)(HANDLE, UINT32, T_FWP_VALUE0 **) = (void *)GetProcAddress(m, "FwpmEngineGetOption0");
    DWORD (WINAPI *pSetOpt)(HANDLE, UINT32, const T_FWP_VALUE0 *) = (void *)GetProcAddress(m, "FwpmEngineSetOption0");
    DWORD (WINAPI *pProvDel)(HANDLE, const GUID *) = (void *)GetProcAddress(m, "FwpmProviderDeleteByKey0");
    DWORD (WINAPI *pProvCreateEnum)(HANDLE, const void *, HANDLE *) = (void *)GetProcAddress(m, "FwpmProviderCreateEnumHandle0");
    DWORD (WINAPI *pProvEnum)(HANDLE, HANDLE, UINT32, T_FWPM_PROVIDER0 ***, UINT32 *) = (void *)GetProcAddress(m, "FwpmProviderEnum0");
    DWORD (WINAPI *pProvDestroyEnum)(HANDLE, HANDLE) = (void *)GetProcAddress(m, "FwpmProviderDestroyEnumHandle0");
    DWORD (WINAPI *pFiltDelId)(HANDLE, UINT64) = (void *)GetProcAddress(m, "FwpmFilterDeleteById0");
    DWORD (WINAPI *pLayGetKey)(HANDLE, const GUID *, void **) = (void *)GetProcAddress(m, "FwpmLayerGetByKey0");
    DWORD (WINAPI *pConnCreateEnum)(HANDLE, const void *, HANDLE *) = (void *)GetProcAddress(m, "FwpmConnectionCreateEnumHandle0");
    DWORD (WINAPI *pConnEnum)(HANDLE, HANDLE, UINT32, void ***, UINT32 *) = (void *)GetProcAddress(m, "FwpmConnectionEnum0");
    DWORD (WINAPI *pConnDestroyEnum)(HANDLE, HANDLE) = (void *)GetProcAddress(m, "FwpmConnectionDestroyEnumHandle0");

    CHECK(pOpen && pClose && pFree && pTxnBegin && pTxnCommit && pTxnAbort && pGetOpt && pSetOpt &&
          pProvDel && pProvCreateEnum && pProvEnum && pProvDestroyEnum && pFiltDelId && pLayGetKey &&
          pConnCreateEnum && pConnEnum && pConnDestroyEnum, "resolve fwpuclnt exports");
    if (!pOpen || !pClose || !pFree || !pTxnBegin || !pTxnCommit || !pTxnAbort || !pGetOpt || !pSetOpt ||
        !pProvDel || !pProvCreateEnum || !pProvEnum || !pProvDestroyEnum || !pFiltDelId || !pLayGetKey ||
        !pConnCreateEnum || !pConnEnum || !pConnDestroyEnum)
        return;

    static const GUID kMissing = { 0x7a102030, 0x4050, 0x4670, { 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xff, 0xff } };
    HANDLE bad_eng = (HANDLE)(ULONG_PTR)0x123456;
    HANDLE eh = NULL;
    void *obj = NULL;
    T_FWP_VALUE0 *val = NULL;

    /* 1. FwpmEngineClose0(NULL) == ERROR_SUCCESS; bad non-NULL handle == FWP_E_INVALID_PARAMETER */
    CHECK(pClose(NULL) == 0u, "FwpmEngineClose0(NULL) == 0");
    CHECK(pClose(bad_eng) == 0x80320035u, "FwpmEngineClose0(bad) == FWP_E_INVALID_PARAMETER");

    /* 2. NULL engineHandle -> FWP_E_NULL_POINTER (0x8032001C); bad non-NULL -> FWP_E_INVALID_PARAMETER (0x80320035) */
    CHECK(pTxnBegin(NULL, 0) == 0x8032001Cu, "TransactionBegin(NULL)");
    CHECK(pTxnCommit(NULL) == 0x8032001Cu, "TransactionCommit(NULL)");
    CHECK(pTxnAbort(NULL) == 0x8032001Cu, "TransactionAbort(NULL)");
    CHECK(pProvDel(NULL, &kMissing) == 0x8032001Cu, "ProviderDeleteByKey(NULL)");
    CHECK(pFiltDelId(NULL, 0) == 0x8032001Cu, "FilterDeleteById(NULL)");
    CHECK(pProvCreateEnum(NULL, NULL, &eh) == 0x8032001Cu, "ProviderCreateEnum(NULL)");
    CHECK(pLayGetKey(NULL, &kMissing, &obj) == 0x8032001Cu, "LayerGetByKey(NULL)");
    CHECK(pGetOpt(NULL, 0, &val) == 0x8032001Cu, "EngineGetOption(NULL)");
    CHECK(pConnCreateEnum(NULL, NULL, &eh) == 0x8032001Cu, "ConnectionCreateEnum(NULL)");
    CHECK(pConnDestroyEnum(NULL, (HANDLE)(ULONG_PTR)1) == 0x8032001Cu, "ConnectionDestroyEnum(NULL)");

    CHECK(pTxnAbort(bad_eng) == 0x80320035u, "TransactionAbort(bad)");
    CHECK(pProvDel(bad_eng, &kMissing) == 0x80320035u, "ProviderDeleteByKey(bad)");
    CHECK(pFiltDelId(bad_eng, 0) == 0x80320035u, "FilterDeleteById(bad)");
    CHECK(pConnCreateEnum(bad_eng, NULL, &eh) == 0x80320035u, "ConnectionCreateEnum(bad)");

    HANDLE eng = NULL;
    CHECK(pOpen(NULL, 10 /* RPC_C_AUTHN_WINNT */, NULL, NULL, &eng) == 0 && eng != NULL, "FwpmEngineOpen0");
    if (!eng) return;

    /* 3. Built-in WFP providers exist on a fresh engine & cannot be deleted (FWP_E_BUILTIN_OBJECT) */
    eh = NULL;
    CHECK(pProvCreateEnum(eng, NULL, &eh) == 0 && eh != NULL, "ProviderCreateEnumHandle0");
    if (eh) {
        T_FWPM_PROVIDER0 **ents = NULL;
        UINT32 got = 0;
        CHECK(pProvEnum(eng, eh, 8, &ents, &got) == 0 && got >= 1 && ents != NULL,
              "ProviderEnum0 built-in count=%lu", (unsigned long)got);
        if (ents && got >= 1) {
            GUID builtin_key = ents[0]->providerKey;
            CHECK(pProvDel(eng, &builtin_key) == 0x80320017u, "delete built-in provider -> FWP_E_BUILTIN_OBJECT");
        }
        if (ents) pFree((void **)&ents);
        CHECK(pProvDestroyEnum(eng, eh) == 0, "ProviderDestroyEnumHandle0");
    }

    /* 4. FwpmConnectionCreateEnumHandle0 fails with FWP_E_CONNECTIONS_DISABLED (0x80320041) when monitoring is off,
     *    and succeeds once FWPM_ENGINE_MONITOR_IPSEC_CONNECTIONS (option 3) is enabled */
    eh = NULL;
    DWORD r_conn = pConnCreateEnum(eng, NULL, &eh);
    CHECK(r_conn == 0x80320041u && eh == NULL, "ConnectionCreateEnum default off r=0x%08lx", (unsigned long)r_conn);

    T_FWP_VALUE0 on_val;
    memset(&on_val, 0, sizeof on_val);
    on_val.type = 3u /* FWP_UINT32 */;
    on_val.uint32 = 1u;
    CHECK(pSetOpt(eng, 3u /* FWPM_ENGINE_MONITOR_IPSEC_CONNECTIONS */, &on_val) == 0, "enable MONITOR_IPSEC_CONNECTIONS");
    eh = NULL;
    CHECK(pConnCreateEnum(eng, NULL, &eh) == 0 && eh != NULL, "ConnectionCreateEnum when monitoring enabled");
    if (eh) {
        void **ents = NULL;
        UINT32 got = 99;
        CHECK(pConnEnum(eng, eh, 4, &ents, &got) == 0 && got == 0 && ents == NULL, "ConnectionEnum0 empty");
        CHECK(pConnDestroyEnum(eng, eh) == 0, "ConnectionDestroyEnumHandle0");
    }

    CHECK(pClose(eng) == 0, "FwpmEngineClose0(eng)");
}

/* ---- Domain 2: apphelp.dll ---- */
typedef struct {
    DWORD     dwFlags;
    DWORD     dwMajor;
    DWORD     dwMinor;
    LPWSTR    pszDescription;
    GUID      guidDB;
    DWORD     dwRuntimePlatform;
    DWORD     dwOSPlatform;
    ULONGLONG qwTimeStamp;
} T_DB_INFORMATION;

static void test_apphelp(void)
{
    HMODULE m = LoadLibraryA("apphelp.dll");
    CHECK(m != NULL, "LoadLibraryA(apphelp.dll)");
    if (!m) return;

    void   *(WINAPI *pCreateDb)(LPCWSTR, DWORD) = (void *)GetProcAddress(m, "SdbCreateDatabase");
    void    (WINAPI *pCloseWrite)(void *) = (void *)GetProcAddress(m, "SdbCloseDatabaseWrite");
    void   *(WINAPI *pOpenDb)(LPCWSTR, DWORD) = (void *)GetProcAddress(m, "SdbOpenDatabase");
    void    (WINAPI *pCloseDb)(void *) = (void *)GetProcAddress(m, "SdbCloseDatabase");
    DWORD   (WINAPI *pBeginList)(void *, WORD) = (void *)GetProcAddress(m, "SdbBeginWriteListTag");
    BOOL    (WINAPI *pEndList)(void *, DWORD) = (void *)GetProcAddress(m, "SdbEndWriteListTag");
    BOOL    (WINAPI *pWriteStr)(void *, WORD, LPCWSTR) = (void *)GetProcAddress(m, "SdbWriteStringTag");
    BOOL    (WINAPI *pGetVer)(LPCWSTR, DWORD *, DWORD *) = (void *)GetProcAddress(m, "SdbGetDatabaseVersion");
    BOOL    (WINAPI *pGetInfo)(void *, T_DB_INFORMATION *) = (void *)GetProcAddress(m, "SdbGetDatabaseInformation");
    void    (WINAPI *pFreeInfo)(T_DB_INFORMATION *) = (void *)GetProcAddress(m, "SdbFreeDatabaseInformation");
    LPCWSTR (WINAPI *pTagToStr)(WORD) = (void *)GetProcAddress(m, "SdbTagToString");
    void   *(WINAPI *pInitDb)(DWORD, LPCWSTR) = (void *)GetProcAddress(m, "SdbInitDatabase");
    void    (WINAPI *pRelDb)(void *) = (void *)GetProcAddress(m, "SdbReleaseDatabase");
    BOOL    (WINAPI *pCheckShell)(const GUID *, BOOL, ULONGLONG *) = (void *)GetProcAddress(m, "ApphelpCheckShellObject");

    CHECK(pCreateDb && pCloseWrite && pOpenDb && pCloseDb && pBeginList && pEndList && pWriteStr &&
          pGetVer && pGetInfo && pFreeInfo && pTagToStr && pInitDb && pRelDb && pCheckShell,
          "resolve apphelp exports");
    if (!pCreateDb || !pCloseWrite || !pOpenDb || !pCloseDb || !pBeginList || !pEndList || !pWriteStr ||
        !pGetVer || !pGetInfo || !pFreeInfo || !pTagToStr || !pInitDb || !pRelDb || !pCheckShell)
        return;

    /* 1. SdbTagToString: Win11 26100 renamed 0x4023 to GUEST_TARGET_PLATFORM */
    CHECK(wcscmp(pTagToStr(0x4023u), L"GUEST_TARGET_PLATFORM") == 0, "SdbTagToString(0x4023)");
    CHECK(wcscmp(pTagToStr(0x7001u), L"DATABASE") == 0, "SdbTagToString(0x7001)");
    CHECK(wcscmp(pTagToStr(0x6001u), L"NAME") == 0, "SdbTagToString(0x6001)");
    CHECK(wcscmp(pTagToStr(0x7007u), L"EXE") == 0, "SdbTagToString(0x7007)");
    CHECK(wcscmp(pTagToStr(0xFFFFu), L"InvalidTag") == 0, "SdbTagToString(0xFFFF)");

    /* 2. SdbInitDatabase: non-main DB type bits (0x000F0000 without 0xF0000000) fail with NULL path */
    CHECK(pInitDb(0x00020000u, NULL) == NULL, "SdbInitDatabase(0x00020000, NULL) == NULL");
    CHECK(pInitDb(0x00010000u, NULL) == NULL, "SdbInitDatabase(0x00010000, NULL) == NULL");
    CHECK(pInitDb(0x00030000u, NULL) == NULL, "SdbInitDatabase(0x00030000, NULL) == NULL");
    void *h_nodb = pInitDb(0x00020000u | 0x4u /* HID_NO_DATABASE */, NULL);
    CHECK(h_nodb != NULL, "SdbInitDatabase(0x00020004, NULL) succeeds");
    if (h_nodb) pRelDb(h_nodb);
    void *h_main = pInitDb(0x80030000u /* SDB_DATABASE_MAIN_SHIM */, NULL);
    CHECK(h_main != NULL, "SdbInitDatabase(SDB_DATABASE_MAIN_SHIM, NULL) succeeds");
    if (h_main) pRelDb(h_main);

    /* 3. SdbCreateDatabase creates v3.0 SDB (both in-memory and on-disk) */
    void *mem_pdb = pCreateDb(NULL, 0);
    CHECK(mem_pdb != NULL, "SdbCreateDatabase(NULL, 0)");
    if (mem_pdb) {
        T_DB_INFORMATION info;
        memset(&info, 0, sizeof info);
        CHECK(pGetInfo(mem_pdb, &info) && info.dwMajor == 3u && info.dwMinor == 0u,
              "in-memory SDB version %lu.%lu (want 3.0)", (unsigned long)info.dwMajor, (unsigned long)info.dwMinor);
        pFreeInfo(&info);
        pCloseDb(mem_pdb);
    }

    WCHAR tmp_dir[MAX_PATH], sdb_path[MAX_PATH];
    DWORD dn = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(dn > 0 && dn < MAX_PATH - 40, "GetTempPathW");
    swprintf(sdb_path, MAX_PATH, L"%lsw1190_%lu.sdb", tmp_dir, (unsigned long)GetCurrentProcessId());
    void *wdb = pCreateDb(sdb_path, 0);
    CHECK(wdb != NULL, "SdbCreateDatabase(disk)");
    if (wdb) {
        DWORD ti = pBeginList(wdb, 0x7001u);
        pWriteStr(wdb, 0x6001u, L"W1190DB");
        pEndList(wdb, ti);
        pCloseWrite(wdb);
    }
    DWORD maj = 0, min = 0;
    CHECK(pGetVer(sdb_path, &maj, &min) && maj == 3u && min == 0u,
          "SdbGetDatabaseVersion=%lu.%lu (want 3.0)", (unsigned long)maj, (unsigned long)min);

    /* 4. SdbGetDatabaseInformation NULL dereference raises 0xC0000005; SdbFreeDatabaseInformation(NULL) is safe */
    void *rdb = pOpenDb(sdb_path, 0);
    CHECK(rdb != NULL, "SdbOpenDatabase");
    EXPECT_AV("SdbGetDatabaseInformation(NULL, NULL)", pGetInfo(NULL, NULL));
    if (rdb) {
        T_DB_INFORMATION info;
        memset(&info, 0, sizeof info);
        EXPECT_AV("SdbGetDatabaseInformation(rdb, NULL)", pGetInfo(rdb, NULL));
        EXPECT_AV("SdbGetDatabaseInformation(NULL, &info)", pGetInfo(NULL, &info));
        CHECK(pGetInfo(rdb, &info) && info.dwMajor == 3u && info.dwMinor == 0u, "SdbGetDatabaseInformation valid");
        pFreeInfo(&info);
        pFreeInfo(NULL);
        pCloseDb(rdb);
    }
    DeleteFileW(sdb_path);

    /* 5. ApphelpCheckShellObject(NULL, ...) raises 0xC0000005; valid GUID returns TRUE */
    static const GUID kTestGuid = { 0x51a2b3c4, 0xd5e6, 0x4789, { 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89 } };
    ULONGLONG flg = 0xdeadbeefULL;
    EXPECT_AV("ApphelpCheckShellObject(NULL)", pCheckShell(NULL, FALSE, &flg));
    CHECK(pCheckShell(&kTestGuid, FALSE, &flg) == TRUE && flg == 0, "ApphelpCheckShellObject(valid, &flg)");
    CHECK(pCheckShell(&kTestGuid, FALSE, NULL) == TRUE, "ApphelpCheckShellObject(valid, NULL)");
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, w1190_veh);
    test_fwpuclnt();
    test_apphelp();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fail) {
        fprintf(stderr, "WAVE_1190 FAIL (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("WAVE_1190 OK (%d passed)\n", g_pass);
    return 0;
}
