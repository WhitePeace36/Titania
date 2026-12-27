/*
 * Wave 1215: P3 no-builtin DLL batch 1 (270 exports across 5 isolated system DLLs):
 *   wdscore.dll (95), regapi.dll (69), feclient.dll (50), drmclien.dll (28), odbcbcp.dll (28).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

static void *must_proc(HMODULE m, const char *dll, const char *name)
{
    FARPROC p = GetProcAddress(m, name);
    CHECK(p != NULL, "%s!%s missing", dll, name);
    return (void *)(uintptr_t)p;
}

typedef struct {
    DWORD dwType;
    DWORD cbSize;
    union {
        DWORD dwVal;
        ULONGLONG ullVal;
        void *pvData;
    };
} WDS_DATA_TEST;

static int g_wds_cb_hits = 0;
static DWORD g_wds_cb_last_u32 = 0;
static DWORD WINAPI wds_test_sub_cb(DWORD grp, void *pData, void *pvCtx)
{
    (void)grp;
    WDS_DATA_TEST *d = (WDS_DATA_TEST *)pData;
    g_wds_cb_hits++;
    if (d && d->dwType == 4) g_wds_cb_last_u32 = d->dwVal;
    if (pvCtx) *(int *)pvCtx += 1;
    return 0x1234u;
}

static int g_wds_iter_hits = 0;
static BOOL WINAPI wds_test_iter_cb(const WCHAR *ev, void *pData, void *pvCtx)
{
    (void)ev; (void)pData; (void)pvCtx;
    g_wds_iter_hits++;
    return TRUE;
}

static void *call_msg_va(void *(WINAPI *fn)(DWORD, const char *, va_list), DWORD sev, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    void *r = fn(sev, fmt, ap);
    va_end(ap);
    return r;
}

static void *call_msg_vw(void *(WINAPI *fn)(DWORD, const WCHAR *, va_list), DWORD sev, const WCHAR *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    void *r = fn(sev, fmt, ap);
    va_end(ap);
    return r;
}

/* ================================================================ 1. wdscore.dll */
static void test_wdscore(void)
{
    HMODULE m = LoadLibraryW(L"wdscore.dll");
    CHECK(m != NULL, "LoadLibraryW(wdscore.dll) err=%lu", GetLastError());
    if (!m) return;

    static const char *const all_exports[] = {
        "ConstructPartialMsgIfA", "ConstructPartialMsgIfW",
        "ConstructPartialMsgVA", "ConstructPartialMsgVW",
        "CurrentIP", "EndMajorTask", "EndMinorTask",
        "GetMajorTask", "GetMajorTaskA", "GetMinorTask", "GetMinorTaskA",
        "StartMajorTask", "StartMinorTask",
        "WdsAbortBlackboardItemEnum", "WdsAddModule", "WdsAddUsmtLogStack",
        "WdsAllocCollection", "WdsCollectionAddValue", "WdsCollectionGetValue",
        "WdsCopyBlackboardItems", "WdsCopyBlackboardItemsEx",
        "WdsCreateBlackboard", "WdsDeleteBlackboardValue", "WdsDeleteEvent",
        "WdsDestroyBlackboard", "WdsDuplicateData",
        "WdsEnableDiagnosticMode", "WdsEnableExit", "WdsEnableExitEx",
        "WdsEnumFirstBlackboardItem", "WdsEnumFirstCollectionValue",
        "WdsEnumNextBlackboardItem", "WdsEnumNextCollectionValue",
        "WdsExecuteWorkQueue", "WdsExecuteWorkQueue2", "WdsExecuteWorkQueueEx",
        "WdsExitImmediately", "WdsExitImmediatelyEx",
        "WdsFreeCollection", "WdsFreeData",
        "WdsGenericSetupLogInit", "WdsGetAssertFlags",
        "WdsGetBlackboardBinaryData", "WdsGetBlackboardStringA",
        "WdsGetBlackboardStringW", "WdsGetBlackboardUintPtr",
        "WdsGetBlackboardValue", "WdsGetCurrentExecutionGroup",
        "WdsGetPointer", "WdsGetSetupLog",
        "WdsInitialize", "WdsInitializeCallbackArray",
        "WdsInitializeDataBinary", "WdsInitializeDataStringA",
        "WdsInitializeDataStringW", "WdsInitializeDataUInt32",
        "WdsInitializeDataUInt64", "WdsIsDiagnosticModeEnabled",
        "WdsIterateOfflineQueue", "WdsIterateQueue",
        "WdsLockBlackboardValue", "WdsLockExecutionGroup",
        "WdsLogCreate", "WdsLogDestroy",
        "WdsLogRegStockProviders", "WdsLogRegisterProvider",
        "WdsLogStructuredException", "WdsLogUnRegStockProviders",
        "WdsLogUnRegisterProvider", "WdsPackCollection",
        "WdsPublish", "WdsPublishEx",
        "WdsPublishImmediateAsynch", "WdsPublishImmediateEx",
        "WdsPublishOffline", "WdsSeqAlloc", "WdsSeqFree",
        "WdsSetAssertFlags", "WdsSetBlackboardValue",
        "WdsSetLogMessageA", "WdsSetLogMessageW",
        "WdsSetNextExecutionGroup", "WdsSetUILanguage",
        "WdsSetupLogDestroy", "WdsSetupLogInit",
        "WdsSubscribeEx", "WdsTempDir", "WdsTerminate",
        "WdsUnlockExecutionGroup", "WdsUnpackCollection",
        "WdsUnsubscribe", "WdsUnsubscribeEx", "WdsValidBlackboard",
        "g_Kernel32", "g_bEnableDiagnosticMode"
    };
    for (size_t i = 0; i < sizeof(all_exports) / sizeof(all_exports[0]); i++)
        must_proc(m, "wdscore", all_exports[i]);

    BOOL (WINAPI *pSetupLogInit)(HMODULE, DWORD, const WCHAR *) = (BOOL (WINAPI *)(HMODULE, DWORD, const WCHAR *))must_proc(m, "wdscore", "WdsSetupLogInit");
    BOOL (WINAPI *pSetupLogDestroy)(void) = (BOOL (WINAPI *)(void))must_proc(m, "wdscore", "WdsSetupLogDestroy");
    void *(WINAPI *pGetSetupLog)(void) = (void *(WINAPI *)(void))must_proc(m, "wdscore", "WdsGetSetupLog");
    HRESULT (WINAPI *pLogCreate)(const WCHAR *, DWORD, void **) = (HRESULT (WINAPI *)(const WCHAR *, DWORD, void **))must_proc(m, "wdscore", "WdsLogCreate");
    HRESULT (WINAPI *pLogDestroy)(void *) = (HRESULT (WINAPI *)(void *))must_proc(m, "wdscore", "WdsLogDestroy");
    HRESULT (WINAPI *pRegProv)(const GUID *, void *) = (HRESULT (WINAPI *)(const GUID *, void *))must_proc(m, "wdscore", "WdsLogRegisterProvider");
    HRESULT (WINAPI *pUnregProv)(const GUID *) = (HRESULT (WINAPI *)(const GUID *))must_proc(m, "wdscore", "WdsLogUnRegisterProvider");
    void *(WINAPI *pCurrentIP)(void) = (void *(WINAPI *)(void))must_proc(m, "wdscore", "CurrentIP");
    void *(WINAPI *pMsgVA)(DWORD, const char *, va_list) = (void *(WINAPI *)(DWORD, const char *, va_list))must_proc(m, "wdscore", "ConstructPartialMsgVA");
    void *(WINAPI *pMsgVW)(DWORD, const WCHAR *, va_list) = (void *(WINAPI *)(DWORD, const WCHAR *, va_list))must_proc(m, "wdscore", "ConstructPartialMsgVW");
    void *(__cdecl *pMsgIfA)(BOOL, DWORD, const char *, ...) = (void *(__cdecl *)(BOOL, DWORD, const char *, ...))must_proc(m, "wdscore", "ConstructPartialMsgIfA");
    BOOL (WINAPI *pSetLogA)(void *, DWORD, const char *, const char *, DWORD, const char *, void *) = (BOOL (WINAPI *)(void *, DWORD, const char *, const char *, DWORD, const char *, void *))must_proc(m, "wdscore", "WdsSetLogMessageA");
    BOOL (WINAPI *pSetLogW)(void *, DWORD, const WCHAR *, const WCHAR *, DWORD, const WCHAR *, void *) = (BOOL (WINAPI *)(void *, DWORD, const WCHAR *, const WCHAR *, DWORD, const WCHAR *, void *))must_proc(m, "wdscore", "WdsSetLogMessageW");

    CHECK(pCurrentIP() != NULL, "CurrentIP returned NULL");
    CHECK(pSetupLogInit(NULL, 1, L"C:\\Windows\\Panther") == TRUE, "WdsSetupLogInit");
    CHECK(pGetSetupLog() != NULL, "WdsGetSetupLog after init");

    /* Data exports */
    HMODULE *pGKernel32 = (HMODULE *)must_proc(m, "wdscore", "g_Kernel32");
    BOOL *pGDiag = (BOOL *)must_proc(m, "wdscore", "g_bEnableDiagnosticMode");
    CHECK(*pGKernel32 == GetModuleHandleA("kernel32.dll"), "g_Kernel32 mismatch");

    BOOL (WINAPI *pEnDiag)(BOOL) = (BOOL (WINAPI *)(BOOL))must_proc(m, "wdscore", "WdsEnableDiagnosticMode");
    BOOL (WINAPI *pIsDiag)(void) = (BOOL (WINAPI *)(void))must_proc(m, "wdscore", "WdsIsDiagnosticModeEnabled");
    CHECK(pIsDiag() == TRUE && *pGDiag == TRUE, "diag initially true (Win11 26100)");
    CHECK(pEnDiag(FALSE) == TRUE && pIsDiag() == FALSE && *pGDiag == FALSE, "diag toggled false");
    CHECK(pEnDiag(TRUE) == TRUE && pIsDiag() == TRUE && *pGDiag == TRUE, "diag restored true");

    /* Partial message construction & logging */
    CHECK(pMsgIfA(FALSE, 1, "skip %d", 1) == NULL, "ConstructPartialMsgIfA(FALSE) != NULL");
    void *pm1 = call_msg_va(pMsgVA, 0x04000000u, "hello %d %s", 42, "wds");
    void *pm2 = call_msg_vw(pMsgVW, 0x04000000u, L"wide %u", 7u);
    CHECK(pm1 != NULL && pm2 != NULL, "ConstructPartialMsgVA/VW");
    CHECK(pSetLogA(pm1, 0, "mod", "fn", 10, "f.c", pCurrentIP()) == TRUE, "WdsSetLogMessageA");
    CHECK(pSetLogW(pm2, 0, L"mod", L"fn", 20, L"f.c", pCurrentIP()) == TRUE, "WdsSetLogMessageW");

    /* Standalone log & providers */
    void *hlog = (void *)(uintptr_t)0xdead;
    CHECK(pLogCreate(L"C:\\test.log", 0, &hlog) == S_OK && hlog != NULL, "WdsLogCreate");
    CHECK(pLogDestroy(hlog) == S_OK, "WdsLogDestroy -> S_OK (Win11 26100 S145-OPEN-2)");
    CHECK(pLogDestroy(hlog) == S_OK, "WdsLogDestroy second call -> S_OK (S145-OPEN-2)");

    GUID prov = { 0x12345678, 0x1234, 0x5678, {1,2,3,4,5,6,7,8} };
    CHECK(pRegProv(&prov, (void *)(uintptr_t)0x1111) == S_OK, "WdsLogRegisterProvider");
    CHECK(pUnregProv(&prov) == S_OK, "WdsLogUnRegisterProvider");
    CHECK(pUnregProv(&prov) != S_OK, "WdsLogUnRegisterProvider twice fails");

    /* Tasks */
    BOOL (WINAPI *pStartMaj)(const WCHAR *) = (BOOL (WINAPI *)(const WCHAR *))must_proc(m, "wdscore", "StartMajorTask");
    BOOL (WINAPI *pEndMaj)(void) = (BOOL (WINAPI *)(void))must_proc(m, "wdscore", "EndMajorTask");
    const WCHAR *(WINAPI *pGetMaj)(void) = (const WCHAR *(WINAPI *)(void))must_proc(m, "wdscore", "GetMajorTask");
    const char *(WINAPI *pGetMajA)(void) = (const char *(WINAPI *)(void))must_proc(m, "wdscore", "GetMajorTaskA");
    CHECK(pStartMaj(L"InstallOS") == TRUE, "StartMajorTask");
    CHECK(wcscmp(pGetMaj(), L"InstallOS") == 0, "GetMajorTask");
    CHECK(strcmp(pGetMajA(), "InstallOS") == 0, "GetMajorTaskA");
    CHECK(pEndMaj() == TRUE && pEndMaj() == FALSE, "EndMajorTask pop & underflow");

    /* Collections & pack/unpack */
    BOOL (WINAPI *pInitU32)(void *, DWORD) = (BOOL (WINAPI *)(void *, DWORD))must_proc(m, "wdscore", "WdsInitializeDataUInt32");
    BOOL (WINAPI *pInitStrW)(void *, const WCHAR *) = (BOOL (WINAPI *)(void *, const WCHAR *))must_proc(m, "wdscore", "WdsInitializeDataStringW");
    BOOL (WINAPI *pFreeData)(void *) = (BOOL (WINAPI *)(void *))must_proc(m, "wdscore", "WdsFreeData");
    void *(WINAPI *pAllocCol)(void) = (void *(WINAPI *)(void))must_proc(m, "wdscore", "WdsAllocCollection");
    BOOL (WINAPI *pFreeCol)(void *) = (BOOL (WINAPI *)(void *))must_proc(m, "wdscore", "WdsFreeCollection");
    BOOL (WINAPI *pColAdd)(void *, const void *, DWORD) = (BOOL (WINAPI *)(void *, const void *, DWORD))must_proc(m, "wdscore", "WdsCollectionAddValue");
    BOOL (WINAPI *pColGet)(void *, DWORD, void *) = (BOOL (WINAPI *)(void *, DWORD, void *))must_proc(m, "wdscore", "WdsCollectionGetValue");
    BOOL (WINAPI *pPack)(void *, void *) = (BOOL (WINAPI *)(void *, void *))must_proc(m, "wdscore", "WdsPackCollection");
    void *(WINAPI *pUnpack)(const void *) = (void *(WINAPI *)(const void *))must_proc(m, "wdscore", "WdsUnpackCollection");

    void *col = pAllocCol();
    CHECK(col != NULL, "WdsAllocCollection");
    WDS_DATA_TEST d1, d2, dpack, dout;
    memset(&d1, 0, sizeof(d1)); memset(&d2, 0, sizeof(d2)); memset(&dpack, 0, sizeof(dpack)); memset(&dout, 0, sizeof(dout));
    CHECK(pInitU32(&d1, 0xCAFEBABEu) == TRUE, "WdsInitializeDataUInt32");
    CHECK(pInitStrW(&d2, L"TitaniaWDS") == TRUE, "WdsInitializeDataStringW");
    CHECK(pColAdd(col, &d1, 1) && pColAdd(col, &d2, 1), "WdsCollectionAddValue");
    CHECK(pPack(col, &dpack) && dpack.dwType == 3 && dpack.cbSize > 8, "WdsPackCollection");
    void *col2 = pUnpack(&dpack);
    CHECK(col2 != NULL, "WdsUnpackCollection");
    CHECK(pColGet(col2, 0, &dout) && dout.dwType == 4 && dout.dwVal == 0xCAFEBABEu, "Unpacked item 0");
    CHECK(pColGet(col2, 1, &dout) && dout.dwType == 1 && wcscmp((const WCHAR *)dout.pvData, L"TitaniaWDS") == 0, "Unpacked item 1");
    pFreeData(&dout); pFreeData(&d2); pFreeData(&dpack);
    CHECK(pFreeCol(col) && pFreeCol(col2) && !pFreeCol(col2), "WdsFreeCollection");

    /* Blackboard */
    void *(WINAPI *pCreateBB)(const WCHAR *, DWORD, DWORD) = (void *(WINAPI *)(const WCHAR *, DWORD, DWORD))must_proc(m, "wdscore", "WdsCreateBlackboard");
    BOOL (WINAPI *pDestroyBB)(void *) = (BOOL (WINAPI *)(void *))must_proc(m, "wdscore", "WdsDestroyBlackboard");
    BOOL (WINAPI *pValidBB)(void *) = (BOOL (WINAPI *)(void *))must_proc(m, "wdscore", "WdsValidBlackboard");
    BOOL (WINAPI *pSetBB)(void *, const WCHAR *, const WCHAR *, const void *) = (BOOL (WINAPI *)(void *, const WCHAR *, const WCHAR *, const void *))must_proc(m, "wdscore", "WdsSetBlackboardValue");
    BOOL (WINAPI *pGetBBStrA)(void *, const WCHAR *, const WCHAR *, char *, DWORD) = (BOOL (WINAPI *)(void *, const WCHAR *, const WCHAR *, char *, DWORD))must_proc(m, "wdscore", "WdsGetBlackboardStringA");
    BOOL (WINAPI *pGetBBUint)(void *, const WCHAR *, const WCHAR *, ULONG_PTR *) = (BOOL (WINAPI *)(void *, const WCHAR *, const WCHAR *, ULONG_PTR *))must_proc(m, "wdscore", "WdsGetBlackboardUintPtr");
    BOOL (WINAPI *pLockBB)(void *, const WCHAR *, const WCHAR *, DWORD) = (BOOL (WINAPI *)(void *, const WCHAR *, const WCHAR *, DWORD))must_proc(m, "wdscore", "WdsLockBlackboardValue");
    BOOL (WINAPI *pDelBB)(void *, const WCHAR *, const WCHAR *) = (BOOL (WINAPI *)(void *, const WCHAR *, const WCHAR *))must_proc(m, "wdscore", "WdsDeleteBlackboardValue");
    BOOL (WINAPI *pCopyBB)(void *, void *, const WCHAR *, DWORD) = (BOOL (WINAPI *)(void *, void *, const WCHAR *, DWORD))must_proc(m, "wdscore", "WdsCopyBlackboardItems");

    void *bb1 = pCreateBB(NULL, 1, 0), *bb2 = pCreateBB(NULL, 1, 0);
    CHECK(pValidBB(bb1) && pValidBB(bb2), "WdsCreateBlackboard");
    CHECK(pInitStrW(&d2, L"SetupVal") && pSetBB(bb1, L"NS", L"Key1", &d2), "WdsSetBlackboardValue str");
    pFreeData(&d2);
    CHECK(pSetBB(bb1, L"NS", L"Num1", &d1), "WdsSetBlackboardValue u32");
    char bb_s[64] = {0};
    ULONG_PTR bb_u = 0;
    CHECK(pGetBBStrA(bb1, L"ns", L"key1", bb_s, 64) && strcmp(bb_s, "SetupVal") == 0, "WdsGetBlackboardStringA case-insensitive");
    CHECK(pGetBBUint(bb1, L"NS", L"Num1", &bb_u) && bb_u == 0xCAFEBABEu, "WdsGetBlackboardUintPtr");
    CHECK(pLockBB(bb1, L"NS", L"Num1", 0) == TRUE, "WdsLockBlackboardValue");
    CHECK(pDelBB(bb1, L"NS", L"Num1") == FALSE, "Locked BB value rejects delete");
    CHECK(pCopyBB(bb1, bb2, L"NS", 0) == TRUE, "WdsCopyBlackboardItems");
    bb_u = 0;
    CHECK(pGetBBUint(bb2, L"NS", L"Num1", &bb_u) && bb_u == 0xCAFEBABEu, "Copied BB item");
    CHECK(pDestroyBB(bb1) && !pValidBB(bb1) && pDestroyBB(bb2), "WdsDestroyBlackboard");

    /* Pub/Sub & work queue */
    BOOL (WINAPI *pWdsInit)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, void *, void *, void *) = (BOOL (WINAPI *)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, void *, void *, void *))must_proc(m, "wdscore", "WdsInitialize");
    BOOL (WINAPI *pWdsTerm)(void) = (BOOL (WINAPI *)(void))must_proc(m, "wdscore", "WdsTerminate");
    ULONG_PTR (WINAPI *pSub)(DWORD, const WCHAR *, DWORD, void *, void *) = (ULONG_PTR (WINAPI *)(DWORD, const WCHAR *, DWORD, void *, void *))must_proc(m, "wdscore", "WdsSubscribeEx");
    BOOL (WINAPI *pUnsub)(ULONG_PTR) = (BOOL (WINAPI *)(ULONG_PTR))must_proc(m, "wdscore", "WdsUnsubscribe");
    BOOL (WINAPI *pPub)(const WCHAR *, const void *, DWORD, DWORD, DWORD, DWORD) = (BOOL (WINAPI *)(const WCHAR *, const void *, DWORD, DWORD, DWORD, DWORD))must_proc(m, "wdscore", "WdsPublish");
    BOOL (WINAPI *pPubImm)(DWORD, const WCHAR *, const void *, DWORD, DWORD *) = (BOOL (WINAPI *)(DWORD, const WCHAR *, const void *, DWORD, DWORD *))must_proc(m, "wdscore", "WdsPublishImmediateEx");
    BOOL (WINAPI *pExecQ)(DWORD, DWORD, DWORD, void *, void *, void *) = (BOOL (WINAPI *)(DWORD, DWORD, DWORD, void *, void *, void *))must_proc(m, "wdscore", "WdsExecuteWorkQueue");
    BOOL (WINAPI *pPubOff)(const WCHAR *, const void *, DWORD, DWORD, DWORD, DWORD) = (BOOL (WINAPI *)(const WCHAR *, const void *, DWORD, DWORD, DWORD, DWORD))must_proc(m, "wdscore", "WdsPublishOffline");
    BOOL (WINAPI *pIterOff)(DWORD, const WCHAR *, void *, void *, DWORD, void *, void *) = (BOOL (WINAPI *)(DWORD, const WCHAR *, void *, void *, DWORD, void *, void *))must_proc(m, "wdscore", "WdsIterateOfflineQueue");

    CHECK(pWdsInit(NULL, 0, NULL, NULL, NULL, NULL, NULL) == TRUE, "WdsInitialize");
    int ctx_hits = 0;
    ULONG_PTR cookie = pSub(0, L"OnBoot", 1, (void *)wds_test_sub_cb, &ctx_hits);
    CHECK(cookie != 0, "WdsSubscribeEx");
    DWORD imm_rc = 0;
    CHECK(pPubImm(0, L"OnBoot", &d1, 0, &imm_rc) && imm_rc == 0x1234u && g_wds_cb_hits == 1 && g_wds_cb_last_u32 == 0xCAFEBABEu, "WdsPublishImmediateEx");
    CHECK(pPub(L"OnBoot", &d1, 0, 0, 0, 0) && pExecQ(0, 0, 0, NULL, NULL, NULL) && g_wds_cb_hits == 2 && ctx_hits == 2, "WdsPublish + WdsExecuteWorkQueue");
    CHECK(pPubOff(L"OffEv", &d1, 0, 0, 0, 0) && pIterOff(0, NULL, (void *)wds_test_iter_cb, NULL, 0, NULL, NULL) && g_wds_iter_hits == 1, "WdsPublishOffline + WdsIterateOfflineQueue");
    CHECK(pUnsub(cookie) && !pUnsub(cookie), "WdsUnsubscribe");
    CHECK(pWdsTerm() == TRUE && pSetupLogDestroy() == TRUE, "WdsTerminate + WdsSetupLogDestroy");
}

/* ================================================================ 2. regapi.dll */
static void test_regapi(void)
{
    HMODULE m = LoadLibraryW(L"regapi.dll");
    CHECK(m != NULL, "LoadLibraryW(regapi.dll) err=%lu", GetLastError());
    if (!m) return;

    static const char *const all_exports[] = {
        "RegBuildNumberQuery",
        "RegCdCreateA", "RegCdCreateW", "RegCdDeleteA", "RegCdDeleteW",
        "RegCdEnumerateA", "RegCdEnumerateW", "RegCdQueryA", "RegCdQueryW",
        "RegCloseServer", "RegConsoleShadowQueryA", "RegConsoleShadowQueryW",
        "RegDefaultUserConfigQueryA", "RegDefaultUserConfigQueryW",
        "RegDenyTSConnectionsPolicy", "RegFreeUtilityCommandList",
        "RegGetMachinePolicy", "RegGetMachinePolicyEx", "RegGetTServerVersion",
        "RegGetUserConfigFromUserParameters", "RegGetUserPolicy",
        "RegIsMachineInHelpMode", "RegIsMachinePolicyAllowHelp", "RegIsTServer",
        "RegMergeUserConfigWithUserParameters", "RegOpenServerA", "RegOpenServerW",
        "RegPdCreateA", "RegPdCreateW", "RegPdDeleteA", "RegPdDeleteW",
        "RegPdEnumerateA", "RegPdEnumerateW", "RegPdQueryA", "RegPdQueryW",
        "RegQueryOEMId", "RegQueryUtilityCommandList", "RegSAMUserConfig",
        "RegUserConfigDelete", "RegUserConfigQuery", "RegUserConfigRename", "RegUserConfigSet",
        "RegWdCreateA", "RegWdCreateW", "RegWdDeleteA", "RegWdDeleteW",
        "RegWdEnumerateA", "RegWdEnumerateW", "RegWdQueryA", "RegWdQueryW",
        "RegWinStationAccessCheck", "RegWinStationCreateA", "RegWinStationCreateW",
        "RegWinStationDeleteA", "RegWinStationDeleteW", "RegWinStationEnumerateA",
        "RegWinStationEnumerateW", "RegWinStationQueryA", "RegWinStationQueryDefaultSecurity",
        "RegWinStationQueryEx", "RegWinStationQueryNumValueW", "RegWinStationQuerySecurityA",
        "RegWinStationQuerySecurityW", "RegWinStationQueryValueW", "RegWinStationQueryW",
        "RegWinStationSetNumValueW", "RegWinStationSetSecurityA", "RegWinStationSetSecurityW",
        "WaitForTSConnectionsPolicyChanges"
    };
    for (size_t i = 0; i < sizeof(all_exports) / sizeof(all_exports[0]); i++)
        must_proc(m, "regapi", all_exports[i]);

    HANDLE (WINAPI *pOpenW)(const WCHAR *) = (HANDLE (WINAPI *)(const WCHAR *))must_proc(m, "regapi", "RegOpenServerW");
    DWORD (WINAPI *pClose)(HANDLE) = (DWORD (WINAPI *)(HANDLE))must_proc(m, "regapi", "RegCloseServer");
    DWORD (WINAPI *pBuild)(HANDLE, DWORD *) = (DWORD (WINAPI *)(HANDLE, DWORD *))must_proc(m, "regapi", "RegBuildNumberQuery");
    DWORD (WINAPI *pVer)(HANDLE, DWORD *) = (DWORD (WINAPI *)(HANDLE, DWORD *))must_proc(m, "regapi", "RegGetTServerVersion");
    DWORD (WINAPI *pWsEnumW)(HANDLE, DWORD *, DWORD *, WCHAR *, DWORD *) = (DWORD (WINAPI *)(HANDLE, DWORD *, DWORD *, WCHAR *, DWORD *))must_proc(m, "regapi", "RegWinStationEnumerateW");
    DWORD (WINAPI *pWsCreateW)(HANDLE, const WCHAR *, BOOL, const void *, DWORD) = (DWORD (WINAPI *)(HANDLE, const WCHAR *, BOOL, const void *, DWORD))must_proc(m, "regapi", "RegWinStationCreateW");
    DWORD (WINAPI *pWsQueryW)(HANDLE, const WCHAR *, void *, DWORD, DWORD *) = (DWORD (WINAPI *)(HANDLE, const WCHAR *, void *, DWORD, DWORD *))must_proc(m, "regapi", "RegWinStationQueryW");
    DWORD (WINAPI *pWsSetNum)(HANDLE, const WCHAR *, const WCHAR *, DWORD) = (DWORD (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, DWORD))must_proc(m, "regapi", "RegWinStationSetNumValueW");
    DWORD (WINAPI *pWsQryNum)(HANDLE, const WCHAR *, const WCHAR *, DWORD *) = (DWORD (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, DWORD *))must_proc(m, "regapi", "RegWinStationQueryNumValueW");
    DWORD (WINAPI *pWsDelW)(HANDLE, const WCHAR *) = (DWORD (WINAPI *)(HANDLE, const WCHAR *))must_proc(m, "regapi", "RegWinStationDeleteW");
    DWORD (WINAPI *pUserSet)(const WCHAR *, const WCHAR *, const void *, DWORD) = (DWORD (WINAPI *)(const WCHAR *, const WCHAR *, const void *, DWORD))must_proc(m, "regapi", "RegUserConfigSet");
    DWORD (WINAPI *pUserQry)(const WCHAR *, const WCHAR *, void *, DWORD, DWORD *) = (DWORD (WINAPI *)(const WCHAR *, const WCHAR *, void *, DWORD, DWORD *))must_proc(m, "regapi", "RegUserConfigQuery");
    DWORD (WINAPI *pUserRen)(const WCHAR *, const WCHAR *, const WCHAR *) = (DWORD (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *))must_proc(m, "regapi", "RegUserConfigRename");
    DWORD (WINAPI *pUserDel)(const WCHAR *, const WCHAR *) = (DWORD (WINAPI *)(const WCHAR *, const WCHAR *))must_proc(m, "regapi", "RegUserConfigDelete");
    DWORD (WINAPI *pQryCmd)(DWORD *, WCHAR ***) = (DWORD (WINAPI *)(DWORD *, WCHAR ***))must_proc(m, "regapi", "RegQueryUtilityCommandList");
    DWORD (WINAPI *pFreeCmd)(WCHAR **) = (DWORD (WINAPI *)(WCHAR **))must_proc(m, "regapi", "RegFreeUtilityCommandList");

    HANDLE hs = pOpenW(NULL);
    CHECK(hs != NULL, "RegOpenServerW(NULL)");
    DWORD build = 0, ver = 0;
    CHECK(pBuild(hs, &build) == 0 && build == 26100u, "RegBuildNumberQuery=%lu", (unsigned long)build);
    CHECK(pVer(hs, &ver) == 0 && ver == 0x000A0000u, "RegGetTServerVersion=0x%lx", (unsigned long)ver);

    /* Enumerate seeded WinStations */
    DWORD idx = 0, ent = 0, cb = 256;
    WCHAR ebuf[128] = {0};
    CHECK(pWsEnumW(hs, &idx, &ent, ebuf, &cb) == 0 && ent >= 2, "RegWinStationEnumerateW ent=%lu", (unsigned long)ent);

    /* Create/Query/NumValue/Delete WinStation */
    BYTE cfg_in[128] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 }, cfg_out[128] = {0};
    DWORD cbRet = 0, num = 0;
    CHECK(pWsCreateW(hs, L"Custom-RDP", TRUE, cfg_in, sizeof(cfg_in)) == 0, "RegWinStationCreateW");
    CHECK(pWsQueryW(hs, L"Custom-RDP", cfg_out, sizeof(cfg_out), &cbRet) == 0 && cbRet == 128 && memcmp(cfg_in, cfg_out, 128) == 0, "RegWinStationQueryW round-trip");
    CHECK(pWsSetNum(hs, L"Custom-RDP", L"PortNumber", 3389) == 0, "RegWinStationSetNumValueW");
    CHECK(pWsQryNum(hs, L"Custom-RDP", L"PortNumber", &num) == 0 && num == 3389, "RegWinStationQueryNumValueW");
    CHECK(pWsDelW(hs, L"Custom-RDP") == 0 && pWsDelW(hs, L"Custom-RDP") == ERROR_NOT_FOUND, "RegWinStationDeleteW");

    /* UserConfig Set/Query/Rename/Delete */
    BYTE uin[8] = { 0xDE,0xAD,0xBE,0xEF,1,2,3,4 }, uout[8] = {0};
    CHECK(pUserSet(NULL, L"Alice", uin, sizeof(uin)) == 0, "RegUserConfigSet");
    CHECK(pUserRen(NULL, L"Alice", L"Bob") == 0, "RegUserConfigRename");
    CHECK(pUserQry(NULL, L"Bob", uout, sizeof(uout), &cbRet) == 0 && cbRet == 8 && memcmp(uin, uout, 8) == 0, "RegUserConfigQuery after rename");
    CHECK(pUserDel(NULL, L"Bob") == 0 && pUserDel(NULL, L"Bob") == ERROR_NOT_FOUND, "RegUserConfigDelete");

    /* Utility command list */
    DWORD cnt = 0;
    WCHAR **cmds = NULL;
    CHECK(pQryCmd(&cnt, &cmds) == 0 && cnt == 1 && cmds && cmds[0], "RegQueryUtilityCommandList");
    CHECK(pFreeCmd(cmds) == 0 && pFreeCmd(cmds) == ERROR_INVALID_PARAMETER, "RegFreeUtilityCommandList");

    CHECK(pClose(hs) == ERROR_SUCCESS && pClose(hs) == ERROR_INVALID_HANDLE, "RegCloseServer + double-close");
    CHECK(pBuild(hs, &build) == ERROR_INVALID_HANDLE, "Closed server rejected");
}

/* ================================================================ 3. feclient.dll */
typedef struct {
    const BYTE *src;
    ULONG len;
    ULONG pos;
} FE_IMPORT_STATE;

static DWORD WINAPI fe_test_import_cb(BYTE *pbData, void *pvCtx, ULONG *pulLen)
{
    FE_IMPORT_STATE *st = (FE_IMPORT_STATE *)pvCtx;
    if (st->pos >= st->len) { *pulLen = 0; return 0; }
    ULONG take = st->len - st->pos;
    if (take > *pulLen) take = *pulLen;
    memcpy(pbData, st->src + st->pos, take);
    st->pos += take;
    *pulLen = take;
    return 0;
}

typedef struct {
    BYTE buf[256];
    ULONG total;
} FE_EXPORT_STATE;

static DWORD WINAPI fe_test_export_cb(BYTE *pbData, void *pvCtx, ULONG ulLen)
{
    FE_EXPORT_STATE *st = (FE_EXPORT_STATE *)pvCtx;
    if (ulLen > 0 && st->total + ulLen <= sizeof(st->buf)) {
        memcpy(st->buf + st->total, pbData, ulLen);
        st->total += ulLen;
    }
    return 0;
}

static void test_feclient(void)
{
    HMODULE m = LoadLibraryW(L"feclient.dll");
    CHECK(m != NULL, "LoadLibraryW(feclient.dll) err=%lu", GetLastError());
    if (!m) return;

    static const char *const all_exports[] = {
        "EdpAllowFileAccessForProcess", "EdpConsumerCredentialCreate", "EdpConsumerCredentialQuery",
        "EdpContainerizeFile", "EdpCredentialCreate", "EdpCredentialDelete",
        "EdpCredentialExists", "EdpCredentialQuery", "EdpDecontainerizeFile",
        "EdpDplPolicyEnabledForUser", "EdpDplStartCredServiceIfDplEnabledForUser",
        "EdpDplUpgradePinInfo", "EdpDplUpgradeVerifyUser", "EdpDplUserCredentialsSet",
        "EdpDplUserUnlockComplete", "EdpDplUserUnlockStart", "EdpFree",
        "EdpGetContainerIdentity", "EdpGetCredServiceState",
        "EdpIsConsumerDataProtectionEnforced", "EdpIsConsumerDataProtectionSupported",
        "EdpPurgeAppLearningEvents", "EdpQueryCredServiceInfo",
        "EdpQueryDplEnforcedPolicyOwnerIds", "EdpQueryRevokedPolicyOwnerIds",
        "EdpRmsClearKeys", "EdpSetCredServiceInfo", "EdpUnprotectFile",
        "EdpWriteLogSiteLearningEvents", "EfsClientCloseFileRaw", "EfsClientCopyFileRaw",
        "EfsClientDecryptFile", "EfsClientDuplicateEncryptionInfo", "EfsClientEncryptFileEx",
        "EfsClientFileEncryptionStatus", "EfsClientFreeKeyInfo", "EfsClientFreeProtectorList",
        "EfsClientGetEncryptedFileVersion", "EfsClientGetKeyInfo", "EfsClientOpenFileRaw",
        "EfsClientQueryProtectors", "EfsClientReadFileRaw", "EfsClientWriteFileRaw",
        "EfsClientWriteFileWithHeaderRaw", "EfsReprotectFile", "EfsUtilGetCurrentKey",
        "FeClientInitialize", "GetLockSessionUnwrappedKey", "GetLockSessionWrappedKey",
        "OefsCheckSupport"
    };
    for (size_t i = 0; i < sizeof(all_exports) / sizeof(all_exports[0]); i++)
        must_proc(m, "feclient", all_exports[i]);

    BOOL (WINAPI *pInit)(DWORD, void **) = (BOOL (WINAPI *)(DWORD, void **))must_proc(m, "feclient", "FeClientInitialize");
    DWORD (WINAPI *pEncEx)(const WCHAR *, const WCHAR *) = (DWORD (WINAPI *)(const WCHAR *, const WCHAR *))must_proc(m, "feclient", "EfsClientEncryptFileEx");
    DWORD (WINAPI *pDec)(const WCHAR *, DWORD) = (DWORD (WINAPI *)(const WCHAR *, DWORD))must_proc(m, "feclient", "EfsClientDecryptFile");
    BOOL (WINAPI *pStat)(const WCHAR *, DWORD *) = (BOOL (WINAPI *)(const WCHAR *, DWORD *))must_proc(m, "feclient", "EfsClientFileEncryptionStatus");
    DWORD (WINAPI *pOpenRaw)(const WCHAR *, ULONG, void **) = (DWORD (WINAPI *)(const WCHAR *, ULONG, void **))must_proc(m, "feclient", "EfsClientOpenFileRaw");
    DWORD (WINAPI *pReadRaw)(void *, void *, void *) = (DWORD (WINAPI *)(void *, void *, void *))must_proc(m, "feclient", "EfsClientReadFileRaw");
    DWORD (WINAPI *pWriteHdrRaw)(void *, void *, void *, const void *, ULONG, ULONG, ULONG, ULONG) = (DWORD (WINAPI *)(void *, void *, void *, const void *, ULONG, ULONG, ULONG, ULONG))must_proc(m, "feclient", "EfsClientWriteFileWithHeaderRaw");
    void (WINAPI *pCloseRaw)(void *) = (void (WINAPI *)(void *))must_proc(m, "feclient", "EfsClientCloseFileRaw");
    DWORD (WINAPI *pQryProt)(const WCHAR *, void **) = (DWORD (WINAPI *)(const WCHAR *, void **))must_proc(m, "feclient", "EfsClientQueryProtectors");
    HRESULT (WINAPI *pCredCreate)(DWORD, const WCHAR *, const WCHAR *, const WCHAR *) = (HRESULT (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, const WCHAR *))must_proc(m, "feclient", "EdpCredentialCreate");
    HRESULT (WINAPI *pCredExists)(DWORD, const WCHAR *, const WCHAR *, BOOL *) = (HRESULT (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, BOOL *))must_proc(m, "feclient", "EdpCredentialExists");
    HRESULT (WINAPI *pCredQuery)(DWORD, const WCHAR *, const WCHAR *, WCHAR **) = (HRESULT (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, WCHAR **))must_proc(m, "feclient", "EdpCredentialQuery");
    HRESULT (WINAPI *pCredDel)(DWORD, const WCHAR *, const WCHAR *, const WCHAR *, DWORD) = (HRESULT (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, const WCHAR *, DWORD))must_proc(m, "feclient", "EdpCredentialDelete");
    void (WINAPI *pEdpFree)(void *) = (void (WINAPI *)(void *))must_proc(m, "feclient", "EdpFree");
    HRESULT (WINAPI *pCont)(const WCHAR *, const WCHAR *, DWORD, void *, void *) = (HRESULT (WINAPI *)(const WCHAR *, const WCHAR *, DWORD, void *, void *))must_proc(m, "feclient", "EdpContainerizeFile");
    HRESULT (WINAPI *pGetCont)(const WCHAR *, WCHAR **) = (HRESULT (WINAPI *)(const WCHAR *, WCHAR **))must_proc(m, "feclient", "EdpGetContainerIdentity");
    HRESULT (WINAPI *pDecont)(const WCHAR *, DWORD, void *) = (HRESULT (WINAPI *)(const WCHAR *, DWORD, void *))must_proc(m, "feclient", "EdpDecontainerizeFile");

    void *disp = NULL;
    CHECK(pInit(0, &disp) == FALSE && disp == NULL, "FeClientInitialize(0) fails");
    CHECK(pInit(1, &disp) == TRUE && disp != NULL, "FeClientInitialize(1) succeeds");

    WCHAR tmpDir[MAX_PATH] = {0}, tmpFile[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmpDir);
    GetTempFileNameW(tmpDir, L"fe", 0, tmpFile);

    CHECK(pEncEx(L"C:\\nonexistent_fe_1215.bin", NULL) == ERROR_ACCESS_DENIED, "EfsClientEncryptFileEx missing");
    CHECK(pEncEx(tmpFile, NULL) == ERROR_NOT_SUPPORTED, "EfsClientEncryptFileEx existing");
    CHECK(pDec(tmpFile, 1) == ERROR_SUCCESS, "EfsClientDecryptFile non-zero recovery");
    CHECK(pDec(tmpFile, 0) == ERROR_SUCCESS, "EfsClientDecryptFile existing");
    DWORD st = 99;
    CHECK(pStat(tmpFile, &st) == TRUE && st == 0, "EfsClientFileEncryptionStatus=0 (FILE_ENCRYPTABLE)");
    void *prot = (void *)(uintptr_t)0xdead;
    CHECK(pQryProt(tmpFile, &prot) == 6007 && prot == NULL, "EfsClientQueryProtectors unencrypted");

    /* Raw EFS write-with-header + read round-trip */
    void *ctx = NULL;
    CHECK(pOpenRaw(tmpFile, 1 /* CREATE_FOR_IMPORT */, &ctx) == 0 && ctx != NULL, "EfsClientOpenFileRaw import");
    const BYTE hdr[] = "HDR:";
    const BYTE body[] = "EFS_RAW_PAYLOAD_1215";
    FE_IMPORT_STATE ist = { body, (ULONG)(sizeof(body) - 1), 0 };
    CHECK(pWriteHdrRaw((void *)fe_test_import_cb, &ist, ctx, hdr, 4, 0, 0, 0) == 0, "EfsClientWriteFileWithHeaderRaw");
    pCloseRaw(ctx);

    ctx = NULL;
    CHECK(pOpenRaw(tmpFile, 0, &ctx) == 0 && ctx != NULL, "EfsClientOpenFileRaw export");
    FE_EXPORT_STATE est;
    memset(&est, 0, sizeof(est));
    CHECK(pReadRaw((void *)fe_test_export_cb, &est, ctx) == 0, "EfsClientReadFileRaw");
    pCloseRaw(ctx);
    CHECK(est.total == 4 + (sizeof(body) - 1) && memcmp(est.buf, "HDR:EFS_RAW_PAYLOAD_1215", est.total) == 0, "EfsClient raw round-trip");

    /* EDP credentials & file containerization */
    BOOL ex = FALSE;
    WCHAR *outW = NULL;
    CHECK(pCredCreate(1, L"user@corp", L"corp.com", L"cred_main") == S_OK, "EdpCredentialCreate");
    CHECK(pCredExists(1, L"USER@CORP", L"CORP.COM", &ex) == S_OK && ex == TRUE, "EdpCredentialExists");
    CHECK(pCredQuery(1, L"user@corp", L"corp.com", &outW) == S_OK && outW && wcscmp(outW, L"cred_main") == 0, "EdpCredentialQuery");
    pEdpFree(outW);
    CHECK(pCredDel(1, L"user@corp", L"corp.com", NULL, 0) == S_OK, "EdpCredentialDelete");

    CHECK(pCont(tmpFile, L"corp.com", 0, NULL, NULL) == S_OK, "EdpContainerizeFile");
    outW = NULL;
    CHECK(pGetCont(tmpFile, &outW) == S_OK && outW && wcscmp(outW, L"corp.com") == 0, "EdpGetContainerIdentity");
    pEdpFree(outW);
    CHECK(pDecont(tmpFile, 0, NULL) == S_OK, "EdpDecontainerizeFile");
    CHECK(pGetCont(tmpFile, &outW) == (HRESULT)0x80071777u && outW == NULL, "EdpGetContainerIdentity after decontainerize");

    DeleteFileW(tmpFile);
}

/* ================================================================ 4. drmclien.dll */
#ifdef _WIN64
#define DRM_TC WINAPI
#else
#define DRM_TC __attribute__((thiscall))
#endif

static void test_drmclien(void)
{
    HMODULE m = LoadLibraryW(L"drmclien.dll");
    CHECK(m != NULL, "LoadLibraryW(drmclien.dll) err=%lu", GetLastError());
    if (!m) return;

    static const char *const all_exports[] = {
        "Bind", "BindEx", "CanDecrypt", "CanDecryptEx", "CreatePMLicense",
        "Decrypt", "Encrypt", "GenerateNewLicense", "GetPMLicenseFileName",
        "GetPMLicenseSize", "GetVersion", "InitAppCerts", "KeyExchange",
        "ProcessResponse", "QueryXferToPM", "RequestLicense", "SetAppSec",
        "SetLicenseStore",
        "??0CDRMLiteCrypto@@QAE@XZ", "??1CDRMLiteCrypto@@QAE@XZ",
        "?BackupLicenses@CDRMLiteCrypto@@QAEJKPAGPAUIUnknown@@PAHPAX@Z",
        "?EncryptFast@CDRMLiteCrypto@@QAEJPBDKPAE1@Z",
        "?EncryptIndirectFast@CDRMLiteCrypto@@QAEJPBDKPAE1@Z",
        "?GenerateNewLicenseEx@CDRMLiteCrypto@@QAEJKPAE00PAPAD10@Z",
        "?GetLicenses@CDRMLiteCrypto@@QAEJPBDPAUPMLICENSE@@PAKKPAX2PAE@Z",
        "?GetPublicKey@CDRMLiteCrypto@@QAEJPAUPKCERT@@@Z",
        "?QueryXferToPMEx@CDRMLiteCrypto@@QAEJPBDKPAKPAEK2K12@Z",
        "?RestoreLicenses@CDRMLiteCrypto@@QAEJKPAEPAGPAUIUnknown@@PAHPAX@Z"
    };
    for (size_t i = 0; i < sizeof(all_exports) / sizeof(all_exports[0]); i++)
        must_proc(m, "drmclien", all_exports[i]);

    HRESULT (WINAPI *pGetVer)(DWORD *) = (HRESULT (WINAPI *)(DWORD *))must_proc(m, "drmclien", "GetVersion");
    HRESULT (WINAPI *pSetStore)(const WCHAR *, DWORD) = (HRESULT (WINAPI *)(const WCHAR *, DWORD))must_proc(m, "drmclien", "SetLicenseStore");
    HRESULT (WINAPI *pGetFname)(WCHAR *, DWORD *) = (HRESULT (WINAPI *)(WCHAR *, DWORD *))must_proc(m, "drmclien", "GetPMLicenseFileName");
    HRESULT (WINAPI *pGenLic)(const char *, const BYTE *, DWORD, BYTE *, DWORD *) = (HRESULT (WINAPI *)(const char *, const BYTE *, DWORD, BYTE *, DWORD *))must_proc(m, "drmclien", "GenerateNewLicense");
    HRESULT (WINAPI *pCanDec)(const char *, BOOL *) = (HRESULT (WINAPI *)(const char *, BOOL *))must_proc(m, "drmclien", "CanDecrypt");
    HRESULT (WINAPI *pBind)(const char *, HANDLE *) = (HRESULT (WINAPI *)(const char *, HANDLE *))must_proc(m, "drmclien", "Bind");
    HRESULT (WINAPI *pEnc)(HANDLE, BYTE *, DWORD) = (HRESULT (WINAPI *)(HANDLE, BYTE *, DWORD))must_proc(m, "drmclien", "Encrypt");
    HRESULT (WINAPI *pDec)(HANDLE, BYTE *, DWORD) = (HRESULT (WINAPI *)(HANDLE, BYTE *, DWORD))must_proc(m, "drmclien", "Decrypt");
    HRESULT (WINAPI *pKeyEx)(HANDLE, const BYTE *, DWORD, BYTE *, DWORD *) = (HRESULT (WINAPI *)(HANDLE, const BYTE *, DWORD, BYTE *, DWORD *))must_proc(m, "drmclien", "KeyExchange");

    DWORD ver = 0;
    CHECK(pGetVer(&ver) == S_OK && ver == 0x00020001u, "drmclien GetVersion");
    CHECK(pSetStore(L"C:\\drm\\store.lic", 0) == S_OK, "SetLicenseStore");
    WCHAR fn[64] = {0}; DWORD cch = 64;
    CHECK(pGetFname(fn, &cch) == S_OK && wcscmp(fn, L"C:\\drm\\store.lic") == 0, "GetPMLicenseFileName");

    BOOL can = TRUE;
    CHECK(pCanDec("missing_kid", &can) == S_OK && can == FALSE, "CanDecrypt missing -> FALSE");
    HANDLE hb = (HANDLE)(uintptr_t)0xdead;
    CHECK(pBind("missing_kid", &hb) == (HRESULT)0xC00D2711u && hb == NULL, "Bind missing -> DRM_E_NOLICENSE");

    BYTE lic[256] = {0}; DWORD cbLic = sizeof(lic);
    CHECK(pGenLic("kid_1215", (const BYTE *)"seed", 4, lic, &cbLic) == S_OK && cbLic > 10, "GenerateNewLicense");
    CHECK(pCanDec("kid_1215", &can) == S_OK && can == TRUE, "CanDecrypt existing -> TRUE");
    CHECK(pBind("kid_1215", &hb) == S_OK && hb != NULL, "Bind existing");

    BYTE payload[16] = "TITANIA_DRM_OK!";
    BYTE orig[16];
    memcpy(orig, payload, sizeof(orig));
    CHECK(pEnc(hb, payload, sizeof(payload)) == S_OK && memcmp(payload, orig, sizeof(orig)) != 0, "Encrypt transforms data");
    CHECK(pDec(hb, payload, sizeof(payload)) == S_OK && memcmp(payload, orig, sizeof(orig)) == 0, "Decrypt restores plaintext");

    BYTE skey[32] = {0}; DWORD cbSkey = sizeof(skey);
    CHECK(pKeyEx(hb, (const BYTE *)"client_k", 8, skey, &cbSkey) == S_OK && cbSkey == 16, "KeyExchange");

    /* CDRMLiteCrypto C++ thiscall methods */
    void *(DRM_TC *pCtor)(void *) = (void *(DRM_TC *)(void *))must_proc(m, "drmclien", "??0CDRMLiteCrypto@@QAE@XZ");
    void (DRM_TC *pDtor)(void *) = (void (DRM_TC *)(void *))must_proc(m, "drmclien", "??1CDRMLiteCrypto@@QAE@XZ");
    HRESULT (DRM_TC *pPubKey)(void *, void *) = (HRESULT (DRM_TC *)(void *, void *))must_proc(m, "drmclien", "?GetPublicKey@CDRMLiteCrypto@@QAEJPAUPKCERT@@@Z");
    HRESULT (DRM_TC *pEncFast)(void *, const char *, DWORD, BYTE *, BYTE *) = (HRESULT (DRM_TC *)(void *, const char *, DWORD, BYTE *, BYTE *))must_proc(m, "drmclien", "?EncryptFast@CDRMLiteCrypto@@QAEJPBDKPAE1@Z");
    HRESULT (DRM_TC *pGetLics)(void *, const char *, void *, DWORD *, DWORD, void *, void *, BYTE *) = (HRESULT (DRM_TC *)(void *, const char *, void *, DWORD *, DWORD, void *, void *, BYTE *))must_proc(m, "drmclien", "?GetLicenses@CDRMLiteCrypto@@QAEJPBDPAUPMLICENSE@@PAKKPAX2PAE@Z");

    BYTE obj[64] = {0};
    CHECK(pCtor(obj) == obj, "CDRMLiteCrypto ctor");
    BYTE pk[32] = {0};
    CHECK(pPubKey(obj, pk) == S_OK && pk[0] == 0x40, "CDRMLiteCrypto::GetPublicKey");
    BYTE enc_out[16] = {0}, dec_out[16] = {0};
    CHECK(pEncFast(obj, "kid_1215", 16, orig, enc_out) == S_OK && memcmp(enc_out, orig, 16) != 0, "EncryptFast");
    CHECK(pEncFast(obj, "kid_1215", 16, enc_out, dec_out) == S_OK && memcmp(dec_out, orig, 16) == 0, "EncryptFast round-trip");
    DWORD nlic = 0;
    CHECK(pGetLics(obj, "kid_1215", NULL, &nlic, 0, NULL, NULL, NULL) == S_OK && nlic == 1, "GetLicenses found");
    pDtor(obj);
    CHECK(pPubKey(obj, pk) == (HRESULT)0x80070006u, "Post-dtor CDRMLiteCrypto returns E_HANDLE");
}

/* ================================================================ 5. odbcbcp.dll */
static void test_odbcbcp(void)
{
    HMODULE m = LoadLibraryW(L"odbcbcp.dll");
    CHECK(m != NULL, "LoadLibraryW(odbcbcp.dll) err=%lu", GetLastError());
    if (!m) return;

    static const char *const all_exports[] = {
        "LibMain", "SQLCloseEnumServers", "SQLGetNextEnumeration", "SQLInitEnumServers",
        "SQLLinkedCatalogsA", "SQLLinkedCatalogsW", "SQLLinkedServers",
        "bcp_batch", "bcp_bind", "bcp_colfmt", "bcp_collen", "bcp_colptr",
        "bcp_columns", "bcp_control", "bcp_done", "bcp_exec", "bcp_getcolfmt",
        "bcp_initA", "bcp_initW", "bcp_moretext", "bcp_readfmtA", "bcp_readfmtW",
        "bcp_sendrow", "bcp_setcolfmt", "bcp_writefmtA", "bcp_writefmtW",
        "dbprtypeA", "dbprtypeW"
    };
    for (size_t i = 0; i < sizeof(all_exports) / sizeof(all_exports[0]); i++)
        must_proc(m, "odbcbcp", all_exports[i]);

    const char *(WINAPI *pTypeA)(INT) = (const char *(WINAPI *)(INT))must_proc(m, "odbcbcp", "dbprtypeA");
    const WCHAR *(WINAPI *pTypeW)(INT) = (const WCHAR *(WINAPI *)(INT))must_proc(m, "odbcbcp", "dbprtypeW");
    HANDLE (WINAPI *pInitEnum)(WCHAR *, WCHAR *) = (HANDLE (WINAPI *)(WCHAR *, WCHAR *))must_proc(m, "odbcbcp", "SQLInitEnumServers");
    INT (WINAPI *pNextEnum)(HANDLE, BYTE *, INT *) = (INT (WINAPI *)(HANDLE, BYTE *, INT *))must_proc(m, "odbcbcp", "SQLGetNextEnumeration");
    INT (WINAPI *pCloseEnum)(HANDLE) = (INT (WINAPI *)(HANDLE))must_proc(m, "odbcbcp", "SQLCloseEnumServers");
    INT (WINAPI *pInitW)(HANDLE, const WCHAR *, const WCHAR *, const WCHAR *, INT) = (INT (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, const WCHAR *, INT))must_proc(m, "odbcbcp", "bcp_initW");
    INT (WINAPI *pInitA)(HANDLE, const char *, const char *, const char *, INT) = (INT (WINAPI *)(HANDLE, const char *, const char *, const char *, INT))must_proc(m, "odbcbcp", "bcp_initA");
    INT (WINAPI *pCols)(HANDLE, INT) = (INT (WINAPI *)(HANDLE, INT))must_proc(m, "odbcbcp", "bcp_columns");
    INT (WINAPI *pColFmt)(HANDLE, INT, BYTE, INT, LONG, const BYTE *, INT, INT) = (INT (WINAPI *)(HANDLE, INT, BYTE, INT, LONG, const BYTE *, INT, INT))must_proc(m, "odbcbcp", "bcp_colfmt");
    INT (WINAPI *pGetFmt)(HANDLE, INT, INT, void *, INT, INT *) = (INT (WINAPI *)(HANDLE, INT, INT, void *, INT, INT *))must_proc(m, "odbcbcp", "bcp_getcolfmt");
    INT (WINAPI *pSetFmt)(HANDLE, INT, INT, const void *, INT) = (INT (WINAPI *)(HANDLE, INT, INT, const void *, INT))must_proc(m, "odbcbcp", "bcp_setcolfmt");
    INT (WINAPI *pWriteFmtW)(HANDLE, const WCHAR *) = (INT (WINAPI *)(HANDLE, const WCHAR *))must_proc(m, "odbcbcp", "bcp_writefmtW");
    INT (WINAPI *pReadFmtW)(HANDLE, const WCHAR *) = (INT (WINAPI *)(HANDLE, const WCHAR *))must_proc(m, "odbcbcp", "bcp_readfmtW");
    INT (WINAPI *pBind)(HANDLE, const BYTE *, INT, LONG, const BYTE *, INT, INT, INT) = (INT (WINAPI *)(HANDLE, const BYTE *, INT, LONG, const BYTE *, INT, INT, INT))must_proc(m, "odbcbcp", "bcp_bind");
    INT (WINAPI *pColPtr)(HANDLE, const BYTE *, INT) = (INT (WINAPI *)(HANDLE, const BYTE *, INT))must_proc(m, "odbcbcp", "bcp_colptr");
    INT (WINAPI *pColLen)(HANDLE, LONG, INT) = (INT (WINAPI *)(HANDLE, LONG, INT))must_proc(m, "odbcbcp", "bcp_collen");
    INT (WINAPI *pCtrl)(HANDLE, INT, void *) = (INT (WINAPI *)(HANDLE, INT, void *))must_proc(m, "odbcbcp", "bcp_control");
    INT (WINAPI *pSendRow)(HANDLE) = (INT (WINAPI *)(HANDLE))must_proc(m, "odbcbcp", "bcp_sendrow");
    LONG (WINAPI *pBatch)(HANDLE) = (LONG (WINAPI *)(HANDLE))must_proc(m, "odbcbcp", "bcp_batch");
    LONG (WINAPI *pDone)(HANDLE) = (LONG (WINAPI *)(HANDLE))must_proc(m, "odbcbcp", "bcp_done");
    INT (WINAPI *pExec)(HANDLE, LONG *) = (INT (WINAPI *)(HANDLE, LONG *))must_proc(m, "odbcbcp", "bcp_exec");

    CHECK(strcmp(pTypeA(56), "int") == 0 && wcscmp(pTypeW(231), L"nvarchar") == 0, "dbprtypeA/W");

    /* Server enum */
    WCHAR srv[16] = L"LOCAL", inst[16] = L"SQL1";
    HANDLE hen = pInitEnum(srv, inst);
    CHECK(hen != NULL, "SQLInitEnumServers");
    WCHAR outSrv[64] = {0}; INT cbSrv = sizeof(outSrv);
    CHECK(pNextEnum(hen, (BYTE *)outSrv, &cbSrv) == 0 && wcscmp(outSrv, L"LOCAL\\SQL1") == 0, "SQLGetNextEnumeration");
    CHECK(pNextEnum(hen, (BYTE *)outSrv, &cbSrv) == 1, "SQLGetNextEnumeration EOF");
    CHECK(pCloseEnum(hen) == 0 && pCloseEnum(hen) == 2, "SQLCloseEnumServers");

    /* Full BCP session */
    HANDLE hdbc = (HANDLE)(uintptr_t)0x51510001u;
    CHECK(pInitW(hdbc, L"dbo.Items", NULL, NULL, 1 /* DB_IN */) == 1, "bcp_initW");
    CHECK(pCols(hdbc, 2) == 1, "bcp_columns");
    CHECK(pColFmt(hdbc, 1, 56 /* SQLINT4 */, 0, 4, NULL, 0, 1) == 1, "bcp_colfmt");
    INT dtype = 0, outlen = 0;
    CHECK(pGetFmt(hdbc, 1, 1 /* BCP_FMT_TYPE */, &dtype, sizeof(dtype), &outlen) == 1 && dtype == 56, "bcp_getcolfmt");
    INT new_scol = 2;
    CHECK(pSetFmt(hdbc, 1, 5 /* BCP_FMT_SERVER_COL */, &new_scol, sizeof(new_scol)) == 1, "bcp_setcolfmt");

    WCHAR tmpDir[MAX_PATH] = {0}, fmtFile[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmpDir);
    GetTempFileNameW(tmpDir, L"bcp", 0, fmtFile);
    CHECK(pWriteFmtW(hdbc, fmtFile) == 1, "bcp_writefmtW");
    CHECK(pCols(hdbc, 1) == 1, "reset cols to 1");
    CHECK(pReadFmtW(hdbc, fmtFile) == 1, "bcp_readfmtW");
    INT scol_check = 0;
    CHECK(pGetFmt(hdbc, 1, 5, &scol_check, sizeof(scol_check), &outlen) == 1 && scol_check == 2, "bcp_readfmtW restored server_col=2");
    DeleteFileW(fmtFile);

    DWORD col1 = 100, col1b = 200;
    CHECK(pBind(hdbc, (const BYTE *)&col1, 0, 4, NULL, 0, 56, 1) == 1, "bcp_bind");
    CHECK(pSendRow(hdbc) == 1 && pSendRow(hdbc) == 1 && pSendRow(hdbc) == 1, "bcp_sendrow x3");
    CHECK(pBatch(hdbc) == 3, "bcp_batch == 3");
    CHECK(pColPtr(hdbc, (const BYTE *)&col1b, 1) == 1 && pColLen(hdbc, 4, 1) == 1, "bcp_colptr + bcp_collen");
    CHECK(pSendRow(hdbc) == 1 && pSendRow(hdbc) == 1, "bcp_sendrow x2");
    LONG_PTR total_rows = 0;
    CHECK(pCtrl(hdbc, 19 /* BCPROWCOUNT */, &total_rows) == 1 && total_rows == 5, "bcp_control(BCPROWCOUNT)==5");
    CHECK(pDone(hdbc) == 2 && pBatch(hdbc) == -1, "bcp_done==2 and closes session");

    /* bcp_exec with data file */
    char tmpA[MAX_PATH] = {0}, dataA[MAX_PATH] = {0};
    GetTempPathA(MAX_PATH, tmpA);
    GetTempFileNameA(tmpA, "dat", 0, dataA);
    HANDLE hf = CreateFileA(dataA, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        const char *rows = "1,a\n2,b\n3,c\n4,d\n";
        WriteFile(hf, rows, (DWORD)strlen(rows), &wr, NULL);
        CloseHandle(hf);
    }
    CHECK(pInitA(hdbc, "dbo.Data", dataA, NULL, 1) == 1, "bcp_initA with data file");
    LONG processed = 0;
    CHECK(pExec(hdbc, &processed) == 1 && processed == 4, "bcp_exec rows=%ld", (long)processed);
    CHECK(pDone(hdbc) == 0, "bcp_done after exec");
    DeleteFileA(dataA);
}

int main(void)
{
    test_wdscore();
    test_regapi();
    test_feclient();
    test_drmclien();
    test_odbcbcp();
    printf("wave_1215_p3_nobuiltin_a: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("WAVE_1215 OK\n");
    return g_fail ? 1 : 0;
}
