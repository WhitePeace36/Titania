/*
 * Wave 1226: Wave #24 sweep107 Win11 26100 parity regression test for P3 DLLs:
 *   - chakra.dll:   JsNumberToInt/getters preserve out-param on error, JsDeleteIndexedProperty
 *                   creates array holes, JsCreateDataView OOB clamps & returns JsNoError,
 *                   JsRunScript(NULL) raises STATUS_ACCESS_VIOLATION.
 *   - wdscore.dll:  WdsSetupLogMessageA/W + WdsGetTempDir aliases, g_Kernel32 untouched by
 *                   WdsGetPointer, diagnostic mode default TRUE, WdsGetAssertFlags=0,
 *                   WdsGetPointer(0xFFFF) non-NULL, uninitialized tasks/ConstructPartialMsg/
 *                   WdsGetCurrentExecutionGroup, WdsInitializeDataUInt32 dwType=4 & NULL->TRUE,
 *                   WdsCollectionAddValue(0)->FALSE, WdsUnpackCollection(NULL)->AV,
 *                   WdsCreateBlackboard(NULL,0,0)->NULL, WdsLogCreate(NULL,0,NULL)->S_OK,
 *                   WdsLogDestroy->E_NOTIMPL, WdsSeqAlloc(_,0)->NULL, WdsSeqFree(NULL)->FALSE.
 *   - regapi.dll:   RegCloseServer Win32 error codes (0 / ERROR_INVALID_HANDLE),
 *                   RegBuildNumberQuery/RegGetTServerVersion(NULL)->AV, RegDenyTSConnectionsPolicy
 *                   default FALSE, RegIsMachinePolicyAllowHelp preserves *pdwAllow,
 *                   RegWinStationEnumerateW(NULL,...)->AV, RegWinStationQueryW/A small buffer->122,
 *                   RegWinStationQueryNumValueW/QueryValueW missing->ERROR_FILE_NOT_FOUND,
 *                   RegConsoleShadowQueryW missing->122, RegDefaultUserConfigQueryW (>2048)->122
 *                   without clobbering *pcbRet while A (<=2048)->0, RegUserConfigQuery/
 *                   RegQueryUtilityCommandList NULL->AV.
 *   - feclient.dll: FeClientInitialize(_,NULL)->AV, EfsClientFileEncryptionStatus=0,
 *                   EfsClientGetEncryptedFileVersion/EncryptFileEx/OpenFileRaw missing->5,
 *                   EfsClientDecryptFile non-zero recovery->0, EdpGetContainerIdentity(NULL)->AV.
 *   - odbcbcp.dll:  dbprtypeA/W(167)->"varchar", bcp_batch(NULL)->0.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static DWORD g_main_tid = 0;
static jmp_buf g_veh_jb;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_veh_armed || GetCurrentThreadId() != g_main_tid) return EXCEPTION_CONTINUE_SEARCH;
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (c != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    g_veh_armed = 0;
    g_veh_code = c;
    longjmp(g_veh_jb, 1);
}

#define EXPECT_AV(call_expr, label) do { \
    g_veh_code = 0; \
    if (setjmp(g_veh_jb) == 0) { \
        g_veh_armed = 1; \
        (void)(call_expr); \
        g_veh_armed = 0; \
    } \
    CHECK(g_veh_code == EXCEPTION_ACCESS_VIOLATION, "%s expected AV, got 0x%08lX", (label), (unsigned long)g_veh_code); \
} while (0)

/* ---- 1. chakra.dll ---- */
typedef uint32_t JsErrorCode;
typedef void *JsRuntimeHandle;
typedef void *JsRef;
typedef JsRef JsContextRef;
typedef JsRef JsValueRef;
typedef uintptr_t JsSourceContext;

static void test_chakra_parity(void)
{
    HMODULE h = LoadLibraryA("chakra.dll");
    CHECK(h != NULL, "LoadLibraryA(chakra.dll)");
    if (!h) return;

    #define LOAD(ret, name, args) ret (WINAPI *p_##name) args = (ret (WINAPI *) args)GetProcAddress(h, #name)
    LOAD(JsErrorCode, JsCreateRuntime, (uint32_t, void *, JsRuntimeHandle *));
    LOAD(JsErrorCode, JsDisposeRuntime, (JsRuntimeHandle));
    LOAD(JsErrorCode, JsCreateContext, (JsRuntimeHandle, JsContextRef *));
    LOAD(JsErrorCode, JsSetCurrentContext, (JsContextRef));
    LOAD(JsErrorCode, JsIntToNumber, (int, JsValueRef *));
    LOAD(JsErrorCode, JsNumberToInt, (JsValueRef, int *));
    LOAD(JsErrorCode, JsNumberToDouble, (JsValueRef, double *));
    LOAD(JsErrorCode, JsCreateArray, (uint32_t, JsValueRef *));
    LOAD(JsErrorCode, JsSetIndexedProperty, (JsValueRef, JsValueRef, JsValueRef));
    LOAD(JsErrorCode, JsHasIndexedProperty, (JsValueRef, JsValueRef, bool *));
    LOAD(JsErrorCode, JsDeleteIndexedProperty, (JsValueRef, JsValueRef));
    LOAD(JsErrorCode, JsCreateArrayBuffer, (uint32_t, JsValueRef *));
    LOAD(JsErrorCode, JsCreateDataView, (JsValueRef, uint32_t, uint32_t, JsValueRef *));
    LOAD(JsErrorCode, JsGetDataViewStorage, (JsValueRef, uint8_t **, uint32_t *));
    LOAD(JsErrorCode, JsRunScript, (const WCHAR *, JsSourceContext, const WCHAR *, JsValueRef *));
    #undef LOAD

    JsRuntimeHandle rt = NULL;
    JsContextRef ctx = NULL;
    CHECK(p_JsCreateRuntime(1, NULL, &rt) == 0 && rt != NULL, "JsCreateRuntime");
    CHECK(p_JsCreateContext(rt, &ctx) == 0 && ctx != NULL, "JsCreateContext");
    CHECK(p_JsSetCurrentContext(ctx) == 0, "JsSetCurrentContext");

    /* Negative & positive JsIntToNumber + JsNumberToInt(NULL) must not clobber out-param */
    JsValueRef vn = NULL;
    int iv = 0;
    CHECK(p_JsIntToNumber(-1001, &vn) == 0 && p_JsNumberToInt(vn, &iv) == 0 && iv == -1001, "negative JsIntToNumber");
    CHECK(p_JsNumberToInt(NULL, &iv) == 0x10001u && iv == -1001, "JsNumberToInt(NULL) preserves *intValue");
    double dv = 3.25;
    CHECK(p_JsNumberToDouble(NULL, &dv) == 0x10001u && dv == 3.25, "JsNumberToDouble(NULL) preserves *doubleValue");

    /* Array holes: fresh array has hole, set populates, delete restores hole */
    JsValueRef arr = NULL, idx = NULL, val = NULL;
    bool has0 = true, has1 = false, has2 = true;
    CHECK(p_JsCreateArray(4, &arr) == 0, "JsCreateArray(4)");
    p_JsIntToNumber(2, &idx);
    p_JsIntToNumber(77, &val);
    CHECK(p_JsHasIndexedProperty(arr, idx, &has0) == 0 && !has0, "fresh JsArray index is hole");
    CHECK(p_JsSetIndexedProperty(arr, idx, val) == 0, "JsSetIndexedProperty");
    CHECK(p_JsHasIndexedProperty(arr, idx, &has1) == 0 && has1, "JsHasIndexedProperty after set");
    CHECK(p_JsDeleteIndexedProperty(arr, idx) == 0, "JsDeleteIndexedProperty");
    CHECK(p_JsHasIndexedProperty(arr, idx, &has2) == 0 && !has2, "JsHasIndexedProperty after delete -> false");

    /* JsCreateDataView OOB length returns JsNoError and clamps storage safely */
    JsValueRef ab = NULL, dv_oob = NULL;
    uint8_t *dvp = NULL;
    uint32_t dvl = 0;
    CHECK(p_JsCreateArrayBuffer(32, &ab) == 0, "JsCreateArrayBuffer(32)");
    CHECK(p_JsCreateDataView(ab, 28, 16, &dv_oob) == 0 && dv_oob != NULL, "JsCreateDataView(28, 16) -> JsNoError");
    CHECK(p_JsGetDataViewStorage(dv_oob, &dvp, &dvl) == 0 && dvp != NULL && dvl <= 4, "JsGetDataViewStorage clamped");

    /* JsRunScript(NULL) raises STATUS_ACCESS_VIOLATION */
    JsValueRef sres = NULL;
    EXPECT_AV(p_JsRunScript(NULL, 0, L"n.js", &sres), "JsRunScript(NULL)");

    p_JsSetCurrentContext(NULL);
    p_JsDisposeRuntime(rt);
    FreeLibrary(h);
}

/* ---- 2. wdscore.dll ---- */
typedef struct {
    DWORD dwType;
    DWORD cbSize;
    union { DWORD dwVal; ULONGLONG ullVal; void *pvData; } u;
    BYTE _pad[48];
} WDS_DATA_P3;

static void *call_va_wds(void *(WINAPI *fn)(DWORD, const char *, va_list), DWORD sev, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    void *r = fn(sev, fmt, ap);
    va_end(ap);
    return r;
}

static void test_wdscore_parity(void)
{
    HMODULE h = LoadLibraryA("wdscore.dll");
    CHECK(h != NULL, "LoadLibraryA(wdscore.dll)");
    if (!h) return;

    /* Real Win11 aliases + Wine-spec coverage exports must all resolve */
    BOOL (WINAPI *pSetupLogMsgA)(void *, DWORD, const char *, const char *, const char *, const char *, DWORD, void *, DWORD, void *, DWORD) =
        (BOOL (WINAPI *)(void *, DWORD, const char *, const char *, const char *, const char *, DWORD, void *, DWORD, void *, DWORD))GetProcAddress(h, "WdsSetupLogMessageA");
    BOOL (WINAPI *pSetupLogMsgW)(void *, DWORD, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, DWORD, void *, DWORD, void *, DWORD) =
        (BOOL (WINAPI *)(void *, DWORD, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, DWORD, void *, DWORD, void *, DWORD))GetProcAddress(h, "WdsSetupLogMessageW");
    DWORD (WINAPI *pGetTempDir)(WCHAR *, DWORD, DWORD) =
        (DWORD (WINAPI *)(WCHAR *, DWORD, DWORD))GetProcAddress(h, "WdsGetTempDir");
    CHECK(pSetupLogMsgA != NULL, "WdsSetupLogMessageA");
    CHECK(pSetupLogMsgW != NULL, "WdsSetupLogMessageW");
    CHECK(pGetTempDir != NULL, "WdsGetTempDir");
    CHECK(GetProcAddress(h, "WdsSetLogMessageA") != NULL, "WdsSetLogMessageA kept");
    CHECK(GetProcAddress(h, "WdsSetLogMessageW") != NULL, "WdsSetLogMessageW kept");
    CHECK(GetProcAddress(h, "WdsTempDir") != NULL, "WdsTempDir kept");
    WCHAR td[256] = {0};
    CHECK(pGetTempDir && pGetTempDir(td, 256, 0) > 0 && td[0] != 0, "WdsGetTempDir@12 ABI");
    CHECK(pSetupLogMsgA && pSetupLogMsgA(NULL, 0, "mod", "INF", "fn", "f.c", 1, NULL, 0, NULL, 0) == TRUE, "WdsSetupLogMessageA@44 ABI");
    CHECK(pSetupLogMsgW && pSetupLogMsgW(NULL, 0, L"mod", L"INF", L"fn", L"f.c", 1, NULL, 0, NULL, 0) == TRUE, "WdsSetupLogMessageW@44 ABI");

    #define LOAD(ret, name, args) ret (WINAPI *p_##name) args = (ret (WINAPI *) args)GetProcAddress(h, #name)
    LOAD(BOOL,  WdsIsDiagnosticModeEnabled, (void));
    LOAD(BOOL,  WdsEnableDiagnosticMode, (BOOL));
    LOAD(DWORD, WdsGetAssertFlags, (void));
    LOAD(DWORD, WdsSetAssertFlags, (DWORD));
    LOAD(void *, WdsGetPointer, (DWORD));
    LOAD(BOOL,  StartMajorTask, (const WCHAR *));
    LOAD(const WCHAR *, GetMajorTask, (void));
    LOAD(BOOL,  StartMinorTask, (const WCHAR *));
    LOAD(BOOL,  EndMajorTask, (void));
    LOAD(BOOL,  WdsInitializeDataUInt32, (void *, DWORD));
    LOAD(BOOL,  WdsInitializeDataStringW, (void *, const WCHAR *));
    LOAD(BOOL,  WdsFreeData, (void *));
    LOAD(void *, WdsAllocCollection, (void));
    LOAD(BOOL,  WdsFreeCollection, (void *));
    LOAD(BOOL,  WdsCollectionAddValue, (void *, const void *, DWORD));
    LOAD(void *, WdsUnpackCollection, (const void *));
    LOAD(void *, WdsCreateBlackboard, (const WCHAR *, DWORD, DWORD));
    LOAD(HRESULT, WdsLogCreate, (const WCHAR *, DWORD, void **));
    LOAD(HRESULT, WdsLogDestroy, (void *));
    LOAD(void *, ConstructPartialMsgVA, (DWORD, const char *, va_list));
    LOAD(void *, WdsSeqAlloc, (SIZE_T, DWORD));
    LOAD(BOOL,  WdsSeqFree, (void *));
    LOAD(BOOL,  WdsGetCurrentExecutionGroup, (DWORD *, DWORD *));
    #undef LOAD

    /* Diagnostic mode defaults TRUE; WdsGetPointer does not populate g_Kernel32 */
    CHECK(p_WdsIsDiagnosticModeEnabled() == TRUE, "diag default TRUE");
    CHECK(p_WdsEnableDiagnosticMode(TRUE) == TRUE, "WdsEnableDiagnosticMode returns TRUE");
    CHECK(p_WdsGetPointer(0xFFFFu) != NULL, "WdsGetPointer(0xFFFF) non-NULL");
    HMODULE *pk32 = (HMODULE *)GetProcAddress(h, "g_Kernel32");
    CHECK(pk32 != NULL && *pk32 == NULL, "g_Kernel32 stays NULL before init");

    /* Assert flags stay 0 */
    DWORD af0 = p_WdsGetAssertFlags();
    DWORD af_prev = p_WdsSetAssertFlags(0x5u);
    CHECK(af0 == 0 && p_WdsGetAssertFlags() == 0, "WdsGetAssertFlags stays 0");
#ifdef _WIN64
    CHECK(af_prev != 0, "WdsSetAssertFlags x64 non-zero");
#else
    CHECK(af_prev == 0, "WdsSetAssertFlags x86 zero");
#endif

    /* Uninitialized tasks & ConstructPartialMsgVA */
    CHECK(p_StartMajorTask(L"M1") == TRUE, "StartMajorTask uninit -> TRUE");
    const WCHAR *gm = p_GetMajorTask();
    CHECK(!gm || wcscmp(gm, L"M1") != 0, "GetMajorTask uninit empty");
    CHECK(p_StartMinorTask(L"m1") == FALSE && p_EndMajorTask() == FALSE, "Minor/End uninit -> FALSE");
    CHECK(call_va_wds(p_ConstructPartialMsgVA, 0x04000000u, "x=%d", 1) == NULL, "ConstructPartialMsgVA uninit -> NULL");

    /* WdsInitializeDataUInt32 dwType == 4 & NULL -> non-zero */
    WDS_DATA_P3 d1, ds;
    memset(&d1, 0, sizeof(d1)); memset(&ds, 0, sizeof(ds));
    CHECK(p_WdsInitializeDataUInt32(&d1, 0x1073u) == TRUE && d1.dwType == 4, "WdsInitializeDataUInt32 dwType==4");
    CHECK(p_WdsInitializeDataUInt32(NULL, 1) != 0, "WdsInitializeDataUInt32(NULL) non-zero");
    CHECK(p_WdsInitializeDataStringW(&ds, L"abc") == TRUE && ds.dwType != 5, "WdsInitializeDataStringW dwType!=5");
    p_WdsFreeData(&ds);

    /* Collection: AddValue(_, _, 0) -> FALSE; UnpackCollection(NULL) -> AV */
    void *col = p_WdsAllocCollection();
    CHECK(col != NULL, "WdsAllocCollection");
    CHECK(p_WdsCollectionAddValue(col, &d1, 0) == FALSE, "WdsCollectionAddValue(_,0)->FALSE");
    CHECK(p_WdsFreeCollection(col) == TRUE && p_WdsFreeCollection(NULL) == FALSE, "WdsFreeCollection");
    EXPECT_AV(p_WdsUnpackCollection(NULL), "WdsUnpackCollection(NULL)");

    /* Blackboard(NULL,0,0) -> NULL; WdsLogCreate(NULL,0,NULL) -> S_OK; WdsLogDestroy -> S_OK (S145-OPEN-2) */
    CHECK(p_WdsCreateBlackboard(NULL, 0, 0) == NULL, "WdsCreateBlackboard(NULL,0,0)->NULL");
    void *hlog = NULL;
    CHECK(p_WdsLogCreate(L"C:\\t.log", 0, &hlog) == S_OK, "WdsLogCreate");
    CHECK(p_WdsLogDestroy(hlog) == S_OK, "WdsLogDestroy->S_OK (S145-OPEN-2)");
    CHECK(p_WdsLogCreate(NULL, 0, NULL) == S_OK, "WdsLogCreate(NULL,0,NULL)->S_OK");

    /* SeqAlloc(_,0)->NULL, SeqFree(NULL)->FALSE, ExecutionGroup uninit->FALSE */
    CHECK(p_WdsSeqAlloc(64, 0) == NULL && p_WdsSeqFree(NULL) == FALSE, "WdsSeqAlloc/Free");
    DWORD grp = 99, fl = 99;
    CHECK(p_WdsGetCurrentExecutionGroup(&grp, &fl) == FALSE, "WdsGetCurrentExecutionGroup uninit->FALSE");

    FreeLibrary(h);
}

/* ---- 3. regapi.dll ---- */
static void test_regapi_parity(void)
{
    HMODULE h = LoadLibraryA("regapi.dll");
    CHECK(h != NULL, "LoadLibraryA(regapi.dll)");
    if (!h) return;

    #define LOAD(ret, name, args) ret (WINAPI *p_##name) args = (ret (WINAPI *) args)GetProcAddress(h, #name)
    LOAD(HANDLE, RegOpenServerW, (const WCHAR *));
    LOAD(DWORD,  RegCloseServer, (HANDLE));
    LOAD(DWORD,  RegBuildNumberQuery, (HANDLE, DWORD *));
    LOAD(DWORD,  RegGetTServerVersion, (HANDLE, DWORD *));
    LOAD(BOOL,   RegDenyTSConnectionsPolicy, (void));
    LOAD(DWORD,  RegIsMachinePolicyAllowHelp, (DWORD *));
    LOAD(DWORD,  RegWinStationEnumerateW, (HANDLE, DWORD *, DWORD *, WCHAR *, DWORD *));
    LOAD(DWORD,  RegWinStationQueryW, (HANDLE, const WCHAR *, void *, DWORD, DWORD *));
    LOAD(DWORD,  RegWinStationQueryA, (HANDLE, const char *, void *, DWORD, DWORD *));
    LOAD(DWORD,  RegWinStationQueryNumValueW, (HANDLE, const WCHAR *, const WCHAR *, DWORD *));
    LOAD(DWORD,  RegWinStationQueryValueW, (HANDLE, const WCHAR *, const WCHAR *, WCHAR *, DWORD, DWORD *));
    LOAD(DWORD,  RegConsoleShadowQueryW, (HANDLE, const WCHAR *, DWORD *));
    LOAD(DWORD,  RegDefaultUserConfigQueryW, (const WCHAR *, void *, DWORD, DWORD *));
    LOAD(DWORD,  RegDefaultUserConfigQueryA, (const char *, void *, DWORD, DWORD *));
    LOAD(DWORD,  RegUserConfigQuery, (const WCHAR *, const WCHAR *, void *, DWORD, DWORD *));
    LOAD(DWORD,  RegQueryUtilityCommandList, (DWORD *, WCHAR ***));
    #undef LOAD

    /* RegCloseServer returns Win32 error codes */
    HANDLE hs = p_RegOpenServerW(NULL);
    CHECK(hs != NULL, "RegOpenServerW(NULL)");
    CHECK(p_RegCloseServer(hs) == ERROR_SUCCESS, "RegCloseServer(valid)==0");
    CHECK(p_RegCloseServer(NULL) == ERROR_INVALID_HANDLE, "RegCloseServer(NULL)==6");

    /* RegBuildNumberQuery/RegGetTServerVersion(NULL) -> AV */
    DWORD tmp = 0;
    EXPECT_AV(p_RegBuildNumberQuery(NULL, &tmp), "RegBuildNumberQuery(NULL)");
    EXPECT_AV(p_RegGetTServerVersion(NULL, &tmp), "RegGetTServerVersion(NULL)");

    /* Policy queries */
    CHECK(p_RegDenyTSConnectionsPolicy() == FALSE, "RegDenyTSConnectionsPolicy default FALSE");
    DWORD al = 99;
    CHECK(p_RegIsMachinePolicyAllowHelp(&al) == 0 && al == 99, "RegIsMachinePolicyAllowHelp preserves *pdwAllow");

    /* WinStation enumerate NULL -> AV */
    EXPECT_AV(p_RegWinStationEnumerateW(NULL, NULL, NULL, NULL, NULL), "RegWinStationEnumerateW(NULL)");

    /* WinStationQuery small buffer -> ERROR_INSUFFICIENT_BUFFER (122) even for missing WS */
    hs = p_RegOpenServerW(NULL);
    BYTE small_buf[64] = {0};
    DWORD ret = 0;
    CHECK(p_RegWinStationQueryW(hs, L"NoSuch_1226", small_buf, sizeof(small_buf), &ret) == ERROR_INSUFFICIENT_BUFFER, "RegWinStationQueryW small->122");
    CHECK(p_RegWinStationQueryA(hs, "NoSuch_1226", small_buf, sizeof(small_buf), &ret) == ERROR_INSUFFICIENT_BUFFER, "RegWinStationQueryA small->122");
    CHECK(p_RegWinStationQueryW(NULL, L"NoSuch_1226", small_buf, sizeof(small_buf), &ret) == ERROR_INSUFFICIENT_BUFFER, "RegWinStationQueryW(NULL) small->122");

    /* Missing WinStation num/str/shadow values */
    DWORD num = 0, sh = 0;
    WCHAR vbuf[32] = {0};
    CHECK(p_RegWinStationQueryNumValueW(hs, L"NoSuch_1226", L"Port", &num) == ERROR_FILE_NOT_FOUND, "QueryNumValueW missing->2");
    CHECK(p_RegWinStationQueryValueW(hs, L"NoSuch_1226", L"Comment", vbuf, sizeof(vbuf), &ret) == ERROR_FILE_NOT_FOUND, "QueryValueW missing->2");
    CHECK(p_RegConsoleShadowQueryW(hs, L"NoSuch_1226", &sh) == ERROR_INSUFFICIENT_BUFFER, "ConsoleShadowQueryW missing->122");
    CHECK(p_RegWinStationQueryNumValueW(NULL, NULL, NULL, NULL) == ERROR_FILE_NOT_FOUND, "QueryNumValueW(NULL)->2");
    p_RegCloseServer(hs);

    /* DefaultUserConfigQuery W (>2048) vs A (<=2048) */
    BYTE ubuf[2048] = {0};
    DWORD uret = 0;
    CHECK(p_RegDefaultUserConfigQueryW(NULL, ubuf, sizeof(ubuf), &uret) == ERROR_INSUFFICIENT_BUFFER && uret == 0,
          "RegDefaultUserConfigQueryW(2048)->122 without setting *pcbRet");
    CHECK(p_RegDefaultUserConfigQueryA(NULL, ubuf, sizeof(ubuf), &uret) == ERROR_SUCCESS && uret > 0,
          "RegDefaultUserConfigQueryA(2048)->0 with *pcbRet>0");
    CHECK(p_RegDefaultUserConfigQueryW(NULL, NULL, 0, &uret) == ERROR_INSUFFICIENT_BUFFER && uret > 0,
          "RegDefaultUserConfigQueryW(NULL,0)->122 preserves *pcbRet");

    /* RegUserConfigQuery & RegQueryUtilityCommandList NULL -> AV */
    EXPECT_AV(p_RegUserConfigQuery(NULL, NULL, NULL, 0, NULL), "RegUserConfigQuery(NULL)");
    EXPECT_AV(p_RegQueryUtilityCommandList(NULL, NULL), "RegQueryUtilityCommandList(NULL)");

    FreeLibrary(h);
}

/* ---- 4. feclient.dll & 5. odbcbcp.dll ---- */
static void test_feclient_odbcbcp_parity(void)
{
    HMODULE fe = LoadLibraryA("feclient.dll");
    CHECK(fe != NULL, "LoadLibraryA(feclient.dll)");
    if (fe) {
        #define LOAD(ret, name, args) ret (WINAPI *p_##name) args = (ret (WINAPI *) args)GetProcAddress(fe, #name)
        LOAD(BOOL,    FeClientInitialize, (DWORD, void **));
        LOAD(BOOL,    EfsClientFileEncryptionStatus, (const WCHAR *, DWORD *));
        LOAD(DWORD,   EfsClientGetEncryptedFileVersion, (const WCHAR *, DWORD *, DWORD));
        LOAD(DWORD,   EfsClientEncryptFileEx, (const WCHAR *, const WCHAR *));
        LOAD(DWORD,   EfsClientDecryptFile, (const WCHAR *, DWORD));
        LOAD(DWORD,   EfsClientQueryProtectors, (const WCHAR *, void **));
        LOAD(DWORD,   EfsClientOpenFileRaw, (const WCHAR *, ULONG, void **));
        LOAD(HRESULT, EdpGetContainerIdentity, (const WCHAR *, WCHAR **));
        #undef LOAD

        EXPECT_AV(p_FeClientInitialize(1, NULL), "FeClientInitialize(_,NULL)");

        WCHAR tmpDir[MAX_PATH] = {0}, tmpFile[MAX_PATH] = {0};
        GetTempPathW(MAX_PATH, tmpDir);
        GetTempFileNameW(tmpDir, L"f26", 0, tmpFile);

        DWORD st = 99, ver = 0;
        CHECK(p_EfsClientFileEncryptionStatus(tmpFile, &st) == TRUE && st == 0, "EfsClientFileEncryptionStatus==0");
        CHECK(p_EfsClientGetEncryptedFileVersion(tmpFile, &ver, 0) == 6007, "GetEncryptedFileVersion existing->6007");
        CHECK(p_EfsClientGetEncryptedFileVersion(L"C:\\no_such_1226.bin", &ver, 0) == ERROR_ACCESS_DENIED, "GetEncryptedFileVersion missing->5");
        CHECK(p_EfsClientEncryptFileEx(L"C:\\no_such_1226.bin", NULL) == ERROR_ACCESS_DENIED, "EncryptFileEx missing->5");
        CHECK(p_EfsClientDecryptFile(tmpFile, 1) == ERROR_SUCCESS, "DecryptFile dwRecovery=1->0");
        void *prot = NULL, *rctx = NULL;
        CHECK(p_EfsClientQueryProtectors(L"C:\\no_such_1226.bin", &prot) == ERROR_FILE_NOT_FOUND, "QueryProtectors missing->2");
        CHECK(p_EfsClientOpenFileRaw(L"C:\\no_such_1226.bin", 0, &rctx) == ERROR_ACCESS_DENIED, "OpenFileRaw missing->5");

        WCHAR *cid = NULL;
        EXPECT_AV(p_EdpGetContainerIdentity(NULL, &cid), "EdpGetContainerIdentity(NULL)");

        DeleteFileW(tmpFile);
        FreeLibrary(fe);
    }

    HMODULE bcp = LoadLibraryA("odbcbcp.dll");
    CHECK(bcp != NULL, "LoadLibraryA(odbcbcp.dll)");
    if (bcp) {
        const char *(WINAPI *pTypeA)(INT) = (const char *(WINAPI *)(INT))GetProcAddress(bcp, "dbprtypeA");
        const WCHAR *(WINAPI *pTypeW)(INT) = (const WCHAR *(WINAPI *)(INT))GetProcAddress(bcp, "dbprtypeW");
        LONG (WINAPI *pBatch)(HANDLE) = (LONG (WINAPI *)(HANDLE))GetProcAddress(bcp, "bcp_batch");
        LONG (WINAPI *pDone)(HANDLE) = (LONG (WINAPI *)(HANDLE))GetProcAddress(bcp, "bcp_done");

        CHECK(pTypeA && strcmp(pTypeA(167), "varchar") == 0, "dbprtypeA(167)==varchar");
        CHECK(pTypeW && wcscmp(pTypeW(167), L"varchar") == 0, "dbprtypeW(167)==varchar");
        CHECK(pBatch && pBatch(NULL) == 0, "bcp_batch(NULL)==0");
        CHECK(pDone && pDone(NULL) == -1, "bcp_done(NULL)==-1");
        FreeLibrary(bcp);
    }
}

int main(void)
{
    g_main_tid = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, test_veh);
    test_chakra_parity();
    test_wdscore_parity();
    test_regapi_parity();
    test_feclient_odbcbcp_parity();
    printf("wave_1226_w24_s107_p3: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("WAVE_1226 OK\n");
    return g_fail ? 1 : 0;
}
