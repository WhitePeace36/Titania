/*
 * Phase 2 Wave 2I — P4 Tail Burn-Down Wave 1 regression test:
 * Pins all 99 newly implemented exports across 16 P4 satellite DLLs:
 *   rtutils (46), winbrand (14), cryptdll (8), mscat32 (6), pidgen (5),
 *   winnls32 (5), odbc32 (4), winsqlite3 (2), mmcndmgr (2), ctl3d32 (1),
 *   gameux (1), joy.cpl (1), mprapi (1), msctfmonitor (1), odbccu32 (1), wnaspi32 (1).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

typedef struct {
    void *Flink;
    void *Blink;
} RT_LIST_ENTRY;

typedef VOID (WINAPI *WORKERFUNCTION_T)(PVOID);

typedef struct {
    int64_t te_Timeout;
    WORKERFUNCTION_T te_Function;
    PVOID te_Context;
    DWORD te_ContextSz;
    BOOL te_RunInServer;
    DWORD te_Status;
    DWORD te_ServerId;
    void *teP_wte;
    RT_LIST_ENTRY te_ServerLinks;
    RT_LIST_ENTRY te_Links;
    BOOL te_Flag;
    DWORD te_TimerId;
} WT_TIMER_ENTRY_T;

typedef struct {
    HANDLE ee_Event;
    BOOL ee_bManualReset;
    BOOL ee_bInitialState;
    BOOL ee_bDeleteEvent;
    DWORD ee_Status;
    BOOL ee_bHighPriority;
    RT_LIST_ENTRY eeL_wi;
    BOOL ee_bSignalSingle;
    BOOL ee_bOwnerSelf;
    INT ee_ArrayIndex;
    DWORD ee_ServerId;
    void *eeP_wte;
    RT_LIST_ENTRY ee_ServerLinks;
    RT_LIST_ENTRY ee_Links;
    DWORD ee_RefCount;
    BOOL ee_bFlag;
    DWORD ee_EventId;
} WT_EVENT_ENTRY_T;

typedef struct {
    DWORD dwProtocolId;
    WCHAR wszProtocol[41];
    WCHAR wszDLLName[49];
} MPR_PROTOCOL_0_T;

static volatile LONG g_work_ran = 0;
static HANDLE g_work_done_ev = NULL;

static VOID WINAPI test_worker_cb(PVOID ctx)
{
    LONG *p = (LONG *)ctx;
    if (p) InterlockedIncrement(p);
    if (g_work_done_ev) SetEvent(g_work_done_ev);
}

static VOID WINAPI dummy_io_cb(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    (void)err; (void)bytes; (void)ov;
}

typedef DWORD (WINAPI *fn_TraceVprintfExA)(DWORD, DWORD, LPCSTR, va_list);
typedef DWORD (WINAPI *fn_TraceVprintfExW)(DWORD, DWORD, LPCWSTR, va_list);
typedef VOID  (WINAPI *fn_RouterLogEventValistExA)(HANDLE, DWORD, DWORD, DWORD, LPCSTR, va_list);
typedef VOID  (WINAPI *fn_RouterLogEventValistExW)(HANDLE, DWORD, DWORD, DWORD, LPCWSTR, va_list);

static DWORD call_vprintf_a(fn_TraceVprintfExA fn, DWORD id, DWORD fl, LPCSTR fmt, ...)
{
    va_list ap; va_start(ap, fmt);
    DWORD r = fn(id, fl, fmt, ap);
    va_end(ap);
    return r;
}

static DWORD call_vprintf_w(fn_TraceVprintfExW fn, DWORD id, DWORD fl, LPCWSTR fmt, ...)
{
    va_list ap; va_start(ap, fmt);
    DWORD r = fn(id, fl, fmt, ap);
    va_end(ap);
    return r;
}

static void call_rlog_va_a(fn_RouterLogEventValistExA fn, HANDLE h, LPCSTR fmt, ...)
{
    va_list ap; va_start(ap, fmt);
    fn(h, 1, 0, 100, fmt, ap);
    va_end(ap);
}

static void call_rlog_va_w(fn_RouterLogEventValistExW fn, HANDLE h, LPCWSTR fmt, ...)
{
    va_list ap; va_start(ap, fmt);
    fn(h, 1, 0, 100, fmt, ap);
    va_end(ap);
}

static void test_rtutils(void)
{
    HMODULE h = LoadLibraryA("rtutils.dll");
    CHECK(h != NULL, "LoadLibraryA(rtutils.dll)");
    if (!h) return;

    typedef DWORD (WINAPI *reg_a_t)(LPCSTR, DWORD);
    typedef DWORD (WINAPI *dereg_a_t)(DWORD);
    typedef DWORD (WINAPI *getcon_a_t)(DWORD, HANDLE *);
    typedef DWORD (__cdecl *printf_a_t)(DWORD, LPCSTR, ...);
    typedef DWORD (__cdecl *printf_w_t)(DWORD, LPCWSTR, ...);
    typedef DWORD (__cdecl *printfex_a_t)(DWORD, DWORD, LPCSTR, ...);
    typedef DWORD (__cdecl *printfex_w_t)(DWORD, DWORD, LPCWSTR, ...);
    typedef DWORD (WINAPI *dump_a_t)(DWORD, DWORD, LPBYTE, DWORD, DWORD, BOOL, LPCSTR);
    typedef DWORD (WINAPI *dump_w_t)(DWORD, DWORD, LPBYTE, DWORD, DWORD, BOOL, LPCWSTR);

    reg_a_t pRegA = (reg_a_t)GetProcAddress(h, "TraceRegisterExA");
    dereg_a_t pDeregA = (dereg_a_t)GetProcAddress(h, "TraceDeregisterA");
    getcon_a_t pGetConA = (getcon_a_t)GetProcAddress(h, "TraceGetConsoleA");
    getcon_a_t pGetConW = (getcon_a_t)GetProcAddress(h, "TraceGetConsoleW");
    printf_a_t pPrintfA = (printf_a_t)GetProcAddress(h, "TracePrintfA");
    printf_w_t pPrintfW = (printf_w_t)GetProcAddress(h, "TracePrintfW");
    printfex_a_t pPrintfExA = (printfex_a_t)GetProcAddress(h, "TracePrintfExA");
    printfex_w_t pPrintfExW = (printfex_w_t)GetProcAddress(h, "TracePrintfExW");
    fn_TraceVprintfExA pVprintfExA = (fn_TraceVprintfExA)GetProcAddress(h, "TraceVprintfExA");
    fn_TraceVprintfExW pVprintfExW = (fn_TraceVprintfExW)GetProcAddress(h, "TraceVprintfExW");
    dump_a_t pDumpA = (dump_a_t)GetProcAddress(h, "TraceDumpExA");
    dump_w_t pDumpW = (dump_w_t)GetProcAddress(h, "TraceDumpExW");

    CHECK(pRegA && pDeregA && pGetConA && pGetConW && pPrintfA && pPrintfW &&
          pPrintfExA && pPrintfExW && pVprintfExA && pVprintfExW && pDumpA && pDumpW,
          "rtutils tracing exports resolved");

    DWORD tid = pRegA("TestClient", 2 /* TRACE_USE_CONSOLE */);
    CHECK(tid != 0xFFFFFFFFu, "TraceRegisterExA valid");
    HANDLE hCon = (HANDLE)(uintptr_t)0xDEAD;
    CHECK(pGetConA(tid, &hCon) == 0, "TraceGetConsoleA valid");
    CHECK(pGetConW(tid, &hCon) == 0, "TraceGetConsoleW valid");
    CHECK(pGetConA(tid, NULL) == ERROR_INVALID_PARAMETER, "TraceGetConsoleA NULL out");
    CHECK(pGetConA(999999u, &hCon) == ERROR_INVALID_PARAMETER, "TraceGetConsoleA bad ID");

    CHECK(pPrintfA(tid, "hello %d %s", 42, "world") == 0, "TracePrintfA valid");
    CHECK(pPrintfW(tid, L"hello %d %s", 42, L"world") == 0, "TracePrintfW valid");
    CHECK(pPrintfExA(tid, 1, "ex %u", 7u) == 0, "TracePrintfExA valid");
    CHECK(pPrintfExW(tid, 1, L"ex %u", 7u) == 0, "TracePrintfExW valid");
    /* Review #2: bad %s pointer, %n format, and NULL/unmapped va_list must never crash or abort */
    int n_guard = 0x5A5A5A5A;
    CHECK(pPrintfA(tid, "bad %s %n", (const char *)(uintptr_t)0x1234, &n_guard) == 0 && n_guard == 0x5A5A5A5A,
          "TracePrintfA bad %%s and %%n safe");
    CHECK(pPrintfW(tid, L"bad %s %n", (const WCHAR *)(uintptr_t)0x1234, &n_guard) == 0 && n_guard == 0x5A5A5A5A,
          "TracePrintfW bad %%s and %%n safe");
    CHECK(pPrintfA(tid, "mod %Fn %Nn %*1n", &n_guard, &n_guard, 1, &n_guard) == 0 && n_guard == 0x5A5A5A5A,
          "TracePrintfA %%Fn/%%Nn/%%*1n neutralized");
    char buf512[513]; memset(buf512, 'A', 512); buf512[512] = 0;
    CHECK(pPrintfA(tid, "%s", buf512) == 0, "TracePrintfA exact 512-byte output safe");
    CHECK(pVprintfExA(tid, 0, "va %d %s", (va_list)0) == 0, "TraceVprintfExA NULL va_list safe");
    CHECK(pVprintfExW(tid, 0, L"va %d %s", (va_list)(uintptr_t)0x1234) == 0, "TraceVprintfExW bad va_list safe");
    CHECK(pPrintfA(tid, NULL) == ERROR_INVALID_PARAMETER, "TracePrintfA NULL fmt");
    CHECK(pPrintfW(999999u, L"x") == ERROR_INVALID_PARAMETER, "TracePrintfW bad ID");
    CHECK(call_vprintf_a(pVprintfExA, tid, 0, "va %d", 9) == 0, "TraceVprintfExA valid");
    CHECK(call_vprintf_w(pVprintfExW, tid, 0, L"va %d", 9) == 0, "TraceVprintfExW valid");

    BYTE sample[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    CHECK(pDumpA(tid, 0, sample, 8, 4, TRUE, "PFX") == 0, "TraceDumpExA valid");
    CHECK(pDumpW(tid, 0, sample, 8, 2, FALSE, L"PFX") == 0, "TraceDumpExW valid");
    CHECK(pDumpA(tid, 0, NULL, 8, 1, FALSE, NULL) == ERROR_INVALID_PARAMETER, "TraceDumpExA NULL buf");
    CHECK(pDumpW(tid, 0, sample, 8, 3, FALSE, NULL) == ERROR_INVALID_PARAMETER, "TraceDumpExW bad group");
    CHECK(pDeregA(tid) == 0, "TraceDeregisterA");

    /* RouterLog & LogError/LogEvent/RouterAssert */
    typedef HANDLE (WINAPI *rl_rega_t)(LPCSTR);
    typedef HANDLE (WINAPI *rl_regw_t)(LPCWSTR);
    typedef VOID (WINAPI *rl_dereg_t)(HANDLE);
    typedef VOID (WINAPI *rl_eva_t)(HANDLE, DWORD, DWORD, DWORD, LPSTR *, DWORD);
    typedef VOID (WINAPI *rl_evw_t)(HANDLE, DWORD, DWORD, DWORD, LPWSTR *, DWORD);
    typedef VOID (WINAPI *rl_evda_t)(HANDLE, DWORD, DWORD, DWORD, LPSTR *, DWORD, LPBYTE);
    typedef VOID (WINAPI *rl_evdw_t)(HANDLE, DWORD, DWORD, DWORD, LPWSTR *, DWORD, LPBYTE);
    typedef VOID (WINAPI *rl_evsa_t)(HANDLE, DWORD, DWORD, DWORD, LPSTR *, DWORD, DWORD);
    typedef VOID (WINAPI *rl_evsw_t)(HANDLE, DWORD, DWORD, DWORD, LPWSTR *, DWORD, DWORD);
    typedef VOID (__cdecl *rl_evexa_t)(HANDLE, DWORD, DWORD, DWORD, LPCSTR, ...);
    typedef VOID (__cdecl *rl_evexw_t)(HANDLE, DWORD, DWORD, DWORD, LPCWSTR, ...);
    typedef VOID (WINAPI *loge_a_t)(DWORD, DWORD, LPSTR *, DWORD);
    typedef VOID (WINAPI *loge_w_t)(DWORD, DWORD, LPWSTR *, DWORD);
    typedef VOID (WINAPI *logv_a_t)(DWORD, DWORD, DWORD, LPSTR *);
    typedef VOID (WINAPI *logv_w_t)(DWORD, DWORD, DWORD, LPWSTR *);
    typedef VOID (WINAPI *rassert_t)(LPSTR, LPSTR, DWORD, LPSTR);

    rl_rega_t pRlRegA = (rl_rega_t)GetProcAddress(h, "RouterLogRegisterA");
    rl_regw_t pRlRegW = (rl_regw_t)GetProcAddress(h, "RouterLogRegisterW");
    rl_dereg_t pRlDeregA = (rl_dereg_t)GetProcAddress(h, "RouterLogDeregisterA");
    rl_dereg_t pRlDeregW = (rl_dereg_t)GetProcAddress(h, "RouterLogDeregisterW");
    rl_eva_t pRlEvA = (rl_eva_t)GetProcAddress(h, "RouterLogEventA");
    rl_evw_t pRlEvW = (rl_evw_t)GetProcAddress(h, "RouterLogEventW");
    rl_evda_t pRlEvDA = (rl_evda_t)GetProcAddress(h, "RouterLogEventDataA");
    rl_evdw_t pRlEvDW = (rl_evdw_t)GetProcAddress(h, "RouterLogEventDataW");
    rl_evsa_t pRlEvSA = (rl_evsa_t)GetProcAddress(h, "RouterLogEventStringA");
    rl_evsw_t pRlEvSW = (rl_evsw_t)GetProcAddress(h, "RouterLogEventStringW");
    rl_evexa_t pRlEvExA = (rl_evexa_t)GetProcAddress(h, "RouterLogEventExA");
    rl_evexw_t pRlEvExW = (rl_evexw_t)GetProcAddress(h, "RouterLogEventExW");
    fn_RouterLogEventValistExA pRlVaA = (fn_RouterLogEventValistExA)GetProcAddress(h, "RouterLogEventValistExA");
    fn_RouterLogEventValistExW pRlVaW = (fn_RouterLogEventValistExW)GetProcAddress(h, "RouterLogEventValistExW");
    loge_a_t pLogErrA = (loge_a_t)GetProcAddress(h, "LogErrorA");
    loge_w_t pLogErrW = (loge_w_t)GetProcAddress(h, "LogErrorW");
    logv_a_t pLogEvA = (logv_a_t)GetProcAddress(h, "LogEventA");
    logv_w_t pLogEvW = (logv_w_t)GetProcAddress(h, "LogEventW");
    rassert_t pAssert = (rassert_t)GetProcAddress(h, "RouterAssert");

    CHECK(pRlRegA && pRlRegW && pRlDeregA && pRlDeregW && pRlEvA && pRlEvW &&
          pRlEvDA && pRlEvDW && pRlEvSA && pRlEvSW && pRlEvExA && pRlEvExW &&
          pRlVaA && pRlVaW && pLogErrA && pLogErrW && pLogEvA && pLogEvW && pAssert,
          "rtutils RouterLog/Log*/Assert exports resolved");

    CHECK(pRlRegA(NULL) == NULL, "RouterLogRegisterA(NULL) fails");
    CHECK(pRlRegW(L"") == NULL, "RouterLogRegisterW(empty) fails");
    HANDLE hLogA = pRlRegA("TestRouterA");
    HANDLE hLogW = pRlRegW(L"TestRouterW");
    CHECK(hLogA != NULL && hLogW != NULL && hLogA != hLogW, "RouterLogRegisterA/W distinct handles");
    LPSTR subsA[1] = { (LPSTR)"subA" };
    LPWSTR subsW[1] = { (LPWSTR)L"subW" };
    pRlEvA(hLogA, 1, 100, 1, subsA, 0);
    pRlEvW(hLogW, 1, 100, 1, subsW, 0);
    pRlEvDA(hLogA, 1, 101, 1, subsA, 4, sample);
    pRlEvDW(hLogW, 1, 101, 1, subsW, 4, sample);
    pRlEvSA(hLogA, 1, 102, 1, subsA, 5, 0);
    pRlEvSW(hLogW, 1, 102, 1, subsW, 5, 0);
    pRlEvExA(hLogA, 1, 0, 103, "fmt %d", 123);
    pRlEvExW(hLogW, 1, 0, 103, L"fmt %d", 123);
    call_rlog_va_a(pRlVaA, hLogA, "va %s", "ok");
    call_rlog_va_w(pRlVaW, hLogW, L"va %s", L"ok");
    pLogErrA(1, 1, subsA, 5);
    pLogErrW(1, 1, subsW, 5);
    pLogEvA(1, 2, 1, subsA);
    pLogEvW(1, 2, 1, subsW);
    pAssert((LPSTR)"x != 0", (LPSTR)"test.c", 10, (LPSTR)"msg");
    pRlDeregA(hLogA);
    pRlDeregW(hLogW);
    pRlDeregA(NULL);

    /* MprSetupProtocolEnum / Free */
    typedef DWORD (WINAPI *mpr_enum_t)(DWORD, LPBYTE *, LPDWORD);
    typedef DWORD (WINAPI *mpr_free_t)(LPVOID);
    mpr_enum_t pMprEnum = (mpr_enum_t)GetProcAddress(h, "MprSetupProtocolEnum");
    mpr_free_t pMprFree = (mpr_free_t)GetProcAddress(h, "MprSetupProtocolFree");
    CHECK(pMprEnum && pMprFree, "MprSetupProtocolEnum/Free resolved");
    LPBYTE pProtoBuf = NULL;
    DWORD nProto = 0;
    CHECK(pMprEnum(0x21u, NULL, &nProto) == ERROR_INVALID_PARAMETER, "MprSetupProtocolEnum NULL buf");
    CHECK(pMprEnum(0x21u, &pProtoBuf, &nProto) == 0 && nProto == 2 && pProtoBuf != NULL, "MprSetupProtocolEnum PID_IP");
    if (pProtoBuf) {
        MPR_PROTOCOL_0_T *p0 = (MPR_PROTOCOL_0_T *)pProtoBuf;
        CHECK(p0[0].dwProtocolId == 8u && wcscmp(p0[0].wszProtocol, L"IPRIP2") == 0, "MPR_PROTOCOL_0[0]");
        CHECK(pMprFree(pProtoBuf) == 0, "MprSetupProtocolFree valid");
        CHECK(pMprFree(pProtoBuf) == ERROR_INVALID_PARAMETER, "MprSetupProtocolFree double-free rejected");
    }
    CHECK(pMprFree(NULL) == ERROR_INVALID_PARAMETER, "MprSetupProtocolFree NULL");

    /* QueueWorkItem + SetIoCompletionProc */
    typedef DWORD (WINAPI *qwi_t)(WORKERFUNCTION_T, PVOID, BOOL);
    typedef DWORD (WINAPI *siocp_t)(HANDLE, LPOVERLAPPED_COMPLETION_ROUTINE);
    qwi_t pQwi = (qwi_t)GetProcAddress(h, "QueueWorkItem");
    siocp_t pSiocp = (siocp_t)GetProcAddress(h, "SetIoCompletionProc");
    CHECK(pQwi && pSiocp, "QueueWorkItem/SetIoCompletionProc resolved");
    CHECK(pQwi(NULL, NULL, FALSE) == ERROR_INVALID_PARAMETER, "QueueWorkItem NULL fn");
    /* Review #5: unmapped guest callbacks rejected synchronously */
    CHECK(pQwi((WORKERFUNCTION_T)(uintptr_t)0x1234, NULL, FALSE) == ERROR_INVALID_PARAMETER,
          "QueueWorkItem unmapped fn rejected");
    g_work_ran = 0;
    g_work_done_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(pQwi(test_worker_cb, (PVOID)&g_work_ran, FALSE) == 0, "QueueWorkItem valid");
    if (g_work_done_ev) {
        CHECK(WaitForSingleObject(g_work_done_ev, 5000) == WAIT_OBJECT_0 && g_work_ran == 1,
              "QueueWorkItem actually executed callback");
        CloseHandle(g_work_done_ev);
        g_work_done_ev = NULL;
    }
    CHECK(pSiocp(NULL, dummy_io_cb) == ERROR_INVALID_PARAMETER, "SetIoCompletionProc NULL handle");
    CHECK(pSiocp(INVALID_HANDLE_VALUE, dummy_io_cb) == ERROR_INVALID_PARAMETER, "SetIoCompletionProc INVALID_HANDLE");
    HANDLE hTmpEv = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(pSiocp(hTmpEv, (LPOVERLAPPED_COMPLETION_ROUTINE)(uintptr_t)0x1234) == ERROR_INVALID_PARAMETER,
          "SetIoCompletionProc unmapped cb rejected");
    if (hTmpEv) CloseHandle(hTmpEv);

    /* WaitEvent / WaitEventBinding / WaitTimer / WTFree / DebugPrint */
    typedef WT_EVENT_ENTRY_T *(WINAPI *cwe_t)(HANDLE, LPSECURITY_ATTRIBUTES, BOOL, BOOL, LPCWSTR, BOOL, WORKERFUNCTION_T, PVOID, DWORD, BOOL);
    typedef void *(WINAPI *cweb_t)(WT_EVENT_ENTRY_T *, WORKERFUNCTION_T, PVOID, DWORD, BOOL);
    typedef WT_TIMER_ENTRY_T *(WINAPI *cwt_t)(WORKERFUNCTION_T, PVOID, DWORD, BOOL);
    typedef DWORD (WINAPI *rweb_t)(void *);
    typedef DWORD (WINAPI *rwet_t)(RT_LIST_ENTRY *, RT_LIST_ENTRY *);
    typedef DWORD (WINAPI *uwt_t)(WT_TIMER_ENTRY_T *, int64_t *);
    typedef VOID (WINAPI *wtfe_t)(WT_EVENT_ENTRY_T *);
    typedef VOID (WINAPI *wtft_t)(WT_TIMER_ENTRY_T *);
    typedef VOID (WINAPI *dpwt_t)(DWORD);

    cwe_t pCwe = (cwe_t)GetProcAddress(h, "CreateWaitEvent");
    cweb_t pCweb = (cweb_t)GetProcAddress(h, "CreateWaitEventBinding");
    cwt_t pCwt = (cwt_t)GetProcAddress(h, "CreateWaitTimer");
    rweb_t pRegBind = (rweb_t)GetProcAddress(h, "RegisterWaitEventBinding");
    rweb_t pDeregBind = (rweb_t)GetProcAddress(h, "DeRegisterWaitEventBinding");
    rweb_t pDeregBindSelf = (rweb_t)GetProcAddress(h, "DeRegisterWaitEventBindingSelf");
    rwet_t pRegET = (rwet_t)GetProcAddress(h, "RegisterWaitEventsTimers");
    rwet_t pDeregET = (rwet_t)GetProcAddress(h, "DeRegisterWaitEventsTimers");
    rwet_t pDeregETSelf = (rwet_t)GetProcAddress(h, "DeRegisterWaitEventsTimersSelf");
    uwt_t pUpdTimer = (uwt_t)GetProcAddress(h, "UpdateWaitTimer");
    wtfe_t pFreeEv = (wtfe_t)GetProcAddress(h, "WTFreeEvent");
    wtft_t pFreeTm = (wtft_t)GetProcAddress(h, "WTFreeTimer");
    dpwt_t pDbgWt = (dpwt_t)GetProcAddress(h, "DebugPrintWaitWorkerThreads");

    CHECK(pCwe && pCweb && pCwt && pRegBind && pDeregBind && pDeregBindSelf &&
          pRegET && pDeregET && pDeregETSelf && pUpdTimer && pFreeEv && pFreeTm && pDbgWt,
          "rtutils Wait* exports resolved");

    DWORD ctxData = 0x12345678u;
    WT_EVENT_ENTRY_T *ev = pCwe(NULL, NULL, TRUE, FALSE, NULL, FALSE, NULL, NULL, 0, FALSE);
    CHECK(ev != NULL && ev->ee_Event != NULL && ev->ee_bDeleteEvent == TRUE, "CreateWaitEvent");
    void *b1 = pCweb(ev, test_worker_cb, &ctxData, sizeof(ctxData), FALSE);
    void *b2 = pCweb(ev, test_worker_cb, NULL, 0, FALSE);
    CHECK(b1 != NULL && b2 != NULL, "CreateWaitEventBinding");
    CHECK(pRegBind(b1) == 0 && pDeregBind(b1) == 0, "Register/DeRegisterWaitEventBinding");
    /* Review #3: corrupt guest wi_Links before DeRegisterWaitEventBinding must not fault under lock */
    if (b2) {
        typedef struct {
            WORKERFUNCTION_T wi_Function; PVOID wi_Context; DWORD wi_ContextSz; BOOL wi_RunInServer;
            WT_EVENT_ENTRY_T *wiP_ee; RT_LIST_ENTRY wi_ServerLinks; RT_LIST_ENTRY wi_Links;
        } WT_WORK_ITEM_T;
        WT_WORK_ITEM_T *wi2 = (WT_WORK_ITEM_T *)b2;
        wi2->wi_Links.Flink = (void *)(uintptr_t)0xDEAD1000u;
        wi2->wi_Links.Blink = (void *)(uintptr_t)0xDEAD2000u;
    }
    CHECK(pRegBind(b2) == 0 && pDeregBindSelf(b2) == 0, "Register/DeRegisterWaitEventBindingSelf corrupted wi_Links safe");
    CHECK(pRegBind(NULL) == ERROR_INVALID_PARAMETER, "RegisterWaitEventBinding NULL");

    WT_TIMER_ENTRY_T *tm = pCwt(test_worker_cb, &ctxData, sizeof(ctxData), FALSE);
    CHECK(tm != NULL && tm->te_Status == 3u, "CreateWaitTimer inactive");
    int64_t due = 5000000LL;
    CHECK(pUpdTimer(tm, &due) == 0 && tm->te_Timeout == due && tm->te_Status == 4u, "UpdateWaitTimer");
    CHECK(pUpdTimer(NULL, &due) == ERROR_INVALID_PARAMETER, "UpdateWaitTimer NULL");

    RT_LIST_ENTRY evHead, tmHead;
    evHead.Flink = &ev->ee_Links; evHead.Blink = &ev->ee_Links;
    ev->ee_Links.Flink = &evHead; ev->ee_Links.Blink = &evHead;
    tmHead.Flink = &tm->te_Links; tmHead.Blink = &tm->te_Links;
    tm->te_Links.Flink = &tmHead; tm->te_Links.Blink = &tmHead;
    CHECK(pRegET(&evHead, &tmHead) == 0, "RegisterWaitEventsTimers");
    pDbgWt(0xFFu);
    CHECK(pDeregET(&evHead, &tmHead) == 0 && tm->te_Status == 3u, "DeRegisterWaitEventsTimers");
    CHECK(pDeregETSelf(&evHead, &tmHead) == 0, "DeRegisterWaitEventsTimersSelf");
    CHECK(pRegET(NULL, NULL) == ERROR_INVALID_PARAMETER, "RegisterWaitEventsTimers NULL/NULL");
    pFreeEv(ev);
    /* Review #4: binding to a freed event is rejected */
    CHECK(pCweb(ev, test_worker_cb, NULL, 0, FALSE) == NULL, "CreateWaitEventBinding freed event rejected");
    pFreeTm(tm);
    pFreeEv(NULL);
    pFreeTm(NULL);
}

static void test_winbrand(void)
{
    HMODULE h = LoadLibraryA("winbrand.dll");
    CHECK(h != NULL, "LoadLibraryA(winbrand.dll)");
    if (!h) return;

    typedef LPWSTR (WINAPI *fmt_ed_t)(LPCWSTR, LPCWSTR, DWORD);
    typedef int (WINAPI *load_str_t)(LPCWSTR, UINT, LPWSTR, int);
    typedef int (WINAPI *load_str_ed_t)(LPCWSTR, UINT, LPCWSTR, LPWSTR, int, DWORD);
    typedef int (WINAPI *load_nstr_ed_t)(LPCWSTR, UINT, LPCWSTR, LPWSTR, int);
    typedef HANDLE (WINAPI *load_img_t)(LPCWSTR, UINT, UINT, int, int, UINT);
    typedef HBITMAP (WINAPI *load_bmp_t)(LPCWSTR, UINT);
    typedef HICON (WINAPI *load_ico_t)(LPCWSTR, UINT);
    typedef HCURSOR (WINAPI *load_cur_t)(LPCWSTR, UINT);
    typedef HINSTANCE (WINAPI *get_hinst_t)(LPCWSTR);
    typedef HRESULT (WINAPI *eula_path_t)(LPWSTR *);
    typedef HRESULT (WINAPI *get_eula_t)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, LPWSTR *);
    typedef HRESULT (WINAPI *get_eula_ex_t)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, DWORD, LPWSTR *);
    typedef HRESULT (WINAPI *inst_eula_t)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD);

    fmt_ed_t pFmtEd = (fmt_ed_t)GetProcAddress(h, "BrandingFormatStringForEdition");
    load_str_t pLoadStr = (load_str_t)GetProcAddress(h, "BrandingLoadString");
    load_str_ed_t pLoadStrEd = (load_str_ed_t)GetProcAddress(h, "BrandingLoadStringForEdition");
    load_nstr_ed_t pLoadNStrEd = (load_nstr_ed_t)GetProcAddress(h, "BrandingLoadNeutralStringForEdition");
    load_img_t pLoadImg = (load_img_t)GetProcAddress(h, "BrandingLoadImage");
    load_bmp_t pLoadBmp = (load_bmp_t)GetProcAddress(h, "BrandingLoadBitmap");
    load_ico_t pLoadIco = (load_ico_t)GetProcAddress(h, "BrandingLoadIcon");
    load_cur_t pLoadCur = (load_cur_t)GetProcAddress(h, "BrandingLoadCursor");
    get_hinst_t pGetHinst = (get_hinst_t)GetProcAddress(h, "GetHinstanceByNamespace");
    get_hinst_t pGetHinstCap = (get_hinst_t)GetProcAddress(h, "GetHinstanceByNameSpace");
    eula_path_t pGetInst = (eula_path_t)GetProcAddress(h, "GetInstalledEULAPath");
    eula_path_t pGetCurLang = (eula_path_t)GetProcAddress(h, "GetEULAInCurrentUILanguage");
    get_eula_t pGetEula = (get_eula_t)GetProcAddress(h, "GetEULAFile");
    get_eula_ex_t pGetEulaEx = (get_eula_ex_t)GetProcAddress(h, "GetEULAFileEx");
    inst_eula_t pInstEula = (inst_eula_t)GetProcAddress(h, "InstallEULA");

    CHECK(pFmtEd && pLoadStr && pLoadStrEd && pLoadNStrEd && pLoadImg && pLoadBmp &&
          pLoadIco && pLoadCur && pGetHinst && pGetInst && pGetCurLang && pGetEula &&
          pGetEulaEx && pInstEula, "winbrand 14 exports resolved");

    LPWSTR s = pFmtEd(L"%WINDOWS_LONG%", L"Enterprise", 0);
    CHECK(s != NULL && wcscmp(s, L"Microsoft Windows 11 Enterprise") == 0, "BrandingFormatStringForEdition");
    if (s) GlobalFree(s);
    CHECK(pFmtEd(NULL, L"Pro", 0) == NULL, "BrandingFormatStringForEdition NULL");

    WCHAR buf[128] = {0};
    CHECK(pLoadStr(L"Basebrd", 10, buf, 128) > 0 && wcscmp(buf, L"Windows 11") == 0, "BrandingLoadString");
    CHECK(pLoadStr(NULL, 10, buf, 128) == 0, "BrandingLoadString NULL brand");
    CHECK(pLoadStrEd(L"Basebrd", 11, L"Enterprise", buf, 128, 0) > 0 &&
          wcscmp(buf, L"Microsoft Windows 11 Enterprise") == 0, "BrandingLoadStringForEdition");
    CHECK(pLoadNStrEd(L"Basebrd", 12, L"Education", buf, 128) > 0 &&
          wcscmp(buf, L"Windows 11 Education") == 0, "BrandingLoadNeutralStringForEdition");

    HBITMAP hbm = pLoadBmp(L"Basebrd", 100);
    CHECK(hbm != NULL, "BrandingLoadBitmap");
    if (hbm) DeleteObject(hbm);
    HBITMAP hbm2 = (HBITMAP)pLoadImg(L"Basebrd", 100, IMAGE_BITMAP, 16, 16, 0);
    CHECK(hbm2 != NULL, "BrandingLoadImage BITMAP");
    if (hbm2) DeleteObject(hbm2);
    CHECK(pLoadImg(NULL, 100, IMAGE_BITMAP, 16, 16, 0) == NULL, "BrandingLoadImage NULL brand");
    CHECK(pLoadIco(L"Basebrd", 100) != NULL, "BrandingLoadIcon");
    CHECK(pLoadCur(L"Basebrd", 100) != NULL, "BrandingLoadCursor");
    CHECK(pGetHinst(L"Basebrd") != NULL, "GetHinstanceByNamespace");
    CHECK(pGetHinstCap != NULL && pGetHinstCap(L"Basebrd") != NULL, "GetHinstanceByNameSpace Win11 casing");
    CHECK(pGetHinst(NULL) == NULL, "GetHinstanceByNamespace NULL");

    LPWSTR p1 = NULL, p2 = NULL, p3 = NULL, p4 = NULL;
    CHECK(pGetInst(&p1) == S_OK && p1 != NULL && wcsstr(p1, L"license.rtf") != NULL, "GetInstalledEULAPath");
    CHECK(pGetCurLang(&p2) == S_OK && p2 != NULL && wcsstr(p2, L"en-US") != NULL, "GetEULAInCurrentUILanguage");
    CHECK(pGetEula(L"Enterprise", L"Volume", L"en-US", 0, &p3) == S_OK && p3 != NULL &&
          wcsstr(p3, L"Enterprise") != NULL, "GetEULAFile");
    CHECK(pGetEulaEx(L"C:\\Win", L"Pro", L"OEM", L"de-DE", 0, &p4) == S_OK && p4 != NULL &&
          wcsstr(p4, L"de-DE") != NULL, "GetEULAFileEx");
    if (p1) LocalFree(p1);
    if (p2) LocalFree(p2);
    if (p3) LocalFree(p3);
    if (p4) LocalFree(p4);
    CHECK(pGetInst(NULL) == E_INVALIDARG, "GetInstalledEULAPath NULL");
    CHECK(pInstEula(L"C:\\src\\license.rtf", L"C:\\dst", L"Pro", 0) == S_OK, "InstallEULA valid");
    CHECK(pInstEula(NULL, NULL, NULL, 0) == E_INVALIDARG, "InstallEULA NULL");
}

static void test_cryptdll(void)
{
    HMODULE h = LoadLibraryA("cryptdll.dll");
    CHECK(h != NULL, "LoadLibraryA(cryptdll.dll)");
    if (!h) return;

    typedef LONG (WINAPI *loc_t)(ULONG, void **);
    typedef LONG (WINAPI *reg_t)(const void *);
    typedef LONG (WINAPI *bv_t)(ULONG *, ULONG *);
    typedef LONG (WINAPI *fc_t)(ULONG, const ULONG *, ULONG *);
    typedef LONG (WINAPI *fck_t)(ULONG, const ULONG *, ULONG, const ULONG *, ULONG *);
    typedef LONG (WINAPI *rand_t)(BYTE *, ULONG);

    loc_t pLocCS = (loc_t)GetProcAddress(h, "CDLocateCSystem");
    loc_t pLocSum = (loc_t)GetProcAddress(h, "CDLocateCheckSum");
    loc_t pLocRng = (loc_t)GetProcAddress(h, "CDLocateRng");
    reg_t pRegCS = (reg_t)GetProcAddress(h, "CDRegisterCSystem");
    reg_t pRegSum = (reg_t)GetProcAddress(h, "CDRegisterCheckSum");
    reg_t pRegRng = (reg_t)GetProcAddress(h, "CDRegisterRng");
    bv_t pBV = (bv_t)GetProcAddress(h, "CDBuildVect");
    bv_t pBIV = (bv_t)GetProcAddress(h, "CDBuildIntegrityVect");
    fc_t pFC = (fc_t)GetProcAddress(h, "CDFindCommonCSystem");
    fck_t pFCK = (fck_t)GetProcAddress(h, "CDFindCommonCSystemWithKey");
    rand_t pRand = (rand_t)GetProcAddress(h, "CDGenerateRandomBits");

    CHECK(pLocCS && pLocSum && pLocRng && pRegCS && pRegSum && pRegRng &&
          pBV && pBIV && pFC && pFCK && pRand, "cryptdll 8 new exports resolved");

    ULONG cnt = 0;
    CHECK(pBV(&cnt, NULL) == 0 && cnt >= 3, "CDBuildVect size query");
    ULONG vec[16] = {0};
    ULONG cap = 16;
    CHECK(pBV(&cap, vec) == 0 && cap == cnt && vec[0] == 18u, "CDBuildVect fill");
    ULONG small_cap = 1;
    CHECK(pBV(&small_cap, vec) == (LONG)0xC0000023u, "CDBuildVect too small");
    ULONG untouched_cap = 16;
    CHECK(pBV(&untouched_cap, (ULONG *)(uintptr_t)0x1234) == (LONG)0xC000000Du && untouched_cap == 16,
          "CDBuildVect unwritable out leaves *pCount untouched");
    CHECK(pBV(NULL, vec) == (LONG)0xC000000Du, "CDBuildVect NULL");

    ULONG icnt = 0;
    CHECK(pBIV(&icnt, NULL) == 0 && icnt >= 4, "CDBuildIntegrityVect size query");
    ULONG ivec[16] = {0};
    ULONG icap = 16;
    CHECK(pBIV(&icap, ivec) == 0 && icap == icnt, "CDBuildIntegrityVect fill");

    ULONG client[3] = { 999u, 17u, 18u };
    ULONG keys[2] = { 18u, 23u };
    ULONG sel = 0;
    CHECK(pFC(3, client, &sel) == 0 && sel == 17u, "CDFindCommonCSystem picks 17");
    CHECK(pFCK(3, client, 2, keys, &sel) == 0 && sel == 18u, "CDFindCommonCSystemWithKey picks 18");
    ULONG bad[1] = { 9999u };
    CHECK(pFC(1, bad, &sel) == (LONG)0x80090331u && sel == 0, "CDFindCommonCSystem mismatch");
    CHECK(pFC(1, client, NULL) == (LONG)0xC000000Du, "CDFindCommonCSystem NULL out");

    BYTE rbuf[32] = {0};
    CHECK(pRand(rbuf, 32) == 0, "CDGenerateRandomBits 32B");
    int nonzero = 0;
    for (int i = 0; i < 32; i++) if (rbuf[i]) nonzero = 1;
    CHECK(nonzero, "CDGenerateRandomBits non-zero");
    CHECK(pRand(NULL, 16) == (LONG)0xC000000Du, "CDGenerateRandomBits NULL");

    /* Register custom etype/checksum/rng, locate, and verify re-registration keeps old pointer immutable */
    struct custom_cs_t {
        ULONG EncryptionType, BlockSize, ExportableType, KeySize, HeaderSize, PreferredCheckSum, Attributes;
        LPCWSTR Name;
        void *fns[10];
    } customCS = { 777u, 16u, 777u, 16u, 16u, 15u, 0u, L"CUSTOM-777", {0} };
    void *found = NULL;
    CHECK(pRegCS(&customCS) == 0 && pLocCS(777u, &found) == 0 && found != NULL, "CDRegisterCSystem round-trip");
    struct custom_cs_t customCS2 = { 777u, 32u, 777u, 32u, 16u, 16u, 0u, L"CUSTOM-777-V2", {0} };
    void *found2 = NULL;
    CHECK(pRegCS(&customCS2) == 0 && pLocCS(777u, &found2) == 0 && found2 != NULL && found2 != found &&
          ((struct custom_cs_t *)found)->KeySize == 16u && ((struct custom_cs_t *)found2)->KeySize == 32u,
          "CDRegisterCSystem re-register immutable old node");
    CHECK(pRegCS(NULL) == (LONG)0xC000000Du, "CDRegisterCSystem NULL");

    struct { ULONG Type, Size, Attrs; void *fns[6]; } customSum = { 778u, 16u, 0u, {0} };
    CHECK(pRegSum(&customSum) == 0 && pLocSum(778u, &found) == 0 && found != NULL, "CDRegisterCheckSum round-trip");
    CHECK(pRegSum(NULL) == (LONG)0xC000000Du, "CDRegisterCheckSum NULL");

    struct { ULONG Type, Attrs; void *fn; } customRng = { 779u, 0u, NULL };
    CHECK(pRegRng(&customRng) == 0 && pLocRng(779u, &found) == 0 && found != NULL, "CDRegisterRng round-trip");
    CHECK(pRegRng(NULL) == (LONG)0xC000000Du, "CDRegisterRng NULL");
}

static void test_mscat32(void)
{
    HMODULE h = LoadLibraryA("mscat32.dll");
    CHECK(h != NULL, "LoadLibraryA(mscat32.dll)");
    if (!h) return;

    typedef BOOL (WINAPI *compact_t)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD);
    typedef void *(WINAPI *enum_attr_t)(void *, void *, void *, void *);
    typedef void *(WINAPI *enum_mem_t)(void *, void *, void *);
    typedef BOOL (WINAPI *ver_mem_t)(HANDLE, void *, void *);
    typedef BOOL (WINAPI *mk_tag_t)(DWORD, BYTE *, LPWSTR *);
    typedef VOID (WINAPI *fr_tag_t)(LPWSTR);

    compact_t pCompact = (compact_t)GetProcAddress(h, "CatalogCompactHashDatabase");
    enum_attr_t pEnumAttr = (enum_attr_t)GetProcAddress(h, "CryptCATCDFEnumAttributes");
    enum_mem_t pEnumMem = (enum_mem_t)GetProcAddress(h, "CryptCATCDFEnumMembers");
    ver_mem_t pVerMem = (ver_mem_t)GetProcAddress(h, "CryptCATVerifyMember");
    mk_tag_t pMkTag = (mk_tag_t)GetProcAddress(h, "MsCatConstructHashTag");
    fr_tag_t pFrTag = (fr_tag_t)GetProcAddress(h, "MsCatFreeHashTag");

    CHECK(pCompact && pEnumAttr && pEnumMem && pVerMem && pMkTag && pFrTag, "mscat32 6 exports resolved");
    BYTE digest[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
    LPWSTR tag = NULL;
    CHECK(pMkTag(4, digest, &tag) && tag != NULL && wcscmp(tag, L"DEADBEEF") == 0, "MsCatConstructHashTag");
    if (tag) pFrTag(tag);
    pFrTag(NULL);
    CHECK(!pMkTag(0, digest, &tag), "MsCatConstructHashTag 0-len rejected");
    CHECK(pCompact(L"C:\\cat", L"catdb", L"C:\\tmp", 0) == TRUE, "CatalogCompactHashDatabase");
    CHECK(pEnumAttr(NULL, NULL, NULL, NULL) == NULL, "CryptCATCDFEnumAttributes NULL");
    CHECK(pEnumMem(NULL, NULL, NULL) == NULL, "CryptCATCDFEnumMembers NULL");
    CHECK(pVerMem(NULL, NULL, NULL) == FALSE, "CryptCATVerifyMember NULL");
}

static void test_pidgen_winnls_and_small_dlls(void)
{
    /* pidgen (5) — exact 14-arg PIDGenA/W (@56) and 7-arg SetupPIDGenA/W (@28) */
    HMODULE hPid = LoadLibraryA("pidgen.dll");
    CHECK(hPid != NULL, "LoadLibraryA(pidgen.dll)");
    if (hPid) {
        typedef BOOL (WINAPI *pga_t)(LPSTR, LPCSTR, LPCSTR, LPCSTR, LPSTR, BYTE *, DWORD, DWORD, BOOL, LPSTR, BYTE *, DWORD *, BOOL *, BOOL *);
        typedef BOOL (WINAPI *pgw_t)(LPWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, BYTE *, DWORD, DWORD, BOOL, LPWSTR, BYTE *, DWORD *, BOOL *, BOOL *);
        typedef BOOL (WINAPI *spga_t)(LPSTR, LPCSTR, LPCSTR, BOOL, LPSTR, BYTE *, BOOL *);
        typedef BOOL (WINAPI *spgw_t)(LPWSTR, LPCWSTR, LPCWSTR, BOOL, LPWSTR, BYTE *, BOOL *);
        typedef DWORD (WINAPI *vseq_t)(BOOL, DWORD, LPCWSTR);
        pga_t pA = (pga_t)GetProcAddress(hPid, "PIDGenA");
        pgw_t pW = (pgw_t)GetProcAddress(hPid, "PIDGenW");
        spga_t pSA = (spga_t)GetProcAddress(hPid, "SetupPIDGenA");
        spgw_t pSW = (spgw_t)GetProcAddress(hPid, "SetupPIDGenW");
        vseq_t pV = (vseq_t)GetProcAddress(hPid, "VerifyPIDSequenceW");
        CHECK(pA && pW && pSA && pSW && pV, "pidgen 5 exports resolved");
        char pid2a[32] = {0};
        WCHAR pid2w[32] = {0};
        BYTE pid3[164]; memset(pid3, 0, sizeof(pid3)); *(DWORD *)pid3 = sizeof(pid3);
        BYTE pubKey[16] = { 1, 2, 3, 4 };
        DWORD seq = 0;
        BOOL ccp = TRUE, pss = TRUE;
        char keyA[] = "ABCDE-FGHIJ-KLMNO-PQRST-UVWXY";
        WCHAR keyW[] = L"ABCDE-FGHIJ-KLMNO-PQRST-UVWXY";
        CHECK(pA(keyA, "55274", "123-45678", "OEM", NULL, pubKey, sizeof(pubKey), 0, TRUE,
                 pid2a, pid3, &seq, &ccp, &pss) == TRUE &&
              strncmp(pid2a, "55274-OEM-", 10) == 0 && seq != 0 && ccp == FALSE && pss == FALSE,
              "PIDGenA 14-arg valid");
        CHECK(pW(keyW, L"55274", L"123-45678", NULL, NULL, NULL, 0, 0, FALSE,
                 pid2w, pid3, &seq, &ccp, &pss) == TRUE &&
              wcsncmp(pid2w, L"55274-640-", 10) == 0, "PIDGenW 14-arg valid");
        CHECK(pA(keyA, "55274", "123-45678", NULL, NULL, (BYTE *)(uintptr_t)0x1234, 16, 0, FALSE,
                 pid2a, NULL, NULL, NULL, NULL) == FALSE, "PIDGenA bad pubkey rejected");
        CHECK(pA(keyA, "55274", "123-45678", NULL, NULL, NULL, 0, 0, FALSE,
                 pid2a, (BYTE *)(uintptr_t)0x1234, NULL, NULL, NULL) == FALSE, "PIDGenA unwritable pid3 rejected");
        CHECK(pA(keyA, "55274", "123-45678", NULL, NULL, NULL, 0, 0, FALSE,
                 pid2a, NULL, NULL, (BOOL *)(uintptr_t)0x1234, NULL) == FALSE, "PIDGenA unwritable pfCCP rejected");
        CHECK(pSA(keyA, "55274", "123-45678", TRUE, pid2a, NULL, NULL) == TRUE, "SetupPIDGenA");
        CHECK(pSW(keyW, L"55274", L"123-45678", FALSE, pid2w, NULL, NULL) == TRUE, "SetupPIDGenW");
        CHECK(pA((LPSTR)"SHORT", "55274", "1", NULL, NULL, NULL, 0, 0, FALSE,
                 pid2a, NULL, NULL, NULL, NULL) == FALSE, "PIDGenA invalid key");
        CHECK(pV(FALSE, 100, L"123-45678") == 0, "VerifyPIDSequenceW valid");
        CHECK(pV(FALSE, 0, NULL) == ERROR_INVALID_PARAMETER, "VerifyPIDSequenceW bad");
    }

    /* winnls32 (5) */
    HMODULE hNls = LoadLibraryA("winnls32.dll");
    CHECK(hNls != NULL, "LoadLibraryA(winnls32.dll)");
    if (hNls) {
        typedef struct {
            HWND hWnd;
            WORD year, month, day, hour, min, sec;
            UINT wVersion;
            BYTE szDescription[50];
            BYTE szName[80];
            BYTE szOptions[30];
        } IMEPROA_T;
        typedef struct {
            UINT fnc; WPARAM wParam; UINT wCount, dchSource, dchDest;
            LPARAM lParam1, lParam2, lParam3;
        } IMESTRUCT_T;
        typedef UINT (WINAPI *hk_t)(HWND);
        typedef BOOL (WINAPI *get_t)(HWND, IMEPROA_T *);
        typedef BOOL (WINAPI *qry_t)(IMEPROA_T *);
        typedef BOOL (WINAPI *set_t)(HWND, const IMEPROA_T *);
        typedef LRESULT (WINAPI *snd_t)(HWND, LPARAM);
        hk_t pHk = (hk_t)GetProcAddress(hNls, "WINNLS32GetIMEHotKey");
        get_t pGet = (get_t)GetProcAddress(hNls, "IMP32GetIME");
        qry_t pQry = (qry_t)GetProcAddress(hNls, "IMP32QueryIME");
        set_t pSet = (set_t)GetProcAddress(hNls, "IMP32SetIME");
        snd_t pSnd = (snd_t)GetProcAddress(hNls, "IME32SendIMEMessageEx");
        CHECK(pHk && pGet && pQry && pSet && pSnd, "winnls32 5 exports resolved");
        CHECK(pHk(NULL) == 0, "WINNLS32GetIMEHotKey");
        IMEPROA_T pro = {0};
        CHECK(pGet(NULL, &pro) == TRUE && pro.wVersion != 0, "IMP32GetIME default");
        strcpy((char *)pro.szName, "TESTIME");
        CHECK(pSet(NULL, &pro) == TRUE, "IMP32SetIME");
        IMEPROA_T pro2 = {0};
        CHECK(pQry(&pro2) == TRUE && strcmp((char *)pro2.szName, "TESTIME") == 0, "IMP32QueryIME round-trip");
        CHECK(pGet(NULL, NULL) == FALSE && pQry(NULL) == FALSE && pSet(NULL, NULL) == FALSE, "IMP32* NULL rejected");
        HGLOBAL hg = GlobalAlloc(GHND, sizeof(IMESTRUCT_T));
        IMESTRUCT_T *st = (IMESTRUCT_T *)GlobalLock(hg);
        st->fnc = 0x0004u /* IME_SETOPEN */; st->wParam = 1;
        GlobalUnlock(hg);
        CHECK(pSnd(NULL, (LPARAM)hg) == 1, "IME32SendIMEMessageEx SETOPEN");
        st = (IMESTRUCT_T *)GlobalLock(hg);
        st->fnc = 0x0005u /* IME_GETOPEN */; st->wParam = 0;
        GlobalUnlock(hg);
        CHECK(pSnd(NULL, (LPARAM)hg) == 1, "IME32SendIMEMessageEx GETOPEN");
        HWND hImeWnd = CreateWindowExA(0, "STATIC", "ime", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        if (hImeWnd) {
            st = (IMESTRUCT_T *)GlobalLock(hg);
            st->fnc = 0x0010u /* IME_SETCONVERSIONMODE */; st->wParam = 0x1234;
            GlobalUnlock(hg);
            pSnd(hImeWnd, (LPARAM)hg);
            st = (IMESTRUCT_T *)GlobalLock(hg);
            st->fnc = 0x0011u /* IME_GETCONVERSIONMODE */; st->wParam = 0;
            GlobalUnlock(hg);
            CHECK(pSnd(hImeWnd, (LPARAM)hg) == 0x1234, "IME32SendIMEMessageEx conv mode round-trip");
            DestroyWindow(hImeWnd);
            CHECK(pSnd(hImeWnd, (LPARAM)hg) == 0, "IME32SendIMEMessageEx conv mode cleared on DestroyWindow");
        }
        GlobalFree(hg);
    }

    /* odbc32 (4) & odbccu32 (1) */
    HMODULE hOdbc = LoadLibraryA("odbc32.dll");
    HMODULE hOdbcCu = LoadLibraryA("odbccu32.dll");
    CHECK(hOdbc && hOdbcCu, "LoadLibrary(odbc32, odbccu32)");
    if (hOdbc) {
        typedef DWORD (WINAPI *get_tw_t)(void);
        typedef BOOL (WINAPI *set_tw_t)(DWORD);
        get_tw_t pGetTw = (get_tw_t)GetProcAddress(hOdbc, "ODBCGetTryWaitValue");
        set_tw_t pSetTw = (set_tw_t)GetProcAddress(hOdbc, "ODBSetTryWaitValue");
        DWORD *pPerf = (DWORD *)GetProcAddress(hOdbc, "ODBCSharedPerfMon");
        DWORD *pTrace = (DWORD *)GetProcAddress(hOdbc, "ODBCSharedTraceFlag");
        DWORD *pVs = (DWORD *)GetProcAddress(hOdbc, "ODBCSharedVSFlag");
        CHECK(pGetTw && pSetTw && pPerf && pTrace && pVs, "odbc32 4 exports resolved");
        if (pGetTw && pSetTw) {
            CHECK(pSetTw(77u) == TRUE && pGetTw() == 77u, "ODBSetTryWaitValue updates ODBCGetTryWaitValue");
        }
        if (pPerf && pTrace && pVs) {
            *pTrace = 1u;
            CHECK(*pTrace == 1u, "ODBCSharedTraceFlag writable");
            *pTrace = 0u;
        }
    }
    if (hOdbcCu) {
        typedef short (WINAPI *rel_cl_t)(void *);
        rel_cl_t pRel = (rel_cl_t)GetProcAddress(hOdbcCu, "ReleaseCLStmtResources");
        CHECK(pRel != NULL && pRel(NULL) == -2, "odbccu32 ReleaseCLStmtResources NULL -> SQL_INVALID_HANDLE");
    }

    /* winsqlite3 (2) */
    HMODULE hSql = LoadLibraryA("winsqlite3.dll");
    CHECK(hSql != NULL, "LoadLibraryA(winsqlite3.dll)");
    if (hSql) {
        typedef int (WINAPI *is_nt_t)(void);
        is_nt_t pIsNt = (is_nt_t)GetProcAddress(hSql, "sqlite3_win32_is_nt");
        int *pSelTr = (int *)GetProcAddress(hSql, "sqlite3_unsupported_selecttrace");
        CHECK(pIsNt != NULL && pIsNt() == 1, "sqlite3_win32_is_nt == 1");
        CHECK(pSelTr != NULL && *pSelTr == 0, "sqlite3_unsupported_selecttrace readable");
    }

    /* mmcndmgr (2) */
    HMODULE hMmc = LoadLibraryA("mmcndmgr.dll");
    CHECK(hMmc != NULL, "LoadLibraryA(mmcndmgr.dll)");
    if (hMmc) {
        typedef HRESULT (WINAPI *cep_t)(void **);
        typedef void *(WINAPI *gac_t)(void);
        cep_t pCep = (cep_t)GetProcAddress(hMmc, "CreateExecutivePlatform");
        gac_t pGac = (gac_t)GetProcAddress(hMmc, "GetAllocCounters");
        CHECK(pCep && pGac, "mmcndmgr 2 exports resolved");
        if (pCep && pGac) {
            uint32_t *cnts = (uint32_t *)pGac();
            CHECK(cnts != NULL && cnts[0] == 16u, "GetAllocCounters struct");
            void *unk = NULL;
            CHECK(pCep(NULL) == E_POINTER, "CreateExecutivePlatform NULL");
            CHECK(pCep(&unk) == S_OK && unk != NULL, "CreateExecutivePlatform valid");
            if (unk) {
                CHECK(cnts[3] >= 1u, "GetAllocCounters live_objects incremented");
                /* IUnknown::Release via vtable */
                typedef ULONG (WINAPI *rel_t)(void *);
                void **vt = *(void ***)unk;
                ((rel_t)vt[2])(unk);
            }
        }
    }

    /* ctl3d32 (1) */
    HMODULE hCtl = LoadLibraryA("ctl3d32.dll");
    if (hCtl) {
        typedef WORD (WINAPI *setstyle_t)(HANDLE, LPSTR, WORD);
        typedef BOOL (WINAPI *unreg_t)(HINSTANCE);
        setstyle_t pSetStyle = (setstyle_t)GetProcAddress(hCtl, "Ctl3dSetStyle");
        unreg_t pUnreg = (unreg_t)GetProcAddress(hCtl, "Ctl3dUnregister");
        CHECK(pSetStyle != NULL && pSetStyle((HANDLE)(uintptr_t)0x1000, "StyleA", 0x0003u) == 0x0003u, "Ctl3dSetStyle");
        if (pUnreg && pSetStyle) {
            pUnreg((HINSTANCE)(uintptr_t)0x1000);
            /* After Ctl3dUnregister clears stored style, new Ctl3dSetStyle returns new grbit (not stale 0x0003) */
            CHECK(pSetStyle((HANDLE)(uintptr_t)0x1000, "StyleB", 0x0007u) == 0x0007u, "Ctl3dUnregister clears Ctl3dSetStyle");
            pUnreg((HINSTANCE)(uintptr_t)0x1000);
        }
    }

    /* gameux (1) */
    HMODULE hGux = LoadLibraryA("gameux.dll");
    if (hGux) {
        typedef VOID (WINAPI *shim_t)(HWND, HINSTANCE, LPWSTR, int);
        shim_t pShim = (shim_t)GetProcAddress(hGux, "GameUxShimW");
        CHECK(pShim != NULL, "GameUxShimW resolved");
        if (pShim) {
            pShim(NULL, NULL, L"{12345678-1234-1234-1234-1234567890AB};C:\\game.exe", SW_SHOW);
            pShim(NULL, NULL, NULL, 0);
        }
    }

    /* joy.cpl (1) */
    HMODULE hJoy = LoadLibraryA("joy.cpl");
    if (hJoy) {
        typedef VOID (WINAPI *showjoy_t)(HWND);
        showjoy_t pShowJoy = (showjoy_t)GetProcAddress(hJoy, "ShowJoyCPL");
        CHECK(pShowJoy != NULL, "ShowJoyCPL resolved");
        if (pShowJoy) pShowJoy(NULL);
    }

    /* mprapi (1) */
    HMODULE hMpr = LoadLibraryA("mprapi.dll");
    if (hMpr) {
        typedef DWORD (WINAPI *raserr_t)(UINT, WCHAR *, DWORD);
        raserr_t pRasErr = (raserr_t)GetProcAddress(hMpr, "RasAdminGetErrorString");
        CHECK(pRasErr != NULL, "RasAdminGetErrorString resolved");
        if (pRasErr) {
            WCHAR ebuf[128] = {0};
            CHECK(pRasErr(600u, ebuf, 128) == 0 && ebuf[0] != 0, "RasAdminGetErrorString 600");
            CHECK(pRasErr(600u, ebuf, 2) == ERROR_INSUFFICIENT_BUFFER, "RasAdminGetErrorString small buf");
            CHECK(pRasErr(600u, NULL, 128) == ERROR_INVALID_PARAMETER, "RasAdminGetErrorString NULL");
        }
    }

    /* msctfmonitor (1) */
    HMODULE hCtf = LoadLibraryA("msctfmonitor.dll");
    if (hCtf) {
        typedef BOOL (WINAPI *domon_t)(DWORD, HANDLE);
        domon_t pDoMon = (domon_t)GetProcAddress(hCtf, "DoMsCtfMonitor");
        CHECK(pDoMon != NULL, "DoMsCtfMonitor resolved");
        if (pDoMon) {
            HANDLE ev = CreateEventA(NULL, TRUE, TRUE, NULL);
            CHECK(pDoMon(0, ev) == TRUE, "DoMsCtfMonitor valid event");
            CHECK(pDoMon(0, NULL) == TRUE, "DoMsCtfMonitor NULL event");
            CHECK(pDoMon(0xFFFF0000u, NULL) == FALSE, "DoMsCtfMonitor invalid flags");
            if (ev) CloseHandle(ev);
        }
    }

    /* wnaspi32 (1) */
    HMODULE hAspi = LoadLibraryA("wnaspi32.dll");
    if (hAspi) {
        typedef DWORD (__cdecl *regwow_t)(HANDLE);
        regwow_t pRegWow = (regwow_t)GetProcAddress(hAspi, "RegisterWOWPost");
        CHECK(pRegWow != NULL && pRegWow((HANDLE)(uintptr_t)0x1234) == 0x01u, "RegisterWOWPost valid");
        CHECK(pRegWow != NULL && pRegWow(NULL) == 0xE0u, "RegisterWOWPost NULL");
    }
}

int main(void)
{
    test_rtutils();
    test_winbrand();
    test_cryptdll();
    test_mscat32();
    test_pidgen_winnls_and_small_dlls();

    printf("test_p2_p4_tail_w1_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("TEST_P2_P4_TAIL_W1_1440 OK\n");
        return 0;
    }
    return 1;
}
