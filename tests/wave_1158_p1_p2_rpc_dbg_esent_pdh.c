/*
 * Wave 1158: P1/P2 stub burn-down regression test across rpcrt4, dbghelp, esent, and pdh.
 * Exercises success, failure, and misuse paths for all 180 replaced stubs plus Win11 26100
 * RpcMgmtSetServerStackSize parity.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <rpc.h>
#include <rpcndr.h>
#include <midles.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>

static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static DWORD g_veh_tid = 0;
static jmp_buf g_veh_jb;

static LONG CALLBACK test_av_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_veh_armed || GetCurrentThreadId() != g_veh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (c == EXCEPTION_ACCESS_VIOLATION || ((c & 0xE0000000u) == 0xC0000000u) || (c >= 1u && c <= 0xFFFFu)) {
        g_veh_armed = 0;
        g_veh_code = c;
        longjmp(g_veh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define EXPECT_EXC(code_out, expr) do { \
    (code_out) = 0; \
    if (setjmp(g_veh_jb) == 0) { \
        g_veh_armed = 1; \
        (void)(expr); \
        g_veh_armed = 0; \
    } else { \
        (code_out) = g_veh_code; \
    } \
} while (0)

#define GPA(m, n) ((void *)GetProcAddress((m), (n)))

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ================================================================== 1. dbghelp (16 WinDbg extension commands) */

static char g_wdbg_buf[8192];
static size_t g_wdbg_len = 0;

static void __cdecl wdbg_capture_out(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    if (g_wdbg_len + 1 < sizeof(g_wdbg_buf)) {
        int n = vsnprintf(g_wdbg_buf + g_wdbg_len, sizeof(g_wdbg_buf) - g_wdbg_len, fmt, ap);
        if (n > 0) {
            size_t add = (size_t)n;
            if (g_wdbg_len + add >= sizeof(g_wdbg_buf)) add = sizeof(g_wdbg_buf) - 1 - g_wdbg_len;
            g_wdbg_len += add;
        }
    }
    va_end(ap);
}

static void wdbg_reset(void)
{
    g_wdbg_buf[0] = '\0';
    g_wdbg_len = 0;
}

typedef struct {
    ULONG nSize;
    void (__cdecl *lpOutputRoutine)(const char *, ...);
    ULONG64 (WINAPI *lpGetExpressionRoutine)(const char *);
} TEST_WINDBG_APIS64;

static void test_dbghelp_exts(void)
{
    HMODULE h = LoadLibraryA("dbghelp.dll");
    CHECK(h != NULL, "LoadLibraryA(dbghelp.dll)");
    if (!h) return;

    typedef BOOL (WINAPI *fn_SymInit)(HANDLE, LPCSTR, BOOL);
    typedef BOOL (WINAPI *fn_SymClean)(HANDLE);
    typedef DWORD (WINAPI *fn_SymGetOpt)(void);
    typedef DWORD (WINAPI *fn_SymSetOpt)(DWORD);
    typedef char *(WINAPI *fn_SymGetHome)(DWORD, char *, size_t);
    typedef void (WINAPI *fn_InitExt)(void *, WORD, WORD);
    typedef HRESULT (WINAPI *fn_dbghelp_cmd)(void *, const char *);
    typedef void (WINAPI *fn_wdbg_cmd)(HANDLE, HANDLE, ULONG64, ULONG, const char *);

    fn_SymInit pInit = (fn_SymInit)GPA(h, "SymInitialize");
    fn_SymClean pClean = (fn_SymClean)GPA(h, "SymCleanup");
    fn_SymGetOpt pGetOpt = (fn_SymGetOpt)GPA(h, "SymGetOptions");
    fn_SymSetOpt pSetOpt = (fn_SymSetOpt)GPA(h, "SymSetOptions");
    fn_SymGetHome pGetHome = (fn_SymGetHome)GPA(h, "SymGetHomeDirectory");
    fn_InitExt pInitExt = (fn_InitExt)GPA(h, "WinDbgExtensionDllInit");
    fn_dbghelp_cmd pDbghelp = (fn_dbghelp_cmd)GPA(h, "dbghelp");

    CHECK(pInit && pClean && pInitExt && pDbghelp && pGetOpt && pSetOpt && pGetHome, "dbghelp core exports");
    if (!pInit || !pClean || !pInitExt || !pDbghelp) return;

    HANDLE proc = GetCurrentProcess();
    CHECK(pInit(proc, NULL, TRUE), "SymInitialize");

    TEST_WINDBG_APIS64 apis = { sizeof(apis), wdbg_capture_out, NULL };
    pInitExt(&apis, 10, 0);

    /* dbghelp command: Win11 26100 returns S_OK for NULL/any args without invoking WinDbgExtensionDllInit lpOutputRoutine */
    CHECK(pDbghelp(NULL, NULL) == S_OK, "dbghelp(NULL) -> S_OK");
    void *dummy_client = &apis;
    wdbg_reset();
    CHECK(pDbghelp(dummy_client, "test") == S_OK, "dbghelp(client, args) -> S_OK");
    CHECK(g_wdbg_len == 0, "dbghelp produces no wdbg_apis output on Win11 (got len=%zu)", g_wdbg_len);

    HMODULE self = GetModuleHandleA(NULL);
    ULONG64 base = (ULONG64)(uintptr_t)self;
    char addr_arg[64];
    snprintf(addr_arg, sizeof(addr_arg), "0x%llx", (unsigned long long)base);

    /* homedir */
    fn_wdbg_cmd pHomedir = (fn_wdbg_cmd)GPA(h, "homedir");
    CHECK(pHomedir != NULL, "homedir export");
    if (pHomedir) {
        wdbg_reset();
        pHomedir(proc, NULL, 0, 0, "C:\\SymHome1158");
        CHECK(strstr(g_wdbg_buf, "C:\\SymHome1158") != NULL, "homedir output: %s", g_wdbg_buf);
        char hd[256] = {};
        pGetHome(0, hd, sizeof(hd));
        CHECK(strstr(hd, "SymHome1158") != NULL, "SymGetHomeDirectory updated: %s", hd);
    }

    /* sym noisy / quiet */
    fn_wdbg_cmd pSym = (fn_wdbg_cmd)GPA(h, "sym");
    CHECK(pSym != NULL, "sym export");
    if (pSym) {
        DWORD orig_opt = pGetOpt();
        wdbg_reset();
        pSym(proc, NULL, 0, 0, "noisy");
        CHECK((pGetOpt() & 0x80000000u) != 0 && strstr(g_wdbg_buf, "noisy=1") != NULL, "sym noisy");
        wdbg_reset();
        pSym(proc, NULL, 0, 0, "quiet");
        CHECK((pGetOpt() & 0x80000000u) == 0 && strstr(g_wdbg_buf, "noisy=0") != NULL, "sym quiet");
        pSetOpt(orig_opt);
    }

    /* symsrv */
    fn_wdbg_cmd pSymsrv = (fn_wdbg_cmd)GPA(h, "symsrv");
    CHECK(pSymsrv != NULL, "symsrv export");
    if (pSymsrv) {
        wdbg_reset();
        pSymsrv(proc, NULL, 0, 0, "srv*C:\\Symbols");
        CHECK(strstr(g_wdbg_buf, "store=1") != NULL, "symsrv store=1: %s", g_wdbg_buf);
    }

    /* lmi, lminfo, dh, chksym, itoldyouso, srcfiles, omap, block, fptr */
    const char *mod_cmds[] = { "lmi", "lminfo", "dh", "chksym", "itoldyouso", "srcfiles", "omap", "block", "fptr" };
    for (size_t i = 0; i < sizeof(mod_cmds) / sizeof(mod_cmds[0]); i++) {
        fn_wdbg_cmd fn = (fn_wdbg_cmd)GPA(h, mod_cmds[i]);
        CHECK(fn != NULL, "dbghelp ext export %s", mod_cmds[i]);
        if (fn) {
            wdbg_reset();
            fn(proc, NULL, base, 0, (strcmp(mod_cmds[i], "lminfo") == 0 || strcmp(mod_cmds[i], "srcfiles") == 0) ? "" : addr_arg);
            CHECK(g_wdbg_len > 0, "%s produced output", mod_cmds[i]);
            if (strcmp(mod_cmds[i], "dh") == 0)
                CHECK(strstr(g_wdbg_buf, "PE Header") != NULL, "dh dumped PE header: %s", g_wdbg_buf);
        }
    }

    /* Toggle diagnostic commands: stack_force_ebp, stackdbg, vc7fpo */
    const char *tog_cmds[] = { "stack_force_ebp", "stackdbg", "vc7fpo" };
    for (size_t i = 0; i < sizeof(tog_cmds) / sizeof(tog_cmds[0]); i++) {
        fn_wdbg_cmd fn = (fn_wdbg_cmd)GPA(h, tog_cmds[i]);
        CHECK(fn != NULL, "dbghelp toggle export %s", tog_cmds[i]);
        if (fn) {
            wdbg_reset();
            fn(proc, NULL, base, 0, "on");
            CHECK(strstr(g_wdbg_buf, ": on") != NULL, "%s on: %s", tog_cmds[i], g_wdbg_buf);
            wdbg_reset();
            fn(proc, NULL, base, 0, "off");
            CHECK(strstr(g_wdbg_buf, ": off") != NULL, "%s off: %s", tog_cmds[i], g_wdbg_buf);
        }
    }

    /* Reset callback before cleanup */
    pInitExt(NULL, 0, 0);
    pClean(proc);
}

/* ================================================================== 2. pdh (34 PLA & VB APIs) */

typedef LONG PDH_ST;
#define T_PDH_OK                    ((PDH_ST)0x00000000)
#define T_PDH_NO_MACHINE            ((PDH_ST)0x800007D0)
#define T_PDH_MORE_DATA             ((PDH_ST)0x800007D2)
#define T_PDH_INVALID_ARG           ((PDH_ST)0xC0000BBD)
#define T_PDH_INVALID_PATH          ((PDH_ST)0xC0000BC4)
#define T_PDH_PLA_ALREADY_RUNNING   ((PDH_ST)0xC0000BE9)
#define T_PDH_PLA_NOT_FOUND         ((PDH_ST)0xC0000BEB)
#define T_PDH_PLA_ALREADY_EXISTS    ((PDH_ST)0xC0000BEE)
#define T_PDH_PLA_VALIDATION_ERROR  ((PDH_ST)0xC0000BF2)

typedef struct {
    WORD wType;
    WORD wDataType;
    DWORD dwValue;
    ULONGLONG llDateTime;
} T_PLA_TIME_INFO;

static void test_pdh_pla_vb(void)
{
    HMODULE h = LoadLibraryA("pdh.dll");
    CHECK(h != NULL, "LoadLibraryA(pdh.dll)");
    if (!h) return;

    /* VB APIs */
    typedef DWORD (WINAPI *fn_VbCreateList)(DWORD, DWORD);
    typedef DWORD (WINAPI *fn_VbGetFromList)(DWORD, char *, DWORD);
    typedef PDH_ST (WINAPI *fn_VbGetElems)(const char *, char *, char *, char *, char *, char *, DWORD);
    fn_VbCreateList pVbList = (fn_VbCreateList)GPA(h, "PdhVbCreateCounterPathList");
    fn_VbGetFromList pVbItem = (fn_VbGetFromList)GPA(h, "PdhVbGetCounterPathFromList");
    fn_VbGetElems pVbElems = (fn_VbGetElems)GPA(h, "PdhVbGetCounterPathElements");
    CHECK(pVbList && pVbItem && pVbElems, "PDH VB exports");
    if (pVbList && pVbItem && pVbElems) {
        DWORD cnt = pVbList(400, 0);
        CHECK(cnt >= 4, "PdhVbCreateCounterPathList returned %lu", (unsigned long)cnt);
        char pbuf[256] = {};
        CHECK(pVbItem(0, pbuf, sizeof(pbuf)) == 0, "PdhVbGetCounterPathFromList(0) == 0 (1-based)");
        DWORD n1 = pVbItem(1, pbuf, sizeof(pbuf));
        CHECK(n1 > 0 && pbuf[0] == '\\', "PdhVbGetCounterPathFromList(1)='%s'", pbuf);
        CHECK(pVbItem(cnt + 5, pbuf, sizeof(pbuf)) == 0, "PdhVbGetCounterPathFromList(oob) == 0");

        char mach[65] = {}, obj[65] = {}, inst[65] = {}, par[65] = {}, ctr[65] = {};
        /* Win11 26100 requires all 5 output buffers pre-filled to buf_len non-NUL chars (VB Space$(n)) */
        CHECK(pVbElems("\\Processor(_Total)\\% Processor Time", mach, obj, inst, par, ctr, 64) == T_PDH_INVALID_ARG,
              "PdhVbGetCounterPathElements zeroed bufs -> PDH_INVALID_ARGUMENT");
        CHECK(pVbElems("invalid", mach, obj, inst, par, ctr, 64) == T_PDH_INVALID_ARG,
              "PdhVbGetCounterPathElements zeroed bufs bad path -> PDH_INVALID_ARGUMENT");
        memset(mach, ' ', 64); memset(obj, ' ', 64); memset(inst, ' ', 64); memset(par, ' ', 64); memset(ctr, ' ', 64);
        CHECK(pVbElems("\\Processor(_Total)\\% Processor Time", mach, obj, inst, par, ctr, 64) == T_PDH_OK,
              "PdhVbGetCounterPathElements ok");
        CHECK(strcmp(obj, "Processor") == 0 && strcmp(inst, "_Total") == 0 && strcmp(ctr, "% Processor Time") == 0,
              "PdhVbGetCounterPathElements parsed obj='%s' inst='%s' ctr='%s'", obj, inst, ctr);
        memset(mach, ' ', 64); memset(obj, ' ', 64); memset(inst, ' ', 64); memset(par, ' ', 64); memset(ctr, ' ', 64);
        CHECK(pVbElems("invalid", mach, obj, inst, par, ctr, 64) == T_PDH_INVALID_PATH,
              "PdhVbGetCounterPathElements bad path");
    }

    /* PdhiPla helpers */
    typedef BOOL (WINAPI *fn_Sp1)(const WCHAR *);
    typedef PDH_ST (WINAPI *fn_BlanksA)(const char *, char *);
    typedef PDH_ST (WINAPI *fn_BlanksW)(const WCHAR *, WCHAR *);
    typedef PDH_ST (WINAPI *fn_PlaRunAsW)(const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
    typedef DWORD (WINAPI *fn_TimeMs)(const void *);
    fn_Sp1 pSp1 = (fn_Sp1)GPA(h, "PdhiPla2003SP1Installed");
    fn_BlanksA pBlanksA = (fn_BlanksA)GPA(h, "PdhiPlaFormatBlanksA");
    fn_BlanksW pBlanksW = (fn_BlanksW)GPA(h, "PdhiPlaFormatBlanksW");
    fn_PlaRunAsW pRunAs = (fn_PlaRunAsW)GPA(h, "PdhiPlaRunAs");
    fn_PlaRunAsW pSetRunAsI = (fn_PlaRunAsW)GPA(h, "PdhiPlaSetRunAs");
    fn_TimeMs pTimeMs = (fn_TimeMs)GPA(h, "PlaTimeInfoToMilliSeconds");

    CHECK(pSp1 && pSp1(NULL) == TRUE && pSp1(L"\\\\RemoteHost1158") == FALSE, "PdhiPla2003SP1Installed");
    if (pBlanksA && pBlanksW) {
        char sa[64] = "  hello world  ";
        WCHAR sw[64] = L"\t  wide test  \t";
        CHECK(pBlanksA(NULL, sa) == T_PDH_OK && strcmp(sa, "hello world") == 0, "PdhiPlaFormatBlanksA='%s'", sa);
        CHECK(pBlanksW(NULL, sw) == T_PDH_OK && wcscmp(sw, L"wide test") == 0, "PdhiPlaFormatBlanksW");
        CHECK(pBlanksA(NULL, NULL) == T_PDH_INVALID_ARG, "PdhiPlaFormatBlanksA NULL");
        CHECK(pBlanksW(NULL, NULL) == T_PDH_INVALID_ARG, "PdhiPlaFormatBlanksW NULL");
    }

    /* Full PLA collection lifecycle (A + W) */
    typedef PDH_ST (WINAPI *fn_CreateA)(const char *, const char *, void *);
    typedef PDH_ST (WINAPI *fn_CreateW)(const WCHAR *, const WCHAR *, void *);
    typedef PDH_ST (WINAPI *fn_DelA)(const char *, const char *);
    typedef PDH_ST (WINAPI *fn_DelW)(const WCHAR *, const WCHAR *);
    typedef PDH_ST (WINAPI *fn_AddA)(const char *, const char *, DWORD, void *);
    typedef PDH_ST (WINAPI *fn_AddW)(const WCHAR *, const WCHAR *, DWORD, void *);
    typedef PDH_ST (WINAPI *fn_RemA)(const char *, const char *);
    typedef PDH_ST (WINAPI *fn_RemW)(const WCHAR *, const WCHAR *);
    typedef PDH_ST (WINAPI *fn_EnumA)(const char *, DWORD *, char *);
    typedef PDH_ST (WINAPI *fn_GetInfoA)(const char *, const char *, DWORD *, void *);
    typedef PDH_ST (WINAPI *fn_GetInfoW)(const WCHAR *, const WCHAR *, DWORD *, void *);
    typedef PDH_ST (WINAPI *fn_SetInfoA)(const char *, const char *, void *);
    typedef PDH_ST (WINAPI *fn_SetInfoW)(const WCHAR *, const WCHAR *, void *);
    typedef PDH_ST (WINAPI *fn_LogNameA)(const char *, const char *, void *, DWORD, DWORD *, char *);
    typedef PDH_ST (WINAPI *fn_LogNameW)(const WCHAR *, const WCHAR *, void *, DWORD, DWORD *, WCHAR *);
    typedef PDH_ST (WINAPI *fn_SchedA)(const char *, const char *, DWORD, void *);
    typedef PDH_ST (WINAPI *fn_SchedW)(const WCHAR *, const WCHAR *, DWORD, void *);
    typedef PDH_ST (WINAPI *fn_GetSchedA)(const char *, const char *, DWORD *, void *);
    typedef PDH_ST (WINAPI *fn_GetSchedW)(const WCHAR *, const WCHAR *, DWORD *, void *);
    typedef PDH_ST (WINAPI *fn_SetListA)(const char *, const char *, void *);
    typedef PDH_ST (WINAPI *fn_SetListW)(const WCHAR *, const WCHAR *, void *);
    typedef PDH_ST (WINAPI *fn_SetRunA)(const char *, const char *, const char *, const char *);
    typedef PDH_ST (WINAPI *fn_SetRunW)(const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
    typedef PDH_ST (WINAPI *fn_StartA)(const char *, const char *);
    typedef PDH_ST (WINAPI *fn_StartW)(const WCHAR *, const WCHAR *);
    typedef PDH_ST (WINAPI *fn_StopA)(const char *, const char *);
    typedef PDH_ST (WINAPI *fn_StopW)(const WCHAR *, const WCHAR *);
    typedef PDH_ST (WINAPI *fn_ValA)(const char *, const char *, void *);
    typedef PDH_ST (WINAPI *fn_ValW)(const WCHAR *, const WCHAR *, void *);

    fn_CreateA pCrA = (fn_CreateA)GPA(h, "PdhPlaCreateA");
    fn_CreateW pCrW = (fn_CreateW)GPA(h, "PdhPlaCreateW");
    fn_DelA pDlA = (fn_DelA)GPA(h, "PdhPlaDeleteA");
    fn_DelW pDlW = (fn_DelW)GPA(h, "PdhPlaDeleteW");
    fn_AddA pAdA = (fn_AddA)GPA(h, "PdhPlaAddItemA");
    fn_AddW pAdW = (fn_AddW)GPA(h, "PdhPlaAddItemW");
    fn_RemA pRmA = (fn_RemA)GPA(h, "PdhPlaRemoveAllItemsA");
    fn_RemW pRmW = (fn_RemW)GPA(h, "PdhPlaRemoveAllItemsW");
    fn_EnumA pEnA = (fn_EnumA)GPA(h, "PdhPlaEnumCollectionsA");
    fn_GetInfoA pGiA = (fn_GetInfoA)GPA(h, "PdhPlaGetInfoA");
    fn_GetInfoW pGiW = (fn_GetInfoW)GPA(h, "PdhPlaGetInfoW");
    fn_SetInfoA pSiA = (fn_SetInfoA)GPA(h, "PdhPlaSetInfoA");
    fn_SetInfoW pSiW = (fn_SetInfoW)GPA(h, "PdhPlaSetInfoW");
    fn_LogNameA pLnA = (fn_LogNameA)GPA(h, "PdhPlaGetLogFileNameA");
    fn_LogNameW pLnW = (fn_LogNameW)GPA(h, "PdhPlaGetLogFileNameW");
    fn_SchedA pScA = (fn_SchedA)GPA(h, "PdhPlaScheduleA");
    fn_SchedW pScW = (fn_SchedW)GPA(h, "PdhPlaScheduleW");
    fn_GetSchedA pGsA = (fn_GetSchedA)GPA(h, "PdhPlaGetScheduleA");
    fn_GetSchedW pGsW = (fn_GetSchedW)GPA(h, "PdhPlaGetScheduleW");
    fn_SetListA pSlA = (fn_SetListA)GPA(h, "PdhPlaSetItemListA");
    fn_SetListW pSlW = (fn_SetListW)GPA(h, "PdhPlaSetItemListW");
    fn_SetRunA pSrA = (fn_SetRunA)GPA(h, "PdhPlaSetRunAsA");
    fn_SetRunW pSrW = (fn_SetRunW)GPA(h, "PdhPlaSetRunAsW");
    fn_StartA pStA = (fn_StartA)GPA(h, "PdhPlaStartA");
    fn_StartW pStW = (fn_StartW)GPA(h, "PdhPlaStartW");
    fn_StopA pSpA = (fn_StopA)GPA(h, "PdhPlaStopA");
    fn_StopW pSpW = (fn_StopW)GPA(h, "PdhPlaStopW");
    fn_ValA pVlA = (fn_ValA)GPA(h, "PdhPlaValidateInfoA");
    fn_ValW pVlW = (fn_ValW)GPA(h, "PdhPlaValidateInfoW");

    CHECK(pCrA && pCrW && pDlA && pDlW && pAdA && pAdW && pRmA && pRmW && pEnA &&
          pGiA && pGiW && pSiA && pSiW && pLnA && pLnW && pScA && pScW && pGsA && pGsW &&
          pSlA && pSlW && pSrA && pSrW && pStA && pStW && pSpA && pSpW && pVlA && pVlW &&
          pRunAs && pSetRunAsI && pTimeMs, "all 34 PDH PLA exports present");
    if (!pCrA || !pCrW || !pDlA || !pDlW) return;

    DWORD info[4] = { 0x0F, 1, 2, 0 };
    CHECK(pCrA("", NULL, NULL) == T_PDH_INVALID_ARG, "PdhPlaCreateA empty name");
    CHECK(pCrA("Col1158A", "\\\\NoHost1158", NULL) == T_PDH_NO_MACHINE, "PdhPlaCreateA remote");
    CHECK(pCrA("Col1158A", NULL, info) == T_PDH_OK, "PdhPlaCreateA");
    CHECK(pCrA("Col1158A", NULL, info) == T_PDH_PLA_ALREADY_EXISTS, "PdhPlaCreateA dup");
    CHECK(pCrW(L"Col1158W", NULL, info) == T_PDH_OK, "PdhPlaCreateW");

    char ebuf[256] = {}; DWORD ecch = sizeof(ebuf);
    CHECK(pEnA(NULL, &ecch, ebuf) == T_PDH_OK && strstr(ebuf, "Col1158A") != NULL, "PdhPlaEnumCollectionsA");

    CHECK(pAdA("Col1158A", NULL, 1, (void *)"\\Memory\\Available Bytes") == T_PDH_OK, "PdhPlaAddItemA");
    CHECK(pAdW(L"Col1158W", NULL, 1, (void *)L"\\Memory\\Available Bytes") == T_PDH_OK, "PdhPlaAddItemW");
    CHECK(pAdA("NoSuchCol", NULL, 1, (void *)"\\Memory\\Available Bytes") == T_PDH_PLA_NOT_FOUND, "PdhPlaAddItemA missing");

    struct { DWORD cnt; void *pad; const char *items[1]; } ilistA = { 0, NULL, { "\\System\\Threads" } };
    struct { DWORD cnt; void *pad; const WCHAR *items[1]; } ilistW = { 0, NULL, { L"\\System\\Threads" } };
    CHECK(pSlA("Col1158A", NULL, &ilistA) == T_PDH_OK, "PdhPlaSetItemListA");
    CHECK(pSlW(L"Col1158W", NULL, &ilistW) == T_PDH_OK, "PdhPlaSetItemListW");
    CHECK(pRmA("Col1158A", NULL) == T_PDH_OK, "PdhPlaRemoveAllItemsA");
    CHECK(pRmW(L"Col1158W", NULL) == T_PDH_OK, "PdhPlaRemoveAllItemsW");

    DWORD info2[4] = { 0x1F, 2, 3, 0 };
    DWORD out_info[4] = {};
    DWORD isz = 0;
    CHECK(pSiA("Col1158A", NULL, info2) == T_PDH_OK, "PdhPlaSetInfoA");
    CHECK(pGiA("Col1158A", NULL, &isz, NULL) == T_PDH_MORE_DATA && isz == 16, "PdhPlaGetInfoA size");
    CHECK(pGiA("Col1158A", NULL, &isz, out_info) == T_PDH_OK && out_info[0] == 0x1F && out_info[1] == 2, "PdhPlaGetInfoA read");
    CHECK(pSiW(L"Col1158W", NULL, info2) == T_PDH_OK, "PdhPlaSetInfoW");
    CHECK(pGiW(L"Col1158W", NULL, &isz, out_info) == T_PDH_OK && out_info[2] == 3, "PdhPlaGetInfoW read");

    DWORD bad_info[2] = { 1, 99 };
    CHECK(pVlA("Col1158A", NULL, info2) == T_PDH_OK, "PdhPlaValidateInfoA ok");
    CHECK(pVlW(L"Col1158W", NULL, bad_info) == T_PDH_PLA_VALIDATION_ERROR, "PdhPlaValidateInfoW bad");
    CHECK(pVlA("Col1158A", NULL, NULL) == T_PDH_INVALID_ARG, "PdhPlaValidateInfoA NULL");

    char lna[256] = {}; DWORD lna_sz = sizeof(lna);
    WCHAR lnw[256] = {}; DWORD lnw_sz = 256;
    CHECK(pLnA("Col1158A", NULL, NULL, 1, &lna_sz, lna) == T_PDH_OK && strstr(lna, "Col1158A.blg.000001") != NULL, "PdhPlaGetLogFileNameA");
    CHECK(pLnW(L"Col1158W", NULL, NULL, 0, &lnw_sz, lnw) == T_PDH_OK && wcsstr(lnw, L"Col1158W.blg") != NULL, "PdhPlaGetLogFileNameW");

    T_PLA_TIME_INFO ti = { 2 /* minutes */, 2, 5, 0 }, ti_out = {};
    DWORD act_out = 0;
    CHECK(pTimeMs(&ti) == 300000u, "PlaTimeInfoToMilliSeconds(5 min) == 300000");
    CHECK(pScA("Col1158A", NULL, 1, &ti) == T_PDH_OK, "PdhPlaScheduleA");
    CHECK(pGsA("Col1158A", NULL, &act_out, &ti_out) == T_PDH_OK && act_out == 1 && ti_out.dwValue == 5, "PdhPlaGetScheduleA");
    CHECK(pScW(L"Col1158W", NULL, 2, &ti) == T_PDH_OK, "PdhPlaScheduleW");
    CHECK(pGsW(L"Col1158W", NULL, &act_out, &ti_out) == T_PDH_OK && act_out == 2, "PdhPlaGetScheduleW");

    CHECK(pSrA("Col1158A", NULL, "user", "pass") == T_PDH_OK, "PdhPlaSetRunAsA");
    CHECK(pSrW(L"Col1158W", NULL, L"user", L"pass") == T_PDH_OK, "PdhPlaSetRunAsW");
    CHECK(pRunAs(L"Col1158W", NULL, L"user2", L"pass2") == T_PDH_OK, "PdhiPlaRunAs");
    CHECK(pSetRunAsI(L"Col1158W", NULL, L"user3", L"pass3") == T_PDH_OK, "PdhiPlaSetRunAs");

    CHECK(pStA("Col1158A", NULL) == T_PDH_OK, "PdhPlaStartA");
    CHECK(pStA("Col1158A", NULL) == T_PDH_PLA_ALREADY_RUNNING, "PdhPlaStartA dup");
    CHECK(pDlA("Col1158A", NULL) == T_PDH_PLA_ALREADY_RUNNING, "PdhPlaDeleteA while running");
    CHECK(pSpA("Col1158A", NULL) == T_PDH_OK, "PdhPlaStopA");
    CHECK(pDlA("Col1158A", NULL) == T_PDH_OK, "PdhPlaDeleteA");
    CHECK(pDlA("Col1158A", NULL) == T_PDH_PLA_NOT_FOUND, "PdhPlaDeleteA missing");

    CHECK(pStW(L"Col1158W", NULL) == T_PDH_OK, "PdhPlaStartW");
    CHECK(pSpW(L"Col1158W", NULL) == T_PDH_OK, "PdhPlaStopW");
    CHECK(pDlW(L"Col1158W", NULL) == T_PDH_OK, "PdhPlaDeleteW");
}

/* ================================================================== 3. esent (75 stubs) */

static int g_ese_status_calls = 0;
static LONG WINAPI test_ese_status_cb(ULONG_PTR sesid, ULONG snp, ULONG snt, void *pv)
{
    (void)sesid; (void)snp; (void)snt; (void)pv;
    g_ese_status_calls++;
    return 0;
}

static void test_esent_apis(void)
{
    HMODULE h = LoadLibraryA("esent.dll");
    CHECK(h != NULL, "LoadLibraryA(esent.dll)");
    if (!h) return;

    typedef LONG (WINAPI *fn_CrInstW)(ULONG_PTR *, const WCHAR *);
    typedef LONG (WINAPI *fn_Init)(ULONG_PTR *);
    typedef LONG (WINAPI *fn_Term)(ULONG_PTR);
    typedef LONG (WINAPI *fn_BegSesW)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *);
    typedef LONG (WINAPI *fn_EndSes)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *fn_CrDbW)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
    typedef LONG (WINAPI *fn_ClDb)(ULONG_PTR, ULONG, ULONG);
    typedef LONG (WINAPI *fn_CrTblW)(ULONG_PTR, ULONG, const WCHAR *, ULONG, ULONG, ULONG_PTR *);
    typedef LONG (WINAPI *fn_ClTbl)(ULONG_PTR, ULONG_PTR);

    fn_CrInstW pCrInstW = (fn_CrInstW)GPA(h, "JetCreateInstanceW");
    fn_Init pInit = (fn_Init)GPA(h, "JetInit");
    fn_Term pTerm = (fn_Term)GPA(h, "JetTerm");
    fn_BegSesW pBegSesW = (fn_BegSesW)GPA(h, "JetBeginSessionW");
    fn_EndSes pEndSes = (fn_EndSes)GPA(h, "JetEndSession");
    fn_CrDbW pCrDbW = (fn_CrDbW)GPA(h, "JetCreateDatabaseW");
    fn_ClDb pClDb = (fn_ClDb)GPA(h, "JetCloseDatabase");
    fn_CrTblW pCrTblW = (fn_CrTblW)GPA(h, "JetCreateTableW");
    fn_ClTbl pClTbl = (fn_ClTbl)GPA(h, "JetCloseTable");
    CHECK(pCrInstW && pInit && pTerm && pBegSesW && pEndSes && pCrDbW && pClDb && pCrTblW && pClTbl, "esent core exports");
    if (!pCrInstW || !pInit || !pTerm || !pBegSesW || !pCrDbW) return;

    WCHAR tmp_dir[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmp_dir);
    WCHAR base_dir[MAX_PATH] = {}, db_path[MAX_PATH] = {}, bkp_dir[MAX_PATH] = {}, rst_dir[MAX_PATH] = {}, cmp_path[MAX_PATH] = {}, log_path[MAX_PATH] = {};
    _snwprintf(base_dir, MAX_PATH - 1, L"%stt_ese1158_%lu", tmp_dir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(base_dir, NULL);
    _snwprintf(db_path, MAX_PATH - 1, L"%s\\test.edb", base_dir);
    _snwprintf(bkp_dir, MAX_PATH - 1, L"%s\\bkp", base_dir);
    _snwprintf(rst_dir, MAX_PATH - 1, L"%s\\rst", base_dir);
    _snwprintf(cmp_path, MAX_PATH - 1, L"%s\\compact.edb", base_dir);
    _snwprintf(log_path, MAX_PATH - 1, L"%s\\dummy.log", base_dir);
    char db_a[MAX_PATH] = {}, bkp_a[MAX_PATH] = {}, rst_a[MAX_PATH] = {}, cmp_a[MAX_PATH] = {}, log_a[MAX_PATH] = {};
    WideCharToMultiByte(CP_ACP, 0, db_path, -1, db_a, MAX_PATH, NULL, NULL);
    WideCharToMultiByte(CP_ACP, 0, bkp_dir, -1, bkp_a, MAX_PATH, NULL, NULL);
    WideCharToMultiByte(CP_ACP, 0, rst_dir, -1, rst_a, MAX_PATH, NULL, NULL);
    WideCharToMultiByte(CP_ACP, 0, cmp_path, -1, cmp_a, MAX_PATH, NULL, NULL);
    WideCharToMultiByte(CP_ACP, 0, log_path, -1, log_a, MAX_PATH, NULL, NULL);

    ULONG_PTR inst = 0, ses = 0, tbl = 0;
    ULONG dbid = 0;
    CHECK(pCrInstW(&inst, L"inst1158") == 0 && inst != 0, "JetCreateInstanceW");
    CHECK(pInit(&inst) == 0, "JetInit");
    CHECK(pBegSesW(inst, &ses, NULL, NULL) == 0 && ses != 0, "JetBeginSessionW");
    CHECK(pCrDbW(ses, db_path, NULL, &dbid, 0) == 0, "JetCreateDatabaseW");
    CHECK(pCrTblW(ses, dbid, L"Users", 16, 80, &tbl) == 0, "JetCreateTableW");
    pClTbl(ses, tbl);

    /* Resource param, CrashDump, Tracing, FreeBuffer, DebugExtensionNotify */
    typedef LONG (WINAPI *fn_SetRes)(ULONG_PTR, ULONG, ULONG, ULONG_PTR);
    typedef LONG (WINAPI *fn_GetRes)(ULONG_PTR, ULONG, ULONG, ULONG_PTR *);
    typedef LONG (WINAPI *fn_Crash)(ULONG);
    typedef LONG (WINAPI *fn_Trace)(ULONG, ULONG, ULONG_PTR);
    typedef LONG (WINAPI *fn_FreeBuf)(char *);
    typedef void (WINAPI *fn_DbgNotify)(ULONG, uint64_t);

    fn_SetRes pSetRes = (fn_SetRes)GPA(h, "JetSetResourceParam");
    fn_GetRes pGetRes = (fn_GetRes)GPA(h, "JetGetResourceParam");
    fn_Crash pCrash = (fn_Crash)GPA(h, "JetConfigureProcessForCrashDump");
    fn_Trace pTrace = (fn_Trace)GPA(h, "JetTracing");
    fn_FreeBuf pFreeBuf = (fn_FreeBuf)GPA(h, "JetFreeBuffer");
    fn_DbgNotify pDbgNot = (fn_DbgNotify)GPA(h, "DebugExtensionNotify");

    ULONG_PTR rval = 0;
    CHECK(pSetRes && pGetRes && pSetRes(inst, 1, 2, 0x1234u) == 0 && pGetRes(inst, 1, 2, &rval) == 0 && rval == 0x1234u, "JetSet/GetResourceParam");
    CHECK(pSetRes(0xDEADu, 1, 2, 1) == -1115 /* JET_errInvalidInstance */, "JetSetResourceParam bad inst");
    CHECK(pCrash && pCrash(1) == 0 && pCrash(0x1000u) == -900 /* JET_errInvalidGrbit */, "JetConfigureProcessForCrashDump");
    CHECK(pTrace && pTrace(1, 2, 3) == 0 && pTrace(99, 0, 0) == -1003, "JetTracing");
    CHECK(pFreeBuf && pFreeBuf(NULL) == 0, "JetFreeBuffer(NULL)");
    CHECK(pDbgNot != NULL, "DebugExtensionNotify");
    if (pDbgNot) pDbgNot(1, 0x123456789ABCDEF0ULL);

    /* Backup & Restore (Instance + default + A/W) */
    typedef LONG (WINAPI *fn_BkpInstW)(ULONG_PTR, const WCHAR *, ULONG, void *);
    typedef LONG (WINAPI *fn_BkpInstA)(ULONG_PTR, const char *, ULONG, void *);
    typedef LONG (WINAPI *fn_BkpW)(const WCHAR *, ULONG, void *);
    typedef LONG (WINAPI *fn_BkpA)(const char *, ULONG, void *);
    typedef LONG (WINAPI *fn_RstInstW)(ULONG_PTR, const WCHAR *, const WCHAR *, void *);
    typedef LONG (WINAPI *fn_RstInstA)(ULONG_PTR, const char *, const char *, void *);
    typedef LONG (WINAPI *fn_Rst2W)(const WCHAR *, const WCHAR *, void *);
    typedef LONG (WINAPI *fn_Rst2A)(const char *, const char *, void *);
    typedef LONG (WINAPI *fn_RstW)(const WCHAR *, void *);
    typedef LONG (WINAPI *fn_RstA)(const char *, void *);

    fn_BkpInstW pBkpIW = (fn_BkpInstW)GPA(h, "JetBackupInstanceW");
    fn_BkpInstA pBkpIA = (fn_BkpInstA)GPA(h, "JetBackupInstanceA");
    fn_BkpW pBkpW = (fn_BkpW)GPA(h, "JetBackupW");
    fn_BkpA pBkpA = (fn_BkpA)GPA(h, "JetBackupA");
    fn_RstInstW pRstIW = (fn_RstInstW)GPA(h, "JetRestoreInstanceW");
    fn_RstInstA pRstIA = (fn_RstInstA)GPA(h, "JetRestoreInstanceA");
    fn_Rst2W pRst2W = (fn_Rst2W)GPA(h, "JetRestore2W");
    fn_Rst2A pRst2A = (fn_Rst2A)GPA(h, "JetRestore2A");
    fn_RstW pRstW = (fn_RstW)GPA(h, "JetRestoreW");
    fn_RstA pRstA = (fn_RstA)GPA(h, "JetRestoreA");

    g_ese_status_calls = 0;
    CHECK(pBkpIW && pBkpIW(inst, bkp_dir, 0, (void *)test_ese_status_cb) == 0 && g_ese_status_calls >= 2, "JetBackupInstanceW");
    CHECK(pBkpIW(0xDEADu, bkp_dir, 0, NULL) == -1115, "JetBackupInstanceW bad inst");
    CHECK(pBkpIA && pBkpIA(inst, bkp_a, 0, NULL) == 0, "JetBackupInstanceA");
    CHECK(pBkpW && pBkpW(bkp_dir, 0, NULL) == 0, "JetBackupW");
    CHECK(pBkpA && pBkpA(bkp_a, 0, NULL) == 0, "JetBackupA");

    WCHAR bkp_file[MAX_PATH] = {}, rst_file[MAX_PATH] = {};
    _snwprintf(bkp_file, MAX_PATH - 1, L"%s\\test.edb", bkp_dir);
    _snwprintf(rst_file, MAX_PATH - 1, L"%s\\test.edb", rst_dir);
    CHECK(GetFileAttributesW(bkp_file) != INVALID_FILE_ATTRIBUTES, "backup file created on disk");

    CHECK(pRstIW && pRstIW(inst, bkp_dir, rst_dir, NULL) == 0, "JetRestoreInstanceW");
    CHECK(GetFileAttributesW(rst_file) != INVALID_FILE_ATTRIBUTES, "restored file created on disk");
    CHECK(pRstIA && pRstIA(inst, bkp_a, rst_a, NULL) == 0, "JetRestoreInstanceA");
    /* Win11 26100: single-instance JetRestore* while a multi-instance is active returns JET_errRunningInMultiInstanceMode (-1081) */
    CHECK(pRst2W && pRst2W(bkp_dir, rst_dir, NULL) == -1081, "JetRestore2W multi-instance -> -1081");
    CHECK(pRst2A && pRst2A(bkp_a, rst_a, NULL) == -1081, "JetRestore2A multi-instance -> -1081");
    CHECK(pRstW && pRstW(bkp_dir, NULL) == -1081 && pRstW(L"C:\\NoSuchBackupDir1158", NULL) == -1081, "JetRestoreW multi-instance -> -1081");
    CHECK(pRstA && pRstA(bkp_a, NULL) == -1081, "JetRestoreA multi-instance -> -1081");

    /* External & Surrogate Backup */
    typedef LONG (WINAPI *fn_BegExt)(ULONG);
    typedef LONG (WINAPI *fn_BegExtI)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *fn_EndExtI)(ULONG_PTR);
    typedef LONG (WINAPI *fn_EndExtI2)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *fn_BegSur)(ULONG_PTR, ULONG, ULONG, ULONG);
    typedef LONG (WINAPI *fn_EndSur)(ULONG_PTR, ULONG);

    fn_BegExt pBegExt = (fn_BegExt)GPA(h, "JetBeginExternalBackup");
    fn_BegExtI pBegExtI = (fn_BegExtI)GPA(h, "JetBeginExternalBackupInstance");
    fn_EndExtI pEndExtI = (fn_EndExtI)GPA(h, "JetEndExternalBackupInstance");
    fn_EndExtI2 pEndExtI2 = (fn_EndExtI2)GPA(h, "JetEndExternalBackupInstance2");
    fn_BegSur pBegSur = (fn_BegSur)GPA(h, "JetBeginSurrogateBackup");
    fn_EndSur pEndSur = (fn_EndSur)GPA(h, "JetEndSurrogateBackup");

    CHECK(pBegExtI && pEndExtI && pEndExtI2 && pBegExt && pBegSur && pEndSur, "ext/surrogate backup exports");
    if (pBegExtI && pEndExtI && pEndExtI2) {
        CHECK(pBegExtI(inst, 0) == 0, "JetBeginExternalBackupInstance");
        CHECK(pBegExtI(inst, 0) == -505 /* JET_errBackupInProgress */, "JetBeginExternalBackupInstance dup");
        CHECK(pEndExtI(inst) == 0, "JetEndExternalBackupInstance");
        CHECK(pEndExtI2(inst, 0) == -1003 /* JET_errInvalidParameter */, "JetEndExternalBackupInstance2 grbit=0 -> -1003");
        CHECK(pEndExtI2(inst, 1 /* JET_bitBackupEndNormal */) == -520 /* JET_errNoBackup */, "JetEndExternalBackupInstance2 without begin");
        CHECK(pBegExt(0) == 0 && pEndExtI2(inst, 1 /* JET_bitBackupEndNormal */) == 0, "JetBeginExternalBackup + End2");
    }
    if (pBegSur && pEndSur) {
        CHECK(pBegSur(inst, 5, 2, 0) == -1003, "JetBeginSurrogateBackup bad range");
        CHECK(pBegSur(inst, 1, 5, 0) == -1003, "JetBeginSurrogateBackup grbit=0 -> -1003");
        CHECK(pBegSur(inst, 1, 5, 1) == 0 && pBegSur(inst, 1, 5, 1) == -505, "JetBeginSurrogateBackup");
        CHECK(pEndSur(inst, 0) == -1003, "JetEndSurrogateBackup grbit=0 -> -1003");
        CHECK(pEndSur(inst, 1 /* JET_bitBackupEndNormal */) == 0 && pEndSur(inst, 1) == -520, "JetEndSurrogateBackup");
    }

    /* OpenFile / ReadFile / CloseFile / RemoveLogfile */
    typedef LONG (WINAPI *fn_OpenFileI)(ULONG_PTR, const WCHAR *, ULONG_PTR *, ULONG *, ULONG *);
    typedef LONG (WINAPI *fn_ReadFileI)(ULONG_PTR, ULONG_PTR, void *, ULONG, ULONG *);
    typedef LONG (WINAPI *fn_CloseFileI)(ULONG_PTR, ULONG_PTR);
    typedef LONG (WINAPI *fn_CloseFile)(ULONG_PTR);
    typedef LONG (WINAPI *fn_RemLogW)(const WCHAR *, const WCHAR *, ULONG);
    typedef LONG (WINAPI *fn_RemLogA)(const char *, const char *, ULONG);

    fn_OpenFileI pOfI = (fn_OpenFileI)GPA(h, "JetOpenFileInstanceW");
    fn_ReadFileI pRfI = (fn_ReadFileI)GPA(h, "JetReadFileInstance");
    fn_CloseFileI pCfI = (fn_CloseFileI)GPA(h, "JetCloseFileInstance");
    fn_CloseFile pCf = (fn_CloseFile)GPA(h, "JetCloseFile");
    fn_RemLogW pRlW = (fn_RemLogW)GPA(h, "JetRemoveLogfileW");
    fn_RemLogA pRlA = (fn_RemLogA)GPA(h, "JetRemoveLogfileA");

    if (pOfI && pRfI && pCfI && pCf) {
        ULONG_PTR hf = 0; ULONG lo = 0, hi = 0, got = 0; char magic[8] = {};
        CHECK(pOfI(inst, db_path, &hf, &lo, &hi) == 0 && hf != 0 && lo > 0, "JetOpenFileInstanceW");
        CHECK(pRfI(inst, hf, magic, 8, &got) == 0 && got == 8 && memcmp(magic, "TTESE01", 7) == 0, "JetReadFileInstance");
        CHECK(pCfI(inst, hf) == 0 && pCfI(inst, hf) == -1003, "JetCloseFileInstance + double close");
        CHECK(pCf(0x99999u) == -1003, "JetCloseFile invalid handle");
    }
    if (pRlW && pRlA) {
        HANDLE fl = CreateFileW(log_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (fl != INVALID_HANDLE_VALUE) CloseHandle(fl);
        CHECK(pRlW(db_path, log_path, 0) == 0, "JetRemoveLogfileW");
        CHECK(pRlA(db_a, log_a, 0) == -1811 /* JET_errFileNotFound */, "JetRemoveLogfileA missing");
    }

    /* OS Snapshot & SnapshotStart/Stop */
    typedef LONG (WINAPI *fn_OsPrep)(ULONG_PTR *, ULONG);
    typedef LONG (WINAPI *fn_OsPrepI)(ULONG_PTR, ULONG_PTR, ULONG);
    typedef LONG (WINAPI *fn_OsFrzW)(ULONG_PTR, ULONG *, void **, ULONG);
    typedef LONG (WINAPI *fn_OsSimple)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *fn_OsTruncI)(ULONG_PTR, ULONG_PTR, ULONG);
    typedef LONG (WINAPI *fn_SnapStartW)(ULONG_PTR, const WCHAR *, ULONG);
    typedef LONG (WINAPI *fn_SnapStartA)(ULONG_PTR, const char *, ULONG);

    fn_OsPrep pOsPrep = (fn_OsPrep)GPA(h, "JetOSSnapshotPrepare");
    fn_OsPrepI pOsPrepI = (fn_OsPrepI)GPA(h, "JetOSSnapshotPrepareInstance");
    fn_OsFrzW pOsFrz = (fn_OsFrzW)GPA(h, "JetOSSnapshotFreezeW");
    fn_OsSimple pOsThaw = (fn_OsSimple)GPA(h, "JetOSSnapshotThaw");
    fn_OsSimple pOsAbort = (fn_OsSimple)GPA(h, "JetOSSnapshotAbort");
    fn_OsSimple pOsEnd = (fn_OsSimple)GPA(h, "JetOSSnapshotEnd");
    fn_OsSimple pOsTrunc = (fn_OsSimple)GPA(h, "JetOSSnapshotTruncateLog");
    fn_OsTruncI pOsTruncI = (fn_OsTruncI)GPA(h, "JetOSSnapshotTruncateLogInstance");
    fn_SnapStartW pSsW = (fn_SnapStartW)GPA(h, "JetSnapshotStartW");
    fn_SnapStartA pSsA = (fn_SnapStartA)GPA(h, "JetSnapshotStartA");
    fn_OsSimple pSsStop = (fn_OsSimple)GPA(h, "JetSnapshotStop");

    if (pOsPrep && pOsPrepI && pOsFrz && pOsThaw && pOsAbort && pOsEnd && pOsTrunc && pOsTruncI) {
        ULONG_PTR sid = 0; ULONG cnt = 99; void *arr = NULL;
        /* Pass JET_bitContinueAfterThaw (0x4) to keep snapId alive past Thaw for TruncateLog + End */
        CHECK(pOsPrep(&sid, 0x4) == 0 && sid != 0, "JetOSSnapshotPrepare(ContinueAfterThaw)");
        CHECK(pOsPrepI(sid, inst, 0) == 0 && pOsPrepI(0xBADu, inst, 0) == -2404, "JetOSSnapshotPrepareInstance");
        CHECK(pOsThaw(sid, 0) == -2401 /* invalid seq before freeze */, "JetOSSnapshotThaw before freeze");
        CHECK(pOsFrz(sid, &cnt, &arr, 0) == 0 && cnt == 0, "JetOSSnapshotFreezeW");
        CHECK(pOsThaw(sid, 0) == 0, "JetOSSnapshotThaw");
        CHECK(pOsTrunc(sid, 0) == 0 && pOsTruncI(sid, inst, 0) == 0, "JetOSSnapshotTruncateLog*");
        CHECK(pOsEnd(sid, 0) == 0 && pOsEnd(sid, 0) == -2404, "JetOSSnapshotEnd + double end");
        /* Without JET_bitContinueAfterThaw, Thaw ends the snapshot session so End returns -2404 */
        CHECK(pOsPrep(&sid, 0) == 0 && pOsFrz(sid, &cnt, &arr, 0) == 0 && pOsThaw(sid, 0) == 0 && pOsEnd(sid, 0) == -2404,
              "JetOSSnapshotThaw without ContinueAfterThaw ends session");
        CHECK(pOsPrep(&sid, 0) == 0 && pOsAbort(sid, 0) == 0 && pOsAbort(sid, 0) == -2404, "JetOSSnapshotAbort");
    }
    if (pSsW && pSsA && pSsStop) {
        CHECK(pSsW(inst, L"snap1", 0) == 0 && pSsA(inst, "snap2", 0) == -2401, "JetSnapshotStartW/A");
        CHECK(pSsStop(inst, 0) == 0 && pSsStop(inst, 0) == -2401, "JetSnapshotStop");
    }

    /* Compact, Defragment, Upgrade, Scan, ConvertDDL, DBUtilities, PatchPages, PageInfo, Reseed, FaultInj, JetTest */
    typedef LONG (WINAPI *fn_CompactW)(ULONG_PTR, const WCHAR *, const WCHAR *, void *, void *, ULONG);
    typedef LONG (WINAPI *fn_CompactA)(ULONG_PTR, const char *, const char *, void *, void *, ULONG);
    typedef LONG (WINAPI *fn_DefragW)(ULONG_PTR, ULONG, const WCHAR *, ULONG *, ULONG *, ULONG);
    typedef LONG (WINAPI *fn_DefragA)(ULONG_PTR, ULONG, const char *, ULONG *, ULONG *, ULONG);
    typedef LONG (WINAPI *fn_Defrag2W)(ULONG_PTR, ULONG, const WCHAR *, ULONG *, ULONG *, void *, ULONG);
    typedef LONG (WINAPI *fn_Defrag2A)(ULONG_PTR, ULONG, const char *, ULONG *, ULONG *, void *, ULONG);
    typedef LONG (WINAPI *fn_UpgW)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG);
    typedef LONG (WINAPI *fn_UpgA)(ULONG_PTR, const char *, const char *, ULONG);
    typedef LONG (WINAPI *fn_Scan)(ULONG_PTR, ULONG, ULONG *, ULONG, void *, ULONG);
    typedef LONG (WINAPI *fn_ConvDDL)(ULONG_PTR, ULONG, ULONG, void *, ULONG);
    typedef LONG (WINAPI *fn_DbUtil)(void *);
    typedef LONG (WINAPI *fn_PatchPg)(ULONG_PTR, ULONG, ULONG, ULONG, void *, ULONG, ULONG);
    typedef LONG (WINAPI *fn_PageInfo)(const void *, ULONG, void *, ULONG, ULONG, ULONG);
    typedef LONG (WINAPI *fn_BegResW)(ULONG_PTR, const WCHAR *, ULONG);
    typedef LONG (WINAPI *fn_BegResA)(ULONG_PTR, const char *, ULONG);
    typedef LONG (WINAPI *fn_EndResW)(ULONG_PTR, const WCHAR *, LONG, LONG, LONG, ULONG);
    typedef LONG (WINAPI *fn_EndResA)(ULONG_PTR, const char *, LONG, LONG, LONG, ULONG);
    typedef LONG (WINAPI *fn_FaultInj)(ULONG, ULONG, ULONG, ULONG);
    typedef LONG (WINAPI *fn_JetTest)(ULONG, void *);
    typedef LONG (WINAPI *fn_InstOp)(ULONG_PTR);

    fn_CompactW pCmpW = (fn_CompactW)GPA(h, "JetCompactW");
    fn_CompactA pCmpA = (fn_CompactA)GPA(h, "JetCompactA");
    fn_DefragW pDfW = (fn_DefragW)GPA(h, "JetDefragmentW");
    fn_DefragA pDfA = (fn_DefragA)GPA(h, "JetDefragmentA");
    fn_Defrag2W pDf2W = (fn_Defrag2W)GPA(h, "JetDefragment2W");
    fn_Defrag2A pDf2A = (fn_Defrag2A)GPA(h, "JetDefragment2A");
    fn_UpgW pUpgW = (fn_UpgW)GPA(h, "JetUpgradeDatabaseW");
    fn_UpgA pUpgA = (fn_UpgA)GPA(h, "JetUpgradeDatabaseA");
    fn_Scan pScan = (fn_Scan)GPA(h, "JetDatabaseScan");
    fn_ConvDDL pCddl = (fn_ConvDDL)GPA(h, "JetConvertDDLW");
    fn_DbUtil pDbu = (fn_DbUtil)GPA(h, "JetDBUtilitiesW");
    fn_PatchPg pPpg = (fn_PatchPg)GPA(h, "JetPatchDatabasePagesW");
    fn_PageInfo pPi = (fn_PageInfo)GPA(h, "JetGetPageInfo");
    fn_PageInfo pPi2 = (fn_PageInfo)GPA(h, "JetGetPageInfo2");
    fn_BegResW pBrW = (fn_BegResW)GPA(h, "JetBeginDatabaseIncrementalReseedW");
    fn_BegResA pBrA = (fn_BegResA)GPA(h, "JetBeginDatabaseIncrementalReseedA");
    fn_EndResW pErW = (fn_EndResW)GPA(h, "JetEndDatabaseIncrementalReseedW");
    fn_EndResA pErA = (fn_EndResA)GPA(h, "JetEndDatabaseIncrementalReseedA");
    fn_FaultInj pFi = (fn_FaultInj)GPA(h, "JetEnableFaultInjection");
    fn_JetTest pJt = (fn_JetTest)GPA(h, "JetTest");
    fn_InstOp pTruncI = (fn_InstOp)GPA(h, "JetTruncateLogInstance");
    fn_InstOp pStopBkpI = (fn_InstOp)GPA(h, "JetStopBackupInstance");
    fn_InstOp pStopSvcI = (fn_InstOp)GPA(h, "JetStopServiceInstance");

    CHECK(pCmpW && pCmpW(ses, db_path, cmp_path, NULL, NULL, 0) == 0 && GetFileAttributesW(cmp_path) != INVALID_FILE_ATTRIBUTES, "JetCompactW");
    CHECK(pCmpW(ses, db_path, cmp_path, (void *)(uintptr_t)0x1000, NULL, 0) == -1003, "JetCompactW bad pfnStatus");
    CHECK(pCmpA && pCmpA(ses, db_a, cmp_a, NULL, NULL, 0) == 0, "JetCompactA");
    ULONG passes = 0, secs = 99;
    CHECK(pDfW && pDfW(ses, dbid, L"Users", &passes, &secs, 0) == 0 && passes == 1 && secs == 0, "JetDefragmentW");
    CHECK(pDfW(ses, dbid, L"NoSuchTable", NULL, NULL, 0) == -1305, "JetDefragmentW missing table");
    CHECK(pDfA && pDfA(ses, dbid, "Users", &passes, &secs, 0) == 0, "JetDefragmentA");
    CHECK(pDf2W && pDf2W(ses, dbid, L"Users", &passes, &secs, NULL, 0) == 0, "JetDefragment2W");
    CHECK(pDf2A && pDf2A(ses, dbid, "Users", &passes, &secs, NULL, 0) == 0, "JetDefragment2A");
    CHECK(pUpgW && pUpgW(ses, db_path, NULL, 0) == 0 && pUpgA && pUpgA(ses, db_a, NULL, 0) == 0, "JetUpgradeDatabaseW/A");
    ULONG scan_sec = 7;
    CHECK(pScan && pScan(ses, dbid, &scan_sec, 0, NULL, 0) == 0 && scan_sec == 0, "JetDatabaseScan");
    CHECK(pScan(ses, dbid, &scan_sec, 0, (void *)(uintptr_t)0x1000, 0) == -1003, "JetDatabaseScan bad pfn");
    CHECK(pCddl && pCddl(ses, dbid, 0, NULL, 0) == -1003 && pCddl(ses, dbid, 1, NULL, 0) == -1001, "JetConvertDDLW");
    ULONG dbu_hdr[2] = { 8, 1 };
    CHECK(pDbu && pDbu(NULL) == -1003 && pDbu(dbu_hdr) == -1001, "JetDBUtilitiesW");
    BYTE pg[4096] = {}; pg[0] = 0x55; pg[4] = 0xAA;
    CHECK(pPpg && pPpg(ses, dbid, 1, 1, pg, sizeof(pg), 0) == -1001 && pPpg(ses, dbid, 1, 0, pg, sizeof(pg), 0) == -1003, "JetPatchDatabasePagesW");
    ULONG pinfo[8] = {};
    CHECK(pPi && pPi(pg, sizeof(pg), pinfo, sizeof(pinfo), 0, 0) == 0 && pinfo[0] == 1 && pinfo[1] == 1, "JetGetPageInfo");
    CHECK(pPi2 && pPi2(pg, 100, pinfo, sizeof(pinfo), 0, 0) == -1003, "JetGetPageInfo2 misaligned");
    CHECK(pBrW && pErW && pBrW(inst, db_path, 0) == 0 && pBrW(inst, db_path, 0) == -1906 &&
          pErW(inst, db_path, 10, 5, 2, 0) == -1003 && pErW(inst, db_path, 1, 2, 5, 0) == 0 &&
          pErW(inst, db_path, 1, 2, 5, 0) == -1906, "JetBegin/EndDatabaseIncrementalReseedW");
    CHECK(pBrA && pErA && pBrA(inst, db_a, 0) == 0 && pErA(inst, db_a, 1, 1, 2, 0) == 0, "JetBegin/EndDatabaseIncrementalReseedA");
    CHECK(pFi && pFi(0, 0, 0, 0) == -1003 && pFi(1, 1, 50, 0) == -1001, "JetEnableFaultInjection");
    CHECK(pJt && pJt(0, NULL) == -1003 && pJt(1, NULL) == -1001, "JetTest");
    CHECK(pTruncI && pTruncI(inst) == 0 && pTruncI(0xDEADu) == -1115, "JetTruncateLogInstance");
    CHECK(pStopBkpI && pStopBkpI(inst) == 0 && pStopBkpI(0xDEADu) == -1115, "JetStopBackupInstance");
    CHECK(pStopSvcI && pStopSvcI(inst) == 0 && pStopSvcI(0xDEADu) == -1115, "JetStopServiceInstance");

    pClDb(ses, dbid, 0);
    pEndSes(ses, 0);
    pTerm(inst);
    /* Now in single-instance mode (no active multi-instances): single-instance JetRestore* succeeds */
    CHECK(pRst2W && pRst2W(bkp_dir, rst_dir, NULL) == 0, "JetRestore2W single-instance");
    CHECK(pRst2A && pRst2A(bkp_a, rst_a, NULL) == 0, "JetRestore2A single-instance");
    CHECK(pRstW && pRstW(bkp_dir, NULL) == 0 && pRstW(L"C:\\NoSuchBackupDir1158", NULL) == -503, "JetRestoreW single-instance");
    CHECK(pRstA && pRstA(bkp_a, NULL) == 0, "JetRestoreA single-instance");
    DeleteFileW(bkp_file); DeleteFileW(rst_file); DeleteFileW(cmp_path); DeleteFileW(db_path);
    RemoveDirectoryW(bkp_dir); RemoveDirectoryW(rst_dir); RemoveDirectoryW(base_dir);
}

/* ================================================================== 4. rpcrt4 (55 stubs + RpcMgmtSetServerStackSize) */

static void *WINAPI test_midl_alloc(size_t sz) { return HeapAlloc(GetProcessHeap(), 0, sz); }
static void WINAPI test_midl_free(void *p) { if (p) HeapFree(GetProcessHeap(), 0, p); }

typedef struct { ULONG a; ULONG b; } T_PAIR;

static void test_rpcrt4_apis(void)
{
    HMODULE h = LoadLibraryA("rpcrt4.dll");
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(h != NULL && adv != NULL, "LoadLibraryA(rpcrt4/advapi32)");
    if (!h) return;

    /* 1. RpcMgmtSetServerStackSize: this program has made no server endpoint (Windows 11, sweep165
     * RpcMgmtSetServerStackSize.first_rpc_call_of_the_process.0x10000 and in_one_process.10000_10000_10000_10000) */
    typedef LONG (WINAPI *fn_SetStack)(ULONG);
    fn_SetStack pSetStack = (fn_SetStack)GPA(h, "RpcMgmtSetServerStackSize");
    CHECK(pSetStack && pSetStack(0x10000) == 0, "RpcMgmtSetServerStackSize == 0");

    /* 2. NdrHardStruct* + NdrType* + NdrUnmarshallBasetypeInline + NdrUserMarshalSimpleTypeConvert + NdrpMemoryIncrement */
    typedef unsigned char *(WINAPI *fn_NdrM)(PMIDL_STUB_MESSAGE, unsigned char *, PFORMAT_STRING);
    typedef unsigned char *(WINAPI *fn_NdrU)(PMIDL_STUB_MESSAGE, unsigned char **, PFORMAT_STRING, unsigned char);
    typedef void (WINAPI *fn_NdrS)(PMIDL_STUB_MESSAGE, unsigned char *, PFORMAT_STRING);
    typedef ULONG (WINAPI *fn_NdrMS)(PMIDL_STUB_MESSAGE, PFORMAT_STRING);
    typedef void (WINAPI *fn_NdrF)(PMIDL_STUB_MESSAGE, unsigned char *, PFORMAT_STRING);
    typedef void (WINAPI *fn_UnmBase)(PMIDL_STUB_MESSAGE, unsigned char *, unsigned char);
    typedef unsigned char *(WINAPI *fn_UmConv)(ULONG *, unsigned char *, unsigned char);
    typedef unsigned char *(WINAPI *fn_MemInc)(PMIDL_STUB_MESSAGE, unsigned char *, PFORMAT_STRING);

    fn_NdrM pHsM = (fn_NdrM)GPA(h, "NdrHardStructMarshall");
    fn_NdrU pHsU = (fn_NdrU)GPA(h, "NdrHardStructUnmarshall");
    fn_NdrS pHsS = (fn_NdrS)GPA(h, "NdrHardStructBufferSize");
    fn_NdrMS pHsMS = (fn_NdrMS)GPA(h, "NdrHardStructMemorySize");
    fn_NdrF pHsF = (fn_NdrF)GPA(h, "NdrHardStructFree");
    fn_NdrM pTyM = (fn_NdrM)GPA(h, "NdrTypeMarshall");
    fn_NdrU pTyU = (fn_NdrU)GPA(h, "NdrTypeUnmarshall");
    fn_NdrS pTyS = (fn_NdrS)GPA(h, "NdrTypeSize");
    fn_NdrF pTyF = (fn_NdrF)GPA(h, "NdrTypeFree");
    fn_UnmBase pUnmBase = (fn_UnmBase)GPA(h, "NdrUnmarshallBasetypeInline");
    fn_UmConv pUmConv = (fn_UmConv)GPA(h, "NdrUserMarshalSimpleTypeConvert");
    fn_MemInc pMemInc = (fn_MemInc)GPA(h, "NdrpMemoryIncrement");

    /* FC_HARD_STRUCT (0xb1), align=3, size=8, conformant_off=0, ptr_off=0, FC_ULONG(0x09), FC_ULONG(0x09), FC_END(0x5b) */
    static const unsigned char fmt_hard[] = { 0xb1, 0x03, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x09, 0x5b };
    static const unsigned char fmt_simple[] = { 0x15, 0x03, 0x08, 0x00, 0x09, 0x09, 0x5b };
    MIDL_STUB_DESC desc = {};
    desc.pfnAllocate = test_midl_alloc;
    desc.pfnFree = test_midl_free;

    unsigned char wire[64] = {};
    RPC_MESSAGE rm = {}; rm.DataRepresentation = 0x10; rm.Buffer = wire; rm.BufferLength = sizeof(wire);
    MIDL_STUB_MESSAGE sm = {}; sm.RpcMsg = &rm; sm.StubDesc = &desc; sm.pfnAllocate = test_midl_alloc; sm.pfnFree = test_midl_free;

    T_PAIR src = { 0x11223344u, 0x55667788u }, dst = { 0, 0 };
    unsigned char *pdst = (unsigned char *)&dst;
    sm.BufferLength = 0;
    pHsS(&sm, (unsigned char *)&src, fmt_hard);
    CHECK(sm.BufferLength == 8, "NdrHardStructBufferSize == 8 (got %lu)", (unsigned long)sm.BufferLength);
    sm.Buffer = sm.BufferStart = wire; sm.BufferEnd = wire + sizeof(wire);
    pHsM(&sm, (unsigned char *)&src, fmt_hard);
    CHECK(sm.Buffer == wire + 8, "NdrHardStructMarshall advanced 8");
    sm.Buffer = wire; sm.MemorySize = 0;
    CHECK(pHsMS(&sm, fmt_hard) == 8, "NdrHardStructMemorySize == 8");
    sm.Buffer = wire;
    pHsU(&sm, &pdst, fmt_hard, 0);
    CHECK(dst.a == src.a && dst.b == src.b, "NdrHardStructUnmarshall round-trip");
    pHsF(&sm, (unsigned char *)&dst, fmt_hard);

    /* NdrType* round-trip */
    dst.a = dst.b = 0;
    sm.BufferLength = 0;
    pTyS(&sm, (unsigned char *)&src, fmt_simple);
    CHECK(sm.BufferLength == 8, "NdrTypeSize == 8");
    sm.Buffer = wire;
    pTyM(&sm, (unsigned char *)&src, fmt_simple);
    sm.Buffer = wire;
    pTyU(&sm, &pdst, fmt_simple, 0);
    CHECK(dst.a == src.a && dst.b == src.b, "NdrTypeMarshall/Unmarshall round-trip");
    pTyF(&sm, (unsigned char *)&dst, fmt_simple);

    /* NdrUnmarshallBasetypeInline + NdrUserMarshalSimpleTypeConvert + NdrpMemoryIncrement */
    ULONG u32_out = 0;
    sm.Buffer = wire;
    pUnmBase(&sm, (unsigned char *)&u32_out, 0x09 /* FC_ULONG */);
    CHECK(u32_out == 0x11223344u && sm.Buffer == wire + 4, "NdrUnmarshallBasetypeInline");
    __attribute__((aligned(4))) unsigned char be_buf[8] = { 0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0 };
    /* Win11 26100 expects pFlags to point to USER_MARSHAL_CB with valid pStubMsg->RpcMsg */
    USER_MARSHAL_CB um_cb = {};
    um_cb.Flags = 0x00100000u;
    um_cb.pStubMsg = &sm;
    um_cb.Signature = 0x55535243u;
    rm.DataRepresentation = 0x10u; /* little-endian */
    unsigned char *after_le = pUmConv(&um_cb.Flags, be_buf, 0x09 /* FC_ULONG */);
    CHECK(after_le == be_buf + 4 && be_buf[0] == 0x12 && be_buf[3] == 0x78, "NdrUserMarshalSimpleTypeConvert LE no-swap");
    rm.DataRepresentation = 0x00u; /* big-endian */
    unsigned char *after = pUmConv(&um_cb.Flags, be_buf, 0x09 /* FC_ULONG */);
    CHECK(after == be_buf + 4 && be_buf[0] == 0x78 && be_buf[3] == 0x12, "NdrUserMarshalSimpleTypeConvert BE swap");
    rm.DataRepresentation = 0x10u;
    CHECK(pMemInc(&sm, (unsigned char *)&src, fmt_simple) == (unsigned char *)&src + 8, "NdrpMemoryIncrement");

    /* 3. NdrPartialIgnoreClientBufferSize / Marshall / ServerUnmarshall */
    typedef void (WINAPI *fn_PiSz)(PMIDL_STUB_MESSAGE, void *);
    typedef void (WINAPI *fn_PiUnm)(PMIDL_STUB_MESSAGE, void **);
    fn_PiSz pPiSz = (fn_PiSz)GPA(h, "NdrPartialIgnoreClientBufferSize");
    fn_PiSz pPiM = (fn_PiSz)GPA(h, "NdrPartialIgnoreClientMarshall");
    fn_PiUnm pPiU = (fn_PiUnm)GPA(h, "NdrPartialIgnoreServerUnmarshall");
    sm.BufferLength = 1;
    pPiSz(&sm, &src);
    CHECK(sm.BufferLength == 8, "NdrPartialIgnoreClientBufferSize aligned +4");
    sm.Buffer = wire;
    pPiM(&sm, &src);
    pPiM(&sm, NULL);
    void *p1 = NULL, *p2 = (void *)0xDEAD;
    sm.Buffer = wire;
    pPiU(&sm, &p1);
    pPiU(&sm, &p2);
    CHECK(p1 != NULL && p2 == NULL, "NdrPartialIgnore round-trip");

    /* 4. NdrMes* pickling (SimpleType + Type + ProcEncodeDecode2) */
    typedef SIZE_T (WINAPI *fn_MesStSz)(handle_t);
    typedef void (WINAPI *fn_MesStEnc)(handle_t, const MIDL_STUB_DESC *, const void *, short);
    typedef void (WINAPI *fn_MesStDec)(handle_t, void *, short);
    typedef SIZE_T (WINAPI *fn_MesTySz)(handle_t, const MIDL_STUB_DESC *, PFORMAT_STRING, const void *);
    typedef SIZE_T (WINAPI *fn_MesTySz2)(handle_t, const void *, const MIDL_STUB_DESC *, PFORMAT_STRING, const void *);
    typedef void (WINAPI *fn_MesTyEnc)(handle_t, const MIDL_STUB_DESC *, PFORMAT_STRING, const void *);
    typedef void (WINAPI *fn_MesTyDec)(handle_t, const MIDL_STUB_DESC *, PFORMAT_STRING, void *);
    typedef LONG_PTR (__cdecl *fn_MesProc2)(handle_t, const MIDL_STUB_DESC *, PFORMAT_STRING, ...);

    fn_MesStSz pMesStSz = (fn_MesStSz)GPA(h, "NdrMesSimpleTypeAlignSize");
    fn_MesStEnc pMesStEnc = (fn_MesStEnc)GPA(h, "NdrMesSimpleTypeEncode");
    fn_MesStDec pMesStDec = (fn_MesStDec)GPA(h, "NdrMesSimpleTypeDecode");
    fn_MesTySz pMesTySz = (fn_MesTySz)GPA(h, "NdrMesTypeAlignSize");
    fn_MesTySz2 pMesTySz2 = (fn_MesTySz2)GPA(h, "NdrMesTypeAlignSize2");
    fn_MesTyEnc pMesTyEnc = (fn_MesTyEnc)GPA(h, "NdrMesTypeEncode");
    fn_MesTyDec pMesTyDec = (fn_MesTyDec)GPA(h, "NdrMesTypeDecode");
    fn_MesProc2 pMesProc2 = (fn_MesProc2)GPA(h, "NdrMesProcEncodeDecode2");

    __attribute__((aligned(8))) char mbuf[256] = {};
    unsigned long enc_sz = 0;
    handle_t mh = NULL;
    CHECK(MesEncodeFixedBufferHandleCreate(mbuf, sizeof(mbuf), &enc_sz, &mh) == RPC_S_OK, "MesEncodeFixedBufferHandleCreate");
    CHECK(pMesStSz(mh) == 24, "NdrMesSimpleTypeAlignSize == 24");
    ULONG sval = 0xCAFE1158u, sout = 0;
    pMesStEnc(mh, &desc, &sval, 4);
    CHECK(enc_sz == 24, "NdrMesSimpleTypeEncode wrote 24 bytes");
    CHECK(pMesTySz(mh, &desc, fmt_simple, &src) == 16, "NdrMesTypeAlignSize == 16 after header");
    CHECK(pMesTySz2(mh, NULL, &desc, fmt_simple, &src) == 16, "NdrMesTypeAlignSize2 == 16");
    pMesTyEnc(mh, &desc, fmt_simple, &src);
    T_PAIR src2 = { 0xAABBCCDDu, 0x11223344u };
    pMesProc2(mh, &desc, fmt_simple, &src2);
    MesHandleFree(mh);

    handle_t dh = NULL;
    CHECK(MesDecodeBufferHandleCreate(mbuf, enc_sz, &dh) == RPC_S_OK, "MesDecodeBufferHandleCreate");
    pMesStDec(dh, &sout, 4);
    CHECK(sout == sval, "NdrMesSimpleTypeDecode round-trip (0x%lx)", (unsigned long)sout);
    T_PAIR dec1 = {}, dec2 = {};
    pMesTyDec(dh, &desc, fmt_simple, &dec1);
    CHECK(dec1.a == src.a && dec1.b == src.b, "NdrMesTypeDecode round-trip");
    pMesProc2(dh, &desc, fmt_simple, &dec2);
    CHECK(dec2.a == src2.a && dec2.b == src2.b, "NdrMesProcEncodeDecode2 round-trip");
    MesHandleFree(dh);

    /* 5. NdrServerInitializeMarshall / StubInitializeMarshall / ServerUnmarshall / ServerMarshall / DcomAsync */
    typedef void (WINAPI *fn_SrvInitM)(PRPC_MESSAGE, PMIDL_STUB_MESSAGE);
    typedef void (WINAPI *fn_StubInitM)(PRPC_MESSAGE, PMIDL_STUB_MESSAGE, void *);
    typedef void (WINAPI *fn_SrvUnm)(void *, PRPC_MESSAGE, PMIDL_STUB_MESSAGE, PMIDL_STUB_DESC, PFORMAT_STRING, void *);
    typedef void (WINAPI *fn_SrvM)(void *, void *, PMIDL_STUB_MESSAGE, PFORMAT_STRING);
    typedef LONG_PTR (__cdecl *fn_DcomCli)(const MIDL_STUB_DESC *, PFORMAT_STRING, ...);
    typedef LONG (WINAPI *fn_DcomStub)(void *, void *, PRPC_MESSAGE, DWORD *);

    fn_SrvInitM pSrvInitM = (fn_SrvInitM)GPA(h, "NdrServerInitializeMarshall");
    fn_StubInitM pStubInitM = (fn_StubInitM)GPA(h, "NdrStubInitializeMarshall");
    fn_SrvUnm pSrvUnm = (fn_SrvUnm)GPA(h, "NdrServerUnmarshall");
    fn_SrvM pSrvM = (fn_SrvM)GPA(h, "NdrServerMarshall");
    fn_DcomCli pDcomCli = (fn_DcomCli)GPA(h, "NdrDcomAsyncClientCall");
    fn_DcomStub pDcomStub = (fn_DcomStub)GPA(h, "NdrDcomAsyncStubCall");

    ULONG wire_u32 = 0x778899AAu, param_u32 = 0;
    RPC_MESSAGE smsg = {}; smsg.DataRepresentation = 0x10; smsg.Buffer = &wire_u32; smsg.BufferLength = 4;
    MIDL_STUB_MESSAGE ssm = {};
    unsigned char fmt_u32[2] = { 0x09, 0x5b };
    pSrvUnm(NULL, &smsg, &ssm, &desc, fmt_u32, &param_u32);
    CHECK(param_u32 == 0x778899AAu, "NdrServerUnmarshall base type");
    param_u32 = 0x55443322u;
    pSrvInitM(&smsg, &ssm);
    CHECK(ssm.Buffer == (unsigned char *)&wire_u32 && ssm.BufferLength == 0, "NdrServerInitializeMarshall");
    pSrvM(NULL, NULL, &ssm, fmt_u32);
    CHECK(wire_u32 == 0x55443322u, "NdrServerMarshall base type");
    pStubInitM(&smsg, &ssm, NULL);
    CHECK(ssm.RpcMsg == &smsg && ssm.BufferLength == 0, "NdrStubInitializeMarshall");
    CHECK(pDcomCli(NULL, NULL) == (LONG_PTR)(HRESULT)E_INVALIDARG, "NdrDcomAsyncClientCall(NULL)");
    CHECK(pDcomCli(&desc, fmt_u32, (void *)NULL) == (LONG_PTR)(HRESULT)E_INVALIDARG, "NdrDcomAsyncClientCall(NULL frame/this)");
    CHECK(pDcomStub(NULL, NULL, NULL, NULL) == (LONG)E_INVALIDARG, "NdrDcomAsyncStubCall(NULL)");
    typedef SIZE_T (WINAPI *fn_MesAl3)(void *, const void *, const void *, const void **, ULONG, const void *);
    fn_MesAl3 pMesAl3 = (fn_MesAl3)GPA(h, "NdrMesTypeAlignSize3");
    const void *type_tbl[1] = { fmt_u32 };
    DWORD exc1 = 0, exc2 = 0;
    if (pMesAl3) {
        EXPECT_EXC(exc1, pMesAl3(NULL, NULL, &desc, type_tbl, 0xFFFFFFFFu, &param_u32));
        EXPECT_EXC(exc2, pMesAl3(NULL, NULL, &desc, type_tbl, 0x3FFFFFFFu, &param_u32));
    }
    CHECK(pMesAl3 && exc1 == EXCEPTION_ACCESS_VIOLATION && exc2 == EXCEPTION_ACCESS_VIOLATION,
          "NdrMesTypeAlignSize3 NULL/overflow raises 0xC0000005 (got 0x%lx, 0x%lx)", (unsigned long)exc1, (unsigned long)exc2);

    /* 6. Legacy DCE 1.0 data_*_ndr / tree_*_ndr */
    typedef void (WINAPI *fn_DataFrom)(PRPC_MESSAGE, void *, char *, unsigned char);
    typedef void (WINAPI *fn_DataInto)(void *, PRPC_MESSAGE, char *, unsigned char);
    typedef void (WINAPI *fn_TreePeek)(PRPC_MESSAGE, unsigned char **, char *, unsigned char);
    fn_DataFrom pDFrom = (fn_DataFrom)GPA(h, "data_from_ndr");
    fn_DataInto pDInto = (fn_DataInto)GPA(h, "data_into_ndr");
    fn_DataInto pDSize = (fn_DataInto)GPA(h, "data_size_ndr");
    fn_DataInto pTInto = (fn_DataInto)GPA(h, "tree_into_ndr");
    fn_TreePeek pTPeek = (fn_TreePeek)GPA(h, "tree_peek_ndr");
    fn_DataInto pTSize = (fn_DataInto)GPA(h, "tree_size_ndr");

    unsigned char d1_wire[32] = {};
    RPC_MESSAGE d1m = {}; d1m.Buffer = d1_wire; d1m.BufferLength = 0;
    T_PAIR d1_src = { 0x10203040u, 0x50607080u }, d1_dst = {};
    pDSize(&d1_src, &d1m, "ll", 0);
    CHECK(d1m.BufferLength == 8, "data_size_ndr('ll') == 8");
    d1m.BufferLength = 0;
    pTSize(&d1_src, &d1m, "ll", 0);
    CHECK(d1m.BufferLength == 0, "tree_size_ndr('ll') == 0 (scalars only, no tree referents)");
    d1m.Buffer = d1_wire;
    pDInto(&d1_src, &d1m, "ll", 0);
    d1m.Buffer = d1_wire;
    pDFrom(&d1m, &d1_dst, "ll", 0);
    CHECK(d1_dst.a == d1_src.a && d1_dst.b == d1_src.b, "data_into_ndr/data_from_ndr round-trip");
    d1m.Buffer = d1_wire;
    pTInto(&d1_src, &d1m, "ll", 0);
    unsigned char *peek_p = NULL;
    d1m.Buffer = d1_wire;
    pTPeek(&d1m, &peek_p, "ll", 0);
    CHECK(peek_p == d1_wire, "tree_peek_ndr returned wire ptr");

    /* 7. RpcSsSetThreadHandle + NdrRpcSmSetClientToOsf */
    typedef void (WINAPI *fn_Void)(void);
    typedef void *(WINAPI *fn_GetTh)(void);
    typedef void (WINAPI *fn_SetTh)(void *);
    typedef void *(WINAPI *fn_SsAlloc)(SIZE_T);
    typedef void (WINAPI *fn_SetOsf)(PMIDL_STUB_MESSAGE);
    fn_Void pSsEn = (fn_Void)GPA(h, "RpcSsEnableAllocate");
    fn_Void pSsDis = (fn_Void)GPA(h, "RpcSsDisableAllocate");
    fn_GetTh pSsGet = (fn_GetTh)GPA(h, "RpcSsGetThreadHandle");
    fn_SetTh pSsSet = (fn_SetTh)GPA(h, "RpcSsSetThreadHandle");
    fn_SsAlloc pSsAlloc = (fn_SsAlloc)GPA(h, "RpcSsAllocate");
    fn_SetOsf pSetOsf = (fn_SetOsf)GPA(h, "NdrRpcSmSetClientToOsf");

    pSsEn();
    void *th = pSsGet();
    CHECK(th != NULL, "RpcSsGetThreadHandle");
    pSsSet(NULL);
    pSsSet(th);
    CHECK(pSsGet() == th, "RpcSsSetThreadHandle restored");
    void *mem_ss = pSsAlloc(32);
    CHECK(mem_ss != NULL, "RpcSsAllocate");
    pSsDis();

    MIDL_STUB_MESSAGE osf_sm = {};
    pSetOsf(&osf_sm);
    CHECK(osf_sm.pfnAllocate != NULL && osf_sm.pfnFree != NULL, "NdrRpcSmSetClientToOsf populated alloc/free");

    /* 8. RpcServerTestCancel */
    typedef LONG (WINAPI *fn_SrvTestCancel)(void *);
    typedef LONG (WINAPI *fn_CancelTh)(HANDLE);
    fn_SrvTestCancel pTestCancel = (fn_SrvTestCancel)GPA(h, "RpcServerTestCancel");
    fn_CancelTh pCancelTh = (fn_CancelTh)GPA(h, "RpcCancelThread");
    CHECK(pTestCancel((void *)0x1234) == RPC_S_INVALID_BINDING, "RpcServerTestCancel bad binding");
    CHECK(pTestCancel(NULL) == RPC_S_NO_CALL_ACTIVE, "RpcServerTestCancel no active call");
    HANDLE cur_th = NULL;
    if (DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &cur_th, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
        CHECK(pCancelTh(cur_th) == RPC_S_OK, "RpcCancelThread(self)");
        CHECK(pTestCancel(NULL) == RPC_S_OK, "RpcServerTestCancel saw cancel");
        CHECK(pTestCancel(NULL) == RPC_S_NO_CALL_ACTIVE, "RpcServerTestCancel cleared after test");
        CloseHandle(cur_th);
    }

    /* 9. NDR Pipes (8 stubs + NdrPipePull) */
    typedef void (WINAPI *fn_PipesInit)(void *, void *, const void *, char *);
    typedef void (WINAPI *fn_PipesDone)(void *);
    typedef void (WINAPI *fn_GetPart)(void *);
    typedef void (WINAPI *fn_GetPipeBuf)(void *, ULONG, void *);
    typedef void (WINAPI *fn_PipePush)(char *, void *, ULONG);
    typedef void (WINAPI *fn_PipePull)(char *, void *, ULONG, ULONG *);
    typedef void (WINAPI *fn_PipeSR)(void *, void *);
    typedef void (WINAPI *fn_MarkPipe)(void *, unsigned int);
    typedef void (WINAPI *fn_DonePipe)(void *);

    fn_PipesInit pPipesInit = (fn_PipesInit)GPA(h, "NdrPipesInitialize");
    fn_PipesDone pPipesDone = (fn_PipesDone)GPA(h, "NdrPipesDone");
    fn_GetPart pGetPart = (fn_GetPart)GPA(h, "NdrGetPartialBuffer");
    fn_GetPipeBuf pGetPB = (fn_GetPipeBuf)GPA(h, "NdrGetPipeBuffer");
    fn_PipePush pPush = (fn_PipePush)GPA(h, "NdrPipePush");
    fn_PipePull pPull = (fn_PipePull)GPA(h, "NdrPipePull");
    fn_PipeSR pPipeSR = (fn_PipeSR)GPA(h, "NdrPipeSendReceive");
    fn_MarkPipe pMark = (fn_MarkPipe)GPA(h, "NdrMarkNextActivePipe");
    fn_DonePipe pDoneP = (fn_DonePipe)GPA(h, "NdrIsAppDoneWithPipes");

    RPC_MESSAGE pmsg = {}; MIDL_STUB_MESSAGE psm = {}; psm.RpcMsg = &pmsg;
    char pipe_desc[64] = {};
    pPipesInit(&psm, pipe_desc, NULL, NULL);
    pGetPB(&psm, 64, NULL);
    CHECK(psm.Buffer != NULL && psm.BufferLength == 64, "NdrGetPipeBuffer allocated");
    pGetPart(&psm);
    CHECK(psm.Buffer != NULL, "NdrGetPartialBuffer reallocated");
    const char payload[] = "PIPE1158";
    pPush(pipe_desc, (void *)payload, 8);
    pPush(pipe_desc, NULL, 0); /* EOF */
    char pulled[16] = {}; ULONG got_p = 0;
    pPull(pipe_desc, pulled, sizeof(pulled), &got_p);
    CHECK(got_p == 8 && memcmp(pulled, "PIPE1158", 8) == 0, "NdrPipePush/Pull round-trip");
    pDoneP(pipe_desc);
    pMark(pipe_desc, 1);
    memcpy(psm.Buffer, "SR11", 4); psm.Buffer += 4;
    pPipeSR(&psm, pipe_desc);
    got_p = 0;
    pPull(pipe_desc, pulled, sizeof(pulled), &got_p);
    CHECK(got_p == 4 && memcmp(pulled, "SR11", 4) == 0, "NdrPipeSendReceive -> NdrPipePull");
    pPipesDone(&psm);
    if (pmsg.Buffer) {
        typedef void (WINAPI *fn_FreePB)(PRPC_MESSAGE);
        fn_FreePB pFpb = (fn_FreePB)GPA(h, "I_RpcFreePipeBuffer");
        if (pFpb) pFpb(&pmsg);
    }

    /* 10. NdrpCreateStub + NdrpGetTypeGenCookie / FormatString / Release */
    typedef HRESULT (WINAPI *fn_CrStub)(const GUID *, void *, void **);
    typedef HRESULT (WINAPI *fn_GetCk)(void **);
    typedef HRESULT (WINAPI *fn_GetTfs)(void *, void **, USHORT *);
    typedef HRESULT (WINAPI *fn_Rel)(void *);
    fn_CrStub pCrStub = (fn_CrStub)GPA(h, "NdrpCreateStub");
    fn_GetCk pGetCk = (fn_GetCk)GPA(h, "NdrpGetTypeGenCookie");
    fn_GetTfs pGetTfs = (fn_GetTfs)GPA(h, "NdrpGetTypeFormatString");
    fn_Rel pRelTfs = (fn_Rel)GPA(h, "NdrpReleaseTypeFormatString");
    fn_Rel pRelCk = (fn_Rel)GPA(h, "NdrpReleaseTypeGenCookie");

    void *stub_out = (void *)0xDEAD;
    CHECK(pCrStub(NULL, NULL, &stub_out) == E_INVALIDARG && stub_out == NULL, "NdrpCreateStub(NULL)");
    GUID bogus_iid = { 0x11581158, 0x1234, 0x5678, {1,2,3,4,5,6,7,8} };
    CHECK(pCrStub(&bogus_iid, NULL, (void **)(uintptr_t)0x1000) == E_POINTER, "NdrpCreateStub unwritable out");
    CHECK(FAILED(pCrStub(&bogus_iid, NULL, &stub_out)) && stub_out == NULL, "NdrpCreateStub unknown IID");

    void *ck = NULL, *tfs = NULL; USHORT tfs_len = 0;
    CHECK(pGetCk(&ck) == S_OK && ck != NULL, "NdrpGetTypeGenCookie");
    CHECK(pGetTfs(ck, (void **)(uintptr_t)0x1000, &tfs_len) == E_POINTER, "NdrpGetTypeFormatString unwritable fmt");
    CHECK(pGetTfs(ck, &tfs, (USHORT *)(uintptr_t)0x1000) == E_POINTER, "NdrpGetTypeFormatString unwritable len");
    CHECK(pGetTfs(ck, &tfs, &tfs_len) == S_OK && tfs != NULL && tfs_len >= 2, "NdrpGetTypeFormatString");
    CHECK(pRelTfs(tfs) == S_OK, "NdrpReleaseTypeFormatString");
    CHECK(pRelCk(ck) == S_OK && pRelCk(ck) == E_INVALIDARG, "NdrpReleaseTypeGenCookie + double release");

    /* 11. I_RpcEnableWmiTrace, I_RpcLogEvent, I_RpcNs*, I_RpcSystemFunction001 */
    typedef LONG (WINAPI *fn_WmiTr)(void *, void *);
    typedef void (WINAPI *fn_LogEv)(unsigned char, unsigned char, void *, void *, ULONG, int, ULONG);
    typedef LONG (WINAPI *fn_NsSetW)(void *, ULONG, WCHAR *);
    typedef LONG (WINAPI *fn_NsSetA)(void *, ULONG, char *);
    typedef LONG (WINAPI *fn_NsInqW)(void *, ULONG, WCHAR **);
    typedef LONG (WINAPI *fn_NsInqA)(void *, ULONG, char **);
    typedef LONG (WINAPI *fn_NsIf)(ULONG, WCHAR *, void *);
    typedef LONG (WINAPI *fn_Sf001)(unsigned char *, unsigned char *, unsigned char *);

    fn_WmiTr pWmiTr = (fn_WmiTr)GPA(h, "I_RpcEnableWmiTrace");
    fn_LogEv pLogEv = (fn_LogEv)GPA(h, "I_RpcLogEvent");
    fn_NsSetW pNsSetW = (fn_NsSetW)GPA(h, "I_RpcNsBindingSetEntryNameW");
    fn_NsSetA pNsSetA = (fn_NsSetA)GPA(h, "I_RpcNsBindingSetEntryNameA");
    fn_NsSetW pNsSet = (fn_NsSetW)GPA(h, "I_RpcNsBindingSetEntryName");
    fn_NsInqW pNsInqW = (fn_NsInqW)GPA(h, "RpcNsBindingInqEntryNameW");
    fn_NsInqA pNsInqA = (fn_NsInqA)GPA(h, "RpcNsBindingInqEntryNameA");
    fn_NsIf pNsExp = (fn_NsIf)GPA(h, "I_RpcNsInterfaceExported");
    fn_NsIf pNsUnexp = (fn_NsIf)GPA(h, "I_RpcNsInterfaceUnexported");
    fn_Sf001 pRpcSf1 = (fn_Sf001)GPA(h, "I_RpcSystemFunction001");
    fn_Sf001 pAdvSf1 = (fn_Sf001)GPA(adv, "SystemFunction001");

    CHECK(pWmiTr(NULL, NULL) == RPC_S_OK, "I_RpcEnableWmiTrace");
    pLogEv(1, 2, NULL, NULL, 0, 0, 0);

    RPC_BINDING_HANDLE bh = NULL;
    CHECK(RpcBindingFromStringBindingA((RPC_CSTR)"ncalrpc:[ep1158]", &bh) == RPC_S_OK && bh != NULL, "RpcBindingFromStringBindingA");
    if (bh) {
        /* Win11 26100: RPC Name Service removed in Vista+, I_RpcNsBindingSetEntryName* returns RPC_S_CANNOT_SUPPORT (1764) */
        CHECK(pNsSetW((void *)0x1234, 3, (WCHAR *)L"/.:/test") == RPC_S_CANNOT_SUPPORT, "I_RpcNsBindingSetEntryNameW -> 1764");
        CHECK(pNsSetW(bh, 3, (WCHAR *)L"/.:/entryW") == RPC_S_CANNOT_SUPPORT, "I_RpcNsBindingSetEntryNameW valid bh -> 1764");
        CHECK(pNsSetA(bh, 3, (char *)"/.:/entryA") == RPC_S_CANNOT_SUPPORT, "I_RpcNsBindingSetEntryNameA -> 1764");
        CHECK(pNsSet(bh, 3, (WCHAR *)L"/.:/entryPlain") == RPC_S_CANNOT_SUPPORT, "I_RpcNsBindingSetEntryName -> 1764");
        WCHAR *ew = NULL;
        CHECK(pNsInqW(bh, 3, &ew) == 1735 /* RPC_S_NO_ENTRY_NAME */ && ew == NULL, "RpcNsBindingInqEntryNameW");
        char *ea = NULL;
        CHECK(pNsInqA(bh, 3, &ea) == 1735 /* RPC_S_NO_ENTRY_NAME */ && ea == NULL, "RpcNsBindingInqEntryNameA");
        RpcBindingFree(&bh);
    }

    ULONG dummy_if = 96;
    CHECK(pNsExp(3, (WCHAR *)L"/.:/iface1158", &dummy_if) == RPC_S_OK, "I_RpcNsInterfaceExported");
    CHECK(pNsUnexp(3, (WCHAR *)L"/.:/iface1158", &dummy_if) == RPC_S_OK, "I_RpcNsInterfaceUnexported");
    CHECK(pNsUnexp(3, (WCHAR *)L"/.:/iface1158", &dummy_if) == 1735 /* RPC_S_NO_ENTRY_NAME */, "I_RpcNsInterfaceUnexported missing");

    unsigned char pt[8] = { 'K','G','S','!','@','#','$','%' }, key[7] = { 'A','B','C','D','E','F','G' }, out1[8] = {0}, zeros[8] = {0};
    (void)pAdvSf1;
    CHECK(pRpcSf1(NULL, key, out1) == RPC_S_CANNOT_SUPPORT, "I_RpcSystemFunction001(NULL) -> 1764");
    CHECK(pRpcSf1(pt, key, out1) == RPC_S_CANNOT_SUPPORT && memcmp(out1, zeros, 8) == 0,
          "I_RpcSystemFunction001 -> RPC_S_CANNOT_SUPPORT (0x6E4) leaving out untouched");
}

int main(void)
{
    g_veh_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, test_av_veh);
    test_dbghelp_exts();
    test_pdh_pla_vb();
    test_esent_apis();
    test_rpcrt4_apis();
    if (vh) RemoveVectoredExceptionHandler(vh);
    if (g_fail) {
        fprintf(stderr, "WAVE_1158 FAILED (%d errors)\n", g_fail);
        return 1;
    }
    printf("WAVE_1158 OK\n");
    return 0;
}
