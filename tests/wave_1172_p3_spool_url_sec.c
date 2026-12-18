/*
 * Wave 1172: P3 printing (spoolss, localspl, printui), url, and sfc_os stub burn-down regression test.
 * Exercises positive paths + NULL/invalid-parameter error codes across both x86-64 and i386.
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: %s (gle=%lu)\n", __FILE__, __LINE__, msg, (unsigned long)GetLastError()); } \
} while (0)

#define GPA(mod, type, name) ((type)(void *)GetProcAddress((mod), (name)))

typedef struct {
    DWORD cbSize;
    DWORD PageRequested;
    HANDLE DeviceInfoSet;
    void *DeviceInfoData;
} TT_SP_PSP_REQ;

static BOOL CALLBACK dummy_add_page(void *hpage, LPARAM lp)
{
    (void)hpage; (void)lp;
    return TRUE;
}

static void test_spoolss(void)
{
    HMODULE hSpl = LoadLibraryW(L"spoolss.dll");
    HMODULE hWs = LoadLibraryW(L"winspool.drv");
    CHECK(hSpl != NULL, "LoadLibraryW(spoolss.dll)");
    CHECK(hWs != NULL, "LoadLibraryW(winspool.drv)");
    if (!hSpl || !hWs) return;

    typedef BOOL  (WINAPI *fn_OpenPrinterW)(LPWSTR, HANDLE *, void *);
    typedef BOOL  (WINAPI *fn_ClosePrinter)(HANDLE);
    typedef BOOL  (WINAPI *fn_FindClosePCN)(HANDLE);
    typedef BOOL  (WINAPI *fn_DllFreeSplMem)(void *);
    typedef DWORD (WINAPI *fn_CallRouterFFPCN)(HANDLE, DWORD, DWORD, HANDLE, void *);
    typedef BOOL  (WINAPI *fn_SplDriverUnloadComplete)(LPCWSTR);
    typedef BOOL  (WINAPI *fn_SplProcessPnPEvent)(DWORD, DWORD, BYTE *);
    typedef DWORD (WINAPI *fn_UpdatePrinterRegUser)(HKEY, LPCWSTR, LPCWSTR, LPCWSTR, DWORD);
    typedef BOOL  (WINAPI *fn_bSetDevModePerUser)(HKEY, LPCWSTR, void *);
    typedef BOOL  (WINAPI *fn_bGetDevModePerUser)(HKEY, LPCWSTR, void **);
    typedef char *(WINAPIV *fn_pszDbgAllocMsgA)(const char *, ...);
    typedef void  (WINAPIV *fn_vDbgLogError)(UINT, const char *, ...);

    fn_OpenPrinterW pOpenPrinterW = GPA(hWs, fn_OpenPrinterW, "OpenPrinterW");
    fn_ClosePrinter pClosePrinter = GPA(hWs, fn_ClosePrinter, "ClosePrinter");
    fn_FindClosePCN pFindClosePCN = GPA(hWs, fn_FindClosePCN, "FindClosePrinterChangeNotification");
    fn_DllFreeSplMem pDllFreeSplMem = GPA(hSpl, fn_DllFreeSplMem, "DllFreeSplMem");
    fn_CallRouterFFPCN pCallRouter = GPA(hSpl, fn_CallRouterFFPCN, "CallRouterFindFirstPrinterChangeNotification");
    fn_SplDriverUnloadComplete pUnloadComp = GPA(hSpl, fn_SplDriverUnloadComplete, "SplDriverUnloadComplete");
    fn_SplProcessPnPEvent pPnP = GPA(hSpl, fn_SplProcessPnPEvent, "SplProcessPnPEvent");
    fn_UpdatePrinterRegUser pUpdReg = GPA(hSpl, fn_UpdatePrinterRegUser, "UpdatePrinterRegUser");
    fn_bSetDevModePerUser pSetDm = GPA(hSpl, fn_bSetDevModePerUser, "bSetDevModePerUser");
    fn_bGetDevModePerUser pGetDm = GPA(hSpl, fn_bGetDevModePerUser, "bGetDevModePerUser");
    fn_pszDbgAllocMsgA pDbgAlloc = GPA(hSpl, fn_pszDbgAllocMsgA, "pszDbgAllocMsgA");
    fn_vDbgLogError pDbgLog = GPA(hSpl, fn_vDbgLogError, "vDbgLogError");

    CHECK(pOpenPrinterW && pClosePrinter && pFindClosePCN && pDllFreeSplMem, "spoolss base helpers resolve");
    CHECK(pCallRouter != NULL, "spoolss!CallRouterFindFirstPrinterChangeNotification resolves");
    CHECK(pUnloadComp != NULL, "spoolss!SplDriverUnloadComplete resolves");
    CHECK(pPnP != NULL, "spoolss!SplProcessPnPEvent resolves");
    CHECK(pUpdReg != NULL, "spoolss!UpdatePrinterRegUser resolves");
    CHECK(pSetDm != NULL && pGetDm != NULL, "spoolss!bSet/bGetDevModePerUser resolve");
    CHECK(pDbgAlloc != NULL && pDbgLog != NULL, "spoolss!pszDbgAllocMsgA/vDbgLogError resolve");
    if (!pOpenPrinterW || !pClosePrinter || !pFindClosePCN || !pDllFreeSplMem ||
        !pCallRouter || !pUnloadComp || !pPnP || !pUpdReg || !pSetDm || !pGetDm || !pDbgAlloc || !pDbgLog)
        return;

    HANDLE hPrn = NULL;
    CHECK(pOpenPrinterW(NULL, &hPrn, NULL) && hPrn != NULL, "OpenPrinterW(local server)");

    /* CallRouterFindFirstPrinterChangeNotification */
    HANDLE hEv = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(hEv != NULL, "CreateEventW for router notify");
    CHECK(pCallRouter(NULL, 0x2, 0, hEv, NULL) == ERROR_INVALID_HANDLE, "CallRouter NULL hPrinter -> INVALID_HANDLE");
    CHECK(pCallRouter(hPrn, 0x2, 0, NULL, NULL) == ERROR_INVALID_HANDLE, "CallRouter NULL hNotify -> INVALID_HANDLE");
    CHECK(pCallRouter(hPrn, 0, 0, hEv, NULL) == ERROR_INVALID_PARAMETER, "CallRouter 0 flags + NULL opts -> INVALID_PARAM");
    DWORD bad_opts[3] = { 99, 0, 0 };
    CHECK(pCallRouter(hPrn, 0x2, 0, hEv, bad_opts) == ERROR_INVALID_PARAMETER, "CallRouter bad opts ver -> INVALID_PARAM");
    DWORD good_opts[3] = { 2, 0, 0 };
    CHECK(pCallRouter(hPrn, 0x00000002u, 0, hEv, good_opts) == ERROR_SUCCESS, "CallRouter valid -> ERROR_SUCCESS");

    /* UpdatePrinterRegUser */
    CHECK(pUpdReg(NULL, L"Sub", L"TestPrn", L"Val", 1) == ERROR_INVALID_HANDLE, "UpdatePrinterRegUser NULL key -> INVALID_HANDLE");
    CHECK(pUpdReg(HKEY_CURRENT_USER, L"Sub", NULL, L"Val", 1) == ERROR_INVALID_PARAMETER, "UpdatePrinterRegUser NULL prn -> INVALID_PARAM");
    CHECK(pUpdReg(HKEY_CURRENT_USER, L"Sub", L"", L"Val", 1) == ERROR_INVALID_PARAMETER, "UpdatePrinterRegUser empty prn -> INVALID_PARAM");
    CHECK(pUpdReg(HKEY_CURRENT_USER, L"Wave1172Sub", L"Wave1172Prn", L"TestFlag", 0x42) == ERROR_SUCCESS,
          "UpdatePrinterRegUser valid -> ERROR_SUCCESS");
    CHECK(WaitForSingleObject(hEv, 0) == WAIT_OBJECT_0, "UpdatePrinterRegUser signaled router change event");
    ResetEvent(hEv);

    /* SplDriverUnloadComplete */
    SetLastError(0);
    CHECK(!pUnloadComp(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "SplDriverUnloadComplete(NULL) -> INVALID_PARAM");
    SetLastError(0);
    CHECK(!pUnloadComp(L"") && GetLastError() == ERROR_INVALID_PARAMETER, "SplDriverUnloadComplete(empty) -> INVALID_PARAM");
    CHECK(pUnloadComp(L"unidrv.dll") == TRUE, "SplDriverUnloadComplete(unidrv.dll) -> TRUE");

    /* SplProcessPnPEvent */
    SetLastError(0);
    CHECK(!pPnP(0, 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "SplProcessPnPEvent(0) -> INVALID_PARAM");
    SetLastError(0);
    CHECK(!pPnP(0x8000, 16, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "SplProcessPnPEvent(cb>0, NULL) -> INVALID_PARAM");
    CHECK(pPnP(0x8000, 0, NULL) == TRUE, "SplProcessPnPEvent(DBT_DEVICEARRIVAL) -> TRUE");
    CHECK(WaitForSingleObject(hEv, 0) == WAIT_OBJECT_0, "SplProcessPnPEvent signaled router change event");

    CHECK(pFindClosePCN(hEv) == TRUE, "FindClosePrinterChangeNotification closes router event");

    /* bSetDevModePerUser / bGetDevModePerUser round-trip */
    void *got_dm = (void *)(uintptr_t)0x1;
    SetLastError(0);
    CHECK(!pSetDm(NULL, L"Wave1172Prn", NULL) && GetLastError() == ERROR_INVALID_HANDLE, "bSetDevModePerUser NULL key");
    SetLastError(0);
    CHECK(!pSetDm(HKEY_CURRENT_USER, L"", NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "bSetDevModePerUser empty prn");
    SetLastError(0);
    CHECK(!pGetDm(HKEY_CURRENT_USER, L"Wave1172Prn", NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "bGetDevModePerUser NULL out");
    SetLastError(0);
    CHECK(!pGetDm(HKEY_CURRENT_USER, L"Wave1172Prn", &got_dm) && got_dm == NULL && GetLastError() == ERROR_FILE_NOT_FOUND,
          "bGetDevModePerUser before set -> FILE_NOT_FOUND");

    DEVMODEW dm;
    memset(&dm, 0, sizeof(dm));
    wcscpy(dm.dmDeviceName, L"Wave1172Prn");
    dm.dmSpecVersion = DM_SPECVERSION;
    dm.dmSize = sizeof(DEVMODEW);
    dm.dmFields = DM_ORIENTATION | DM_COPIES;
    dm.dmOrientation = DMORIENT_LANDSCAPE;
    dm.dmCopies = 3;
    CHECK(pSetDm(HKEY_CURRENT_USER, L"Wave1172Prn", &dm) == TRUE, "bSetDevModePerUser stores DEVMODEW");
    CHECK(pGetDm(HKEY_CURRENT_USER, L"Wave1172Prn", &got_dm) == TRUE && got_dm != NULL, "bGetDevModePerUser retrieves stored DEVMODEW");
    if (got_dm) {
        const DEVMODEW *rdm = (const DEVMODEW *)got_dm;
        CHECK(rdm->dmOrientation == DMORIENT_LANDSCAPE && rdm->dmCopies == 3, "bGetDevModePerUser fields match");
        pDllFreeSplMem(got_dm);
    }
    CHECK(pSetDm(HKEY_CURRENT_USER, L"Wave1172Prn", NULL) == TRUE, "bSetDevModePerUser(NULL) clears override");
    SetLastError(0);
    CHECK(!pGetDm(HKEY_CURRENT_USER, L"Wave1172Prn", &got_dm) && GetLastError() == ERROR_FILE_NOT_FOUND,
          "bGetDevModePerUser after clear -> FILE_NOT_FOUND");

    /* pszDbgAllocMsgA / vDbgLogError */
    SetLastError(0);
    CHECK(pDbgAlloc(NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "pszDbgAllocMsgA(NULL) -> INVALID_PARAM");
    char *msg = pDbgAlloc("spool=%d name=%s", 1172, "ok");
    CHECK(msg != NULL && strcmp(msg, "spool=1172 name=ok") == 0, "pszDbgAllocMsgA formats varargs");
    if (msg) pDllFreeSplMem(msg);

    pDbgLog(0, NULL);
    pDbgLog(5, "err=%u tag=%s", 5u, "wave1172");
    CHECK(1, "vDbgLogError formatted without crash");

    pClosePrinter(hPrn);
}

static void test_localspl(void)
{
    HMODULE hLspl = LoadLibraryW(L"localspl.dll");
    HMODULE hWs = LoadLibraryW(L"winspool.drv");
    CHECK(hLspl != NULL, "LoadLibraryW(localspl.dll)");
    if (!hLspl || !hWs) return;

    typedef HANDLE (WINAPI *fn_SplCreateSpooler)(LPWSTR, DWORD, void *, void *);
    typedef BOOL   (WINAPI *fn_SplCloseSpooler)(HANDLE);
    typedef BOOL   (WINAPI *fn_SplReenumeratePorts)(HANDLE);
    typedef void   (WINAPI *fn_SplBroadcastChange)(HANDLE, DWORD, WPARAM, LPARAM);
    typedef void   (WINAPI *fn_SplConfigChange)(HANDLE, DWORD);
    typedef BOOL   (WINAPI *fn_SplCopyNumberOfFiles)(DWORD, LPCWSTR *, LPCWSTR, LPCWSTR);
    typedef BOOL   (WINAPI *fn_SplDriverEvent)(LPWSTR, int, DWORD, LPARAM);
    typedef void   (WINAPI *fn_PrintProcLogEvent)(DWORD, DWORD, LPCWSTR, LPCWSTR);
    typedef BOOL   (WINAPI *fn_OpenPrinterW)(LPWSTR, HANDLE *, void *);
    typedef BOOL   (WINAPI *fn_ClosePrinter)(HANDLE);
    typedef HANDLE (WINAPI *fn_FFPCN)(HANDLE, DWORD, DWORD, void *);
    typedef BOOL   (WINAPI *fn_FCPCN)(HANDLE);

    fn_SplCreateSpooler pCreateSpl = GPA(hLspl, fn_SplCreateSpooler, "SplCreateSpooler");
    fn_SplCloseSpooler pCloseSpl = GPA(hLspl, fn_SplCloseSpooler, "SplCloseSpooler");
    fn_SplReenumeratePorts pReenum = GPA(hLspl, fn_SplReenumeratePorts, "SplReenumeratePorts");
    fn_SplBroadcastChange pBcast = GPA(hLspl, fn_SplBroadcastChange, "SplBroadcastChange");
    fn_SplConfigChange pCfgChg = GPA(hLspl, fn_SplConfigChange, "SplConfigChange");
    fn_SplCopyNumberOfFiles pCopyFiles = GPA(hLspl, fn_SplCopyNumberOfFiles, "SplCopyNumberOfFiles");
    fn_SplDriverEvent pDrvEv = GPA(hLspl, fn_SplDriverEvent, "SplDriverEvent");
    fn_PrintProcLogEvent pLogEv = GPA(hLspl, fn_PrintProcLogEvent, "PrintProcLogEvent");
    fn_OpenPrinterW pOpenPrinterW = GPA(hWs, fn_OpenPrinterW, "OpenPrinterW");
    fn_ClosePrinter pClosePrinter = GPA(hWs, fn_ClosePrinter, "ClosePrinter");
    fn_FFPCN pFFPCN = GPA(hWs, fn_FFPCN, "FindFirstPrinterChangeNotification");
    fn_FCPCN pFCPCN = GPA(hWs, fn_FCPCN, "FindClosePrinterChangeNotification");

    CHECK(pCreateSpl && pCloseSpl && pReenum && pBcast && pCfgChg && pCopyFiles && pDrvEv && pLogEv,
          "all localspl target exports resolve");
    if (!pCreateSpl || !pCloseSpl || !pReenum || !pBcast || !pCfgChg || !pCopyFiles || !pDrvEv || !pLogEv ||
        !pOpenPrinterW || !pClosePrinter || !pFFPCN || !pFCPCN)
        return;

    /* SplReenumeratePorts */
    SetLastError(0);
    CHECK(!pReenum(NULL) && GetLastError() == ERROR_INVALID_HANDLE, "SplReenumeratePorts(NULL) -> INVALID_HANDLE");
    SetLastError(0);
    CHECK(!pReenum(INVALID_HANDLE_VALUE) && GetLastError() == ERROR_INVALID_HANDLE, "SplReenumeratePorts(INVALID) -> INVALID_HANDLE");
    HANDLE hs = pCreateSpl(NULL, 0, NULL, NULL);
    CHECK(hs != NULL && pReenum(hs) == TRUE, "SplReenumeratePorts(valid) -> TRUE");
    pCloseSpl(hs);

    /* SplConfigChange & SplBroadcastChange wake printer change notifications */
    HANDLE hPrn = NULL;
    CHECK(pOpenPrinterW(NULL, &hPrn, NULL) && hPrn != NULL, "OpenPrinterW(server) for localspl");
    HANDLE hChg = pFFPCN(hPrn, 0x00000002u /* PRINTER_CHANGE_SET_PRINTER */, 0, NULL);
    CHECK(hChg != INVALID_HANDLE_VALUE, "FindFirstPrinterChangeNotification(server)");
    SetLastError(0);
    pCfgChg(NULL, 0);
    CHECK(GetLastError() == ERROR_INVALID_HANDLE, "SplConfigChange(NULL) -> INVALID_HANDLE");
    pCfgChg(hPrn, 0x00000002u);
    CHECK(WaitForSingleObject(hChg, 0) == WAIT_OBJECT_0, "SplConfigChange wakes change notification");
    ResetEvent(hChg);
    pBcast(hPrn, WM_USER + 7, 0, 0);
    CHECK(WaitForSingleObject(hChg, 0) == WAIT_OBJECT_0, "SplBroadcastChange wakes change notification");
    pFCPCN(hChg);
    pClosePrinter(hPrn);

    /* SplDriverEvent */
    SetLastError(0);
    CHECK(!pDrvEv(NULL, 1, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "SplDriverEvent(NULL) -> INVALID_PARAM");
    SetLastError(0);
    CHECK(!pDrvEv(L"TestPrn", 0, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "SplDriverEvent(ev=0) -> INVALID_PARAM");
    CHECK(pDrvEv(L"TestPrn", 1, 0, 0) == TRUE, "SplDriverEvent(valid) -> TRUE");

    /* SplCopyNumberOfFiles: positive file copy + error cases */
    CHECK(pCopyFiles(0, NULL, NULL, NULL) == TRUE, "SplCopyNumberOfFiles(cnt=0) -> TRUE");
    SetLastError(0);
    CHECK(!pCopyFiles(1, NULL, L"C:\\", L"C:\\") && GetLastError() == ERROR_INVALID_PARAMETER,
          "SplCopyNumberOfFiles(NULL files) -> INVALID_PARAM");

    WCHAR tmp[MAX_PATH] = {}, src_dir[MAX_PATH] = {}, dst_dir[MAX_PATH] = {};
    DWORD tlen = GetTempPathW(MAX_PATH, tmp);
    CHECK(tlen > 0 && tlen < MAX_PATH - 40, "GetTempPathW");
    wsprintfW(src_dir, L"%sw1172_src_%lu", tmp, (unsigned long)GetCurrentProcessId());
    wsprintfW(dst_dir, L"%sw1172_dst_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(src_dir, NULL);
    CreateDirectoryW(dst_dir, NULL);

    WCHAR src_file[MAX_PATH] = {}, dst_file[MAX_PATH] = {};
    wsprintfW(src_file, L"%s\\drv.txt", src_dir);
    wsprintfW(dst_file, L"%s\\drv.txt", dst_dir);
    HANDLE hf = CreateFileW(src_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW source file for SplCopyNumberOfFiles");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "SPOOL1172", 9, &wr, NULL);
        CloseHandle(hf);
    }
    LPCWSTR flist[1] = { L"drv.txt" };
    CHECK(pCopyFiles(1, flist, src_dir, dst_dir) == TRUE, "SplCopyNumberOfFiles copies real file");
    HANDLE hd = CreateFileW(dst_file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hd != INVALID_HANDLE_VALUE, "SplCopyNumberOfFiles destination file exists");
    if (hd != INVALID_HANDLE_VALUE) {
        char buf[16] = {};
        DWORD rd = 0;
        ReadFile(hd, buf, 9, &rd, NULL);
        CloseHandle(hd);
        CHECK(rd == 9 && memcmp(buf, "SPOOL1172", 9) == 0, "SplCopyNumberOfFiles destination content matches");
    }
    LPCWSTR missing_list[1] = { L"does_not_exist_1172.bin" };
    CHECK(!pCopyFiles(1, missing_list, src_dir, dst_dir) && GetLastError() == ERROR_FILE_NOT_FOUND,
          "SplCopyNumberOfFiles missing source -> ERROR_FILE_NOT_FOUND");
    DeleteFileW(src_file);
    DeleteFileW(dst_file);
    RemoveDirectoryW(src_dir);
    RemoveDirectoryW(dst_dir);

    /* PrintProcLogEvent */
    pLogEv(1, 0x100, L"src1", L"src2");
    pLogEv(2, 0x101, NULL, NULL);
    CHECK(1, "PrintProcLogEvent completed safely");
}

static void test_printui(void)
{
    HMODULE hPui = LoadLibraryW(L"printui.dll");
    CHECK(hPui != NULL, "LoadLibraryW(printui.dll)");
    if (!hPui) return;

    typedef BOOL  (WINAPI *fn_ConnectPP)(HWND, DWORD);
    typedef DWORD (WINAPI *fn_PnPInterface)(DWORD, void *);
    typedef BOOL  (WINAPI *fn_PropPageProv)(void *, void *, LPARAM);
    typedef INT   (WINAPI *fn_ShowErrHR)(HINSTANCE, HWND, LPCWSTR, LPCWSTR, HRESULT, UINT);
    typedef INT   (WINAPI *fn_ShowErrSC)(HINSTANCE, HWND, LPCWSTR, LPCWSTR, DWORD, UINT);
    typedef BOOL  (WINAPI *fn_bPrinterSetup)(HWND, UINT, UINT, LPWSTR, UINT *, LPCWSTR);

    fn_ConnectPP pConnPP = GPA(hPui, fn_ConnectPP, "ConnectToPrinterPropertyPage");
    fn_PnPInterface pPnPIf = GPA(hPui, fn_PnPInterface, "PnPInterface");
    fn_PropPageProv pPropProv = GPA(hPui, fn_PropPageProv, "PrinterPropPageProvider");
    fn_ShowErrHR pErrHR = GPA(hPui, fn_ShowErrHR, "ShowErrorMessageHR");
    fn_ShowErrSC pErrSC = GPA(hPui, fn_ShowErrSC, "ShowErrorMessageSC");
    fn_bPrinterSetup pSetup = GPA(hPui, fn_bPrinterSetup, "bPrinterSetup");

    CHECK(pConnPP && pPnPIf && pPropProv && pErrHR && pErrSC && pSetup, "all printui target exports resolve");
    if (!pConnPP || !pPnPIf || !pPropProv || !pErrHR || !pErrSC || !pSetup) return;

    /* ConnectToPrinterPropertyPage */
    SetLastError(0);
    CHECK(!pConnPP(NULL, 0x10000u) && GetLastError() == ERROR_INVALID_PARAMETER, "ConnectToPrinterPropertyPage bad flags");
    SetLastError(0);
    CHECK(!pConnPP((HWND)(uintptr_t)0xDEAD, 0) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "ConnectToPrinterPropertyPage bad hwnd");
    SetLastError(0);
    CHECK(!pConnPP(NULL, 0) && GetLastError() == ERROR_CANCELLED, "ConnectToPrinterPropertyPage valid -> ERROR_CANCELLED");

    /* PnPInterface */
    DWORD ctx = 1;
    CHECK(pPnPIf(0, &ctx) == ERROR_INVALID_PARAMETER, "PnPInterface(cmd=0) -> INVALID_PARAM");
    CHECK(pPnPIf(1, NULL) == ERROR_INVALID_PARAMETER, "PnPInterface(NULL ctx) -> INVALID_PARAM");
    CHECK(pPnPIf(1, &ctx) == ERROR_NOT_SUPPORTED, "PnPInterface(valid) -> ERROR_NOT_SUPPORTED");

    /* PrinterPropPageProvider */
    TT_SP_PSP_REQ req;
    memset(&req, 0, sizeof(req));
    SetLastError(0);
    CHECK(!pPropProv(NULL, (void *)dummy_add_page, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "PrinterPropPageProvider(NULL info)");
    SetLastError(0);
    CHECK(!pPropProv(&req, (void *)dummy_add_page, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "PrinterPropPageProvider(bad cbSize)");
    req.cbSize = sizeof(req);
    req.PageRequested = 99;
    SetLastError(0);
    CHECK(!pPropProv(&req, (void *)dummy_add_page, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "PrinterPropPageProvider(bad PageRequested)");
    req.PageRequested = 1;
    SetLastError(0);
    CHECK(!pPropProv(&req, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "PrinterPropPageProvider(NULL cb)");
    CHECK(pPropProv(&req, (void *)dummy_add_page, 0) == TRUE, "PrinterPropPageProvider(valid) -> TRUE");

    /* ShowErrorMessageHR / ShowErrorMessageSC */
    SetLastError(0);
    CHECK(pErrHR(NULL, (HWND)(uintptr_t)0xDEAD, L"T", L"M", E_FAIL, MB_OK) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "ShowErrorMessageHR bad hwnd -> 0");
    CHECK(pErrHR(NULL, NULL, L"Title", L"Msg", E_FAIL, MB_OK) == IDOK, "ShowErrorMessageHR MB_OK -> IDOK");
    CHECK(pErrHR(NULL, NULL, L"Title", L"Msg", E_FAIL, MB_YESNO | MB_DEFBUTTON2) == IDNO, "ShowErrorMessageHR MB_YESNO|DEFBUTTON2 -> IDNO");
    SetLastError(0);
    CHECK(pErrSC(NULL, (HWND)(uintptr_t)0xDEAD, L"T", L"M", 5, MB_OK) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "ShowErrorMessageSC bad hwnd -> 0");
    CHECK(pErrSC(NULL, NULL, L"Title", L"Msg", ERROR_ACCESS_DENIED, MB_OKCANCEL | MB_DEFBUTTON2) == IDCANCEL,
          "ShowErrorMessageSC MB_OKCANCEL|DEFBUTTON2 -> IDCANCEL");

    /* bPrinterSetup */
    WCHAR pbuf[64] = {};
    UINT out_cch = 99;
    SetLastError(0);
    CHECK(!pSetup(NULL, 0, 64, pbuf, &out_cch, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "bPrinterSetup(action=0)");
    SetLastError(0);
    CHECK(!pSetup((HWND)(uintptr_t)0xDEAD, 1, 64, pbuf, &out_cch, NULL) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "bPrinterSetup(bad hwnd)");
    SetLastError(0);
    CHECK(!pSetup(NULL, 1, 64, pbuf, &out_cch, L"\\\\bad-remote-host-1172") && GetLastError() == ERROR_INVALID_PRINTER_NAME,
          "bPrinterSetup(remote server)");
    SetLastError(0);
    CHECK(!pSetup(NULL, 1, 64, pbuf, &out_cch, NULL) && GetLastError() == ERROR_CANCELLED && out_cch == 0,
          "bPrinterSetup(valid interactive) -> ERROR_CANCELLED, out_cch=0");
}

static void test_url_and_sfc_os(void)
{
    HMODULE hUrl = LoadLibraryW(L"url.dll");
    CHECK(hUrl != NULL, "LoadLibraryW(url.dll)");
    if (hUrl) {
        typedef void (WINAPI *fn_AutodialHookCallback)(DWORD, void *);
        fn_AutodialHookCallback pCb = GPA(hUrl, fn_AutodialHookCallback, "AutodialHookCallback");
        CHECK(pCb != NULL, "url!AutodialHookCallback resolves");
        if (pCb) {
            SetLastError(0);
            pCb(0, (void *)(uintptr_t)0x1000);
            CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "AutodialHookCallback(bad info ptr) -> INVALID_PARAM");
            DWORD dummy = 0;
            SetLastError(12345);
            pCb(0, &dummy);
            CHECK(GetLastError() == ERROR_SUCCESS, "AutodialHookCallback(0, valid) -> ERROR_SUCCESS");
            pCb(1, NULL);
            CHECK(1, "AutodialHookCallback(1, NULL) completed cleanly");
        }
    }

    HMODULE hSfc = LoadLibraryW(L"sfc_os.dll");
    CHECK(hSfc != NULL, "LoadLibraryW(sfc_os.dll)");
    if (hSfc) {
        typedef HANDLE (WINAPI *fn_SfcConnectToServer)(LPCWSTR);
        typedef void   (WINAPI *fn_SfcClose)(HANDLE);
        typedef DWORD  (WINAPI *fn_SfcInitProt)(DWORD, DWORD, DWORD, DWORD, DWORD, HWND, HANDLE);
        typedef BOOL   (WINAPI *fn_SfcInitiateScan)(HANDLE, DWORD);

        fn_SfcConnectToServer pConn = GPA(hSfc, fn_SfcConnectToServer, "SfcConnectToServer");
        fn_SfcClose pClose = GPA(hSfc, fn_SfcClose, "SfcClose");
        fn_SfcInitProt pInit = GPA(hSfc, fn_SfcInitProt, "SfcInitProt");
        fn_SfcInitiateScan pScan = GPA(hSfc, fn_SfcInitiateScan, "SfcInitiateScan");

        CHECK(pConn && pClose && pInit && pScan, "sfc_os target exports resolve");
        if (pConn && pClose && pInit && pScan) {
            HANDLE hSrv = pConn(NULL);
            CHECK(hSrv != NULL, "SfcConnectToServer(NULL)");

            /* SfcInitProt */
            CHECK(pInit(0, 0, 0, 0, 0, (HWND)(uintptr_t)0xDEAD, NULL) == ERROR_INVALID_WINDOW_HANDLE,
                  "SfcInitProt(bad hwnd) -> INVALID_WINDOW_HANDLE");
            CHECK(pInit(0, 0, 0, 0, 0, NULL, INVALID_HANDLE_VALUE) == ERROR_INVALID_HANDLE,
                  "SfcInitProt(INVALID_HANDLE_VALUE) -> INVALID_HANDLE");
            HANDLE hEv = CreateEventW(NULL, TRUE, FALSE, NULL);
            CHECK(hEv != NULL && pInit(0, 0, 0, 0, 0, NULL, hEv) == ERROR_SUCCESS, "SfcInitProt(valid ev) -> ERROR_SUCCESS");
            CHECK(WaitForSingleObject(hEv, 0) == WAIT_OBJECT_0, "SfcInitProt signaled hEvent");
            CloseHandle(hEv);

            /* SfcInitiateScan */
            SetLastError(0);
            CHECK(!pScan((HANDLE)(uintptr_t)0x1234, 0) && GetLastError() == ERROR_INVALID_HANDLE,
                  "SfcInitiateScan(bad handle) -> INVALID_HANDLE");
            SetLastError(0);
            CHECK(!pScan(hSrv, 99) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "SfcInitiateScan(bad scan_when) -> INVALID_PARAM");
            CHECK(pScan(NULL, 0) == TRUE, "SfcInitiateScan(NULL, 0) -> TRUE");
            CHECK(pScan(hSrv, 1) == TRUE, "SfcInitiateScan(hSrv, 1) -> TRUE");

            /* SfcClose */
            SetLastError(0);
            pClose(NULL);
            CHECK(GetLastError() == ERROR_INVALID_HANDLE, "SfcClose(NULL) -> INVALID_HANDLE");
            SetLastError(0);
            pClose((HANDLE)(uintptr_t)0x1234);
            CHECK(GetLastError() == ERROR_INVALID_HANDLE, "SfcClose(bad handle) -> INVALID_HANDLE");
            SetLastError(99);
            pClose(hSrv);
            CHECK(GetLastError() == ERROR_SUCCESS, "SfcClose(valid) -> ERROR_SUCCESS");
        }
    }
}

int main(void)
{
    test_spoolss();
    test_localspl();
    test_printui();
    test_url_and_sfc_os();

    printf("wave_1172_p3_spool_url_sec: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("WAVE_1172 OK\n");
    return g_fail ? 1 : 0;
}
