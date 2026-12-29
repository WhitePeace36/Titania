/*
 * Topic 449: P3-2 Win32 UI Part 2 — Printing, comdlg32, & UI Satellites Closure
 * Tests all 16 DLLs and verifies 100% of all 187 target exports resolve and work.
 */
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <winspool.h>
#include <commdlg.h>
#include <cderr.h>
#include <dlgs.h>
#include <ole2.h>
#include <prsht.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err=%lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

/* Pin Windows SDK struct ABI sizes on both x64 and i386 */
_Static_assert(sizeof(FINDREPLACEW) == (sizeof(void *) == 8 ? 80 : 40), "FINDREPLACEW ABI");
_Static_assert(sizeof(CHOOSECOLORW) == (sizeof(void *) == 8 ? 72 : 36), "CHOOSECOLORW ABI");
_Static_assert(sizeof(CHOOSEFONTW) == (sizeof(void *) == 8 ? 104 : 60), "CHOOSEFONTW ABI");
_Static_assert(sizeof(JOB_INFO_1W) == (sizeof(void *) == 8 ? 96 : 64), "JOB_INFO_1W ABI");
_Static_assert(sizeof(JOB_INFO_2W) == (sizeof(void *) == 8 ? 160 : 104), "JOB_INFO_2W ABI");
_Static_assert(sizeof(JOB_INFO_3) == 12, "JOB_INFO_3 ABI");
_Static_assert(sizeof(MONITOR_INFO_2W) == (sizeof(void *) == 8 ? 24 : 12), "MONITOR_INFO_2W ABI");
_Static_assert(sizeof(PORT_INFO_2W) == (sizeof(void *) == 8 ? 32 : 20), "PORT_INFO_2W ABI");
_Static_assert(sizeof(PRINTER_ENUM_VALUESW) == (sizeof(void *) == 8 ? 32 : 20), "PRINTER_ENUM_VALUESW ABI");
_Static_assert(sizeof(DIBSECTION) == (sizeof(void *) == 8 ? 104 : 84), "DIBSECTION ABI");

/* ================================================================== 1. Export resolution (187 exports) */

struct dll_exports {
    const char *dll;
    const char *const *names;
};

static const char *const exp_winspool[] = {
    "AddFormA", "AddFormW", "AddMonitorA", "AddMonitorW", "AddPortA", "AddPortExA", "AddPortExW", "AddPortW",
    "AddPrintProcessorA", "AddPrintProcessorW", "AddPrintProvidorA", "AddPrintProvidorW",
    "AddPrinterA", "AddPrinterConnectionA", "AddPrinterConnectionW", "AddPrinterDriverA",
    "AddPrinterDriverExA", "AddPrinterDriverExW", "AddPrinterDriverW", "AddPrinterW",
    "AdvancedDocumentPropertiesA", "ConfigurePortA", "ConfigurePortW", "ConnectToPrinterDlg",
    "DeleteFormA", "DeleteFormW", "DeleteMonitorA", "DeleteMonitorW", "DeletePortA", "DeletePortW",
    "DeletePrintProcessorA", "DeletePrintProcessorW", "DeletePrintProvidorA", "DeletePrintProvidorW",
    "DeletePrinter", "DeletePrinterConnectionA", "DeletePrinterConnectionW",
    "DeletePrinterDataExA", "DeletePrinterDataExW", "DeletePrinterDriverA", "DeletePrinterDriverExA",
    "DeletePrinterDriverExW", "DeletePrinterDriverW", "DeviceCapabilities",
    "EnumJobsA", "EnumJobsW", "EnumMonitorsA", "EnumMonitorsW", "EnumPortsA", "EnumPortsW",
    "EnumPrintProcessorDatatypesA", "EnumPrintProcessorDatatypesW", "EnumPrintProcessorsA", "EnumPrintProcessorsW",
    "EnumPrinterDataA", "EnumPrinterDataExA", "EnumPrinterDataExW", "EnumPrinterDataW",
    "EnumPrinterDriversA", "EnumPrinterDriversW", "EnumPrinterKeyA", "EnumPrinterKeyW",
    "ExtDeviceMode", "FindClosePrinterChangeNotification", "FindFirstPrinterChangeNotification",
    "FindNextPrinterChangeNotification", "FreePrinterNotifyInfo", "GetJobA", "GetJobW",
    "GetPrintProcessorDirectoryA", "GetPrintProcessorDirectoryW",
    "GetPrinterDataA", "GetPrinterDataExA", "GetPrinterDataExW", "GetPrinterDataW",
    "GetPrinterDriverDirectoryA", "GetPrinterDriverDirectoryW", "GetSpoolFileHandle",
    "PerfClose", "PerfCollect", "PerfOpen", "PrinterProperties", "ReadPrinter",
    "ResetPrinterA", "ResetPrinterW", "SeekPrinter", "SetFormA", "SetFormW",
    "SetJobA", "SetJobW", "SetPrinterA", "SetPrinterDataA", "SetPrinterDataExA",
    "SetPrinterDataExW", "SetPrinterDataW", "SetPrinterW", "SpoolerInit",
    "StartDocDlgA", "StartDocDlgW", "UploadPrinterDriverPackageA", "UploadPrinterDriverPackageW", "XcvDataW",
    NULL
};
static const char *const exp_spoolss[] = {
    "AddMonitorW", "AddPrinterDriverExW", "AllocSplStr", "BuildOtherNamesFromMachineName",
    "DeleteMonitorW", "DllAllocSplMem", "DllFreeSplMem", "DllFreeSplStr", "EnumMonitorsW", "EnumPortsW",
    "GetPrinterDriverDirectoryW", "ImpersonatePrinterClient", "InitializeRouter", "IsLocalCall",
    "RevertToPrinterSelf", "SplInitializeWinSpoolDrv", "SplIsUpgrade", "SpoolerHasInitialized",
    "SpoolerInit", "WaitForSpoolerInitialization", NULL
};
static const char *const exp_localspl[] = { "InitializePrintMonitor", "InitializePrintProvidor", NULL };
static const char *const exp_winprint[] = { "ClosePrintProcessor", "ControlPrintProcessor", "EnumPrintProcessorDatatypesW", "OpenPrintProcessor", "PrintDocumentOnPrintProcessor", NULL };
static const char *const exp_localui[] = { "InitializePrintMonitorUI", NULL };
static const char *const exp_printui[] = { "PrintUIEntryW", NULL };
static const char *const exp_prntvpt[] = {
    "PTCloseProvider", "PTConvertDevModeToPrintTicket", "PTConvertPrintTicketToDevMode",
    "PTGetPrintCapabilities", "PTMergeAndValidatePrintTicket", "PTOpenProvider", "PTOpenProviderEx",
    "PTQuerySchemaVersionSupport", "PTReleaseMemory", "BindPTProviderThunk",
    "ConvertDevModeToPrintTicketThunk2", "ConvertPrintTicketToDevModeThunk2",
    "GetPrintCapabilitiesThunk2", "UnbindPTProviderThunk", NULL
};
static const char *const exp_t2embed[] = {
    "TTDeleteEmbeddedFont", "TTEmbedFont", "TTGetEmbeddingType", "TTIsEmbeddingEnabled",
    "TTIsEmbeddingEnabledForFacename", "TTLoadEmbeddedFont",
    "_TTEmbedFont@44", "_TTGetEmbeddingType@8", "_TTIsEmbeddingEnabled@8",
    "_TTIsEmbeddingEnabledForFacename@8", "_TTLoadEmbeddedFont@40", NULL
};
static const char *const exp_fontsub[] = { "CreateFontPackage", NULL };
static const char *const exp_fntcache[] = { "ServiceMain", NULL };
static const char *const exp_wing32[] = {
    "WinGBitBlt", "WinGCreateBitmap", "WinGCreateDC", "WinGCreateHalftoneBrush",
    "WinGCreateHalftonePalette", "WinGGetDIBColorTable", "WinGGetDIBPointer",
    "WinGRecommendDIBFormat", "WinGSetDIBColorTable", "WinGStretchBlt", NULL
};
static const char *const exp_comdlg32[] = {
    "FindTextA", "FindTextW", "ReplaceTextA", "ReplaceTextW",
    "ChooseColorA", "ChooseColorW", "ChooseFontA", "ChooseFontW", NULL
};
static const char *const exp_dciman32[] = { "DCICloseProvider", "DCICreatePrimary", "DCIOpenProvider", "DllEntryPoint", NULL };
static const char *const exp_compstui[] = { "CommonPropertySheetUIA", "CommonPropertySheetUIW", "GetCPSUIUserData", "SetCPSUIUserData", NULL };
static const char *const exp_magnification[] = { "MagInitialize", "MagUninitialize", NULL };
static const char *const exp_icmui[] = { "SetupColorMatchingW", NULL };

static void test_all_exports(void)
{
    static const struct dll_exports all[] = {
        { "winspool.drv", exp_winspool }, { "spoolss.dll", exp_spoolss }, { "localspl.dll", exp_localspl },
        { "winprint.dll", exp_winprint }, { "localui.dll", exp_localui }, { "printui.dll", exp_printui },
        { "prntvpt.dll", exp_prntvpt }, { "t2embed.dll", exp_t2embed }, { "fontsub.dll", exp_fontsub },
        { "fntcache.dll", exp_fntcache }, { "wing32.dll", exp_wing32 }, { "comdlg32.dll", exp_comdlg32 },
        { "dciman32.dll", exp_dciman32 }, { "compstui.dll", exp_compstui },
        { "magnification.dll", exp_magnification }, { "icmui.dll", exp_icmui },
    };
    int count = 0;
    for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++) {
        HMODULE m = LoadLibraryA(all[i].dll);
        CHECK(m != NULL);
        if (!m) continue;
        for (size_t j = 0; all[i].names[j]; j++) {
            FARPROC p = GetProcAddress(m, all[i].names[j]);
            if (!p) printf("MISSING: %s!%s\n", all[i].dll, all[i].names[j]);
            CHECK(p != NULL);
            count++;
        }
        FreeLibrary(m);
    }
    CHECK(count == 187);
}

/* ================================================================== 2. winspool / spoolss / localspl / winprint / localui / printui */

static void test_winspool_ext(void)
{
    HANDLE h = NULL, srv = NULL;
    CHECK(OpenPrinterW(L"Microsoft Print to PDF", &h, NULL) && h);
    CHECK(OpenPrinterW(NULL, &srv, NULL) && srv);

    /* Custom forms: AddForm / GetForm / SetForm / EnumForms / DeleteForm */
    FORM_INFO_1W fi = { FORM_USER, L"TitaniaCustom449", { 100000, 200000 }, { 0, 0, 100000, 200000 } };
    CHECK(AddFormW(h, 1, (BYTE *)&fi));
    CHECK(!AddFormW(h, 1, (BYTE *)&fi) && GetLastError() == ERROR_FILE_EXISTS);
    BYTE fbuf[256];
    DWORD need = 0, ret = 0;
    CHECK(GetFormW(h, L"TitaniaCustom449", 1, fbuf, sizeof fbuf, &need));
    CHECK(((FORM_INFO_1W *)fbuf)->Size.cx == 100000 && ((FORM_INFO_1W *)fbuf)->Size.cy == 200000);
    fi.Size.cx = 120000;
    CHECK(SetFormW(h, L"TitaniaCustom449", 1, (BYTE *)&fi));
    CHECK(GetFormW(h, L"TitaniaCustom449", 1, fbuf, sizeof fbuf, &need) && ((FORM_INFO_1W *)fbuf)->Size.cx == 120000);
    CHECK(DeleteFormW(h, L"TitaniaCustom449"));
    CHECK(!DeleteFormW(h, L"A4")); /* builtin form cannot be deleted */

    /* Monitors: Enum / Add / Delete */
    need = 0; ret = 0;
    CHECK(!EnumMonitorsW(NULL, 2, NULL, 0, &need, &ret) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > 0);
    BYTE *mbuf = malloc(need);
    CHECK(EnumMonitorsW(NULL, 2, mbuf, need, &need, &ret) && ret >= 1);
    free(mbuf);
    MONITOR_INFO_2W mi = { L"TestMon449", NULL, L"localspl.dll" };
    CHECK(AddMonitorW(NULL, 2, (BYTE *)&mi));
    CHECK(DeleteMonitorW(NULL, NULL, L"TestMon449"));

    /* Ports: Enum / AddPortEx / ConfigurePort / DeletePort */
    need = 0; ret = 0;
    CHECK(!EnumPortsW(NULL, 2, NULL, 0, &need, &ret) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > 0);
    BYTE *pbuf = malloc(need);
    CHECK(EnumPortsW(NULL, 2, pbuf, need, &need, &ret) && ret >= 1);
    free(pbuf);
    PORT_INFO_1W pi1 = { L"TTPORT449:" };
    HMODULE hws0 = LoadLibraryA("winspool.drv");
    typedef BOOL (WINAPI *addportex_t)(LPWSTR, DWORD, LPBYTE, LPWSTR);
    addportex_t pAddPortExW = (addportex_t)GetProcAddress(hws0, "AddPortExW");
    CHECK(pAddPortExW && pAddPortExW(NULL, 1, (BYTE *)&pi1, L"Local Port"));
    FreeLibrary(hws0);
    CHECK(ConfigurePortW(NULL, NULL, L"TTPORT449:"));
    CHECK(DeletePortW(NULL, NULL, L"TTPORT449:"));

    /* Print processors & datatypes & directories */
    need = 0; ret = 0;
    CHECK(!EnumPrintProcessorsW(NULL, NULL, 1, NULL, 0, &need, &ret) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    BYTE *ppbuf = malloc(need);
    CHECK(EnumPrintProcessorsW(NULL, NULL, 1, ppbuf, need, &need, &ret) && ret >= 1);
    free(ppbuf);
    CHECK(AddPrintProcessorW(NULL, NULL, L"myproc.dll", L"MyProc449"));
    CHECK(DeletePrintProcessorW(NULL, NULL, L"MyProc449"));
    need = 0; ret = 0;
    CHECK(!EnumPrintProcessorDatatypesW(NULL, L"winprint", 1, NULL, 0, &need, &ret) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    BYTE *dtbuf = malloc(need);
    CHECK(EnumPrintProcessorDatatypesW(NULL, L"winprint", 1, dtbuf, need, &need, &ret) && ret >= 1);
    free(dtbuf);
    WCHAR dirbuf[260] = { 0 };
    CHECK(GetPrintProcessorDirectoryW(NULL, NULL, 1, (BYTE *)dirbuf, sizeof dirbuf, &need) && wcsstr(dirbuf, L"PRTPROCS"));
    CHECK(GetPrinterDriverDirectoryW(NULL, NULL, 1, (BYTE *)dirbuf, sizeof dirbuf, &need) && wcsstr(dirbuf, L"drivers"));

    /* Print providors */
    PROVIDOR_INFO_1W prov = { L"TestProv449", NULL, L"testprov.dll" };
    CHECK(AddPrintProvidorW(NULL, 1, (BYTE *)&prov));
    CHECK(DeletePrintProvidorW(NULL, NULL, L"TestProv449"));

    /* Printer drivers: Enum / Add / Delete */
    need = 0; ret = 0;
    CHECK(!EnumPrinterDriversW(NULL, NULL, 2, NULL, 0, &need, &ret) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    BYTE *dbuf = malloc(need);
    CHECK(EnumPrinterDriversW(NULL, NULL, 2, dbuf, need, &need, &ret) && ret >= 1);
    free(dbuf);
    DRIVER_INFO_3W di3 = { 0 };
    di3.cVersion = 3;
    di3.pName = L"TestDriver449";
    di3.pDriverPath = L"C:\\Windows\\system32\\winspool.drv";
    di3.pDataFile = di3.pDriverPath;
    di3.pConfigFile = di3.pDriverPath;
    CHECK(AddPrinterDriverExW(NULL, 3, (BYTE *)&di3, APD_COPY_NEW_FILES));
    CHECK(DeletePrinterDriverExW(NULL, NULL, L"TestDriver449", 0, 0));

    /* Dynamic printer: AddPrinter / SetPrinter / ResetPrinter / DeletePrinter */
    PRINTER_INFO_2W np = { 0 };
    np.pPrinterName = L"TitaniaTestPrinter449";
    np.pPortName = L"NUL:";
    np.pDriverName = L"Microsoft Print To PDF";
    np.pPrintProcessor = L"winprint";
    np.pDatatype = L"RAW";
    HANDLE hnew = AddPrinterW(NULL, 2, (BYTE *)&np);
    CHECK(hnew != NULL);
    if (hnew) {
        /* H7: SetPrinter / AddPrinter with bogus dmSize must not corrupt DEVMODE */
        DEVMODEW bad_dm = { 0 };
        bad_dm.dmSize = 4;
        PRINTER_INFO_9W p9 = { &bad_dm };
        CHECK(SetPrinterW(hnew, 9, (BYTE *)&p9, 0));
        CHECK(SetPrinterW(hnew, 0, NULL, PRINTER_CONTROL_PAUSE));
        PRINTER_INFO_6 p6 = { 0 };
        CHECK(GetPrinterW(hnew, 6, (BYTE *)&p6, sizeof p6, &need) && (p6.dwStatus & PRINTER_STATUS_PAUSED));
        CHECK(SetPrinterW(hnew, 0, NULL, PRINTER_CONTROL_RESUME));
        CHECK(ResetPrinterW(hnew, NULL));
        /* M7: PRINTER_CONTROL_PURGE must abort an active spool job on the handle */
        WCHAR purge_path[MAX_PATH], tdir2[MAX_PATH];
        GetTempPathW(MAX_PATH, tdir2);
        swprintf(purge_path, MAX_PATH, L"%lstt449_purge.bin", tdir2);
        DOC_INFO_1W pdoc = { L"PurgeJob449", purge_path, L"RAW" };
        DWORD pjid = StartDocPrinterW(hnew, 1, (BYTE *)&pdoc);
        DWORD pwr = 0;
        CHECK(pjid > 0 && WritePrinter(hnew, "abc", 3, &pwr) && pwr == 3);
        CHECK(SetPrinterW(hnew, 0, NULL, PRINTER_CONTROL_PURGE));
        CHECK(!WritePrinter(hnew, "def", 3, &pwr) && GetLastError() == ERROR_SPL_NO_STARTDOC);
        CHECK(GetFileAttributesW(purge_path) == INVALID_FILE_ATTRIBUTES);
        CHECK(DeletePrinter(hnew));
        CHECK(ClosePrinter(hnew));
    }

    /* Printer connections */
    CHECK(AddPrinterConnectionW(L"Microsoft Print to PDF"));
    CHECK(DeletePrinterConnectionW(L"Microsoft Print to PDF"));

    /* Jobs: StartDocPrinter / EnumJobs / GetJob / SetJob / SeekPrinter / ReadPrinter / GetSpoolFileHandle / EndDocPrinter */
    WCHAR tmpdir[MAX_PATH], rawpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(rawpath, MAX_PATH, L"%lstt449_job.bin", tmpdir);
    DOC_INFO_1W doc = { L"Job449", rawpath, L"RAW" };
    DWORD jid = StartDocPrinterW(h, 1, (BYTE *)&doc);
    CHECK(jid > 0);
    DWORD wr = 0;
    CHECK(WritePrinter(h, "0123456789", 10, &wr) && wr == 10);
    need = 0; ret = 0;
    CHECK(!EnumJobsW(h, 0, 16, 1, NULL, 0, &need, &ret) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > 0);
    BYTE *jbuf = malloc(need);
    CHECK(EnumJobsW(h, 0, 16, 1, jbuf, need, &need, &ret) && ret >= 1 && ((JOB_INFO_1W *)jbuf)->JobId == jid);
    free(jbuf);
    need = 0;
    CHECK(!GetJobW(h, jid, 2, NULL, 0, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    jbuf = malloc(need);
    CHECK(GetJobW(h, jid, 2, jbuf, need, &need) && ((JOB_INFO_2W *)jbuf)->Size == 10);
    free(jbuf);
    CHECK(SetJobW(h, jid, 0, NULL, JOB_CONTROL_PAUSE));
    CHECK(SetJobW(h, jid, 0, NULL, JOB_CONTROL_RESUME));

    /* SeekPrinter + ReadPrinter + GetSpoolFileHandle */
    typedef BOOL (WINAPI *seek_fn_t)(HANDLE, LARGE_INTEGER, PLARGE_INTEGER, DWORD, BOOL);
    HMODULE hws = LoadLibraryA("winspool.drv");
    seek_fn_t pSeek = (seek_fn_t)GetProcAddress(hws, "SeekPrinter");
    CHECK(pSeek != NULL);
    LARGE_INTEGER dist = { 0 }, newp = { 0 };
    dist.QuadPart = 3;
    CHECK(pSeek && pSeek(h, dist, &newp, FILE_BEGIN, FALSE) && newp.QuadPart == 3);
    char rbuf[16] = { 0 };
    DWORD rread = 0;
    CHECK(ReadPrinter(h, rbuf, 4, &rread) && rread == 4 && !memcmp(rbuf, "3456", 4));
    typedef HANDLE (WINAPI *gsfh_t)(HANDLE);
    gsfh_t pGSFH = (gsfh_t)GetProcAddress(hws, "GetSpoolFileHandle");
    HANDLE hspl = pGSFH ? pGSFH(h) : INVALID_HANDLE_VALUE;
    CHECK(hspl != INVALID_HANDLE_VALUE);
    if (hspl != INVALID_HANDLE_VALUE) CloseHandle(hspl);
    CHECK(EndDocPrinter(h));
    DeleteFileW(rawpath);

    /* PrinterData / PrinterDataEx / EnumPrinterData / EnumPrinterKey / DeletePrinterDataEx */
    DWORD dw_in = 0x12345678u, dw_out = 0, rtype = 0;
    CHECK(SetPrinterDataExW(h, L"Key449", L"ValDword", REG_DWORD, (BYTE *)&dw_in, sizeof dw_in) == ERROR_SUCCESS);
    need = 0;
    CHECK(GetPrinterDataExW(h, L"Key449", L"ValDword", &rtype, (BYTE *)&dw_out, sizeof dw_out, &need) == ERROR_SUCCESS);
    CHECK(rtype == REG_DWORD && dw_out == 0x12345678u && need == 4);
    WCHAR kbuf[128] = { 0 };
    CHECK(EnumPrinterKeyW(h, L"", kbuf, sizeof kbuf, &need) == ERROR_SUCCESS && !wcscmp(kbuf, L"Key449"));
    CHECK(EnumPrinterDataExW(h, L"Key449", NULL, 0, &need, &ret) == ERROR_MORE_DATA && need > 0);
    BYTE *evbuf = malloc(need);
    CHECK(EnumPrinterDataExW(h, L"Key449", evbuf, need, &need, &ret) == ERROR_SUCCESS && ret == 1);
    free(evbuf);
    CHECK(DeletePrinterDataExW(h, L"Key449", L"ValDword") == ERROR_SUCCESS);
    /* Server built-in PrinterData + H5 server key normalization + missing subkey checks */
    WCHAR spdir[260] = { 0 };
    CHECK(GetPrinterDataW(srv, L"DefaultSpoolDirectory", &rtype, (BYTE *)spdir, sizeof spdir, &need) == ERROR_SUCCESS && spdir[0]);
    DWORD srv_in = 0x55AA1234u, srv_out = 0;
    CHECK(SetPrinterDataW(srv, L"SrvKey449", REG_DWORD, (BYTE *)&srv_in, sizeof srv_in) == ERROR_SUCCESS);
    CHECK(GetPrinterDataW(srv, L"SrvKey449", &rtype, (BYTE *)&srv_out, sizeof srv_out, &need) == ERROR_SUCCESS && srv_out == srv_in);
    CHECK(DeletePrinterDataExW(srv, L"PrinterDriverData", L"SrvKey449") == ERROR_SUCCESS);
    CHECK(GetPrinterDataW(srv, L"SrvKey449", &rtype, (BYTE *)&srv_out, sizeof srv_out, &need) == ERROR_FILE_NOT_FOUND);
    CHECK(GetPrinterDataExW(h, L"NoSuchKey449", L"Val", &rtype, (BYTE *)&dw_out, sizeof dw_out, &need) == ERROR_FILE_NOT_FOUND);
    CHECK(EnumPrinterDataExW(h, L"NoSuchKey449", NULL, 0, &need, &ret) == ERROR_FILE_NOT_FOUND);

    /* L6: REG_MULTI_SZ ANSI <-> Wide round-trip */
    static const char msz_in[] = "alpha\0beta\0";
    char msz_a[64] = { 0 };
    WCHAR msz_w[64] = { 0 };
    CHECK(SetPrinterDataExA(h, "Key449", "MultiSzVal", REG_MULTI_SZ, (BYTE *)msz_in, sizeof msz_in) == ERROR_SUCCESS);
    CHECK(GetPrinterDataExA(h, "Key449", "MultiSzVal", &rtype, (BYTE *)msz_a, sizeof msz_a, &need) == ERROR_SUCCESS &&
          rtype == REG_MULTI_SZ && need == sizeof msz_in && !memcmp(msz_a, msz_in, sizeof msz_in));
    CHECK(GetPrinterDataExW(h, L"Key449", L"MultiSzVal", &rtype, (BYTE *)msz_w, sizeof msz_w, &need) == ERROR_SUCCESS &&
          rtype == REG_MULTI_SZ && !wcscmp(msz_w, L"alpha") && !wcscmp(msz_w + 6, L"beta") && msz_w[11] == 0);
    CHECK(DeletePrinterDataExA(h, "Key449", "MultiSzVal") == ERROR_SUCCESS);

    /* L5: AdvancedDocumentPropertiesA returns -1 on invalid handle */
    CHECK(AdvancedDocumentPropertiesA(NULL, (HANDLE)(ULONG_PTR)0x1234, NULL, NULL, NULL) == -1);
    /* H6: SetDefaultPrinterW(NULL) succeeds when printers exist */
    CHECK(SetDefaultPrinterW(NULL));

    /* Change notifications */
    HANDLE hchg = FindFirstPrinterChangeNotification(h, PRINTER_CHANGE_SET_PRINTER | PRINTER_CHANGE_JOB, 0, NULL);
    CHECK(hchg != INVALID_HANDLE_VALUE);
    CHECK(SetPrinterW(h, 0, NULL, PRINTER_CONTROL_RESUME));
    CHECK(WaitForSingleObject(hchg, 1000) == WAIT_OBJECT_0);
    DWORD chg_bits = 0;
    PRINTER_NOTIFY_INFO *pni = NULL;
    CHECK(FindNextPrinterChangeNotification(hchg, &chg_bits, NULL, (void **)&pni));
    CHECK((chg_bits & PRINTER_CHANGE_SET_PRINTER) != 0 && pni != NULL && pni->Version == 2);
    CHECK(FreePrinterNotifyInfo(pni));
    CHECK(FindClosePrinterChangeNotification(hchg));

    /* XcvDataW */
    WCHAR ui_dll[64] = { 0 };
    DWORD xstatus = 0;
    CHECK(XcvDataW(srv, L"MonitorUI", NULL, 0, (BYTE *)ui_dll, sizeof ui_dll, &need, &xstatus));
    CHECK(xstatus == ERROR_SUCCESS && !wcscmp(ui_dll, L"localui.dll"));

    /* DeviceCapabilities unsuffixed + ExtDeviceMode */
    typedef int (WINAPI *dc_t)(LPCSTR, LPCSTR, WORD, LPSTR, const DEVMODEA *);
    dc_t pDC = (dc_t)GetProcAddress(hws, "DeviceCapabilities");
    CHECK(pDC && pDC("Microsoft Print to PDF", NULL, DC_SIZE, NULL, NULL) == sizeof(DEVMODEA));
    FreeLibrary(hws);

    CHECK(ClosePrinter(srv));
    CHECK(ClosePrinter(h));

    /* spoolss */
    HMODULE hss = LoadLibraryA("spoolss.dll");
    CHECK(hss != NULL);
    if (hss) {
        typedef void *(WINAPI *alloc_t)(DWORD);
        typedef BOOL (WINAPI *free_t)(void *);
        typedef LPWSTR (WINAPI *astr_t)(LPCWSTR);
        typedef BOOL (WINAPI *fstr_t)(LPWSTR);
        typedef BOOL (WINAPI *spl_init_drv_t)(void **);
        typedef BOOL (WINAPI *bon_t)(WCHAR ***, DWORD *);
        alloc_t pAlloc = (alloc_t)GetProcAddress(hss, "DllAllocSplMem");
        free_t pFree = (free_t)GetProcAddress(hss, "DllFreeSplMem");
        astr_t pAStr = (astr_t)GetProcAddress(hss, "AllocSplStr");
        fstr_t pFStr = (fstr_t)GetProcAddress(hss, "DllFreeSplStr");
        spl_init_drv_t pInitDrv = (spl_init_drv_t)GetProcAddress(hss, "SplInitializeWinSpoolDrv");
        bon_t pBon = (bon_t)GetProcAddress(hss, "BuildOtherNamesFromMachineName");
        void *m = pAlloc(64);
        CHECK(m != NULL && ((BYTE *)m)[0] == 0 && pFree(m));
        WCHAR *ws = pAStr(L"HelloSpoolss");
        CHECK(ws && !wcscmp(ws, L"HelloSpoolss") && pFStr(ws));
        void *tbl[9] = { 0 };
        CHECK(pInitDrv(tbl) && tbl[0] && tbl[1] && tbl[4] && tbl[8]);
        /* M6: BuildOtherNamesFromMachineName allocates a single contiguous block freed with one DllFreeSplMem */
        WCHAR **names = NULL; DWORD nn = 0;
        CHECK(pBon(&names, &nn) && nn == 3 && names && names[0]);
        if (names) {
            CHECK((BYTE *)names[0] == (BYTE *)names + 3 * sizeof(WCHAR *));
            CHECK(pFree(names));
        }
        FreeLibrary(hss);
    }

    /* localspl, localui, winprint, printui */
    HMODULE hls = LoadLibraryA("localspl.dll");
    if (hls) {
        typedef void *(WINAPI *ipm_t)(LPWSTR);
        typedef BOOL (WINAPI *ipp_t)(void *, DWORD, LPWSTR);
        struct mon_tbl_test {
            DWORD cbSize;
            void *pfnEnumPorts;
            BOOL (WINAPI *pfnOpenPort)(LPWSTR, HANDLE *);
            void *pfnOpenPortEx;
            void *pfnStartDocPort;
            BOOL (WINAPI *pfnWritePort)(HANDLE, LPBYTE, DWORD, LPDWORD);
            void *pfnReadPort;
            void *pfnEndDocPort;
            BOOL (WINAPI *pfnClosePort)(HANDLE);
        };
        ipm_t pIPM = (ipm_t)GetProcAddress(hls, "InitializePrintMonitor");
        ipp_t pIPP = (ipp_t)GetProcAddress(hls, "InitializePrintProvidor");
        struct mon_tbl_test *mon = (struct mon_tbl_test *)pIPM(L"Monitors\\Local Port");
        CHECK(mon != NULL && mon->cbSize >= 16 * sizeof(void *));
        if (mon && mon->pfnOpenPort && mon->pfnWritePort && mon->pfnClosePort) {
            HANDLE hport = NULL;
            DWORD pwr = 99;
            CHECK(mon->pfnOpenPort(L"NUL:", &hport) && hport != NULL);
            /* L3: NULL buffer with cb > 0 must fail with ERROR_INVALID_PARAMETER */
            CHECK(!mon->pfnWritePort(hport, NULL, 10, &pwr) && GetLastError() == ERROR_INVALID_PARAMETER);
            CHECK(mon->pfnClosePort(hport));
        }
        void *prov_tbl[80] = { 0 };
        CHECK(pIPP(prov_tbl, sizeof prov_tbl, NULL) && prov_tbl[0] != NULL);
        FreeLibrary(hls);
    }
    HMODULE hlui = LoadLibraryA("localui.dll");
    if (hlui) {
        typedef DWORD *(WINAPI *ipmui_t)(void);
        ipmui_t pUI = (ipmui_t)GetProcAddress(hlui, "InitializePrintMonitorUI");
        DWORD *mui = pUI();
        CHECK(mui != NULL && mui[0] >= 4 * sizeof(void *));
        FreeLibrary(hlui);
    }
    HMODULE hwp = LoadLibraryA("winprint.dll");
    if (hwp) {
        /* C3: PRINTPROCESSOROPENDATA has DWORD JobId between pDocumentName and pOutputFile */
        struct pp_open { void *dm; WCHAR *dt, *param, *doc; DWORD jid; WCHAR *out, *prn; };
        _Static_assert(sizeof(struct pp_open) == (sizeof(void *) == 8 ? 56 : 28), "PRINTPROCESSOROPENDATA ABI");
        _Static_assert(offsetof(struct pp_open, jid) == (sizeof(void *) == 8 ? 32 : 16), "PRINTPROCESSOROPENDATA JobId offset");
        typedef HANDLE (WINAPI *opp_t)(LPWSTR, void *);
        typedef BOOL (WINAPI *pdpp_t)(HANDLE, LPWSTR);
        typedef BOOL (WINAPI *cpp_t)(HANDLE, DWORD);
        typedef BOOL (WINAPI *clpp_t)(HANDLE);
        opp_t pO = (opp_t)GetProcAddress(hwp, "OpenPrintProcessor");
        pdpp_t pP = (pdpp_t)GetProcAddress(hwp, "PrintDocumentOnPrintProcessor");
        cpp_t pC = (cpp_t)GetProcAddress(hwp, "ControlPrintProcessor");
        clpp_t pCl = (clpp_t)GetProcAddress(hwp, "ClosePrintProcessor");
        /* L2: case-insensitive datatype matching ("raw [ff appended]") */
        struct pp_open od = { NULL, L"raw [ff appended]", NULL, L"Doc", 1, NULL, L"Microsoft Print to PDF" };
        HANDLE hp = pO(L"PORTPROMPT:", &od);
        CHECK(hp != NULL && pP(hp, L"Doc") && pC(hp, 1) && pC(hp, 2) && pCl(hp));
        FreeLibrary(hwp);
    }
    HMODULE hpui = LoadLibraryA("printui.dll");
    if (hpui) {
        typedef void (WINAPI *pui_t)(HWND, HINSTANCE, LPCWSTR, DWORD);
        pui_t pEntry = (pui_t)GetProcAddress(hpui, "PrintUIEntryW");
        pEntry(NULL, NULL, L"/y /n \"Microsoft Print to PDF\"", SW_HIDE);
        FreeLibrary(hpui);
    }
}

/* printui's printer windows (SHInvokePrinterCommand's actions), winspool's Win3.x DeviceMode and spoolss's
 * GetClientUserHandle. The dialogs themselves are modal; only the paths that fail before one opens run here. */
static void test_printer_windows(void)
{
    typedef void (WINAPI *v_t)(HWND, LPCWSTR, INT, LPARAM);
    typedef void (WINAPI *dm_t)(HWND, HANDLE, LPSTR, LPSTR);
    typedef HKEY (WINAPI *gcuh_t)(REGSAM);
    HMODULE hpui = LoadLibraryA("printui.dll"), hws = LoadLibraryA("winspool.drv"), hspl = LoadLibraryA("spoolss.dll");
    CHECK(hpui && hws && hspl);
    if (!hpui || !hws || !hspl) return;
    v_t props = (v_t)GetProcAddress(hpui, "vPrinterPropPages"), defs = (v_t)GetProcAddress(hpui, "vDocumentDefaults");
    v_t queue = (v_t)GetProcAddress(hpui, "vQueueCreate"), server = (v_t)GetProcAddress(hpui, "vServerPropPages");
    dm_t devmode = (dm_t)GetProcAddress(hws, "DeviceMode"), devmode_uc = (dm_t)GetProcAddress(hws, "DEVICEMODE");
    gcuh_t gcuh = (gcuh_t)GetProcAddress(hspl, "GetClientUserHandle");
    CHECK(props && defs && queue && server && devmode && devmode_uc && gcuh);
    if (!props || !defs || !queue || !server || !devmode || !devmode_uc || !gcuh) return;
#define LAST_IS(call, e) (SetLastError(0xdeadbeef), (call), GetLastError() == (e))
    CHECK(LAST_IS(props(NULL, L"No Such Printer 1234", SW_SHOW, 0), ERROR_INVALID_PRINTER_NAME));
    CHECK(LAST_IS(defs(NULL, L"No Such Printer 1234", SW_SHOW, 0), ERROR_INVALID_PRINTER_NAME));
    CHECK(LAST_IS(props(NULL, NULL, SW_SHOW, 0), ERROR_INVALID_PARAMETER));
    CHECK(LAST_IS(defs(NULL, L"", SW_SHOW, 0), ERROR_INVALID_PARAMETER));
    CHECK(LAST_IS(props(NULL, (LPCWSTR)(uintptr_t)0x1000, SW_SHOW, 0), ERROR_INVALID_PARAMETER));
    CHECK(LAST_IS(queue(NULL, L"Microsoft Print to PDF", SW_SHOW, 0), ERROR_NOT_SUPPORTED));
    CHECK(LAST_IS(server(NULL, NULL, SW_SHOW, 0), ERROR_NOT_SUPPORTED));
    CHECK(LAST_IS(devmode(NULL, NULL, (LPSTR)"No Such Printer 1234", (LPSTR)"LPT1:"), ERROR_INVALID_PRINTER_NAME));
    CHECK(LAST_IS(devmode(NULL, NULL, NULL, NULL), ERROR_INVALID_PRINTER_NAME));
    CHECK(LAST_IS(devmode_uc(NULL, NULL, (LPSTR)"No Such Printer 1234", NULL), ERROR_INVALID_PRINTER_NAME));
#undef LAST_IS

    /* a key of its own on the user's hive: what it writes, HKEY_CURRENT_USER reads */
    HKEY k = gcuh(KEY_READ | KEY_WRITE), sub = NULL;
    CHECK(k != NULL && k != HKEY_CURRENT_USER);
    if (!k) return;
    DWORD v = 0x12345678, got = 0, cb = sizeof got;
    CHECK(RegCreateKeyExW(k, L"Software\\TitaniaTest\\GetClientUserHandle", 0, NULL, 0, KEY_WRITE, NULL, &sub, NULL) == ERROR_SUCCESS);
    if (sub) { CHECK(RegSetValueExW(sub, L"v", 0, REG_DWORD, (const BYTE *)&v, sizeof v) == ERROR_SUCCESS); RegCloseKey(sub); }
    CHECK(RegGetValueW(HKEY_CURRENT_USER, L"Software\\TitaniaTest\\GetClientUserHandle", L"v", RRF_RT_REG_DWORD, NULL, &got, &cb) == ERROR_SUCCESS && got == v);
    CHECK(RegDeleteTreeW(k, L"Software\\TitaniaTest") == ERROR_SUCCESS);
    CHECK(RegCloseKey(k) == ERROR_SUCCESS);
    HKEY ro = gcuh(KEY_READ);   /* the access asked for is the handle's */
    CHECK(ro != NULL && RegSetValueExW(ro, L"TitaniaTestGcuh", 0, REG_DWORD, (const BYTE *)&v, sizeof v) == ERROR_ACCESS_DENIED);
    if (ro) RegCloseKey(ro);
}

/* ================================================================== 3. prntvpt */

/* Rogue IStream for H1 regression test: lies about *pcbRead > cb */
static HRESULT WINAPI bad_stm_qi(IStream *s, REFIID r, void **p) { (void)s; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI bad_stm_ref(IStream *s) { (void)s; return 1; }
static HRESULT WINAPI bad_stm_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    (void)s; (void)pv;
    if (pcbRead) *pcbRead = cb + 4096; /* genuinely > caller's cb regardless of chunk size */
    return S_OK;
}
static IStreamVtbl g_bad_stm_vtbl = { bad_stm_qi, bad_stm_ref, bad_stm_ref, bad_stm_read };
static IStream g_bad_stm = { &g_bad_stm_vtbl };

static void test_prntvpt(void)
{
    HMODULE hm = LoadLibraryA("prntvpt.dll");
    CHECK(hm != NULL);
    if (!hm) return;

    typedef HRESULT (WINAPI *qsv_t)(LPCWSTR, DWORD *);
    typedef HRESULT (WINAPI *open_t)(LPCWSTR, DWORD, HANDLE *);
    typedef HRESULT (WINAPI *close_t)(HANDLE);
    typedef HRESULT (WINAPI *rel_t)(void *);
    typedef HRESULT (WINAPI *dm2pt_t)(HANDLE, ULONG, DEVMODEW *, DWORD, IStream *);
    typedef HRESULT (WINAPI *pt2dm_t)(HANDLE, IStream *, DWORD, DWORD, ULONG *, DEVMODEW **, BSTR *);
    typedef HRESULT (WINAPI *caps_t)(HANDLE, IStream *, IStream *, BSTR *);
    typedef HRESULT (WINAPI *merge_t)(HANDLE, IStream *, IStream *, DWORD, IStream *, BSTR *);
    typedef HRESULT (WINAPI *dm2pt2_t)(HANDLE, BYTE *, ULONG, DWORD, BYTE **, INT *);
    typedef HRESULT (WINAPI *pt2dm2_t)(HANDLE, BYTE *, ULONG, DWORD, DWORD, BYTE **, ULONG *, BSTR *);

    qsv_t pQSV = (qsv_t)GetProcAddress(hm, "PTQuerySchemaVersionSupport");
    open_t pOpen = (open_t)GetProcAddress(hm, "PTOpenProvider");
    close_t pClose = (close_t)GetProcAddress(hm, "PTCloseProvider");
    rel_t pRel = (rel_t)GetProcAddress(hm, "PTReleaseMemory");
    dm2pt_t pDM2PT = (dm2pt_t)GetProcAddress(hm, "PTConvertDevModeToPrintTicket");
    pt2dm_t pPT2DM = (pt2dm_t)GetProcAddress(hm, "PTConvertPrintTicketToDevMode");
    caps_t pCaps = (caps_t)GetProcAddress(hm, "PTGetPrintCapabilities");
    merge_t pMerge = (merge_t)GetProcAddress(hm, "PTMergeAndValidatePrintTicket");
    dm2pt2_t pDM2PT2 = (dm2pt2_t)GetProcAddress(hm, "ConvertDevModeToPrintTicketThunk2");
    pt2dm2_t pPT2DM2 = (pt2dm2_t)GetProcAddress(hm, "ConvertPrintTicketToDevModeThunk2");

    DWORD ver = 0;
    CHECK(pQSV(L"Microsoft Print to PDF", &ver) == S_OK && ver == 1);
    HANDLE hpt = NULL;
    CHECK(pOpen(L"Microsoft Print to PDF", 1, &hpt) == S_OK && hpt != NULL);

    /* DEVMODE -> PrintTicket -> DEVMODE round-trip */
    DEVMODEW dm = { 0 };
    dm.dmSize = sizeof dm;
    dm.dmFields = DM_PAPERSIZE | DM_ORIENTATION | DM_COLOR | DM_COPIES;
    dm.dmPaperSize = DMPAPER_A3;
    dm.dmOrientation = DMORIENT_LANDSCAPE;
    dm.dmColor = DMCOLOR_MONOCHROME;
    dm.dmCopies = 4;

    IStream *stm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm != NULL);
    CHECK(pDM2PT(hpt, sizeof dm, &dm, 2 /* kPTJobScope */, stm) == S_OK);
    LARGE_INTEGER z = { 0 };
    stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
    ULONG cb_out = 0;
    DEVMODEW *dm_out = NULL;
    BSTR err = NULL;
    CHECK(pPT2DM(hpt, stm, 0, 2, &cb_out, &dm_out, &err) == S_OK);
    CHECK(dm_out && cb_out == sizeof(DEVMODEW) && dm_out->dmPaperSize == DMPAPER_A3 &&
          dm_out->dmOrientation == DMORIENT_LANDSCAPE && dm_out->dmColor == DMCOLOR_MONOCHROME && dm_out->dmCopies == 4);
    if (dm_out) CHECK(pRel(dm_out) == S_OK);

    /* PrintCapabilities */
    IStream *cstm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &cstm) == S_OK);
    CHECK(pCaps(hpt, NULL, cstm, &err) == S_OK);
    cstm->lpVtbl->Seek(cstm, z, STREAM_SEEK_SET, NULL);
    char cbuf[512] = { 0 }; ULONG got = 0;
    cstm->lpVtbl->Read(cstm, cbuf, sizeof cbuf - 1, &got);
    CHECK(got > 100 && strstr(cbuf, "PrintCapabilities") != NULL);

    /* MergeAndValidate */
    IStream *mstm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &mstm) == S_OK);
    stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
    CHECK(pMerge(hpt, stm, NULL, 2, mstm, &err) == (HRESULT)0x00040001 /* S_PT_NO_CONFLICT */);

    /* Thunk2 round-trip + H1/H7/M2/M4 regressions */
    BYTE *tx = NULL; INT txlen = 0;
    CHECK(pDM2PT2(hpt, (BYTE *)&dm, sizeof dm, 2, &tx, &txlen) == S_OK && tx && txlen > 50);
    BYTE *dm2 = NULL; ULONG dm2len = 0;
    CHECK(pPT2DM2(hpt, tx, (ULONG)txlen, 0, 2, &dm2, &dm2len, &err) == S_OK && dm2 && ((DEVMODEW *)dm2)->dmPaperSize == DMPAPER_A3);
    pRel(tx); pRel(dm2);

    /* H7: Invalid dmSize in ConvertDevModeToPrintTicketThunk2 rejected */
    DEVMODEW baddm = { 0 };
    baddm.dmSize = 4;
    CHECK(pDM2PT2(hpt, (BYTE *)&baddm, sizeof baddm, 2, &tx, &txlen) == E_INVALIDARG);
    /* M2: Oversized ticket_size rejected */
    CHECK(pPT2DM2(hpt, (BYTE *)"<x/>", 9 * 1024 * 1024, 0, 2, &dm2, &dm2len, &err) == E_INVALIDARG);
    /* H1: Rogue IStream returning *pcbRead > cb rejected safely */
    CHECK(pPT2DM(hpt, &g_bad_stm, 0, 2, &cb_out, &dm_out, &err) == E_FAIL);
    /* M4: Plain non-XML text containing "PrintTicket" rejected with E_PRINTTICKET_FORMAT */
    static const char not_xml[] = "This is not XML PrintTicket data";
    CHECK(pPT2DM2(hpt, (BYTE *)not_xml, sizeof not_xml - 1, 0, 2, &dm2, &dm2len, &err) == (HRESULT)0x80040003);
    if (err) { SysFreeString(err); err = NULL; }
    /* M4: Custom XML namespace + exact bare-name matching ("ISOA3Extra" must NOT match ISOA3) */
    static const char ns_xml[] =
        "<p:PrintTicket xmlns:p=\"http://schemas.microsoft.com/windows/2003/08/printing/printschemaframework\">"
        "<p:Feature name=\"psk:PageMediaSize\"><p:Option name=\"psk:ISOA3Extra\"/></p:Feature>"
        "<p:Feature name=\"psk:PageOrientation\"><p:Option name=\"psk:Landscape\"/></p:Feature>"
        "</p:PrintTicket>";
    dm2 = NULL; dm2len = 0;
    CHECK(pPT2DM2(hpt, (BYTE *)ns_xml, sizeof ns_xml - 1, 0, 2, &dm2, &dm2len, &err) == S_OK && dm2);
    if (dm2) {
        CHECK(((DEVMODEW *)dm2)->dmPaperSize != DMPAPER_A3);
        CHECK(((DEVMODEW *)dm2)->dmOrientation == DMORIENT_LANDSCAPE);
        pRel(dm2);
    }
    /* M4: UTF-16LE BOM PrintTicket accepted by Thunk2 */
    static const char u8_xml[] =
        "<psf:PrintTicket><psf:Feature name=\"psk:PageOrientation\"><psf:Option name=\"psk:Landscape\"/></psf:Feature></psf:PrintTicket>";
    BYTE u16_xml[2 + sizeof u8_xml * 2];
    u16_xml[0] = 0xFF; u16_xml[1] = 0xFE;
    for (size_t i = 0; i < sizeof u8_xml - 1; i++) {
        u16_xml[2 + i * 2] = (BYTE)u8_xml[i];
        u16_xml[2 + i * 2 + 1] = 0;
    }
    dm2 = NULL; dm2len = 0;
    CHECK(pPT2DM2(hpt, u16_xml, (ULONG)(2 + (sizeof u8_xml - 1) * 2), 0, 2, &dm2, &dm2len, &err) == S_OK && dm2);
    if (dm2) {
        CHECK(((DEVMODEW *)dm2)->dmOrientation == DMORIENT_LANDSCAPE);
        pRel(dm2);
    }

    stm->lpVtbl->Release(stm);
    cstm->lpVtbl->Release(cstm);
    mstm->lpVtbl->Release(mstm);
    CHECK(pClose(hpt) == S_OK);
    FreeLibrary(hm);
}

/* ================================================================== 4. t2embed / fontsub / fntcache */

struct mem_stream {
    BYTE *buf;
    ULONG size;
    ULONG cap;
    ULONG pos;
};
static ULONG __cdecl test_write_embed(void *ctx, void *data, ULONG cb)
{
    struct mem_stream *ms = (struct mem_stream *)ctx;
    if (ms->size + cb > ms->cap) {
        ULONG ncap = ms->cap ? ms->cap * 2 : 65536;
        while (ncap < ms->size + cb) ncap *= 2;
        BYTE *nb = realloc(ms->buf, ncap);
        if (!nb) return 0;
        ms->buf = nb; ms->cap = ncap;
    }
    memcpy(ms->buf + ms->size, data, cb);
    ms->size += cb;
    return cb;
}
static ULONG __cdecl test_read_embed(void *ctx, void *data, ULONG cb)
{
    struct mem_stream *ms = (struct mem_stream *)ctx;
    ULONG rem = ms->pos < ms->size ? ms->size - ms->pos : 0;
    ULONG take = cb < rem ? cb : rem;
    if (take) { memcpy(data, ms->buf + ms->pos, take); ms->pos += take; }
    return take;
}
static ULONG __cdecl test_read_embed_chunked(void *ctx, void *data, ULONG cb)
{
    struct mem_stream *ms = (struct mem_stream *)ctx;
    ULONG rem = ms->pos < ms->size ? ms->size - ms->pos : 0;
    ULONG cap = cb < 512 ? cb : 512; /* H2: deliberately return < 8192 per call */
    ULONG take = cap < rem ? cap : rem;
    if (take) { memcpy(data, ms->buf + ms->pos, take); ms->pos += take; }
    return take;
}
static ULONG __cdecl test_write_embed_bad(void *ctx, void *data, ULONG cb)
{
    (void)ctx; (void)data; (void)cb;
    return (ULONG)-1; /* H2: bogus return > chunk must fail immediately without wrap/hang */
}
static void *__cdecl cfp_alloc(size_t n) { return malloc(n); }
static void *__cdecl cfp_realloc(void *p, size_t n) { return realloc(p, n); }
static void __cdecl cfp_free(void *p) { free(p); }

static void test_t2embed_fontsub(void)
{
    HMODULE ht2 = LoadLibraryA("t2embed.dll");
    HMODULE hfs = LoadLibraryA("fontsub.dll");
    HMODULE hfc = LoadLibraryA("fntcache.dll");
    CHECK(ht2 && hfs && hfc);
    if (!ht2 || !hfs || !hfc) return;

    typedef LONG (WINAPI *is_face_t)(LPCSTR, BOOL *);
    typedef LONG (WINAPI *is_dc_t)(HDC, BOOL *);
    typedef LONG (WINAPI *get_type_t)(HDC, ULONG *);
    typedef LONG (WINAPI *embed_t)(HDC, ULONG, ULONG, ULONG *, ULONG *, void *, void *, USHORT *, USHORT, USHORT, void *);
    typedef LONG (WINAPI *load_t)(HANDLE *, ULONG, ULONG *, ULONG, ULONG *, void *, void *, LPWSTR, LPSTR, void *);
    typedef LONG (WINAPI *del_t)(HANDLE, ULONG, ULONG *);

    is_face_t pFace = (is_face_t)GetProcAddress(ht2, "TTIsEmbeddingEnabledForFacename");
    is_dc_t pDC = (is_dc_t)GetProcAddress(ht2, "TTIsEmbeddingEnabled");
    get_type_t pType = (get_type_t)GetProcAddress(ht2, "TTGetEmbeddingType");
    embed_t pEmbed = (embed_t)GetProcAddress(ht2, "TTEmbedFont");
    load_t pLoad = (load_t)GetProcAddress(ht2, "TTLoadEmbeddedFont");
    del_t pDel = (del_t)GetProcAddress(ht2, "TTDeleteEmbeddedFont");

    CHECK(GetProcAddress(ht2, "_TTEmbedFont@44") == (FARPROC)pEmbed);
    CHECK(GetProcAddress(ht2, "_TTLoadEmbeddedFont@40") == (FARPROC)pLoad);

    BOOL en = FALSE;
    CHECK(pFace("Arial", &en) == 0 && en == TRUE);
    CHECK(pFace(NULL, &en) == 0x0113);

    HDC hdc = CreateCompatibleDC(NULL);
    HFONT hf = CreateFontW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"Arial");
    HGDIOBJ oldf = SelectObject(hdc, hf);
    en = FALSE;
    CHECK(pDC(hdc, &en) == 0 && en == TRUE);
    ULONG perm = 0, st = 0;
    CHECK(pType(hdc, &perm) == 0 && perm >= 1 && perm <= 4);

    struct mem_stream ms = { 0 };
    LONG er = pEmbed(hdc, 0, 1, &perm, &st, (void *)test_write_embed, &ms, NULL, 0, 0, NULL);
    CHECK(er == 0 && ms.size > 100);
    if (er == 0 && ms.size > 100) {
        HANDLE hfont = NULL;
        ULONG lperm = 0, lst = 0;
        CHECK(pLoad(&hfont, 1, &lperm, 0, &lst, (void *)test_read_embed, &ms, NULL, NULL, NULL) == 0 && hfont != NULL);
        if (hfont) CHECK(pDel(hfont, 0, &lst) == 0);

        /* H2: Chunked READEMBEDPROC returning < 8192 bytes/call must still load full font */
        ms.pos = 0;
        hfont = NULL;
        CHECK(pLoad(&hfont, 1, &lperm, 0, &lst, (void *)test_read_embed_chunked, &ms, NULL, NULL, NULL) == 0 && hfont != NULL);
        if (hfont) CHECK(pDel(hfont, 0, &lst) == 0);

        /* H2: Rogue WRITEEMBEDPROC returning (ULONG)-1 must fail with E_WRITETOSTREAMFAILED (0x0003) */
        CHECK(pEmbed(hdc, 0, 1, &perm, &st, (void *)test_write_embed_bad, NULL, NULL, 0, 0, NULL) == 0x0003);

        /* fontsub!CreateFontPackage (CDECL 17 args!) */
        typedef ULONG (__cdecl *cfp_t)(const unsigned char *, ULONG, unsigned char **, ULONG *, ULONG *,
            unsigned short, unsigned short, unsigned short, unsigned short, unsigned short, unsigned short,
            const unsigned short *, unsigned short, void *, void *, void *, void *);
        cfp_t pCFP = (cfp_t)GetProcAddress(hfs, "CreateFontPackage");
        unsigned char *out = NULL;
        ULONG out_len = 0, written = 0;
        CHECK(pCFP(ms.buf, ms.size, &out, &out_len, &written, 0, 0, 0, 0, 3, 1, NULL, 0,
                   (void *)cfp_alloc, (void *)cfp_realloc, (void *)cfp_free, NULL) == 0);
        CHECK(out != NULL && written == ms.size && !memcmp(out, ms.buf, 16));
        free(out);

        /* L1: CreateFontPackage TTC face extraction (TTFCFP_FLAGS_TTC = 0x0004) */
        static const BYTE ttc_buf[] = {
            /* TTC header: 'ttcf', version 1.0, numFonts = 2, off0 = 20, off1 = 48 */
            't','t','c','f', 0,1,0,0, 0,0,0,2, 0,0,0,20, 0,0,0,48,
            /* Face 0 @ 20: sfnt header (1 table) + 1 table record ('head' @ 76, len 4) */
            0,1,0,0, 0,1, 0,16, 0,0, 0,0,
            'h','e','a','d', 0,0,0,0, 0,0,0,76, 0,0,0,4,
            /* Face 1 @ 48: sfnt header (1 table) + 1 table record ('name' @ 80, len 4) */
            0,1,0,0, 0,1, 0,16, 0,0, 0,0,
            'n','a','m','e', 0,0,0,0, 0,0,0,80, 0,0,0,4,
            /* Table payloads @ 76 and @ 80 */
            0xAA,0xBB,0xCC,0xDD,
            0x11,0x22,0x33,0x44,
        };
        out = NULL; out_len = 0; written = 0;
        CHECK(pCFP(ttc_buf, sizeof ttc_buf, &out, &out_len, &written, 0x0004 /* TTFCFP_FLAGS_TTC */, 1, 0, 0, 3, 1, NULL, 0,
                   (void *)cfp_alloc, (void *)cfp_realloc, (void *)cfp_free, NULL) == 0);
        CHECK(out != NULL && written == 32 && memcmp(out + 12, "name", 4) == 0 &&
              out[28] == 0x11 && out[29] == 0x22 && out[30] == 0x33 && out[31] == 0x44);
        free(out);
    }
    free(ms.buf);
    SelectObject(hdc, oldf); DeleteObject(hf); DeleteDC(hdc);

    /* fntcache!ServiceMain */
    typedef void (WINAPI *sm_t)(DWORD, LPWSTR *);
    sm_t pSM = (sm_t)GetProcAddress(hfc, "ServiceMain");
    CHECK(pSM != NULL);
    pSM(0, NULL);

    FreeLibrary(ht2); FreeLibrary(hfs); FreeLibrary(hfc);
}

/* ================================================================== 5. wing32 */

static void test_wing32(void)
{
    HMODULE hm = LoadLibraryA("wing32.dll");
    CHECK(hm != NULL);
    if (!hm) return;

    typedef HDC (WINAPI *cdc_t)(void);
    typedef BOOL (WINAPI *rec_t)(BITMAPINFO *);
    typedef HBITMAP (WINAPI *cbmp_t)(HDC, BITMAPINFO *, void **);
    typedef void *(WINAPI *gdp_t)(HBITMAP, BITMAPINFO *);
    typedef UINT (WINAPI *sct_t)(HDC, UINT, UINT, RGBQUAD *);
    typedef UINT (WINAPI *gct_t)(HDC, UINT, UINT, RGBQUAD *);
    typedef HPALETTE (WINAPI *chp_t)(void);
    typedef HBRUSH (WINAPI *chb_t)(HDC, COLORREF, INT);
    typedef BOOL (WINAPI *blt_t)(HDC, INT, INT, INT, INT, HDC, INT, INT);
    typedef BOOL (WINAPI *sblt_t)(HDC, INT, INT, INT, INT, HDC, INT, INT, INT, INT);

    cdc_t pCDC = (cdc_t)GetProcAddress(hm, "WinGCreateDC");
    rec_t pRec = (rec_t)GetProcAddress(hm, "WinGRecommendDIBFormat");
    cbmp_t pCBmp = (cbmp_t)GetProcAddress(hm, "WinGCreateBitmap");
    gdp_t pGDP = (gdp_t)GetProcAddress(hm, "WinGGetDIBPointer");
    sct_t pSCT = (sct_t)GetProcAddress(hm, "WinGSetDIBColorTable");
    gct_t pGCT = (gct_t)GetProcAddress(hm, "WinGGetDIBColorTable");
    chp_t pCHP = (chp_t)GetProcAddress(hm, "WinGCreateHalftonePalette");
    chb_t pCHB = (chb_t)GetProcAddress(hm, "WinGCreateHalftoneBrush");
    blt_t pBlt = (blt_t)GetProcAddress(hm, "WinGBitBlt");
    sblt_t pSBlt = (sblt_t)GetProcAddress(hm, "WinGStretchBlt");

    HDC src = pCDC(), dst = pCDC();
    CHECK(src && dst);
    struct { BITMAPINFOHEADER h; RGBQUAD pal[256]; } bi = { 0 };
    CHECK(pRec((BITMAPINFO *)&bi) && bi.h.biSize == sizeof(BITMAPINFOHEADER) && bi.h.biBitCount == 8);
    bi.h.biWidth = 16; bi.h.biHeight = -16; bi.h.biBitCount = 32;
    void *sbits = NULL, *dbits = NULL;
    HBITMAP sbmp = pCBmp(src, (BITMAPINFO *)&bi, &sbits);
    HBITMAP dbmp = pCBmp(dst, (BITMAPINFO *)&bi, &dbits);
    CHECK(sbmp && sbits && dbmp && dbits);
    BITMAPINFO qbi = { 0 };
    CHECK(pGDP(sbmp, &qbi) == sbits && qbi.bmiHeader.biWidth == 16);
    HGDIOBJ os = SelectObject(src, sbmp), od = SelectObject(dst, dbmp);
    ((DWORD *)sbits)[0] = 0x00112233u;
    ((DWORD *)dbits)[0] = 0;
    CHECK(pBlt(dst, 0, 0, 16, 16, src, 0, 0));
    CHECK((((DWORD *)dbits)[0] & 0x00FFFFFFu) == 0x00112233u);
    ((DWORD *)dbits)[15 * 16 + 15] = 0;
    CHECK(pSBlt(dst, 0, 0, 16, 16, src, 0, 0, 1, 1));
    CHECK((((DWORD *)dbits)[15 * 16 + 15] & 0x00FFFFFFu) == 0x00112233u);
    SelectObject(src, os); SelectObject(dst, od);
    DeleteObject(sbmp); DeleteObject(dbmp);

    /* 8-bpp color table test */
    bi.h.biBitCount = 8; bi.h.biWidth = 4; bi.h.biHeight = -4;
    void *p8 = NULL;
    HBITMAP b8 = pCBmp(src, (BITMAPINFO *)&bi, &p8);
    HGDIOBJ o8 = SelectObject(src, b8);
    RGBQUAD c_in = { 0x10, 0x20, 0x30, 0 }, c_out = { 0 };
    CHECK(pSCT(src, 1, 1, &c_in) == 1 && pGCT(src, 1, 1, &c_out) == 1);
    CHECK(c_out.rgbBlue == 0x10 && c_out.rgbGreen == 0x20 && c_out.rgbRed == 0x30);
    SelectObject(src, o8); DeleteObject(b8);

    HPALETTE pal = pCHP();
    HBRUSH br = pCHB(dst, RGB(128, 64, 32), 0);
    CHECK(pal != NULL && br != NULL);
    if (pal) DeleteObject(pal);
    if (br) DeleteObject(br);
    DeleteDC(src); DeleteDC(dst);
    FreeLibrary(hm);
}

/* ================================================================== 6. comdlg32 (FindText/ReplaceText/ChooseColor/ChooseFont) */

static UINT g_find_msg;
static DWORD g_last_fr_flags;
static int g_fr_count;
static LRESULT CALLBACK fr_owner_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == g_find_msg && l) {
        g_last_fr_flags = ((FINDREPLACEW *)l)->Flags;
        g_fr_count++;
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}
static UINT_PTR CALLBACK cc_auto_ok_hook(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) {
        /* C4: Guest hook overwriting DWLP_USER must not corrupt internal dialog state */
        SetWindowLongPtrW(hdlg, DWLP_USER, (LONG_PTR)0xDEADBEEFu);
        SetDlgItemTextW(hdlg, 706, L"12");
        SetDlgItemTextW(hdlg, 707, L"34");
        SetDlgItemTextW(hdlg, 708, L"56");
        PostMessageW(hdlg, WM_COMMAND, IDOK, 0);
    }
    return 0;
}
static UINT_PTR CALLBACK cf_auto_ok_hook(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) {
        SetWindowLongPtrW(hdlg, DWLP_USER, (LONG_PTR)0xCAFEBABEu);
        PostMessageW(hdlg, WM_COMMAND, IDOK, 0);
    }
    return 0;
}
static UINT_PTR CALLBACK fr_dwlp_hook(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) SetWindowLongPtrW(hdlg, DWLP_USER, (LONG_PTR)0x13572468u);
    if (msg == WM_NCDESTROY) return 1; /* C4: non-zero hook return on WM_NCDESTROY must not leak/UAF */
    return 0;
}
static UINT_PTR CALLBACK fr_destroy_on_init_hook(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) {
        DestroyWindow(hdlg); /* C4: must not double-free fr_state */
        return 0;
    }
    return 0;
}

static void test_comdlg_extra(void)
{
    g_find_msg = RegisterWindowMessageW(FINDMSGSTRINGW);
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = fr_owner_proc;
    wc.lpszClassName = L"TT449Owner";
    RegisterClassW(&wc);
    HWND owner = CreateWindowW(L"TT449Owner", L"Owner", WS_OVERLAPPEDWINDOW, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    CHECK(owner != NULL);

    /* Validation errors */
    FINDREPLACEW bad = { 0 };
    CHECK(FindTextW(&bad) == NULL && CommDlgExtendedError() == CDERR_STRUCTSIZE);
    bad.lStructSize = sizeof bad; bad.hwndOwner = owner;
    CHECK(FindTextW(&bad) == NULL && CommDlgExtendedError() == FRERR_BUFFERLENGTHZERO);

    /* FindTextW live modeless dialog + C4 DWLP_USER & WM_NCDESTROY hook safety */
    WCHAR fbuf[64] = L"needle";
    FINDREPLACEW fr = { 0 };
    fr.lStructSize = sizeof fr;
    fr.hwndOwner = owner;
    fr.Flags = FR_DOWN | FR_MATCHCASE | FR_ENABLEHOOK;
    fr.lpfnHook = fr_dwlp_hook;
    fr.lpstrFindWhat = fbuf;
    fr.wFindWhatLen = 64;
    g_fr_count = 0; g_last_fr_flags = 0;
    HWND hdlg = FindTextW(&fr);
    CHECK(hdlg != NULL && IsWindow(hdlg));
    if (hdlg) {
        CHECK(GetWindowLongPtrW(hdlg, DWLP_USER) == (LONG_PTR)0x13572468u);
        SendMessageW(hdlg, WM_COMMAND, IDOK, 0);
        CHECK(g_fr_count == 1 && (g_last_fr_flags & FR_FINDNEXT) && (g_last_fr_flags & FR_MATCHCASE));
        SendMessageW(hdlg, WM_COMMAND, IDCANCEL, 0);
        CHECK(g_fr_count == 2 && (g_last_fr_flags & FR_DIALOGTERM) && !IsWindow(hdlg));
    }

    /* C4: FindTextW hook destroying dialog inside WM_INITDIALOG must not double-free */
    FINDREPLACEW fr_kill = { 0 };
    fr_kill.lStructSize = sizeof fr_kill;
    fr_kill.hwndOwner = owner;
    fr_kill.Flags = FR_ENABLEHOOK;
    fr_kill.lpfnHook = fr_destroy_on_init_hook;
    fr_kill.lpstrFindWhat = fbuf;
    fr_kill.wFindWhatLen = 64;
    HWND hdead = FindTextW(&fr_kill);
    if (hdead && IsWindow(hdead)) DestroyWindow(hdead);

    /* ReplaceTextA live modeless dialog */
    char afbuf[64] = "old", arbuf[64] = "new";
    FINDREPLACEA fra = { 0 };
    fra.lStructSize = sizeof fra;
    fra.hwndOwner = owner;
    fra.lpstrFindWhat = afbuf; fra.wFindWhatLen = 64;
    fra.lpstrReplaceWith = arbuf; fra.wReplaceWithLen = 64;
    g_fr_count = 0;
    HWND hrdlg = ReplaceTextA(&fra);
    CHECK(hrdlg != NULL && IsWindow(hrdlg));
    if (hrdlg) {
        SendMessageW(hrdlg, WM_COMMAND, psh1, 0);
        CHECK(g_fr_count == 1 && (fra.Flags & FR_REPLACE));
        SendMessageW(hrdlg, WM_COMMAND, IDCANCEL, 0);
        CHECK(g_fr_count == 2 && !IsWindow(hrdlg));
    }

    /* ChooseColorW with hook auto-OK */
    COLORREF cust[16] = { 0 };
    CHOOSECOLORW cc = { 0 };
    CHECK(!ChooseColorW(&cc) && CommDlgExtendedError() == CDERR_STRUCTSIZE);
    cc.lStructSize = sizeof cc;
    cc.hwndOwner = owner;
    cc.lpCustColors = cust;
    cc.Flags = CC_RGBINIT | CC_ENABLEHOOK;
    cc.rgbResult = RGB(1, 2, 3);
    cc.lpfnHook = cc_auto_ok_hook;
    CHECK(ChooseColorW(&cc) && cc.rgbResult == RGB(12, 34, 56));

    /* ChooseFontW with hook auto-OK + M3 non-NUL lfFaceName and INT_MIN lfHeight */
    LOGFONTW lf = { 0 };
    wcscpy(lf.lfFaceName, L"Arial");
    lf.lfHeight = -16; lf.lfWeight = FW_BOLD;
    CHOOSEFONTW cf = { 0 };
    CHECK(!ChooseFontW(&cf) && CommDlgExtendedError() == CDERR_STRUCTSIZE);
    cf.lStructSize = sizeof cf;
    cf.hwndOwner = owner;
    cf.lpLogFont = &lf;
    cf.Flags = CF_SCREENFONTS | CF_INITTOLOGFONTSTRUCT | CF_ENABLEHOOK;
    cf.lpfnHook = cf_auto_ok_hook;
    CHECK(ChooseFontW(&cf) && cf.iPointSize > 0 && lf.lfWeight == FW_BOLD);

    LOGFONTW lf_edge = { 0 };
    for (int i = 0; i < 32; i++) lf_edge.lfFaceName[i] = L'A'; /* no NUL terminator */
    lf_edge.lfHeight = INT_MIN;
    CHOOSEFONTW cf_edge = { 0 };
    cf_edge.lStructSize = sizeof cf_edge;
    cf_edge.hwndOwner = owner;
    cf_edge.lpLogFont = &lf_edge;
    cf_edge.Flags = CF_SCREENFONTS | CF_INITTOLOGFONTSTRUCT | CF_ENABLEHOOK;
    cf_edge.lpfnHook = cf_auto_ok_hook;
    CHECK(ChooseFontW(&cf_edge) && cf_edge.iPointSize > 0 && lf_edge.lfFaceName[31] == 0);

    DestroyWindow(owner);
    UnregisterClassW(L"TT449Owner", NULL);
}

/* ================================================================== 7. dciman32 / compstui / magnification / icmui */

struct psui_info_test {
    WORD cbSize, Version, Flags, Reason;
    HANDLE hComPropSheet;
    LONG_PTR (WINAPI *pfnComPropSheet)(HANDLE, UINT, LPARAM, LPARAM);
    LPARAM lParamInit;
    ULONG_PTR UserData, Result;
};
static int g_psui_reasons;
static int g_psui_order[8];
static int g_psui_order_n;
static LONG_PTR g_psui_got_pages;
static HANDLE g_psui_page_buf[4];
static int g_psui_null_adds_zero;
typedef HPROPSHEETPAGE (WINAPI *pfn_CreatePropertySheetPageW)(LPCPROPSHEETPAGEW);
static pfn_CreatePropertySheetPageW g_pCreatePSP;

#pragma pack(push, 2)
struct {
    DLGTEMPLATE dt;
    WORD menu, cls, title;
} static const g_psui_dlg_tmpl = {
    { WS_CHILD | WS_CAPTION, 0, 0, 0, 0, 100, 60 }, 0, 0, 0
};
#pragma pack(pop)

static INT_PTR CALLBACK test_psui_dlgproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) PostMessageW(GetParent(hwnd), PSM_PRESSBUTTON, PSBTN_OK, 0);
    return FALSE;
}

static LONG WINAPI test_psui_cb(struct psui_info_test *info, LPARAM lp)
{
    (void)lp;
    g_psui_reasons |= (1 << info->Reason);
    if (g_psui_order_n < 8) g_psui_order[g_psui_order_n++] = info->Reason;
    if (info->Reason == 0 /* PROPSHEETUI_REASON_INIT */ && info->pfnComPropSheet) {
        /* Win11 26100 (run19/p32_sweep285): NULL HPROPSHEETPAGE is refused (returns 0). */
        HANDLE bad = (HANDLE)info->pfnComPropSheet(info->hComPropSheet, 0 /* CPSFUNC_ADD_HPROPSHEETPAGE */, 0, 0);
        if (bad == NULL) g_psui_null_adds_zero = 1;
        if (info->lParamInit == 42 && g_pCreatePSP) {
            PROPSHEETPAGEW psp = { sizeof(psp) };
            psp.dwFlags = PSP_DLGINDIRECT;
            psp.pResource = &g_psui_dlg_tmpl.dt;
            psp.pfnDlgProc = test_psui_dlgproc;
            HPROPSHEETPAGE h1 = g_pCreatePSP(&psp);
            HPROPSHEETPAGE h2 = g_pCreatePSP(&psp);
            HANDLE p1 = (HANDLE)info->pfnComPropSheet(info->hComPropSheet, 0 /* CPSFUNC_ADD_HPROPSHEETPAGE */, (LPARAM)h1, 0);
            HANDLE p2 = (HANDLE)info->pfnComPropSheet(info->hComPropSheet, 0 /* CPSFUNC_ADD_HPROPSHEETPAGE */, (LPARAM)h2, 0);
            LONG_PTR cnt = info->pfnComPropSheet(info->hComPropSheet, 10 /* CPSFUNC_GET_HPSUIPAGES */, 0, 0);
            g_psui_got_pages = info->pfnComPropSheet(info->hComPropSheet, 10 /* CPSFUNC_GET_HPSUIPAGES */, (LPARAM)g_psui_page_buf, 4);
            if (!p1 || !p2 || cnt != 2 || g_psui_got_pages != 2 || g_psui_page_buf[0] != p1 || g_psui_page_buf[1] != p2) g_psui_got_pages = -1;
            info->pfnComPropSheet(info->hComPropSheet, 9 /* CPSFUNC_SET_RESULT */, 0, 1 /* CPSUI_OK */);
        }
    }
    return 1;
}
struct cmsw_test {
    DWORD dwSize, dwVersion, dwFlags;
    HWND hwndOwner;
    LPCWSTR pSourceName, pDisplayName, pPrinterName;
    DWORD dwRenderIntent, dwProofingIntent;
    LPWSTR pMonitorProfile; DWORD ccMonitorProfile;
    LPWSTR pPrinterProfile; DWORD ccPrinterProfile;
    LPWSTR pTargetProfile;  DWORD ccTargetProfile;
    void *lpfnHook; LPARAM lParam;
    void *lpfnApplyCallback; LPARAM lParamApplyCallback;
};
static int g_icm_applied;
static BOOL WINAPI test_icm_apply(struct cmsw_test *cms, LPARAM lp) { (void)cms; g_icm_applied = (int)lp; return TRUE; }

static void test_ui_satellites(void)
{
    /* dciman32 */
    HMODULE hdci = LoadLibraryA("dciman32.dll");
    CHECK(hdci != NULL);
    if (hdci) {
        typedef HDC (WINAPI *open_t)(void);
        typedef void (WINAPI *close_t)(HDC);
        typedef int (WINAPI *prim_t)(HDC, void **);
        typedef BOOL (WINAPI *entry_t)(HINSTANCE, DWORD, void *);
        open_t pO = (open_t)GetProcAddress(hdci, "DCIOpenProvider");
        close_t pC = (close_t)GetProcAddress(hdci, "DCICloseProvider");
        prim_t pP = (prim_t)GetProcAddress(hdci, "DCICreatePrimary");
        entry_t pE = (entry_t)GetProcAddress(hdci, "DllEntryPoint");
        CHECK(pE(hdci, DLL_PROCESS_ATTACH, NULL));
        HDC hdc = pO();
        CHECK(hdc != NULL);
        void *surf = (void *)0xdead;
        CHECK(pP(hdc, &surf) == -4 /* DCI_FAIL_UNSUPPORTED */ && surf == NULL);
        pC(hdc);
        FreeLibrary(hdci);
    }

    /* compstui */
    HMODULE hcp = LoadLibraryA("compstui.dll");
    CHECK(hcp != NULL);
    if (hcp) {
        typedef LONG (WINAPI *cpsui_t)(HWND, void *, LPARAM, DWORD *);
        typedef ULONG_PTR (WINAPI *gud_t)(HWND);
        typedef BOOL (WINAPI *sud_t)(HWND, ULONG_PTR);
        cpsui_t pW = (cpsui_t)GetProcAddress(hcp, "CommonPropertySheetUIW");
        gud_t pG = (gud_t)GetProcAddress(hcp, "GetCPSUIUserData");
        sud_t pS = (sud_t)GetProcAddress(hcp, "SetCPSUIUserData");
        HMODULE hcc = LoadLibraryA("comctl32.dll");
        g_pCreatePSP = hcc ? (pfn_CreatePropertySheetPageW)(void *)GetProcAddress(hcc, "CreatePropertySheetPageW") : NULL;
        /* Win11 26100 (run19/p32_sweep285): NULL-only pages return ERR_CPSUI_NO_PROPSHEETPAGE (-8), reasons {5,0,1,2}. */
        g_psui_reasons = 0; g_psui_order_n = 0; g_psui_got_pages = 0; g_psui_null_adds_zero = 0;
        DWORD res = 99;
        CHECK(pW(NULL, (void *)test_psui_cb, 0, &res) == -8 && res == 0);
        CHECK(g_psui_null_adds_zero == 1);
        CHECK(g_psui_order_n == 4 && g_psui_order[0] == 5 && g_psui_order[1] == 0 && g_psui_order[2] == 1 && g_psui_order[3] == 2);
        /* Two real pages + SET_RESULT: BEFORE_INIT(5) -> INIT(0) -> SET_RESULT(3) -> GET_INFO_HEADER(1) -> DESTROY(2), never GET_ICON(4). */
        g_psui_reasons = 0; g_psui_order_n = 0; g_psui_got_pages = 0; g_psui_null_adds_zero = 0;
        res = 0;
        CHECK(pW(NULL, (void *)test_psui_cb, 42, &res) == 1 && res == 1);
        CHECK((g_psui_reasons & (1 << 4)) == 0);
        CHECK(g_psui_null_adds_zero == 1);
        CHECK(g_psui_order_n == 5 && g_psui_order[0] == 5 && g_psui_order[1] == 0 && g_psui_order[2] == 3 && g_psui_order[3] == 1 && g_psui_order[4] == 2);
        CHECK(g_psui_got_pages == 2);
        if (hcc) FreeLibrary(hcc);
        HWND w = CreateWindowW(L"STATIC", L"x", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        CHECK(w && !pS(w, (ULONG_PTR)0xCAFEBABEu) && pG(w) == 0);   /* Win11 26100 (p8r5): non-CPSUI windows rejected */
        if (w) DestroyWindow(w);
        FreeLibrary(hcp);
    }

    /* magnification */
    HMODULE hmag = LoadLibraryA("magnification.dll");
    CHECK(hmag != NULL);
    if (hmag) {
        typedef BOOL (WINAPI *mi_t)(void);
        mi_t pI = (mi_t)GetProcAddress(hmag, "MagInitialize");
        mi_t pU = (mi_t)GetProcAddress(hmag, "MagUninitialize");
        CHECK(pI());
        HWND mw = CreateWindowW(L"Magnifier", L"", WS_POPUP, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
        CHECK(mw != NULL);
        if (mw) DestroyWindow(mw);
        CHECK(pU());
        FreeLibrary(hmag);
    }

    /* icmui */
    HMODULE hicm = LoadLibraryA("icmui.dll");
    CHECK(hicm != NULL);
    if (hicm) {
        typedef BOOL (WINAPI *scm_t)(struct cmsw_test *);
        scm_t pSCM = (scm_t)GetProcAddress(hicm, "SetupColorMatchingW");
        struct cmsw_test bad = { 0 };
        CHECK(!pSCM(&bad) && GetLastError() == ERROR_INVALID_PARAMETER);
        /* C2: Exact icm.h constants: COLOR_MATCH_VERSION=0x0200, CMS_USEAPPLYCALLBACK=0x0100 */
        WCHAR mon[64] = { 0 };
        struct cmsw_test oldver = { 0 };
        oldver.dwSize = sizeof oldver;
        oldver.dwVersion = 0x00030000u; /* must be rejected */
        CHECK(!pSCM(&oldver) && GetLastError() == ERROR_INVALID_PARAMETER);

        struct cmsw_test nocb = { 0 };
        nocb.dwSize = sizeof nocb;
        nocb.dwVersion = 0x0200u;
        nocb.dwFlags = 0x00000008u; /* CMS_SETPROOFINTENT, NOT CMS_USEAPPLYCALLBACK! */
        nocb.lpfnApplyCallback = (void *)(ULONG_PTR)0x1234; /* bogus ptr must NOT be called */
        CHECK(pSCM(&nocb));

        struct cmsw_test ok = { 0 };
        ok.dwSize = sizeof ok;
        ok.dwVersion = 0x0200u;
        ok.dwFlags = 0x00000100u; /* CMS_USEAPPLYCALLBACK */
        ok.pMonitorProfile = mon; ok.ccMonitorProfile = 64;
        ok.lpfnApplyCallback = (void *)test_icm_apply;
        ok.lParamApplyCallback = 777;
        g_icm_applied = 0;
        CHECK(pSCM(&ok) && wcsstr(mon, L"sRGB") != NULL && g_icm_applied == 777);
        FreeLibrary(hicm);
    }
}

int main(void)
{
    test_all_exports();
    test_winspool_ext();
    test_printer_windows();
    test_prntvpt();
    test_t2embed_fontsub();
    test_wing32();
    test_comdlg_extra();
    test_ui_satellites();
    if (fails) { printf("P3_UI_PRINT_449 FAIL (%d)\n", fails); return 1; }
    printf("P3_UI_PRINT_449 OK\n");
    return 0;
}
